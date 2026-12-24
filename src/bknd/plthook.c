/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#include "platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <errno.h>
#include <pthread.h>

#if defined(__linux__) && defined(__GLIBC__)
#ifndef __USE_GNU
#define __USE_GNU
#endif
#endif
#include <link.h>
#include <dlfcn.h>
#include <elf.h>

#include "plthook.h"
#include "mem.h"
#include "platform.h"

#define PLT_MAX_LOAD    32
#define PLT_MAX_DYN     4096
#define PLT_MAX_RELOC   1000000u
#define PLT_MAX_SLOTS   4

#if defined(__LP64__)
#define GPWN_R_SYM(i)  ELF64_R_SYM(i)
#define GPWN_R_TYPE(i) ELF64_R_TYPE(i)
#else
#define GPWN_R_SYM(i)  ELF32_R_SYM(i)
#define GPWN_R_TYPE(i) ELF32_R_TYPE(i)
#endif

typedef struct {
    ElfW(Addr) base;
    uintptr_t lo[PLT_MAX_LOAD];
    uintptr_t hi[PLT_MAX_LOAD];
    int flags[PLT_MAX_LOAD];
    int nload;
    uintptr_t dyn;
    size_t dyn_size;
    char name[512];
} gpwn_elf;

typedef struct {
    ElfW(Addr) symtab;
    ElfW(Addr) strtab;
    ElfW(Addr) jmprel;
    ElfW(Addr) rela;
    ElfW(Addr) rel;
    size_t jmprel_size;
    size_t rela_size;
    size_t rel_size;
    int jmprel_rela;
    uintptr_t str_end;
} gpwn_elf_dyn;

typedef struct {
    const uint8_t *base;
    size_t count;
    int rela;
} gpwn_reltab;

typedef struct {
    const gpwn_elf *elf;
    const ElfW(Sym) *tab;
    const char *str;
    uintptr_t str_end;
} gpwn_symctx;

typedef struct {
    void **ptr;
    void *saved;
    void *restore;
    int lazy;
} gpwn_slot;

typedef struct {
    gpwn_slot v[PLT_MAX_SLOTS];
    size_t n;
} gpwn_slots;

typedef struct plt_reg {
    plthook_handle *h;
    struct plt_reg *next;
} plt_reg;

static pthread_mutex_t plt_mtx = PTHREAD_MUTEX_INITIALIZER;
static plt_reg *plt_active;

static int elf_name_matches(const char *name, const char *want)
{
    if (!name || !want || !*want)
        return 0;
    size_t want_len = strlen(want);
    size_t name_len = strlen(name);
    return name_len >= want_len
        && memcmp(name + name_len - want_len, want, want_len) == 0;
}

static void elf_fill(gpwn_elf *e, const struct dl_phdr_info *info)
{
    memset(e, 0, sizeof(*e));
    e->base = (ElfW(Addr))info->dlpi_addr;
    if (info->dlpi_name)
        snprintf(e->name, sizeof(e->name), "%s", info->dlpi_name);
    for (ElfW(Half) i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type == PT_LOAD && (ph->p_flags & PF_R)
            && ph->p_memsz && e->nload < PLT_MAX_LOAD) {
            uintptr_t lo = (uintptr_t)(e->base + ph->p_vaddr);
            uintptr_t hi = lo + (uintptr_t)ph->p_memsz;
            if (hi < lo)
                continue;
            e->lo[e->nload] = lo;
            e->hi[e->nload] = hi;
            e->flags[e->nload] = (int)ph->p_flags;
            e->nload++;
        }
        if (ph->p_type == PT_DYNAMIC && ph->p_memsz) {
            e->dyn = (uintptr_t)(e->base + ph->p_vaddr);
            e->dyn_size = (size_t)ph->p_memsz;
        }
    }
}

typedef struct {
    const char *libname;
    gpwn_elf *elf;
    int found;
    int index;
} gpwn_elf_ctx;

static int elf_iterate_cb(struct dl_phdr_info *info, size_t size, void *arg)
{
    gpwn_elf_ctx *ctx = (gpwn_elf_ctx *)arg;
    (void)size;
    if (!info || !info->dlpi_phdr)
        return 0;

    int match;
    if (!ctx->libname)
        match = (ctx->index == 0)
            || (info->dlpi_name && info->dlpi_name[0] == '\0');
    else
        match = elf_name_matches(info->dlpi_name, ctx->libname);
    ctx->index++;
    if (!match)
        return 0;

    elf_fill(ctx->elf, info);
    ctx->found = ctx->elf->dyn && ctx->elf->dyn_size && ctx->elf->nload;
    return ctx->found ? 1 : 0;
}

static int elf_find(const char *libname, gpwn_elf *out)
{
    gpwn_elf_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.libname = libname;
    ctx.elf = out;
    dl_iterate_phdr(elf_iterate_cb, &ctx);
    return ctx.found;
}

static int elf_range(const gpwn_elf *e, uintptr_t addr, size_t len)
{
    if (!e || !len)
        return 0;
    uintptr_t end = addr + len;
    if (end < addr)
        return 0;
    for (int i = 0; i < e->nload; i++) {
        if ((e->flags[i] & PF_R) && addr >= e->lo[i] && end <= e->hi[i])
            return 1;
    }
    return 0;
}

static uintptr_t elf_seg_end(const gpwn_elf *e, uintptr_t addr)
{
    for (int i = 0; i < e->nload; i++) {
        if (addr >= e->lo[i] && addr < e->hi[i])
            return e->hi[i];
    }
    return 0;
}

static int elf_exec(const gpwn_elf *e, uintptr_t addr)
{
    for (int i = 0; i < e->nload; i++) {
        if ((e->flags[i] & PF_X) && addr >= e->lo[i] && addr < e->hi[i])
            return 1;
    }
    return 0;
}

static int reltab_ok(const gpwn_elf *e, uintptr_t addr, size_t size, int rela)
{
    if (!addr || !size)
        return 0;
    size_t ent = rela ? sizeof(ElfW(Rela)) : sizeof(ElfW(Rel));
    if (!ent || (size % ent))
        return 0;
    if (size / ent > PLT_MAX_RELOC)
        return 0;
    return elf_range(e, addr, size);
}

static int elf_read_dyn(const gpwn_elf *e, gpwn_elf_dyn *d)
{
    if (!e->dyn || !e->dyn_size || !elf_range(e, e->dyn, e->dyn_size))
        return 0;

    memset(d, 0, sizeof(*d));
    d->jmprel_rela = sizeof(void *) == 8;
    size_t cap = e->dyn_size / sizeof(ElfW(Dyn));
    if (cap > PLT_MAX_DYN)
        cap = PLT_MAX_DYN;
    const ElfW(Dyn) *p = (const ElfW(Dyn) *)e->dyn;
    int null_seen = 0;

    for (size_t i = 0; i < cap; i++) {
        ElfW(Xword) tag = p[i].d_tag;
        if (tag == DT_NULL) {
            null_seen = 1;
            break;
        }
        switch (tag) {
        case DT_SYMTAB:
            d->symtab = p[i].d_un.d_ptr;
            break;
        case DT_STRTAB:
            d->strtab = p[i].d_un.d_ptr;
            break;
        case DT_JMPREL:
            d->jmprel = p[i].d_un.d_ptr;
            break;
        case DT_PLTRELSZ:
            d->jmprel_size = (size_t)p[i].d_un.d_val;
            break;
        case DT_PLTREL:
            d->jmprel_rela = p[i].d_un.d_val == DT_RELA;
            break;
        case DT_RELA:
            d->rela = p[i].d_un.d_ptr;
            break;
        case DT_RELASZ:
            d->rela_size = (size_t)p[i].d_un.d_val;
            break;
        case DT_REL:
            d->rel = p[i].d_un.d_ptr;
            break;
        case DT_RELSZ:
            d->rel_size = (size_t)p[i].d_un.d_val;
            break;
        default:
            break;
        }
    }
    if (!null_seen)
        return 0;

#if defined(__ANDROID__)
    d->symtab += e->base;
    d->strtab += e->base;
    d->jmprel += e->base;
    d->rela += e->base;
    d->rel += e->base;
#endif

    if (!d->symtab || !d->strtab)
        return 0;
    if (!elf_range(e, (uintptr_t)d->symtab, sizeof(ElfW(Sym))))
        return 0;
    if (!elf_range(e, (uintptr_t)d->strtab, 1))
        return 0;
    d->str_end = elf_seg_end(e, (uintptr_t)d->strtab);
    if (!d->str_end || d->str_end <= (uintptr_t)d->strtab)
        return 0;

    if (d->jmprel && !reltab_ok(e, (uintptr_t)d->jmprel, d->jmprel_size,
            d->jmprel_rela))
        return 0;
    if (d->rela && !reltab_ok(e, (uintptr_t)d->rela, d->rela_size, 1))
        return 0;
    if (d->rel && !reltab_ok(e, (uintptr_t)d->rel, d->rel_size, 0))
        return 0;
    return d->jmprel || d->rela || d->rel;
}

static const ElfW(Sym) *sym_at(const gpwn_symctx *s, size_t idx)
{
    size_t bytes = sizeof(ElfW(Sym));
    if (!s->tab || idx > (size_t)(UINTPTR_MAX / bytes))
        return 0;
    uintptr_t addr = (uintptr_t)s->tab + idx * bytes;
    if (!elf_range(s->elf, addr, bytes))
        return 0;
    return (const ElfW(Sym) *)addr;
}

static const char *sym_name(const gpwn_symctx *s, const ElfW(Sym) *sym)
{
    uintptr_t base = (uintptr_t)s->str;
    if (sym->st_name >= s->str_end - base)
        return 0;
    const char *p = s->str + sym->st_name;
    size_t max = (size_t)(s->str_end - (uintptr_t)p);
    if (!memchr(p, 0, max))
        return 0;
    return p;
}

static int reloc_is_glob_dat(unsigned int type)
{
#if defined(__x86_64__) || defined(__amd64__)
    return type == R_X86_64_GLOB_DAT;
#elif defined(__i386__) || defined(__x86__)
    return type == R_386_GLOB_DAT;
#elif defined(__aarch64__)
    return type == R_AARCH64_GLOB_DAT;
#elif defined(__arm__)
    return type == R_ARM_GLOB_DAT;
#else
    (void)type;
    return 0;
#endif
}

/* every slot past PLT_MAX_SLOTS is left alone */
static void slot_add(gpwn_slots *slots, void **ptr, void *saved, int lazy)
{
    if (slots->n >= PLT_MAX_SLOTS)
        return;
    for (size_t i = 0; i < slots->n; i++) {
        if (slots->v[i].ptr == ptr)
            return;
    }
    slots->v[slots->n++] = (gpwn_slot){
        .ptr = ptr, .saved = saved, .restore = saved, .lazy = lazy,
    };
}

/* "name" or "name@version" */
static int sym_name_is(const char *name, const char *want, size_t want_len)
{
    return strncmp(name, want, want_len) == 0
        && (name[want_len] == '\0' || name[want_len] == '@');
}

static int reltab_collect(const gpwn_elf *e, const gpwn_symctx *sc,
    const gpwn_reltab *t, const char *symname, int lazy, gpwn_slots *slots)
{
    size_t want_len = strlen(symname);

    for (size_t i = 0; i < t->count; i++) {
        ElfW(Addr) off;
        ElfW(Xword) info;
        if (t->rela) {
            const ElfW(Rela) *r = &((const ElfW(Rela) *)t->base)[i];
            off = r->r_offset;
            info = (ElfW(Xword))r->r_info;
        } else {
            const ElfW(Rel) *r = &((const ElfW(Rel) *)t->base)[i];
            off = r->r_offset;
            info = (ElfW(Xword))r->r_info;
        }

        size_t sym_idx = (size_t)GPWN_R_SYM(info);
        if (!sym_idx)
            continue;
        if (!lazy && !reloc_is_glob_dat((unsigned int)GPWN_R_TYPE(info)))
            continue;
        const ElfW(Sym) *sym = sym_at(sc, sym_idx);
        const char *name = sym ? sym_name(sc, sym) : 0;
        if (!name || !sym_name_is(name, symname, want_len))
            continue;

        uintptr_t slot_addr = (uintptr_t)e->base + (uintptr_t)off;
        if (slot_addr < (uintptr_t)e->base)
            return 0;
        if (!elf_range(e, slot_addr, sizeof(void *)))
            return 0;
        void **ptr = (void **)slot_addr;
        void *saved = 0;
        if (!read_mem(&saved, ptr, sizeof(saved)))
            return 0;
        slot_add(slots, ptr, saved, lazy);
    }
    return 1;
}

static int collect_slots(const gpwn_elf *elf, const gpwn_elf_dyn *dyn,
    const char *symname, gpwn_slots *slots)
{
    const gpwn_symctx sc = {
        .elf = elf,
        .tab = (const ElfW(Sym) *)dyn->symtab,
        .str = (const char *)dyn->strtab,
        .str_end = dyn->str_end,
    };
    const struct {
        ElfW(Addr) addr;
        size_t size;
        int rela;
        int lazy;
    } tables[] = {
        { dyn->rela, dyn->rela_size, 1, 0 },
        { dyn->rel, dyn->rel_size, 0, 0 },
        { dyn->jmprel, dyn->jmprel_size, dyn->jmprel_rela, 1 },
    };

    for (size_t i = 0; i < sizeof(tables) / sizeof(tables[0]); i++) {
        if (!tables[i].addr)
            continue;
        const gpwn_reltab rt = {
            .base = (const uint8_t *)tables[i].addr,
            .count = tables[i].size
                / (tables[i].rela ? sizeof(ElfW(Rela)) : sizeof(ElfW(Rel))),
            .rela = tables[i].rela,
        };
        if (!reltab_collect(elf, &sc, &rt, symname, tables[i].lazy, slots))
            return 0;
    }
    return 1;
}

static int installed_value(void *v)
{
    for (plt_reg *r = plt_active; r; r = r->next) {
        if (r->h->installed && r->h->installed == v)
            return 1;
    }
    return 0;
}

static int reg_valid(plthook_handle *h)
{
    for (plt_reg *r = plt_active; r; r = r->next) {
        if (r->h == h)
            return 1;
    }
    return 0;
}

static void reg_drop(plthook_handle *h)
{
    plt_reg **pp = &plt_active;
    while (*pp && (*pp)->h != h)
        pp = &(*pp)->next;
    if (*pp) {
        plt_reg *dead = *pp;
        *pp = dead->next;
        free(dead);
    }
}

static int restore_slot(void **slot, void *original, void *installed)
{
    if (!slot || !installed)
        return 0;
    return write_mem_expect(slot, &original, sizeof(original), &installed);
}

/* Fills in what each slot must hold after unhook. Returns the original to
 * publish, NULL when a slot cannot be resolved. */
static void *resolve_slots(const gpwn_elf *elf, const char *libname,
    const char *symname, gpwn_slots *slots)
{
    // dlsym gives the real target while a lazy JUMP_SLOT still holds the stub
    void *dlh;
    if (libname)
        dlh = dlopen(elf->name[0] ? elf->name : libname,
            RTLD_NOLOAD | RTLD_LAZY);
    else
        dlh = dlopen(NULL, RTLD_LAZY);
    void *mod_sym = dlh ? dlsym(dlh, symname) : 0;
    if (dlh)
        dlclose(dlh);
    void *def_sym = dlsym(RTLD_DEFAULT, symname);
    void *resolved = def_sym ? def_sym : mod_sym;

    void *published = 0;
    for (size_t i = 0; i < slots->n; i++) {
        gpwn_slot *s = &slots->v[i];
        void *cur = s->saved;
        int is_unresolved_stub = s->lazy && resolved
            && cur != mod_sym && cur != def_sym
            && elf_exec(elf, (uintptr_t)cur)
            && !installed_value(cur);
        s->restore = !cur || is_unresolved_stub ? resolved : cur;
        if (!s->restore)
            return 0;
        if (!published || s->lazy)
            published = s->restore;
    }
    return published;
}

static int patch_slots(const gpwn_slots *slots, void *installed)
{
    for (size_t i = 0; i < slots->n; i++) {
        if (write_mem(slots->v[i].ptr, &installed, sizeof(installed)))
            continue;
        while (i-- > 0) {
            void *saved = slots->v[i].saved;
            write_mem(slots->v[i].ptr, &saved, sizeof(saved));
        }
        return 0;
    }
    return 1;
}

static plthook_handle *install_locked(const gpwn_slots *slots, void *fake)
{
    plthook_handle *handle = calloc(1, sizeof(*handle));
    plt_reg *reg = calloc(1, sizeof(*reg));
    if (!handle || !reg)
        goto fail;
    handle->addr = slots->v[0].ptr;
    handle->original = slots->v[0].restore;
    if (slots->n > 1) {
        handle->addr2 = slots->v[1].ptr;
        handle->original2 = slots->v[1].restore;
    }
    handle->installed = pac_strip(fake);
    if (!patch_slots(slots, handle->installed)) {
        GPWN_LOG("hook_plt() failed : write_mem() failed\n");
        goto fail;
    }
    reg->h = handle;
    reg->next = plt_active;
    plt_active = reg;
    return handle;

fail:
    free(handle);
    free(reg);
    return 0;
}

GPWNAPI plthook_handle *hook_plt(
    const char *libname, const char *symname,
    void *fake, void **original
) {
    gpwn_elf elf;
    gpwn_elf_dyn dyn;
    gpwn_slots slots = { .n = 0 };

    if (!symname || !*symname || !fake) {
        GPWN_LOG("hook_plt() failed : bad args\n");
        return 0;
    }
    if (libname && !*libname)
        libname = 0;
    if (!elf_find(libname, &elf)) {
        GPWN_LOG("hook_plt() failed : no module \"%s\"\n",
            libname ? libname : "(main)");
        return 0;
    }
    if (!elf_read_dyn(&elf, &dyn)) {
        GPWN_LOG("hook_plt() failed : malformed dynamic tables\n");
        return 0;
    }
    if (!collect_slots(&elf, &dyn, symname, &slots) || !slots.n) {
        GPWN_LOG("hook_plt() failed : no such symbol as"
            " \"%s\" in \"%s\"\n", symname, libname ? libname : "(main)");
        return 0;
    }

    pthread_mutex_lock(&plt_mtx);
    plthook_handle *handle = 0;
    void *published = resolve_slots(&elf, libname, symname, &slots);
    if (published) {
        handle = install_locked(&slots, fake);
    } else {
        GPWN_LOG("hook_plt() failed : cannot resolve \"%s\"\n", symname);
    }
    if (handle && original)
        *original = published;
    pthread_mutex_unlock(&plt_mtx);
    return handle;
}

GPWNAPI bool rm_hook_plt_ex(plthook_handle *handle)
{
    if (!handle)
        return false;
    pthread_mutex_lock(&plt_mtx);
    if (!reg_valid(handle)) {
        pthread_mutex_unlock(&plt_mtx);
        return false;
    }
    bool ok = true;
    if (handle->addr) {
        if (restore_slot(handle->addr, handle->original, handle->installed))
            handle->addr = 0;
        else
            ok = false;
    }
    if (handle->addr2) {
        if (restore_slot(handle->addr2, handle->original2, handle->installed))
            handle->addr2 = 0;
        else
            ok = false;
    }
    if (ok) {
        reg_drop(handle);
        free(handle);
    }
    pthread_mutex_unlock(&plt_mtx);
    return ok;
}

GPWNAPI void rm_hook_plt(plthook_handle *handle)
{
    if (handle && !rm_hook_plt_ex(handle)) {
        GPWN_LOG("rm_hook_plt() failed : slot was replaced or unwritable\n");
    }
}
