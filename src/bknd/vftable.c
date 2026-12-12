/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "platform.h"

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <link.h>
#include <sys/mman.h>

#include "vftable.h"
#include "dynlib.h"
#include "mem.h"
#include "proc.h"
#include "platform.h"

typedef struct {
    uintptr_t start;
    size_t size;
    int writable;
} gpwn_seg;

typedef struct {
    const char *libname;
    gpwn_seg segs[32];
    size_t seg_count;
    int found;
} gpwn_libscan_ctx;

static int vft_iterate_cb(struct dl_phdr_info *info, size_t size, void *arg) {
    gpwn_libscan_ctx *ctx = (gpwn_libscan_ctx *)arg;
    (void)size;

    if (!info || !info->dlpi_name)
        return 0;

    size_t want_len = strlen(ctx->libname);
    size_t name_len = strlen(info->dlpi_name);

    int match = 0;
    if (name_len >= want_len && strcmp(info->dlpi_name + name_len - want_len, ctx->libname) == 0)
        match = 1;
    if (strcmp(info->dlpi_name, ctx->libname) == 0)
        match = 1;

    if (!match)
        return 0;

    ctx->found = 1;

    for (ElfW(Half) i = 0; i < info->dlpi_phnum && ctx->seg_count < 32; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_LOAD)
            continue;
        if (!(ph->p_flags & PF_R))
            continue;
        if (!ph->p_memsz)
            continue;

        gpwn_seg *seg = &ctx->segs[ctx->seg_count++];
        seg->start = (uintptr_t)(info->dlpi_addr + ph->p_vaddr);
        seg->size = (size_t)ph->p_memsz;
        seg->writable = ((ph->p_flags & PF_W) != 0);
    }

    return 1;
}

static uintptr_t find_zts(gpwn_libscan_ctx *ctx, const char *classname) {
    size_t len = strlen(classname) + 1;
    for (size_t i = 0; i < ctx->seg_count; i++) {
        gpwn_seg *seg = &ctx->segs[i];
        if (seg->writable)
            continue;

        void *p = memmem((void *)seg->start, seg->size, classname, len);
        if (p)
            return (uintptr_t)p;
    }
    return 0;
}

static uintptr_t find_ptr_ref(gpwn_libscan_ctx *ctx, uintptr_t target) {
    for (size_t i = 0; i < ctx->seg_count; i++) {
        gpwn_seg *seg = &ctx->segs[i];

        for (size_t off = 0; off + sizeof(uintptr_t) <= seg->size; off += sizeof(uintptr_t)) {
            uintptr_t *p = (uintptr_t *)(seg->start + off);
            if (*p == target)
                return (uintptr_t)p;
        }
    }
    return 0;
}

static void **scan_vftable_from_zts(gpwn_libscan_ctx *ctx, const char *zts_name) {
    uintptr_t zts = find_zts(ctx, zts_name);
    if (!zts)
        return 0;

    uintptr_t zts_ref = find_ptr_ref(ctx, zts);
    if (!zts_ref)
        return 0;

    uintptr_t zti = zts_ref - sizeof(uintptr_t);

    uintptr_t zti_ref = find_ptr_ref(ctx, zti);
    if (!zti_ref)
        return 0;

    return (void **)(zti_ref + sizeof(uintptr_t));
}

static void **scan_vftable(const char *libname, const char *classname) {
    char abi_name[4096];
    gpwn_libscan_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.libname = libname;

    if (!dl_iterate_phdr(vft_iterate_cb, &ctx) || !ctx.found)
        return 0;

    void **vt = scan_vftable_from_zts(&ctx, classname);
    if (vt)
        return vt;

    int written = snprintf(abi_name, sizeof(abi_name), "%zu%s", strlen(classname), classname);
    if (written < 0 || (size_t)written >= sizeof(abi_name))
        return 0;

    return scan_vftable_from_zts(&ctx, abi_name);
}

GPWNAPI void **get_vftable_ptr(const char *libname, const char *classname) {
    char sym[4096];
    size_t class_len;

    if (!libname || !*libname || !classname || !*classname)
        return 0;

    class_len = strnlen(classname, 4096);
    if (class_len >= 4096 - 7)
        return 0;

    snprintf(sym, sizeof(sym), "_ZTV%zu%s", class_len, classname);

    void *vtable_addr = gpwn_dlsym(libname, sym);
    if (vtable_addr)
        return (void **)((uintptr_t)vtable_addr + 2 * sizeof(void *));

    return scan_vftable(libname, classname);
}

GPWNAPI void *hook_vft(void **vftable, size_t idx, void *newfunc) {
    void *old_func;

    if (!vftable || !newfunc)
        return 0;

    newfunc = pac_strip(newfunc);
    old_func = pac_strip(vftable[idx]);

    if (!write_mem((void *)&vftable[idx], (void *)&newfunc, sizeof(void *)))
        return 0;

    return old_func;
}

static proc_map *g_vt_maps;
static unsigned int g_vt_nmaps;

static void vt_load_maps(const char *lib) {
    if (!get_lib_maps(lib, &g_vt_maps, &g_vt_nmaps)) {
        g_vt_maps = NULL;
        g_vt_nmaps = 0;
    }
}

static int vt_prot(uintptr_t addr) {
    for (unsigned int i = 0; i < g_vt_nmaps; i++) {
        if (addr >= g_vt_maps[i].start && addr < g_vt_maps[i].end)
            return g_vt_maps[i].prot;
    }
    return -1;
}

static int vt_code(uintptr_t addr) {
    if (!addr)
        return 0;
    int prot = vt_prot(addr);
    if (prot < 0)
        prot = get_prot(addr);
    if (prot < 0)
        return 0;
    return (prot & PROT_EXEC) != 0;
}

static uintptr_t vt_q(uintptr_t slot) {
    uintptr_t v = 0;
    if (!get_proc_mem(slot, &v, sizeof(v)))
        return 0;
    return (uintptr_t)pac_strip((void *)v);
}

static int vt_readable(uintptr_t addr, size_t len) {
    if (!addr)
        return 0;
    uintptr_t end = 0;
    for (unsigned int i = 0; i < g_vt_nmaps; i++) {
        if (addr >= g_vt_maps[i].start && addr < g_vt_maps[i].end) {
            if (!(g_vt_maps[i].prot & PROT_READ))
                return 0;
            end = g_vt_maps[i].end;
            break;
        }
    }
    if (!end) {
        if (get_prot(addr) < 0)
            return 0;
        end = get_map_end(addr);
    }
    return end && addr + len <= end;
}

static int vt_is_slot(uintptr_t slot, const char *lib) {
    (void)lib;
    if (!vt_readable(slot, sizeof(uintptr_t)))
        return 0;
    return vt_code(vt_q(slot));
}

static int vt_run(uintptr_t slot, const char *lib, gpwn_vt *out, size_t max) {
    if (!vt_is_slot(slot, lib))
        return 0;

    uintptr_t head = slot;
    size_t guard = 0;
    while (guard++ < max && head >= sizeof(uintptr_t) && vt_is_slot(head - sizeof(uintptr_t), lib))
        head -= sizeof(uintptr_t);

    uintptr_t tail = slot;
    guard = 0;
    while (guard++ < max && vt_is_slot(tail + sizeof(uintptr_t), lib))
        tail += sizeof(uintptr_t);

    out->head = head;
    out->slot0 = head;
    out->count = (size_t)((tail - head) / sizeof(uintptr_t)) + 1;
    out->idx = (size_t)((slot - head) / sizeof(uintptr_t));
    return 1;
}

GPWNAPI int vt_find(uintptr_t fn, const char *lib,
    gpwn_vt *out, size_t max, size_t *nout) {
    if (nout)
        *nout = 0;
    if (!fn || !out || !max)
        return -1;
    fn = (uintptr_t)pac_strip((void *)fn);

    vt_load_maps(lib);
    if (!g_vt_nmaps)
        return -1;

    size_t n = 0;
    for (unsigned int i = 0; i < g_vt_nmaps; i++) {
        proc_map *m = &g_vt_maps[i];
        if (m->prot & PROT_EXEC)
            continue;
        if (!(m->prot & PROT_READ))
            continue;

        for (uintptr_t a = (m->start + 7u) & ~(uintptr_t)7u;
             a + sizeof(uintptr_t) <= m->end; a += sizeof(uintptr_t)) {
            if (vt_q(a) != fn)
                continue;
            gpwn_vt one;
            if (!vt_run(a, lib, &one, 0x4000))
                continue;
            int dup = 0;
            for (size_t k = 0; k < n; k++) {
                if (out[k].head == one.head && out[k].count == one.count) {
                    dup = 1;
                    break;
                }
            }
            if (dup)
                continue;
            out[n++] = one;
            if (n >= max)
                goto done;
        }
    }

done:
    if (nout)
        *nout = n;
    return n ? 0 : -1;
}

#define GPWN_VT_CACHE 8
typedef struct {
    uintptr_t fn;
    uintptr_t head;
    size_t    count;
    uintptr_t buf[512];
    size_t    n;
} gpwn_vt_cache_ent;
static gpwn_vt_cache_ent g_vt_cache[GPWN_VT_CACHE];
static unsigned g_vt_cache_i;

GPWNAPI size_t vt_slots(uintptr_t fn, const char *lib,
    uintptr_t *out, size_t max) {
    if (!out || !max)
        return 0;
    fn = (uintptr_t)pac_strip((void *)fn);

    for (unsigned i = 0; i < GPWN_VT_CACHE; i++) {
        gpwn_vt_cache_ent *e = &g_vt_cache[i];
        if (e->fn != fn || !e->head)
            continue;
        size_t k = e->n < max ? e->n : max;
        memcpy(out, e->buf, k * sizeof(uintptr_t));
        return k;
    }

    gpwn_vt tabs[8];
    size_t nt = 0;
    if (vt_find(fn, lib, tabs, 8, &nt) != 0)
        return 0;

    uintptr_t buf[512];
    size_t n = 0;
    for (size_t t = 0; t < nt; t++) {
        for (size_t k = 0; k < tabs[t].count && n < 512; k++) {
            uintptr_t v = vt_q(tabs[t].head + k * sizeof(uintptr_t));
            if (!is_code(v, lib))
                continue;
            int dup = 0;
            for (size_t j = 0; j < n; j++) {
                if (buf[j] == v) {
                    dup = 1;
                    break;
                }
            }
            if (!dup)
                buf[n++] = v;
        }
    }

    gpwn_vt_cache_ent *e = &g_vt_cache[g_vt_cache_i++ % GPWN_VT_CACHE];
    e->fn = fn;
    e->head = tabs[0].head;
    e->count = tabs[0].count;
    e->n = n;
    memcpy(e->buf, buf, n * sizeof(uintptr_t));

    size_t k = n < max ? n : max;
    memcpy(out, buf, k * sizeof(uintptr_t));
    return k;
}

GPWNAPI uintptr_t vt_pick(uintptr_t fn, const gpwn_fn_pred *pred,
    unsigned nth, const char *lib, gpwn_isa isa) {
    uintptr_t slots[512];
    size_t n = vt_slots(fn, lib, slots, 512);
    unsigned seen = 0;
    for (size_t i = 0; i < n; i++) {
        if (pred && !fn_match((const void *)slots[i], isa, pred))
            continue;
        if (seen++ == nth)
            return slots[i];
    }
    return 0;
}

GPWNAPI uintptr_t vt_pick_unique(uintptr_t fn, const gpwn_fn_pred *pred,
    const char *lib, gpwn_isa isa) {
    uintptr_t slots[512];
    size_t n = vt_slots(fn, lib, slots, 512);
    uintptr_t hit = 0;
    for (size_t i = 0; i < n; i++) {
        if (pred && !fn_match((const void *)slots[i], isa, pred))
            continue;
        if (hit)
            return 0;
        hit = slots[i];
    }
    return hit;
}
