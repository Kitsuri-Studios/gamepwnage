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
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <pthread.h>
#include <link.h>
#include <sys/mman.h>

#include "vftable.h"
#include "dynlib.h"
#include "mem.h"
#include "proc.h"
#include "proc_maps.h"

typedef struct {
    uintptr_t start;
    size_t size;
    int writable;
    int exec;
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
        seg->exec = ((ph->p_flags & PF_X) != 0);
    }

    return 1;
}

static int vt_seg_has(const gpwn_libscan_ctx *ctx, uintptr_t addr, size_t len)
{
    if (!len)
        return 0;
    uintptr_t end = addr + len;
    if (end < addr)
        return 0;
    for (size_t i = 0; i < ctx->seg_count; i++) {
        const gpwn_seg *seg = &ctx->segs[i];
        if (addr >= seg->start && end <= seg->start + seg->size)
            return 1;
    }
    return 0;
}

static int vt_seg_code(const gpwn_libscan_ctx *ctx, uintptr_t addr)
{
    if (!addr)
        return 0;
    for (size_t i = 0; i < ctx->seg_count; i++) {
        const gpwn_seg *seg = &ctx->segs[i];
        if (seg->exec && addr >= seg->start && addr < seg->start + seg->size)
            return 1;
    }
    int prot = get_prot(addr);
    return prot >= 0 && (prot & PROT_EXEC) != 0;
}

static int vt_seg_readable(const gpwn_libscan_ctx *ctx, uintptr_t addr, size_t len)
{
    if (vt_seg_has(ctx, addr, len))
        return 1;
    int prot = get_prot(addr);
    return prot >= 0 && (prot & PROT_READ) != 0;
}

static int vt_zti_ok(const gpwn_libscan_ctx *ctx, uintptr_t zti, uintptr_t zts)
{
    // Itanium typeinfo is {vptr, name}; validate before trusting the object
    if (!vt_seg_has(ctx, zti, 2 * sizeof(uintptr_t)))
        return 0;
    uintptr_t vptr;
    uintptr_t name;
    memcpy(&vptr, (const void *)zti, sizeof(vptr));
    memcpy(&name, (const void *)(zti + sizeof(uintptr_t)), sizeof(name));
    if (name != zts)
        return 0;
    return vt_seg_readable(ctx, vptr, sizeof(uintptr_t));
}

static void **vt_table_from_zti(const gpwn_libscan_ctx *ctx, uintptr_t zti)
{
    for (size_t si = 0; si < ctx->seg_count; si++) {
        const gpwn_seg *seg = &ctx->segs[si];
        for (size_t off = 0; off + sizeof(uintptr_t) <= seg->size;
             off += sizeof(uintptr_t)) {
            uintptr_t slot = seg->start + off;
            uintptr_t v;
            memcpy(&v, (const void *)slot, sizeof(v));
            if (v != zti)
                continue;
            // the address point is followed by code; offset-to-top precedes it
            if (!vt_seg_has(ctx, slot - sizeof(uintptr_t),
                    3 * sizeof(uintptr_t)))
                continue;
            uintptr_t top;
            uintptr_t fn0;
            memcpy(&top, (const void *)(slot - sizeof(uintptr_t)), sizeof(top));
            int64_t off_top = (int64_t)top;
            if (off_top < -((int64_t)1 << 24) || off_top > ((int64_t)1 << 24))
                continue;
            memcpy(&fn0, (const void *)(slot + sizeof(uintptr_t)), sizeof(fn0));
            if (fn0 && !vt_seg_code(ctx, fn0))
                continue;
            return (void **)(slot + sizeof(uintptr_t));
        }
    }
    return 0;
}

static void **vt_from_zts(const gpwn_libscan_ctx *ctx, uintptr_t zts)
{
    for (size_t si = 0; si < ctx->seg_count; si++) {
        const gpwn_seg *seg = &ctx->segs[si];
        for (size_t off = 0; off + sizeof(uintptr_t) <= seg->size;
             off += sizeof(uintptr_t)) {
            uintptr_t slot = seg->start + off;
            uintptr_t v;
            memcpy(&v, (const void *)slot, sizeof(v));
            if (v != zts)
                continue;
            if (slot < sizeof(uintptr_t))
                continue;
            uintptr_t zti = slot - sizeof(uintptr_t);
            if (!vt_zti_ok(ctx, zti, zts))
                continue;
            void **vt = vt_table_from_zti(ctx, zti);
            if (vt)
                return vt;
        }
    }
    return 0;
}

static void **scan_vftable_from_zts(gpwn_libscan_ctx *ctx, const char *zts_name)
{
    size_t len = strlen(zts_name) + 1;
    for (size_t i = 0; i < ctx->seg_count; i++) {
        gpwn_seg *seg = &ctx->segs[i];
        if (seg->writable)
            continue;

        const uint8_t *base = (const uint8_t *)seg->start;
        size_t off = 0;
        while (off + len <= seg->size) {
            const uint8_t *p = memmem(base + off, seg->size - off,
                zts_name, len);
            if (!p)
                break;
            void **vt = vt_from_zts(ctx, (uintptr_t)p);
            if (vt)
                return vt;
            off = (size_t)(p - base) + 1;
        }
    }
    return 0;
}

static int vt_build_symbol(const char *classname, char *out, size_t cap)
{
    // Itanium: _ZTV<len>Name or _ZTVN<len>A<len>BE for nested names
    if (!classname || !*classname || !out || cap < 8)
        return 0;
    if (strncmp(classname, "_ZTV", 4) == 0) {
        size_t n = strlen(classname);
        if (n + 1 > cap)
            return 0;
        memcpy(out, classname, n + 1);
        return 1;
    }

    const char *p = classname;
    while (p[0] == ':' && p[1] == ':')
        p += 2;
    if (!*p)
        return 0;

    int nested = 0;
    for (const char *q = p; q[0] && q[1]; q++) {
        if (q[0] == ':' && q[1] == ':') {
            nested = 1;
            break;
        }
    }

    size_t off = 0;
    int w;
    if (nested) {
        w = snprintf(out, cap, "_ZTVN");
    } else {
        w = snprintf(out, cap, "_ZTV");
    }
    if (w < 0 || (size_t)w >= cap)
        return 0;
    off = (size_t)w;

    const char *part = p;
    while (*part) {
        const char *sep = strstr(part, "::");
        size_t plen = sep ? (size_t)(sep - part) : strlen(part);
        if (!plen)
            return 0;
        w = snprintf(out + off, cap - off, "%zu%.*s", plen,
            (int)plen, part);
        if (w < 0 || (size_t)w >= cap - off)
            return 0;
        off += (size_t)w;
        if (!sep)
            break;
        part = sep + 2;
    }
    if (nested) {
        if (off + 2 > cap)
            return 0;
        out[off++] = 'E';
        out[off] = '\0';
    }
    return 1;
}

static void **scan_vftable(const char *libname, const char *classname) {
    char abi_name[4096];
    gpwn_libscan_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.libname = libname;

    if (!dl_iterate_phdr(vft_iterate_cb, &ctx) || !ctx.found)
        return 0;

    void **vt = 0;
    if (vt_build_symbol(classname, abi_name, sizeof(abi_name))) {
        // typeinfo name is the _ZTV symbol without its prefix, e.g.
        // N5outer5InnerE; the old scan only matched global names.
        vt = scan_vftable_from_zts(&ctx, abi_name + 4);
        if (vt)
            return vt;
    }
    return scan_vftable_from_zts(&ctx, classname);
}

GPWNAPI void **get_vftable_ptr(const char *libname, const char *classname) {
    char sym[4096];

    if (!libname || !*libname || !classname || !*classname)
        return 0;

    if (!vt_build_symbol(classname, sym, sizeof(sym)))
        return 0;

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

typedef struct {
    proc_map *v;
    unsigned int n;
} vt_mapset;

static int vt_prot(const vt_mapset *m, uintptr_t addr) {
    for (unsigned int i = 0; i < m->n; i++) {
        if (addr >= m->v[i].start && addr < m->v[i].end)
            return m->v[i].prot;
    }
    return -1;
}

static int vt_code(const vt_mapset *m, uintptr_t addr) {
    if (!addr)
        return 0;
    int prot = vt_prot(m, addr);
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

static int vt_readable(const vt_mapset *m, uintptr_t addr, size_t len) {
    if (!addr)
        return 0;
    uintptr_t end = 0;
    for (unsigned int i = 0; i < m->n; i++) {
        if (addr >= m->v[i].start && addr < m->v[i].end) {
            if (!(m->v[i].prot & PROT_READ))
                return 0;
            end = m->v[i].end;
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

static int vt_is_slot(const vt_mapset *m, uintptr_t slot) {
    if (!vt_readable(m, slot, sizeof(uintptr_t)))
        return 0;
    return vt_code(m, vt_q(slot));
}

static int vt_run(const vt_mapset *m, uintptr_t slot, gpwn_vt *out,
    size_t max) {
    if (!vt_is_slot(m, slot))
        return 0;

    uintptr_t head = slot;
    size_t guard = 0;
    while (guard++ < max && head >= sizeof(uintptr_t)
        && vt_is_slot(m, head - sizeof(uintptr_t)))
        head -= sizeof(uintptr_t);

    uintptr_t tail = slot;
    guard = 0;
    while (guard++ < max && vt_is_slot(m, tail + sizeof(uintptr_t)))
        tail += sizeof(uintptr_t);

    out->head = head;
    out->slot0 = head;
    out->count = (size_t)((tail - head) / sizeof(uintptr_t)) + 1;
    out->idx = (size_t)((slot - head) / sizeof(uintptr_t));
    return 1;
}

static size_t vt_add_unique(gpwn_vt *out, size_t n, const gpwn_vt *vt)
{
    for (size_t i = 0; i < n; i++) {
        if (out[i].head == vt->head && out[i].count == vt->count)
            return n;
    }
    out[n] = *vt;
    return n + 1;
}

static size_t vt_find_in_map(const vt_mapset *maps, const proc_map *m,
    uintptr_t fn, gpwn_vt *out, size_t max, size_t n)
{
    // one read per block: a read per slot costs a syscall for every word.
    // a block never exceeds a page, so an unreadable page hides nothing else.
    uintptr_t words[4096 / sizeof(uintptr_t)];

    for (uintptr_t block = m->start; block < m->end; block += sizeof(words)) {
        if (!get_proc_mem(block, words, sizeof(words)))
            continue;
        for (size_t i = 0; i < sizeof(words) / sizeof(words[0]); i++) {
            gpwn_vt found;
            if ((uintptr_t)pac_strip((void *)words[i]) != fn)
                continue;
            if (!vt_run(maps, block + i * sizeof(uintptr_t), &found, 0x4000))
                continue;
            n = vt_add_unique(out, n, &found);
            if (n == max)
                return n;
        }
    }
    return n;
}

GPWNAPI int vt_find(uintptr_t fn, const char *lib,
    gpwn_vt *out, size_t max, size_t *nout) {
    if (nout)
        *nout = 0;
    if (!fn || !out || !max)
        return -1;
    fn = (uintptr_t)pac_strip((void *)fn);

    vt_mapset maps;
    maps.v = proc_maps_alloc(lib && *lib ? lib : NULL, &maps.n);
    if (!maps.v)
        return -1;

    size_t n = 0;
    for (unsigned int i = 0; i < maps.n && n < max; i++) {
        const proc_map *m = &maps.v[i];
        if ((m->prot & PROT_READ) && !(m->prot & PROT_EXEC))
            n = vt_find_in_map(&maps, m, fn, out, max, n);
    }

    free(maps.v);
    if (nout)
        *nout = n;
    return n ? 0 : -1;
}

enum {
    VT_CACHE_ENTRIES = 8,
    VT_CACHE_LIB_MAX = 256,
    VT_MAX_SLOTS = 512,
};

/* differs once a library was loaded or unloaded, or the maps invalidated */
typedef struct {
    unsigned long long loads;
    unsigned long long unloads;
    unsigned int maps_generation;
} vt_layout;

typedef struct {
    uintptr_t fn; // 0 marks a free entry
    char lib[VT_CACHE_LIB_MAX];
    uintptr_t slots[VT_MAX_SLOTS];
    size_t n;
} vt_cache_entry;

static pthread_mutex_t g_vt_lock = PTHREAD_MUTEX_INITIALIZER;
static vt_cache_entry g_vt_cache[VT_CACHE_ENTRIES];
static unsigned g_vt_cache_next;
static vt_layout g_vt_cache_layout;

#if !defined(__ANDROID__) || (defined(__NDK_MAJOR__) && __NDK_MAJOR__ >= 22)
#define VT_HAS_LOAD_COUNTERS 1 // older NDK headers lack dlpi_adds and dlpi_subs
#endif

static int vt_read_load_counters(struct dl_phdr_info *info, size_t size,
    void *arg) {
    vt_layout *layout = (vt_layout *)arg;
#if defined(VT_HAS_LOAD_COUNTERS)
    // older loaders pass a shorter struct without the counters
    if (size >= offsetof(struct dl_phdr_info, dlpi_subs)
            + sizeof(info->dlpi_subs)) {
        layout->loads = info->dlpi_adds;
        layout->unloads = info->dlpi_subs;
    }
#else
    (void)info;
    (void)size;
    (void)layout;
#endif
    return 1;
}

static vt_layout vt_current_layout(void) {
    vt_layout layout = { .maps_generation = proc_maps_generation() };
    dl_iterate_phdr(vt_read_load_counters, &layout);
    return layout;
}

static int vt_same_layout(const vt_layout *a, const vt_layout *b) {
    return a->loads == b->loads && a->unloads == b->unloads
        && a->maps_generation == b->maps_generation;
}

static size_t copy_slots(uintptr_t *out, size_t max, const uintptr_t *slots,
    size_t n) {
    size_t k = n < max ? n : max;
    memcpy(out, slots, k * sizeof(uintptr_t));
    return k;
}

static size_t vt_cache_get(const vt_layout *layout, uintptr_t fn,
    const char *lib, uintptr_t *out, size_t max) {
    size_t n = 0;
    pthread_mutex_lock(&g_vt_lock);
    if (!vt_same_layout(&g_vt_cache_layout, layout)) {
        for (unsigned i = 0; i < VT_CACHE_ENTRIES; i++)
            g_vt_cache[i].fn = 0;
        g_vt_cache_layout = *layout;
    }
    for (unsigned i = 0; i < VT_CACHE_ENTRIES && !n; i++) {
        const vt_cache_entry *e = &g_vt_cache[i];
        if (e->fn == fn && strcmp(e->lib, lib) == 0)
            n = copy_slots(out, max, e->slots, e->n);
    }
    pthread_mutex_unlock(&g_vt_lock);
    return n;
}

static void vt_cache_put(const vt_layout *layout, uintptr_t fn,
    const char *lib, const uintptr_t *slots, size_t n) {
    size_t lib_size = strlen(lib) + 1;
    if (lib_size > VT_CACHE_LIB_MAX)
        return;
    pthread_mutex_lock(&g_vt_lock);
    if (vt_same_layout(&g_vt_cache_layout, layout)) {
        vt_cache_entry *e = &g_vt_cache[g_vt_cache_next++ % VT_CACHE_ENTRIES];
        e->fn = fn;
        e->n = n;
        memcpy(e->lib, lib, lib_size);
        memcpy(e->slots, slots, n * sizeof(uintptr_t));
    }
    pthread_mutex_unlock(&g_vt_lock);
}

GPWNAPI size_t vt_slots(uintptr_t fn, const char *lib,
    uintptr_t *out, size_t max) {
    if (!fn || !out || !max)
        return 0;
    fn = (uintptr_t)pac_strip((void *)fn);
    if (!lib)
        lib = "";

    vt_layout layout = vt_current_layout();
    size_t cached = vt_cache_get(&layout, fn, lib, out, max);
    if (cached)
        return cached;

    gpwn_vt tabs[8];
    size_t nt = 0;
    if (vt_find(fn, lib, tabs, 8, &nt) != 0)
        return 0;
    // is_code would answer from maps cached before a library was reloaded
    vt_mapset maps;
    maps.v = proc_maps_alloc(*lib ? lib : NULL, &maps.n);
    if (!maps.v)
        return 0;

    uintptr_t buf[VT_MAX_SLOTS];
    size_t n = 0;
    for (size_t t = 0; t < nt; t++) {
        for (size_t k = 0; k < tabs[t].count && n < VT_MAX_SLOTS; k++) {
            uintptr_t v = vt_q(tabs[t].head + k * sizeof(uintptr_t));
            int prot = vt_prot(&maps, v);
            if (prot < 0 || !(prot & PROT_EXEC))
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

    free(maps.v);

    vt_cache_put(&layout, fn, lib, buf, n);
    return copy_slots(out, max, buf, n);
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
