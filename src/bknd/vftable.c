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

static int vt_maps_load(const char *lib, vt_mapset *m)
{
    m->v = 0;
    m->n = 0;
    const char *want = (lib && *lib) ? lib : 0;
    unsigned int n = get_proc_map_count(want);
    if (!n)
        return 0;
    proc_map *v = calloc(n, sizeof(*v));
    if (!v)
        return 0;
    n = get_proc_map(want, v, n);
    if (!n) {
        free(v);
        return 0;
    }
    m->v = v;
    m->n = n;
    return 1;
}

static void vt_maps_free(vt_mapset *m)
{
    free(m->v);
    m->v = 0;
    m->n = 0;
}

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

GPWNAPI int vt_find(uintptr_t fn, const char *lib,
    gpwn_vt *out, size_t max, size_t *nout) {
    if (nout)
        *nout = 0;
    if (!fn || !out || !max)
        return -1;
    fn = (uintptr_t)pac_strip((void *)fn);

    vt_mapset maps;
    if (!vt_maps_load(lib, &maps))
        return -1;

    size_t n = 0;
    for (unsigned int i = 0; i < maps.n; i++) {
        proc_map *m = &maps.v[i];
        if (m->prot & PROT_EXEC)
            continue;
        if (!(m->prot & PROT_READ))
            continue;

        for (uintptr_t a = (m->start + 7u) & ~(uintptr_t)7u;
             a + sizeof(uintptr_t) <= m->end; a += sizeof(uintptr_t)) {
            if (vt_q(a) != fn)
                continue;
            gpwn_vt one;
            if (!vt_run(&maps, a, &one, 0x4000))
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
    vt_maps_free(&maps);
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
