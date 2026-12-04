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

#include "vftable.h"
#include "dynlib.h"
#include "mem.h"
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

static int gpwn_vft_iterate_cb(struct dl_phdr_info *info, size_t size, void *arg) {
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

    // Collect readable load segments from the matched library.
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

static uintptr_t gpwn_find_zts(gpwn_libscan_ctx *ctx, const char *classname) {
    // Search read only segments for the mangled type string.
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

static uintptr_t gpwn_find_ptr_ref(gpwn_libscan_ctx *ctx, uintptr_t target) {
    // Find a pointer sized reference to the given address in the library.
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

static void **gpwn_scan_vftable_from_zts(gpwn_libscan_ctx *ctx, const char *zts_name) {
    // Follow typeinfo pointers from the type string to the vtable start.
    uintptr_t zts = gpwn_find_zts(ctx, zts_name);
    if (!zts)
        return 0;

    uintptr_t zts_ref = gpwn_find_ptr_ref(ctx, zts);
    if (!zts_ref)
        return 0;

    uintptr_t zti = zts_ref - sizeof(uintptr_t);

    uintptr_t zti_ref = gpwn_find_ptr_ref(ctx, zti);
    if (!zti_ref)
        return 0;

    return (void **)(zti_ref + sizeof(uintptr_t));
}

static void **gpwn_scan_vftable(const char *libname, const char *classname) {
    char abi_name[4096];
    gpwn_libscan_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.libname = libname;

    if (!dl_iterate_phdr(gpwn_vft_iterate_cb, &ctx) || !ctx.found)
        return 0;

    void **vt = gpwn_scan_vftable_from_zts(&ctx, classname);
    if (vt)
        return vt;

    int written = snprintf(abi_name, sizeof(abi_name), "%zu%s", strlen(classname), classname);
    if (written < 0 || (size_t)written >= sizeof(abi_name))
        return 0;

    return gpwn_scan_vftable_from_zts(&ctx, abi_name);
}

GPWNAPI void **get_vftable_ptr(const char *libname, const char *classname) {
    char sym[4096];
    size_t class_len;

    if (!libname || !*libname || !classname || !*classname)
        return 0;

    class_len = strnlen(classname, 4096);
    if (class_len >= 4096 - 7)
        return 0;

    // Prefer the exported vtable symbol when the library still has it.
    snprintf(sym, sizeof(sym), "_ZTV%zu%s", class_len, classname);

    void *vtable_addr = gpwn_dlsym(libname, sym);
    if (vtable_addr)
        return (void **)((uintptr_t)vtable_addr + 2 * sizeof(void *));

    // Otherwise recover the vtable by scanning typeinfo references.
    return gpwn_scan_vftable(libname, classname);
}

GPWNAPI void *hook_vft(void **vftable, size_t idx, void *newfunc) {
    void *old_func;

    if (!vftable || !newfunc)
        return 0;

    // Replace one virtual method slot and return the previous function.
    newfunc = gpwn_pac_strip(newfunc);
    old_func = gpwn_pac_strip(vftable[idx]);

    if (!write_mem((void *)&vftable[idx], (void *)&newfunc, sizeof(void *)))
        return 0;

    return old_func;
}
