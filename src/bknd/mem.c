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
#include <errno.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/stat.h>

#include <stdatomic.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>

#include "mem.h"
#include "proc.h"

GPWNAPI void clear_cache(void *start, void *end)
{
    // data writes do not invalidate the insn cache. the cpu can still run the old bytes.
    if (!start || !end || (uintptr_t)end <= (uintptr_t)start)
        return;
#if defined(__GNUC__) || defined(__clang__)
    __builtin___clear_cache((char *)start, (char *)end);
#else
    (void)start;
    (void)end;
#endif
}

static long page_size_cached(void)
{
    static atomic_long cached;
    long page = atomic_load_explicit(&cached, memory_order_relaxed);
    if (!page) {
        page = sysconf(_SC_PAGESIZE);
        atomic_store_explicit(&cached, page, memory_order_relaxed);
    }
    return page;
}

enum { LOCAL_PAGES = 16 };

typedef struct {
    uintptr_t first;
    size_t page_size;
    size_t count;
    int all_prot; // bits every page has
    int any_prot; // bits at least one page has
    int *prot;
    int local[LOCAL_PAGES];
} page_span;

static void span_free(page_span *s)
{
    if (s->prot != s->local)
        free(s->prot);
}

/* original protection of every page in [addr, addr + len) */
static bool span_load(page_span *s, uintptr_t addr, size_t len)
{
    long page = page_size_cached();
    if (page <= 0 || addr + len < addr)
        return false;
    s->page_size = (size_t)page;
    s->first = addr & ~(s->page_size - 1);
    s->count = (addr + len - 1 - s->first) / s->page_size + 1;
    s->prot = s->count <= LOCAL_PAGES ? s->local
        : malloc(s->count * sizeof(int));
    if (!s->prot)
        return false;
    s->all_prot = PROT_READ | PROT_WRITE | PROT_EXEC;
    s->any_prot = 0;
    for (size_t i = 0; i < s->count; i++) {
        s->prot[i] = get_prot(s->first + i * s->page_size);
        if (s->prot[i] < 0) {
            span_free(s);
            return false;
        }
        s->all_prot &= s->prot[i];
        s->any_prot |= s->prot[i];
    }
    return true;
}

/* mprotect the pages that lack need, one call per run of equal protection */
static bool span_protect(const page_span *s, int need, int extra)
{
    bool ok = true;
    size_t end;
    for (size_t i = 0; i < s->count; i = end) {
        end = i + 1;
        if (s->prot[i] & need)
            continue;
        while (end < s->count && s->prot[end] == s->prot[i])
            end++;
        if (mprotect((void *)(s->first + i * s->page_size),
                (end - i) * s->page_size, s->prot[i] | extra) != 0)
            ok = false;
    }
    return ok;
}

static bool span_copy(const page_span *s, int need, void *dest,
    const void *src, size_t len)
{
    if (s->all_prot & need) {
        memcpy(dest, src, len);
        return true;
    }
    bool ok = span_protect(s, need, need);
    if (ok)
        memcpy(dest, src, len);
    if (!span_protect(s, need, 0)) {
        GPWN_LOG("restoring page protection failed at %p\n",
            (void *)s->first);
        ok = false;
    }
    return ok;
}

GPWNAPI bool write_mem(void *dest, void *src, size_t len)
{
    page_span span;
    if (!dest || !src || !len || !span_load(&span, (uintptr_t)dest, len))
        return false;
    bool ok = span_copy(&span, PROT_WRITE, dest, src, len);
    if (span.any_prot & PROT_EXEC)
        clear_cache(dest, (uint8_t *)dest + len);
    span_free(&span);
    return ok;
}

GPWNAPI bool write_mem_expect(void *dest, void *src, size_t len, const void *expect)
{
    if (!dest || !src || !len || !expect)
        return false;
    uint8_t stack_buf[64];
    uint8_t *got = stack_buf;
    uint8_t *heap = 0;

    if (len > sizeof(stack_buf)) {
        heap = (uint8_t *)malloc(len);
        if (!heap)
            return false;
        got = heap;
    }
    bool ok = false;
    if (read_mem(got, dest, len) && memcmp(got, expect, len) == 0)
        ok = write_mem(dest, src, len);
    free(heap);
    return ok;
}

GPWNAPI bool read_mem(void *dest, void *src, size_t len)
{
    page_span span;
    if (!dest || !src || !len || !span_load(&span, (uintptr_t)src, len))
        return false;
    bool ok = span_copy(&span, PROT_READ, dest, src, len);
    span_free(&span);
    return ok;
}

GPWNAPI uintptr_t get_addr(uintptr_t Baseaddr, uintptr_t offsets[], int TotalOffset)
{
    // each step is a load then an add, null in the chain means the pointer is dead.
    if (!Baseaddr || !offsets || TotalOffset <= 0)
        return 0;

    int i = 0;
    uintptr_t Address = Baseaddr;

    do {
        Address = *((uintptr_t *)Address);
        if (!Address)
            return 0;
        Address += offsets[i];
        i++;
    } while (i < TotalOffset);

    return Address;
}

static void *mmap_slot(uintptr_t slot, size_t size, int prot,
    int *noreplace_ok)
{
#if defined(MAP_FIXED_NOREPLACE)
    void *p = mmap((void *)slot, size, prot,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (p != MAP_FAILED) {
        *noreplace_ok = 1;
        return p;
    }
    *noreplace_ok = (errno == EINVAL) ? 0 : 1;
    return MAP_FAILED;
#else
    (void)slot;
    (void)size;
    (void)prot;
    *noreplace_ok = 0;
    return MAP_FAILED;
#endif
}

GPWNAPI void *mmap_near(void *hint, size_t size, int prot) {
    // Try to map a page near the hint so short branches can reach it.
    size_t page_size = (size_t)page_size_cached();
    uintptr_t aligned_addr = (uintptr_t) hint & ~(page_size - 1);
    size_t aligned_size = (size + page_size - 1) & ~(page_size - 1);

    void *tried[8];
    int ntried = 0;
    int noreplace_ok = 1;
    // noreplace fails instead of clobbering a map that appeared in the gap
    while (ntried < 8) {
        void *unmapped = find_unmapped_skip((void *)aligned_addr,
            aligned_size, tried, ntried);
        if (!unmapped)
            break;
        uintptr_t slot = (uintptr_t)unmapped & ~(page_size - 1);
        tried[ntried++] = (void *)slot;
        void *p = mmap_slot(slot, aligned_size, prot, &noreplace_ok);
        if (p != MAP_FAILED) {
            proc_maps_note((uintptr_t)p, aligned_size, prot);
            return p;
        }
        if (!noreplace_ok)
            break;

    }
    if (!noreplace_ok) {
        // older kernels have no noreplace, fixed is the only way to ask for that gap.
        void *unmapped = find_unmapped((void *)aligned_addr, aligned_size);
        if (unmapped) {
            uintptr_t nearby = (uintptr_t)unmapped & ~(page_size - 1);
            void *p = mmap((void *)nearby, aligned_size, prot,
                MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, -1, 0);
            if (p != MAP_FAILED) {
                proc_maps_note((uintptr_t)p, aligned_size, prot);
                return p;
            }
        }
    }
    void *p = mmap(NULL, aligned_size, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p != MAP_FAILED)
        proc_maps_note((uintptr_t)p, aligned_size, prot);
    return p;
}
