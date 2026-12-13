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

static int page_run(int *prot, size_t n, size_t i, int mask, int want)
{
    size_t j = i + 1;
    int base = prot[i] & ~mask;

    while (j < n && (prot[j] & ~mask) == base && (prot[j] & mask) != want)
        j++;
    return (int)j;
}

static long page_size_cached(void)
{
    static long page;
    if (!page)
        page = sysconf(_SC_PAGESIZE);
    return page;
}

GPWNAPI bool write_mem(void *dest, void *src, size_t len)
{
    if (!dest || !src || !len)
        return false;
    long page = page_size_cached();
    if (page <= 0)
        return false;
    uintptr_t addr = (uintptr_t)dest;
    uintptr_t end = addr + len;
    if (end < addr)
        return false;
    uintptr_t first = addr & ~((uintptr_t)page - 1);
    uintptr_t last = (end - 1) & ~((uintptr_t)page - 1);
    size_t count = (size_t)((last - first) / (uintptr_t)page) + 1;
    int local[16];
    int *prot = count <= 16 ? local : malloc(count * sizeof(int));
    bool ok = true;

    if (!prot)
        return false;
    for (size_t i = 0; i < count; i++) {
        prot[i] = get_prot(first + i * (uintptr_t)page);
        if (prot[i] < 0) {
            ok = false;
            goto out;
        }
    }
    for (size_t i = 0; i < count;) {
        if (prot[i] & PROT_WRITE) {
            i++;
            continue;
        }
        int j = page_run(prot, count, i, PROT_WRITE, PROT_WRITE);
        if (mprotect((void *)(first + i * (uintptr_t)page),
                (size_t)(j - (int)i) * (uintptr_t)page,
                prot[i] | PROT_WRITE) != 0) {
            ok = false;
            goto restore;
        }
        i = (size_t)j;
    }
    memcpy(dest, src, len);
    for (size_t i = 0; i < count; i++) {
        if (prot[i] & PROT_EXEC) {
            clear_cache(dest, (uint8_t *)dest + len);
            break;
        }
    }
restore:
    for (size_t i = 0; i < count;) {
        if (prot[i] & PROT_WRITE) {
            i++;
            continue;
        }
        int j = page_run(prot, count, i, PROT_WRITE, PROT_WRITE);
        if (mprotect((void *)(first + i * (uintptr_t)page),
                (size_t)(j - (int)i) * (uintptr_t)page, prot[i]) != 0) {
            GPWN_LOG("write_mem() warning at %p: restore failed\n",
                (void *)addr);
            ok = false;
        }
        i = (size_t)j;
    }
out:
    if (prot != local)
        free(prot);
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
    if (!dest || !src || !len)
        return false;
    long page = page_size_cached();
    if (page <= 0)
        return false;
    uintptr_t addr = (uintptr_t)src;
    uintptr_t end = addr + len;
    if (end < addr)
        return false;
    uintptr_t first = addr & ~((uintptr_t)page - 1);
    uintptr_t last = (end - 1) & ~((uintptr_t)page - 1);
    size_t count = (size_t)((last - first) / (uintptr_t)page) + 1;
    int local[16];
    int *prot = count <= 16 ? local : malloc(count * sizeof(int));
    bool ok = true;

    if (!prot)
        return false;
    for (size_t i = 0; i < count; i++) {
        prot[i] = get_prot(first + i * (uintptr_t)page);
        if (prot[i] < 0) {
            ok = false;
            goto out;
        }
    }
    for (size_t i = 0; i < count;) {
        if (prot[i] & PROT_READ) {
            i++;
            continue;
        }
        int j = page_run(prot, count, i, PROT_READ, PROT_READ);
        if (mprotect((void *)(first + i * (uintptr_t)page),
                (size_t)(j - (int)i) * (uintptr_t)page,
                prot[i] | PROT_READ) != 0) {
            ok = false;
            goto restore;
        }
        i = (size_t)j;
    }
    memcpy(dest, src, len);
restore:
    for (size_t i = 0; i < count;) {
        if (prot[i] & PROT_READ) {
            i++;
            continue;
        }
        int j = page_run(prot, count, i, PROT_READ, PROT_READ);
        if (mprotect((void *)(first + i * (uintptr_t)page),
                (size_t)(j - (int)i) * (uintptr_t)page, prot[i]) != 0) {
            GPWN_LOG("read_mem() warning at %p: restore failed\n",
                (void *)addr);
            ok = false;
        }
        i = (size_t)j;
    }
out:
    if (prot != local)
        free(prot);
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
