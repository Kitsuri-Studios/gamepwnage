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
    // Flush instruction cache so patched code is visible to the CPU.
    if (!start || !end || (uintptr_t)end <= (uintptr_t)start)
        return;
#if defined(__GNUC__) || defined(__clang__)
    __builtin___clear_cache((char *)start, (char *)end);
#else
    (void)start;
    (void)end;
#endif
}

GPWNAPI bool write_mem(void *dest, void *src, size_t len)
{
    // Get the system page size so we can align the destination.
    size_t page_size = sysconf(_SC_PAGESIZE);
    // Calculate the page aligned address and span that covers the write.
    uintptr_t addr = (uintptr_t)dest;
    uintptr_t aligned_addr = addr & ~(page_size - 1);
    size_t aligned_size = ((addr + len + page_size - 1)
        & ~(page_size - 1)) - aligned_addr;
    // Look up the current protection for that page range.
    int old_protection = get_prot(aligned_addr);
    if(old_protection == -1)
    {
        GPWN_LOG("write_mem() failed at address %p :"
            " couldn't retrive memory protection.\n", (void*)addr);
        return false;
    }

    // Make the page writable when it is not already.
    if(!(old_protection & PROT_WRITE)) {
        int want = (old_protection & PROT_EXEC)
            ? (PROT_READ | PROT_WRITE | PROT_EXEC)
            : (old_protection | PROT_WRITE);
        if (mprotect((void *)aligned_addr, aligned_size, want) == -1) {
            GPWN_LOG("write_mem() failed at address %p :"
                " could't set memory protection.\n", (void*)addr);
            return false;
        }
    }
    memcpy(dest, src, len);
    if (old_protection & PROT_EXEC)
        clear_cache(dest, (uint8_t *)dest + len);
    // Put the original protection back after the write.
    if(!(old_protection & PROT_WRITE)) {
        if (mprotect((void *)aligned_addr, aligned_size, old_protection) == -1) {
            GPWN_LOG("write_mem() warning at address %p :"
                " could't restore memory protection.\n", (void*)addr);
        }
    }
    return true;
}


GPWNAPI bool write_mem_expect(void *dest, void *src, size_t len, const void *expect)
{
    // Only write when the current bytes still match what we expect.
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
    // Get the system page size so we can align the source.
    size_t page_size = sysconf(_SC_PAGESIZE);
    // Calculate the page aligned address and span that covers the read.
    uintptr_t addr = (uintptr_t)src;
    uintptr_t aligned_addr = addr & ~(page_size - 1);
    size_t aligned_size = ((addr + len + page_size - 1) & ~(page_size - 1)) - aligned_addr;
    // Look up the current protection for that page range.
    int old_protection = get_prot(aligned_addr);
    if(old_protection == -1)
    {
        GPWN_LOG("read_mem() failed at address %p :"
            " couldn't retrive memory protection.\n", (void*)addr);
        return false;
    }
    // Make sure the page is readable before copying from it.
    if (mprotect((void *)aligned_addr, aligned_size,
            old_protection | PROT_READ) == -1) {
        GPWN_LOG("read_mem() failed at address %p :"
            " could't set memory protection.\n", (void*)addr);
        return false;
    }
    memcpy(dest, src, len);
    // Restore the original protection when we had to change it.
    if((old_protection & PROT_READ) != PROT_READ) {
        if (mprotect((void *)aligned_addr, aligned_size, old_protection) == -1) {
            GPWN_LOG("read_mem() warning at address %p :"
                " could't restore memory protection.\n", (void*)addr);
        }
    }
    return true;
}
GPWNAPI uintptr_t get_addr(uintptr_t Baseaddr, uintptr_t offsets[], int TotalOffset)
{
    // Walk a pointer chain by applying each offset in order.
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

static void *gpwn_mmap_slot(uintptr_t slot, size_t size, int prot,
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
    size_t page_size = sysconf(_SC_PAGESIZE);
    uintptr_t aligned_addr = (uintptr_t) hint & ~(page_size - 1);
    size_t aligned_size = (((uintptr_t)hint + size + page_size - 1) &
        ~(page_size - 1)) - aligned_addr;

    void *tried[8];
    int ntried = 0;
    int noreplace_ok = 1;
    // Prefer fixed noreplace mapping into free gaps we already found.
    while (ntried < 8) {
        void *unmapped = find_unmapped_skip((void *)aligned_addr,
            aligned_size, tried, ntried);
        if (!unmapped)
            break;
        uintptr_t slot = (uintptr_t)unmapped & ~(page_size - 1);
        tried[ntried++] = (void *)slot;
        void *p = gpwn_mmap_slot(slot, aligned_size, prot, &noreplace_ok);
        if (p != MAP_FAILED)
            return p;
        if (!noreplace_ok)
            break;

    }
    if (!noreplace_ok) {
        // Fall back to MAP_FIXED when noreplace is not supported here.
        void *unmapped = find_unmapped((void *)aligned_addr, aligned_size);
        if (unmapped) {
            uintptr_t nearby = (uintptr_t)unmapped & ~(page_size - 1);
            void *p = mmap((void *)nearby, aligned_size, prot,
                MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, -1, 0);
            if (p != MAP_FAILED)
                return p;
        }
    }
    // Last resort is a normal anonymous mapping anywhere the kernel picks.
    return mmap(NULL, aligned_size, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
}
