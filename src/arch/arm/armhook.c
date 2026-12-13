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
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/stat.h>

#include "proc.h"
#include "mem.h"
#include "armhook.h"
#include "platform.h"

#if defined(__arm__)

static int arm_make_writable(uintptr_t addr, size_t len, uintptr_t *aligned_out,
    size_t *aligned_size_out, int *old_prot_out)
{
    // align the range and make it writable when needed
    size_t page_size = sysconf(_SC_PAGESIZE);
    uintptr_t aligned_addr = addr & ~(page_size - 1);
    size_t aligned_size = ((addr + len + page_size - 1) & ~(page_size - 1)) - aligned_addr;
    int old_protection = get_prot(aligned_addr);
    if (old_protection == -1)
        return -1;
    if (!(old_protection & PROT_WRITE)) {

        if (mprotect((void *)aligned_addr, aligned_size,
                PROT_READ | PROT_WRITE | PROT_EXEC) == -1)
            return -1;
    }
    *aligned_out = aligned_addr;
    *aligned_size_out = aligned_size;
    *old_prot_out = old_protection;
    return 0;
}

static void arm_restore_prot(uintptr_t aligned, size_t aligned_size, int old_prot)
{
    if (!(old_prot & PROT_WRITE)) {
        if (mprotect((void *)aligned, aligned_size, old_prot) == -1) {
            GPWN_LOG("armhook warning: can't restore memory protection\n");
        }
    }
}

GPWNAPI uintptr_t arm32_detour(uintptr_t addr, uintptr_t branchaddr, size_t len)
{
    const uint32_t nopBytes = 0xe1a00000;

    // A32 absolute detour LDR PC [PC,#-4]
    const uint32_t ldr_pc = 0xe51ff004;

    if (len % 4 != 0 || len < 8) {
        GPWN_LOG("arm32_detour() failed: invalid length specified.\n");
        return 0;
    }
    uintptr_t aligned_addr;
    size_t aligned_size;
    int old_protection;
    if (arm_make_writable(addr, len, &aligned_addr, &aligned_size, &old_protection) != 0) {
        GPWN_LOG("arm32_detour() failed: can't change memory protection, at address: %p\n",
            (void *)addr);
        return 0;
    }
    // write absolute branch and NOP leftover stolen bytes
    ((uint32_t *)addr)[0] = ldr_pc;
    ((uint32_t *)addr)[1] = (uint32_t)branchaddr;
    if (len > 8) {
        for (size_t i = 2; i < (len / 4); i++)
            ((uint32_t *)addr)[i] = nopBytes;
    }
    clear_cache((void *)addr, (void *)(addr + len));
    arm_restore_prot(aligned_addr, aligned_size, old_protection);
    return addr + len;
}

GPWNAPI uintptr_t thumb_detour(uintptr_t addr, uintptr_t branchaddr, size_t len)
{
    // Thumb may need 2 extra bytes when site is halfword misaligned
    addr &= ~(uintptr_t)GPWN_THUMB_BIT;
    int misaligned = (int)(addr & 2u);
    size_t need = misaligned ? 10 : 8;
    if (len < need) {
        GPWN_LOG("thumb_detour() failed: need at least %zu bytes\n", need);
        return 0;
    }

    uintptr_t aligned_addr;
    size_t aligned_size;
    int old_protection;
    if (arm_make_writable(addr, len, &aligned_addr, &aligned_size, &old_protection) != 0) {
        GPWN_LOG("thumb_detour() failed: can't change memory protection\n");
        return 0;
    }

    uint8_t *p = (uint8_t *)addr;
    size_t off = 0;
    if (misaligned) {

        p[0] = 0x00;
        p[1] = 0xbf;
        off = 2;
    }

    p[off + 0] = 0xdf;
    p[off + 1] = 0xf8;
    p[off + 2] = 0x00;
    p[off + 3] = 0xf0;
    uint32_t tgt = (uint32_t)branchaddr;
    memcpy(p + off + 4, &tgt, 4);


    for (size_t i = off + 8; i + 1 < len; i += 2) {
        p[i] = 0x00;
        p[i + 1] = 0xbf;
    }

    clear_cache((void *)addr, (void *)(addr + len));
    arm_restore_prot(aligned_addr, aligned_size, old_protection);
    return (uintptr_t)GPWN_SET_THUMB((void *)(addr + need));
}

#endif
