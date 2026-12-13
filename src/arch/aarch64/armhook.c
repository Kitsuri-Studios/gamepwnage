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

#if defined(__aarch64__)
GPWNAPI uintptr_t arm64_detour(uintptr_t addr, uintptr_t branchaddr, size_t len)
{
    const uint32_t nopBytes = 0xd503201f;

    // absolute detour ADR LDR X17 BR X17 with target after the shell
    const uint32_t shHookCode[3] = { 0x10000071, 0xf9400231, 0xd61f0220 };

    if (len % 4 != 0 || len < 20) {
        GPWN_LOG("arm64_detour() failed: invalid length specified.\n");
        return 0;
    }
    // align to page boundaries before changing memory protection
    size_t page_size = sysconf(_SC_PAGESIZE);
    uintptr_t aligned_addr = addr & ~(page_size - 1);
    size_t aligned_size = ((addr + len + page_size - 1) & ~(page_size - 1)) - aligned_addr;
    int old_protection = get_prot(aligned_addr);
    if (old_protection == -1) {
        GPWN_LOG("arm64_detour() failed: can't retrive memory protection, at address: %p\n",
            (void *)aligned_addr);
        return 0;
    }

    // make the page writable before overwriting the insns
    if (!(old_protection & PROT_WRITE)) {
        if (mprotect((void *)aligned_addr, aligned_size,
                PROT_READ | PROT_WRITE | PROT_EXEC) == -1) {
            GPWN_LOG("arm64_detour() failed: can't change memory protection, at address: %p\n",
                (void *)aligned_addr);
            return 0;
        }
    }
    // copy ADR LDR BR shell and store absolute branch target after it
    for (size_t i = 0; i < sizeof(shHookCode) / 4; i++)
        ((uint32_t *)addr)[i] = shHookCode[i];
    *(uint64_t *)(addr + sizeof(shHookCode)) = branchaddr;
    // fill leftover stolen bytes with NOP
    if (len > 20) {
        for (size_t i = (sizeof(shHookCode) / 4) + 2; i < (len / 4); i++)
            ((uint32_t *)addr)[i] = nopBytes;
    }
    clear_cache((void *)addr, (void *)(addr + len));
    // restore original protection after the patch
    if (!(old_protection & PROT_WRITE)) {
        if (mprotect((void *)aligned_addr, aligned_size, old_protection) == -1) {
            GPWN_LOG("arm64_detour() warning: can't restore memory protection, at address: %p\n",
                (void *)aligned_addr);
        }
    }
    return addr + len;
}
#endif
