/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#include "platform.h"

#include <stdio.h>
#include <unistd.h>
#include <stdint.h>
#include <errno.h>
#include <sys/mman.h>
#include <string.h>

#include "hook86.h"
#include "proc.h"
#include "mem.h"

GPWNAPI uintptr_t hook_x86(void *AddresstoHook, void *hookFunAddr, size_t len)
{
    if (len < 5)
    {
        // relative JMP E9 needs at least 5 bytes
        GPWN_LOG("hook_x86() error: not enough memory to place a hook\n");
        return 0;
    }

    // align to page boundaries before changing memory protection
    size_t page_size = sysconf(_SC_PAGESIZE);

    uintptr_t addr = (uintptr_t)AddresstoHook;
    uintptr_t aligned_addr = addr & ~(page_size - 1);
    size_t aligned_size = ((addr + len + page_size - 1) & ~(page_size - 1)) - aligned_addr;
    int old_protection = get_prot(aligned_addr);
    if (old_protection == -1) {
        GPWN_LOG("hook_x86() error: no prot at %p\n", AddresstoHook);
        return 0;
    }
    if (mprotect((void *) aligned_addr, aligned_size, PROT_READ | PROT_WRITE | PROT_EXEC) == -1)
    {
        GPWN_LOG("hook_x86() error: error changing memory protection: %s\n", strerror(errno));
        return 0;
    }

    // fill with NOPs then write relative JMP E9 over the start
    memset(AddresstoHook, 0x90, len);

    uint32_t RelativeAddress = ((uintptr_t)hookFunAddr - ((uintptr_t)AddresstoHook + 5));

    *(unsigned char *)AddresstoHook = 0xE9;
    memcpy((void *)((uintptr_t)AddresstoHook + 1), &RelativeAddress, 4);
    clear_cache(AddresstoHook, (uint8_t *)AddresstoHook + len);

    // put original protection back after the patch
    if (mprotect((void *) aligned_addr, aligned_size, old_protection) == -1)
    {
        GPWN_LOG("hook_x86() warning: error changing memory protection: %s\n", strerror(errno));

    }
    return (uintptr_t)AddresstoHook + len;
}
