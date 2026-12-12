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
#include <errno.h>
#include <sys/mman.h>

#include "nop.h"
#include "proc.h"
#include "mem.h"
#include "platform.h"

GPWNAPI bool patch_nop(void *Address, size_t len)
{
    // a nop from the wrong isa is a real insn and will run
#if defined(__x86_64__) || defined(__amd64__) || defined(__i386__) || defined(__i686__) || defined(__x86__)
    static const unsigned char nopBytes[] = {0x90};
    static const size_t nopBytes_len = 1;
#elif defined(__aarch64__)
    static const unsigned char nopBytes[] = {0x1f, 0x20, 0x03, 0xd5};
    static const size_t nopBytes_len = 4;
#elif defined(__arm__)
    // the thumb bit is not part of the address. patching it writes one byte early.
    int is_thumb = GPWN_IS_THUMB_ADDR(Address);
    Address = GPWN_STRIP_THUMB(Address);
    static const unsigned char nop_a32[] = {0x00, 0x00, 0xa0, 0xe1};
    static const unsigned char nop_t16[] = {0x00, 0xbf};
    const unsigned char *nopBytes = is_thumb ? nop_t16 : nop_a32;
    const size_t nopBytes_len = is_thumb ? 2 : 4;
#else
#  error "Unsupported architecture."
#endif

    if ((len % nopBytes_len) != 0) {
        GPWN_LOG("[!] PatchNop: Invalid nop length at %p (need multiple of %zu)\n",
            Address, nopBytes_len);
        return false;
    }

    // mprotect rejects a range that is not page aligned
    size_t page_size = sysconf(_SC_PAGESIZE);
    uintptr_t addr = (uintptr_t)Address;
    uintptr_t aligned_addr = addr & ~(page_size - 1);
    size_t aligned_size = ((addr + len + page_size - 1) & ~(page_size - 1)) - aligned_addr;
    int old_protection = get_prot(aligned_addr);
    if (old_protection == -1) {
        GPWN_LOG("[X] PatchNop: no prot at %p\n", Address);
        return false;
    }

    if (mprotect((void *)aligned_addr, aligned_size, PROT_READ | PROT_WRITE | PROT_EXEC) == -1) {
        GPWN_LOG("[X] PatchNop: Error changing memory protection: %s\n", strerror(errno));
        return false;
    }

    // length was rejected unless it is a whole number of nops
    unsigned char *p = (unsigned char *)Address;
    for (size_t n = 0; n < (len / nopBytes_len); n++) {
        for (size_t j = 0; j < nopBytes_len; j++)
            p[j] = nopBytes[j];
        p += nopBytes_len;
    }
    clear_cache(Address, (uint8_t *)Address + len);

    // leaving the page writable keeps the patch open to later corruption
    if (mprotect((void *)aligned_addr, aligned_size, old_protection) == -1) {
        GPWN_LOG("[X] PatchNop: Error restoring memory protection: %s\n", strerror(errno));
        return false;
    }
    return true;
}
