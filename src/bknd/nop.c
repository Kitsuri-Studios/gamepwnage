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
#if defined(__x86_64__) || defined(__amd64__) || defined(__i386__) || defined(__i686__) || defined(__x86__)
    static const unsigned char nopBytes[] = {0x90};
    static const size_t nopBytes_len = 1;
#elif defined(__aarch64__)
    static const unsigned char nopBytes[] = {0x1f, 0x20, 0x03, 0xd5};
    static const size_t nopBytes_len = 4;
#elif defined(__arm__)
    int is_thumb = GPWN_IS_THUMB_ADDR(Address);
    Address = GPWN_STRIP_THUMB(Address);
    static const unsigned char nop_a32[] = {0x00, 0x00, 0xa0, 0xe1};
    static const unsigned char nop_t16[] = {0x00, 0xbf};
    const unsigned char *nopBytes = is_thumb ? nop_t16 : nop_a32;
    const size_t nopBytes_len = is_thumb ? 2 : 4;
#else
#  error "Unsupported architecture."
#endif
    uint8_t local[64];
    uint8_t *buf;
    bool ok;

    if (!Address || !len || (len % nopBytes_len) != 0)
        return false;
    buf = len <= sizeof(local) ? local : malloc(len);
    if (!buf)
        return false;
    for (size_t i = 0; i < len; i++)
        buf[i] = nopBytes[i % nopBytes_len];
    ok = write_mem(Address, buf, len);
    if (buf != local)
        free(buf);
    return ok;
}
