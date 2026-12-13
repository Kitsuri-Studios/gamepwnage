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
    uint8_t code[32];
    size_t need;
    int64_t rel;

    if (!AddresstoHook || !hookFunAddr || len < 5)
        return 0;
    if (len > sizeof(code))
        len = sizeof(code);
    {
        size_t off = 0;
        while (off < len) {
            size_t l = x86_insn_len((const uint8_t *)AddresstoHook + off,
                len - off,
#if defined(__x86_64__) || defined(__amd64__)
                1
#else
                0
#endif
            );
            if (!l || l > len - off)
                return 0;
            off += l;
        }
    }
    memset(code, 0x90, len);
    rel = (int64_t)(uintptr_t)hookFunAddr
        - ((int64_t)(uintptr_t)AddresstoHook + 5);
#if defined(__x86_64__) || defined(__amd64__)
    if (rel < INT32_MIN || rel > INT32_MAX) {
        need = x86_emit_abs_jump(code, (uintptr_t)hookFunAddr);
        if (!need || need > len)
            return 0;
    } else
#endif
    {
        code[0] = 0xe9;
        int32_t delta = (int32_t)rel;
        memcpy(code + 1, &delta, sizeof(delta));
        need = 5;
    }
    if (!write_mem(AddresstoHook, code, len))
        return 0;
    return (uintptr_t)AddresstoHook + len;
}
