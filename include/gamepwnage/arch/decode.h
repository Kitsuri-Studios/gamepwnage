/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#pragma once

#include "../platform.h"

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    GPWN_ISA_HOST = 0,
    GPWN_ISA_AARCH64,
    GPWN_ISA_ARM,    /* a32 */
    GPWN_ISA_THUMB,  /* thumb */
    GPWN_ISA_X86,
    GPWN_ISA_X64
} gpwn_isa;

static inline int64_t sx64(int64_t v, int bits) {
    int64_t m = (int64_t)1 << (bits - 1);
    return (v ^ m) - m;
}

static inline uint32_t bits32(uint32_t v, int lo, int hi) {
    return (v >> lo) & ((1u << (hi - lo + 1)) - 1u);
}

GPWNAPI gpwn_isa isa_host(void);

#ifdef __cplusplus
}
#endif
