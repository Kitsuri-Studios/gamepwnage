/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#pragma once

#include "arch/decode.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    GPWN_X86_PROL_NONE = 0,
    GPWN_X86_PROL_ENDBR64,   /* f3 0f 1e fa */
    GPWN_X86_PROL_ENDBR32,   /* f3 0f 1e fb */
    GPWN_X86_PROL_CLASSIC,   /* 55 48 89 e5 / 55 89 e5 */
    GPWN_X86_PROL_PUSH_RBP,  /* 55 */
    GPWN_X86_PROL_SUB_RSP    /* 48 83 ec / 48 81 ec */
} gpwn_x86_prol;

GPWNAPI gpwn_x86_prol x86_prol_kind(const uint8_t *p, size_t avail, int is_64);
GPWNAPI size_t x86_prol_len(gpwn_x86_prol k, int is_64);

#ifdef __cplusplus
}
#endif
