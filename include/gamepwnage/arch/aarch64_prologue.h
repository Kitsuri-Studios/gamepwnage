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
    GPWN_A64_PROL_NONE = 0,
    GPWN_A64_PROL_PAC,       /* pacia{z,sp} / pacib{z,sp} */
    GPWN_A64_PROL_BTI,       /* bti */
    GPWN_A64_PROL_STP_FP_LR, /* stp x29,x30,[sp,#-n]! */
    GPWN_A64_PROL_STP_PAIR,  /* stp x{19..28},[sp,#-n]! */
    GPWN_A64_PROL_STR_LR,    /* str x30,[sp,#-n]! */
    GPWN_A64_PROL_SUB_STP    /* sub sp + stp x29,x30,[sp,#imm] */
} gpwn_a64_prol;

GPWNAPI gpwn_a64_prol a64_prol_kind(const uint32_t *words, size_t nwords);
GPWNAPI int a64_is_prol(uint32_t word);

#ifdef __cplusplus
}
#endif
