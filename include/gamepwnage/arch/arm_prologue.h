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
    GPWN_ARM_PROL_NONE = 0,
    GPWN_A32_PROL_PUSH_FP_LR, /* push {fp,lr} */
    GPWN_A32_PROL_PUSH_LR,
    GPWN_T16_PROL_PUSH_LR,    /* push {lr} */
    GPWN_T32_PROL_PUSH        /* push.w */
} gpwn_arm_prol;

GPWNAPI gpwn_arm_prol a32_prol_kind(uint32_t word);
GPWNAPI gpwn_arm_prol thumb_prol_kind(const uint16_t *hw, size_t nhw);

#ifdef __cplusplus
}
#endif
