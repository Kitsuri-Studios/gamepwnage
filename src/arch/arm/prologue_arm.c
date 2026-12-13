/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#include "platform.h"
#include "arch/arm_prologue.h"

GPWNAPI gpwn_arm_prol a32_prol_kind(uint32_t word) {
    /* push {lr} / stmdb sp!, {reglist} */
    if ((word & 0xffff0000u) != 0xe92d0000u)
        return GPWN_ARM_PROL_NONE;
    if (!(word & (1u << 14)))
        return GPWN_ARM_PROL_NONE;
    /* fp r11 + lr */
    if (word & (1u << 11))
        return GPWN_A32_PROL_PUSH_FP_LR;
    return GPWN_A32_PROL_PUSH_LR;
}

GPWNAPI gpwn_arm_prol thumb_prol_kind(const uint16_t *hw, size_t nhw) {
    if (!hw || !nhw)
        return GPWN_ARM_PROL_NONE;
    uint16_t h0 = hw[0];
    /* push {lr} t16 */
    if ((h0 & 0xff00) == 0xb500)
        return GPWN_T16_PROL_PUSH_LR;
    if ((h0 & 0xfe00) == 0xb400 && (h0 & 0x0100))
        return GPWN_T16_PROL_PUSH_LR;
    /* push.w {lr} t32 */
    if (nhw >= 2 && h0 == 0xe92d) {
        uint16_t h1 = hw[1];
        if (h1 & (1u << 14))
            return GPWN_T32_PROL_PUSH;
    }
    return GPWN_ARM_PROL_NONE;
}
