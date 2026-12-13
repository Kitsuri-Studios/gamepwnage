/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#include "platform.h"
#include "arch/aarch64_prologue.h"

/* stp x29,x30,[sp,#-n]! */
#define STP_FP_LR_PRE_MASK  0xFFC07FFFu
#define STP_FP_LR_PRE_VAL   0xA9807BFDu
/* stp xt1,xt2,[xn,#-n]! */
#define STP_PRE_MASK        0xFFC00000u
#define STP_PRE_VAL         0xA9800000u
#define STP_IMM7_NEG        0x00200000u
/* stp x29,x30,[sp,#imm] */
#define STP_FP_LR_OFF_MASK  0xFFC07FFFu
#define STP_FP_LR_OFF_VAL   0xA9007BFDu
/* sub sp,sp,#imm12 */
#define SUB_SP_MASK         0xFFC003FFu
#define SUB_SP_VAL          0xD10003FFu
/* str xt,[xn,#-n]! */
#define STR_PRE_MASK        0xFFE00C00u
#define STR_PRE_VAL         0xF8000C00u
#define STR_IMM9_NEG        0x00100000u
/* stp dn,dm,[sp,#-n]! */
#define STP_SIMD64_PRE_MASK 0xFFC00000u
#define STP_SIMD64_PRE_VAL  0x6D800000u
/* str dn,[sp,#-n]! */
#define STR_SIMD_PRE_MASK   0xFFE00C00u
#define STR_SIMD64_PRE_VAL  0xFC000C00u
#define STR_SIMD_IMM9_NEG   0x00100000u

#define FRAME_WIN 10

/* paciaz paciasp pacibz pacibsp */
static int a64_is_pac(uint32_t w) {
    return w == 0xD503231Fu || w == 0xD503233Fu
        || w == 0xD503235Fu || w == 0xD503237Fu;
}
/* bti / bti c / bti j / bti jc */
static int a64_is_bti(uint32_t w) {
    return w == 0xD503241Fu || w == 0xD503245Fu
        || w == 0xD503249Fu || w == 0xD50324DFu;
}

GPWNAPI int a64_is_prol(uint32_t word) {
    if (a64_is_pac(word) || a64_is_bti(word))
        return 1;
    if ((word & STP_FP_LR_PRE_MASK) == STP_FP_LR_PRE_VAL)
        return 1;
    unsigned rn = (word >> 5) & 0x1fu;
    unsigned rt = word & 0x1fu;
    unsigned rt2 = (word >> 10) & 0x1fu;
    if ((word & STP_PRE_MASK) == STP_PRE_VAL && rn == 31
        && (word & STP_IMM7_NEG)
        && rt >= 19 && rt <= 28 && rt2 >= 19 && rt2 <= 28)
        return 1;
    if ((word & STR_PRE_MASK) == STR_PRE_VAL && rn == 31
        && (word & STR_IMM9_NEG) && rt == 30)
        return 1;
    /* stp dn,dm,[sp,#-n]! */
    if ((word & STP_SIMD64_PRE_MASK) == STP_SIMD64_PRE_VAL && rn == 31
        && (word & STP_IMM7_NEG))
        return 1;
    return 0;
}

GPWNAPI gpwn_a64_prol a64_prol_kind(const uint32_t *words, size_t nwords) {
    if (!words || !nwords)
        return GPWN_A64_PROL_NONE;
    uint32_t w0 = words[0];
    if (a64_is_pac(w0))
        return GPWN_A64_PROL_PAC;
    if (a64_is_bti(w0))
        return GPWN_A64_PROL_BTI;
    if ((w0 & STP_FP_LR_PRE_MASK) == STP_FP_LR_PRE_VAL)
        return GPWN_A64_PROL_STP_FP_LR;
    unsigned rn = (w0 >> 5) & 0x1fu;
    unsigned rt = w0 & 0x1fu;
    unsigned rt2 = (w0 >> 10) & 0x1fu;
    if ((w0 & STP_PRE_MASK) == STP_PRE_VAL && rn == 31
        && (w0 & STP_IMM7_NEG)
        && rt >= 19 && rt <= 28 && rt2 >= 19 && rt2 <= 28)
        return GPWN_A64_PROL_STP_PAIR;
    if ((w0 & STR_PRE_MASK) == STR_PRE_VAL && rn == 31
        && (w0 & STR_IMM9_NEG) && rt == 30)
        return GPWN_A64_PROL_STR_LR;
    /* stp dn,dm,[sp,#-n]! */
    if ((w0 & STP_SIMD64_PRE_MASK) == STP_SIMD64_PRE_VAL && rn == 31
        && (w0 & STP_IMM7_NEG))
        return GPWN_A64_PROL_STP_PAIR;
    /* str dn,[sp,#-n]! then stp x29,x30 */
    if ((w0 & STR_SIMD_PRE_MASK) == STR_SIMD64_PRE_VAL && rn == 31
        && (w0 & STR_SIMD_IMM9_NEG)) {
        size_t lim = nwords < 1 + FRAME_WIN ? nwords : 1 + FRAME_WIN;
        for (size_t i = 1; i < lim; i++) {
            uint32_t w = words[i];
            if ((w & STP_FP_LR_PRE_MASK) == STP_FP_LR_PRE_VAL)
                return GPWN_A64_PROL_SUB_STP;
            if ((w & STP_FP_LR_OFF_MASK) == STP_FP_LR_OFF_VAL)
                return GPWN_A64_PROL_SUB_STP;
        }
    }
    /* sub sp,#imm then stp x29,x30,[sp,#imm] */
    if ((w0 & SUB_SP_MASK) == SUB_SP_VAL) {
        size_t lim = nwords < 1 + FRAME_WIN ? nwords : 1 + FRAME_WIN;
        for (size_t i = 1; i < lim; i++) {
            if ((words[i] & STP_FP_LR_OFF_MASK) == STP_FP_LR_OFF_VAL)
                return GPWN_A64_PROL_SUB_STP;
        }
    }
    return GPWN_A64_PROL_NONE;
}
