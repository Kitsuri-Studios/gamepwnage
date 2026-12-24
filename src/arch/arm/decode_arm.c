/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#include "platform.h"
#include "arch/arm_decode.h"

GPWNAPI int a32_is_b_bl(uint32_t i) {
    return (i & 0x0e000000u) == 0x0a000000u
        && (i & 0xfe000000u) != 0xfa000000u;
}
GPWNAPI int a32_is_bl(uint32_t i) {
    return a32_is_b_bl(i) && ((i & 0x01000000u) != 0);
}
GPWNAPI int a32_is_blx_imm(uint32_t i) {
    return (i & 0xfe000000u) == 0xfa000000u;
}
GPWNAPI int a32_is_ldr_lit(uint32_t i) {
    /* ldr rt,[pc,#imm] */
    return (i & 0x0e5f0000u) == 0x041f0000u;
}
GPWNAPI int a32_is_adr(uint32_t i) {
    /* add/sub rd,pc,#imm */
    unsigned op = (i >> 21) & 0xfu;
    if ((i & 0x0f000000u) != 0x02000000u)
        return 0;
    if (((i >> 16) & 0xfu) != 0xfu)
        return 0;
    return op == 0x4 || op == 0x2;
}

GPWNAPI uintptr_t a32_b_bl_target(uint32_t i, uintptr_t pc) {
    int64_t imm = sx64((i & 0x00ffffffu) << 2, 26);
    return (pc + 8) + (uintptr_t)imm;
}

GPWNAPI uintptr_t a32_blx_imm_target(uint32_t i, uintptr_t pc) {
    int64_t imm = sx64((i & 0x00ffffffu) << 2, 26);
    imm += (int64_t)(((i >> 24) & 1u) << 1); /* H */
    return ((pc + 8) + (uintptr_t)imm) | 1u;
}

GPWNAPI uintptr_t a32_ldr_lit_target(uint32_t i, uintptr_t pc) {
    unsigned imm12 = i & 0xfffu;
    int u = (i >> 23) & 1;
    uintptr_t base = pc + 8;
    return u ? base + imm12 : base - imm12;
}

GPWNAPI uintptr_t a32_adr_target(uint32_t i, uintptr_t pc) {
    unsigned imm8 = i & 0xffu;
    unsigned rot = ((i >> 8) & 0xfu) * 2;
    uint32_t imm = (imm8 >> rot) | (imm8 << ((32 - rot) & 31));
    unsigned op = (i >> 21) & 0xfu;
    uintptr_t base = (pc + 8) & ~3u;
    return op == 0x2 ? base - imm : base + imm;
}

GPWNAPI int thumb_is32(uint16_t hw1) {
    return ((hw1 & 0xe000) == 0xe000) && ((hw1 & 0x1800) != 0);
}
GPWNAPI size_t thumb_len(uint16_t hw1) {
    return thumb_is32(hw1) ? 4 : 2;
}

GPWNAPI int t16_is_adr(uint16_t i) {
    return (i & 0xf800) == 0xa000;
}
GPWNAPI int t16_is_ldr_lit(uint16_t i) {
    return (i & 0xf800) == 0x4800;
}
GPWNAPI int t16_is_b(uint16_t i) {
    return (i & 0xf800) == 0xe000;
}
GPWNAPI int t16_is_b_cond(uint16_t i) {
    return (i & 0xf000) == 0xd000 && (i & 0x0e00) != 0x0e00;
}
GPWNAPI int t16_is_cbz(uint16_t i) {
    return (i & 0xf500) == 0xb100;
}

GPWNAPI uintptr_t t16_adr_target(uint16_t i, uintptr_t pc) {
    uint32_t imm = (i & 0xff) << 2;
    return ((pc + 4) & ~3u) + imm;
}
GPWNAPI uintptr_t t16_ldr_lit_target(uint16_t i, uintptr_t pc) {
    return ((pc + 4) & ~3u) + ((i & 0xff) << 2);
}
GPWNAPI uintptr_t t16_b_target(uint16_t i, uintptr_t pc) {
    int32_t imm = (int32_t)sx64((i & 0x7ff) << 1, 12);
    return (pc + 4 + (uintptr_t)imm) | 1u;
}
GPWNAPI uintptr_t t16_b_cond_target(uint16_t i, uintptr_t pc) {
    int32_t imm = (int32_t)sx64((i & 0xff) << 1, 9);
    return (pc + 4 + (uintptr_t)imm) | 1u;
}
GPWNAPI uintptr_t t16_cbz_target(uint16_t i, uintptr_t pc) {
    int32_t imm = ((i >> 3) & 0x1f) << 1;
    if (i & 0x0200)
        imm |= 0x40;
    return (pc + 4 + (uintptr_t)imm) | 1u;
}

GPWNAPI int t32_is_bl(uint16_t hw1, uint16_t hw2) {
    return (hw1 & 0xf800) == 0xf000 && (hw2 & 0xc000) == 0xc000;
}
GPWNAPI int t32_is_b(uint16_t hw1, uint16_t hw2) {
    return (hw1 & 0xf800) == 0xf000 && (hw2 & 0xd000) == 0x9000;
}
GPWNAPI int t32_is_adr(uint16_t hw1, uint16_t hw2) {
    if ((hw1 & 0xfa10) != 0xf200 || (hw2 & 0x8000) != 0)
        return 0;
    int o1 = (hw1 >> 7) & 1;
    int o2 = (hw1 >> 5) & 1;
    unsigned rn = hw1 & 0xf;
    if (rn != 0xf)
        return 0;
    return (o1 == 0 && o2 == 0) || (o1 == 1 && o2 == 1);
}
GPWNAPI int t32_is_ldr_lit(uint16_t hw1, uint16_t hw2) {
    (void)hw2;
    unsigned m = hw1 & 0xff7f;
    return m == 0xf85f || m == 0xf83f || m == 0xf81f
        || m == 0xf95f || m == 0xf93f || m == 0xf91f;
}

static uintptr_t t32_branch_imm(uint16_t hw1, uint16_t hw2, uintptr_t pc) {
    unsigned s = (hw1 >> 10) & 1;
    unsigned j1 = (hw2 >> 13) & 1;
    unsigned j2 = (hw2 >> 11) & 1;
    unsigned imm10 = hw1 & 0x3ff;
    unsigned imm11 = hw2 & 0x7ff;
    /* I1 = NOT(J1 EOR S), I2 = NOT(J2 EOR S). the not is one bit, not the whole word. */
    unsigned i1 = (~(j1 ^ s)) & 1u;
    unsigned i2 = (~(j2 ^ s)) & 1u;
    int32_t imm32 = (int32_t)sx64(
        (s << 24) | (i1 << 23) | (i2 << 22)
        | (imm10 << 12) | (imm11 << 1), 25);
    return pc + 4 + (uintptr_t)imm32;
}

GPWNAPI uintptr_t t32_bl_target(uint16_t hw1, uint16_t hw2, uintptr_t pc) {
    uintptr_t dst = t32_branch_imm(hw1, hw2, pc);
    int is_blx = ((hw2 & 0x1000) == 0);
    if (is_blx)
        dst &= ~3u;
    else
        dst |= 1u;
    return dst;
}

GPWNAPI uintptr_t t32_b_target(uint16_t hw1, uint16_t hw2, uintptr_t pc) {
    return t32_branch_imm(hw1, hw2, pc) | 1u;
}

GPWNAPI uintptr_t t32_adr_target(uint16_t hw1, uint16_t hw2, uintptr_t pc) {
    int o1 = (hw1 >> 7) & 1;
    int o2 = (hw1 >> 5) & 1;
    unsigned i = (hw1 >> 10) & 1;
    unsigned imm3 = (hw2 >> 12) & 7;
    unsigned imm8 = hw2 & 0xff;
    unsigned imm = (i << 11) | (imm3 << 8) | imm8;
    uintptr_t base = (pc + 4) & ~(uintptr_t)3;
    return (o1 && o2) ? base - imm : base + imm;
}

GPWNAPI uintptr_t t32_ldr_lit_target(uint16_t hw1, uint16_t hw2, uintptr_t pc) {
    int u = (hw1 >> 7) & 1;
    int imm12 = hw2 & 0xfff;
    uintptr_t base = (pc + 4) & ~(uintptr_t)3;
    return u ? base + (unsigned)imm12 : base - (unsigned)imm12;
}

static uint32_t a32_expand_imm(unsigned imm8, unsigned rot) {
    rot = (rot & 0xfu) * 2u;
    if (!rot)
        return imm8;
    return (imm8 >> rot) | (imm8 << ((32u - rot) & 31u));
}

static int a32_read_pool(uintptr_t tgt, uint64_t *out) {
    if (!tgt || (tgt & 3u))
        return 0;
    *out = *(volatile uint32_t *)tgt;
    return 1;
}

GPWNAPI int a32_imm_load(uint32_t i, uintptr_t pc, gpwn_imm_load *out) {
    unsigned rd;
    unsigned imm8;
    unsigned rot;
    unsigned imm16;
    uint64_t pool;

    if (!out)
        return 0;
    out->partial = 0;
    out->len = 4;

    /* mov rd,#imm (rotated) */
    if ((i & 0x0fe00000u) == 0x03a00000u) {
        rd = (i >> 12) & 0xfu;
        imm8 = i & 0xffu;
        rot = (i >> 8) & 0xfu;
        out->rd = rd;
        out->imm = a32_expand_imm(imm8, rot);
        return 1;
    }
    /* movw full 16-bit without needing rotate */
    if ((i & 0x0ff00000u) == 0x03000000u) {
        rd = (i >> 12) & 0xfu;
        imm16 = ((i >> 4) & 0xf000u) | (i & 0xfffu);
        out->rd = rd;
        out->imm = imm16;
        return 1;
    }
    /* movt upper half only */
    if ((i & 0x0ff00000u) == 0x03400000u) {
        rd = (i >> 12) & 0xfu;
        imm16 = ((i >> 4) & 0xf000u) | (i & 0xfffu);
        out->rd = rd;
        out->imm = (uint64_t)imm16 << 16;
        out->partial = 1;
        return 1;
    }
    /* mvn rd,#imm */
    if ((i & 0x0fe00000u) == 0x03e00000u) {
        rd = (i >> 12) & 0xfu;
        imm8 = i & 0xffu;
        rot = (i >> 8) & 0xfu;
        out->rd = rd;
        out->imm = ~a32_expand_imm(imm8, rot);
        return 1;
    }
    if (a32_is_ldr_lit(i)) {
        rd = (i >> 12) & 0xfu;
        if (!a32_read_pool(a32_ldr_lit_target(i, pc), &pool))
            return 0;
        out->rd = rd;
        out->imm = pool & 0xffffffffull;
        return 1;
    }
    return 0;
}

GPWNAPI size_t a32_enc_mov_imm(uint32_t *out, unsigned rd, uint64_t imm) {
    unsigned v = (unsigned)imm;
    unsigned rot;
    unsigned imm8;

    if (!out)
        return 0;
    rd &= 0xfu;
    if (v <= 0xffu) {
        out[0] = 0xe3a00000u | (rd << 12) | v;
        return 4;
    }
    /* try even rotates of an imm8 */
    for (rot = 1; rot < 16; rot++) {
        unsigned shift = rot * 2u;
        imm8 = (v << shift) | (v >> (32u - shift));
        if (imm8 <= 0xffu
            && a32_expand_imm(imm8, rot) == v) {
            out[0] = 0xe3a00000u | (rd << 12) | (rot << 8) | imm8;
            return 4;
        }
    }
    if (v <= 0xffffu) {
        out[0] = 0xe3000000u | ((v & 0xf000u) << 4) | (rd << 12) | (v & 0xfffu);
        return 4;
    }
    return 0;
}

GPWNAPI int thumb_imm_load(const uint16_t *code, size_t max_bytes, uintptr_t pc,
    gpwn_imm_load *out) {
    uint16_t hw1;
    uint16_t hw2;
    unsigned rd;
    unsigned imm8;
    unsigned imm16;
    uintptr_t lit;
    uint64_t pool;

    if (!code || !out || max_bytes < 2)
        return 0;
    out->partial = 0;
    hw1 = code[0];

    /* mov rd,#imm8 */
    if ((hw1 & 0xf800u) == 0x2000u) {
        out->rd = (hw1 >> 8) & 7u;
        out->imm = hw1 & 0xffu;
        out->len = 2;
        return 1;
    }
    /* ldr rd,[pc,#imm] t16 */
    if (t16_is_ldr_lit(hw1)) {
        rd = (hw1 >> 8) & 7u;
        lit = t16_ldr_lit_target(hw1, pc);
        if (!a32_read_pool(lit, &pool))
            return 0;
        out->rd = rd;
        out->imm = pool & 0xffffffffull;
        out->len = 2;
        return 1;
    }
    if (!thumb_is32(hw1) || max_bytes < 4)
        return 0;
    hw2 = code[1];

    /* movw rd,#imm16 */
    if ((hw1 & 0xfbf0u) == 0xf240u) {
        rd = (hw2 >> 8) & 0xfu;
        imm16 = ((hw1 & 0xfu) << 12)
            | (((hw1 >> 10) & 1u) << 11)
            | (((hw2 >> 12) & 7u) << 8)
            | (hw2 & 0xffu);
        out->rd = rd;
        out->imm = imm16;
        out->len = 4;
        return 1;
    }
    /* movt rd,#imm16 */
    if ((hw1 & 0xfbf0u) == 0xf2c0u) {
        rd = (hw2 >> 8) & 0xfu;
        imm16 = ((hw1 & 0xfu) << 12)
            | (((hw1 >> 10) & 1u) << 11)
            | (((hw2 >> 12) & 7u) << 8)
            | (hw2 & 0xffu);
        out->rd = rd;
        out->imm = (uint64_t)imm16 << 16;
        out->partial = 1;
        out->len = 4;
        return 1;
    }
    /* mov.w rd,#imm plain imm8 form */
    if ((hw1 & 0xfbefu) == 0xf04fu && (hw2 & 0x8000u) == 0) {
        rd = (hw2 >> 8) & 0xfu;
        imm8 = hw2 & 0xffu;
        /* i:imm3:imm8 with simple no-rotate encoding when i=imm3=0 */
        if (((hw1 >> 10) & 1u) == 0 && ((hw2 >> 12) & 7u) == 0) {
            out->rd = rd;
            out->imm = imm8;
            out->len = 4;
            return 1;
        }
    }
    if (t32_is_ldr_lit(hw1, hw2)) {
        rd = (hw2 >> 12) & 0xfu;
        lit = t32_ldr_lit_target(hw1, hw2, pc);
        if (!a32_read_pool(lit, &pool))
            return 0;
        out->rd = rd;
        out->imm = pool & 0xffffffffull;
        out->len = 4;
        return 1;
    }
    return 0;
}

GPWNAPI size_t thumb_enc_mov_imm(uint16_t *out, size_t max_hw, unsigned rd,
    uint64_t imm) {
    unsigned v = (unsigned)imm;

    if (!out)
        return 0;
    if (rd < 8 && v <= 0xffu && max_hw >= 1) {
        out[0] = (uint16_t)(0x2000u | (rd << 8) | v);
        return 2;
    }
    if (v <= 0xffffu && max_hw >= 2) {
        /* movw */
        out[0] = (uint16_t)(0xf240u | ((v >> 12) & 0xfu)
            | (((v >> 11) & 1u) << 10));
        out[1] = (uint16_t)(((rd & 0xfu) << 8)
            | (((v >> 8) & 7u) << 12)
            | (v & 0xffu));
        return 4;
    }
    return 0;
}
