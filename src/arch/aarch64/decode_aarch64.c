/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#include "platform.h"
#include "arch/aarch64_decode.h"

GPWNAPI int a64_is_adr(uint32_t i) {
    return (i & 0x9f000000u) == 0x10000000u;
}
GPWNAPI int a64_is_adrp(uint32_t i) {
    return (i & 0x9f000000u) == 0x90000000u;
}
GPWNAPI int a64_is_b(uint32_t i) {
    return (i & 0xfc000000u) == 0x14000000u;
}
GPWNAPI int a64_is_bl(uint32_t i) {
    return (i & 0xfc000000u) == 0x94000000u;
}
GPWNAPI int a64_is_br(uint32_t i) {
    /* br xn */
    return (i & 0xfffffc1fu) == 0xd61f0000u;
}
GPWNAPI int a64_is_b_cond(uint32_t i) {
    return (i & 0xff000010u) == 0x54000000u;
}
GPWNAPI int a64_is_cbz(uint32_t i) {
    return (i & 0x7e000000u) == 0x34000000u;
}
GPWNAPI int a64_is_tbz(uint32_t i) {
    return (i & 0x7e000000u) == 0x36000000u;
}
GPWNAPI int a64_is_ldr_lit(uint32_t i) {
    /* ldr/ldrsw literal */
    return (i & 0x3b000000u) == 0x18000000u;
}
GPWNAPI int a64_is_add_imm(uint32_t i) {
    /* add x,x,#imm12 */
    return (i & 0xffc00000u) == 0x91000000u;
}
GPWNAPI int a64_is_ldr_uoff64(uint32_t i) {
    return (i & 0xffc00000u) == 0xf9400000u;
}
GPWNAPI int a64_is_ldr_uoff32(uint32_t i) {
    return (i & 0xffc00000u) == 0xb9400000u;
}

GPWNAPI unsigned a64_rd(uint32_t i) { return i & 0x1fu; }
GPWNAPI unsigned a64_rn(uint32_t i) { return (i >> 5) & 0x1fu; }
GPWNAPI unsigned a64_rt(uint32_t i) { return i & 0x1fu; }

GPWNAPI uintptr_t a64_adr_target(uint32_t i, uintptr_t pc) {
    int64_t imm = (int64_t)bits32(i, 29, 30)
        | ((int64_t)bits32(i, 5, 23) << 2);
    return pc + (uintptr_t)sx64(imm, 21);
}

GPWNAPI uintptr_t a64_adrp_page(uint32_t i, uintptr_t pc) {
    int64_t imm = (int64_t)bits32(i, 29, 30)
        | ((int64_t)bits32(i, 5, 23) << 2);
    imm = sx64(imm, 21) << 12;
    return (pc & ~0xfffull) + (uintptr_t)imm;
}

GPWNAPI uintptr_t a64_b_bl_target(uint32_t i, uintptr_t pc) {
    int64_t imm = sx64(i & 0x3ffffff, 26) << 2;
    return pc + (uintptr_t)imm;
}

GPWNAPI uintptr_t a64_b_cond_target(uint32_t i, uintptr_t pc) {
    int64_t imm = sx64(bits32(i, 5, 23), 19) << 2;
    return pc + (uintptr_t)imm;
}

GPWNAPI uintptr_t a64_cbz_target(uint32_t i, uintptr_t pc) {
    int64_t imm = sx64(bits32(i, 5, 23), 19) << 2;
    return pc + (uintptr_t)imm;
}

GPWNAPI uintptr_t a64_tbz_target(uint32_t i, uintptr_t pc) {
    int64_t imm = sx64(bits32(i, 5, 18), 14) << 2;
    return pc + (uintptr_t)imm;
}

GPWNAPI uintptr_t a64_ldr_lit_target(uint32_t i, uintptr_t pc) {
    int64_t imm = sx64(bits32(i, 5, 23), 19) << 2;
    return pc + (uintptr_t)imm;
}

GPWNAPI unsigned a64_add_imm12(uint32_t i) {
    return bits32(i, 10, 21);
}

GPWNAPI unsigned a64_ldr_uoff_imm12(uint32_t i) {
    return bits32(i, 10, 21);
}

GPWNAPI int a64_is_movz(uint32_t i) {
    return (i & 0x7f800000u) == 0x52800000u;
}

GPWNAPI int a64_is_movn(uint32_t i) {
    return (i & 0x7f800000u) == 0x12800000u;
}

GPWNAPI int a64_is_movk(uint32_t i) {
    return (i & 0x7f800000u) == 0x72800000u;
}

GPWNAPI int a64_is_orr_imm(uint32_t i) {
    return (i & 0x7f800000u) == 0x32000000u;
}

GPWNAPI int a64_is_add_imm_zr(uint32_t i) {
    /* mov-from-zero via add: another one-insn const path */
    return (i & 0x7f8003e0u) == 0x110003e0u;
}

GPWNAPI uint32_t a64_enc_movz(unsigned rd, unsigned imm16, unsigned hw, int is64) {
    return (is64 ? 0xd2800000u : 0x52800000u)
        | ((hw & 3u) << 21)
        | ((imm16 & 0xffffu) << 5)
        | (rd & 0x1fu);
}

GPWNAPI uint32_t a64_enc_movn(unsigned rd, unsigned imm16, unsigned hw, int is64) {
    return (is64 ? 0x92800000u : 0x12800000u)
        | ((hw & 3u) << 21)
        | ((imm16 & 0xffffu) << 5)
        | (rd & 0x1fu);
}

static int a64_clz32(uint32_t v) {
    int n = 0;
    if (!v)
        return 32;
    if (!(v & 0xffff0000u)) { n += 16; v <<= 16; }
    if (!(v & 0xff000000u)) { n += 8; v <<= 8; }
    if (!(v & 0xf0000000u)) { n += 4; v <<= 4; }
    if (!(v & 0xc0000000u)) { n += 2; v <<= 2; }
    if (!(v & 0x80000000u)) { n += 1; }
    return n;
}

static uint64_t a64_ror64(uint64_t v, unsigned rot, unsigned width) {
    rot %= width;
    if (!rot)
        return v & ((width == 64) ? ~0ull : ((1ull << width) - 1ull));
    uint64_t mask = (width == 64) ? ~0ull : ((1ull << width) - 1ull);
    v &= mask;
    return ((v >> rot) | (v << (width - rot))) & mask;
}

/* decode logical-imm encoding into the value the insn actually loads */
static int a64_bitmask_imm(unsigned sf, unsigned N, unsigned immr, unsigned imms,
    uint64_t *out) {
    unsigned len_id = (N << 6) | (~imms & 0x3fu);
    int len = 31 - a64_clz32(len_id);
    unsigned levels;
    unsigned s;
    unsigned r;
    unsigned esize;
    uint64_t welem;
    uint64_t elem;
    uint64_t rep = 0;
    unsigned reg_size = sf ? 64u : 32u;
    unsigned i;

    if (len < 1)
        return 0;
    levels = (1u << (unsigned)len) - 1u;
    if ((imms & ~levels) == levels)
        return 0;
    s = imms & levels;
    r = immr & levels;
    esize = 1u << (unsigned)len;
    if (esize > reg_size)
        return 0;
    welem = (s == 63) ? ~0ull : ((1ull << (s + 1u)) - 1ull);
    elem = a64_ror64(welem, r, esize);
    for (i = 0; i < reg_size; i += esize)
        rep |= elem << i;
    if (!sf)
        rep &= 0xffffffffull;
    *out = rep;
    return 1;
}

static int a64_read_pool(uintptr_t tgt, int is64, uint64_t *out) {
    if (!tgt || (tgt & (is64 ? 7u : 3u)))
        return 0;
    if (is64) {
        *out = *(volatile uint64_t *)tgt;
    } else {
        *out = *(volatile uint32_t *)tgt;
    }
    return 1;
}

GPWNAPI int a64_imm_load(uint32_t i, uintptr_t pc, gpwn_imm_load *out) {
    unsigned rd;
    unsigned hw;
    unsigned imm16;
    int is64;
    uint64_t val;
    unsigned N;
    unsigned immr;
    unsigned imms;
    unsigned sh;
    unsigned imm12;
    uintptr_t lit;
    int opc;

    if (!out)
        return 0;
    out->partial = 0;
    out->len = 4;
    rd = a64_rd(i);
    is64 = (i >> 31) & 1;

    if (a64_is_movz(i)) {
        hw = bits32(i, 21, 22);
        imm16 = bits32(i, 5, 20);
        out->rd = rd;
        out->imm = (uint64_t)imm16 << (hw * 16);
        if (!is64)
            out->imm &= 0xffffffffull;
        return 1;
    }
    if (a64_is_movn(i)) {
        hw = bits32(i, 21, 22);
        imm16 = bits32(i, 5, 20);
        val = (uint64_t)imm16 << (hw * 16);
        out->rd = rd;
        out->imm = is64 ? ~val : (~val & 0xffffffffull);
        return 1;
    }
    if (a64_is_movk(i)) {
        /* mark half-update so hunters skip incomplete values */
        hw = bits32(i, 21, 22);
        imm16 = bits32(i, 5, 20);
        out->rd = rd;
        out->imm = (uint64_t)imm16 << (hw * 16);
        out->partial = 1;
        return 1;
    }
    if (a64_is_orr_imm(i) && a64_rn(i) == 31) {
        N = bits32(i, 22, 22);
        immr = bits32(i, 16, 21);
        imms = bits32(i, 10, 15);
        if (!a64_bitmask_imm((unsigned)is64, N, immr, imms, &val))
            return 0;
        out->rd = rd;
        out->imm = val;
        return 1;
    }
    if (a64_is_add_imm_zr(i)) {
        sh = bits32(i, 22, 22);
        imm12 = a64_add_imm12(i);
        out->rd = rd;
        out->imm = (uint64_t)imm12 << (sh ? 12 : 0);
        if (!is64)
            out->imm &= 0xffffffffull;
        return 1;
    }
    if (a64_is_ldr_lit(i)) {
        /* pool path: same hunt target when mov cannot encode the const */
        opc = (int)bits32(i, 30, 31);
        lit = a64_ldr_lit_target(i, pc);
        if (opc == 0) {
            if (!a64_read_pool(lit, 0, &val))
                return 0;
            out->rd = rd;
            out->imm = val & 0xffffffffull;
            return 1;
        }
        if (opc == 1) {
            if (!a64_read_pool(lit, 1, &val))
                return 0;
            out->rd = rd;
            out->imm = val;
            return 1;
        }
        if (opc == 2) {
            if (!a64_read_pool(lit, 0, &val))
                return 0;
            out->rd = rd;
            out->imm = (uint64_t)(int64_t)(int32_t)(uint32_t)val;
            return 1;
        }
    }
    return 0;
}

GPWNAPI size_t a64_enc_mov_imm(uint32_t *out, unsigned rd, uint64_t imm, int is64) {
    unsigned hw;
    unsigned max_hw = is64 ? 4u : 2u;
    uint64_t width_mask = is64 ? ~0ull : 0xffffffffull;
    uint64_t v = imm & width_mask;
    uint64_t inv;
    unsigned imm16;

    if (!out)
        return 0;
    rd &= 0x1fu;

    for (hw = 0; hw < max_hw; hw++) {
        imm16 = (unsigned)((v >> (hw * 16)) & 0xffffu);
        if (((uint64_t)imm16 << (hw * 16)) == v) {
            out[0] = a64_enc_movz(rd, imm16, hw, is64);
            return 4;
        }
    }
    inv = (~v) & width_mask;
    for (hw = 0; hw < max_hw; hw++) {
        imm16 = (unsigned)((inv >> (hw * 16)) & 0xffffu);
        if (((uint64_t)imm16 << (hw * 16)) == inv) {
            out[0] = a64_enc_movn(rd, imm16, hw, is64);
            return 4;
        }
    }
    if ((v & ~0xffffull) == 0) {
        out[0] = a64_enc_movz(rd, (unsigned)v, 0, is64);
        return 4;
    }
    return 0;
}
