/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#include "platform.h"

#include <string.h>

#include "arch/x86_decode.h"

GPWNAPI uintptr_t x86_rel_target(uintptr_t pc, size_t insn_len, int32_t rel) {
    return pc + insn_len + (uintptr_t)(int64_t)rel;
}

GPWNAPI uintptr_t x86_rip_target(uintptr_t pc, size_t insn_len, int32_t disp) {
    return pc + insn_len + (uintptr_t)(int64_t)disp;
}

static int x86_read_modrm(const uint8_t *p, size_t max, int is_64,
    size_t *io_off, int *out_rip, int32_t *out_disp, unsigned *out_reg) {
    if (*io_off >= max)
        return 0;
    uint8_t modrm = p[*io_off];
    (*io_off)++;
    unsigned mod = modrm >> 6;
    unsigned reg = (modrm >> 3) & 7;
    unsigned rm = modrm & 7;
    if (out_reg)
        *out_reg = reg;
    *out_rip = 0;
    *out_disp = 0;

    if (mod != 3 && rm == 4) {
        if (*io_off >= max)
            return 0;
        uint8_t sib = p[*io_off];
        (*io_off)++;
        unsigned base = sib & 7;
        if (base == 5 && mod == 0) {
            if (*io_off + 4 > max)
                return 0;
            memcpy(out_disp, p + *io_off, 4);
            *io_off += 4;
        }
    }

    if (mod == 0 && rm == 5) {
        if (*io_off + 4 > max)
            return 0;
        memcpy(out_disp, p + *io_off, 4);
        *io_off += 4;
        if (is_64)
            *out_rip = 1;
        return 1;
    }
    if (mod == 1) {
        if (*io_off >= max)
            return 0;
        *out_disp = (int8_t)p[*io_off];
        (*io_off)++;
    } else if (mod == 2) {
        if (*io_off + 4 > max)
            return 0;
        memcpy(out_disp, p + *io_off, 4);
        *io_off += 4;
    }
    return 1;
}

GPWNAPI int x86_decode(const uint8_t *p, size_t max_len, int is_64,
    gpwn_x86_insn *out) {
    if (!p || !out || max_len == 0)
        return 0;
    memset(out, 0, sizeof(*out));
    out->is_64 = is_64;

    size_t off = 0;
    int opsize = 0;
    int addrsize = 0;
    int rex_w = 0;
    for (;;) {
        if (off >= max_len)
            return 0;
        uint8_t b = p[off];
        if (is_64 && (b & 0xf0) == 0x40) {
            rex_w = (b & 0x08) != 0;
            off++;
            continue;
        }
        if (b == 0x66 || b == 0x67 || b == 0xf0 || b == 0xf2 || b == 0xf3
            || b == 0x2e || b == 0x3e || b == 0x26 || b == 0x36
            || b == 0x64 || b == 0x65) {
            if (b == 0x66)
                opsize = 1;
            else if (b == 0x67)
                addrsize = 1;
            off++;
            continue;
        }
        break;
    }

    if (off >= max_len)
        return 0;
    uint8_t op = p[off++];
    out->opcode = op;

    size_t imm = 0;

    if (is_64 && (op == 0xc5 || op == 0xc4 || op == 0x62)) {
        size_t pfx = op == 0xc5 ? 2 : (op == 0xc4 ? 3 : 4);
        int map = 1;

        if (off + (pfx - 1) + 1 > max_len)
            return 0;
        if (op == 0xc4) {
            map = p[off] & 0x1f;
            off += 2;
        } else if (op == 0x62) {
            map = p[off] & 0x03;
            off += 3;
        } else {
            off += 1;
        }
        uint8_t vop = p[off++];
        if (map == 1 && vop == 0x77) {
            out->opcode = vop;
            out->len = off;
            return 1;
        }
        int rip = 0;
        int32_t disp = 0;
        unsigned reg = 0;
        if (!x86_read_modrm(p, max_len, is_64, &off, &rip, &disp, &reg))
            return 0;
        out->opcode = vop;
        out->is_rip_rel = rip;
        out->rip_disp = disp;
        if (map == 3)
            imm = 1;
        else if (map == 1 && (vop == 0x70 || vop == 0x71 || vop == 0x72
            || vop == 0x73 || vop == 0xc2 || vop == 0xc4 || vop == 0xc5
            || vop == 0xc6))
            imm = 1;
        if (off + imm > max_len)
            return 0;
        off += imm;
        out->len = off;
        return 1;
    }

    if (op == 0xe8 || op == 0xe9) {
        if (off + 4 > max_len)
            return 0;
        memcpy(&out->rel32, p + off, 4);
        off += 4;
        out->has_rel32 = 1;
        out->is_call = (op == 0xe8);
        out->is_jmp = (op == 0xe9);
        out->len = off;
        return 1;
    }
    if (op == 0xeb || (op >= 0x70 && op <= 0x7f)
        || (op >= 0xe0 && op <= 0xe3)) {
        if (off >= max_len)
            return 0;
        out->rel32 = (int8_t)p[off++];
        out->has_rel32 = 1;
        out->is_jmp = (op == 0xeb || op >= 0xe0);
        out->is_jcc = (op >= 0x70 && op <= 0x7f);
        out->len = off;
        return 1;
    }
    if (op == 0x0f) {
        if (off >= max_len)
            return 0;
        uint8_t op2 = p[off++];
        out->opcode = op2;
        if (op2 >= 0x80 && op2 <= 0x8f) {
            if (off + 4 > max_len)
                return 0;
            memcpy(&out->rel32, p + off, 4);
            off += 4;
            out->has_rel32 = 1;
            out->is_jcc = 1;
            out->len = off;
            return 1;
        }
        if (op2 == 0x05 || op2 == 0x06 || op2 == 0x07 || op2 == 0x08
            || op2 == 0x09 || op2 == 0x0b || op2 == 0x0e || op2 == 0x30
            || op2 == 0x31 || op2 == 0x32 || op2 == 0x33 || op2 == 0x34
            || op2 == 0x35 || op2 == 0x37 || op2 == 0x77 || op2 == 0xa2
            || op2 == 0xaa) {
            out->len = off;
            return 1;
        }
        if (op2 == 0x38 || op2 == 0x3a) {
            if (off >= max_len)
                return 0;
            off++;
            int rip = 0;
            int32_t disp = 0;
            unsigned reg = 0;
            if (!x86_read_modrm(p, max_len, is_64, &off, &rip, &disp, &reg))
                return 0;
            if (op2 == 0x3a) {
                if (off >= max_len)
                    return 0;
                off++;
            }
            out->is_rip_rel = rip;
            out->rip_disp = disp;
            out->len = off;
            return 1;
        }
        int rip = 0;
        int32_t disp = 0;
        unsigned reg = 0;
        if (!x86_read_modrm(p, max_len, is_64, &off, &rip, &disp, &reg))
            return 0;
        out->is_rip_rel = rip;
        out->rip_disp = disp;
        out->len = off;
        return 1;
    }

    if (op >= 0xb0 && op <= 0xb7)
        imm = 1;
    else if (op >= 0xb8 && op <= 0xbf)
        imm = rex_w ? 8 : (opsize ? 2 : 4);
    else if (op == 0x68)
        imm = opsize ? 2 : 4;
    else if (op == 0x6a)
        imm = 1;
    else if (op == 0xc2 || op == 0xca)
        imm = 2;
    else if (op == 0xc8)
        imm = 3;
    else if (op == 0xcd || op == 0xd4 || op == 0xd5)
        imm = 1;
    else if (op >= 0xe4 && op <= 0xe7)
        imm = 1;
    else if (op == 0xa8)
        imm = 1;
    else if (op == 0xa9)
        imm = opsize ? 2 : 4;
    else if (op == 0x9a)
        imm = is_64 ? 0 : 6;
    else if (op >= 0xa0 && op <= 0xa3)
        imm = is_64 ? (addrsize ? 4 : 8) : (addrsize ? 2 : 4);
    else if ((op & 7) == 4 && op <= 0x3d)
        imm = 1;
    else if ((op & 7) == 5 && op <= 0x3d)
        imm = opsize ? 2 : 4;

    if (imm) {
        if (off + imm > max_len)
            return 0;
        off += imm;
        out->len = off;
        return 1;
    }

    int modrm = (op <= 0x3b && (op & 7) < 4)
        || (op >= 0x62 && op <= 0x63)
        || (op >= 0x80 && op <= 0x83)
        || (op >= 0x84 && op <= 0x8f)
        || (op >= 0xc0 && op <= 0xc1)
        || (op >= 0xc4 && op <= 0xc7)
        || (op >= 0xd0 && op <= 0xd3)
        || op == 0x69 || op == 0x6b
        || op == 0xf6 || op == 0xf7 || op == 0xfe || op == 0xff
        || (op >= 0xd8 && op <= 0xdf);
    if (modrm) {
        int rip = 0;
        int32_t disp = 0;
        unsigned reg = 0;
        if (!x86_read_modrm(p, max_len, is_64, &off, &rip, &disp, &reg))
            return 0;
        out->is_rip_rel = rip;
        out->rip_disp = disp;
        if (op == 0xff) {
            out->is_indirect = 1;
            if (reg == 2)
                out->is_call = 1;
            else if (reg == 4 || reg == 5)
                out->is_jmp = 1;
        }
        size_t extra = 0;
        if (op == 0x80 || op == 0x82 || op == 0x83 || op == 0xc0
            || op == 0xc1 || op == 0x6b || op == 0xc6)
            extra = 1;
        else if (op == 0x81 || op == 0xc7 || op == 0x69)
            extra = opsize ? 2 : 4;
        else if (op == 0xf6 && (reg == 0 || reg == 1))
            extra = 1;
        else if (op == 0xf7 && (reg == 0 || reg == 1))
            extra = opsize ? 2 : 4;
        if (off + extra > max_len)
            return 0;
        off += extra;
        out->len = off;
        return 1;
    }

    out->len = off;
    return off > 0;
}

static uint64_t x86_read_imm(const uint8_t *p, size_t n) {
    uint64_t v = 0;
    size_t i;
    for (i = 0; i < n; i++)
        v |= (uint64_t)p[i] << (8u * (unsigned)i);
    return v;
}

GPWNAPI int x86_imm_load(const uint8_t *p, size_t max_len, int is_64,
    gpwn_imm_load *out) {
    size_t off = 0;
    int rex_w = 0;
    int rex_b = 0;
    int opsize = 0; /* 1 = 16-bit */
    uint8_t op;
    unsigned rd;
    size_t imm_n;

    if (!p || !out || max_len == 0)
        return 0;
    out->partial = 0;

    while (off < max_len) {
        uint8_t b = p[off];
        if (b == 0x66) {
            opsize = 1;
            off++;
            continue;
        }
        if (b == 0x67 || b == 0xf2 || b == 0xf3) {
            off++;
            continue;
        }
        if (is_64 && (b & 0xf0) == 0x40) {
            rex_w = (b >> 3) & 1;
            rex_b = b & 1;
            off++;
            continue;
        }
        break;
    }
    if (off >= max_len)
        return 0;
    op = p[off++];

    /* mov r8, ib */
    if (op >= 0xb0 && op <= 0xb7) {
        if (off + 1 > max_len)
            return 0;
        rd = (op - 0xb0) | (rex_b << 3);
        out->rd = rd;
        out->imm = p[off];
        out->len = off + 1;
        return 1;
    }
    /* mov r16/32/64, iz */
    if (op >= 0xb8 && op <= 0xbf) {
        rd = (op - 0xb8) | (rex_b << 3);
        if (rex_w)
            imm_n = 8;
        else if (opsize)
            imm_n = 2;
        else
            imm_n = 4;
        if (off + imm_n > max_len)
            return 0;
        out->rd = rd;
        out->imm = x86_read_imm(p + off, imm_n);
        if (!rex_w && !opsize)
            out->imm &= 0xffffffffull;
        else if (opsize)
            out->imm &= 0xffffull;
        out->len = off + imm_n;
        return 1;
    }
    /* mov r/m, imm c7 /0 with mod=11 */
    if (op == 0xc7) {
        uint8_t modrm;
        unsigned mod;
        unsigned reg;
        unsigned rm;
        if (off >= max_len)
            return 0;
        modrm = p[off++];
        mod = modrm >> 6;
        reg = (modrm >> 3) & 7;
        rm = modrm & 7;
        if (reg != 0 || mod != 3)
            return 0;
        rd = rm | (rex_b << 3);
        imm_n = opsize ? 2 : 4;
        if (off + imm_n > max_len)
            return 0;
        out->rd = rd;
        out->imm = x86_read_imm(p + off, imm_n);
        if (rex_w)
            out->imm = (uint64_t)(int64_t)(int32_t)(uint32_t)out->imm;
        else if (opsize)
            out->imm &= 0xffffull;
        else
            out->imm &= 0xffffffffull;
        out->len = off + imm_n;
        return 1;
    }
    return 0;
}

GPWNAPI size_t x86_enc_mov_imm(uint8_t *out, size_t max, int is_64,
    unsigned rd, uint64_t imm) {
    size_t n = 0;
    unsigned low = rd & 7u;
    size_t i;

    if (!out)
        return 0;
    /* b8+rd: common for small materialize sites we hunt */
    if (is_64 && imm > 0xffffffffull) {
        if (max < 10)
            return 0;
        out[n++] = (uint8_t)(0x48 | ((rd >= 8) ? 1u : 0u));
        out[n++] = (uint8_t)(0xb8 + low);
        for (i = 0; i < 8; i++)
            out[n++] = (uint8_t)(imm >> (8u * (unsigned)i));
        return n;
    }
    if (rd >= 8) {
        if (max < 6)
            return 0;
        out[n++] = 0x41;
        out[n++] = (uint8_t)(0xb8 + low);
        for (i = 0; i < 4; i++)
            out[n++] = (uint8_t)(imm >> (8u * (unsigned)i));
        return n;
    }
    if (max < 5)
        return 0;
    out[n++] = (uint8_t)(0xb8 + low);
    for (i = 0; i < 4; i++)
        out[n++] = (uint8_t)(imm >> (8u * (unsigned)i));
    return n;
}
