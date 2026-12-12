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
    for (;;) {
        if (off >= max_len)
            return 0;
        uint8_t b = p[off];
        if (b == 0x66 || b == 0x67 || b == 0xf0 || b == 0xf2 || b == 0xf3
            || b == 0x2e || b == 0x3e || b == 0x26 || b == 0x36
            || b == 0x64 || b == 0x65) {
            off++;
            continue;
        }
        break;
    }
    if (is_64 && off < max_len && (p[off] & 0xf0) == 0x40)
        off++;

    if (off >= max_len)
        return 0;
    uint8_t op = p[off++];
    out->opcode = op;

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
    if (op == 0xeb) {
        if (off >= max_len)
            return 0;
        out->rel32 = (int8_t)p[off++];
        out->has_rel32 = 1;
        out->is_jmp = 1;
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

    if (op >= 0x70 && op <= 0x7f) {
        if (off >= max_len)
            return 0;
        out->rel32 = (int8_t)p[off++];
        out->has_rel32 = 1;
        out->is_jcc = 1;
        out->len = off;
        return 1;
    }

    /* 80/82/83 imm8, 81 imm32. missing this made `sub rsp` eat the next call */
    int imm_grp = (op == 0x80 || op == 0x81 || op == 0x82 || op == 0x83);
    if (imm_grp || op == 0xff || op == 0x8d || op == 0x8b || op == 0x89
        || op == 0x03 || op == 0x3b
        || (op <= 0x3f && (op & 7) < 6)) {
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
        if (imm_grp) {
            size_t ilen = (op == 0x81) ? 4 : 1;
            if (off + ilen > max_len)
                return 0;
            off += ilen;
        }
        out->len = off;
        return 1;
    }

    out->len = off;
    return off > 0;
}
