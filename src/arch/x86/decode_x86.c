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
#include "insn_layout.h"

GPWNAPI uintptr_t x86_rel_target(uintptr_t pc, size_t insn_len, int32_t rel) {
    return pc + insn_len + (uintptr_t)(int64_t)rel;
}

GPWNAPI uintptr_t x86_rip_target(uintptr_t pc, size_t insn_len, int32_t disp) {
    return pc + insn_len + (uintptr_t)(int64_t)disp;
}

enum operand_kind {
    NO_OPERAND = '.',
    MODRM = 'M',
    MODRM_IMM8 = 'B',
    MODRM_IMMZ = 'Z',
    MODRM_REGISTER = 'R', // mod is ignored, there is never a displacement
    GROUP_F6 = 'G',       // an immediate for /0 and /1 only
    GROUP_F7 = 'H',
    IMM8 = 'b',
    IMM16 = 'w',
    IMMZ = 'z',
    IMM_ENTER = 'e',
    IMM_MOV = 'v',
    REL32 = 'j',
    MEM_OFFSET = 'o',
    FAR_POINTER = 'p',
};

// one row per high nibble, Intel SDM volume 2 appendix A
static const char primary_operands[] =
    "MMMMbz..MMMMbz.."
    "MMMMbz..MMMMbz.."
    "MMMMbz..MMMMbz.."
    "MMMMbz..MMMMbz.."
    "................"
    "................"
    "..MM....zZbB...."
    "bbbbbbbbbbbbbbbb"
    "BZBBMMMMMMMMMMMM"
    "..........p....."
    "oooo....bz......"
    "bbbbbbbbvvvvvvvv"
    "BBw.MMBZe.w..b.."
    "MMMMbb..MMMMMMMM"
    "bbbbbbbbjjpb...."
    "......GH......MM";

static const char map_0f_operands[] =
    "MMMM.........M.B"
    "MMMMMMMMMMMMMMMM"
    "RRRRMMMMMMMMMMMM"
    "................"
    "MMMMMMMMMMMMMMMM"
    "MMMMMMMMMMMMMMMM"
    "MMMMMMMMMMMMMMMM"
    "BBBBMMM.MMMMMMMM"
    "jjjjjjjjjjjjjjjj"
    "MMMMMMMMMMMMMMMM"
    "...MBMMM...MBMMM"
    "MMMMMMMMMMBMMMMM"
    "MMBMBBBM........"
    "MMMMMMMMMMMMMMMM"
    "MMMMMMMMMMMMMMMM"
    "MMMMMMMMMMMMMMMM";

typedef struct {
    bool is_64;
    bool has_66;
    bool has_67;
    bool rex_w;
} x86_mode;

static bool is_legacy_prefix(uint8_t b) {
    return b == 0x66 || b == 0x67 || b == 0xf0 || b == 0xf2 || b == 0xf3
        || b == 0x2e || b == 0x3e || b == 0x26 || b == 0x36
        || b == 0x64 || b == 0x65;
}

static char operand_kind(const x86_layout *insn) {
    switch (insn->map) {
    case X86_MAP_PRIMARY:
        return primary_operands[insn->opcode];
    case X86_MAP_0F: {
        char kind = map_0f_operands[insn->opcode];
        int is_vzeroupper = insn->opcode == 0x77;
        if (!insn->is_vex || kind == MODRM_IMM8 || is_vzeroupper)
            return kind;
        return MODRM;
    }
    case X86_MAP_0F3A:
        return MODRM_IMM8;
    default:
        return MODRM;
    }
}

static size_t imm_size(char kind, const x86_mode *mode, uint8_t modrm) {
    size_t immz = mode->has_66 && !mode->rex_w ? 2 : 4;
    int is_test = ((modrm >> 3) & 7) <= 1;

    switch (kind) {
    case IMM8:
    case MODRM_IMM8:
        return 1;
    case IMM16:
        return 2;
    case IMM_ENTER:
        return 3;
    case IMMZ:
    case MODRM_IMMZ:
        return immz;
    case IMM_MOV:
        return mode->rex_w ? 8 : immz;
    case REL32:
        return mode->has_66 && !mode->is_64 ? 2 : 4;
    case GROUP_F6:
        return is_test ? 1 : 0;
    case GROUP_F7:
        return is_test ? immz : 0;
    case MEM_OFFSET:
        return (mode->is_64 ? 8u : 4u) >> mode->has_67;
    case FAR_POINTER:
        return mode->is_64 ? 0 : (mode->has_66 ? 4 : 6);
    default:
        return 0;
    }
}

static size_t disp_size(const x86_mode *mode, uint8_t modrm, uint8_t sib) {
    unsigned mod = modrm >> 6;
    unsigned rm = modrm & 7;
    int is_16bit = mode->has_67 && !mode->is_64;

    if (mod == 3)
        return 0;
    if (mod == 1)
        return 1;
    if (is_16bit)
        return mod == 2 || rm == 6 ? 2 : 0;
    unsigned base = rm == 4 ? sib & 7 : rm;
    return mod == 2 || base == 5 ? 4 : 0;
}

/* VEX and EVEX prefix bytes behind the C4, C5 or 62 at off, 0 for LES, LDS
 * and BOUND */
static size_t vex_payload_len(const uint8_t *code, size_t off, size_t max_len,
    bool is_64) {
    uint8_t first = code[off];
    if (first != 0xc4 && first != 0xc5 && first != 0x62)
        return 0;
    if (!is_64 && (off + 1 >= max_len || code[off + 1] < 0xc0))
        return 0;
    return first == 0xc5 ? 1 : (first == 0xc4 ? 2 : 3);
}

/* off is moved behind the opcode */
static bool read_opcode(const uint8_t *code, size_t max_len, size_t *off,
    bool is_64, x86_layout *insn) {
    size_t at = *off;
    size_t payload = vex_payload_len(code, at, max_len, is_64);

    if (payload) {
        if (at + payload + 2 > max_len)
            return false;
        uint8_t map_mask = payload == 2 ? 0x1f : 0x07;
        insn->is_vex = true;
        insn->map = payload == 1 ? X86_MAP_0F : code[at + 1] & map_mask;
        at += payload + 1;
    } else if (code[at] == 0x0f) {
        insn->map = X86_MAP_0F;
        at++;
        if (at < max_len && (code[at] == 0x38 || code[at] == 0x3a)) {
            insn->map = code[at] == 0x38 ? X86_MAP_0F38 : X86_MAP_0F3A;
            at++;
        }
    }
    if (at >= max_len)
        return false;
    insn->opcode = code[at];
    *off = at + 1;
    return true;
}

static bool read_modrm(const uint8_t *code, size_t max_len, size_t *off,
    const x86_mode *mode, bool is_register, x86_layout *insn) {
    if (*off >= max_len)
        return false;
    insn->has_modrm = true;
    insn->modrm_off = *off;
    insn->modrm = code[(*off)++];
    if (is_register)
        return true;

    unsigned mod = insn->modrm >> 6;
    unsigned rm = insn->modrm & 7;
    bool has_sib = mod != 3 && rm == 4 && (mode->is_64 || !mode->has_67);
    uint8_t sib = 0;
    if (has_sib) {
        if (*off >= max_len)
            return false;
        sib = code[(*off)++];
    }
    insn->disp_off = *off;
    insn->disp_size = disp_size(mode, insn->modrm, sib);
    insn->is_rip_rel = mode->is_64 && mod == 0 && rm == 5;
    *off += insn->disp_size;
    return true;
}

bool x86_read_layout(const uint8_t *code, size_t max_len, bool is_64,
    x86_layout *out) {
    x86_mode mode = { .is_64 = is_64 };
    size_t off = 0;

    memset(out, 0, sizeof(*out));
    for (; off < max_len && is_legacy_prefix(code[off]); off++) {
        mode.has_66 |= code[off] == 0x66;
        mode.has_67 |= code[off] == 0x67;
    }
    // REX is only valid as the last prefix, a repeated one replaces it
    for (; is_64 && off < max_len && (code[off] & 0xf0) == 0x40; off++)
        mode.rex_w = (code[off] & 0x08) != 0;
    if (off >= max_len || !read_opcode(code, max_len, &off, is_64, out))
        return false;

    char kind = operand_kind(out);
    bool has_modrm = kind == MODRM || kind == MODRM_IMM8 || kind == MODRM_IMMZ
        || kind == MODRM_REGISTER || kind == GROUP_F6 || kind == GROUP_F7;
    if (has_modrm && !read_modrm(code, max_len, &off, &mode,
            kind == MODRM_REGISTER, out))
        return false;

    out->imm_off = off;
    out->imm_size = imm_size(kind, &mode, out->modrm);
    out->len = off + out->imm_size;
    return out->len <= max_len;
}

static int32_t read_signed(const uint8_t *p, size_t n) {
    int8_t b;
    int16_t w;
    int32_t d;

    switch (n) {
    case 1:
        memcpy(&b, p, sizeof(b));
        return b;
    case 2:
        memcpy(&w, p, sizeof(w));
        return w;
    case 4:
        memcpy(&d, p, sizeof(d));
        return d;
    default:
        return 0;
    }
}

static void classify_branch(const x86_layout *insn, gpwn_x86_insn *out) {
    uint8_t op = insn->opcode;
    int is_primary = insn->map == X86_MAP_PRIMARY;
    int is_loop = is_primary && op >= 0xe0 && op <= 0xe3;

    out->is_jcc = is_loop || (is_primary && op >= 0x70 && op <= 0x7f)
        || (insn->map == X86_MAP_0F && !insn->is_vex && op >= 0x80
            && op <= 0x8f);
    if (is_primary) {
        out->is_call = op == 0xe8;
        out->is_jmp = op == 0xe9 || op == 0xeb;
    }
    out->has_rel32 = out->is_jcc || out->is_call || out->is_jmp;
    if (is_primary && op == 0xff) {
        unsigned reg = (insn->modrm >> 3) & 7;
        out->is_indirect = 1;
        out->is_call = reg == 2;
        out->is_jmp = reg == 4 || reg == 5;
    }
}

GPWNAPI int x86_decode(const uint8_t *p, size_t max_len, int is_64,
    gpwn_x86_insn *out) {
    x86_layout insn;

    if (!p || !out)
        return 0;
    memset(out, 0, sizeof(*out));
    out->is_64 = is_64;
    if (!x86_read_layout(p, max_len, is_64 != 0, &insn))
        return 0;

    out->len = insn.len;
    out->opcode = insn.opcode;
    out->is_rip_rel = insn.is_rip_rel;
    out->rip_disp = read_signed(p + insn.disp_off, insn.disp_size);
    classify_branch(&insn, out);
    if (out->has_rel32)
        out->rel32 = read_signed(p + insn.imm_off, insn.imm_size);
    return 1;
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
