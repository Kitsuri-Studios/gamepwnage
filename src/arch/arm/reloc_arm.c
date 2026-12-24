/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#include "platform.h"

#include <string.h>
#include <stdint.h>
#include <stdbool.h>

#include "reloc.h"
#include "platform.h"

#if defined(__arm__)

typedef struct {
    uint8_t *out;
    size_t cap;
    size_t len;
} relo_buf;

static bool rb_u16(relo_buf *b, uint16_t v)
{
    if (b->len + 2 > b->cap)
        return false;
    b->out[b->len++] = (uint8_t)(v & 0xff);
    b->out[b->len++] = (uint8_t)((v >> 8) & 0xff);
    return true;
}

static bool rb_u32(relo_buf *b, uint32_t v)
{
    if (b->len + 4 > b->cap)
        return false;
    memcpy(b->out + b->len, &v, 4);
    b->len += 4;
    return true;
}

static bool rb_align4_thumb(relo_buf *b)
{
    // Thumb NOP (bf00) when the next literal needs 4 byte alignment
    if ((b->len & 2) == 0)
        return true;
    return rb_u16(b, 0xbf00);
}


static bool emit_thumb_mov_imm32(relo_buf *b, unsigned rt, uint32_t value)
{
    // LDR.W Rt [PC] from a 32 bit literal pool value
    if (!rb_align4_thumb(b))
        return false;
    if (rt == 15) {

        if (!rb_u16(b, 0xf8df))
            return false;
        if (!rb_u16(b, (uint16_t)((15 << 12) | 0)))
            return false;
        return rb_u32(b, value);
    }

    if (!rb_u16(b, 0xf8df))
        return false;
    if (!rb_u16(b, (uint16_t)((rt << 12) | 4)))
        return false;
    if (!rb_u16(b, 0xe002))
        return false;
    if (!rb_u16(b, 0xbf00))
        return false;
    return rb_u32(b, value);
}


static bool emit_thumb_ldrx_from_addr(relo_buf *b, unsigned rt, uint32_t addr,
    int kind)
{
    // LDR/LDRB/LDRH/LDRSB/LDRSH from an absolute address via a temp
    unsigned tmp = 12;
    if (rt == 12)
        tmp = 3;
    if (!emit_thumb_mov_imm32(b, tmp, addr))
        return false;
    uint16_t op;
    switch (kind) {
    case 0: op = 0xf8d0; break;
    case 1: op = 0xf890; break;
    case 2: op = 0xf8b0; break;
    case 3: op = 0xf990; break;
    case 4: op = 0xf9b0; break;
    default: return false;
    }
    if (!rb_u16(b, (uint16_t)(op | tmp)))
        return false;
    return rb_u16(b, (uint16_t)((rt << 12) | 0));
}

static bool emit_thumb_ldr_from_addr(relo_buf *b, unsigned rt, uint32_t addr)
{
    return emit_thumb_ldrx_from_addr(b, rt, addr, 0);
}

static bool emit_thumb_bx_reg(relo_buf *b, unsigned rm)
{
    // BX Rm
    return rb_u16(b, (uint16_t)(0x4700 | (rm << 3)));
}

static bool emit_thumb_blx_reg(relo_buf *b, unsigned rm)
{
    // BLX Rm
    return rb_u16(b, (uint16_t)(0x4780 | (rm << 3)));
}


static bool emit_thumb_tbb_pc(relo_buf *b, uintptr_t pc, unsigned rm,
    int is_tbh)
{
    unsigned s1 = 0;
    while (s1 == rm)
        s1++;
    unsigned s2 = 0;
    while (s2 == rm || s2 == s1)
        s2++;
    if (s1 > 7 || s2 > 7)
        return false;
    uint32_t table_base = (uint32_t)(((pc - 4) & ~(uintptr_t)3) + 4);
    if (!rb_u16(b, (uint16_t)(0xb400 | (1u << s1) | (1u << s2))))
        return false;
    if (!emit_thumb_mov_imm32(b, s1, table_base))
        return false;
    if (is_tbh) {
        if (!rb_u16(b, (uint16_t)(0xf830 | s1)))
            return false;
        if (!rb_u16(b, (uint16_t)((s2 << 12) | 0x10 | rm)))
            return false;
    } else {
        if (!rb_u16(b, (uint16_t)(0xf810 | s1)))
            return false;
        if (!rb_u16(b, (uint16_t)((s2 << 12) | rm)))
            return false;
    }
    if (!rb_u16(b, (uint16_t)(0x0040 | (s2 << 3) | s2)))
        return false;
    if (!rb_u16(b, (uint16_t)(0x1800 | (s1 << 6) | (s2 << 3) | s2)))
        return false;
    if (!rb_u16(b, (uint16_t)(0x3000 | (s2 << 8) | 1)))
        return false;
    if (!rb_u16(b, (uint16_t)(0x4600 | (s2 << 3) | 4 | 0x80)))
        return false;
    if (!rb_u16(b, (uint16_t)(0xbc00 | (1u << s1) | (1u << s2))))
        return false;
    return emit_thumb_bx_reg(b, 12);
}


static bool emit_thumb_abs_b(relo_buf *b, uintptr_t dst)
{
    // absolute B via LDR PC literal
    return emit_thumb_mov_imm32(b, 15, (uint32_t)dst);
}

static bool emit_thumb_abs_bl(relo_buf *b, uintptr_t dst, int is_blx_arm)
{
    // absolute BL/BLX via MOV imm into IP then BLX IP
    uint32_t v = (uint32_t)dst;
    if (is_blx_arm)
        v &= ~3u;
    else
        v |= 1u;
    if (!emit_thumb_mov_imm32(b, 12, v))
        return false;
    return emit_thumb_blx_reg(b, 12);
}

static int is_thumb32(uint16_t hw1)
{
    return ((hw1 & 0xe000) == 0xe000) && ((hw1 & 0x1800) != 0);
}

static int32_t sign_extend(int32_t v, int bits)
{
    int32_t m = 1 << (bits - 1);
    return (v ^ m) - m;
}

static bool reloc_thumb16(relo_buf *b, uintptr_t pc, uint16_t insn)
{
    // LDR Rt [PC,#imm] literal
    if ((insn & 0xf800) == 0x4800) {
        unsigned rt = (insn >> 8) & 7;
        uint32_t lit_addr = (uint32_t)((pc & ~3u) + ((insn & 0xff) << 2));
        return emit_thumb_ldr_from_addr(b, rt, lit_addr);
    }

    // B<cond> 8 bit signed offset
    if ((insn & 0xf000) == 0xd000 && (insn & 0x0e00) != 0x0e00) {
        unsigned cond = (insn >> 8) & 0xf;
        int32_t imm = sign_extend((insn & 0xff) << 1, 9);
        uintptr_t dst = (pc + (uintptr_t)imm) | 1u;
        // flip cond then skip abs on fallthrough
        unsigned inv = cond ^ 1u;
        size_t slot = b->len;
        if (!rb_u16(b, 0))
            return false;
        if (!emit_thumb_abs_b(b, dst))
            return false;
        int32_t off = (int32_t)(b->len - slot - 4);
        if (off < 0 || off > 254 || (off & 1))
            return false;
        uint16_t enc = (uint16_t)(0xd000 | (inv << 8) | ((off >> 1) & 0xff));
        b->out[slot] = (uint8_t)(enc & 0xff);
        b->out[slot + 1] = (uint8_t)(enc >> 8);
        return true;
    }

    // B 11 bit signed offset
    if ((insn & 0xf800) == 0xe000) {
        int32_t imm = sign_extend((insn & 0x7ff) << 1, 12);
        uintptr_t dst = (pc + (uintptr_t)imm) | 1u;
        return emit_thumb_abs_b(b, dst);
    }

    // ADR Rd PC+imm
    if ((insn & 0xf800) == 0xa000) {
        unsigned rd = (insn >> 8) & 7;
        uint32_t imm = (insn & 0xff) << 2;
        uint32_t dst = (uint32_t)((pc & ~3u) + imm);
        return emit_thumb_mov_imm32(b, rd, dst);
    }

    // cbz/cbnz: flip then patch skip over abs (nop pad changes size)
    if ((insn & 0xf500) == 0xb100) {
        int32_t imm = ((insn >> 3) & 0x1f) << 1;
        if (insn & 0x0200)
            imm |= 0x40;
        uintptr_t dst = (pc + (uintptr_t)imm) | 1u;
        size_t slot = b->len;
        if (!rb_u16(b, 0))
            return false;
        if (!emit_thumb_abs_b(b, dst))
            return false;
        int32_t off = (int32_t)(b->len - slot - 4);
        if (off < 0 || off > 126 || (off & 1))
            return false;
        unsigned imm5 = (unsigned)(off >> 1) & 0x1f;
        unsigned i_bit = (unsigned)(off >> 6) & 1u;
        // swap cbz/cbnz so taken hits abs
        uint16_t enc = (uint16_t)(((insn & 0xfd07) ^ 0x0800) | (imm5 << 3) | (i_bit << 9));
        b->out[slot] = (uint8_t)(enc & 0xff);
        b->out[slot + 1] = (uint8_t)(enc >> 8);
        return true;
    }

    // ADD Rd, PC
    if ((insn & 0xff78) == 0x4478) {
        unsigned rd = insn & 7;
        if (insn & 0x80)
            rd += 8;
        if (!emit_thumb_mov_imm32(b, 12, (uint32_t)pc))
            return false;
        return rb_u16(b, (uint16_t)(0x4400 | (12 << 3) | (rd & 7) | ((rd & 8) << 4)));
    }

    // MOV Rd, PC
    if ((insn & 0xff78) == 0x4678) {
        unsigned rd = insn & 7;
        if (insn & 0x80)
            rd += 8;
        return emit_thumb_mov_imm32(b, rd, (uint32_t)pc);
    }
    return rb_u16(b, insn);
}

static bool reloc_thumb32(relo_buf *b, uintptr_t pc, uint16_t hw1, uint16_t hw2)
{
    // TBB / TBH [PC, Rm]
    if ((hw1 & 0xfff0) == 0xe8d0 && ((hw2 & 0xfff0) == 0xf000 || (hw2 & 0xfff0) == 0xf010)) {
        unsigned rn = hw1 & 0xf;
        unsigned rm = hw2 & 0xf;
        int is_tbh = ((hw2 & 0xfff0) == 0xf010);
        if (rn == 15)
            return emit_thumb_tbb_pc(b, pc, rm, is_tbh);
        if (!rb_u16(b, hw1))
            return false;
        return rb_u16(b, hw2);
    }


    // BL / BLX immediate
    if ((hw1 & 0xf800) == 0xf000 && (hw2 & 0xc000) == 0xc000) {
        unsigned s = (hw1 >> 10) & 1;
        unsigned j1 = (hw2 >> 13) & 1;
        unsigned j2 = (hw2 >> 11) & 1;
        unsigned imm10 = hw1 & 0x3ff;
        unsigned imm11 = hw2 & 0x7ff;
        int32_t imm32 = sign_extend(
            (s << 24) | (((~j1) ^ s) << 23) | (((~j2) ^ s) << 22) |
            (imm10 << 12) | (imm11 << 1), 25);
        int is_blx = ((hw2 & 0x1000) == 0);
        uintptr_t dst = pc + (uintptr_t)imm32;
        return emit_thumb_abs_bl(b, dst, is_blx);
    }

    if ((hw1 & 0xf800) == 0xf000 && (hw2 & 0xd000) == 0x8000 && ((hw1 >> 6) & 0xf) < 14) {
        unsigned cond = (hw1 >> 6) & 0xf;
        int32_t imm = sign_extend(
            ((hw1 & 0x400) << 10) | ((hw2 & 0x800) << 8) | ((hw2 & 0x2000) << 5) |
            ((hw1 & 0x3f) << 12) | ((hw2 & 0x7ff) << 1), 21);
        if (!rb_u16(b, (uint16_t)(0xd000 | ((cond ^ 1u) << 8) | ((b->len & 2) ? 3 : 4))))
            return false;
        return emit_thumb_abs_b(b, (pc + (uintptr_t)imm) | 1u);
    }

    if ((hw1 & 0xf800) == 0xf000 && (hw2 & 0xd000) == 0x9000) {
        unsigned s = (hw1 >> 10) & 1;
        unsigned j1 = (hw2 >> 13) & 1;
        unsigned j2 = (hw2 >> 11) & 1;
        unsigned imm10 = hw1 & 0x3ff;
        unsigned imm11 = hw2 & 0x7ff;
        int32_t imm32 = sign_extend(
            (s << 24) | (((~j1) ^ s) << 23) | (((~j2) ^ s) << 22) |
            (imm10 << 12) | (imm11 << 1), 25);
        uintptr_t dst = (pc + (uintptr_t)imm32) | 1u;
        return emit_thumb_abs_b(b, dst);
    }

    // ADDW / SUBW Rd, PC, #imm
    if ((hw1 & 0xfa10) == 0xf200 && (hw2 & 0x8000) == 0) {
        int o1 = (hw1 >> 7) & 1;
        int o2 = (hw1 >> 5) & 1;
        unsigned rn = hw1 & 0xf;
        if (rn == 0xf && ((o1 == 0 && o2 == 0) || (o1 == 1 && o2 == 1))) {
            unsigned i = (hw1 >> 10) & 1;
            unsigned imm3 = (hw2 >> 12) & 7;
            unsigned imm8 = hw2 & 0xff;
            unsigned rd = (hw2 >> 8) & 0xf;
            uint32_t imm = (i << 11) | (imm3 << 8) | imm8;
            uint32_t dst = (o1 && o2) ? (uint32_t)(pc - imm) : (uint32_t)(pc + imm);
            return emit_thumb_mov_imm32(b, rd, dst);
        }
    }

    // LDR.W / LDRB.W / LDRH.W / LDRSB.W / LDRSH.W literal
    if ((hw1 & 0xff7f) == 0xf85f || (hw1 & 0xff7f) == 0xf83f || (hw1 & 0xff7f) == 0xf81f ||
        (hw1 & 0xff7f) == 0xf95f || (hw1 & 0xff7f) == 0xf93f || (hw1 & 0xff7f) == 0xf91f) {
        int u = (hw1 >> 7) & 1;
        int imm12 = hw2 & 0xfff;
        unsigned rt = (hw2 >> 12) & 0xf;
        uint32_t addr = (uint32_t)pc + (u ? imm12 : -imm12);
        if (rt == 15)
            return false;
        if ((hw1 & 0xff7f) == 0xf85f)
            return emit_thumb_ldrx_from_addr(b, rt, addr, 0);
        if ((hw1 & 0xff7f) == 0xf81f)
            return emit_thumb_ldrx_from_addr(b, rt, addr, 1);
        if ((hw1 & 0xff7f) == 0xf83f)
            return emit_thumb_ldrx_from_addr(b, rt, addr, 2);
        if ((hw1 & 0xff7f) == 0xf91f)
            return emit_thumb_ldrx_from_addr(b, rt, addr, 3);
        if ((hw1 & 0xff7f) == 0xf93f)
            return emit_thumb_ldrx_from_addr(b, rt, addr, 4);
        return false;
    }

    if (!rb_u16(b, hw1))
        return false;
    return rb_u16(b, hw2);
}

static bool emit_a32_call(relo_buf *b, uint32_t dst)
{
    // LDR IP [PC,#4] ; BLX IP ; B over the literal ; literal
    if (!rb_u32(b, 0xe59fc004u))
        return false;
    if (!rb_u32(b, 0xe12fff3cu))
        return false;
    if (!rb_u32(b, 0xea000000u))
        return false;
    return rb_u32(b, dst);
}

static bool emit_a32_b(relo_buf *b, uint32_t dst)
{
    // LDR IP [PC] ; BX IP ; literal
    if (!rb_u32(b, 0xe59fc000u))
        return false;
    if (!rb_u32(b, 0xe12fff1cu))
        return false;
    return rb_u32(b, dst);
}

static bool emit_a32_cond_branch(relo_buf *b, unsigned cond, uint32_t dst,
    int link)
{
    // taken path enters the literal load at word 2; the BL return lands on
    // word 4 which skips the embedded literal
    if (!rb_u32(b, ((uint32_t)cond << 28) | 0x0a000000u))
        return false;
    if (!rb_u32(b, 0xea000003u))
        return false;
    if (!rb_u32(b, 0xe59fc004u))
        return false;
    if (!rb_u32(b, link ? 0xe12fff3cu : 0xe12fff1cu))
        return false;
    if (!rb_u32(b, 0xea000000u))
        return false;
    return rb_u32(b, dst);
}

enum { A32_IP = 12, A32_SP = 13, A32_PC = 15 };
enum { A32_RN_FIELD = 0x000f0000, A32_RM_FIELD = 0x0000000f };

static bool emit_a32_load_imm(relo_buf *b, unsigned rd, uint32_t value)
{
    // LDR Rd [PC] ; B over the literal ; literal
    return rb_u32(b, 0xe59f0000u | (rd << 12)) && rb_u32(b, 0xea000000u)
        && rb_u32(b, value);
}

/* the register fields of insn that read the PC, 0 when there are none */
static uint32_t a32_pc_operands(uint32_t insn)
{
    uint32_t rn = (insn & A32_RN_FIELD) == A32_RN_FIELD ? A32_RN_FIELD : 0;
    uint32_t rm = (insn & A32_RM_FIELD) == A32_RM_FIELD ? A32_RM_FIELD : 0;
    int is_misc = (insn & 0x01900000u) == 0x01000000u; // MSR, BX, MOVW, ...

    switch ((insn >> 25) & 7) {
    case 0: {
        int is_halfword_load = (insn & 0x90) == 0x90 && (insn & 0x60) != 0;
        int is_shift_by_imm = (insn & 0x10) == 0;
        if (is_halfword_load)
            return rn;
        return is_shift_by_imm && !is_misc ? rn | rm : 0;
    }
    case 1:
        return is_misc ? 0 : rn;
    case 2:
        return rn;
    case 3: {
        int is_media = (insn & 0x10) != 0;
        return is_media ? 0 : rn;
    }
    case 6: {
        int is_vldr_vstr = (insn & 0x0f200e00u) == 0x0d000a00u;
        return is_vldr_vstr ? rn : 0;
    }
    default:
        return 0;
    }
}

/* run insn with its PC operands read from a register holding the old PC */
static bool emit_a32_pc_operands(relo_buf *b, uint32_t pc, uint32_t insn,
    uint32_t pc_fields)
{
    unsigned rd = (insn >> 12) & 0xf;
    // an immediate in the Rm bits is taken for a register, at worst a spill
    unsigned used = (1u << rd) | (1u << ((insn >> 16) & 0xf))
        | (1u << (insn & 0xf));
    unsigned tmp = A32_IP;
    int spill = (used >> A32_IP) & 1;

    if (spill) {
        if (rd == A32_PC || (used & (1u << A32_SP)))
            return false;
        used |= 2u << rd; // LDRD and STRD pair
        for (tmp = 0; (used >> tmp) & 1; tmp++)
            ;
        // STR tmp [SP,#-4]!
        if (!rb_u32(b, 0xe52d0004u | (tmp << 12)))
            return false;
    }
    uint32_t tmp_in_both_fields = (tmp << 16) | tmp;
    if (!emit_a32_load_imm(b, tmp, pc)
        || !rb_u32(b, (insn & ~pc_fields) | (tmp_in_both_fields & pc_fields)))
        return false;
    // LDR tmp [SP],#4
    return !spill || rb_u32(b, 0xe49d0004u | (tmp << 12));
}

/* insn must carry the AL condition */
static bool emit_a32_pc_relative(relo_buf *b, uint32_t pc, uint32_t insn,
    uint32_t pc_fields)
{
    // LDR / LDRB Rt [PC,#imm]
    if ((insn & 0x0f3f0000u) == 0x051f0000u) {
        unsigned rt = (insn >> 12) & 0xf;
        uint32_t imm12 = insn & 0xfff;
        int is_add = (insn >> 23) & 1;
        uint32_t ldr_from_ip = (insn & 0x00400000u) ? 0xe5dc0000u : 0xe59c0000u;
        if (rt == A32_PC)
            return false;
        return emit_a32_load_imm(b, A32_IP, is_add ? pc + imm12 : pc - imm12)
            && rb_u32(b, ldr_from_ip | (rt << 12));
    }

    // ADD / SUB Rd, PC, #imm
    int is_add = (insn & 0x0fff0000u) == 0x028f0000u;
    int is_sub = (insn & 0x0fff0000u) == 0x024f0000u;
    if (is_add || is_sub) {
        uint32_t imm8 = insn & 0xff;
        uint32_t rot = ((insn >> 8) & 0xf) * 2;
        uint32_t imm = rot ? ((imm8 >> rot) | (imm8 << (32 - rot))) : imm8;
        return emit_a32_load_imm(b, (insn >> 12) & 0xf,
            is_add ? pc + imm : pc - imm);
    }
    return emit_a32_pc_operands(b, pc, insn, pc_fields);
}

static bool reloc_a32_pc_relative(relo_buf *b, uint32_t pc, uint32_t insn,
    uint32_t pc_fields)
{
    unsigned cond = insn >> 28;
    size_t skip = b->len;
    int is_conditional = cond != 0xe;

    if (is_conditional && !rb_u32(b, 0))
        return false;
    if (!emit_a32_pc_relative(b, pc, (insn & 0x0fffffffu) | 0xe0000000u,
            pc_fields))
        return false;
    if (is_conditional) {
        // B over the sequence on the opposite condition
        uint32_t words = (uint32_t)(b->len - skip) / 4 - 2;
        uint32_t branch = ((cond ^ 1u) << 28) | 0x0a000000u | words;
        memcpy(b->out + skip, &branch, sizeof(branch));
    }
    return true;
}

static bool reloc_a32(relo_buf *b, uintptr_t pc, uint32_t insn)
{
    unsigned cond = (insn >> 28) & 0xf;

    // BLX immediate carries H in bit 24 and the Thumb state in target bit 0
    if ((insn & 0xfe000000u) == 0xfa000000u) {
        int32_t imm = sign_extend((insn & 0x00ffffffu) << 2, 26);
        if (insn & (1u << 24))
            imm += 2;
        return emit_a32_call(b, (uint32_t)(pc + (uintptr_t)imm) | 1u);
    }

    // B / BL 24 bit signed word offset  PC is +8 in A32
    if ((insn & 0x0e000000u) == 0x0a000000u) {
        int32_t imm = sign_extend((insn & 0x00ffffffu) << 2, 26);
        uintptr_t dst = pc + (uintptr_t)imm;
        int link = (insn & 0x01000000u) != 0;
        if (cond == 0xf)
            return false;
        if (cond == 0xe)
            return link ? emit_a32_call(b, (uint32_t)dst)
                : emit_a32_b(b, (uint32_t)dst);
        return emit_a32_cond_branch(b, cond, (uint32_t)dst, link);
    }

    uint32_t pc_fields = cond == 0xf ? 0 : a32_pc_operands(insn);
    if (pc_fields)
        return reloc_a32_pc_relative(b, (uint32_t)pc, insn, pc_fields);

    // LDM including PC is not relocated
    if ((insn & 0x0e500000) == 0x08100000 && (insn & (1u << 15)))
        return false;

    return rb_u32(b, insn);
}

GPWNAPI bool reloc_arm(uintptr_t src_vmaddr, const void *src, size_t want_len,
    int is_thumb, uint8_t *out, size_t out_cap, gpwn_reloc_result *res)
{
    // rewrite PC relative A32 / Thumb insns for the trampoline
    if (!src || !out || !res || out_cap < 16)
        return false;
    relo_buf b = { .out = out, .cap = out_cap, .len = 0 };
    size_t i = 0;
    const uint8_t *s = (const uint8_t *)src;

    if (is_thumb) {
        // halfword misaligned site gets a leading Thumb NOP
        if (src_vmaddr & 2) {
            if (!rb_u16(&b, 0xbf00))
                return false;
        }
        while (i < want_len) {
            if (i + 2 > want_len)
                break;
            uint16_t hw1;
            memcpy(&hw1, s + i, 2);
            uintptr_t pc = src_vmaddr + i + 4;
            if (is_thumb32(hw1)) {
                if (i + 4 > want_len)
                    break;
                uint16_t hw2;
                memcpy(&hw2, s + i + 2, 2);
                if (!reloc_thumb32(&b, pc, hw1, hw2))
                    return false;
                i += 4;
            } else {
                if (!reloc_thumb16(&b, pc, hw1))
                    return false;
                i += 2;
            }
        }
    } else {
        while (i + 4 <= want_len) {
            uint32_t insn;
            memcpy(&insn, s + i, 4);
            uintptr_t pc = src_vmaddr + i + 8;
            if (!reloc_a32(&b, pc, insn))
                return false;
            i += 4;
        }
    }

    res->orig_size = i;
    res->reloc_size = b.len;
    return i > 0;
}

// Thumb LDR.W PC [PC] or A32 LDR PC [PC,#-4] jump back after stolen range
GPWNAPI bool reloc_arm_emit_jumpback(uint8_t *out, size_t out_cap,
    size_t *inout_len, uintptr_t continue_addr, int is_thumb)
{
    if (!out || !inout_len)
        return false;
    size_t len = *inout_len;
    if (is_thumb) {
        // align then LDR.W PC [PC] + literal with thumb bit set
        if ((len & 2) && len + 2 <= out_cap) {
            out[len++] = 0x00;
            out[len++] = 0xbf;
        }
        if (len + 8 > out_cap)
            return false;
        out[len++] = 0xdf;
        out[len++] = 0xf8;
        out[len++] = 0x00;
        out[len++] = 0xf0;
        uint32_t t = (uint32_t)(continue_addr | 1);
        memcpy(out + len, &t, 4);
        len += 4;
    } else {
        // LDR PC [PC,#-4] ; absolute continue address
        if (len + 8 > out_cap)
            return false;
        uint32_t words[2] = { 0xe51ff004, (uint32_t)continue_addr };
        memcpy(out + len, words, 8);
        len += 8;
    }
    *inout_len = len;
    return true;
}

GPWNAPI size_t thumb_steal_len(const void *src, size_t min_len, size_t max_len)
{
    if (!src || min_len < 2 || max_len < min_len)
        return 0;
    const uint8_t *s = (const uint8_t *)src;
    size_t i = 0;
    size_t it_need = 0;
    while (i < min_len || it_need > 0) {
        if (i + 2 > max_len)
            return 0;
        uint16_t hw1;
        memcpy(&hw1, s + i, 2);
        if (is_thumb32(hw1)) {
            if (i + 4 > max_len)
                return 0;
            uint16_t hw2;
            memcpy(&hw2, s + i + 2, 2);

            i += 4;
        } else {

            // IT block must steal the following predicated insns too
            if ((hw1 & 0xff00) == 0xbf00 && (hw1 & 0x0f) != 0) {
                unsigned mask = hw1 & 0x0f;
                unsigned ctz = 0;
                while (((mask >> ctz) & 1u) == 0)
                    ctz++;
                unsigned n = 4 - ctz;

                it_need = n;
                i += 2;
                continue;
            }
            i += 2;
        }
        if (it_need > 0)
            it_need--;
    }
    return i;
}

#endif
