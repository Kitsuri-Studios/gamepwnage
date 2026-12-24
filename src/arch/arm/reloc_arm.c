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

#include "arch/arm_decode.h"
#include "mem.h"
#include "reloc.h"

#if defined(__arm__)

enum { A32_IP = 12, A32_SP = 13, A32_LR = 14, A32_PC = 15 };
enum { MAX_STOLEN_LEN = 128, NOT_AN_INSN = 0xffff };

typedef struct {
    uintptr_t src_vmaddr;
    const uint8_t *src;
    size_t len;      // stolen bytes, code and literals
    size_t code_len; // the leading part of len that is code
    bool is_final_pass; // moved_to is complete
    uint16_t moved_to[MAX_STOLEN_LEN / 2]; // output offset per halfword
} arm_stolen;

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

static bool rb_bytes(relo_buf *b, const uint8_t *bytes, size_t n)
{
    if (b->len + n > b->cap)
        return false;
    memcpy(b->out + b->len, bytes, n);
    b->len += n;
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


static bool is_stolen(const arm_stolen *stolen, uintptr_t addr)
{
    return addr - stolen->src_vmaddr < stolen->len;
}

static bool is_stolen_insn(const arm_stolen *stolen, uintptr_t addr)
{
    return addr - stolen->src_vmaddr < stolen->code_len;
}

static bool overlaps_stolen(const arm_stolen *stolen, uintptr_t addr, size_t n)
{
    return is_stolen(stolen, addr) || is_stolen(stolen, addr + n - 1);
}

/* distance from pc to the relocated copy of the stolen insn at dst. PC
 * relative because the caller may copy the output elsewhere. */
static bool stolen_distance(const arm_stolen *stolen, uintptr_t dst, size_t pc,
    int32_t *distance)
{
    if (!stolen->is_final_pass) {
        *distance = 0;
        return true;
    }
    unsigned to = stolen->moved_to[(dst - stolen->src_vmaddr) / 2];
    *distance = (int32_t)to - (int32_t)pc;
    return to != NOT_AN_INSN;
}

/* stolen bytes come from the copy, the site may already be patched */
static bool read_literal(const arm_stolen *stolen, uintptr_t addr,
    uint8_t *dst, size_t n)
{
    size_t off = addr - stolen->src_vmaddr;
    if (off < stolen->len && stolen->len - off >= n) {
        memcpy(dst, stolen->src + off, n);
        return true;
    }
    return read_mem(dst, (void *)addr, n);
}

typedef enum {
    LOAD_WORD,
    LOAD_BYTE,
    LOAD_HALF,
    LOAD_SBYTE,
    LOAD_SHALF,
} thumb_load;

static uint32_t extend_literal(uint32_t word, thumb_load kind)
{
    switch (kind) {
    case LOAD_BYTE: return (uint8_t)word;
    case LOAD_HALF: return (uint16_t)word;
    case LOAD_SBYTE: return (uint32_t)(int8_t)word;
    case LOAD_SHALF: return (uint32_t)(int16_t)word;
    default: return word;
    }
}

static bool emit_thumb_literal_load(relo_buf *b, const arm_stolen *stolen,
    unsigned rt, uintptr_t addr, thumb_load kind)
{
    static const uint16_t load_op[] = {
        [LOAD_WORD] = 0xf8d0, [LOAD_BYTE] = 0xf890, [LOAD_HALF] = 0xf8b0,
        [LOAD_SBYTE] = 0xf990, [LOAD_SHALF] = 0xf9b0,
    };
    static const uint8_t load_size[] = {
        [LOAD_WORD] = 4, [LOAD_BYTE] = 1, [LOAD_HALF] = 2,
        [LOAD_SBYTE] = 1, [LOAD_SHALF] = 2,
    };

    if (rt == A32_PC && kind != LOAD_WORD)
        return rb_u16(b, 0xbf00); // PLD or PLI, only a hint
    if (overlaps_stolen(stolen, addr, load_size[kind])) {
        uint32_t word = 0;
        return read_literal(stolen, addr, (uint8_t *)&word, load_size[kind])
            && emit_thumb_mov_imm32(b, rt, extend_literal(word, kind));
    }
    // rt itself holds the address, no other register is free to clobber
    unsigned base = rt == A32_PC || rt == A32_SP ? A32_IP : rt;
    return emit_thumb_mov_imm32(b, base, (uint32_t)addr)
        && rb_u16(b, load_op[kind] | (uint16_t)base)
        && rb_u16(b, (uint16_t)(rt << 12));
}

/* LDRD or VLDR literal */
static bool emit_thumb_literal_pair(relo_buf *b, const arm_stolen *stolen,
    uintptr_t pc, uint16_t hw1, uint16_t hw2, size_t size)
{
    uint32_t imm = (hw2 & 0xffu) * 4;
    int is_add = (hw1 >> 7) & 1;
    uintptr_t base = pc & ~(uintptr_t)3;
    uintptr_t addr = is_add ? base + imm : base - imm;
    int is_ldrd = (hw1 & 0xfe00) == 0xe800;
    unsigned rt = hw2 >> 12;
    // LDRD overwrites its first register anyway, VLDR has to borrow r0
    unsigned base_reg = is_ldrd ? rt : 0;
    uint16_t load1 = (uint16_t)((hw1 & 0xfff0) | 0x0080 | base_reg);
    uint16_t load2 = hw2 & 0xff00;
    uint8_t value[8] = {0};

    if (is_ldrd && rt >= A32_SP)
        return false;
    if (!is_ldrd && !rb_u16(b, 0xb401)) // PUSH {r0}
        return false;
    if (!overlaps_stolen(stolen, addr, size)) {
        if (!emit_thumb_mov_imm32(b, base_reg, (uint32_t)addr)
            || !rb_u16(b, load1) || !rb_u16(b, load2))
            return false;
    } else {
        // ADR.W base, value ; load ; B over the value ; NOP ; value
        if (!read_literal(stolen, addr, value, size) || !rb_align4_thumb(b)
            || !rb_u16(b, 0xf20f) || !rb_u16(b, (uint16_t)(base_reg << 8 | 8))
            || !rb_u16(b, load1) || !rb_u16(b, load2)
            || !rb_u16(b, 0xe004) || !rb_u16(b, 0xbf00)
            || !rb_bytes(b, value, sizeof(value)))
            return false;
    }
    return is_ldrd || rb_u16(b, 0xbc01); // POP {r0}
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
    // the pushed r7 only reserves the slot the target is popped from
    if (!rb_u16(b, (uint16_t)(0xb480 | (1u << s1) | (1u << s2))))
        return false;
    if (!emit_thumb_mov_imm32(b, s1, (uint32_t)pc))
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
    // STR s2, [SP, #8] ; POP {s1, s2, PC}
    return rb_u16(b, (uint16_t)(0x9002 | (s2 << 8)))
        && rb_u16(b, (uint16_t)(0xbd00 | (1u << s1) | (1u << s2)));
}


static bool emit_thumb_abs_b(relo_buf *b, uintptr_t dst)
{
    // absolute B via LDR PC literal
    return emit_thumb_mov_imm32(b, 15, (uint32_t)dst);
}

/* dst carries the thumb bit */
static bool emit_thumb_abs_bl(relo_buf *b, uintptr_t dst)
{
    // absolute BL/BLX via MOV imm into IP then BLX IP
    return emit_thumb_mov_imm32(b, A32_IP, (uint32_t)dst)
        && emit_thumb_blx_reg(b, A32_IP);
}

static int32_t sign_extend(int32_t v, int bits)
{
    int32_t m = 1 << (bits - 1);
    return (v ^ m) - m;
}

/* B.W or BL to a relocated insn */
static bool emit_thumb_stolen_b(relo_buf *b, const arm_stolen *stolen,
    uintptr_t dst, bool is_call)
{
    int32_t distance;
    if (!stolen_distance(stolen, dst, b->len + 4, &distance))
        return false;
    // short distances have S == I1 == I2, which encodes as J1 == J2 == 1
    uint16_t s = distance < 0 ? 0x0400 : 0;
    uint16_t hw2 = is_call ? 0xf800 : 0xb800;
    return rb_u16(b, (uint16_t)(0xf000 | s | ((distance >> 12) & 0x3ff)))
        && rb_u16(b, (uint16_t)(hw2 | ((distance >> 1) & 0x7ff)));
}

static bool emit_thumb_b(relo_buf *b, const arm_stolen *stolen, uintptr_t dst)
{
    dst &= ~(uintptr_t)1;
    return is_stolen_insn(stolen, dst)
        ? emit_thumb_stolen_b(b, stolen, dst, false)
        : emit_thumb_abs_b(b, dst | 1u);
}

/* fills the halfword at slot with a branch over everything after it */
static bool patch_thumb_skip(relo_buf *b, size_t slot, uint16_t insn)
{
    int32_t off = (int32_t)(b->len - slot - 4);
    int is_cbz = (insn & 0xf500) == 0xb100;
    if (off < 0 || off > (is_cbz ? 126 : 254))
        return false;
    unsigned words = (unsigned)off >> 1;
    insn |= is_cbz ? (uint16_t)(((words & 0x1f) << 3) | ((words >> 5) << 9))
        : (uint16_t)words;
    memcpy(b->out + slot, &insn, sizeof(insn));
    return true;
}

/* skip is the opposite branch with an empty offset */
static bool emit_thumb_cond_b(relo_buf *b, const arm_stolen *stolen,
    uint16_t skip, uintptr_t dst)
{
    size_t slot = b->len;
    return rb_u16(b, 0) && emit_thumb_b(b, stolen, dst)
        && patch_thumb_skip(b, slot, skip);
}

static uint16_t thumb_skip_unless(unsigned cond)
{
    return (uint16_t)(0xd000 | ((cond ^ 1u) << 8));
}

/* the hook shell overwrites what a pointer behind the entry refers to */
static bool emit_thumb_adr(relo_buf *b, const arm_stolen *stolen, unsigned rd,
    uintptr_t dst)
{
    if (is_stolen(stolen, dst) && dst != stolen->src_vmaddr)
        return false;
    return emit_thumb_mov_imm32(b, rd, (uint32_t)dst);
}

static bool emit_thumb_add_pc(relo_buf *b, unsigned rd, uintptr_t pc)
{
    if (rd == A32_PC || rd == A32_SP)
        return false;
    // PUSH {tmp} ; tmp = pc ; ADD rd, tmp ; POP {tmp}
    unsigned tmp = rd == 0 ? 1 : 0;
    uint16_t add = (uint16_t)(0x4400 | (tmp << 3) | (rd & 7) | ((rd & 8) << 4));
    return rb_u16(b, (uint16_t)(0xb400 | (1u << tmp)))
        && emit_thumb_mov_imm32(b, tmp, (uint32_t)pc)
        && rb_u16(b, add) && rb_u16(b, (uint16_t)(0xbc00 | (1u << tmp)));
}

/* 010001xx: the 16 bit insns that can name the PC. BX PC, CMP with PC and
 * ADD PC are refused. */
static bool reloc_thumb_high_reg(relo_buf *b, uintptr_t pc, uint16_t insn)
{
    unsigned op = (insn >> 8) & 3;
    unsigned rm = (insn >> 3) & 0xf;
    unsigned rd = (insn & 7) | ((insn >> 4) & 8);
    enum { ADD, CMP, MOV, BX };

    if (op == BX || op == CMP)
        return rm != A32_PC && rb_u16(b, insn);
    if (rm == A32_PC)
        return op == ADD ? emit_thumb_add_pc(b, rd, pc)
            : rd != A32_PC && emit_thumb_mov_imm32(b, rd, (uint32_t)pc);
    if (op == ADD && rd == A32_PC)
        return false;
    return rb_u16(b, insn);
}

static bool reloc_thumb16(relo_buf *b, const arm_stolen *stolen, uintptr_t pc,
    uint16_t insn)
{
    uintptr_t aligned_pc = pc & ~(uintptr_t)3;

    // LDR Rt [PC,#imm] literal
    if ((insn & 0xf800) == 0x4800)
        return emit_thumb_literal_load(b, stolen, (insn >> 8) & 7,
            aligned_pc + (insn & 0xffu) * 4, LOAD_WORD);

    // B<cond> 8 bit signed offset
    if ((insn & 0xf000) == 0xd000 && (insn & 0x0e00) != 0x0e00) {
        int32_t imm = sign_extend((insn & 0xff) << 1, 9);
        return emit_thumb_cond_b(b, stolen, thumb_skip_unless((insn >> 8) & 0xf),
            pc + (uintptr_t)imm);
    }

    // B 11 bit signed offset
    if ((insn & 0xf800) == 0xe000)
        return emit_thumb_b(b, stolen,
            pc + (uintptr_t)sign_extend((insn & 0x7ff) << 1, 12));

    // ADR Rd PC+imm
    if ((insn & 0xf800) == 0xa000)
        return emit_thumb_adr(b, stolen, (insn >> 8) & 7,
            aligned_pc + (insn & 0xffu) * 4);

    // CBZ / CBNZ
    if ((insn & 0xf500) == 0xb100) {
        uintptr_t imm = (((insn >> 3) & 0x1f) << 1) | ((insn >> 3) & 0x40);
        uint16_t opposite = (uint16_t)((insn & 0xfd07) ^ 0x0800);
        return emit_thumb_cond_b(b, stolen, opposite, pc + imm);
    }

    if ((insn & 0xfc00) == 0x4400)
        return reloc_thumb_high_reg(b, pc, insn);
    return rb_u16(b, insn);
}

static int thumb_literal_load_kind(uint16_t hw1)
{
    switch (hw1 & 0xff7f) {
    case 0xf85f: return LOAD_WORD;
    case 0xf81f: return LOAD_BYTE;
    case 0xf83f: return LOAD_HALF;
    case 0xf91f: return LOAD_SBYTE;
    case 0xf93f: return LOAD_SHALF;
    default: return -1;
    }
}

/* bytes an LDRD or VLDR literal reads, 0 for any other insn */
static size_t thumb_literal_pair_size(uint16_t hw1, uint16_t hw2)
{
    int is_ldrd = (hw1 & 0xff7f) == 0xe95f;
    int is_vldr = (hw1 & 0xff3f) == 0xed1f && (hw2 & 0x0e00) == 0x0a00;
    int is_double = (hw2 & 0x0100) != 0;
    if (!is_ldrd && !is_vldr)
        return 0;
    return is_ldrd || is_double ? 8 : 4;
}

static bool reloc_thumb32(relo_buf *b, const arm_stolen *stolen, uintptr_t pc,
    uint16_t hw1, uint16_t hw2)
{
    uintptr_t at = pc - 4;

    // TBB / TBH [PC, Rm]
    if (hw1 == 0xe8df && (hw2 & 0xffe0) == 0xf000) {
        int table_is_overwritten = is_stolen(stolen, pc);
        return !table_is_overwritten
            && emit_thumb_tbb_pc(b, pc, hw2 & 0xf, (hw2 & 0x10) != 0);
    }

    // BL / BLX immediate
    if (t32_is_bl(hw1, hw2)) {
        uintptr_t dst = t32_bl_target(hw1, hw2, at);
        if (!is_stolen_insn(stolen, dst & ~(uintptr_t)1))
            return emit_thumb_abs_bl(b, dst);
        int is_thumb = dst & 1;
        return is_thumb && emit_thumb_stolen_b(b, stolen, dst - 1, true);
    }

    // B<cond>.W
    if ((hw1 & 0xf800) == 0xf000 && (hw2 & 0xd000) == 0x8000 && ((hw1 >> 6) & 0xf) < 14) {
        int32_t imm = sign_extend(
            ((hw1 & 0x400) << 10) | ((hw2 & 0x800) << 8) | ((hw2 & 0x2000) << 5) |
            ((hw1 & 0x3f) << 12) | ((hw2 & 0x7ff) << 1), 21);
        return emit_thumb_cond_b(b, stolen, thumb_skip_unless((hw1 >> 6) & 0xf),
            pc + (uintptr_t)imm);
    }

    if (t32_is_b(hw1, hw2))
        return emit_thumb_b(b, stolen, t32_b_target(hw1, hw2, at));

    // ADR.W
    int is_adr_add = (hw1 & 0xfbff) == 0xf20f;
    int is_adr_sub = (hw1 & 0xfbff) == 0xf2af;
    if ((is_adr_add || is_adr_sub) && (hw2 & 0x8000) == 0)
        return emit_thumb_adr(b, stolen, (hw2 >> 8) & 0xf,
            t32_adr_target(hw1, hw2, at));

    int load_kind = thumb_literal_load_kind(hw1);
    if (load_kind >= 0)
        return emit_thumb_literal_load(b, stolen, (hw2 >> 12) & 0xf,
            t32_ldr_lit_target(hw1, hw2, at), (thumb_load)load_kind);

    size_t pair_size = thumb_literal_pair_size(hw1, hw2);
    if (pair_size)
        return emit_thumb_literal_pair(b, stolen, pc, hw1, hw2, pair_size);

    return rb_u16(b, hw1) && rb_u16(b, hw2);
}

/* one insn of n bytes at off */
static bool reloc_thumb_insn(relo_buf *b, const arm_stolen *stolen, size_t off,
    size_t n)
{
    uintptr_t pc = stolen->src_vmaddr + off + 4;
    uint16_t hw[2] = {0};
    memcpy(hw, stolen->src + off, n);
    return n == 4 ? reloc_thumb32(b, stolen, pc, hw[0], hw[1])
        : reloc_thumb16(b, stolen, pc, hw[0]);
}

/* An insn from an IT block gets its own IT, or a branch around it when it
 * takes more than one insn now. */
static bool reloc_thumb_predicated(relo_buf *b, const arm_stolen *stolen,
    size_t off, size_t n, unsigned cond)
{
    enum { COND_AL = 0xe };
    size_t start = b->len;

    if (cond == COND_AL)
        return reloc_thumb_insn(b, stolen, off, n);
    if (!rb_u16(b, (uint16_t)(0xbf08 | (cond << 4)))
        || !reloc_thumb_insn(b, stolen, off, n))
        return false;
    const uint8_t *moved = b->out + start + 2;
    if (b->len == start + 2 + n && memcmp(moved, stolen->src + off, n) == 0)
        return true;
    return patch_thumb_skip(b, start, thumb_skip_unless(cond));
}

/* condition of the nth insn in an IT block */
static unsigned it_cond(uint16_t it, unsigned nth)
{
    unsigned first = (it >> 4) & 0xf;
    return nth == 0 ? first : (first & 0xe) | ((it >> (4 - nth)) & 1);
}

static unsigned it_block_len(uint16_t it)
{
    return 4 - (unsigned)__builtin_ctz(it & 0xf);
}

static int is_it(uint16_t hw)
{
    return (hw & 0xff00) == 0xbf00 && (hw & 0xf) != 0;
}

/* offset of the first literal the stolen code loads from itself, or len */
static size_t thumb_code_len(const arm_stolen *stolen)
{
    size_t code_len = stolen->len;
    for (size_t off = 0; off + 2 <= code_len;) {
        uint16_t hw[2] = {0};
        memcpy(hw, stolen->src + off, 2);
        size_t n = thumb_len(hw[0]);
        if (off + n > code_len)
            break;
        memcpy(hw, stolen->src + off, n);

        uintptr_t at = stolen->src_vmaddr + off;
        uintptr_t literal = 0;
        if ((hw[0] & 0xf800) == 0x4800)
            literal = ((at + 4) & ~(uintptr_t)3) + (hw[0] & 0xffu) * 4;
        else if (n == 4 && thumb_literal_load_kind(hw[0]) >= 0)
            literal = t32_ldr_lit_target(hw[0], hw[1], at);
        else if (n == 4 && thumb_literal_pair_size(hw[0], hw[1])
            && (hw[0] & 0x80))
            literal = ((at + 4) & ~(uintptr_t)3) + (hw[1] & 0xffu) * 4;
        if (literal > at && literal - stolen->src_vmaddr < code_len)
            code_len = literal - stolen->src_vmaddr;
        off += n;
    }
    return code_len;
}

/* returns the stolen bytes that were relocated, 0 on failure */
static size_t reloc_thumb_code(relo_buf *b, arm_stolen *stolen)
{
    size_t off = 0;
    uint16_t it = 0;
    unsigned it_len = 0;
    unsigned it_at = 0;

    // halfword misaligned site gets a leading Thumb NOP
    if ((stolen->src_vmaddr & 2) && !rb_u16(b, 0xbf00))
        return 0;
    while (off + 2 <= stolen->code_len) {
        uint16_t hw;
        memcpy(&hw, stolen->src + off, sizeof(hw));
        size_t n = thumb_len(hw);
        if (off + n > stolen->code_len)
            break;
        stolen->moved_to[off / 2] = (uint16_t)b->len;
        if (it_at < it_len) {
            if (!reloc_thumb_predicated(b, stolen, off, n, it_cond(it, it_at)))
                return 0;
            it_at++;
        } else if (is_it(hw)) {
            it = hw;
            it_len = it_block_len(hw);
            it_at = 0;
        } else if (!reloc_thumb_insn(b, stolen, off, n)) {
            return 0;
        }
        off += n;
    }
    return it_at == it_len ? off : 0;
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

/* without a register, a branch inside a function may leave any of them live */
static bool emit_a32_b(relo_buf *b, unsigned cond, uint32_t dst)
{
    // LDR<c> PC [PC] ; B over the literal ; literal
    return rb_u32(b, ((uint32_t)cond << 28) | 0x059ff000u)
        && rb_u32(b, 0xea000000u) && rb_u32(b, dst);
}

static bool emit_a32_cond_call(relo_buf *b, unsigned cond, uint32_t dst)
{
    // B<!c> over the call
    return rb_u32(b, ((uint32_t)(cond ^ 1u) << 28) | 0x0a000003u)
        && emit_a32_call(b, dst);
}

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
    // the insn itself moves PC or SP, so a borrowed register can't be restored
    int can_spill = rd != A32_PC && !(used & (1u << A32_SP));

    if (can_spill) {
        used |= 2u << rd; // LDRD and STRD pair
        for (tmp = 0; (used >> tmp) & 1; tmp++)
            ;
        // STR tmp [SP,#-4]!
        if (!rb_u32(b, 0xe52d0004u | (tmp << 12)))
            return false;
    } else if ((used >> A32_IP) & 1) {
        return false;
    }
    uint32_t tmp_in_both_fields = (tmp << 16) | tmp;
    if (!emit_a32_load_imm(b, tmp, pc)
        || !rb_u32(b, (insn & ~pc_fields) | (tmp_in_both_fields & pc_fields)))
        return false;
    // LDR tmp [SP],#4
    return !can_spill || rb_u32(b, 0xe49d0004u | (tmp << 12));
}

/* bytes read by a literal load with an immediate offset, 0 for others */
static size_t a32_literal(uint32_t pc, uint32_t insn, uint32_t *addr)
{
    int is_word = (insn & 0x0f3f0000u) == 0x051f0000u;
    int is_half = (insn & 0x0f5f0090u) == 0x015f0090u && (insn & 0x60);
    int is_double = (insn & 0x0f7f00f0u) == 0x014f00d0u;
    int is_vldr = (insn & 0x0f3f0e00u) == 0x0d1f0a00u;
    uint32_t imm;

    if (is_word)
        imm = insn & 0xfff;
    else if (is_half || is_double)
        imm = ((insn >> 4) & 0xf0) | (insn & 0xf);
    else if (is_vldr)
        imm = (insn & 0xff) * 4;
    else
        return 0;
    int is_add = (insn >> 23) & 1;
    *addr = is_add ? pc + imm : pc - imm;
    return is_vldr || is_double ? 8 : 4;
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
        int is_byte = (insn >> 22) & 1;
        if (rt == A32_PC && is_byte)
            return false;
        unsigned base = rt == A32_PC || rt == A32_SP ? A32_IP : rt;
        return emit_a32_load_imm(b, base, is_add ? pc + imm12 : pc - imm12)
            && rb_u32(b, (is_byte ? 0xe5d00000u : 0xe5900000u) | (base << 16)
                | (rt << 12));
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

static bool reloc_a32(relo_buf *b, const arm_stolen *stolen, uintptr_t pc,
    uint32_t insn)
{
    unsigned cond = (insn >> 28) & 0xf;

    // BLX immediate carries H in bit 24 and the Thumb state in target bit 0
    if ((insn & 0xfe000000u) == 0xfa000000u) {
        uintptr_t dst = a32_blx_imm_target(insn, pc - 8) | 1u;
        return !is_stolen(stolen, dst) && emit_a32_call(b, (uint32_t)dst);
    }

    // B / BL 24 bit signed word offset  PC is +8 in A32
    if ((insn & 0x0e000000u) == 0x0a000000u) {
        uintptr_t dst = a32_b_bl_target(insn, pc - 8);
        int link = (insn & 0x01000000u) != 0;
        if (is_stolen_insn(stolen, dst)) {
            int32_t distance;
            return stolen_distance(stolen, dst, b->len + 8, &distance)
                && rb_u32(b, (insn & 0xff000000u)
                    | (((uint32_t)distance >> 2) & 0x00ffffffu));
        }
        if (!link)
            return emit_a32_b(b, cond, (uint32_t)dst);
        return cond == 0xe ? emit_a32_call(b, (uint32_t)dst)
            : emit_a32_cond_call(b, cond, (uint32_t)dst);
    }

    uint32_t pc_fields = cond == 0xf ? 0 : a32_pc_operands(insn);
    if (pc_fields) {
        uint32_t literal;
        size_t size = a32_literal((uint32_t)pc, insn, &literal);
        // the hook shell overwrites the literal
        if (size && overlaps_stolen(stolen, literal, size))
            return false;
        return reloc_a32_pc_relative(b, (uint32_t)pc, insn, pc_fields);
    }
    return rb_u32(b, insn);
}

static size_t reloc_a32_code(relo_buf *b, arm_stolen *stolen)
{
    size_t off = 0;
    for (; off + 4 <= stolen->code_len; off += 4) {
        uint32_t insn;
        memcpy(&insn, stolen->src + off, 4);
        stolen->moved_to[off / 2] = (uint16_t)b->len;
        if (!reloc_a32(b, stolen, stolen->src_vmaddr + off + 8, insn))
            return 0;
    }
    return off;
}

GPWNAPI bool reloc_arm(uintptr_t src_vmaddr, const void *src, size_t want_len,
    int is_thumb, uint8_t *out, size_t out_cap, gpwn_reloc_result *res)
{
    // rewrite PC relative A32 / Thumb insns for the trampoline
    if (!src || !out || !res || out_cap < 16 || want_len > MAX_STOLEN_LEN)
        return false;
    arm_stolen stolen = {
        .src_vmaddr = src_vmaddr,
        .src = src,
        .len = want_len,
        .code_len = want_len,
    };
    if (is_thumb)
        stolen.code_len = thumb_code_len(&stolen);
    memset(stolen.moved_to, 0xff, sizeof(stolen.moved_to)); // NOT_AN_INSN

    relo_buf b = { .out = out, .cap = out_cap };
    size_t done = 0;
    for (int pass = 0; pass < 2; pass++) {
        stolen.is_final_pass = pass == 1;
        b.len = 0;
        done = is_thumb ? reloc_thumb_code(&b, &stolen)
            : reloc_a32_code(&b, &stolen);
        if (!done)
            return false;
    }
    res->orig_size = done == stolen.code_len ? want_len : done;
    res->reloc_size = b.len;
    return true;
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
        if (thumb_is32(hw1)) {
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
