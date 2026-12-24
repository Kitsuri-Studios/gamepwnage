/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#include "platform.h"

#include <string.h>

#include "arch/aarch64_decode.h"
#include "arch/arm_decode.h"
#include "../arch/x86/insn_layout.h"
#include "arch/x86_decode.h"
#include "mem.h"
#include "proc.h"
#include "steal_check.h"

enum { SCAN_LEN = 4096 };

typedef struct {
    size_t len;
    uintptr_t target;  // of a direct branch or call, 0 when there is none
    uintptr_t literal; // address it loads from, 0 when there is none
    size_t literal_len;
    bool ends_flow;    // nothing continues behind it
    bool is_padding;
    unsigned it_len;   // following insns that are conditional
} flow_insn;

static size_t a64_literal_len(uint32_t inst) {
    unsigned opc = inst >> 30;
    bool is_simd = (inst >> 26) & 1;
    if (is_simd)
        return (size_t)4 << opc;
    return opc == 1 ? 8 : 4;
}

/* vldr s, [pc] or vldr d, [pc]; Thumb and A32 share the encoding */
static bool is_vldr_lit(uint32_t inst) {
    return (inst & 0x0f3f0e00u) == 0x0d1f0a00u;
}

static void set_vldr_lit(uint32_t inst, uintptr_t aligned_pc, flow_insn *out) {
    uintptr_t offset = (inst & 0xffu) * 4;
    bool is_up = (inst >> 23) & 1;
    bool is_double = (inst >> 8) & 1;
    out->literal = is_up ? aligned_pc + offset : aligned_pc - offset;
    out->literal_len = is_double ? 8 : 4;
}

static void flow_a64(uint32_t inst, uintptr_t pc, flow_insn *out) {
    int is_branch_reg = (inst & 0xfe000000u) == 0xd6000000u;
    int is_blr = ((inst >> 21) & 7) == 1;

    if (a64_is_b(inst) || a64_is_bl(inst))
        out->target = a64_b_bl_target(inst, pc);
    else if (a64_is_b_cond(inst))
        out->target = a64_b_cond_target(inst, pc);
    else if (a64_is_cbz(inst))
        out->target = a64_cbz_target(inst, pc);
    else if (a64_is_tbz(inst))
        out->target = a64_tbz_target(inst, pc);
    else if (a64_is_ldr_lit(inst)) {
        out->literal = a64_ldr_lit_target(inst, pc);
        out->literal_len = a64_literal_len(inst);
    }
    out->ends_flow = a64_is_b(inst) || (is_branch_reg && !is_blr);
    out->is_padding = inst == 0xd503201fu || inst == 0;
}

static void flow_a32(uint32_t inst, uintptr_t pc, flow_insn *out) {
    int is_always = (inst >> 28) == 0xe;
    int is_b = a32_is_b_bl(inst) && !a32_is_bl(inst);
    int is_bx = (inst & 0x0ffffff0u) == 0x012fff10u;
    int is_pop_pc = (inst & 0x0e108000u) == 0x08108000u;
    int is_ldr_pc = (inst & 0x0c10f000u) == 0x0410f000u;
    int is_mov_pc = (inst & 0x0feff000u) == 0x01a0f000u;

    if (a32_is_b_bl(inst))
        out->target = a32_b_bl_target(inst, pc);
    else if (is_vldr_lit(inst))
        set_vldr_lit(inst, pc + 8, out);
    else if (a32_is_ldr_lit(inst)) {
        out->literal = a32_ldr_lit_target(inst, pc);
        out->literal_len = 4;
    }
    out->ends_flow = is_always
        && (is_b || is_bx || is_pop_pc || is_ldr_pc || is_mov_pc);
    out->is_padding = inst == 0xe1a00000u || inst == 0xe320f000u || inst == 0;
}

static int32_t sign_extend(uint32_t v, unsigned bits) {
    uint32_t sign = 1u << (bits - 1);
    return (int32_t)((v ^ sign) - sign);
}

static void flow_thumb16(uint16_t hw, uintptr_t pc, flow_insn *out) {
    int is_b_cond = (hw & 0xf000) == 0xd000 && (hw & 0x0e00) != 0x0e00;
    int is_b = (hw & 0xf800) == 0xe000;
    int is_cbz = (hw & 0xf500) == 0xb100;
    int is_bx = (hw & 0xff87) == 0x4700;
    int is_pop_pc = (hw & 0xff00) == 0xbd00;
    int is_mov_pc = (hw & 0xff87) == 0x4687;
    int is_it = (hw & 0xff00) == 0xbf00 && (hw & 0xf) != 0;

    if (is_b_cond)
        out->target = pc + (uintptr_t)(intptr_t)sign_extend((hw & 0xffu) << 1, 9);
    else if (is_b)
        out->target = pc + (uintptr_t)(intptr_t)sign_extend((hw & 0x7ffu) << 1, 12);
    else if (is_cbz)
        out->target = pc + (((hw >> 3) & 0x1fu) << 1 | ((hw >> 3) & 0x40u));
    else if ((hw & 0xf800) == 0x4800) {
        out->literal = (pc & ~(uintptr_t)3) + (hw & 0xffu) * 4;
        out->literal_len = 4;
    } else if (is_it)
        out->it_len = 4 - (unsigned)__builtin_ctz(hw & 0xf);
    out->ends_flow = is_b || is_bx || is_pop_pc || is_mov_pc;
    out->is_padding = hw == 0xbf00 || hw == 0x46c0 || hw == 0;
}

static void flow_thumb32(const uint16_t *hw, uintptr_t at, flow_insn *out) {
    int is_b_cond = (hw[0] & 0xf800) == 0xf000 && (hw[1] & 0xd000) == 0x8000
        && ((hw[0] >> 6) & 0xf) < 14;
    int is_b = t32_is_b(hw[0], hw[1]);
    int is_table_branch = (hw[0] & 0xfff0) == 0xe8d0
        && (hw[1] & 0xffe0) == 0xf000;
    int is_ldr_pc = (hw[0] & 0xff70) == 0xf850 && (hw[1] & 0xf000) == 0xf000;
    int is_pop_pc = (hw[0] & 0xfe50) == 0xe810 && (hw[1] & 0x8000);
    uint32_t inst = (uint32_t)hw[0] << 16 | hw[1];

    if (t32_is_bl(hw[0], hw[1]))
        out->target = t32_bl_target(hw[0], hw[1], at) & ~(uintptr_t)1;
    else if (is_b)
        out->target = t32_b_target(hw[0], hw[1], at) & ~(uintptr_t)1;
    else if (is_b_cond)
        out->target = at + 4 + (uintptr_t)(intptr_t)sign_extend(
            ((hw[0] & 0x400u) << 10) | ((hw[1] & 0x800u) << 8)
            | ((hw[1] & 0x2000u) << 5) | ((hw[0] & 0x3fu) << 12)
            | ((hw[1] & 0x7ffu) << 1), 21);
    else if (is_vldr_lit(inst))
        set_vldr_lit(inst, (at + 4) & ~(uintptr_t)3, out);
    else if (t32_is_ldr_lit(hw[0], hw[1])) {
        out->literal = t32_ldr_lit_target(hw[0], hw[1], at);
        out->literal_len = 4;
    }
    out->ends_flow = is_b || is_table_branch || is_ldr_pc || is_pop_pc;
    out->is_padding = hw[0] == 0xf3af && hw[1] == 0x8000;
}

static bool is_x86_padding(const x86_layout *insn) {
    if (insn->map == X86_MAP_0F)
        return insn->opcode == 0x1f;
    // lea esi, [esi+0] in the forms gas pads ia32 code with
    int is_lea_esi = insn->opcode == 0x8d && (insn->modrm & 0x38) == 0x30
        && ((insn->modrm & 7) == 6 || (insn->modrm & 7) == 4);
    return insn->map == X86_MAP_PRIMARY && (insn->opcode == 0x90
        || insn->opcode == 0xcc || insn->opcode == 0x00 || is_lea_esi);
}

static bool flow_x86(const uint8_t *code, size_t avail, uintptr_t pc,
    bool is_64, flow_insn *out) {
    x86_layout layout;
    gpwn_x86_insn insn;
    if (!x86_read_layout(code, avail, is_64, &layout)
        || !x86_decode(code, avail, is_64, &insn))
        return false;
    out->len = insn.len;
    if (insn.has_rel32)
        out->target = x86_rel_target(pc, insn.len, insn.rel32);
    out->ends_flow = insn.is_jmp || x86_is_ret(&layout);
    out->is_padding = is_x86_padding(&layout);
    return true;
}

/* false when code does not decode */
static bool read_flow(const uint8_t *code, size_t avail, uintptr_t pc,
    gpwn_isa isa, flow_insn *out) {
    memset(out, 0, sizeof(*out));
    if (isa == GPWN_ISA_X64 || isa == GPWN_ISA_X86)
        return flow_x86(code, avail, pc, isa == GPWN_ISA_X64, out);

    uint16_t hw[2] = {0};
    if (avail < sizeof(hw[0]))
        return false;
    memcpy(hw, code, sizeof(hw[0]));
    out->len = isa == GPWN_ISA_THUMB ? thumb_len(hw[0]) : 4;
    if (out->len > avail)
        return false;
    memcpy(hw, code, out->len);
    if (isa == GPWN_ISA_THUMB) {
        if (out->len == 2)
            flow_thumb16(hw[0], pc + 4, out);
        else
            flow_thumb32(hw, pc, out);
        return true;
    }
    uint32_t inst;
    memcpy(&inst, code, sizeof(inst));
    if (isa == GPWN_ISA_ARM)
        flow_a32(inst, pc, out);
    else
        flow_a64(inst, pc, out);
    return true;
}

static bool is_all_padding(const uint8_t *code, size_t from, size_t to,
    size_t avail, gpwn_isa isa) {
    while (from < to) {
        flow_insn insn;
        if (!read_flow(code + from, avail - from, from, isa, &insn)
            || !insn.is_padding)
            return false;
        from += insn.len;
    }
    return true;
}

/* the function runs, or keeps its literals, up to len */
static bool owns_stolen(const uint8_t *code, size_t avail, uintptr_t site,
    size_t len, gpwn_isa isa) {
    uintptr_t used_to = site; // the furthest stolen address it refers to
    unsigned it_left = 0;

    for (size_t off = 0; off < len;) {
        flow_insn insn;
        if (!read_flow(code + off, avail - off, site + off, isa, &insn))
            return true;
        off += insn.len;
        if (insn.target - site < len && insn.target > used_to)
            used_to = insn.target;
        if (insn.literal - site < len && insn.literal > used_to)
            used_to = insn.literal;
        bool is_conditional = it_left > 0;
        it_left = it_left ? it_left - 1 : insn.it_len;
        if (insn.ends_flow && !is_conditional && used_to < site + off)
            return is_all_padding(code, off, len, avail, isa);
    }
    return true;
}

enum { WORD_LEN = 4, SCAN_WORDS = SCAN_LEN / WORD_LEN + 1 };

static void mark_literal(const flow_insn *insn, uintptr_t base,
    bool is_literal[SCAN_WORDS]) {
    for (size_t at = 0; at < insn->literal_len; at += WORD_LEN) {
        uintptr_t word = (insn->literal + at - base) / WORD_LEN;
        if (word < SCAN_WORDS)
            is_literal[word] = true;
    }
}

/* Constants between functions decode as branches, so words that earlier code
 * loads are skipped. */
static bool is_branched_into(const uint8_t *code, size_t avail, uintptr_t site,
    size_t len, gpwn_isa isa) {
    uintptr_t base = site & ~(uintptr_t)(WORD_LEN - 1);
    bool is_literal[SCAN_WORDS] = {false};

    for (size_t off = 0; off < avail;) {
        flow_insn insn;
        size_t word = (site + off - base) / WORD_LEN;
        if (is_literal[word]) {
            off = base + (word + 1) * WORD_LEN - site;
            continue;
        }
        if (!read_flow(code + off, avail - off, site + off, isa, &insn)) {
            off += isa == GPWN_ISA_X64 || isa == GPWN_ISA_X86 ? 1 : 4;
            continue;
        }
        if (off >= len && insn.target > site && insn.target < site + len)
            return true;
        mark_literal(&insn, base, is_literal);
        off += insn.len;
    }
    return false;
}

bool steal_fits(uintptr_t site, size_t len, gpwn_isa isa) {
    uint8_t code[SCAN_LEN];
    uintptr_t map_end = get_map_end(site);
    size_t avail = sizeof(code);
    if (map_end > site && map_end - site < avail)
        avail = map_end - site;
    if (avail < len || !read_mem(code, (void *)site, avail))
        return true;
    return owns_stolen(code, avail, site, len, isa)
        && !is_branched_into(code, avail, site, len, isa);
}
