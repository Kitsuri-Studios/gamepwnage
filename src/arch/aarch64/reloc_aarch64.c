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
#include "mem.h"

#if defined(__aarch64__)

#define A64_MAX_INSNS 64

typedef struct {
    uintptr_t src_vmaddr;
    const uint8_t *src;
    size_t len;      // stolen bytes, code and literals
    size_t code_len; // the leading part of len that is code
    size_t moved_to[A64_MAX_INSNS]; // output offset of each stolen insn
} a64_stolen;

static int32_t sx(int32_t v, int bits)
{
    int32_t m = 1 << (bits - 1);
    return (v ^ m) - m;
}

static bool emit_u32(uint8_t *out, size_t cap, size_t *len, uint32_t v)
{
    if (out) {
        if (*len + 4 > cap)
            return false;
        memcpy(out + *len, &v, 4);
    }
    *len += 4;
    return true;
}

static bool emit_u64(uint8_t *out, size_t cap, size_t *len, uint64_t v)
{
    if (out) {
        if (*len + 8 > cap)
            return false;
        memcpy(out + *len, &v, 8);
    }
    *len += 8;
    return true;
}


static bool emit_ldr64_br(uint8_t *out, size_t cap, size_t *len, uint64_t dst, int link)
{
    // a linked call returns onto a branch that skips the embedded target
    if (link) {
        if (!emit_u32(out, cap, len, 0x58000051u | (3u << 5)))
            return false;
        if (!emit_u32(out, cap, len, 0xd63f0220u))
            return false;
        if (!emit_u32(out, cap, len, 0x14000003u))
            return false;
        return emit_u64(out, cap, len, dst);
    }
    // LDR X17 [PC,#8] then BR X17 with the absolute target
    if (!emit_u32(out, cap, len, 0x58000051u | (2u << 5)))
        return false;
    if (!emit_u32(out, cap, len, 0xd61f0220u))
        return false;
    return emit_u64(out, cap, len, dst);
}


static bool emit_ldr64_imm(uint8_t *out, size_t cap, size_t *len, unsigned rt, uint64_t val)
{
    // LDR Xt literal then B over the embedded 64 bit immediate
    if (!emit_u32(out, cap, len, 0x58000000u | (rt & 31u) | (2u << 5)))
        return false;
    if (!emit_u32(out, cap, len, 0x14000003u))
        return false;
    return emit_u64(out, cap, len, val);
}


static bool emit_ldr32_imm(uint8_t *out, size_t cap, size_t *len, unsigned rt, uint32_t val)
{
    // LDR Wt literal then B over the embedded 32 bit immediate
    if (!emit_u32(out, cap, len, 0x18000000u | (rt & 31u) | (2u << 5)))
        return false;
    if (!emit_u32(out, cap, len, 0x14000002u))
        return false;
    return emit_u32(out, cap, len, val);
}

static bool emit_bytes(uint8_t *out, size_t cap, size_t *len, const void *p, size_t n)
{
    if (out) {
        if (*len + n > cap)
            return false;
        memcpy(out + *len, p, n);
    }
    *len += n;
    return true;
}


static bool emit_ldr_abs_reload(uint8_t *out, size_t cap, size_t *len,
    unsigned rt, uint64_t addr, int kind)
{
    // LDR abs address into a temp then LDR/LDRSW/LDR S/D/Q from that address
    int is_gpr = kind <= 2 && rt != 31;
    unsigned tmp = is_gpr ? rt : 17;
    if (!emit_u32(out, cap, len, 0x58000000u | (tmp & 31u) | (2u << 5)))
        return false;
    if (!emit_u32(out, cap, len, 0x14000003u))
        return false;
    if (!emit_u64(out, cap, len, addr))
        return false;
    uint32_t ldr;
    switch (kind) {
    case 0: ldr = 0xb9400000u | ((tmp & 31u) << 5) | (rt & 31u); break;
    case 1: ldr = 0xf9400000u | ((tmp & 31u) << 5) | (rt & 31u); break;
    case 2: ldr = 0xb9800000u | ((tmp & 31u) << 5) | (rt & 31u); break;
    case 3: ldr = 0xbd400000u | ((tmp & 31u) << 5) | (rt & 31u); break;
    case 4: ldr = 0xfd400000u | ((tmp & 31u) << 5) | (rt & 31u); break;
    case 5: ldr = 0x3dc00000u | ((tmp & 31u) << 5) | (rt & 31u); break;
    default: return false;
    }
    return emit_u32(out, cap, len, ldr);
}

static int pool_inside(uintptr_t addr, size_t n, uintptr_t base, size_t len)
{
    return addr >= base && addr + n <= base + len;
}

static int pool_overlaps(uintptr_t addr, size_t n, uintptr_t base, size_t len)
{
    return addr < base + len && addr + n > base;
}

static bool fetch_bytes(uintptr_t addr, uintptr_t src_vmaddr,
    const uint8_t *src, size_t src_len, void *dst, size_t n)
{
    if (pool_inside(addr, n, src_vmaddr, src_len)) {
        memcpy(dst, src + (addr - src_vmaddr), n);
        return true;
    }
    return read_mem(dst, (void *)addr, n);
}

static bool is_stolen_insn(const a64_stolen *stolen, uintptr_t addr)
{
    return addr - stolen->src_vmaddr < stolen->code_len;
}

/* The branch insn with its offset field at shift redirected to the relocated
 * copy of a stolen insn. It stays PC relative because the caller may copy the
 * output elsewhere. */
static bool emit_stolen_branch(uint8_t *out, size_t cap, size_t *len,
    uint32_t inst, unsigned shift, unsigned bits, const a64_stolen *stolen,
    uintptr_t dst)
{
    size_t to = stolen->moved_to[(dst - stolen->src_vmaddr) / 4];
    uint32_t field = ((1u << bits) - 1) << shift;
    uint32_t words = (uint32_t)(((int64_t)to - (int64_t)*len) / 4);
    return emit_u32(out, cap, len,
        (inst & ~field) | ((words << shift) & field));
}

static bool a64_emit_one(uint8_t *out, size_t cap, size_t *len,
    uintptr_t pc, uint32_t inst, const a64_stolen *stolen)
{
    uintptr_t src_vmaddr = stolen->src_vmaddr;
    const uint8_t *s = stolen->src;
    size_t want_len = stolen->len;

    // B / BL 26 bit signed word offset
    if ((inst & 0x7c000000u) == 0x14000000u) {
        int64_t imm = (int64_t)sx(inst & 0x03ffffff, 26) << 2;
        uintptr_t dst = pc + (uintptr_t)imm;
        int link = (inst & 0x80000000u) != 0;
        if (is_stolen_insn(stolen, dst))
            return emit_stolen_branch(out, cap, len, inst, 0, 26, stolen, dst);
        return emit_ldr64_br(out, cap, len, dst, link);
    }

    // B.cond / BC.cond 19 bit signed offset
    if ((inst & 0xff000000u) == 0x54000000u) {
        int64_t imm = (int64_t)sx((inst >> 5) & 0x7ffff, 19) << 2;
        uintptr_t dst = pc + (uintptr_t)imm;
        if (is_stolen_insn(stolen, dst))
            return emit_stolen_branch(out, cap, len, inst, 5, 19, stolen, dst);
        if (!emit_u32(out, cap, len, 0x54000000u | (inst & 0x1f) | (2 << 5)))
            return false;
        if (!emit_u32(out, cap, len, 0x14000005u))
            return false;
        return emit_ldr64_br(out, cap, len, dst, 0);
    }

    // CBZ / CBNZ 19 bit signed offset
    if ((inst & 0x7e000000u) == 0x34000000u) {
        int64_t imm = (int64_t)sx((inst >> 5) & 0x7ffff, 19) << 2;
        uintptr_t dst = pc + (uintptr_t)imm;
        unsigned rt = inst & 0x1f;
        uint32_t sf_op = inst & 0x81000000u;
        if (is_stolen_insn(stolen, dst))
            return emit_stolen_branch(out, cap, len, inst, 5, 19, stolen, dst);
        if (!emit_u32(out, cap, len, 0x34000040u | sf_op | (rt) | (2 << 5)))
            return false;
        if (!emit_u32(out, cap, len, 0x14000005u))
            return false;
        return emit_ldr64_br(out, cap, len, dst, 0);
    }

    // TBZ / TBNZ 14 bit signed offset
    if ((inst & 0x7e000000u) == 0x36000000u) {
        int64_t imm = (int64_t)sx((inst >> 5) & 0x3fff, 14) << 2;
        uintptr_t dst = pc + (uintptr_t)imm;
        uint32_t test_bit = inst & 0xfff8001fu;
        if (is_stolen_insn(stolen, dst))
            return emit_stolen_branch(out, cap, len, inst, 5, 14, stolen, dst);
        if (!emit_u32(out, cap, len, test_bit | (2 << 5)))
            return false;
        if (!emit_u32(out, cap, len, 0x14000005u))
            return false;
        return emit_ldr64_br(out, cap, len, dst, 0);
    }

    // ADR 21 bit signed byte offset into Rd
    if ((inst & 0x9f000000u) == 0x10000000u) {
        unsigned rd = inst & 0x1f;
        int64_t imm = ((int64_t)((inst >> 29) & 3) | ((int64_t)((inst >> 5) & 0x7ffff) << 2));
        imm = sx((int32_t)imm, 21);
        uintptr_t dst = pc + (uintptr_t)imm;
        // the hook shell overwrites what this pointer refers to
        if (dst != src_vmaddr && dst - src_vmaddr < want_len)
            return false;
        return emit_ldr64_imm(out, cap, len, rd, dst);
    }

    // ADRP page number into Rd 4K pages signed 21 bit
    if ((inst & 0x9f000000u) == 0x90000000u) {
        unsigned rd = inst & 0x1f;
        int64_t immhi = (inst >> 5) & 0x7ffff;
        int64_t immlo = (inst >> 29) & 3;
        int64_t imm = sx((int32_t)((immhi << 2) | immlo), 21) << 12;
        uintptr_t dst = (pc & ~0xfffull) + (uintptr_t)imm;
        return emit_ldr64_imm(out, cap, len, rd, dst);
    }

    // LDR / LDRSW literal 19 bit signed word offset
    if ((inst & 0x3f000000u) == 0x18000000u) {
        unsigned rt = inst & 0x1f;
        int64_t imm = (int64_t)sx((inst >> 5) & 0x7ffff, 19) << 2;
        uintptr_t addr = pc + (uintptr_t)imm;
        unsigned opc = (inst >> 30) & 3;
        size_t n = (opc == 1) ? 8 : 4;
        if (opc == 3)
            return emit_u32(out, cap, len, 0xd503201fu);
        if (rt == 31 && opc == 2)
            return emit_u32(out, cap, len, 0xd503201fu);
        if (!pool_overlaps(addr, n, src_vmaddr, want_len)) {
            int kind = opc == 0 ? 0 : opc == 1 ? 1 : 2;
            return emit_ldr_abs_reload(out, cap, len, rt, addr, kind);
        }
        if (opc == 0) {
            uint32_t v = 0;
            if (out && !fetch_bytes(addr, src_vmaddr, s, want_len, &v, 4))
                return false;
            return emit_ldr32_imm(out, cap, len, rt, v);
        }
        if (opc == 1) {
            uint64_t v = 0;
            if (out && !fetch_bytes(addr, src_vmaddr, s, want_len, &v, 8))
                return false;
            return emit_ldr64_imm(out, cap, len, rt, v);
        }
        {
            int32_t v = 0;
            uint32_t sxtw = 0x93407c00u | ((rt & 31u) << 5) | (rt & 31u);
            if (out && !fetch_bytes(addr, src_vmaddr, s, want_len, &v, 4))
                return false;
            if (!emit_ldr32_imm(out, cap, len, rt, (uint32_t)v))
                return false;
            return emit_u32(out, cap, len, sxtw);
        }
    }

    // LDR S/D/Q literal floating point or SIMD
    if ((inst & 0x3f000000u) == 0x1c000000u) {
        unsigned rt = inst & 0x1f;
        int64_t imm = (int64_t)sx((inst >> 5) & 0x7ffff, 19) << 2;
        uintptr_t addr = pc + (uintptr_t)imm;
        unsigned opc = (inst >> 30) & 3;
        size_t n = opc == 0 ? 4 : opc == 1 ? 8 : 16;
        if (opc > 2)
            return false;
        if (!pool_overlaps(addr, n, src_vmaddr, want_len))
            return emit_ldr_abs_reload(out, cap, len, rt, addr, 3 + (int)opc);
        {
            uint8_t v[16] = {0};
            uint32_t ldr = 0x1c000000u | ((opc & 3u) << 30) | (rt & 31u) | (2u << 5);
            if (out && !fetch_bytes(addr, src_vmaddr, s, want_len, v, n))
                return false;
            if (n == 4) {
                if (!emit_u32(out, cap, len, ldr) ||
                    !emit_u32(out, cap, len, 0x14000002u) ||
                    !emit_bytes(out, cap, len, v, 4))
                    return false;
            } else if (n == 8) {
                if (!emit_u32(out, cap, len, ldr) ||
                    !emit_u32(out, cap, len, 0x14000003u) ||
                    !emit_bytes(out, cap, len, v, 8))
                    return false;
            } else {
                if (!emit_u32(out, cap, len, ldr) ||
                    !emit_u32(out, cap, len, 0x14000005u) ||
                    !emit_bytes(out, cap, len, v, 16))
                    return false;
            }
            return true;
        }
    }

    // non PC relative insn copy as is
    return emit_u32(out, cap, len, inst);
}

GPWNAPI bool reloc_aarch64(uintptr_t src_vmaddr, const void *src, size_t want_len,
    uint8_t *out, size_t out_cap, gpwn_reloc_result *res)
{
    // rewrite PC relative insns so they still work from the trampoline
    if (!src || !out || !res || want_len < 4 || out_cap < 16)
        return false;
    if (src_vmaddr & 3)
        return false;
    size_t i = 0;
    const uint8_t *s = (const uint8_t *)src;
    size_t code_len = want_len;

    // a forward literal load marks the first stolen byte that is data
    while (i + 4 <= code_len) {
        uint32_t inst;
        memcpy(&inst, s + i, 4);
        uintptr_t pc = src_vmaddr + i;
        uintptr_t addr = 0;
        int literal = 0;

        if ((inst & 0x3f000000u) == 0x18000000u) {
            unsigned opc = (inst >> 30) & 3;
            if (opc < 3 && !((inst & 0x1f) == 31 && opc == 2)) {
                addr = pc + (uintptr_t)((int64_t)sx((inst >> 5) & 0x7ffff, 19) << 2);
                literal = 1;
            }
        } else if ((inst & 0x3f000000u) == 0x1c000000u) {
            if (((inst >> 30) & 3) < 3) {
                addr = pc + (uintptr_t)((int64_t)sx((inst >> 5) & 0x7ffff, 19) << 2);
                literal = 1;
            }
        }
        if (literal && addr > pc && addr >= src_vmaddr
                && addr < src_vmaddr + want_len) {
            size_t off = (size_t)(addr - src_vmaddr);
            if (off < code_len)
                code_len = off;
        }
        i += 4;
    }

    if (code_len % 4 != 0 || code_len / 4 > A64_MAX_INSNS)
        return false;
    a64_stolen stolen = {
        .src_vmaddr = src_vmaddr,
        .src = s,
        .len = want_len,
        .code_len = code_len,
    };

    // first pass only finds where each insn ends up
    size_t len = 0;
    for (int pass = 0; pass < 2; pass++) {
        uint8_t *dst = pass == 0 ? NULL : out;
        len = 0;
        for (i = 0; i < code_len; i += 4) {
            uint32_t inst;
            memcpy(&inst, s + i, 4);
            stolen.moved_to[i / 4] = len;
            if (!a64_emit_one(dst, out_cap, &len, src_vmaddr + i, inst,
                    &stolen))
                return false;
        }
    }

    res->orig_size = want_len;
    res->reloc_size = len;
    return true;
}

// LDR X17 / BR X17 jump back to the insn after the stolen range
GPWNAPI bool reloc_aarch64_emit_jumpback(uint8_t *out, size_t out_cap,
    size_t *inout_len, uintptr_t continue_addr)
{
    if (!out || !inout_len)
        return false;
    return emit_ldr64_br(out, out_cap, inout_len, continue_addr, 0);
}

#endif
