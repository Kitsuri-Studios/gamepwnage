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

#if defined(__aarch64__)

static int32_t sx(int32_t v, int bits)
{
    int32_t m = 1 << (bits - 1);
    return (v ^ m) - m;
}

static bool emit_u32(uint8_t *out, size_t cap, size_t *len, uint32_t v)
{
    if (*len + 4 > cap)
        return false;
    memcpy(out + *len, &v, 4);
    *len += 4;
    return true;
}

static bool emit_u64(uint8_t *out, size_t cap, size_t *len, uint64_t v)
{
    if (*len + 8 > cap)
        return false;
    memcpy(out + *len, &v, 8);
    *len += 8;
    return true;
}


static bool emit_ldr64_br(uint8_t *out, size_t cap, size_t *len, uint64_t dst, int link)
{
    // LDR X17 [PC,#8] then BR X17 or BLR X17 with the absolute target
    if (!emit_u32(out, cap, len, 0x58000051u | (2u << 5)))
        return false;
    if (!emit_u32(out, cap, len, link ? 0xd63f0220u : 0xd61f0220u))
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
    if (*len + n > cap)
        return false;
    memcpy(out + *len, p, n);
    *len += n;
    return true;
}


static bool emit_ldr_abs_reload(uint8_t *out, size_t cap, size_t *len,
    unsigned rt, uint64_t addr, int kind)
{
    // LDR abs address into a temp then LDR/LDRSW/LDR S/D/Q from that address
    unsigned tmp = 17;
    if (rt == 17 && kind <= 2)
        tmp = 16;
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

static bool fetch_bytes(uintptr_t addr, uintptr_t src_vmaddr,
    const uint8_t *src, size_t src_len, void *dst, size_t n)
{
    if (pool_inside(addr, n, src_vmaddr, src_len)) {
        memcpy(dst, src + (addr - src_vmaddr), n);
        return true;
    }
    memcpy(dst, (const void *)addr, n);
    return true;
}

GPWNAPI bool gpwn_reloc_aarch64(uintptr_t src_vmaddr, const void *src, size_t want_len,
    uint8_t *out, size_t out_cap, gpwn_reloc_result *res)
{
    // rewrite PC relative insns so they still work from the trampoline
    if (!src || !out || !res || want_len < 4 || out_cap < 16)
        return false;
    size_t len = 0;
    size_t i = 0;
    const uint8_t *s = (const uint8_t *)src;

    while (i + 4 <= want_len) {
        uint32_t inst;
        memcpy(&inst, s + i, 4);
        uintptr_t pc = src_vmaddr + i;

        // B / BL 26 bit signed word offset
        if ((inst & 0x7c000000u) == 0x14000000u) {
            int64_t imm = (int64_t)sx(inst & 0x03ffffff, 26) << 2;
            uintptr_t dst = pc + (uintptr_t)imm;
            int link = (inst & 0x80000000u) != 0;
            if (!emit_ldr64_br(out, out_cap, &len, dst, link))
                return false;
            i += 4;
            continue;
        }

        // B.cond 19 bit signed offset
        if ((inst & 0xff000010u) == 0x54000000u) {
            int64_t imm = (int64_t)sx((inst >> 5) & 0x7ffff, 19) << 2;
            uintptr_t dst = pc + (uintptr_t)imm;
            unsigned cond = inst & 0xf;
            if (!emit_u32(out, out_cap, &len, 0x54000040u | cond | (2 << 5)))
                return false;
            if (!emit_u32(out, out_cap, &len, 0x14000005u))
                return false;
            if (!emit_ldr64_br(out, out_cap, &len, dst, 0))
                return false;
            i += 4;
            continue;
        }

        // CBZ / CBNZ 19 bit signed offset
        if ((inst & 0x7e000000u) == 0x34000000u) {
            int64_t imm = (int64_t)sx((inst >> 5) & 0x7ffff, 19) << 2;
            uintptr_t dst = pc + (uintptr_t)imm;
            unsigned rt = inst & 0x1f;
            uint32_t sf_op = inst & 0x81000000u;
            if (!emit_u32(out, out_cap, &len, 0x34000040u | sf_op | (rt) | (2 << 5)))
                return false;
            if (!emit_u32(out, out_cap, &len, 0x14000005u))
                return false;
            if (!emit_ldr64_br(out, out_cap, &len, dst, 0))
                return false;
            i += 4;
            continue;
        }

        // TBZ / TBNZ 14 bit signed offset
        if ((inst & 0x7e000000u) == 0x36000000u) {
            int64_t imm = (int64_t)sx((inst >> 5) & 0x3fff, 14) << 2;
            uintptr_t dst = pc + (uintptr_t)imm;
            unsigned rt = inst & 0x1f;
            unsigned bit = ((inst >> 19) & 0x1f) | ((inst >> 26) & 0x20);
            uint32_t op = inst & 0x01000000u;
            if (!emit_u32(out, out_cap, &len,
                    0x36000040u | op | (rt) | ((bit & 0x1f) << 19) | (((bit >> 5) & 1) << 31) | (2 << 5)))
                return false;
            if (!emit_u32(out, out_cap, &len, 0x14000005u))
                return false;
            if (!emit_ldr64_br(out, out_cap, &len, dst, 0))
                return false;
            i += 4;
            continue;
        }

        // ADR 21 bit signed byte offset into Rd
        if ((inst & 0x9f000000u) == 0x10000000u) {
            unsigned rd = inst & 0x1f;
            int64_t imm = ((int64_t)((inst >> 29) & 3) | ((int64_t)((inst >> 5) & 0x7ffff) << 2));
            imm = sx((int32_t)imm, 21);
            uintptr_t dst = pc + (uintptr_t)imm;
            if (!emit_ldr64_imm(out, out_cap, &len, rd, dst))
                return false;
            i += 4;
            continue;
        }

        // ADRP page number into Rd 4K pages signed 21 bit
        if ((inst & 0x9f000000u) == 0x90000000u) {
            unsigned rd = inst & 0x1f;
            int64_t immhi = (inst >> 5) & 0x7ffff;
            int64_t immlo = (inst >> 29) & 3;
            int64_t imm = sx((int32_t)((immhi << 2) | immlo), 21) << 12;
            uintptr_t dst = (pc & ~0xfffull) + (uintptr_t)imm;
            if (!emit_ldr64_imm(out, out_cap, &len, rd, dst))
                return false;
            i += 4;
            continue;
        }

        // LDR / LDRSW literal 19 bit signed word offset
        if ((inst & 0x3f000000u) == 0x18000000u) {
            unsigned rt = inst & 0x1f;
            int64_t imm = (int64_t)sx((inst >> 5) & 0x7ffff, 19) << 2;
            uintptr_t addr = pc + (uintptr_t)imm;
            unsigned opc = (inst >> 30) & 3;
            size_t n = (opc == 1) ? 8 : 4;
            // PRFM literal becomes NOP here
            if (opc == 3) {
                if (!emit_u32(out, out_cap, &len, 0xd503201fu))
                    return false;
                i += 4;
                continue;
            }
            if (rt == 31 && opc == 2) {
                if (!emit_u32(out, out_cap, &len, 0xd503201fu))
                    return false;
                i += 4;
                continue;
            }
            if (!pool_inside(addr, n, src_vmaddr, want_len)) {
                int kind = opc == 0 ? 0 : opc == 1 ? 1 : 2;
                if (!emit_ldr_abs_reload(out, out_cap, &len, rt, addr, kind))
                    return false;
            } else if (opc == 0) {
                uint32_t v = 0;
                if (!fetch_bytes(addr, src_vmaddr, s, want_len, &v, 4))
                    return false;
                if (!emit_ldr32_imm(out, out_cap, &len, rt, v))
                    return false;
            } else if (opc == 1) {
                uint64_t v = 0;
                if (!fetch_bytes(addr, src_vmaddr, s, want_len, &v, 8))
                    return false;
                if (!emit_ldr64_imm(out, out_cap, &len, rt, v))
                    return false;
            } else {
                int32_t v = 0;
                if (!fetch_bytes(addr, src_vmaddr, s, want_len, &v, 4))
                    return false;
                if (!emit_ldr32_imm(out, out_cap, &len, rt, (uint32_t)v))
                    return false;
                uint32_t sxtw = 0x93407c00u | ((rt & 31u) << 5) | (rt & 31u);
                if (!emit_u32(out, out_cap, &len, sxtw))
                    return false;
            }
            i += 4;
            continue;
        }

        // LDR S/D/Q literal floating point or SIMD
        if ((inst & 0x3f000000u) == 0x1c000000u) {
            unsigned rt = inst & 0x1f;
            int64_t imm = (int64_t)sx((inst >> 5) & 0x7ffff, 19) << 2;
            uintptr_t addr = pc + (uintptr_t)imm;
            unsigned opc = (inst >> 30) & 3;
            if (opc > 2)
                return false;
            size_t n = opc == 0 ? 4 : opc == 1 ? 8 : 16;
            if (!pool_inside(addr, n, src_vmaddr, want_len)) {
                if (!emit_ldr_abs_reload(out, out_cap, &len, rt, addr, 3 + (int)opc))
                    return false;
            } else {
                uint8_t v[16] = {0};
                if (!fetch_bytes(addr, src_vmaddr, s, want_len, v, n))
                    return false;
                uint32_t ldr = 0x1c000000u | ((opc & 3u) << 30) | (rt & 31u) | (2u << 5);
                if (n == 4) {
                    if (!emit_u32(out, out_cap, &len, ldr) ||
                        !emit_u32(out, out_cap, &len, 0x14000002u) ||
                        !emit_bytes(out, out_cap, &len, v, 4))
                        return false;
                } else if (n == 8) {
                    if (!emit_u32(out, out_cap, &len, ldr) ||
                        !emit_u32(out, out_cap, &len, 0x14000003u) ||
                        !emit_bytes(out, out_cap, &len, v, 8))
                        return false;
                } else {
                    if (!emit_u32(out, out_cap, &len, ldr) ||
                        !emit_u32(out, out_cap, &len, 0x14000005u) ||
                        !emit_bytes(out, out_cap, &len, v, 16))
                        return false;
                }
            }
            i += 4;
            continue;
        }

        // non PC relative insn copy as is
        if (!emit_u32(out, out_cap, &len, inst))
            return false;
        i += 4;
    }

    res->orig_size = i;
    res->reloc_size = len;
    return i > 0;
}

// LDR X17 / BR X17 jump back to the insn after the stolen range
GPWNAPI bool gpwn_reloc_aarch64_emit_jumpback(uint8_t *out, size_t out_cap,
    size_t *inout_len, uintptr_t continue_addr)
{
    if (!out || !inout_len)
        return false;
    return emit_ldr64_br(out, out_cap, inout_len, continue_addr, 0);
}

#endif
