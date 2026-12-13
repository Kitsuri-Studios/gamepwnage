/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#include "platform.h"

#include <string.h>

#include "fnwalk.h"
#include "proc.h"
#include "memscan.h"
#include "arch/aarch64_prologue.h"
#include "arch/aarch64_decode.h"
#include "arch/arm_prologue.h"
#include "arch/arm_decode.h"
#include "arch/x86_prologue.h"
#include "arch/x86_decode.h"

static gpwn_isa isa_norm(gpwn_isa isa) {
    if (isa == GPWN_ISA_HOST)
        return isa_host();
    return isa;
}

/* thumb fn ptrs set the low bit. reading at that address is off by one. */
static uintptr_t code_addr(const void *fn, gpwn_isa isa) {
    uintptr_t p = (uintptr_t)fn;
    if (isa == GPWN_ISA_THUMB)
        p &= ~1ull;
    return p;
}

static size_t clamp(const void *fn, size_t want) {
    if (!fn || !want)
        return 0;
    uintptr_t start = (uintptr_t)fn & ~1ull;
    uintptr_t end = get_map_end(start);
    if (!end)
        return want;
    if (end <= start)
        return 0;
    size_t room = (size_t)(end - start);
    return want < room ? want : room;
}

static int is_prol_a64(const uint8_t *p, size_t avail) {
    if (avail < 4)
        return 0;
    /* prologue is a short window, not one insn. sub then stp both count. */
    uint32_t words[12];
    size_t n = avail / 4;
    if (n > 12)
        n = 12;
    memcpy(words, p, n * 4);
    return a64_prol_kind(words, n) != GPWN_A64_PROL_NONE;
}

static int is_prol_a32(const uint8_t *p, size_t avail) {
    if (avail < 4)
        return 0;
    uint32_t w;
    memcpy(&w, p, 4);
    return a32_prol_kind(w) != GPWN_ARM_PROL_NONE;
}

static int is_prol_thumb(const uint8_t *p, size_t avail) {
    if (avail < 2)
        return 0;
    uint16_t hw[2];
    size_t n = avail >= 4 ? 2 : 1;
    memcpy(hw, p, n * 2);
    return thumb_prol_kind(hw, n) != GPWN_ARM_PROL_NONE;
}

static int is_prol_x86(const uint8_t *p, size_t avail, int is_64) {
    return x86_prol_kind(p, avail, is_64) != GPWN_X86_PROL_NONE;
}

GPWNAPI int is_prologue(const void *code, size_t avail, gpwn_isa isa) {
    if (!code || !avail)
        return 0;
    isa = isa_norm(isa);
    const uint8_t *p = (const uint8_t *)code;
    switch (isa) {
    case GPWN_ISA_AARCH64:
        return is_prol_a64(p, avail);
    case GPWN_ISA_ARM:
        return is_prol_a32(p, avail);
    case GPWN_ISA_THUMB:
        return is_prol_thumb(p, avail);
    case GPWN_ISA_X64:
        return is_prol_x86(p, avail, 1);
    case GPWN_ISA_X86:
        return is_prol_x86(p, avail, 0);
    default:
        return 0;
    }
}

static size_t code_step(gpwn_isa isa) {    switch (isa) {
    case GPWN_ISA_THUMB:
        return 2;
    case GPWN_ISA_X86:
    case GPWN_ISA_X64:
        return 1;
    default:
        return 4;
    }
}

GPWNAPI void *fn_start(const void *site, size_t max_back, gpwn_isa isa) {
    if (!site)
        return NULL;
    isa = isa_norm(isa);
    if (!max_back)
        max_back = 0x1000;
    size_t step = code_step(isa);
    uintptr_t at = code_addr(site, isa);
    if (isa == GPWN_ISA_AARCH64 || isa == GPWN_ISA_ARM)
        at &= ~3ull;

    uintptr_t map_end = get_map_end(at);
    for (size_t off = 0; off <= max_back; off += step) {
        uintptr_t cand = at - off;
        if (map_end && get_map_end(cand) != map_end)
            break;
        size_t want = 48;
        size_t avail = want;
        if (map_end && cand + want > map_end)
            avail = (size_t)(map_end - cand);
        if (!avail)
            break;
        if (is_prologue((const void *)cand, avail, isa))
            return (void *)cand;
    }
    return NULL;
}

GPWNAPI void *fn_next(const void *fn, size_t max_fwd, gpwn_isa isa) {
    if (!fn)
        return NULL;
    isa = isa_norm(isa);
    if (!max_fwd)
        max_fwd = 0x10000;
    uintptr_t base = code_addr(fn, isa);
    const uint8_t *bp = (const uint8_t *)base;
    max_fwd = clamp((const void *)base, max_fwd);
    if (!max_fwd)
        return NULL;
    size_t step = code_step(isa);
    size_t start = step;
    if (isa == GPWN_ISA_AARCH64 || isa == GPWN_ISA_ARM)
        start = 4;
    else if (isa == GPWN_ISA_THUMB)
        start = 2;
    else if (isa == GPWN_ISA_X64 || isa == GPWN_ISA_X86) {
        gpwn_x86_prol k = x86_prol_kind(bp, 16, isa == GPWN_ISA_X64);
        size_t pl = x86_prol_len(k, isa == GPWN_ISA_X64);
        start = pl ? pl : 1;
    }

    for (size_t off = start; off < max_fwd; off += step) {
        const uint8_t *p = bp + off;
        size_t avail = max_fwd - off;
        if (avail > 16)
            avail = 16;
        if (is_prologue(p, avail, isa))
            return (void *)(base + off);
    }
    return NULL;
}

GPWNAPI size_t fn_size(const void *fn, size_t max_fwd, gpwn_isa isa) {
    if (!fn)
        return 0;
    isa = isa_norm(isa);
    if (!max_fwd)
        max_fwd = 0x10000;
    uintptr_t base = code_addr(fn, isa);
    void *n = fn_next((const void *)base, max_fwd, isa);
    if (!n)
        return 0;
    return (size_t)((uintptr_t)n - base);
}

static size_t collect_bls_a64(const uint8_t *fn, size_t fn_len,
    gpwn_xref *out, size_t max) {
    size_t n = 0;
    size_t ninsn = fn_len / 4;
    uintptr_t start = (uintptr_t)fn;

    for (size_t i = 0; i < ninsn && n < max; i++) {
        uint32_t inst;
        memcpy(&inst, fn + i * 4, 4);
        if (!a64_is_bl(inst))
            continue;
        uintptr_t pc = start + i * 4;
        uintptr_t tgt = a64_b_bl_target(inst, pc);
        out[n].site = (void *)pc;
        out[n].target = (void *)tgt;
        out[n].kind = GPWN_XREF_BL;
        n++;
    }
    return n;
}

static size_t collect_bls_a32(const uint8_t *fn, size_t fn_len,
    gpwn_xref *out, size_t max) {
    size_t n = 0;
    size_t ninsn = fn_len / 4;
    for (size_t i = 0; i < ninsn && n < max; i++) {
        uint32_t inst;
        memcpy(&inst, fn + i * 4, 4);
        uintptr_t pc = (uintptr_t)fn + i * 4;
        if (a32_is_bl(inst)) {
            out[n].site = (void *)pc;
            out[n].target = (void *)a32_b_bl_target(inst, pc);
            out[n].kind = GPWN_XREF_BL;
            n++;
        } else if (a32_is_blx_imm(inst)) {
            out[n].site = (void *)pc;
            out[n].target = (void *)a32_blx_imm_target(inst, pc);
            out[n].kind = GPWN_XREF_BL;
            n++;
        }
    }
    return n;
}

static size_t collect_bls_thumb(const uint8_t *fn, size_t fn_len,
    gpwn_xref *out, size_t max) {
    size_t n = 0;
    for (size_t off = 0; off + 2 <= fn_len && n < max; ) {
        uint16_t hw1;
        memcpy(&hw1, fn + off, 2);
        uintptr_t pc = (uintptr_t)fn + off;
        if (thumb_is32(hw1)) {
            if (off + 4 > fn_len)
                break;
            uint16_t hw2;
            memcpy(&hw2, fn + off + 2, 2);
            if (t32_is_bl(hw1, hw2)) {
                out[n].site = (void *)pc;
                out[n].target = (void *)t32_bl_target(hw1, hw2, pc);
                out[n].kind = GPWN_XREF_BL;
                n++;
            }
            off += 4;
        } else {
            off += 2;
        }
    }
    return n;
}

static size_t collect_bls_x86(const uint8_t *fn, size_t fn_len, int is_64,
    gpwn_xref *out, size_t max) {
    size_t n = 0;
    for (size_t off = 0; off < fn_len && n < max; ) {
        gpwn_x86_insn insn;
        if (!x86_decode(fn + off, fn_len - off, is_64, &insn) || !insn.len) {
            off++;
            continue;
        }
        if (insn.is_call && insn.has_rel32 && !insn.is_indirect) {
            uintptr_t pc = (uintptr_t)fn + off;
            out[n].site = (void *)pc;
            out[n].target = (void *)x86_rel_target(pc, insn.len, insn.rel32);
            out[n].kind = GPWN_XREF_BL;
            n++;
        }
        off += insn.len;
    }
    return n;
}

GPWNAPI size_t fn_bls(const void *fn, size_t fn_len, gpwn_isa isa,
    gpwn_xref *out, size_t max) {
    if (!fn || !fn_len || !out || !max)
        return 0;
    isa = isa_norm(isa);
    const uint8_t *p = (const uint8_t *)code_addr(fn, isa);
    switch (isa) {
    case GPWN_ISA_AARCH64:
        return collect_bls_a64(p, fn_len, out, max);
    case GPWN_ISA_ARM:
        return collect_bls_a32(p, fn_len, out, max);
    case GPWN_ISA_THUMB:
        return collect_bls_thumb(p, fn_len, out, max);
    case GPWN_ISA_X64:
        return collect_bls_x86(p, fn_len, 1, out, max);
    case GPWN_ISA_X86:
        return collect_bls_x86(p, fn_len, 0, out, max);
    default:
        return 0;
    }
}

GPWNAPI void *fn_bl_nth(const void *fn, size_t fn_len, gpwn_isa isa,
    unsigned nth) {
    gpwn_xref tmp[64];
    size_t n = fn_bls(fn, fn_len, isa, tmp, 64);
    if (nth >= n)
        return NULL;
    return tmp[nth].target;
}

GPWNAPI void *nano_target(const void *stub, size_t max_len, gpwn_isa isa) {
    if (!stub || !max_len)
        return NULL;
    isa = isa_norm(isa);
    const uint8_t *p = (const uint8_t *)code_addr(stub, isa);

    if (isa == GPWN_ISA_AARCH64) {
        size_t ninsn = max_len / 4;
        if (ninsn > 8)
            ninsn = 8;
        /* ldrb/cbz/b/ret */
        void *tgt = NULL;
        int branches = 0;
        for (size_t i = 0; i < ninsn; i++) {
            uint32_t inst;
            memcpy(&inst, p + i * 4, 4);
            uintptr_t pc = (uintptr_t)p + i * 4;
            if ((inst & 0xfffffc1fu) == 0xd65f0000u) /* ret */
                break;
            if (a64_is_bl(inst))
                return NULL;
            if (a64_is_b(inst)) {
                if (branches)
                    return NULL;
                tgt = (void *)a64_b_bl_target(inst, pc);
                branches = 1;
                continue;
            }
        }
        return branches == 1 ? tgt : NULL;
    }

    if (isa == GPWN_ISA_THUMB) {
        if (max_len < 4)
            return NULL;
        uint16_t hw1, hw2;
        memcpy(&hw1, p, 2);
        if (!thumb_is32(hw1))
            return NULL;
        memcpy(&hw2, p + 2, 2);
        if (t32_is_bl(hw1, hw2) || t32_is_b(hw1, hw2))
            return (void *)(t32_is_bl(hw1, hw2)
                ? t32_bl_target(hw1, hw2, (uintptr_t)p)
                : t32_b_target(hw1, hw2, (uintptr_t)p));
        return NULL;
    }

    if (isa == GPWN_ISA_ARM) {
        if (max_len < 4)
            return NULL;
        uint32_t inst;
        memcpy(&inst, p, 4);
        uintptr_t pc = (uintptr_t)p;
        if (a32_is_bl(inst) || a32_is_b_bl(inst))
            return (void *)a32_b_bl_target(inst, pc);
        if (a32_is_blx_imm(inst))
            return (void *)a32_blx_imm_target(inst, pc);
        return NULL;
    }

    if (isa == GPWN_ISA_X64 || isa == GPWN_ISA_X86) {
        int is_64 = isa == GPWN_ISA_X64;
        size_t off = 0;

        for (int step = 0; step < 4; step++) {
            gpwn_x86_insn insn;

            if (off >= max_len)
                return NULL;
            if (off + 4 <= max_len
                && ((p[off] == 0xf3 && p[off + 1] == 0x0f
                    && p[off + 2] == 0x1e
                    && (p[off + 3] == 0xfa || p[off + 3] == 0xfb)))) {
                off += 4;
                continue;
            }
            if (!x86_decode(p + off, max_len - off, is_64, &insn))
                return NULL;
            if ((insn.is_jmp || insn.is_call) && insn.has_rel32
                && !insn.is_indirect)
                return (void *)x86_rel_target((uintptr_t)(p + off),
                    insn.len, insn.rel32);
            if (off + 6 <= max_len && p[off] == 0xff && p[off + 1] == 0x25) {
                int32_t disp;
                uintptr_t slot;
                void *tgt = NULL;
                memcpy(&disp, p + off + 2, sizeof(disp));
                slot = (uintptr_t)(p + off) + 6 + (intptr_t)disp;
                if (get_proc_mem(slot, &tgt, sizeof(tgt)))
                    return tgt;
                return NULL;
            }
            return NULL;
        }
        return NULL;
    }
    return NULL;
}

GPWNAPI void *fn_find_bytes(const void *fn, size_t fn_len,
    const void *pat, size_t plen) {
    return bytes_find((const void *)((uintptr_t)fn & ~1ull), fn_len, pat, plen,
        NULL);
}

GPWNAPI void *fn_find_u32_mask(const void *fn, size_t fn_len,
    uint32_t value, uint32_t mask) {
    if (!fn || fn_len < 4)
        return NULL;
    const uint8_t *p = (const uint8_t *)((uintptr_t)fn & ~1ull);
    for (size_t off = 0; off + 4 <= fn_len; off++) {
        uint32_t w;
        memcpy(&w, p + off, 4);
        if ((w & mask) == (value & mask))
            return (void *)(p + off);
    }
    return NULL;
}

GPWNAPI void *fn_find_imm(const void *fn, size_t fn_len, gpwn_isa isa,
    int rd, uint64_t imm) {
    const uint8_t *p;
    size_t off = 0;

    if (!fn || !fn_len)
        return NULL;
    isa = isa_norm(isa);
    p = (const uint8_t *)code_addr(fn, isa);

    while (off < fn_len) {
        gpwn_imm_load il;
        size_t step = 1;

        memset(&il, 0, sizeof(il));
        if (insn_imm_load(p + off, fn_len - off, isa, &il) && il.len) {
            if (!il.partial
                && (rd < 0 || (int)il.rd == rd)
                && il.imm == imm)
                return (void *)(p + off);
            step = il.len;
        } else {
            switch (isa) {
            case GPWN_ISA_AARCH64:
            case GPWN_ISA_ARM:
                step = (fn_len - off >= 4) ? 4 : 1;
                break;
            case GPWN_ISA_THUMB: {
                uint16_t hw;
                if (fn_len - off < 2)
                    return NULL;
                memcpy(&hw, p + off, 2);
                step = thumb_len(hw);
                if (!step)
                    step = 2;
                break;
            }
            case GPWN_ISA_X86:
            case GPWN_ISA_X64: {
                gpwn_x86_insn insn;
                memset(&insn, 0, sizeof(insn));
                if (x86_decode(p + off, fn_len - off,
                        isa == GPWN_ISA_X64, &insn) && insn.len)
                    step = insn.len;
                break;
            }
            default:
                break;
            }
        }
        if (!step || off + step > fn_len)
            break;
        off += step;
    }
    return NULL;
}

GPWNAPI size_t fn_call_cluster(const void *fn, size_t fn_len, gpwn_isa isa,
    uintptr_t *callees, size_t max) {
    if (!fn || !callees || !max)
        return 0;
    gpwn_xref hits[512];
    size_t nh = fn_bls(fn, fn_len, isa, hits, 512);
    size_t n = 0;
    for (size_t i = 0; i < nh && n < max; i++) {
        uintptr_t t = (uintptr_t)hits[i].target;
        int dup = 0;
        for (size_t j = 0; j < n; j++) {
            if (callees[j] == t) {
                dup = 1;
                break;
            }
        }
        if (!dup)
            callees[n++] = t;
    }
    return n;
}

static int a64_ret(uint32_t i) {
    /* ret */
    return (i & 0xfffffc1fu) == 0xd65f0000u;
}

static int a64_hits(const uint8_t *fn, size_t len, uintptr_t addr) {
    size_t n = len / 4;
    for (size_t i = 0; i < n; i++) {
        uint32_t inst;
        memcpy(&inst, fn + i * 4, 4);
        uintptr_t pc = (uintptr_t)fn + i * 4;
        uintptr_t t = 0;
        int hit = 0;
        if (a64_is_b(inst) || a64_is_bl(inst)) {
            t = a64_b_bl_target(inst, pc);
            hit = 1;
        } else if (a64_is_b_cond(inst)) {
            t = a64_b_cond_target(inst, pc);
            hit = 1;
        } else if (a64_is_cbz(inst)) {
            t = a64_cbz_target(inst, pc);
            hit = 1;
        } else if (a64_is_tbz(inst)) {
            t = a64_tbz_target(inst, pc);
            hit = 1;
        }
        if (hit && t == addr)
            return 1;
    }
    return 0;
}

static int a64_nop(uint32_t i) {
    return i == 0xd503201fu;
}

GPWNAPI void *fn_next_term(const void *fn, size_t max_fwd, gpwn_isa isa) {
    if (!fn)
        return NULL;
    isa = isa_norm(isa);
    if (!max_fwd)
        max_fwd = 0x10000;
    uintptr_t base = code_addr(fn, isa);
    max_fwd = clamp((const void *)base, max_fwd);
    if (!max_fwd)
        return NULL;
    const uint8_t *p = (const uint8_t *)base;

    if (isa == GPWN_ISA_AARCH64) {
        size_t n = max_fwd / 4;
        for (size_t i = 0; i + 1 < n; i++) {
            uint32_t inst;
            memcpy(&inst, p + i * 4, 4);
            /* ret b br */
            int term = a64_ret(inst) || a64_is_b(inst)
                || a64_is_br(inst);
            if (!term)
                continue;
            size_t k = i + 1;
            while (k < n) {
                uint32_t w;
                memcpy(&w, p + k * 4, 4);
                if (!a64_nop(w))
                    break;
                k++;
            }
            if (k >= n)
                return NULL;
            uintptr_t at = (uintptr_t)p + k * 4;
            if (a64_hits(p, n * 4, at))
                continue;
            return (void *)at;
        }
        return NULL;
    }

    if (isa == GPWN_ISA_X64 || isa == GPWN_ISA_X86) {
        int is_64 = isa == GPWN_ISA_X64;
        uintptr_t tgts[96];
        size_t nt = 0;
        for (size_t off = 0; off < max_fwd; ) {
            gpwn_x86_insn insn;
            if (!x86_decode(p + off, max_fwd - off, is_64, &insn) || !insn.len) {
                off++;
                continue;
            }
            uintptr_t pc = (uintptr_t)p + off;
            if (insn.has_rel32 && (insn.is_jmp || insn.is_jcc || insn.is_call)
                && !insn.is_indirect && nt < 96) {
                tgts[nt++] = x86_rel_target(pc, insn.len, insn.rel32);
            }
            int term = insn.opcode == 0xc3 || insn.opcode == 0xc2
                || (insn.is_jmp && !insn.is_jcc && !insn.is_indirect);
            size_t next = off + insn.len;
            if (term && next < max_fwd) {
                int hit = 0;
                uintptr_t at = (uintptr_t)p + next;
                for (size_t i = 0; i < nt; i++) {
                    if (tgts[i] == at) {
                        hit = 1;
                        break;
                    }
                }
                if (!hit)
                    return (void *)at;
            }
            off = next ? next : off + 1;
        }
        return NULL;
    }

    return fn_next(fn, max_fwd, isa);
}

GPWNAPI size_t fn_span(const void *fn, size_t max_fwd, gpwn_isa isa) {
    if (!fn)
        return 0;
    isa = isa_norm(isa);
    if (!max_fwd)
        max_fwd = 0x10000;
    uintptr_t base = code_addr(fn, isa);
    size_t room = clamp((const void *)base, max_fwd);
    if (!room)
        return 0;
    void *a = fn_next((const void *)base, room, isa);
    void *b = fn_next_term((const void *)base, room, isa);
    uintptr_t end = base + room;
    int found = 0;
    if (a && (uintptr_t)a > base && (uintptr_t)a < end) {
        end = (uintptr_t)a;
        found = 1;
    }
    if (b && (uintptr_t)b > base && (uintptr_t)b < end) {
        end = (uintptr_t)b;
        found = 1;
    }
    return found ? (size_t)(end - base) : 0;
}

GPWNAPI void *fn_find_mask(const void *fn, size_t fn_len,
    const void *pat, const void *mask, size_t plen) {
    if (!fn || !pat || !mask || !plen || fn_len < plen)
        return NULL;
    const uint8_t *b = (const uint8_t *)((uintptr_t)fn & ~1ull);
    const uint8_t *n = (const uint8_t *)pat;
    const uint8_t *m = (const uint8_t *)mask;
    for (size_t i = 0; i + plen <= fn_len; i++) {
        size_t k = 0;
        for (; k < plen; k++) {
            if ((b[i + k] & m[k]) != (n[k] & m[k]))
                break;
        }
        if (k == plen)
            return (void *)(b + i);
    }
    return NULL;
}

static size_t push_ref(gpwn_xref *out, size_t max, size_t n,
    void *site, uintptr_t tgt, unsigned kind) {
    if (n >= max)
        return n;
    out[n].site = site;
    out[n].target = (void *)tgt;
    out[n].kind = kind;
    return n + 1;
}

static size_t data_refs_a64(const uint8_t *fn, size_t fn_len,
    gpwn_xref *out, size_t max) {
    size_t ninsn = fn_len / 4;
    size_t n = 0;
    for (size_t i = 0; i < ninsn && n < max; i++) {
        uint32_t inst;
        memcpy(&inst, fn + i * 4, 4);
        uintptr_t pc = (uintptr_t)fn + i * 4;
        if (a64_is_adr(inst)) {
            n = push_ref(out, max, n, (void *)pc,
                a64_adr_target(inst, pc), GPWN_XREF_ADR);
            continue;
        }
        if (a64_is_ldr_lit(inst)) {
            n = push_ref(out, max, n, (void *)pc,
                a64_ldr_lit_target(inst, pc), GPWN_XREF_LDR_LIT);
            continue;
        }
        if (!a64_is_adrp(inst))
            continue;
        uintptr_t page = a64_adrp_page(inst, pc);
        unsigned rd = a64_rd(inst);
        size_t lim = i + 1 + 32;
        if (lim > ninsn)
            lim = ninsn;
        for (size_t j = i + 1; j < lim; j++) {
            uint32_t ni;
            memcpy(&ni, fn + j * 4, 4);
            if (a64_rn(ni) != rd)
                continue;
            if (a64_is_add_imm(ni)) {
                n = push_ref(out, max, n, (void *)pc,
                    page + a64_add_imm12(ni), GPWN_XREF_ADRP_ADD);
                break;
            }
            if (a64_is_ldr_uoff64(ni)) {
                n = push_ref(out, max, n, (void *)pc,
                    page + ((uintptr_t)a64_ldr_uoff_imm12(ni) << 3),
                    GPWN_XREF_ADRP_LDR);
                break;
            }
            if (a64_is_ldr_uoff32(ni)) {
                n = push_ref(out, max, n, (void *)pc,
                    page + ((uintptr_t)a64_ldr_uoff_imm12(ni) << 2),
                    GPWN_XREF_ADRP_LDR);
                break;
            }
        }
    }
    return n;
}

GPWNAPI size_t fn_data_refs(const void *fn, size_t fn_len, gpwn_isa isa,
    gpwn_xref *out, size_t max) {
    if (!fn || !out || !max || fn_len < 4)
        return 0;
    isa = isa_norm(isa);
    const uint8_t *base = (const uint8_t *)code_addr(fn, isa);
    if (isa == GPWN_ISA_AARCH64)
        return data_refs_a64(base, fn_len, out, max);
    if (isa == GPWN_ISA_X64 || isa == GPWN_ISA_X86) {
        int is_64 = isa == GPWN_ISA_X64;
        const uint8_t *p = base;
        size_t n = 0;
        for (size_t off = 0; off < fn_len && n < max; ) {
            gpwn_x86_insn insn;
            if (!x86_decode(p + off, fn_len - off, is_64, &insn) || !insn.len) {
                off++;
                continue;
            }
            if (insn.is_rip_rel) {
                uintptr_t pc = (uintptr_t)p + off;
                n = push_ref(out, max, n, (void *)pc,
                    x86_rip_target(pc, insn.len, insn.rip_disp), GPWN_XREF_RIP);
            }
            off += insn.len;
        }
        return n;
    }
    return 0;
}

static int pred_ok(void *callee, gpwn_isa isa, const gpwn_fn_pred *pred) {
    if (!pred)
        return 1;
    if (!callee)
        return 0;
    callee = (void *)code_addr(callee, isa);
    int need_span = pred->size_min || pred->size_max || pred->umask
        || pred->must_ref || pred->match_imm
        || (pred->pat && pred->plen && !pred->pat_entry && !pred->pat_off);
    size_t len = 0;
    if (need_span) {
        size_t scan = pred->scan_max ? pred->scan_max : 0x4000;
        len = fn_span(callee, scan, isa);
        if (!len)
            len = clamp(callee, scan);
        if (pred->size_min && len < pred->size_min)
            return 0;
        if (pred->size_max && len > pred->size_max)
            return 0;
    }
    if (pred->prologue) {
        size_t avail = clamp(callee, 48);
        int is = avail ? is_prologue(callee, avail, isa) : 0;
        if (pred->prologue > 0 && !is)
            return 0;
        if (pred->prologue < 0 && is)
            return 0;
    }
    if (pred->umask) {
        if (!fn_find_u32_mask(callee, len, pred->u32, pred->umask))
            return 0;
    }
    if (pred->match_imm) {
        if (!fn_find_imm(callee, len, isa, pred->rd, pred->imm))
            return 0;
    }
    if (pred->pat && pred->plen) {
        int ok = 0;
        const uint8_t *p = (const uint8_t *)callee;
        int fixed = pred->pat_entry ? 1 : (pred->pat_off ? 1 : 0);
        size_t off = pred->pat_entry ? 0 : pred->pat_off;
        if (!fixed && pred->plen > len)
            return 0;
        if (fixed) {
            size_t need = clamp(callee, off + pred->plen);
            if (need >= off + pred->plen) {
                const uint8_t *n = (const uint8_t *)pred->pat;
                const uint8_t *m = (const uint8_t *)pred->bmask;
                const uint8_t *s = p + off;
                ok = 1;
                for (size_t i = 0; i < pred->plen; i++) {
                    uint8_t mask = m ? m[i] : 0xff;
                    if (!mask)
                        continue;
                    if ((s[i] & mask) != (n[i] & mask)) {
                        ok = 0;
                        break;
                    }
                }
            }
        } else {
            void *hit = pred->bmask
                ? fn_find_mask(callee, len, pred->pat, pred->bmask, pred->plen)
                : fn_find_bytes(callee, len, pred->pat, pred->plen);
            ok = hit != NULL;
        }
        if (!ok)
            return 0;
    }
    if (pred->must_ref) {
        int ok = 0;
        gpwn_xref refs[48];
        size_t nr = fn_data_refs(callee, len, isa, refs, 48);
        for (size_t i = 0; i < nr; i++) {
            if ((uintptr_t)refs[i].target == pred->must_ref) {
                ok = 1;
                break;
            }
        }
        if (!ok) {
            gpwn_xref bls[48];
            size_t nb = fn_bls(callee, len, isa, bls, 48);
            for (size_t i = 0; i < nb; i++) {
                if ((uintptr_t)bls[i].target == pred->must_ref) {
                    ok = 1;
                    break;
                }
            }
        }
        if (!ok)
            return 0;
    }
    return 1;
}

GPWNAPI int fn_match(const void *fn, gpwn_isa isa, const gpwn_fn_pred *pred) {
    if (!fn)
        return 0;
    isa = isa_norm(isa);
    return pred_ok((void *)fn, isa, pred);
}

GPWNAPI size_t fn_bl_where_n(const void *fn, size_t fn_len, gpwn_isa isa,
    const gpwn_fn_pred *pred, uintptr_t *out, size_t max) {
    if (!fn || !out || !max)
        return 0;
    gpwn_xref hits[512];
    size_t nh = fn_bls(fn, fn_len, isa, hits, 512);
    size_t n = 0;
    for (size_t i = 0; i < nh && n < max; i++) {
        uintptr_t t = (uintptr_t)hits[i].target;
        if (!t)
            continue;
        int dup = 0;
        for (size_t j = 0; j < n; j++) {
            if (out[j] == t) {
                dup = 1;
                break;
            }
        }
        if (dup)
            continue;
        if (!pred_ok((void *)t, isa, pred))
            continue;
        out[n++] = t;
    }
    return n;
}

GPWNAPI void *fn_bl_where(const void *fn, size_t fn_len, gpwn_isa isa,
    const gpwn_fn_pred *pred, unsigned nth) {
    uintptr_t tmp[64];
    size_t n = fn_bl_where_n(fn, fn_len, isa, pred, tmp, 64);
    if (nth >= n)
        return NULL;
    return (void *)tmp[nth];
}

GPWNAPI size_t adr_back_n(void *site, size_t max_back, gpwn_isa isa,
    uintptr_t *tgts, size_t max, int prol_only) {
    if (!site || !tgts || !max)
        return 0;
    isa = isa_norm(isa);
    size_t n = 0;
    uint8_t *cur = (uint8_t *)site;
    size_t left = max_back ? max_back : 0x1000;
    while (n < max && left) {
        uintptr_t tgt = 0;
        void *adr = adr_back(cur, left, isa, &tgt);
        if (!adr)
            break;
        int keep = 1;
        if (prol_only && !is_prologue((void *)tgt, 16, isa))
            keep = 0;
        if (keep)
            tgts[n++] = tgt;
        uintptr_t gap = (uintptr_t)cur - (uintptr_t)adr;
        if (gap == 0 || gap > left)
            break;
        left -= gap;
        cur = (uint8_t *)adr;
    }
    return n;
}
