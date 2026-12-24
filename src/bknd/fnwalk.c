/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#include "platform.h"

#include <stdlib.h>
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
#include "../arch/x86/insn_layout.h"

static gpwn_isa isa_norm(gpwn_isa isa) {
    if (isa == GPWN_ISA_HOST)
        return isa_host();
    return isa;
}

/* thumb fn ptrs set the low bit. reading at that address is off by one. */
static uintptr_t code_addr(const void *fn, gpwn_isa isa) {
    uintptr_t p = (uintptr_t)fn;
    if (isa == GPWN_ISA_THUMB)
        p &= ~(uintptr_t)1;
    return p;
}

/* for searches that take no isa: only an arm fn ptr can carry the thumb bit */
static const uint8_t *host_code_addr(const void *fn) {
#if defined(__arm__)
    return (const uint8_t *)code_addr(fn, GPWN_ISA_THUMB);
#else
    return fn;
#endif
}

static size_t clamp(const void *fn, size_t want) {
    if (!fn || !want)
        return 0;
    uintptr_t start = (uintptr_t)fn;
    uintptr_t end = get_map_end(start);
    if (!end)
        return want;
    if (end <= start)
        return 0;
    size_t room = (size_t)(end - start);
    return want < room ? want : room;
}

static uint32_t read_u32(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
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

static size_t code_step(gpwn_isa isa) {
    switch (isa) {
    case GPWN_ISA_THUMB:
        return 2;
    case GPWN_ISA_X86:
    case GPWN_ISA_X64:
        return 1;
    default:
        return 4;
    }
}

/* position of an entry instruction in an x86 prologue, 0 for anything else */
static int x86_prologue_order(gpwn_x86_prol kind) {
    switch (kind) {
    case GPWN_X86_PROL_ENDBR64:
    case GPWN_X86_PROL_ENDBR32:
        return 1;
    case GPWN_X86_PROL_CLASSIC:
    case GPWN_X86_PROL_PUSH_RBP:
        return 2;
    case GPWN_X86_PROL_SUB_RSP:
        return 3;
    default:
        return 0;
    }
}

static size_t x86_prologue_run(const uint8_t *code, size_t avail, int is_64) {
    size_t len = 0;
    int last = 0;
    while (len < avail) {
        gpwn_x86_prol kind = x86_prol_kind(code + len, avail - len, is_64);
        int order = x86_prologue_order(kind);
        if (order <= last)
            break;
        last = order;
        len += x86_prol_len(kind, is_64);
    }
    return len;
}

/* length of the prologue instructions that directly follow each other */
static size_t prologue_run(const uint8_t *code, size_t avail, gpwn_isa isa) {
    if (isa == GPWN_ISA_X64 || isa == GPWN_ISA_X86)
        return x86_prologue_run(code, avail, isa == GPWN_ISA_X64);
    size_t len = 0;
    if (isa == GPWN_ISA_AARCH64) {
        while (is_prol_a64(code + len, avail - len))
            len += 4;
    }
    return len;
}

/* start of the prologue run that reaches at, which holds a prologue insn */
static uintptr_t prologue_run_start(uintptr_t at, size_t max_back,
    uintptr_t map_end, gpwn_isa isa) {
    enum { MAX_X86_RUN = 8, MAX_A64_RUN = 16, WINDOW = 48 };
    int is_x86 = isa == GPWN_ISA_X64 || isa == GPWN_ISA_X86;
    size_t max_run = is_x86 ? MAX_X86_RUN
        : (isa == GPWN_ISA_AARCH64 ? MAX_A64_RUN : 0);
    uintptr_t start = at;
    if (max_run > max_back)
        max_run = max_back;

    for (size_t back = code_step(isa); back <= max_run; back += code_step(isa)) {
        uintptr_t cand = at - back;
        if (((cand ^ at) & ~(uintptr_t)0xfff) && get_map_end(cand) != map_end)
            break;
        size_t avail = back + WINDOW;
        if (map_end && cand + avail > map_end)
            avail = (size_t)(map_end - cand);
        if (prologue_run((const uint8_t *)cand, avail, isa) > back)
            start = cand;
    }
    return start;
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
        at &= ~(uintptr_t)3;

    uintptr_t map_end = get_map_end(at);
    uintptr_t page = at & ~(uintptr_t)0xfff;
    for (size_t off = 0; off <= max_back; off += step) {
        uintptr_t cand = at - off;
        if (cand < page) {
            page = cand & ~(uintptr_t)0xfff;
            if (map_end && get_map_end(cand) != map_end)
                break;
        }
        size_t want = 48;
        size_t avail = want;
        if (map_end && cand + want > map_end)
            avail = (size_t)(map_end - cand);
        if (!avail)
            break;
        if (is_prologue((const void *)cand, avail, isa))
            return (void *)prologue_run_start(cand, max_back - off, map_end,
                isa);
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
    size_t start = prologue_run(bp, max_fwd, isa);
    if (!start)
        start = step;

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

static int a64_is_ret(uint32_t i) {
    return (i & 0xfffffc1fu) == 0xd65f0000u;
}

static void *nano_target_a64(const uint8_t *p, size_t max_len) {
    enum { MAX_STUB_INSNS = 8 };
    size_t ninsn = max_len / 4;
    if (ninsn > MAX_STUB_INSNS)
        ninsn = MAX_STUB_INSNS;
    void *target = NULL;
    for (size_t i = 0; i < ninsn; i++) {
        uint32_t inst = read_u32(p + i * 4);
        if (a64_is_ret(inst))
            break;
        if (a64_is_bl(inst))
            return NULL;
        if (!a64_is_b(inst))
            continue;
        if (target)
            return NULL;
        target = (void *)a64_b_bl_target(inst, (uintptr_t)p + i * 4);
    }
    return target;
}

static void *nano_target_a32(const uint8_t *p, size_t max_len) {
    if (max_len < 4)
        return NULL;
    uint32_t inst = read_u32(p);
    if (a32_is_b_bl(inst))
        return (void *)a32_b_bl_target(inst, (uintptr_t)p);
    if (a32_is_blx_imm(inst))
        return (void *)a32_blx_imm_target(inst, (uintptr_t)p);
    return NULL;
}

static void *nano_target_thumb(const uint8_t *p, size_t max_len) {
    uint16_t hw[2];
    if (max_len < sizeof(hw))
        return NULL;
    memcpy(hw, p, sizeof(hw));
    if (!thumb_is32(hw[0]))
        return NULL;
    if (t32_is_bl(hw[0], hw[1]))
        return (void *)t32_bl_target(hw[0], hw[1], (uintptr_t)p);
    if (t32_is_b(hw[0], hw[1]))
        return (void *)t32_b_target(hw[0], hw[1], (uintptr_t)p);
    return NULL;
}

static int is_endbr(const uint8_t *p, size_t avail) {
    return avail >= 4 && p[0] == 0xf3 && p[1] == 0x0f && p[2] == 0x1e
        && (p[3] == 0xfa || p[3] == 0xfb);
}

static void *nano_target_x86(const uint8_t *p, size_t max_len, int is_64) {
    enum { MAX_ENDBR = 3 };
    size_t off = 0;
    for (int i = 0; i < MAX_ENDBR && is_endbr(p + off, max_len - off); i++)
        off += 4;

    gpwn_x86_insn insn;
    if (!x86_decode(p + off, max_len - off, is_64, &insn))
        return NULL;
    if ((insn.is_jmp || insn.is_call) && insn.has_rel32 && !insn.is_indirect)
        return (void *)x86_rel_target((uintptr_t)(p + off), insn.len,
            insn.rel32);

    int is_jmp_through_slot = off + 6 <= max_len && p[off] == 0xff
        && p[off + 1] == 0x25;
    if (is_jmp_through_slot) {
        int32_t disp;
        void *target;
        memcpy(&disp, p + off + 2, sizeof(disp));
        // the operand is absolute on ia32 and rip relative on x64
        uintptr_t slot = is_64 ? x86_rip_target((uintptr_t)(p + off), 6, disp)
            : (uintptr_t)(uint32_t)disp;
        if (get_proc_mem(slot, &target, sizeof(target)))
            return target;
    }
    return NULL;
}

GPWNAPI void *nano_target(const void *stub, size_t max_len, gpwn_isa isa) {
    if (!stub || !max_len)
        return NULL;
    isa = isa_norm(isa);
    const uint8_t *p = (const uint8_t *)code_addr(stub, isa);
    switch (isa) {
    case GPWN_ISA_AARCH64:
        return nano_target_a64(p, max_len);
    case GPWN_ISA_ARM:
        return nano_target_a32(p, max_len);
    case GPWN_ISA_THUMB:
        return nano_target_thumb(p, max_len);
    case GPWN_ISA_X64:
        return nano_target_x86(p, max_len, 1);
    case GPWN_ISA_X86:
        return nano_target_x86(p, max_len, 0);
    default:
        return NULL;
    }
}

GPWNAPI void *fn_find_bytes(const void *fn, size_t fn_len,
    const void *pat, size_t plen) {
    return bytes_find(host_code_addr(fn), fn_len, pat, plen, NULL);
}

GPWNAPI void *fn_find_u32_mask(const void *fn, size_t fn_len,
    uint32_t value, uint32_t mask) {
    if (!fn || fn_len < 4)
        return NULL;
    const uint8_t *p = host_code_addr(fn);
    for (size_t off = 0; off + 4 <= fn_len; off++) {
        uint32_t w;
        memcpy(&w, p + off, 4);
        if ((w & mask) == (value & mask))
            return (void *)(p + off);
    }
    return NULL;
}

static size_t insn_len(const uint8_t *p, size_t avail, gpwn_isa isa) {
    switch (isa) {
    case GPWN_ISA_THUMB: {
        uint16_t hw;
        if (avail < sizeof(hw))
            return sizeof(hw);
        memcpy(&hw, p, sizeof(hw));
        return thumb_len(hw);
    }
    case GPWN_ISA_X86:
    case GPWN_ISA_X64: {
        gpwn_x86_insn insn;
        if (x86_decode(p, avail, isa == GPWN_ISA_X64, &insn) && insn.len)
            return insn.len;
        return 1;
    }
    default:
        return 4;
    }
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
        gpwn_imm_load load = {0};
        size_t len;
        if (insn_imm_load(p + off, fn_len - off, isa, &load) && load.len) {
            if (!load.partial && (rd < 0 || (int)load.rd == rd)
                && load.imm == imm)
                return (void *)(p + off);
            len = load.len;
        } else {
            len = insn_len(p + off, fn_len - off, isa);
        }
        if (len > fn_len - off)
            break;
        off += len;
    }
    return NULL;
}

enum { MAX_CALLS = 512 };

static size_t unique_calls(const void *fn, size_t fn_len, gpwn_isa isa,
    gpwn_xref calls[MAX_CALLS]) {
    size_t total = fn_bls(fn, fn_len, isa, calls, MAX_CALLS);
    size_t unique = 0;
    for (size_t i = 0; i < total; i++) {
        size_t j = 0;
        while (j < unique && calls[j].target != calls[i].target)
            j++;
        if (j == unique)
            calls[unique++] = calls[i];
    }
    return unique;
}

GPWNAPI size_t fn_call_cluster(const void *fn, size_t fn_len, gpwn_isa isa,
    uintptr_t *callees, size_t max) {
    if (!fn || !callees || !max)
        return 0;
    gpwn_xref calls[MAX_CALLS];
    size_t ncalls = unique_calls(fn, fn_len, isa, calls);
    size_t n = ncalls < max ? ncalls : max;
    for (size_t i = 0; i < n; i++)
        callees[i] = (uintptr_t)calls[i].target;
    return n;
}

static int a64_is_nop(uint32_t i) {
    return i == 0xd503201fu;
}

/* calls do not count, they usually go to the start of another function */
static int a64_branch_target(uint32_t inst, uintptr_t pc, uintptr_t *target) {
    if (a64_is_b(inst))
        *target = a64_b_bl_target(inst, pc);
    else if (a64_is_b_cond(inst))
        *target = a64_b_cond_target(inst, pc);
    else if (a64_is_cbz(inst))
        *target = a64_cbz_target(inst, pc);
    else if (a64_is_tbz(inst))
        *target = a64_tbz_target(inst, pc);
    else
        return 0;
    return 1;
}

/* one bit per insn that some branch in the window lands on. caller frees. */
static uint8_t *a64_branched_to(const uint8_t *code, size_t ninsn) {
    uint8_t *bits = calloc(ninsn / 8 + 1, 1);
    if (!bits)
        return NULL;
    for (size_t i = 0; i < ninsn; i++) {
        uintptr_t target;
        if (!a64_branch_target(read_u32(code + i * 4),
                (uintptr_t)code + i * 4, &target))
            continue;
        size_t at = (size_t)(target - (uintptr_t)code) / 4;
        if (at < ninsn)
            bits[at / 8] |= (uint8_t)(1u << (at % 8));
    }
    return bits;
}

static void *next_term_a64(const uint8_t *code, size_t ninsn) {
    uint8_t *branched_to = a64_branched_to(code, ninsn);
    void *next = NULL;
    if (!branched_to)
        return NULL;
    for (size_t i = 0; i + 1 < ninsn; i++) {
        uint32_t inst = read_u32(code + i * 4);
        if (!a64_is_ret(inst) && !a64_is_b(inst) && !a64_is_br(inst))
            continue;
        size_t k = i + 1;
        while (k < ninsn && a64_is_nop(read_u32(code + k * 4)))
            k++;
        if (k >= ninsn)
            break;
        if (!(branched_to[k / 8] & (1u << (k % 8)))) {
            next = (void *)(code + k * 4);
            break;
        }
    }
    free(branched_to);
    return next;
}

static int contains_addr(const uintptr_t *v, size_t n, uintptr_t addr) {
    for (size_t i = 0; i < n; i++) {
        if (v[i] == addr)
            return 1;
    }
    return 0;
}

static void *next_term_x86(const uint8_t *code, size_t len, int is_64) {
    enum { MAX_TARGETS = 96 };
    uintptr_t targets[MAX_TARGETS];
    size_t ntargets = 0;

    for (size_t off = 0; off < len; ) {
        gpwn_x86_insn insn;
        if (!x86_decode(code + off, len - off, is_64, &insn) || !insn.len) {
            off++;
            continue;
        }
        if (insn.has_rel32 && !insn.is_call && ntargets < MAX_TARGETS)
            targets[ntargets++] = x86_rel_target((uintptr_t)code + off,
                insn.len, insn.rel32);
        x86_layout layout;
        int is_ret = x86_read_layout(code + off, insn.len, is_64, &layout)
            && x86_is_ret(&layout);
        int is_direct_jmp = insn.is_jmp && !insn.is_indirect;
        off += insn.len;
        if ((is_ret || is_direct_jmp) && off < len
            && !contains_addr(targets, ntargets, (uintptr_t)code + off))
            return (void *)(code + off);
    }
    return NULL;
}

GPWNAPI void *fn_next_term(const void *fn, size_t max_fwd, gpwn_isa isa) {
    if (!fn)
        return NULL;
    isa = isa_norm(isa);
    if (!max_fwd)
        max_fwd = 0x10000;
    const uint8_t *code = (const uint8_t *)code_addr(fn, isa);
    max_fwd = clamp(code, max_fwd);
    if (!max_fwd)
        return NULL;

    switch (isa) {
    case GPWN_ISA_AARCH64:
        return next_term_a64(code, max_fwd / 4);
    case GPWN_ISA_X64:
        return next_term_x86(code, max_fwd, 1);
    case GPWN_ISA_X86:
        return next_term_x86(code, max_fwd, 0);
    default:
        return fn_next(fn, max_fwd, isa);
    }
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

/* mask NULL compares every bit */
static int bytes_match(const uint8_t *code, const uint8_t *pat,
    const uint8_t *mask, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if ((code[i] ^ pat[i]) & (mask ? mask[i] : 0xff))
            return 0;
    }
    return 1;
}

GPWNAPI void *fn_find_mask(const void *fn, size_t fn_len,
    const void *pat, const void *mask, size_t plen) {
    if (!fn || !pat || !mask || !plen || fn_len < plen)
        return NULL;
    const uint8_t *code = host_code_addr(fn);
    for (size_t i = 0; i + plen <= fn_len; i++) {
        if (bytes_match(code + i, pat, mask, plen))
            return (void *)(code + i);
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

static size_t data_refs_x86(const uint8_t *fn, size_t fn_len, int is_64,
    gpwn_xref *out, size_t max) {
    size_t n = 0;
    for (size_t off = 0; off < fn_len && n < max; ) {
        gpwn_x86_insn insn;
        if (!x86_decode(fn + off, fn_len - off, is_64, &insn) || !insn.len) {
            off++;
            continue;
        }
        if (insn.is_rip_rel) {
            uintptr_t pc = (uintptr_t)fn + off;
            n = push_ref(out, max, n, (void *)pc,
                x86_rip_target(pc, insn.len, insn.rip_disp), GPWN_XREF_RIP);
        }
        off += insn.len;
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
    if (isa == GPWN_ISA_X64 || isa == GPWN_ISA_X86)
        return data_refs_x86(base, fn_len, isa == GPWN_ISA_X64, out, max);
    return 0;
}

static int pred_pattern_ok(const uint8_t *callee, size_t len,
    const gpwn_fn_pred *pred) {
    if (pred->pat_entry || pred->pat_off) {
        size_t off = pred->pat_entry ? 0 : pred->pat_off;
        size_t end = off + pred->plen;
        return clamp(callee, end) >= end
            && bytes_match(callee + off, pred->pat, pred->bmask, pred->plen);
    }
    if (pred->bmask)
        return fn_find_mask(callee, len, pred->pat, pred->bmask,
            pred->plen) != NULL;
    return fn_find_bytes(callee, len, pred->pat, pred->plen) != NULL;
}

static int refs_target(const gpwn_xref *refs, size_t n, uintptr_t target) {
    for (size_t i = 0; i < n; i++) {
        if ((uintptr_t)refs[i].target == target)
            return 1;
    }
    return 0;
}

static int fn_references(const void *fn, size_t len, gpwn_isa isa,
    uintptr_t target) {
    enum { MAX_REFS = 48 };
    gpwn_xref refs[MAX_REFS];
    size_t n = fn_data_refs(fn, len, isa, refs, MAX_REFS);
    if (refs_target(refs, n, target))
        return 1;
    n = fn_bls(fn, len, isa, refs, MAX_REFS);
    return refs_target(refs, n, target);
}

static int pred_ok(void *callee, gpwn_isa isa, const gpwn_fn_pred *pred) {
    if (!pred)
        return 1;
    if (!callee)
        return 0;
    callee = (void *)code_addr(callee, isa);
    int has_pattern = pred->pat && pred->plen;
    int need_span = pred->size_min || pred->size_max || pred->umask
        || pred->must_ref || pred->match_imm
        || (has_pattern && !pred->pat_entry && !pred->pat_off);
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
        int starts_with_prologue = is_prologue(callee, clamp(callee, 48), isa);
        if (starts_with_prologue != (pred->prologue > 0))
            return 0;
    }
    if (pred->umask
        && !fn_find_u32_mask(callee, len, pred->u32, pred->umask))
        return 0;
    if (pred->match_imm && !fn_find_imm(callee, len, isa, pred->rd, pred->imm))
        return 0;
    if (has_pattern && !pred_pattern_ok(callee, len, pred))
        return 0;
    return !pred->must_ref || fn_references(callee, len, isa, pred->must_ref);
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
    gpwn_xref calls[MAX_CALLS];
    size_t ncalls = unique_calls(fn, fn_len, isa, calls);
    size_t n = 0;
    for (size_t i = 0; i < ncalls && n < max; i++) {
        void *callee = calls[i].target;
        if (callee && pred_ok(callee, isa, pred))
            out[n++] = (uintptr_t)callee;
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
