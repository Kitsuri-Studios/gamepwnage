/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#pragma once

#include "platform.h"
#include "arch/decode.h"
#include "xref.h"

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

GPWNAPI int is_prologue(const void *code, size_t avail, gpwn_isa isa);

GPWNAPI void *fn_start(const void *site, size_t max_back, gpwn_isa isa);
GPWNAPI void *fn_next(const void *fn, size_t max_fwd, gpwn_isa isa);
/* a ret that something inside the fn jumps to is not the end */
GPWNAPI void *fn_next_term(const void *fn, size_t max_fwd, gpwn_isa isa);
GPWNAPI size_t fn_size(const void *fn, size_t max_fwd, gpwn_isa isa);
GPWNAPI size_t fn_span(const void *fn, size_t max_fwd, gpwn_isa isa);

GPWNAPI size_t fn_bls(const void *fn, size_t fn_len, gpwn_isa isa,
    gpwn_xref *out, size_t max);
GPWNAPI void *fn_bl_nth(const void *fn, size_t fn_len, gpwn_isa isa,
    unsigned nth);

typedef struct {
    size_t size_min;
    size_t size_max;
    int prologue;          /* 1 require, -1 reject, 0 ignore */
    const void *pat;
    size_t plen;
    const void *bmask;
    uint32_t u32;
    uint32_t umask;
    uintptr_t must_ref;    /* callee or data the fn has to touch */
    size_t scan_max;
    int pat_entry;
    size_t pat_off;
    int match_imm;         /* filter by materialize, not raw bits */
    int rd;                /* -1 = any gpr */
    uint64_t imm;
} gpwn_fn_pred;

GPWNAPI int fn_match(const void *fn, gpwn_isa isa, const gpwn_fn_pred *pred);

GPWNAPI size_t fn_bl_where_n(const void *fn, size_t fn_len, gpwn_isa isa,
    const gpwn_fn_pred *pred, uintptr_t *out, size_t max);
GPWNAPI void *fn_bl_where(const void *fn, size_t fn_len, gpwn_isa isa,
    const gpwn_fn_pred *pred, unsigned nth);

GPWNAPI void *nano_target(const void *stub, size_t max_len, gpwn_isa isa);

GPWNAPI void *fn_find_bytes(const void *fn, size_t fn_len,
    const void *pat, size_t plen);
GPWNAPI void *fn_find_mask(const void *fn, size_t fn_len,
    const void *pat, const void *mask, size_t plen);
GPWNAPI void *fn_find_u32_mask(const void *fn, size_t fn_len,
    uint32_t value, uint32_t mask);

/* hunt by loaded value so encoding churn does not break the site */
GPWNAPI void *fn_find_imm(const void *fn, size_t fn_len, gpwn_isa isa,
    int rd, uint64_t imm);

GPWNAPI size_t fn_data_refs(const void *fn, size_t fn_len, gpwn_isa isa,
    gpwn_xref *out, size_t max);

GPWNAPI size_t adr_back_n(void *site, size_t max_back, gpwn_isa isa,
    uintptr_t *tgts, size_t max, int prol_only);

GPWNAPI size_t fn_call_cluster(const void *fn, size_t fn_len, gpwn_isa isa,
    uintptr_t *callees, size_t max);

#ifdef __cplusplus
}


namespace gpwn {

inline int is_prologue(const void *code, size_t avail,
    gpwn_isa isa = GPWN_ISA_HOST) {
    return ::is_prologue(code, avail, isa);
}

inline void *fn_start(const void *site, size_t max_back = 0x1000,
    gpwn_isa isa = GPWN_ISA_HOST) {
    return ::fn_start(site, max_back, isa);
}

inline void *fn_next(const void *fn, size_t max_fwd = 0x10000,
    gpwn_isa isa = GPWN_ISA_HOST) {
    return ::fn_next(fn, max_fwd, isa);
}

inline void *fn_next_term(const void *fn, size_t max_fwd = 0x10000,
    gpwn_isa isa = GPWN_ISA_HOST) {
    return ::fn_next_term(fn, max_fwd, isa);
}

inline size_t fn_span(const void *fn, size_t max_fwd = 0x10000,
    gpwn_isa isa = GPWN_ISA_HOST) {
    return ::fn_span(fn, max_fwd, isa);
}

inline size_t fn_size(const void *fn, size_t max_fwd = 0x10000,
    gpwn_isa isa = GPWN_ISA_HOST) {
    return ::fn_size(fn, max_fwd, isa);
}

inline size_t fn_bls(const void *fn, size_t fn_len, gpwn_xref *out, size_t max,
    gpwn_isa isa = GPWN_ISA_HOST) {
    return ::fn_bls(fn, fn_len, isa, out, max);
}

template <size_t N>
inline size_t fn_bls(const void *fn, size_t fn_len, gpwn_xref (&out)[N],
    gpwn_isa isa = GPWN_ISA_HOST) {
    return ::fn_bls(fn, fn_len, isa, out, N);
}

inline void *fn_bl_nth(const void *fn, size_t fn_len, unsigned nth,
    gpwn_isa isa = GPWN_ISA_HOST) {
    return ::fn_bl_nth(fn, fn_len, isa, nth);
}

inline void *fn_bl_where(const void *fn, size_t fn_len, const gpwn_fn_pred &pred,
    unsigned nth = 0, gpwn_isa isa = GPWN_ISA_HOST) {
    return ::fn_bl_where(fn, fn_len, isa, &pred, nth);
}

inline bool fn_match(const void *fn, const gpwn_fn_pred &pred,
    gpwn_isa isa = GPWN_ISA_HOST) {
    return ::fn_match(fn, isa, &pred) != 0;
}

template <size_t N>
inline size_t fn_bl_where_n(const void *fn, size_t fn_len, const gpwn_fn_pred &pred,
    uintptr_t (&out)[N], gpwn_isa isa = GPWN_ISA_HOST) {
    return ::fn_bl_where_n(fn, fn_len, isa, &pred, out, N);
}

inline void *nano_target(const void *stub, size_t max_len = 64,
    gpwn_isa isa = GPWN_ISA_HOST) {
    return ::nano_target(stub, max_len, isa);
}

inline void *fn_find_bytes(const void *fn, size_t fn_len,
    const void *pat, size_t plen) {
    return ::fn_find_bytes(fn, fn_len, pat, plen);
}

template <size_t N>
inline void *fn_find_bytes(const void *fn, size_t fn_len,
    const uint8_t (&pat)[N]) {
    return ::fn_find_bytes(fn, fn_len, pat, N);
}

inline void *fn_find_mask(const void *fn, size_t fn_len,
    const void *pat, const void *mask, size_t plen) {
    return ::fn_find_mask(fn, fn_len, pat, mask, plen);
}

template <size_t N>
inline void *fn_find_mask(const void *fn, size_t fn_len,
    const uint8_t (&pat)[N], const uint8_t (&mask)[N]) {
    return ::fn_find_mask(fn, fn_len, pat, mask, N);
}

inline void *fn_find_u32_mask(const void *fn, size_t fn_len,
    uint32_t value, uint32_t mask) {
    return ::fn_find_u32_mask(fn, fn_len, value, mask);
}

inline void *fn_find_imm(const void *fn, size_t fn_len, int rd, uint64_t imm,
    gpwn_isa isa = GPWN_ISA_HOST) {
    return ::fn_find_imm(fn, fn_len, isa, rd, imm);
}

inline size_t fn_data_refs(const void *fn, size_t fn_len, gpwn_xref *out, size_t max,
    gpwn_isa isa = GPWN_ISA_HOST) {
    return ::fn_data_refs(fn, fn_len, isa, out, max);
}

template <size_t N>
inline size_t fn_data_refs(const void *fn, size_t fn_len, gpwn_xref (&out)[N],
    gpwn_isa isa = GPWN_ISA_HOST) {
    return ::fn_data_refs(fn, fn_len, isa, out, N);
}

inline size_t adr_back_n(void *site, uintptr_t *tgts, size_t max,
    size_t max_back = 256, gpwn_isa isa = GPWN_ISA_HOST, int prol_only = 0) {
    return ::adr_back_n(site, max_back, isa, tgts, max, prol_only);
}

template <size_t N>
inline size_t adr_back_n(void *site, uintptr_t (&tgts)[N],
    size_t max_back = 256, gpwn_isa isa = GPWN_ISA_HOST, int prol_only = 0) {
    return ::adr_back_n(site, max_back, isa, tgts, N, prol_only);
}

inline size_t fn_call_cluster(const void *fn, size_t fn_len,
    uintptr_t *callees, size_t max, gpwn_isa isa = GPWN_ISA_HOST) {
    return ::fn_call_cluster(fn, fn_len, isa, callees, max);
}

template <size_t N>
inline size_t fn_call_cluster(const void *fn, size_t fn_len,
    uintptr_t (&callees)[N], gpwn_isa isa = GPWN_ISA_HOST) {
    return ::fn_call_cluster(fn, fn_len, isa, callees, N);
}

} // namespace gpwn

#endif
