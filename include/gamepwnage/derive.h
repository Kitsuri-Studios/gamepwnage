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

#define GPWN_SLOT_HAND    (1u << 0)
#define GPWN_SLOT_DERIVED (1u << 1)
#define GPWN_SLOT_HIT     (1u << 2)
#define GPWN_SLOT_MISS    (1u << 3)
#define GPWN_SLOT_MULTI   (1u << 4)
#define GPWN_SLOT_REQ     (1u << 5)

typedef struct {
    const char *name;
    uintptr_t   addr;
    unsigned    flags;
} gpwn_slot;

enum {
    GPWN_DRV_SET = 1,      /* rva so a rebased module still hits */
    GPWN_DRV_STR_XREF,     /* string can have many xrefs, nth picks one */
    GPWN_DRV_FN_START,     /* a site inside a fn is not the fn */
    GPWN_DRV_BL_NTH,       /* call order is the stable id when names are gone */
    GPWN_DRV_NEXT_FN,      /* neighbor is the next prologue, not a fixed size */
    GPWN_DRV_NANO,         /* stub is a jump, the real fn is the target */
    GPWN_DRV_FIND_U32,     /* imm can be split, mask ignores the other bits */
    GPWN_DRV_FIND_BYTES,   /* raw bytes when the insn encoding is not stable */
    GPWN_DRV_CALL_CLUSTER, /* dup calls to one callee should count once */
    GPWN_DRV_ADR_BACK_N,   /* pc-rel load sits before the use site */
    GPWN_DRV_BYTE_PAT,     /* sig string, not a raw buffer the caller parsed */
    GPWN_DRV_COPY,         /* later rules need the same addr under another name */
    GPWN_DRV_NEXT_TERM,    /* ret can be mid-fn if something branches over it */
    GPWN_DRV_BL_WHERE,     /* pick a callee by shape when nth is not stable */
    GPWN_DRV_FIND_MASK,    /* some bytes in the pat are wild */
    GPWN_DRV_DATA_REF,     /* data load, not a call */
    GPWN_DRV_STR_WITH,     /* one string is not enough, both must share a fn */
    GPWN_DRV_VT_PICK,      /* slot index is not stable, match the method instead */
    GPWN_DRV_BL_CALLER,    /* start from the callee when the caller name is unknown */
    GPWN_DRV_FIND_IMM,     /* value into gpr, encoding may change */
};

#define GPWN_DRV_F_REQ    (1u << 0)
#define GPWN_DRV_F_UNIQUE (1u << 1)
#define GPWN_DRV_F_FN     (1u << 2)
#define GPWN_DRV_F_PROL   (1u << 3)
#define GPWN_DRV_F_ENTRY  (1u << 4)

typedef struct {
    unsigned    op;
    unsigned    flags;
    const char *out;
    const char *in;
    const char *str;
    const void *pat;
    size_t      plen;
    uintptr_t   rva;
    unsigned    nth;
    uint32_t    u32;
    uint32_t    mask;
    size_t      max_back;
    size_t      max_fwd;
    unsigned    xref_kinds;
    int         str_flags;
    const char *const *outs;
    size_t      nouts;
    size_t      size_min;
    size_t      size_max;
    const char *str2;
    const void *bmask;
    size_t      pat_off;
    int         match_imm; /* pred filter by materialize, not raw bits */
    int         rd;        /* -1 = any gpr */
    uint64_t    imm;
} gpwn_derive_rule;

typedef struct {
    const char *lib;
    gpwn_isa    isa;
    uintptr_t   base;
    size_t      fn_span;
    size_t      max_back;
} gpwn_derive_ctx;

typedef struct {
    int         ok;
    unsigned    filled;
    unsigned    missed;
    unsigned    multi;
    unsigned    rule_i;
    const char *bad_slot;
    const char *msg;
} gpwn_derive_report;

GPWNAPI gpwn_slot *slot_find(gpwn_slot *slots, size_t n, const char *name);
GPWNAPI uintptr_t slot_get(const gpwn_slot *slots, size_t n, const char *name);

GPWNAPI int derive_run(const gpwn_derive_ctx *ctx,
    gpwn_slot *slots, size_t nslots,
    const gpwn_derive_rule *rules, size_t nrules,
    gpwn_derive_report *rep);

#ifdef __cplusplus
}

#define GPWN_SLOT(n, ...) \
    slot{ n, 0, __VA_ARGS__ }
#define GPWN_SLOT_REQD(n) \
    slot{ n, 0, GPWN_SLOT_REQ }
#define GPWN_SLOT_HAND_RVA(n, a) \
    slot{ n, (uintptr_t)(a), GPWN_SLOT_HAND | GPWN_SLOT_HIT }

#define GPWN_RULE(...) \
    gpwn_derive_rule{ __VA_ARGS__ }

namespace gpwn {

inline gpwn_slot *slot_find(gpwn_slot *slots, size_t n, const char *name) {
    return ::slot_find(slots, n, name);
}

template <size_t N>
inline gpwn_slot *slot_find(gpwn_slot (&slots)[N], const char *name) {
    return ::slot_find(slots, N, name);
}

inline uintptr_t slot_get(const gpwn_slot *slots, size_t n, const char *name) {
    return ::slot_get(slots, n, name);
}

template <size_t N>
inline uintptr_t slot_get(const gpwn_slot (&slots)[N], const char *name) {
    return ::slot_get(slots, N, name);
}

template <size_t N>
inline uintptr_t slot_get(gpwn_slot (&slots)[N], const char *name) {
    return ::slot_get(slots, N, name);
}

inline int derive_run(const gpwn_derive_ctx &ctx,
    gpwn_slot *slots, size_t nslots,
    const gpwn_derive_rule *rules, size_t nrules,
    gpwn_derive_report *rep = nullptr) {
    return ::derive_run(&ctx, slots, nslots, rules, nrules, rep);
}

template <size_t NS, size_t NR>
inline int derive_run(const gpwn_derive_ctx &ctx,
    gpwn_slot (&slots)[NS],
    const gpwn_derive_rule (&rules)[NR],
    gpwn_derive_report *rep = nullptr) {
    return ::derive_run(&ctx, slots, NS, rules, NR, rep);
}

} // namespace gpwn

#endif
