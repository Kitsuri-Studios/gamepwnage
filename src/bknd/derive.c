/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#include "platform.h"

#include <string.h>
#include <stdlib.h>

#include "derive.h"
#include "fnwalk.h"
#include "xref.h"
#include "vftable.h"
#include "memscan.h"
#include "proc.h"

GPWNAPI gpwn_slot *slot_find(gpwn_slot *slots, size_t n, const char *name) {
    if (!slots || !name)
        return NULL;
    for (size_t i = 0; i < n; i++) {
        if (slots[i].name && strcmp(slots[i].name, name) == 0)
            return &slots[i];
    }
    return NULL;
}

GPWNAPI uintptr_t slot_get(const gpwn_slot *slots, size_t n, const char *name) {
    gpwn_slot *s = slot_find((gpwn_slot *)slots, n, name);
    return s ? s->addr : 0;
}

static void report_fail(gpwn_derive_report *rep, unsigned ri,
    const char *slot, const char *msg) {
    rep->ok = 0;
    rep->rule_i = ri;
    rep->bad_slot = slot;
    rep->msg = msg;
}

static uintptr_t resolve_base(const gpwn_derive_ctx *ctx) {
    if (ctx->base)
        return ctx->base;
    if (!ctx->lib)
        return 0;
    void *p = get_module_addr((char *)ctx->lib, NULL);
    return (uintptr_t)p;
}

static size_t rule_span(const gpwn_derive_ctx *ctx, size_t rule_fwd) {
    if (rule_fwd)
        return rule_fwd;
    return ctx->fn_span ? ctx->fn_span : 0x10000u;
}

static size_t rule_back(const gpwn_derive_ctx *ctx, size_t rule_back) {
    if (rule_back)
        return rule_back;
    return ctx->max_back ? ctx->max_back : 0x1000u;
}

static size_t scan_cap(const void *fn, size_t want) {
    if (!fn || !want)
        return 0;
    uintptr_t base = (uintptr_t)fn & ~1ull;
    uintptr_t end = get_map_end(base);
    if (!end || end <= base)
        return 0;
    size_t room = (size_t)(end - base);
    return want < room ? want : room;
}

/* no boundary: fall back to an explicit map-clamped scan window, not max_fwd */
static size_t rule_flen(const void *fn, size_t span, gpwn_isa isa) {
    size_t s = fn_span(fn, span, isa);
    if (s)
        return s;
    return scan_cap(fn, span);
}

static int unique_byte_pat(const char *lib, const char *sig,
    void **out, int *multi) {
    *out = NULL;
    *multi = 0;
    if (!sig)
        return 0;
    sigscan_handle *h = sigscan_setup(sig, lib, GPWN_SIGSCAN_XMEM);
    if (!h)
        return 0;
    void *a = get_sigscan_result(h);
    if (a == (void *)-1 || !a) {
        sigscan_cleanup(h);
        return 0;
    }
    void *b = get_sigscan_result(h);
    if (b != (void *)-1) {
        *multi = 1;
        sigscan_cleanup(h);
        return 0;
    }
    *out = a;
    sigscan_cleanup(h);
    return 1;
}

typedef struct {
    const gpwn_derive_ctx *ctx;
    const gpwn_derive_rule *r;
    unsigned ri;
    gpwn_isa isa;
    gpwn_slot *slots;
    size_t nslots;
    gpwn_derive_report *rep;
    size_t span;
    size_t back;
} rule_run;

/* The rule functions below return 0 to stop the run, 1 to continue. */

static int miss_slot(const rule_run *run, const char *slot, const char *msg) {
    if (!(run->r->flags & GPWN_DRV_F_REQ))
        return 1;
    report_fail(run->rep, run->ri, slot, msg);
    run->rep->missed++;
    return 0;
}

static int miss(const rule_run *run, const char *msg) {
    return miss_slot(run, run->r->out, msg);
}

static int fail_multi(const rule_run *run, const char *msg) {
    gpwn_slot *s = slot_find(run->slots, run->nslots, run->r->out);
    if (s)
        s->flags |= GPWN_SLOT_MULTI;
    report_fail(run->rep, run->ri, run->r->out, msg);
    run->rep->multi++;
    return 0;
}

static int fail_bad_rule(const rule_run *run) {
    report_fail(run->rep, run->ri, run->r->out, "bad rule");
    run->rep->missed++;
    return 0;
}

static int set_slot(const rule_run *run, const char *name, uintptr_t addr) {
    gpwn_slot *s = slot_find(run->slots, run->nslots, name);
    if (!s) {
        run->rep->ok = 0;
        run->rep->bad_slot = name;
        run->rep->msg = "missing slot";
        return 0;
    }
    s->addr = addr;
    s->flags = (s->flags & ~(GPWN_SLOT_MISS | GPWN_SLOT_MULTI))
        | GPWN_SLOT_DERIVED | GPWN_SLOT_HIT;
    run->rep->filled++;
    return 1;
}

static int set_out(const rule_run *run, uintptr_t addr) {
    return set_slot(run, run->r->out, addr);
}

static int set_out_or_miss(const rule_run *run, const void *hit,
    const char *msg) {
    return hit ? set_out(run, (uintptr_t)hit) : miss(run, msg);
}

static int set_out_nth(const rule_run *run, const uintptr_t *addrs, size_t n,
    const char *msg) {
    return run->r->nth < n ? set_out(run, addrs[run->r->nth]) : miss(run, msg);
}

static int set_out_site(const rule_run *run, void *site) {
    if (!(run->r->flags & GPWN_DRV_F_FN))
        return set_out(run, (uintptr_t)site);
    return set_out_or_miss(run, fn_start(site, run->back, run->isa),
        "fn_start miss");
}

static int wants_unique(const rule_run *run) {
    return (run->r->flags & GPWN_DRV_F_UNIQUE) != 0;
}

static int rule_str_flags(const gpwn_derive_rule *r) {
    return r->str_flags ? r->str_flags : (GPWN_STR_NUL | GPWN_STR_RODATA);
}

static unsigned rule_kinds(const gpwn_derive_rule *r, unsigned fallback) {
    return r->xref_kinds ? r->xref_kinds : fallback;
}

static gpwn_fn_pred rule_caller_pred(const gpwn_derive_rule *r) {
    return (gpwn_fn_pred){
        .size_min = r->size_min,
        .size_max = r->size_max,
        .pat = r->pat,
        .plen = r->plen,
        .bmask = r->bmask,
        .pat_entry = (r->flags & GPWN_DRV_F_ENTRY) != 0,
        .pat_off = r->pat_off,
        .match_imm = r->match_imm,
        .rd = r->rd,
        .imm = r->imm,
    };
}

static gpwn_fn_pred rule_callee_pred(const gpwn_derive_rule *r) {
    gpwn_fn_pred pred = rule_caller_pred(r);
    pred.prologue = (r->flags & GPWN_DRV_F_PROL) != 0;
    pred.u32 = r->u32;
    pred.umask = r->mask;
    return pred;
}

static int rule_has_args(const gpwn_derive_ctx *ctx,
    const gpwn_derive_rule *r) {
    switch (r->op) {
    case GPWN_DRV_SET:
        return r->out != NULL;
    case GPWN_DRV_STR_XREF:
        return r->out && r->str && ctx->lib;
    case GPWN_DRV_BYTE_PAT:
        return r->out && r->str;
    case GPWN_DRV_STR_WITH:
        return r->out && r->str && r->str2;
    case GPWN_DRV_COPY:
    case GPWN_DRV_FN_START:
    case GPWN_DRV_BL_NTH:
    case GPWN_DRV_NEXT_FN:
    case GPWN_DRV_NEXT_TERM:
    case GPWN_DRV_NANO:
    case GPWN_DRV_FIND_U32:
    case GPWN_DRV_FIND_IMM:
    case GPWN_DRV_BL_WHERE:
    case GPWN_DRV_DATA_REF:
    case GPWN_DRV_VT_PICK:
        return r->out && r->in;
    case GPWN_DRV_FIND_BYTES:
        return r->out && r->in && r->pat && r->plen;
    case GPWN_DRV_FIND_MASK:
        return r->out && r->in && r->pat && r->bmask && r->plen;
    case GPWN_DRV_BL_CALLER:
        return r->out && r->in && ctx->lib;
    case GPWN_DRV_CALL_CLUSTER:
    case GPWN_DRV_ADR_BACK_N:
        return r->in != NULL;
    default:
        return 0;
    }
}

static int apply_set(const rule_run *run) {
    uintptr_t base = resolve_base(run->ctx);
    if (!base && run->ctx->lib)
        return miss(run, "no lib base");
    return set_out(run, base + run->r->rva);
}

static int apply_str_xref(const rule_run *run) {
    const gpwn_derive_rule *r = run->r;
    const char *lib = run->ctx->lib;
    void *str = find_str(lib, r->str, rule_str_flags(r));
    if (!str)
        return miss(run, "str_xref miss");
    gpwn_xref x[16];
    size_t nx = xref_n(lib, str, rule_kinds(r, GPWN_XREF_DATA), x, 16);
    if (!nx)
        return miss(run, "str_xref miss");
    if (wants_unique(run) && nx > 1)
        return fail_multi(run, "multi str/xref");
    if (r->nth >= nx)
        return miss(run, "str_xref nth miss");
    return set_out_site(run, x[r->nth].site);
}

static int apply_str_with(const rule_run *run) {
    const gpwn_derive_rule *r = run->r;
    gpwn_xref hits[8];
    size_t nh = str_xref_with(run->ctx->lib, r->str, r->str2,
        rule_str_flags(r), rule_kinds(r, GPWN_XREF_DATA), hits, 8);
    if (!nh)
        return miss(run, "str_with miss");
    if (wants_unique(run) && nh > 1)
        return fail_multi(run, "multi str_with");
    return set_out_site(run, hits[0].site);
}

static int apply_byte_pat(const rule_run *run) {
    int multi = 0;
    void *hit = NULL;
    if (unique_byte_pat(run->ctx->lib, run->r->str, &hit, &multi))
        return set_out(run, (uintptr_t)hit);
    if (multi && wants_unique(run))
        return fail_multi(run, "multi byte_pat");
    return miss(run, "byte_pat miss");
}

static int apply_call_cluster(const rule_run *run, void *in) {
    const gpwn_derive_rule *r = run->r;
    uintptr_t callees[64];
    size_t nc = fn_call_cluster(in, rule_flen(in, run->span, run->isa),
        run->isa, callees, 64);
    if (r->outs && r->nouts) {
        for (size_t i = 0; i < nc && i < r->nouts; i++) {
            if (!set_slot(run, r->outs[i], callees[i]))
                return 0;
        }
        if (nc < r->nouts)
            return miss_slot(run, r->outs[nc], "cluster short");
        return 1;
    }
    if (!r->out)
        return fail_bad_rule(run);
    return set_out_nth(run, callees, nc, "cluster nth miss");
}

static int apply_adr_back(const rule_run *run, void *in) {
    enum { MAX_TARGETS = 32 };
    const gpwn_derive_rule *r = run->r;
    uintptr_t tgts[MAX_TARGETS];
    size_t want = r->nouts ? r->nouts : (size_t)r->nth + 1u;
    if (want > MAX_TARGETS)
        want = MAX_TARGETS;
    size_t nt = adr_back_n(in, run->back, run->isa, tgts, want,
        (r->flags & GPWN_DRV_F_PROL) != 0);
    if (r->outs && r->nouts) {
        if (nt < r->nouts)
            return miss_slot(run, r->outs[nt], "adr_back short");
        for (size_t i = 0; i < r->nouts; i++) {
            if (!set_slot(run, r->outs[i], tgts[i]))
                return 0;
        }
        return 1;
    }
    if (!r->out)
        return fail_bad_rule(run);
    return set_out_nth(run, tgts, nt, "adr_back nth miss");
}

static int apply_bl_where(const rule_run *run, void *in) {
    const gpwn_derive_rule *r = run->r;
    size_t flen = fn_span(in, run->span, run->isa);
    if (!flen)
        return miss(run, "no fn span");
    gpwn_fn_pred pred = rule_callee_pred(r);
    if (r->str && run->ctx->lib) {
        pred.must_ref = (uintptr_t)find_str(run->ctx->lib, r->str,
            rule_str_flags(r));
        if (!pred.must_ref)
            return miss(run, "bl_where str miss");
    }
    uintptr_t hits[32];
    size_t nh = fn_bl_where_n(in, flen, run->isa, &pred, hits, 32);
    if (wants_unique(run) && nh > 1)
        return fail_multi(run, "multi bl_where");
    return set_out_nth(run, hits, nh, "bl_where miss");
}

static int apply_data_ref(const rule_run *run, void *in) {
    size_t flen = fn_span(in, run->span, run->isa);
    if (!flen)
        return miss(run, "no fn span");
    gpwn_xref refs[64];
    size_t nr = fn_data_refs(in, flen, run->isa, refs, 64);
    if (run->r->nth >= nr)
        return miss(run, "data_ref miss");
    return set_out(run, (uintptr_t)refs[run->r->nth].target);
}

static int has_addr(const uintptr_t *addrs, size_t n, uintptr_t addr) {
    for (size_t i = 0; i < n; i++) {
        if (addrs[i] == addr)
            return 1;
    }
    return 0;
}

static int apply_bl_caller(const rule_run *run, void *in) {
    enum { MAX_CALL_SITES = 64, MAX_CALLERS = 32 };
    const gpwn_derive_rule *r = run->r;
    gpwn_fn_pred pred = rule_caller_pred(r);
    if (r->str)
        pred.must_ref = slot_get(run->slots, run->nslots, r->str);

    gpwn_xref sites[MAX_CALL_SITES];
    size_t nsites = xref_n(run->ctx->lib, in, rule_kinds(r, GPWN_XREF_BL),
        sites, MAX_CALL_SITES);
    uintptr_t callers[MAX_CALLERS];
    size_t n = 0;
    for (size_t i = 0; i < nsites && n < MAX_CALLERS; i++) {
        void *caller = fn_start(sites[i].site, run->back, run->isa);
        if (!caller)
            caller = sites[i].site;
        if (!has_addr(callers, n, (uintptr_t)caller)
            && fn_match(caller, run->isa, &pred))
            callers[n++] = (uintptr_t)caller;
    }
    if (wants_unique(run) && n > 1)
        return fail_multi(run, "multi bl_caller");
    return set_out_nth(run, callers, n,
        nsites ? "bl_caller miss" : "bl_caller no xref");
}

static int apply_vt_pick(const rule_run *run, void *in) {
    const char *lib = run->ctx->lib;
    uintptr_t vt = (uintptr_t)in;
    gpwn_fn_pred pred = rule_callee_pred(run->r);
    if (!wants_unique(run))
        return set_out_or_miss(run,
            (void *)vt_pick(vt, &pred, run->r->nth, lib, run->isa),
            "vt_pick miss");
    uintptr_t hit = vt_pick_unique(vt, &pred, lib, run->isa);
    if (hit)
        return set_out(run, hit);
    int is_ambiguous = (run->r->flags & GPWN_DRV_F_REQ)
        && vt_pick(vt, &pred, 0, lib, run->isa)
        && vt_pick(vt, &pred, 1, lib, run->isa);
    return is_ambiguous ? fail_multi(run, "vt_pick multi")
        : miss(run, "vt_pick miss");
}

static int apply_from_in(const rule_run *run, void *in) {
    const gpwn_derive_rule *r = run->r;
    size_t span = run->span;
    gpwn_isa isa = run->isa;

    switch (r->op) {
    case GPWN_DRV_COPY:
        return set_out(run, (uintptr_t)in);
    case GPWN_DRV_FN_START:
        return set_out_or_miss(run, fn_start(in, run->back, isa),
            "fn_start miss");
    case GPWN_DRV_NEXT_FN:
        return set_out_or_miss(run, fn_next(in, span, isa), "next_fn miss");
    case GPWN_DRV_NEXT_TERM:
        return set_out_or_miss(run, fn_next_term(in, span, isa),
            "next_term miss");
    case GPWN_DRV_NANO:
        return set_out_or_miss(run, nano_target(in, span, isa), "nano miss");
    case GPWN_DRV_BL_NTH:
        return set_out_or_miss(run,
            fn_bl_nth(in, rule_flen(in, span, isa), isa, r->nth),
            "bl_nth miss");
    case GPWN_DRV_FIND_U32:
        return set_out_or_miss(run,
            fn_find_u32_mask(in, rule_flen(in, span, isa), r->u32, r->mask),
            "find_u32 miss");
    case GPWN_DRV_FIND_IMM:
        return set_out_or_miss(run,
            fn_find_imm(in, rule_flen(in, span, isa), isa, r->rd, r->imm),
            "find_imm miss");
    case GPWN_DRV_FIND_BYTES:
        return set_out_or_miss(run,
            fn_find_bytes(in, rule_flen(in, span, isa), r->pat, r->plen),
            "find_bytes miss");
    case GPWN_DRV_FIND_MASK:
        return set_out_or_miss(run,
            fn_find_mask(in, rule_flen(in, span, isa), r->pat, r->bmask,
                r->plen),
            "find_mask miss");
    case GPWN_DRV_CALL_CLUSTER:
        return apply_call_cluster(run, in);
    case GPWN_DRV_ADR_BACK_N:
        return apply_adr_back(run, in);
    case GPWN_DRV_BL_WHERE:
        return apply_bl_where(run, in);
    case GPWN_DRV_DATA_REF:
        return apply_data_ref(run, in);
    case GPWN_DRV_BL_CALLER:
        return apply_bl_caller(run, in);
    case GPWN_DRV_VT_PICK:
        return apply_vt_pick(run, in);
    default:
        return fail_bad_rule(run);
    }
}

static int apply_rule(const rule_run *run) {
    const gpwn_derive_rule *r = run->r;
    if (!rule_has_args(run->ctx, r))
        return fail_bad_rule(run);

    switch (r->op) {
    case GPWN_DRV_SET:
        return apply_set(run);
    case GPWN_DRV_STR_XREF:
        return apply_str_xref(run);
    case GPWN_DRV_STR_WITH:
        return apply_str_with(run);
    case GPWN_DRV_BYTE_PAT:
        return apply_byte_pat(run);
    default:
        break;
    }
    uintptr_t in = slot_get(run->slots, run->nslots, r->in);
    if (!in)
        return miss_slot(run, r->in, "empty in");
    return apply_from_in(run, (void *)in);
}

GPWNAPI int derive_run(const gpwn_derive_ctx *ctx,
    gpwn_slot *slots, size_t nslots,
    const gpwn_derive_rule *rules, size_t nrules,
    gpwn_derive_report *rep) {
    gpwn_derive_report local;
    if (!rep)
        rep = &local;
    memset(rep, 0, sizeof(*rep));
    rep->ok = 1;
    if (!ctx || !slots || !nslots || !rules || !nrules) {
        rep->ok = 0;
        rep->msg = "bad args";
        return -1;
    }

    gpwn_isa isa = ctx->isa;
    if (isa == GPWN_ISA_HOST)
        isa = isa_host();

    if (ctx->lib && isa == GPWN_ISA_AARCH64)
        (void)xref_cache(ctx->lib);

    for (size_t i = 0; i < nrules; i++) {
        rule_run run = {
            .ctx = ctx, .r = &rules[i], .ri = (unsigned)i, .isa = isa,
            .slots = slots, .nslots = nslots, .rep = rep,
            .span = rule_span(ctx, rules[i].max_fwd),
            .back = rule_back(ctx, rules[i].max_back),
        };
        if (!apply_rule(&run))
            return 1;
    }

    for (size_t i = 0; i < nslots; i++) {
        if ((slots[i].flags & GPWN_SLOT_REQ) && !slots[i].addr) {
            slots[i].flags |= GPWN_SLOT_MISS;
            report_fail(rep, (unsigned)nrules, slots[i].name,
                "required empty");
            rep->missed++;
            return 1;
        }
    }
    return 0;
}
