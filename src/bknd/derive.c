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
    const char *slot, const char *msg, int multi) {
    if (!rep)
        return;
    rep->ok = 0;
    rep->rule_i = ri;
    rep->bad_slot = slot;
    rep->msg = msg;
    if (multi)
        rep->multi++;
    else
        rep->missed++;
}

static void mark_multi(gpwn_slot *slots, size_t nslots, const char *name) {
    gpwn_slot *s = slot_find(slots, nslots, name);
    if (s)
        s->flags |= GPWN_SLOT_MULTI;
}

static void report_multi(gpwn_slot *slots, size_t nslots,
    gpwn_derive_report *rep, unsigned ri, const char *slot, const char *msg) {
    mark_multi(slots, nslots, slot);
    report_fail(rep, ri, slot, msg, 1);
}

static int set_slot(gpwn_slot *slots, size_t nslots, const char *name,
    uintptr_t addr, gpwn_derive_report *rep) {
    gpwn_slot *s = slot_find(slots, nslots, name);
    if (!s) {
        if (rep) {
            rep->ok = 0;
            rep->bad_slot = name;
            rep->msg = "missing slot";
        }
        return 0;
    }
    s->addr = addr;
    s->flags = (s->flags & ~(GPWN_SLOT_MISS | GPWN_SLOT_MULTI))
        | GPWN_SLOT_DERIVED | GPWN_SLOT_HIT;
    if (rep)
        rep->filled++;
    return 1;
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

static int unique_str_xref(const char *lib, const char *str,
    int str_flags, unsigned kinds, void **out_site, int *multi) {
    *out_site = NULL;
    *multi = 0;
    if (!lib || !str)
        return 0;
    void *hits[4];
    size_t ns = find_str_n(lib, str, str_flags, hits, 4);
    if (!ns)
        return 0;
    if (ns > 1) {
        *multi = 1;
        return 0;
    }
    if (!kinds)
        kinds = GPWN_XREF_DATA;
    gpwn_xref x[4];
    size_t nx = xref_n(lib, hits[0], kinds, x, 4);
    if (!nx)
        return 0;
    if (nx > 1) {
        *multi = 1;
        return 0;
    }
    *out_site = x[0].site;
    return 1;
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

/* the same bytes can show up in two maps. count one string, not two. */
static size_t dedupe_str_results(void **hits, size_t ns, size_t nbytes) {
    size_t out = 0;
    if (!hits || !ns || !nbytes)
        return 0;
    for (size_t i = 0; i < ns; i++) {
        const char *a = (const char *)hits[i];
        if (!a)
            continue;
        int dup = 0;
        for (size_t j = 0; j < out; j++) {
            if (memcmp((const char *)hits[j], a, nbytes) == 0) {
                dup = 1;
                break;
            }
        }
        if (!dup)
            hits[out++] = hits[i];
    }
    return out;
}

static int need_slot(gpwn_slot *slots, size_t nslots, const char *name,
    unsigned ri, int req, gpwn_derive_report *rep, gpwn_slot **out) {
    gpwn_slot *in = slot_find(slots, nslots, name);
    if (!in || !in->addr) {
        if (req)
            report_fail(rep, ri, name, "empty in", 0);
        return 0;
    }
    *out = in;
    return 1;
}

static int apply_rule(const gpwn_derive_ctx *ctx, gpwn_isa isa,
    gpwn_slot *slots, size_t nslots, const gpwn_derive_rule *r, unsigned ri,
    gpwn_derive_report *rep) {
    int req = (r->flags & GPWN_DRV_F_REQ) != 0;
    int uniq = (r->flags & GPWN_DRV_F_UNIQUE) != 0;
    size_t span = rule_span(ctx, r->max_fwd);
    size_t back = rule_back(ctx, r->max_back);

    switch (r->op) {
    case GPWN_DRV_SET: {
        if (!r->out)
            goto bad_rule;
        uintptr_t base = resolve_base(ctx);
        if (!base && ctx->lib) {
            if (req) {
                report_fail(rep, ri, r->out, "no lib base", 0);
                return 0;
            }
            return 1;
        }
        if (!set_slot(slots, nslots, r->out, base + r->rva, rep))
            return 0;
        return 1;
    }
    case GPWN_DRV_COPY: {
        if (!r->out || !r->in)
            goto bad_rule;
        gpwn_slot *in = slot_find(slots, nslots, r->in);
        if (!in || !in->addr) {
            if (req) {
                report_fail(rep, ri, r->in, "empty in", 0);
                return 0;
            }
            return 1;
        }
        return set_slot(slots, nslots, r->out, in->addr, rep);
    }
    case GPWN_DRV_STR_XREF: {
        /* nth exists because one string can have several xrefs */
        if (!r->out || !r->str || !ctx->lib)
            goto bad_rule;
        int sf = r->str_flags ? r->str_flags : (GPWN_STR_NUL | GPWN_STR_RODATA);
        void *hits[4];
        size_t ns = find_str_n(ctx->lib, r->str, sf, hits, 4);
        size_t nbytes = strlen(r->str);
        if (sf & GPWN_STR_NUL)
            nbytes++;
        ns = dedupe_str_results(hits, ns, nbytes);
        if (!ns) {
            if (req) {
                report_fail(rep, ri, r->out, "str_xref miss", 0);
                return 0;
            }
            return 1;
        }
        if (ns > 1) {
            if (req) {
                report_multi(slots, nslots, rep, ri, r->out, "multi str");
                return 0;
            }
            return 1;
        }
        unsigned kinds = r->xref_kinds ? r->xref_kinds : GPWN_XREF_DATA;
        gpwn_xref x[16];
        size_t nx = xref_n(ctx->lib, hits[0], kinds, x, 16);
        if (!nx) {
            if (req) {
                report_fail(rep, ri, r->out, "str_xref miss", 0);
                return 0;
            }
            return 1;
        }
        if (uniq && nx > 1) {
            report_multi(slots, nslots, rep, ri, r->out, "multi str/xref");
            return 0;
        }
        if (r->nth >= nx) {
            if (req) {
                report_fail(rep, ri, r->out, "str_xref nth miss", 0);
                return 0;
            }
            return 1;
        }
        void *addr = x[r->nth].site;
        if (r->flags & GPWN_DRV_F_FN) {
            void *fn = fn_start(addr, back, isa);
            if (!fn) {
                if (req) {
                    report_fail(rep, ri, r->out, "fn_start miss", 0);
                    return 0;
                }
                return 1;
            }
            addr = fn;
        }
        return set_slot(slots, nslots, r->out, (uintptr_t)addr, rep);
    }
    case GPWN_DRV_FN_START: {
        if (!r->out || !r->in)
            goto bad_rule;
        gpwn_slot *in = slot_find(slots, nslots, r->in);
        if (!in || !in->addr) {
            if (req) {
                report_fail(rep, ri, r->in, "empty in", 0);
                return 0;
            }
            return 1;
        }
        void *fn = fn_start((void *)in->addr, back, isa);
        if (!fn) {
            if (req) {
                report_fail(rep, ri, r->out, "fn_start miss", 0);
                return 0;
            }
            return 1;
        }
        return set_slot(slots, nslots, r->out, (uintptr_t)fn, rep);
    }
    case GPWN_DRV_BL_NTH: {
        if (!r->out || !r->in)
            goto bad_rule;
        gpwn_slot *in = slot_find(slots, nslots, r->in);
        if (!in || !in->addr) {
            if (req) {
                report_fail(rep, ri, r->in, "empty in", 0);
                return 0;
            }
            return 1;
        }
        size_t flen = rule_flen((void *)in->addr, span, isa);
        void *tgt = fn_bl_nth((void *)in->addr, flen, isa, r->nth);
        if (!tgt) {
            if (req) {
                report_fail(rep, ri, r->out, "bl_nth miss", 0);
                return 0;
            }
            return 1;
        }
        return set_slot(slots, nslots, r->out, (uintptr_t)tgt, rep);
    }
    case GPWN_DRV_NEXT_FN: {
        if (!r->out || !r->in)
            goto bad_rule;
        gpwn_slot *in = slot_find(slots, nslots, r->in);
        if (!in || !in->addr) {
            if (req) {
                report_fail(rep, ri, r->in, "empty in", 0);
                return 0;
            }
            return 1;
        }
        void *nxt = fn_next((void *)in->addr, span, isa);
        if (!nxt) {
            if (req) {
                report_fail(rep, ri, r->out, "next_fn miss", 0);
                return 0;
            }
            return 1;
        }
        return set_slot(slots, nslots, r->out, (uintptr_t)nxt, rep);
    }
    case GPWN_DRV_NANO: {
        if (!r->out || !r->in)
            goto bad_rule;
        gpwn_slot *in = slot_find(slots, nslots, r->in);
        if (!in || !in->addr) {
            if (req) {
                report_fail(rep, ri, r->in, "empty in", 0);
                return 0;
            }
            return 1;
        }
        void *tgt = nano_target((void *)in->addr, span, isa);
        if (!tgt) {
            if (req) {
                report_fail(rep, ri, r->out, "nano miss", 0);
                return 0;
            }
            return 1;
        }
        return set_slot(slots, nslots, r->out, (uintptr_t)tgt, rep);
    }
    case GPWN_DRV_FIND_U32: {
        if (!r->out || !r->in)
            goto bad_rule;
        gpwn_slot *in = slot_find(slots, nslots, r->in);
        if (!in || !in->addr) {
            if (req) {
                report_fail(rep, ri, r->in, "empty in", 0);
                return 0;
            }
            return 1;
        }
        size_t flen = rule_flen((void *)in->addr, span, isa);
        void *hit = fn_find_u32_mask((void *)in->addr, flen, r->u32, r->mask);
        if (!hit) {
            if (req) {
                report_fail(rep, ri, r->out, "find_u32 miss", 0);
                return 0;
            }
            return 1;
        }
        return set_slot(slots, nslots, r->out, (uintptr_t)hit, rep);
    }
    case GPWN_DRV_FIND_IMM: {
        if (!r->out || !r->in)
            goto bad_rule;
        gpwn_slot *in = slot_find(slots, nslots, r->in);
        if (!in || !in->addr) {
            if (req) {
                report_fail(rep, ri, r->in, "empty in", 0);
                return 0;
            }
            return 1;
        }
        size_t flen = rule_flen((void *)in->addr, span, isa);
        void *hit = fn_find_imm((void *)in->addr, flen, isa, r->rd, r->imm);
        if (!hit) {
            if (req) {
                report_fail(rep, ri, r->out, "find_imm miss", 0);
                return 0;
            }
            return 1;
        }
        return set_slot(slots, nslots, r->out, (uintptr_t)hit, rep);
    }
    case GPWN_DRV_FIND_BYTES: {
        if (!r->out || !r->in || !r->pat || !r->plen)
            goto bad_rule;
        gpwn_slot *in = slot_find(slots, nslots, r->in);
        if (!in || !in->addr) {
            if (req) {
                report_fail(rep, ri, r->in, "empty in", 0);
                return 0;
            }
            return 1;
        }
        size_t flen = rule_flen((void *)in->addr, span, isa);
        void *hit = fn_find_bytes((void *)in->addr, flen, r->pat, r->plen);
        if (!hit) {
            if (req) {
                report_fail(rep, ri, r->out, "find_bytes miss", 0);
                return 0;
            }
            return 1;
        }
        return set_slot(slots, nslots, r->out, (uintptr_t)hit, rep);
    }
    case GPWN_DRV_CALL_CLUSTER: {
        if (!r->in)
            goto bad_rule;
        gpwn_slot *in = slot_find(slots, nslots, r->in);
        if (!in || !in->addr) {
            if (req) {
                report_fail(rep, ri, r->in, "empty in", 0);
                return 0;
            }
            return 1;
        }
        size_t flen = rule_flen((void *)in->addr, span, isa);
        uintptr_t callees[64];
        size_t nc = fn_call_cluster((void *)in->addr, flen, isa, callees, 64);
        if (r->outs && r->nouts) {
            size_t fill = nc < r->nouts ? nc : r->nouts;
            for (size_t i = 0; i < fill; i++) {
                if (!set_slot(slots, nslots, r->outs[i], callees[i], rep))
                    return 0;
            }
            if (nc < r->nouts) {
                if (req) {
                    report_fail(rep, ri, r->outs[nc], "cluster short", 0);
                    return 0;
                }
                return 1;
            }
            return 1;
        }
        if (!r->out)
            goto bad_rule;
        if (r->nth >= nc) {
            if (req) {
                report_fail(rep, ri, r->out, "cluster nth miss", 0);
                return 0;
            }
            return 1;
        }
        return set_slot(slots, nslots, r->out, callees[r->nth], rep);
    }
    case GPWN_DRV_ADR_BACK_N: {
        if (!r->in)
            goto bad_rule;
        gpwn_slot *in = slot_find(slots, nslots, r->in);
        if (!in || !in->addr) {
            if (req) {
                report_fail(rep, ri, r->in, "empty in", 0);
                return 0;
            }
            return 1;
        }
        uintptr_t tgts[32];
        size_t want = r->nouts ? r->nouts : (size_t)r->nth + 1u;
        if (want > 32)
            want = 32;
        size_t nt = adr_back_n((void *)in->addr, back, isa, tgts, want,
            (r->flags & GPWN_DRV_F_PROL) ? 1 : 0);
        if (r->outs && r->nouts) {
            if (nt < r->nouts) {
                if (req) {
                    report_fail(rep, ri, r->outs[nt], "adr_back short", 0);
                    return 0;
                }
                return 1;
            }
            for (size_t i = 0; i < r->nouts; i++) {
                if (!set_slot(slots, nslots, r->outs[i], tgts[i], rep))
                    return 0;
            }
            return 1;
        }
        if (!r->out)
            goto bad_rule;
        if (r->nth >= nt) {
            if (req) {
                report_fail(rep, ri, r->out, "adr_back nth miss", 0);
                return 0;
            }
            return 1;
        }
        return set_slot(slots, nslots, r->out, tgts[r->nth], rep);
    }
    case GPWN_DRV_BYTE_PAT: {
        if (!r->out || !r->str)
            goto bad_rule;
        int multi = 0;
        void *hit = NULL;
        int ok = unique_byte_pat(ctx->lib, r->str, &hit, &multi);
        if (!ok) {
            if (multi && uniq) {
                report_multi(slots, nslots, rep, ri, r->out, "multi byte_pat");
                return 0;
            }
            if (req) {
                report_fail(rep, ri, r->out, "byte_pat miss", 0);
                return 0;
            }
            return 1;
        }
        return set_slot(slots, nslots, r->out, (uintptr_t)hit, rep);
    }
    case GPWN_DRV_NEXT_TERM: {
        if (!r->out || !r->in)
            goto bad_rule;
        gpwn_slot *in = NULL;
        if (!need_slot(slots, nslots, r->in, ri, req, rep, &in))
            return req ? 0 : 1;
        void *nxt = fn_next_term((void *)in->addr, span, isa);
        if (!nxt) {
            if (req) {
                report_fail(rep, ri, r->out, "next_term miss", 0);
                return 0;
            }
            return 1;
        }
        return set_slot(slots, nslots, r->out, (uintptr_t)nxt, rep);
    }
    case GPWN_DRV_BL_WHERE: {
        if (!r->out || !r->in)
            goto bad_rule;
        gpwn_slot *in = NULL;
        if (!need_slot(slots, nslots, r->in, ri, req, rep, &in))
            return req ? 0 : 1;
        size_t flen = fn_span((void *)in->addr, span, isa);
        if (!flen) {
            if (req) {
                report_fail(rep, ri, r->out, "no fn span", 0);
                return 0;
            }
            return 1;
        }
        gpwn_fn_pred pred;
        memset(&pred, 0, sizeof(pred));
        pred.size_min = r->size_min;
        pred.size_max = r->size_max;
        if (r->flags & GPWN_DRV_F_PROL)
            pred.prologue = 1;
        pred.pat = r->pat;
        pred.plen = r->plen;
        pred.bmask = r->bmask;
        pred.pat_entry = (r->flags & GPWN_DRV_F_ENTRY) ? 1 : 0;
        pred.pat_off = r->pat_off;
        pred.u32 = r->u32;
        pred.umask = r->mask;
        pred.match_imm = r->match_imm;
        pred.rd = r->rd;
        pred.imm = r->imm;
        if (r->str && ctx->lib) {
            int sf = r->str_flags ? r->str_flags : (GPWN_STR_NUL | GPWN_STR_RODATA);
            void *s = find_str(ctx->lib, r->str, sf);
            if (!s) {
                if (req) {
                    report_fail(rep, ri, r->out, "bl_where str miss", 0);
                    return 0;
                }
                return 1;
            }
            pred.must_ref = (uintptr_t)s;
        }
        uintptr_t hits[32];
        size_t nh = fn_bl_where_n((void *)in->addr, flen, isa, &pred, hits, 32);
        if (uniq && nh > 1) {
            report_multi(slots, nslots, rep, ri, r->out, "multi bl_where");
            return 0;
        }
        if (r->nth >= nh) {
            if (req) {
                report_fail(rep, ri, r->out, "bl_where miss", 0);
                return 0;
            }
            return 1;
        }
        return set_slot(slots, nslots, r->out, hits[r->nth], rep);
    }
    case GPWN_DRV_FIND_MASK: {
        if (!r->out || !r->in || !r->pat || !r->bmask || !r->plen)
            goto bad_rule;
        gpwn_slot *in = NULL;
        if (!need_slot(slots, nslots, r->in, ri, req, rep, &in))
            return req ? 0 : 1;
        size_t flen = rule_flen((void *)in->addr, span, isa);
        void *hit = fn_find_mask((void *)in->addr, flen, r->pat, r->bmask, r->plen);
        if (!hit) {
            if (req) {
                report_fail(rep, ri, r->out, "find_mask miss", 0);
                return 0;
            }
            return 1;
        }
        return set_slot(slots, nslots, r->out, (uintptr_t)hit, rep);
    }
    case GPWN_DRV_DATA_REF: {
        if (!r->out || !r->in)
            goto bad_rule;
        gpwn_slot *in = NULL;
        if (!need_slot(slots, nslots, r->in, ri, req, rep, &in))
            return req ? 0 : 1;
        size_t flen = fn_span((void *)in->addr, span, isa);
        if (!flen) {
            if (req) {
                report_fail(rep, ri, r->out, "no fn span", 0);
                return 0;
            }
            return 1;
        }
        gpwn_xref refs[64];
        size_t nr = fn_data_refs((void *)in->addr, flen, isa, refs, 64);
        if (r->nth >= nr) {
            if (req) {
                report_fail(rep, ri, r->out, "data_ref miss", 0);
                return 0;
            }
            return 1;
        }
        return set_slot(slots, nslots, r->out, (uintptr_t)refs[r->nth].target, rep);
    }
    case GPWN_DRV_STR_WITH: {
        if (!r->out || !r->str || !r->str2)
            goto bad_rule;
        int sf = r->str_flags ? r->str_flags : (GPWN_STR_NUL | GPWN_STR_RODATA);
        unsigned kinds = r->xref_kinds ? r->xref_kinds : GPWN_XREF_DATA;
        gpwn_xref hits[8];
        size_t nh = str_xref_with(ctx->lib, r->str, r->str2, sf, kinds, hits, 8);
        if (!nh) {
            if (req) {
                report_fail(rep, ri, r->out, "str_with miss", 0);
                return 0;
            }
            return 1;
        }
        if (nh > 1 && uniq) {
            report_multi(slots, nslots, rep, ri, r->out, "multi str_with");
            return 0;
        }
        void *addr = hits[0].site;
        if (r->flags & GPWN_DRV_F_FN) {
            void *fn = fn_start(addr, back, isa);
            if (!fn) {
                if (req) {
                    report_fail(rep, ri, r->out, "fn_start miss", 0);
                    return 0;
                }
                return 1;
            }
            addr = fn;
        }
        return set_slot(slots, nslots, r->out, (uintptr_t)addr, rep);
    }
    case GPWN_DRV_BL_CALLER: {
        if (!r->out || !r->in || !ctx->lib)
            goto bad_rule;
        gpwn_slot *in = NULL;
        if (!need_slot(slots, nslots, r->in, ri, req, rep, &in))
            return req ? 0 : 1;
        gpwn_fn_pred pred;
        memset(&pred, 0, sizeof(pred));
        pred.size_min = r->size_min;
        pred.size_max = r->size_max;
        pred.pat = r->pat;
        pred.plen = r->plen;
        pred.bmask = r->bmask;
        pred.pat_entry = (r->flags & GPWN_DRV_F_ENTRY) ? 1 : 0;
        pred.pat_off = r->pat_off;
        pred.match_imm = r->match_imm;
        pred.rd = r->rd;
        pred.imm = r->imm;
        if (r->str) {
            gpwn_slot *must = slot_find(slots, nslots, r->str);
            if (must && must->addr)
                pred.must_ref = must->addr;
        }
        unsigned kinds = r->xref_kinds ? r->xref_kinds : GPWN_XREF_BL;
        gpwn_xref xrs[64];
        size_t nx = xref_n(ctx->lib, (void *)in->addr, kinds, xrs, 64);
        uintptr_t hits[32];
        size_t nh = 0;
        size_t back = r->max_back ? r->max_back : (ctx->max_back ? ctx->max_back : 0x1000);
        for (size_t i = 0; i < nx && nh < 32; i++) {
            void *start = fn_start(xrs[i].site, back, isa);
            if (!start)
                start = xrs[i].site;
            uintptr_t a = (uintptr_t)start;
            int dup = 0;
            for (size_t j = 0; j < nh; j++) {
                if (hits[j] == a) {
                    dup = 1;
                    break;
                }
            }
            if (dup)
                continue;
            if (!fn_match(start, isa, &pred))
                continue;
            hits[nh++] = a;
        }
        if (uniq && nh > 1) {
            report_multi(slots, nslots, rep, ri, r->out, "multi bl_caller");
            return 0;
        }
        if (r->nth >= nh) {
            if (req) {
                report_fail(rep, ri, r->out,
                    nx == 0 ? "bl_caller no xref" : "bl_caller miss", 0);
                return 0;
            }
            return 1;
        }
        return set_slot(slots, nslots, r->out, hits[r->nth], rep);
    }
    case GPWN_DRV_VT_PICK: {
        if (!r->out || !r->in)
            goto bad_rule;
        gpwn_slot *in = NULL;
        if (!need_slot(slots, nslots, r->in, ri, req, rep, &in))
            return req ? 0 : 1;
        gpwn_fn_pred pred;
        memset(&pred, 0, sizeof(pred));
        pred.size_min = r->size_min;
        pred.size_max = r->size_max;
        if (r->flags & GPWN_DRV_F_PROL)
            pred.prologue = 1;
        pred.pat = r->pat;
        pred.plen = r->plen;
        pred.bmask = r->bmask;
        pred.u32 = r->u32;
        pred.umask = r->mask;
        pred.pat_entry = (r->flags & GPWN_DRV_F_ENTRY) ? 1 : 0;
        pred.pat_off = r->pat_off;
        pred.match_imm = r->match_imm;
        pred.rd = r->rd;
        pred.imm = r->imm;
        uintptr_t hit = uniq
            ? vt_pick_unique(in->addr, &pred, ctx->lib, isa)
            : vt_pick(in->addr, &pred, r->nth, ctx->lib, isa);
        if (!hit) {
            if (uniq && req) {
                unsigned cnt = 0;
                while (cnt < 2 && vt_pick(in->addr, &pred, cnt, ctx->lib, isa))
                    cnt++;
                if (cnt > 1) {
                    report_multi(slots, nslots, rep, ri, r->out, "vt_pick multi");
                    return 0;
                }
            }
            if (req) {
                report_fail(rep, ri, r->out, "vt_pick miss", 0);
                return 0;
            }
            return 1;
        }
        return set_slot(slots, nslots, r->out, hit, rep);
    }
    default:
        break;
    }

bad_rule:
    report_fail(rep, ri, r->out, "bad rule", 0);
    return 0;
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
        if (!apply_rule(ctx, isa, slots, nslots, &rules[i], (unsigned)i, rep)) {
            rep->ok = 0;
            return 1;
        }
        if (!rep->ok)
            return 1;
    }

    for (size_t i = 0; i < nslots; i++) {
        if ((slots[i].flags & GPWN_SLOT_REQ) && !slots[i].addr) {
            slots[i].flags |= GPWN_SLOT_MISS;
            report_fail(rep, (unsigned)nrules, slots[i].name,
                "required empty", 0);
            return 1;
        }
    }
    return 0;
}
