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
#include <stddef.h>
#include <pthread.h>
#include <sys/mman.h>
#if defined(__aarch64__)
#include <arm_neon.h>
#endif

#include "proc.h"
#include "xref.h"
#include "extras.h"
#include "fnwalk.h"
#include "arch/aarch64_decode.h"
#include "arch/arm_decode.h"
#include "arch/x86_decode.h"

static int str_flags_norm(int flags) {
    if (!flags)
        return GPWN_STR_NUL | GPWN_STR_RODATA;
    return flags;
}

typedef struct {
    uintptr_t target;
    uintptr_t site;
    unsigned kind;
} gpwn_rx;

static char g_rx_lib[256];
static gpwn_rx *g_rx;
static size_t g_rx_n;
static size_t g_rx_cap;
static int g_rx_ready;

static pthread_mutex_t g_rx_lock = PTHREAD_MUTEX_INITIALIZER;

#define GPWN_LIVE_CACHE_MAX 256u

static gpwn_xref g_live_rows[GPWN_LIVE_CACHE_MAX];
static size_t g_live_n;
static int g_live_ready;
static char g_live_lib[256];
static uintptr_t g_live_target;
static unsigned g_live_kinds;

static void xref_drop_locked(void) {
    free(g_rx);
    g_rx = NULL;
    g_rx_n = 0;
    g_rx_cap = 0;
    g_rx_ready = 0;
    g_rx_lib[0] = 0;
}

static void xref_live_drop_locked(void) {
    g_live_ready = 0;
    g_live_n = 0;
    g_live_lib[0] = 0;
    g_live_target = 0;
    g_live_kinds = 0;
}

GPWNAPI void xref_invalidate(void) {
    pthread_mutex_lock(&g_rx_lock);
    xref_drop_locked();
    xref_live_drop_locked();
    pthread_mutex_unlock(&g_rx_lock);
}

typedef struct gpwn_rx_blk {
    struct gpwn_rx_blk *next;
    size_t n;
    size_t cap;
    gpwn_rx *rows;
} gpwn_rx_blk;

typedef struct {
    gpwn_rx_blk *head;
    gpwn_rx_blk *tail;
    size_t begin;
    size_t n;
} gpwn_rx_part;

static gpwn_rx_blk *xref_blk_new(size_t cap) {
    gpwn_rx_blk *k;
    if (!cap)
        return NULL;
    k = (gpwn_rx_blk *)malloc(sizeof(*k));
    if (!k)
        return NULL;
    k->rows = (gpwn_rx *)malloc(cap * sizeof(gpwn_rx));
    if (!k->rows) {
        free(k);
        return NULL;
    }
    k->next = NULL;
    k->n = 0;
    k->cap = cap;
    return k;
}

static int xref_push_buf(gpwn_rx_part *b, uintptr_t target, uintptr_t site, unsigned kind) {
    gpwn_rx_blk *k = b->tail;
    if (!k || k->n >= k->cap) {
        size_t nc = k ? k->cap * 2 : (1u << 15);
        if (nc > (1u << 20))
            nc = 1u << 20;
        k = xref_blk_new(nc);
        if (!k)
            return 0;
        if (b->tail)
            b->tail->next = k;
        else
            b->head = k;
        b->tail = k;
    }
    k->rows[k->n].target = target;
    k->rows[k->n].site = site;
    k->rows[k->n].kind = kind;
    k->n++;
    b->n++;
    return 1;
}

static void xref_part_free(gpwn_rx_part *b) {
    gpwn_rx_blk *k = b->head;
    while (k) {
        gpwn_rx_blk *n = k->next;
        free(k->rows);
        free(k);
        k = n;
    }
    b->head = NULL;
    b->tail = NULL;
    b->n = 0;
}

static void xref_part_dump(gpwn_rx_part *b, gpwn_rx *dst) {
    size_t off = 0;
    for (gpwn_rx_blk *k = b->head; k; k = k->next) {
        if (!k->n)
            continue;
        memcpy(dst + off, k->rows, k->n * sizeof(gpwn_rx));
        off += k->n;
    }
}

static int xref_cmp(const void *a, const void *b) {
    const gpwn_rx *x = (const gpwn_rx *)a;
    const gpwn_rx *y = (const gpwn_rx *)b;
    if (x->target < y->target)
        return -1;
    if (x->target > y->target)
        return 1;
    if (x->site < y->site)
        return -1;
    if (x->site > y->site)
        return 1;
    return 0;
}

/* stable target radix. parts dump in site order first */
static void xref_sort(gpwn_rx *a, size_t n) {
    if (n < 2)
        return;
    if (!radix_u64(a, n, sizeof(gpwn_rx), offsetof(gpwn_rx, target)))
        qsort(a, n, sizeof(gpwn_rx), xref_cmp);
}

static uintptr_t xref_adr(uint32_t i, uintptr_t pc) {
    int64_t imm = (int64_t)bits32(i, 29, 30)
        | ((int64_t)bits32(i, 5, 23) << 2);
    return pc + (uintptr_t)sx64(imm, 21);
}

static uintptr_t xref_page(uint32_t i, uintptr_t pc) {
    int64_t imm = (int64_t)bits32(i, 29, 30)
        | ((int64_t)bits32(i, 5, 23) << 2);
    imm = sx64(imm, 21) << 12;
    return (pc & ~0xfffull) + (uintptr_t)imm;
}

static uintptr_t xref_bl(uint32_t i, uintptr_t pc) {
    return pc + (uintptr_t)(sx64(i & 0x3ffffff, 26) << 2);
}

static uintptr_t xref_lit(uint32_t i, uintptr_t pc) {
    return pc + (uintptr_t)(sx64(bits32(i, 5, 23), 19) << 2);
}

typedef struct {
    uintptr_t pc;
    uintptr_t page;
    size_t born;
    unsigned rd;
    unsigned seen_n;
} gpwn_rx_hot;

#if defined(__aarch64__)
/* bit per lane. follow adds add/ldr x/w */
static unsigned xref_neon4(const uint32_t *p, int want_follow) {
    uint32x4_t v = vld1q_u32(p);
    uint32x4_t hi = vshrq_n_u32(v, 24);
    uint32x4_t m;
    uint32_t lane[4];
    unsigned out = 0;
    m = vceqq_u32(vandq_u32(hi, vdupq_n_u32(0x9fu)), vdupq_n_u32(0x10u));
    m = vorrq_u32(m, vceqq_u32(vandq_u32(hi, vdupq_n_u32(0x9fu)), vdupq_n_u32(0x90u)));
    m = vorrq_u32(m, vceqq_u32(vandq_u32(hi, vdupq_n_u32(0xfcu)), vdupq_n_u32(0x94u)));
    m = vorrq_u32(m, vceqq_u32(vandq_u32(v, vdupq_n_u32(0x3b000000u)),
        vdupq_n_u32(0x18000000u)));
    if (want_follow) {
        uint32x4_t op = vshrq_n_u32(v, 22);
        m = vorrq_u32(m, vceqq_u32(op, vdupq_n_u32(0x244u)));
        m = vorrq_u32(m, vceqq_u32(op, vdupq_n_u32(0x3e5u)));
        m = vorrq_u32(m, vceqq_u32(op, vdupq_n_u32(0x2e5u)));
    }
    vst1q_u32(lane, m);
    if (lane[0]) out |= 1u;
    if (lane[1]) out |= 2u;
    if (lane[2]) out |= 4u;
    if (lane[3]) out |= 8u;
    return out;
}
#endif

static int xref_one(const uint32_t *code, uintptr_t code_va, size_t i, size_t hi,
    gpwn_rx_part *out, gpwn_rx_hot *hot,
    uintptr_t seen[][GPWN_XREF_FOLLOW], unsigned *act, unsigned *pnact) {
    uint32_t inst = code[i];
    unsigned op = inst >> 22;
    unsigned nact = *pnact;

    if (nact && (op == 0x244u || op == 0x3e5u || op == 0x2e5u)) {
        unsigned rn = (inst >> 5) & 0x1fu;
        unsigned imm = (inst >> 10) & 0xfffu;
        for (unsigned k = 0; k < nact; k++) {
            unsigned slot = act[k];
            gpwn_rx_hot *H = &hot[slot];
            uintptr_t tgt;
            unsigned kind;
            int dup = 0;
            if (H->rd != rn || i > H->born + GPWN_XREF_FOLLOW)
                continue;
            if (op == 0x244u) {
                tgt = H->page + imm;
                kind = GPWN_XREF_ADRP_ADD;
            } else if (op == 0x3e5u) {
                tgt = H->page + ((uintptr_t)imm << 3);
                kind = GPWN_XREF_ADRP_LDR;
            } else {
                tgt = H->page + ((uintptr_t)imm << 2);
                kind = GPWN_XREF_ADRP_LDR;
            }
            for (unsigned s = 0; s < H->seen_n; s++) {
                if (seen[slot][s] == tgt) {
                    dup = 1;
                    break;
                }
            }
            if (dup)
                continue;
            if (H->seen_n < GPWN_XREF_FOLLOW)
                seen[slot][H->seen_n++] = tgt;
            if (!xref_push_buf(out, tgt, H->pc, kind))
                return 0;
        }
    }

    if (i >= hi)
        return 1;

    switch (inst >> 24) {
    case 0x10: case 0x30: case 0x50: case 0x70: { /* adr */
        uintptr_t pc = code_va + i * 4u;
        if (!xref_push_buf(out, xref_adr(inst, pc), pc, GPWN_XREF_ADR))
            return 0;
        break;
    }
    case 0x94: case 0x95: case 0x96: case 0x97: { /* bl */
        uintptr_t pc = code_va + i * 4u;
        if (!xref_push_buf(out, xref_bl(inst, pc), pc, GPWN_XREF_BL))
            return 0;
        break;
    }
    case 0x18: case 0x1c: case 0x58: case 0x5c:
    case 0x98: case 0x9c: case 0xd8: case 0xdc: { /* ldr lit */
        uintptr_t pc = code_va + i * 4u;
        if (!xref_push_buf(out, xref_lit(inst, pc), pc, GPWN_XREF_LDR_LIT))
            return 0;
        break;
    }
    case 0x90: case 0xb0: case 0xd0: case 0xf0: { /* adrp */
        unsigned w = 0;
        uint64_t used = 0;
        unsigned slot = 0;
        uint64_t bit = 1;
        uintptr_t pc;
        gpwn_rx_hot *H;
        for (unsigned k = 0; k < nact; k++) {
            unsigned s = act[k];
            if (i > hot[s].born + GPWN_XREF_FOLLOW)
                continue;
            act[w++] = s;
            used |= 1ull << s;
        }
        nact = w;
        if (nact >= GPWN_XREF_FOLLOW + 1)
            break;
        while (used & bit) {
            bit <<= 1;
            slot++;
        }
        pc = code_va + i * 4u;
        H = &hot[slot];
        H->pc = pc;
        H->page = xref_page(inst, pc);
        H->rd = inst & 0x1fu;
        H->born = i;
        H->seen_n = 0;
        act[nact++] = slot;
        break;
    }
    default:
        break;
    }
    *pnact = nact;
    return 1;
}

/* owns [lo, hi). reads hi+FOLLOW so a late adrp still sees its add/ldr */
static int xref_index_range(const uint32_t *code, size_t ninsn, uintptr_t code_va,
    size_t lo, size_t hi, gpwn_rx_part *out) {
    gpwn_rx_hot hot[GPWN_XREF_FOLLOW + 1];
    uintptr_t seen[GPWN_XREF_FOLLOW + 1][GPWN_XREF_FOLLOW];
    unsigned act[GPWN_XREF_FOLLOW + 1];
    unsigned nact = 0;
    size_t stop = hi + GPWN_XREF_FOLLOW;
    size_t i = lo;
    if (stop > ninsn)
        stop = ninsn;
#if defined(__aarch64__)
    while (i + 4 <= stop) {
        unsigned mask = xref_neon4(code + i, nact != 0);
        if (!mask) {
            i += 4;
            continue;
        }
        for (unsigned lane = 0; lane < 4; lane++) {
            if (!(mask & (1u << lane)))
                continue;
            if (!xref_one(code, code_va, i + lane, hi, out, hot, seen, act, &nact))
                return 0;
        }
        i += 4;
    }
#endif
    for (; i < stop; i++) {
        if (!xref_one(code, code_va, i, hi, out, hot, seen, act, &nact))
            return 0;
    }
    return 1;
}

typedef struct {
    const uint32_t *code;
    size_t ninsn;
    uintptr_t code_va;
    gpwn_rx_part part[GPWN_PARALLEL_MAX];
    unsigned nt;
    int fail;
} gpwn_rx_job;

typedef struct {
    gpwn_rx_part *part;
    size_t *off;
    unsigned nt;
} gpwn_rx_merge;

static void xref_span(void *arg, size_t begin, size_t end) {
    gpwn_rx_job *j = (gpwn_rx_job *)arg;
    unsigned id;
    for (id = 0; id < j->nt; id++) {
        if (j->part[id].begin == begin)
            break;
    }
    if (id >= j->nt) {
        __atomic_store_n(&j->fail, 1, __ATOMIC_RELAXED);
        return;
    }
    if (!xref_index_range(j->code, j->ninsn, j->code_va, begin, end, &j->part[id]))
        __atomic_store_n(&j->fail, 1, __ATOMIC_RELAXED);
}

static void xref_merge_span(void *arg, size_t begin, size_t end) {
    gpwn_rx_merge *m = (gpwn_rx_merge *)arg;
    for (size_t i = begin; i < end; i++) {
        if (!m->part[i].n)
            continue;
        xref_part_dump(&m->part[i], g_rx + m->off[i]);
    }
}

static unsigned xref_threads(size_t ninsn) {
    unsigned n = cpu_count();
    if (n > 8)
        n = 8;
    if ((size_t)n > ninsn)
        n = (unsigned)ninsn;
    if (n < 1)
        n = 1;
    return n;
}

static int xref_gather(gpwn_rx_part *part, unsigned nt) {
    size_t off[GPWN_PARALLEL_MAX];
    size_t add = 0;
    size_t need;
    gpwn_rx_merge m;
    for (unsigned i = 0; i < nt; i++) {
        off[i] = g_rx_n + add;
        add += part[i].n;
    }
    if (!add)
        return 1;
    need = g_rx_n + add;
    if (need > g_rx_cap) {
        size_t nc = g_rx_cap ? g_rx_cap : (1u << 18);
        while (nc < need) {
            if (nc > (size_t)-1 / 2)
                return 0;
            nc *= 2;
        }
        gpwn_rx *p = (gpwn_rx *)realloc(g_rx, nc * sizeof(gpwn_rx));
        if (!p)
            return 0;
        g_rx = p;
        g_rx_cap = nc;
    }
    m.part = part;
    m.off = off;
    m.nt = nt;
    if (nt > 1)
        (void)parallel_span(nt, nt, xref_merge_span, &m);
    else
        xref_merge_span(&m, 0, nt);
    g_rx_n = need;
    return 1;
}

static int xref_index_a64(const uint32_t *code, size_t ninsn, uintptr_t code_va) {
    gpwn_rx_job job;
    unsigned nt;
    int ok = 1;
    memset(&job, 0, sizeof(job));
    job.code = code;
    job.ninsn = ninsn;
    job.code_va = code_va;
    nt = xref_threads(ninsn);
    job.nt = nt;
    if (nt < 2 || ninsn < (1u << 16)) {
        job.nt = 1;
        job.part[0].begin = 0;
        if (!xref_index_range(code, ninsn, code_va, 0, ninsn, &job.part[0]))
            ok = 0;
    } else {
        size_t cursor = 0;
        size_t chunk = ninsn / nt;
        size_t rem = ninsn % nt;
        for (unsigned i = 0; i < nt; i++) {
            size_t len = chunk + (i < rem ? 1u : 0u);
            size_t guess = len / 16;
            if (guess < 8192)
                guess = 8192;
            if (guess > (1u << 18))
                guess = 1u << 18;
            job.part[i].begin = cursor;
            job.part[i].head = job.part[i].tail = xref_blk_new(guess);
            if (!job.part[i].head) {
                ok = 0;
                break;
            }
            cursor += len;
        }
        if (ok && (!parallel_span(ninsn, nt, xref_span, &job) || job.fail))
            ok = 0;
    }
    if (ok && !xref_gather(job.part, job.nt))
        ok = 0;
    for (unsigned i = 0; i < GPWN_PARALLEL_MAX; i++)
        xref_part_free(&job.part[i]);
    return ok;
}

static int xref_build_locked(const char *libname) {
    if (g_rx_ready && g_rx_lib[0]
        && strncmp(g_rx_lib, libname, sizeof(g_rx_lib) - 1) == 0)
        return 1;
    xref_drop_locked();
    if (isa_host() != GPWN_ISA_AARCH64)
        return 0;
    proc_map *maps = NULL;
    unsigned int nmaps = 0;
    if (!get_lib_maps(libname, &maps, &nmaps))
        return 0;
    for (unsigned int i = 0; i < nmaps; i++) {
        if (!(maps[i].prot & PROT_EXEC))
            continue;
        size_t len = maps[i].end - maps[i].start;
        if (len < 4)
            continue;
        if (!xref_index_a64((const uint32_t *)(uintptr_t)maps[i].start,
                len / 4, maps[i].start)) {
            xref_drop_locked();
            return 0;
        }
    }
    if (g_rx_n)
        xref_sort(g_rx, g_rx_n);
    strncpy(g_rx_lib, libname, sizeof(g_rx_lib) - 1);
    g_rx_lib[sizeof(g_rx_lib) - 1] = 0;
    g_rx_ready = 1;
    return 1;
}

static size_t xref_query_locked(uintptr_t target, unsigned kinds,
    gpwn_xref *out, size_t max) {
    if (!g_rx_ready || !g_rx_n || !out || !max)
        return 0;
    size_t lo = 0, hi = g_rx_n;
    while (lo < hi) {
        size_t mid = lo + ((hi - lo) >> 1);
        if (g_rx[mid].target < target)
            lo = mid + 1;
        else
            hi = mid;
    }
    size_t n = 0;
    for (size_t i = lo; i < g_rx_n && g_rx[i].target == target && n < max; i++) {
        if (!(g_rx[i].kind & kinds))
            continue;
        out[n].site = (void *)g_rx[i].site;
        out[n].target = (void *)target;
        out[n].kind = g_rx[i].kind;
        n++;
    }
    return n;
}

#define GPWN_RX_KINDS (GPWN_XREF_DATA | GPWN_XREF_BL)

static int map_ok_str(const proc_map *m, int pass_rodata) {
    if (!(m->prot & PROT_READ))
        return 0;
    if (pass_rodata)
        return !(m->prot & PROT_EXEC);
    return 1;
}

static void *find_str_maps(const char *libname, const char *str,
    int flags, void *after, void **out, size_t max, size_t *filled) {
    if (filled)
        *filled = 0;
    if (!str)
        return NULL;
    flags = str_flags_norm(flags);
    size_t nlen = strlen(str);
    if (flags & GPWN_STR_NUL)
        nlen += 1;
    if (!nlen)
        return NULL;

    proc_map *maps = NULL;
    unsigned int map_count = 0;
    if (!get_lib_maps(libname, &maps, &map_count))
        return NULL;

    int want_ro = (flags & GPWN_STR_RODATA) && !(flags & GPWN_STR_ANY_READ);
    int passes = want_ro ? 2 : 1;
    void *first = NULL;
    size_t nout = 0;

    for (int pass = 0; pass < passes; pass++) {
        int ro_only = want_ro && (pass == 0);
        for (unsigned int i = 0; i < map_count; i++) {
            if (!map_ok_str(&maps[i], ro_only))
                continue;
            size_t len = maps[i].end - maps[i].start;
            if (len < nlen)
                continue;
#if defined(__SANITIZE_ADDRESS__)
            if (len > (1u << 20))
                continue;
#endif
            if (GPWN_ASAN_POISONED((void *)maps[i].start, len))
                continue;
            void *hit = bytes_find((void *)maps[i].start, len,
                str, nlen, after);
            while (hit) {
                if (!first)
                    first = hit;
                if (out && nout < max)
                    out[nout++] = hit;
                else if (!out)
                    return hit;
                if (out && nout >= max) {
                    if (filled)
                        *filled = nout;
                    return first;
                }
                hit = bytes_find((void *)maps[i].start, len,
                    str, nlen, hit);
            }
        }
        if (first)
            break;
    }

    if (filled)
        *filled = nout;
    return first;
}

GPWNAPI void *find_str(const char *libname, const char *str, int flags) {
    return find_str_maps(libname, str, flags, NULL, NULL, 0, NULL);
}

GPWNAPI void *find_str_from(const char *libname, const char *str,
    int flags, void *after) {
    return find_str_maps(libname, str, flags, after, NULL, 0, NULL);
}

GPWNAPI size_t find_str_n(const char *libname, const char *str,
    int flags, void **out, size_t max) {
    if (!out || !max)
        return 0;
    size_t n = 0;
    find_str_maps(libname, str, flags, NULL, out, max, &n);
    return n;
}

static int push_xref(gpwn_xref *out, size_t max, size_t *n,
    void *site, void *target, unsigned kind) {
    if (*n >= max)
        return 0;
    out[*n].site = site;
    out[*n].target = target;
    out[*n].kind = kind;
    (*n)++;
    return 1;
}

static size_t xref_scan_a64(const uint32_t *code, size_t ninsn,
    uintptr_t code_va, uintptr_t target, unsigned kinds,
    gpwn_xref *out, size_t max) {
    size_t n = 0;
    if (!code || !ninsn)
        return 0;
    uintptr_t tgt_page = target & ~0xfffull;
    uintptr_t tgt_lo = target & 0xfffull;

    for (size_t i = 0; i < ninsn; i++) {
        uint32_t inst = code[i];
        uintptr_t pc = code_va + i * 4u;

        if ((kinds & GPWN_XREF_ADR) && a64_is_adr(inst)
            && a64_adr_target(inst, pc) == target) {
            if (!push_xref(out, max, &n, (void *)(uintptr_t)pc,
                    (void *)(uintptr_t)target, GPWN_XREF_ADR))
                return n;
        }

        if ((kinds & (GPWN_XREF_ADRP_ADD | GPWN_XREF_ADRP_LDR))
            && a64_is_adrp(inst)
            && a64_adrp_page(inst, pc) == tgt_page) {
            unsigned rd = a64_rd(inst);
            size_t lim = i + 1 + GPWN_XREF_FOLLOW;
            if (lim > ninsn)
                lim = ninsn;
            for (size_t j = i + 1; j < lim; j++) {
                uint32_t ninst = code[j];
                if (a64_rn(ninst) != rd)
                    continue;
                if ((kinds & GPWN_XREF_ADRP_ADD) && a64_is_add_imm(ninst)
                    && a64_add_imm12(ninst) == tgt_lo) {
                    if (!push_xref(out, max, &n, (void *)(uintptr_t)pc,
                            (void *)(uintptr_t)target, GPWN_XREF_ADRP_ADD))
                        return n;
                    break;
                }
                if (kinds & GPWN_XREF_ADRP_LDR) {
                    unsigned imm = a64_ldr_uoff_imm12(ninst);
                    int hit = 0;
                    if (a64_is_ldr_uoff64(ninst)
                        && tgt_page + ((uintptr_t)imm << 3) == target)
                        hit = 1;
                    else if (a64_is_ldr_uoff32(ninst)
                        && tgt_page + ((uintptr_t)imm << 2) == target)
                        hit = 1;
                    if (hit) {
                        if (!push_xref(out, max, &n, (void *)(uintptr_t)pc,
                                (void *)(uintptr_t)target, GPWN_XREF_ADRP_LDR))
                            return n;
                        break;
                    }
                }
            }
        }

        if ((kinds & GPWN_XREF_LDR_LIT) && a64_is_ldr_lit(inst)
            && a64_ldr_lit_target(inst, pc) == target) {
            if (!push_xref(out, max, &n, (void *)(uintptr_t)pc,
                    (void *)(uintptr_t)target, GPWN_XREF_LDR_LIT))
                return n;
        }

        if ((kinds & GPWN_XREF_BL) && a64_is_bl(inst)
            && a64_b_bl_target(inst, pc) == target) {
            if (!push_xref(out, max, &n, (void *)(uintptr_t)pc,
                    (void *)(uintptr_t)target, GPWN_XREF_BL))
                return n;
        }

        if (kinds & GPWN_XREF_B) {
            int hit = 0;
            if (a64_is_b(inst) && a64_b_bl_target(inst, pc) == target)
                hit = 1;
            else if (a64_is_b_cond(inst)
                && a64_b_cond_target(inst, pc) == target)
                hit = 1;
            else if (a64_is_cbz(inst)
                && a64_cbz_target(inst, pc) == target)
                hit = 1;
            else if (a64_is_tbz(inst)
                && a64_tbz_target(inst, pc) == target)
                hit = 1;
            if (hit && !push_xref(out, max, &n, (void *)(uintptr_t)pc,
                    (void *)(uintptr_t)target, GPWN_XREF_B))
                return n;
        }
    }
    return n;
}

static size_t xref_scan_a32(const uint32_t *code, size_t ninsn,
    uintptr_t code_va, uintptr_t target, unsigned kinds,
    gpwn_xref *out, size_t max) {
    size_t n = 0;
    for (size_t i = 0; i < ninsn; i++) {
        uint32_t inst = code[i];
        uintptr_t pc = code_va + i * 4u;
        if ((kinds & GPWN_XREF_BL) && a32_is_bl(inst)
            && a32_b_bl_target(inst, pc) == target) {
            if (!push_xref(out, max, &n, (void *)(uintptr_t)pc,
                    (void *)(uintptr_t)target, GPWN_XREF_BL))
                return n;
        }
        if ((kinds & GPWN_XREF_BL) && a32_is_blx_imm(inst)
            && (a32_blx_imm_target(inst, pc) & ~1ull) == (target & ~1ull)) {
            if (!push_xref(out, max, &n, (void *)(uintptr_t)pc,
                    (void *)(uintptr_t)target, GPWN_XREF_BL))
                return n;
        }
        if ((kinds & GPWN_XREF_B) && a32_is_b_bl(inst) && !a32_is_bl(inst)
            && a32_b_bl_target(inst, pc) == target) {
            if (!push_xref(out, max, &n, (void *)(uintptr_t)pc,
                    (void *)(uintptr_t)target, GPWN_XREF_B))
                return n;
        }
        if ((kinds & GPWN_XREF_LDR_LIT) && a32_is_ldr_lit(inst)
            && a32_ldr_lit_target(inst, pc) == target) {
            if (!push_xref(out, max, &n, (void *)(uintptr_t)pc,
                    (void *)(uintptr_t)target, GPWN_XREF_LDR_LIT))
                return n;
        }
        if ((kinds & GPWN_XREF_ADR) && a32_is_adr(inst)
            && a32_adr_target(inst, pc) == target) {
            if (!push_xref(out, max, &n, (void *)(uintptr_t)pc,
                    (void *)(uintptr_t)target, GPWN_XREF_ADR))
                return n;
        }
    }
    return n;
}

static size_t xref_scan_thumb(const uint8_t *code, size_t len,
    uintptr_t code_va, uintptr_t target, unsigned kinds,
    gpwn_xref *out, size_t max) {
    size_t n = 0;
    for (size_t off = 0; off + 2 <= len; ) {
        uint16_t hw1;
        memcpy(&hw1, code + off, 2);
        uintptr_t pc = code_va + off;
        size_t ilen = thumb_len(hw1);

        if (ilen == 2) {
            if ((kinds & GPWN_XREF_ADR) && t16_is_adr(hw1)
                && t16_adr_target(hw1, pc) == (target & ~1ull)) {
                if (!push_xref(out, max, &n, (void *)(uintptr_t)pc,
                        (void *)(uintptr_t)target, GPWN_XREF_ADR))
                    return n;
            }
            if ((kinds & GPWN_XREF_LDR_LIT) && t16_is_ldr_lit(hw1)
                && t16_ldr_lit_target(hw1, pc) == (target & ~1ull)) {
                if (!push_xref(out, max, &n, (void *)(uintptr_t)pc,
                        (void *)(uintptr_t)target, GPWN_XREF_LDR_LIT))
                    return n;
            }
            if ((kinds & GPWN_XREF_B) && t16_is_b(hw1)
                && (t16_b_target(hw1, pc) & ~1ull) == (target & ~1ull)) {
                if (!push_xref(out, max, &n, (void *)(uintptr_t)pc,
                        (void *)(uintptr_t)target, GPWN_XREF_B))
                    return n;
            }
            if ((kinds & GPWN_XREF_B) && t16_is_b_cond(hw1)
                && (t16_b_cond_target(hw1, pc) & ~1ull) == (target & ~1ull)) {
                if (!push_xref(out, max, &n, (void *)(uintptr_t)pc,
                        (void *)(uintptr_t)target, GPWN_XREF_B))
                    return n;
            }
            if ((kinds & GPWN_XREF_B) && t16_is_cbz(hw1)
                && (t16_cbz_target(hw1, pc) & ~1ull) == (target & ~1ull)) {
                if (!push_xref(out, max, &n, (void *)(uintptr_t)pc,
                        (void *)(uintptr_t)target, GPWN_XREF_B))
                    return n;
            }
            off += 2;
            continue;
        }

        if (off + 4 > len)
            break;
        uint16_t hw2;
        memcpy(&hw2, code + off + 2, 2);
        if ((kinds & GPWN_XREF_BL) && t32_is_bl(hw1, hw2)
            && (t32_bl_target(hw1, hw2, pc) & ~1ull) == (target & ~1ull)) {
            if (!push_xref(out, max, &n, (void *)(uintptr_t)pc,
                    (void *)(uintptr_t)target, GPWN_XREF_BL))
                return n;
        }
        if ((kinds & GPWN_XREF_B) && t32_is_b(hw1, hw2)
            && (t32_b_target(hw1, hw2, pc) & ~1ull) == (target & ~1ull)) {
            if (!push_xref(out, max, &n, (void *)(uintptr_t)pc,
                    (void *)(uintptr_t)target, GPWN_XREF_B))
                return n;
        }
        if ((kinds & GPWN_XREF_ADR) && t32_is_adr(hw1, hw2)
            && t32_adr_target(hw1, hw2, pc) == (target & ~1ull)) {
            if (!push_xref(out, max, &n, (void *)(uintptr_t)pc,
                    (void *)(uintptr_t)target, GPWN_XREF_ADR))
                return n;
        }
        if ((kinds & GPWN_XREF_LDR_LIT) && t32_is_ldr_lit(hw1, hw2)
            && t32_ldr_lit_target(hw1, hw2, pc) == (target & ~1ull)) {
            if (!push_xref(out, max, &n, (void *)(uintptr_t)pc,
                    (void *)(uintptr_t)target, GPWN_XREF_LDR_LIT))
                return n;
        }
        off += 4;
    }
    return n;
}

static size_t xref_scan_x86(const uint8_t *code, size_t len,
    uintptr_t code_va, uintptr_t target, unsigned kinds, int is_64,
    gpwn_xref *out, size_t max) {
    size_t n = 0;
    for (size_t off = 0; off < len; ) {
        gpwn_x86_insn insn;
        if (!x86_decode(code + off, len - off, is_64, &insn) || !insn.len) {
            off++;
            continue;
        }
        uintptr_t pc = code_va + off;
        if (insn.has_rel32 && !insn.is_indirect) {
            uintptr_t t = x86_rel_target(pc, insn.len, insn.rel32);
            if (t == target) {
                unsigned k = insn.is_call ? GPWN_XREF_BL
                    : (insn.is_jmp || insn.is_jcc) ? GPWN_XREF_B : 0;
                if (k && (kinds & k)) {
                    if (!push_xref(out, max, &n, (void *)(uintptr_t)pc,
                            (void *)(uintptr_t)target, k))
                        return n;
                }
            }
        }
        if ((kinds & GPWN_XREF_RIP) && insn.is_rip_rel) {
            uintptr_t t = x86_rip_target(pc, insn.len, insn.rip_disp);
            if (t == target) {
                if (!push_xref(out, max, &n, (void *)(uintptr_t)pc,
                        (void *)(uintptr_t)target, GPWN_XREF_RIP))
                    return n;
            }
        }
        off += insn.len;
    }
    return n;
}

GPWNAPI size_t xref_buf(const void *code, size_t code_len, uintptr_t code_va,
    uintptr_t target_va, unsigned kinds, gpwn_isa isa,
    gpwn_xref *out, size_t max) {
    if (!code || !kinds || !out || !max)
        return 0;
    if (isa == GPWN_ISA_HOST)
        isa = isa_host();

    switch (isa) {
    case GPWN_ISA_AARCH64:
        if (code_len < 4)
            return 0;
        return xref_scan_a64((const uint32_t *)code, code_len / 4,
            code_va, target_va, kinds, out, max);
    case GPWN_ISA_ARM:
        if (code_len < 4)
            return 0;
        return xref_scan_a32((const uint32_t *)code, code_len / 4,
            code_va, target_va, kinds, out, max);
    case GPWN_ISA_THUMB:
        return xref_scan_thumb((const uint8_t *)code, code_len,
            code_va, target_va, kinds, out, max);
    case GPWN_ISA_X64:
        return xref_scan_x86((const uint8_t *)code, code_len,
            code_va, target_va, kinds, 1, out, max);
    case GPWN_ISA_X86:
        return xref_scan_x86((const uint8_t *)code, code_len,
            code_va, target_va, kinds, 0, out, max);
    default:
        return 0;
    }
}

static size_t xref_live_scan(const char *libname, uintptr_t target,
    unsigned kinds, gpwn_xref *out, size_t max) {
    gpwn_isa isa = isa_host();
    proc_map *maps = NULL;
    unsigned int map_count = 0;
    if (!get_lib_maps(libname, &maps, &map_count))
        return 0;
    size_t total = 0;
    for (unsigned int i = 0; i < map_count && total < max; i++) {
        if (!(maps[i].prot & PROT_EXEC))
            continue;
        size_t len = maps[i].end - maps[i].start;
        total += xref_buf((void *)maps[i].start, len, maps[i].start,
            target, kinds, isa, out + total, max - total);
    }
    return total;
}

static int xref_live_hit(const char *libname, uintptr_t target,
    unsigned kinds) {
    size_t len = strlen(libname);
    if (!g_live_ready || len >= sizeof(g_live_lib))
        return 0;
    return g_live_target == target && g_live_kinds == kinds
        && memcmp(g_live_lib, libname, len + 1) == 0;
}

GPWNAPI int xref_cache(const char *libname) {
    if (!libname)
        return 0;
    pthread_mutex_lock(&g_rx_lock);
    int ok = xref_build_locked(libname);
    pthread_mutex_unlock(&g_rx_lock);
    return ok;
}

GPWNAPI size_t xref_n(const char *libname, void *target, unsigned kinds,
    gpwn_xref *out, size_t max) {
    if (!target || !kinds || !out || !max || !libname)
        return 0;

    pthread_mutex_lock(&g_rx_lock);
    if ((kinds & ~GPWN_RX_KINDS) == 0 && xref_build_locked(libname)) {
        size_t n = xref_query_locked((uintptr_t)target, kinds, out, max);
        pthread_mutex_unlock(&g_rx_lock);
        return n;
    }
    if (max <= GPWN_LIVE_CACHE_MAX) {
        size_t n;
        if (xref_live_hit(libname, (uintptr_t)target, kinds)) {
            n = g_live_n < max ? g_live_n : max;
            memcpy(out, g_live_rows, n * sizeof(gpwn_xref));
            pthread_mutex_unlock(&g_rx_lock);
            return n;
        }
        size_t got = xref_live_scan(libname, (uintptr_t)target, kinds,
            g_live_rows, GPWN_LIVE_CACHE_MAX);
        size_t len = strlen(libname);
        if (len < sizeof(g_live_lib)) {
            memcpy(g_live_lib, libname, len + 1);
            g_live_n = got;
            g_live_target = (uintptr_t)target;
            g_live_kinds = kinds;
            g_live_ready = 1;
        } else {
            xref_live_drop_locked();
        }
        n = got < max ? got : max;
        memcpy(out, g_live_rows, n * sizeof(gpwn_xref));
        pthread_mutex_unlock(&g_rx_lock);
        return n;
    }
    pthread_mutex_unlock(&g_rx_lock);
    return xref_live_scan(libname, (uintptr_t)target, kinds, out, max);
}

GPWNAPI void *xref_first(const char *libname, void *target, unsigned kinds) {
    gpwn_xref hit;
    if (xref_n(libname, target, kinds, &hit, 1) == 0)
        return NULL;
    return hit.site;
}

GPWNAPI void *adr_back(void *site, size_t max_back, gpwn_isa isa,
    uintptr_t *out_tgt) {
    if (!site)
        return NULL;
    if (isa == GPWN_ISA_HOST)
        isa = isa_host();
    size_t steps = max_back ? max_back : 256;

    if (isa == GPWN_ISA_AARCH64) {
        uintptr_t pc = (uintptr_t)site & ~3ull;
        size_t n = steps / 4;
        if (!n)
            n = 64;
        for (size_t i = 1; i <= n; i++) {
            uintptr_t at = pc - i * 4u;
            uint32_t inst;
            memcpy(&inst, (const void *)(uintptr_t)at, 4);
            if (!a64_is_adr(inst))
                continue;
            uintptr_t tgt = a64_adr_target(inst, at);
            if (out_tgt)
                *out_tgt = tgt;
            return (void *)(uintptr_t)at;
        }
        return NULL;
    }

    if (isa == GPWN_ISA_ARM) {
        uintptr_t pc = (uintptr_t)site & ~3ull;
        size_t n = steps / 4;
        if (!n)
            n = 64;
        for (size_t i = 1; i <= n; i++) {
            uintptr_t at = pc - i * 4u;
            uint32_t inst;
            memcpy(&inst, (const void *)(uintptr_t)at, 4);
            if (!a32_is_adr(inst))
                continue;
            uintptr_t tgt = a32_adr_target(inst, at);
            if (out_tgt)
                *out_tgt = tgt;
            return (void *)(uintptr_t)at;
        }
        return NULL;
    }

    if (isa == GPWN_ISA_THUMB) {
        uintptr_t pc = (uintptr_t)site & ~1ull;
        size_t n = steps / 2;
        if (!n)
            n = 64;
        for (size_t i = 1; i <= n; i++) {
            uintptr_t at = pc - i * 2u;
            uint16_t hw1;
            memcpy(&hw1, (const void *)(uintptr_t)at, 2);
            if (t16_is_adr(hw1)) {
                uintptr_t tgt = t16_adr_target(hw1, at);
                if (out_tgt)
                    *out_tgt = tgt;
                return (void *)(uintptr_t)at;
            }
            if (at >= 2) {
                uint16_t prev;
                memcpy(&prev, (const void *)(uintptr_t)(at - 2), 2);
                if (thumb_is32(prev)) {
                    uint16_t hw2 = hw1;
                    hw1 = prev;
                    if (t32_is_adr(hw1, hw2)) {
                        uintptr_t tgt = t32_adr_target(hw1, hw2, at - 2);
                        if (out_tgt)
                            *out_tgt = tgt;
                        return (void *)(uintptr_t)(at - 2);
                    }
                }
            }
        }
        return NULL;
    }

    return NULL;
}

GPWNAPI void *str_xref(const char *libname, const char *str,
    int str_flags, unsigned xref_kinds) {
    void *s = find_str(libname, str, str_flags);
    if (!s)
        return NULL;
    if (!xref_kinds)
        xref_kinds = GPWN_XREF_DATA;
    return xref_first(libname, s, xref_kinds);
}

GPWNAPI size_t str_xref_with(const char *libname, const char *str,
    const char *with_str, int str_flags, unsigned xref_kinds,
    gpwn_xref *out, size_t max) {
    if (!libname || !str || !with_str || !out || !max)
        return 0;
    if (!xref_kinds)
        xref_kinds = GPWN_XREF_DATA;
    void *a = find_str(libname, str, str_flags);
    void *b = find_str(libname, with_str, str_flags);
    if (!a || !b)
        return 0;
    gpwn_xref xs[32];
    gpwn_xref ys[32];
    size_t nx = xref_n(libname, a, xref_kinds, xs, 32);
    size_t ny = xref_n(libname, b, xref_kinds, ys, 32);
    size_t n = 0;
    for (size_t i = 0; i < nx && n < max; i++) {
        void *fa = fn_start(xs[i].site, 0x2000, GPWN_ISA_HOST);
        if (!fa)
            continue;
        int share = 0;
        for (size_t j = 0; j < ny; j++) {
            void *fb = fn_start(ys[j].site, 0x2000, GPWN_ISA_HOST);
            if (fb == fa) {
                share = 1;
                break;
            }
        }
        if (!share)
            continue;
        out[n++] = xs[i];
    }
    return n;
}
