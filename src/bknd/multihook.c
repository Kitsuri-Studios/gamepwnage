/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#include "platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <errno.h>
#include <pthread.h>
#include <sys/mman.h>

#include "mem.h"
#include "proc.h"
#include "inlinehook.h"
#include "multihook.h"
#include "platform.h"

#if defined(__arm__) || defined(__aarch64__)
#include "armhook.h"
#include "reloc.h"
#endif

#if defined(__x86_64__) || defined(__amd64__) || defined(__i386__) || defined(__x86__)
#include "hook86.h"
#include "reloc.h"
#if defined(__x86_64__) || defined(__amd64__)
#define GPWN_X86_64BIT 1
#else
#define GPWN_X86_64BIT 0
#endif
#endif

#if defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || \
    defined(__amd64__) || defined(__i386__) || defined(__x86__)


typedef struct gpwn_site {
    void *site;
    int is_thumb;
    size_t leg;
    uint8_t backup[32];
    void *orig_page;
    void *disp_page;
    hook_handle *head;
    hook_handle *tail;
    int count;
    struct gpwn_site *next;
} gpwn_site;

static pthread_mutex_t mtx = PTHREAD_MUTEX_INITIALIZER;
static gpwn_site *sites = 0;

static void unmap_page(void *p, size_t page)
{
    if (!p)
        return;
    munmap(p, page);
    proc_maps_forget((uintptr_t)p, page);
}

typedef struct multi_live {
    hook_handle *h;
    struct multi_live *next;
} multi_live;

#define MULTI_RETIRED_MAX 256

static multi_live *live_handles;
static hook_handle *retired_handles[MULTI_RETIRED_MAX];
static size_t retired_count;
static size_t retired_next;

static int live_valid(hook_handle *h)
{
    for (multi_live *it = live_handles; it; it = it->next) {
        if (it->h == h)
            return 1;
    }
    return 0;
}

static int live_register(hook_handle *h)
{
    multi_live *n = malloc(sizeof(*n));
    if (!n)
        return 0;
    n->h = h;
    n->next = live_handles;
    live_handles = n;
    return 1;
}

static void live_unregister(hook_handle *h)
{
    multi_live **pp = &live_handles;
    while (*pp && (*pp)->h != h)
        pp = &(*pp)->next;
    if (*pp) {
        multi_live *dead = *pp;
        *pp = dead->next;
        free(dead);
    }
}

static void handle_retire(hook_handle *h)
{
    // keep retired handles addressable so a stale pointer is rejected, not freed
    h->msite = 0;
    if (retired_count < MULTI_RETIRED_MAX) {
        retired_handles[retired_count++] = h;
        return;
    }
    hook_handle *old = retired_handles[retired_next];
    retired_handles[retired_next] = h;
    retired_next = (retired_next + 1) % MULTI_RETIRED_MAX;
    free(old);
}

static size_t site_leg(void *site, int is_thumb)
{
    // how many bytes the shared site shell needs on this arch
#if defined(__aarch64__)
    (void)site;
    (void)is_thumb;

    return 16;
#elif defined(__x86_64__) || defined(__amd64__) || defined(__i386__) || defined(__x86__)
    (void)site;
    (void)is_thumb;
    return 5;
#else
    if (!is_thumb)
        return 8;
    return ((uintptr_t)site & 2) ? 10 : 8;
#endif
}


static int sniff_prev(const uint8_t *b, uintptr_t site, int is_thumb,
    uintptr_t *prev, size_t *slen)
{
    // detect existing hook shell and recover previous target
#if defined(__aarch64__)
    const uint32_t *w = (const uint32_t *)b;
    (void)is_thumb;
    (void)slen;

    if (w[0] == 0x58000051u && w[1] == 0xd61f0220u) {
        uint64_t t;
        memcpy(&t, b + 8, 8);
        *prev = (uintptr_t)t;
        return 1;
    }

    if (w[0] == 0x10000071u && w[1] == 0xf9400231u && w[2] == 0xd61f0220u) {
        uint64_t t;
        memcpy(&t, b + 12, 8);
        *prev = (uintptr_t)t;
        return 1;
    }

    if ((w[0] & 0x9F00001Fu) == 0x90000011u && w[1] == 0xf9400231u
        && w[2] == 0xd61f0220u) {
        uint32_t insn = w[0];
        int64_t pageoff = (((insn >> 5) & 0x7FFFF) << 2) | ((insn >> 29) & 3);
        if (pageoff & (1ll << 20))
            pageoff |= ~((1ll << 21) - 1);
        uintptr_t page = (site & ~((uintptr_t)0xfff)) + (uintptr_t)(pageoff << 12);
        *prev = *(const uintptr_t *)page;
        return 1;
    }

    return 0;
#elif defined(__x86_64__) || defined(__amd64__) || defined(__i386__) || defined(__x86__)
    (void)is_thumb;

    if (b[0] == 0xE9) {
        int32_t r;
        memcpy(&r, b + 1, 4);
        *prev = site + 5 + (int64_t)r;
        if (slen)
            *slen = 5;
        return 1;
    }

    if (b[0] == 0xFF && b[1] == 0x25) {
        int32_t disp;
        memcpy(&disp, b + 2, 4);
#if defined(__i386__) || defined(__x86__)
        // ia32: FF 25 is jmp [abs32]
        uintptr_t slot = (uintptr_t)(uint32_t)disp;
#else
        uintptr_t slot = site + 6 + (int64_t)disp;
#endif
        uintptr_t t = 0;
        if (!read_mem(&t, (void *)slot, sizeof(t)))
            return 0;
        *prev = t;
        if (slen)
            *slen = 6;
        return 1;
    }

    // push imm32; ret  i386 abs shell
    if (b[0] == 0x68 && b[5] == 0xC3) {
        uint32_t t;
        memcpy(&t, b + 1, 4);
        *prev = (uintptr_t)t;
        if (slen)
            *slen = 6;
        return 1;
    }
    return 0;
#else
    (void)slen;
    if (!is_thumb) {
        uint32_t w0, w1;
        memcpy(&w0, b, 4);
        memcpy(&w1, b + 4, 4);
        if (w0 == 0xe51ff004u) {
            *prev = (uintptr_t)w1;
            return 1;
        }
        return 0;
    }
    {
        size_t off = ((uintptr_t)site & 2) ? 2 : 0;
        if (b[off] == 0xdf && b[off + 1] == 0xf8 && b[off + 2] == 0x00
            && b[off + 3] == 0xf0) {
            uint32_t t;
            memcpy(&t, b + off + 4, 4);
            *prev = (uintptr_t)t;
            return 1;
        }
        return 0;
    }
#endif
}


static bool mjump_write(void *page, uintptr_t dst, int is_thumb)
{
    // absolute jump stub used between chained hooks
    uint8_t b[32];
    size_t len = 0;
#if defined(__aarch64__)
    (void)is_thumb;
    if (!reloc_aarch64_emit_jumpback(b, sizeof(b), &len, dst))
        return false;
#elif defined(__arm__)
    if (!reloc_arm_emit_jumpback(b, sizeof(b), &len, dst, is_thumb))
        return false;
#elif defined(__x86_64__) || defined(__amd64__) || defined(__i386__) || defined(__x86__)
    (void)is_thumb;
    len = x86_emit_abs_jump(b, dst);
    if (!len)
        return false;
#endif
    return write_mem(page, b, len);
}


static bool morig_build(void *page, uintptr_t site, const uint8_t *bytes,
    size_t len, int is_thumb)
{
    // relocate stolen original bytes and end with jump back
    uint8_t b[256];
#if defined(__aarch64__)
    gpwn_reloc_result rr;
    (void)is_thumb;
    if (!reloc_aarch64(site, bytes, len, b, sizeof(b), &rr))
        return false;
    if (rr.orig_size != len)
        return false;
    size_t t = rr.reloc_size;
    if (!reloc_aarch64_emit_jumpback(b, sizeof(b), &t, site + rr.orig_size))
        return false;
    return write_mem(page, b, t);
#elif defined(__arm__)
    gpwn_reloc_result rr;
    if (!reloc_arm(site, bytes, len, is_thumb, b, sizeof(b), &rr))
        return false;
    if (rr.orig_size != len)
        return false;
    size_t t = rr.reloc_size;
    if (!reloc_arm_emit_jumpback(b, sizeof(b), &t,
        site + rr.orig_size, is_thumb))
        return false;
    return write_mem(page, b, t);
#elif defined(__x86_64__) || defined(__amd64__) || defined(__i386__) || defined(__x86__)
    (void)is_thumb;
    if (len + 16 > sizeof(b))
        return false;
    memcpy(b, bytes, len);
    if (!x86_reloc(b, (uintptr_t)page, bytes, site, len, GPWN_X86_64BIT))
        return false;
    size_t j = x86_emit_abs_jump(b + len, site + len);
    if (!j)
        return false;
    return write_mem(page, b, len + j);
#else
    (void)page;
    (void)site;
    (void)bytes;
    (void)len;
    (void)is_thumb;
    return false;
#endif
}

static bool site_patch(gpwn_site *s, void *dst)
{
    // install shared site shell pointing at dispatcher page
#if defined(__aarch64__)
    (void)s;

    uint8_t b[16];
    uint32_t w0 = 0x58000051u;
    uint32_t w1 = 0xd61f0220u;
    uint64_t t = (uint64_t)(uintptr_t)dst;
    memcpy(b, &w0, 4);
    memcpy(b + 4, &w1, 4);
    memcpy(b + 8, &t, 8);
    return write_mem(s->site, b, sizeof(b));
#elif defined(__arm__)
    if (s->is_thumb)

        return thumb_detour((uintptr_t)s->site,
            (uintptr_t)GPWN_SET_THUMB(dst), s->leg) != 0;
    return arm32_detour((uintptr_t)s->site, (uintptr_t)dst, s->leg) != 0;
#elif defined(__x86_64__) || defined(__amd64__) || defined(__i386__) || defined(__x86__)

    if (s->leg < 5 || s->leg > 32)
        return false;
    uint8_t b[32];
    int64_t rel = (int64_t)(uintptr_t)dst - ((int64_t)(uintptr_t)s->site + 5);
    if (rel >= INT32_MIN && rel <= INT32_MAX) {
        b[0] = 0xE9;
        int32_t r = (int32_t)rel;
        memcpy(b + 1, &r, 4);
        memset(b + 5, 0x90, s->leg - 5);
        return write_mem(s->site, b, s->leg);
    }
    // far disp: abs shell (push/ret on ia32, FF25+ptr on x64)
    size_t n = x86_emit_abs_jump(b, (uintptr_t)dst);
    if (!n || n > s->leg)
        return false;
    memset(b + n, 0x90, s->leg - n);
    return write_mem(s->site, b, s->leg);
#endif
}

static void *page_entry(gpwn_site *s, void *page)
{
    if (s->is_thumb)
        return GPWN_SET_THUMB(page);
    return page;
}

static gpwn_site *find_locked(void *site, int is_thumb)
{
    for (gpwn_site *s = sites; s; s = s->next) {
        if (s->site == site && s->is_thumb == is_thumb)
            return s;
    }
    return 0;
}


typedef struct {
    hook_handle *h;
    uintptr_t target;
    uint8_t jump[32];
} rebuild_link;

typedef struct {
    hook_handle *h;
    void *morig;
    void **slot;
    void *slot_val;
} rebuild_snap;

static bool rebuild_locked(gpwn_site *s)
{
    // rebuild chain so each enabled hook sees the next link.
    // every write is snapshotted first; a failure restores the old mapping.
    if (!s || s->leg > sizeof(s->backup))
        return false;
    size_t cap = (size_t)s->count + 1;
    rebuild_link *links = calloc(cap, sizeof(*links));
    rebuild_snap *snaps = calloc(cap, sizeof(*snaps));
    uint8_t old_site[32];
    uint8_t old_disp[32];
    bool ok = false;
    size_t ns = 0;
    size_t n = 0;

    if (!links || !snaps)
        goto out;
    if (!read_mem(old_site, s->site, s->leg)
        || !read_mem(old_disp, s->disp_page, sizeof(old_disp)))
        goto out;

    for (hook_handle *h = s->head; h && ns < cap; h = h->mnext) {
        snaps[ns].h = h;
        snaps[ns].morig = h->morig;
        snaps[ns].slot = h->morig_slot;
        if (h->morig_slot)
            snaps[ns].slot_val = *h->morig_slot;
        ns++;
        if (!h->menabled)
            continue;
        if (n >= cap)
            goto out;
        links[n].h = h;
        links[n].target = n ? (uintptr_t)links[n - 1].h->fake
            : (uintptr_t)s->orig_page;
        if (n && (!h->mjump || !read_mem(links[n].jump, h->mjump,
                sizeof(links[n].jump))))
            goto out;
        n++;
    }

    for (size_t i = 1; i < n; i++) {
        if (!mjump_write(links[i].h->mjump, links[i].target, s->is_thumb))
            goto rollback;
    }
    if (!n) {
        if (!write_mem(s->site, s->backup, s->leg))
            goto rollback;
    } else {
        if (!mjump_write(s->disp_page, (uintptr_t)links[n - 1].h->fake,
                s->is_thumb))
            goto rollback;
        if (!site_patch(s, s->disp_page))
            goto rollback;
    }

    for (size_t i = 0; i < n; i++) {
        void *e = (i == 0) ? page_entry(s, s->orig_page)
            : page_entry(s, links[i].h->mjump);
        if (links[i].h->morig_slot)
            *links[i].h->morig_slot = e;
        links[i].h->morig = e;
    }
    ok = true;
    goto out;

rollback:
    write_mem(s->site, old_site, s->leg);
    if (n) {
        write_mem(s->disp_page, old_disp, sizeof(old_disp));
        for (size_t i = 1; i < n; i++) {
            if (links[i].h->mjump)
                write_mem(links[i].h->mjump, links[i].jump,
                    sizeof(links[i].jump));
        }
    }
    for (size_t i = 0; i < ns; i++) {
        snaps[i].h->morig = snaps[i].morig;
        if (snaps[i].slot)
            *snaps[i].slot = snaps[i].slot_val;
    }
out:
    free(links);
    free(snaps);
    return ok;
}

static bool drop_site_locked(gpwn_site *s)
{
    if (!write_mem(s->site, s->backup, s->leg))
        return false;
    gpwn_site **pp = &sites;
    while (*pp && *pp != s)
        pp = &(*pp)->next;
    if (*pp)
        *pp = s->next;
    size_t ps = (size_t)sysconf(_SC_PAGESIZE);
    if (s->orig_page)
        unmap_page(s->orig_page, ps);
    if (s->disp_page)
        unmap_page(s->disp_page, ps);
    free(s);
    return true;
}

GPWNAPI bool multi_supported(void)
{
    return true;
}

GPWNAPI hook_handle *multi_hook(void *address, void *fake,
    void **original_func, int flags)
{
    if (!address || !fake || !original_func)
        return 0;
    (void)flags;
    address = pac_strip(address);
    fake = pac_strip(fake);

    size_t ps = (size_t)sysconf(_SC_PAGESIZE);
    pthread_mutex_lock(&mtx);

#if defined(__arm__)
    int is_thumb = GPWN_IS_THUMB_ADDR(address) ? 1 : 0;
    void *site = GPWN_STRIP_THUMB(address);
#else
    int is_thumb = 0;
    void *site = address;
#endif

    gpwn_site *s = find_locked(site, is_thumb);
    if (s) {
        // site already exists so append another hook into the chain
        void *jump = mmap_near(site, ps, PROT_READ | PROT_EXEC);
        if (jump == MAP_FAILED) {
            pthread_mutex_unlock(&mtx);
            return 0;
        }
        hook_handle *h = calloc(1, sizeof(hook_handle));
        if (!h) {
            unmap_page(jump, ps);
            pthread_mutex_unlock(&mtx);
            return 0;
        }
        h->address = site;
        h->fake = fake;
        h->rbyte_len = s->leg;
        memcpy(h->backup, s->backup, s->leg > sizeof(h->backup) ? sizeof(h->backup) : s->leg);
#if defined(__aarch64__)
        h->flags = GPWN_AARCH64_LEGACYHOOK;
#elif defined(__arm__)
        h->flags = GPWN_ARM_LEGACYHOOK | (is_thumb ? GPWN_ARM_THUMB : 0);
#elif defined(__x86_64__) || defined(__amd64__) || defined(__i386__) || defined(__x86__)
        h->flags = GPWN_X86_SHORTHOOK;
#endif
        h->mchained = true;
        h->menabled = true;
        h->mjump = jump;
        h->msite = (struct gpwn_site *)s;
        h->morig_slot = original_func;

        if (!live_register(h)) {
            unmap_page(jump, ps);
            free(h);
            pthread_mutex_unlock(&mtx);
            return 0;
        }
        h->mprev = s->tail;
        if (s->tail)
            s->tail->mnext = h;
        else
            s->head = h;
        s->tail = h;
        s->count++;
        if (!rebuild_locked(s)) {
            // rollback already restored the previous mapping; unlink the new link
            s->tail = h->mprev;
            if (h->mprev)
                h->mprev->mnext = 0;
            else
                s->head = 0;
            s->count--;
            live_unregister(h);
            unmap_page(jump, ps);
            free(h);
            pthread_mutex_unlock(&mtx);
            return 0;
        }
        pthread_mutex_unlock(&mtx);
        return h;
    }

    // first hook on this site so create shared pages and shell
    uint8_t live[32];
    if (!read_mem(live, site, sizeof(live))) {
        pthread_mutex_unlock(&mtx);
        return 0;
    }
    uintptr_t foreign = 0;
    size_t shellen = 0;
    int is_foreign = sniff_prev(live, (uintptr_t)site, is_thumb, &foreign, &shellen);
    if (is_foreign)
        foreign = (uintptr_t)pac_strip((void *)foreign);

    size_t leg = site_leg(site, is_thumb);
#if defined(__x86_64__) || defined(__amd64__) || defined(__i386__) || defined(__x86__)
    if (is_foreign) {
        leg = shellen ? shellen : 5;
    } else {

        size_t acc = 0;
        while (acc < 5) {
            size_t l = x86_insn_len(live + acc, sizeof(live) - acc, GPWN_X86_64BIT);
            if (!l || acc + l > sizeof(live))
                break;
            acc += l;
        }
        if (acc < 5) {
            pthread_mutex_unlock(&mtx);
            return 0;
        }
        leg = acc;
    }
#elif defined(__arm__)
    if (is_foreign) {
        leg = shellen ? shellen : site_leg(site, is_thumb);
    } else if (is_thumb) {
        size_t need = ((uintptr_t)site & 2) ? 10 : 8;
        leg = thumb_steal_len(live, need, sizeof(live));
        if (!leg) {
            pthread_mutex_unlock(&mtx);
            return 0;
        }
    }
#endif

    void *opage = mmap_near(site, ps, PROT_READ | PROT_EXEC);
    void *dpage = mmap_near(site, ps, PROT_READ | PROT_EXEC);
    hook_handle *h = calloc(1, sizeof(hook_handle));
    gpwn_site *ns = calloc(1, sizeof(gpwn_site));
    if (opage == MAP_FAILED || dpage == MAP_FAILED || !h || !ns) {
        if (opage != MAP_FAILED)
            unmap_page(opage, ps);
        if (dpage != MAP_FAILED)
            unmap_page(dpage, ps);
        free(h);
        free(ns);
        pthread_mutex_unlock(&mtx);
        return 0;
    }
#if defined(__x86_64__) || defined(__amd64__) || defined(__i386__) || defined(__x86__)
    int x86_far = 0;
    {
        int64_t dd = (int64_t)(uintptr_t)dpage - ((int64_t)(uintptr_t)site + 5);
        if (dd < INT32_MIN || dd > INT32_MAX) {
            x86_far = 1;
#if defined(__x86_64__) || defined(__amd64__)
            size_t need = 14;
#else
            size_t need = 6;
#endif
            if (leg < need) {
                size_t acc = 0;
                while (acc < need) {
                    size_t l = x86_insn_len(live + acc, sizeof(live) - acc,
                        GPWN_X86_64BIT);
                    if (!l || acc + l > sizeof(live))
                        break;
                    acc += l;
                }
                if (acc < need) {
                    unmap_page(opage, ps);
                    unmap_page(dpage, ps);
                    free(h);
                    free(ns);
                    pthread_mutex_unlock(&mtx);
                    return 0;
                }
                leg = acc;
            }
        }
    }
#else
    int x86_far = 0;
    (void)x86_far;
#endif
    bool ok;
    if (is_foreign)
        ok = mjump_write(opage, foreign, is_thumb);
    else
        ok = morig_build(opage, (uintptr_t)site, live, leg, is_thumb);
    if (!ok) {
        unmap_page(opage, ps);
        unmap_page(dpage, ps);
        free(h);
        free(ns);
        pthread_mutex_unlock(&mtx);
        return 0;
    }
    ns->site = site;
    ns->is_thumb = is_thumb;
    ns->leg = leg;
    memcpy(ns->backup, live, leg);
    ns->orig_page = opage;
    ns->disp_page = dpage;
    ns->head = ns->tail = h;
    ns->count = 1;

    h->address = site;
    h->fake = fake;
    h->rbyte_len = leg;
    memcpy(h->backup, live, leg);
#if defined(__aarch64__)
    h->flags = GPWN_AARCH64_LEGACYHOOK;
#elif defined(__arm__)
    h->flags = GPWN_ARM_LEGACYHOOK | (is_thumb ? GPWN_ARM_THUMB : 0);
#elif defined(__x86_64__) || defined(__amd64__) || defined(__i386__) || defined(__x86__)
    h->flags = x86_far ? GPWN_X86_LONGHOOK : GPWN_X86_SHORTHOOK;
#endif
    h->mchained = true;
    h->menabled = true;
    h->mjump = 0;
    h->msite = (struct gpwn_site *)ns;
    h->morig_slot = original_func;

    void *orig_entry = page_entry(ns, opage);

    if (!live_register(h)) {
        unmap_page(opage, ps);
        unmap_page(dpage, ps);
        free(h);
        free(ns);
        pthread_mutex_unlock(&mtx);
        return 0;
    }
    ns->next = sites;
    sites = ns;
    // dispatcher and site must both land before the caller can see a callable original
    if (!mjump_write(dpage, (uintptr_t)fake, is_thumb)
        || !site_patch(ns, dpage)) {

        sites = ns->next;
        write_mem(site, live, leg);
        live_unregister(h);
        unmap_page(opage, ps);
        unmap_page(dpage, ps);
        free(h);
        free(ns);
        pthread_mutex_unlock(&mtx);
        return 0;
    }
    *original_func = orig_entry;
    h->morig = orig_entry;
    pthread_mutex_unlock(&mtx);
    return h;
}

static bool delete_locked(hook_handle *h)
{
    if (!h || !live_valid(h) || !h->mchained || !h->msite)
        return false;
    gpwn_site *s = (gpwn_site *)h->msite;
    hook_handle *prev = h->mprev;
    hook_handle *next = h->mnext;

    if (prev)
        prev->mnext = next;
    else
        s->head = next;
    if (next)
        next->mprev = prev;
    else
        s->tail = prev;
    h->mprev = 0;
    h->mnext = 0;
    s->count--;

    if (!s->head) {
        if (!drop_site_locked(s)) {
            if (prev)
                prev->mnext = h;
            else
                s->head = h;
            if (next)
                next->mprev = h;
            else
                s->tail = h;
            h->mprev = prev;
            h->mnext = next;
            s->count++;
            return false;
        }
    } else if (!rebuild_locked(s)) {
        if (prev)
            prev->mnext = h;
        else
            s->head = h;
        if (next)
            next->mprev = h;
        else
            s->tail = h;
        h->mprev = prev;
        h->mnext = next;
        s->count++;
        return false;
    }

    size_t ps = (size_t)sysconf(_SC_PAGESIZE);
    live_unregister(h);
    if (h->mjump)
        unmap_page(h->mjump, ps);
    handle_retire(h);
    return true;
}

GPWNAPI bool multi_delete(hook_handle *h)
{
    if (!h)
        return false;
    pthread_mutex_lock(&mtx);
    bool r = delete_locked(h);
    pthread_mutex_unlock(&mtx);
    return r;
}

GPWNAPI bool multi_enable(hook_handle *h)
{
    if (!h)
        return false;
    pthread_mutex_lock(&mtx);
    if (!live_valid(h) || !h->msite) {
        pthread_mutex_unlock(&mtx);
        return false;
    }
    bool prev = h->menabled;
    if (!prev) {
        h->menabled = true;
        if (!rebuild_locked((gpwn_site *)h->msite)) {
            h->menabled = prev;
            pthread_mutex_unlock(&mtx);
            return false;
        }
    }
    pthread_mutex_unlock(&mtx);
    return true;
}

GPWNAPI bool multi_disable(hook_handle *h)
{
    if (!h)
        return false;
    pthread_mutex_lock(&mtx);
    if (!live_valid(h) || !h->msite) {
        pthread_mutex_unlock(&mtx);
        return false;
    }
    bool prev = h->menabled;
    if (prev) {
        h->menabled = false;
        if (!rebuild_locked((gpwn_site *)h->msite)) {
            h->menabled = prev;
            pthread_mutex_unlock(&mtx);
            return false;
        }
    }
    pthread_mutex_unlock(&mtx);
    return true;
}

static gpwn_site *lookup_locked(void *address)
{
#if defined(__arm__)
    int is_thumb = GPWN_IS_THUMB_ADDR(address) ? 1 : 0;
    void *site = GPWN_STRIP_THUMB(pac_strip(address));
#else
    int is_thumb = 0;
    void *site = pac_strip(address);
#endif
    return find_locked(site, is_thumb);
}

static void set_all_locked(void *address, bool enabled)
{
    if (!address)
        return;
    pthread_mutex_lock(&mtx);
    gpwn_site *s = lookup_locked(address);
    if (s && s->count) {
        int n = s->count;
        unsigned char *old = malloc((size_t)n);
        size_t i = 0;
        for (hook_handle *h = s->head; h && i < (size_t)n; h = h->mnext) {
            old[i++] = h->menabled ? 1 : 0;
            h->menabled = enabled;
        }
        if (!rebuild_locked(s)) {
            i = 0;
            for (hook_handle *h = s->head; h && i < (size_t)n; h = h->mnext)
                h->menabled = old[i++] != 0;
        }
        free(old);
    }
    pthread_mutex_unlock(&mtx);
}

GPWNAPI void multi_enable_all(void *address)
{
    set_all_locked(address, true);
}

GPWNAPI void multi_disable_all(void *address)
{
    set_all_locked(address, false);
}

GPWNAPI void multi_delete_all(void *address)
{
    if (!address)
        return;
    pthread_mutex_lock(&mtx);
    gpwn_site *s = lookup_locked(address);
    while (s && s->head) {
        int last = (s->head == s->tail);
        if (!delete_locked(s->head))
            break;
        if (last)
            break;
    }
    pthread_mutex_unlock(&mtx);
}

GPWNAPI int multi_count(hook_handle *h)
{
    if (!h)
        return 0;
    pthread_mutex_lock(&mtx);
    if (!live_valid(h) || !h->msite) {
        pthread_mutex_unlock(&mtx);
        return 0;
    }
    gpwn_site *s = (gpwn_site *)h->msite;
    int i = 1;
    int r = 0;
    for (hook_handle *it = s->head; it; it = it->mnext, i++) {
        if (it == h) {
            r = i;
            break;
        }
    }
    pthread_mutex_unlock(&mtx);
    return r;
}

GPWNAPI int multi_total(void *address)
{
    if (!address)
        return 0;
    pthread_mutex_lock(&mtx);
    gpwn_site *s = lookup_locked(address);
    int r = s ? s->count : 0;
    pthread_mutex_unlock(&mtx);
    return r;
}

GPWNAPI hook_handle *multi_last(void *address)
{
    if (!address)
        return 0;
    pthread_mutex_lock(&mtx);
    gpwn_site *s = lookup_locked(address);
    hook_handle *r = s ? s->tail : 0;
    pthread_mutex_unlock(&mtx);
    return r;
}

GPWNAPI hook_handle *multi_prev(hook_handle *h)
{
    if (!h)
        return 0;
    pthread_mutex_lock(&mtx);
    hook_handle *r = 0;
    if (live_valid(h))
        r = h->mprev;
    pthread_mutex_unlock(&mtx);
    return r;
}

GPWNAPI hook_handle *multi_next(hook_handle *h)
{
    if (!h)
        return 0;
    pthread_mutex_lock(&mtx);
    hook_handle *r = 0;
    if (live_valid(h))
        r = h->mnext;
    pthread_mutex_unlock(&mtx);
    return r;
}

GPWNAPI bool multi_is_live(hook_handle *h)
{
    if (!h)
        return false;
    pthread_mutex_lock(&mtx);
    bool r = live_valid(h) != 0;
    pthread_mutex_unlock(&mtx);
    return r;
}

GPWNAPI size_t multi_snapshot(void *address, hook_handle **out, size_t max)
{
    if (!address)
        return 0;
    pthread_mutex_lock(&mtx);
    gpwn_site *s = lookup_locked(address);
    size_t n = 0;
    if (s) {
        for (hook_handle *h = s->head; h; h = h->mnext) {
            if (!out)
                n++;
            else if (n < max)
                out[n++] = h;
            else
                break;
        }
    }
    pthread_mutex_unlock(&mtx);
    return n;
}

GPWNAPI void *multi_old_func(hook_handle *h)
{
    if (!h)
        return 0;
    pthread_mutex_lock(&mtx);
    if (!live_valid(h) || !h->msite) {
        pthread_mutex_unlock(&mtx);
        return 0;
    }
    gpwn_site *s = (gpwn_site *)h->msite;
    void *r = page_entry(s, s->orig_page);
    for (hook_handle *it = s->head; it && it != h; it = it->mnext) {
        if (it->menabled)
            r = it->fake;
    }
    pthread_mutex_unlock(&mtx);
    return r;
}

GPWNAPI void *multi_orig_func(hook_handle *h)
{
    if (!h)
        return 0;
    pthread_mutex_lock(&mtx);
    if (!live_valid(h) || !h->msite) {
        pthread_mutex_unlock(&mtx);
        return 0;
    }
    void *r = page_entry((gpwn_site *)h->msite,
        ((gpwn_site *)h->msite)->orig_page);
    pthread_mutex_unlock(&mtx);
    return r;
}

GPWNAPI uint8_t *multi_backups(hook_handle *h, size_t *len)
{
    if (!h)
        return 0;
    pthread_mutex_lock(&mtx);
    if (!live_valid(h) || !h->msite) {
        pthread_mutex_unlock(&mtx);
        return 0;
    }
    gpwn_site *s = (gpwn_site *)h->msite;
    if (len)
        *len = s->leg;
    uint8_t *r = s->backup;
    pthread_mutex_unlock(&mtx);
    return r;
}

#else

GPWNAPI bool multi_supported(void)
{
    return false;
}

GPWNAPI hook_handle *multi_hook(void *address, void *fake,
    void **original_func, int flags)
{
    (void)address;
    (void)fake;
    (void)original_func;
    (void)flags;
    return 0;
}

GPWNAPI bool multi_enable(hook_handle *h)
{
    (void)h;
    return false;
}

GPWNAPI bool multi_disable(hook_handle *h)
{
    (void)h;
    return false;
}

GPWNAPI bool multi_delete(hook_handle *h)
{
    (void)h;
    return false;
}

GPWNAPI void multi_enable_all(void *address)
{
    (void)address;
}

GPWNAPI void multi_disable_all(void *address)
{
    (void)address;
}

GPWNAPI void multi_delete_all(void *address)
{
    (void)address;
}

GPWNAPI int multi_count(hook_handle *h)
{
    (void)h;
    return 0;
}

GPWNAPI int multi_total(void *address)
{
    (void)address;
    return 0;
}

GPWNAPI hook_handle *multi_last(void *address)
{
    (void)address;
    return 0;
}

GPWNAPI hook_handle *multi_prev(hook_handle *h)
{
    (void)h;
    return 0;
}

GPWNAPI hook_handle *multi_next(hook_handle *h)
{
    (void)h;
    return 0;
}

GPWNAPI bool multi_is_live(hook_handle *h)
{
    (void)h;
    return false;
}

GPWNAPI size_t multi_snapshot(void *address, hook_handle **out, size_t max)
{
    (void)address;
    (void)out;
    (void)max;
    return 0;
}

GPWNAPI void *multi_old_func(hook_handle *h)
{
    (void)h;
    return 0;
}

GPWNAPI void *multi_orig_func(hook_handle *h)
{
    (void)h;
    return 0;
}

GPWNAPI uint8_t *multi_backups(hook_handle *h, size_t *len)
{
    (void)h;
    (void)len;
    return 0;
}

#endif
