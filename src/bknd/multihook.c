/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#include "platform.h"

#include <stdlib.h>
#include <unistd.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <pthread.h>
#include <sys/mman.h>

#include "mem.h"
#include "proc.h"
#include "inlinehook.h"
#include "multihook.h"
#include "reloc.h"
#include "hook_shell.h"
#include "steal_check.h"

#if defined(GPWN_ARCH_ARM)
#include "armhook.h"
#endif

#if defined(GPWN_ARCH_X64) || defined(GPWN_ARCH_X86)
#define GPWN_X86_FAMILY 1
#include "hook86.h"
#include "../arch/x86/original_x86.h"

enum { X86_NEAR_SHELL_LEN = 5 };
#if defined(GPWN_ARCH_X64)
enum { X86_IS_64 = 1, X86_FAR_SHELL_LEN = 14 }; // jmp [rip+0]; .quad dst
#else
enum { X86_IS_64 = 0, X86_FAR_SHELL_LEN = 6 }; // push dst; ret
#endif
#endif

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

/* sniff_prev: target and length of a hook shell someone else left at site */
#if defined(GPWN_ARCH_AARCH64)
static bool sniff_prev(const uint8_t *b, uintptr_t site, int is_thumb,
    uintptr_t *prev, size_t *shell_len)
{
    (void)is_thumb;
    return a64_read_shell(b, site, prev, shell_len);
}
#elif defined(GPWN_ARCH_ARM)
static bool sniff_prev(const uint8_t *b, uintptr_t site, int is_thumb,
    uintptr_t *prev, size_t *shell_len)
{
    static const uint8_t ldr_pc_a32[4] = { 0x04, 0xf0, 0x1f, 0xe5 };
    static const uint8_t ldr_pc_thumb[4] = { 0xdf, 0xf8, 0x00, 0xf0 };
    // the thumb shell starts with a nop when the site is not word aligned
    size_t off = is_thumb && (site & 2) ? 2 : 0;
    if (memcmp(b + off, is_thumb ? ldr_pc_thumb : ldr_pc_a32, 4) != 0)
        return false;
    memcpy(prev, b + off + 4, sizeof(*prev));
    *shell_len = off + 8;
    return true;
}
#else
static bool sniff_prev(const uint8_t *b, uintptr_t site, int is_thumb,
    uintptr_t *prev, size_t *shell_len)
{
    (void)is_thumb;
    if (b[0] == 0xE9) {
        int32_t rel;
        memcpy(&rel, b + 1, 4);
        *prev = site + 5 + (int64_t)rel;
        *shell_len = 5;
        return true;
    }
    if (b[0] == 0xFF && b[1] == 0x25) {
        int32_t disp;
        memcpy(&disp, b + 2, 4);
        // the operand is absolute on ia32 and rip relative on x64
        uintptr_t slot = X86_IS_64 ? site + 6 + (int64_t)disp
            : (uintptr_t)(uint32_t)disp;
        if (!read_mem(prev, (void *)slot, sizeof(*prev)))
            return false;
        *shell_len = 6;
        return true;
    }
    if (b[0] == 0x68 && b[5] == 0xC3) { // push imm32; ret
        uint32_t target;
        memcpy(&target, b + 1, 4);
        *prev = (uintptr_t)target;
        *shell_len = 6;
        return true;
    }
    return false;
}

/* whole instructions covering need bytes, 0 when code does not decode */
static size_t x86_steal_len(const uint8_t *code, size_t cap, size_t need)
{
    size_t len = 0;
    while (len < need) {
        size_t l = x86_insn_len(code + len, cap - len, X86_IS_64);
        if (!l || len + l > cap)
            return 0;
        len += l;
    }
    return len;
}

static bool x86_near_reaches(uintptr_t site, uintptr_t dst)
{
    int64_t rel = (int64_t)dst - ((int64_t)site + X86_NEAR_SHELL_LEN);
    return rel >= INT32_MIN && rel <= INT32_MAX;
}
#endif

static bool mjump_write(void *page, uintptr_t dst, int is_thumb)
{
    uint8_t b[32];
    size_t len = 0;
#if defined(GPWN_ARCH_AARCH64)
    (void)is_thumb;
    if (!reloc_aarch64_emit_jumpback(b, sizeof(b), &len, dst))
        return false;
#elif defined(GPWN_ARCH_ARM)
    if (!reloc_arm_emit_jumpback(b, sizeof(b), &len, dst, is_thumb))
        return false;
#else
    (void)is_thumb;
    len = x86_emit_abs_jump(b, dst);
    if (!len)
        return false;
#endif
    return write_mem(page, b, len);
}


/* relocated stolen bytes, then a jump back behind them */
static bool morig_build(void *page, uintptr_t site, const uint8_t *bytes,
    size_t len, int is_thumb)
{
    uint8_t b[256];
#if defined(GPWN_X86_FAMILY)
    (void)is_thumb;
    size_t size = x86_build_original(b, sizeof(b), (uintptr_t)page, bytes,
        site, len);
    return size && write_mem(page, b, size);
#else
    gpwn_reloc_result rr;
#if defined(GPWN_ARCH_AARCH64)
    (void)is_thumb;
    bool ok = reloc_aarch64(site, bytes, len, b, sizeof(b), &rr);
#else
    bool ok = reloc_arm(site, bytes, len, is_thumb, b, sizeof(b), &rr);
#endif
    if (!ok || rr.orig_size != len)
        return false;
    size_t total = rr.reloc_size;
#if defined(GPWN_ARCH_AARCH64)
    ok = reloc_aarch64_emit_jumpback(b, sizeof(b), &total, site + len);
#else
    ok = reloc_arm_emit_jumpback(b, sizeof(b), &total, site + len, is_thumb);
#endif
    return ok && write_mem(page, b, total);
#endif
}

#if defined(GPWN_ARCH_ARM)
enum { ARM_NEAR_SHELL_LEN = 4 };

static size_t arm_far_shell_len(const gpwn_site *s)
{
    return s->is_thumb && ((uintptr_t)s->site & 2) ? 10 : 8;
}

static bool arm_near_reaches(const gpwn_site *s, const void *dst)
{
    int32_t range = s->is_thumb ? 1 << 24 : 1 << 25;
    int32_t distance = (int32_t)((uintptr_t)dst - (uintptr_t)s->site);
    return distance >= -range + 8 && distance < range;
}

/* b.w dst or b dst, padded with nops */
static bool arm_write_near_shell(const gpwn_site *s, const void *dst)
{
    static const uint16_t thumb_nop = 0xbf00;
    uint8_t shell[sizeof(s->backup)];
    if (!arm_near_reaches(s, dst))
        return false;
    if (!s->is_thumb) {
        uint32_t words = ((uint32_t)(uintptr_t)dst - (uint32_t)(uintptr_t)s->site
            - 8) >> 2;
        uint32_t b = 0xea000000u | (words & 0x00ffffffu);
        return write_mem(s->site, &b, sizeof(b));
    }
    uint32_t imm = (uint32_t)(uintptr_t)dst - (uint32_t)(uintptr_t)s->site - 4;
    uint32_t sign = (imm >> 24) & 1;
    uint32_t j1 = ((imm >> 23) & 1) ^ sign ^ 1;
    uint32_t j2 = ((imm >> 22) & 1) ^ sign ^ 1;
    uint16_t b_w[2] = {
        (uint16_t)(0xf000 | sign << 10 | ((imm >> 12) & 0x3ff)),
        (uint16_t)(0x9000 | j1 << 13 | j2 << 11 | ((imm >> 1) & 0x7ff)),
    };
    memcpy(shell, b_w, sizeof(b_w));
    for (size_t off = sizeof(b_w); off < s->leg; off += sizeof(thumb_nop))
        memcpy(shell + off, &thumb_nop, sizeof(thumb_nop));
    return write_mem(s->site, shell, s->leg);
}
#endif

static bool site_patch(gpwn_site *s, void *dst)
{
#if defined(GPWN_ARCH_AARCH64)
    if (s->leg < A64_MULTI_SHELL_LEN)
        return a64_write_nano_shell(s->site, dst);
    return a64_write_multi_shell(s->site, dst);
#elif defined(GPWN_ARCH_ARM)
    if (s->leg < arm_far_shell_len(s))
        return arm_write_near_shell(s, dst);
    if (s->is_thumb)
        return thumb_detour((uintptr_t)s->site,
            (uintptr_t)GPWN_SET_THUMB(dst), s->leg) != 0;
    return arm32_detour((uintptr_t)s->site, (uintptr_t)dst, s->leg) != 0;
#else
    uint8_t b[sizeof(s->backup)];
    size_t n = X86_NEAR_SHELL_LEN;
    if (x86_near_reaches((uintptr_t)s->site, (uintptr_t)dst)) {
        int32_t rel = (int32_t)((intptr_t)dst - (intptr_t)s->site
            - X86_NEAR_SHELL_LEN);
        b[0] = 0xE9;
        memcpy(b + 1, &rel, sizeof(rel));
    } else {
        n = x86_emit_abs_jump(b, (uintptr_t)dst);
    }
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

static void free_site(gpwn_site *s)
{
    size_t ps = (size_t)sysconf(_SC_PAGESIZE);
    free_hook_page(s->orig_page, ps);
    free_hook_page(s->disp_page, ps);
    free(s);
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
    free_site(s);
    return true;
}

static void chain_link(gpwn_site *s, hook_handle *h, hook_handle *prev,
    hook_handle *next)
{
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
}

static void chain_unlink(gpwn_site *s, hook_handle *h)
{
    if (h->mprev)
        h->mprev->mnext = h->mnext;
    else
        s->head = h->mnext;
    if (h->mnext)
        h->mnext->mprev = h->mprev;
    else
        s->tail = h->mprev;
    h->mprev = 0;
    h->mnext = 0;
    s->count--;
}

static int hook_flags(const gpwn_site *s)
{
#if defined(GPWN_ARCH_AARCH64)
    return s->leg == A64_NANO_SHELL_LEN ? GPWN_AARCH64_NANOHOOK
        : GPWN_AARCH64_LEGACYHOOK;
#elif defined(GPWN_ARCH_ARM)
    return GPWN_ARM_LEGACYHOOK | (s->is_thumb ? GPWN_ARM_THUMB : 0);
#else
    (void)s;
    return GPWN_X86_SHORTHOOK;
#endif
}

/* registered as live and appended to the chain */
static hook_handle *add_handle_locked(gpwn_site *s, void *fake,
    void **original_func)
{
    hook_handle *h = calloc(1, sizeof(hook_handle));
    if (!h || !live_register(h)) {
        free(h);
        return 0;
    }
    h->address = s->site;
    h->fake = fake;
    h->rbyte_len = s->leg;
    memcpy(h->backup, s->backup, s->leg);
    h->flags = hook_flags(s);
    h->mchained = true;
    h->menabled = true;
    h->msite = s;
    h->morig_slot = original_func;
    chain_link(s, h, s->tail, 0);
    return h;
}

static void discard_handle_locked(gpwn_site *s, hook_handle *h)
{
    chain_unlink(s, h);
    live_unregister(h);
    free_hook_page(h->mjump, (size_t)sysconf(_SC_PAGESIZE));
    free(h);
}

static void *map_near_site(void *site)
{
    void *page = mmap_near(site, (size_t)sysconf(_SC_PAGESIZE),
        PROT_READ | PROT_EXEC);
    return page == MAP_FAILED ? 0 : page;
}

static hook_handle *append_hook_locked(gpwn_site *s, void *fake,
    void **original_func)
{
    hook_handle *h = add_handle_locked(s, fake, original_func);
    if (!h)
        return 0;
    h->mjump = map_near_site(s->site);
    if (!h->mjump || !rebuild_locked(s)) {
        discard_handle_locked(s, h);
        return 0;
    }
    return h;
}

/* bytes to steal so the site shell fits, 0 when that is not possible */
static size_t site_steal_len(const gpwn_site *s, const uint8_t *code,
    size_t cap, size_t foreign_len)
{
#if defined(GPWN_ARCH_AARCH64)
    (void)s;
    (void)code;
    (void)cap;
    // the original of a smaller hook resumes right behind its shell
    int is_small_hook = foreign_len && foreign_len < A64_MULTI_SHELL_LEN;
    return is_small_hook ? A64_NANO_SHELL_LEN : A64_MULTI_SHELL_LEN;
#elif defined(GPWN_ARCH_ARM)
    if (foreign_len)
        return foreign_len;
    if (!s->is_thumb)
        return 8;
    return thumb_steal_len(code, arm_far_shell_len(s), cap);
#else
    size_t len = foreign_len ? foreign_len
        : x86_steal_len(code, cap, X86_NEAR_SHELL_LEN);
    if (len >= X86_FAR_SHELL_LEN
        || x86_near_reaches((uintptr_t)s->site, (uintptr_t)s->disp_page))
        return len;
    return x86_steal_len(code, cap, X86_FAR_SHELL_LEN);
#endif
}

/* the usual shell, or the smallest one when that does not fit the function */
static size_t fitting_steal_len(const gpwn_site *s, const uint8_t *code,
    size_t cap)
{
    uintptr_t site = (uintptr_t)s->site;
    size_t len = site_steal_len(s, code, cap, 0);
#if defined(GPWN_ARCH_ARM)
    gpwn_isa isa = s->is_thumb ? GPWN_ISA_THUMB : GPWN_ISA_ARM;
#else
    gpwn_isa isa = isa_host();
#endif
    if (!len || steal_fits(site, len, isa))
        return len;
#if defined(GPWN_ARCH_AARCH64)
    len = A64_NANO_SHELL_LEN;
    if (steal_fits(site, len, isa))
        return len;
#elif defined(GPWN_ARCH_ARM)
    len = s->is_thumb ? thumb_steal_len(code, ARM_NEAR_SHELL_LEN, cap)
        : ARM_NEAR_SHELL_LEN;
    if (len && arm_near_reaches(s, s->disp_page) && steal_fits(site, len, isa))
        return len;
#endif
    GPWN_LOG("multi_hook() failed: no jump fits the function at %p\n", s->site);
    return 0;
}

static hook_handle *create_site_locked(void *site, int is_thumb, void *fake,
    void **original_func)
{
    uint8_t code[32];
    if (!read_mem(code, site, sizeof(code)))
        return 0;
    gpwn_site *s = calloc(1, sizeof(gpwn_site));
    if (!s)
        return 0;
    hook_handle *h = 0;
    s->site = site;
    s->is_thumb = is_thumb;
    s->orig_page = map_near_site(site);
    s->disp_page = map_near_site(site);
    if (!s->orig_page || !s->disp_page)
        goto fail;

    uintptr_t foreign = 0;
    size_t foreign_len = 0;
    bool is_foreign = sniff_prev(code, (uintptr_t)site, is_thumb, &foreign,
        &foreign_len);
    s->leg = is_foreign ? site_steal_len(s, code, sizeof(code), foreign_len)
        : fitting_steal_len(s, code, sizeof(code));
    if (!s->leg)
        goto fail;
    memcpy(s->backup, code, s->leg);

    bool has_original = is_foreign
        ? mjump_write(s->orig_page, (uintptr_t)pac_strip((void *)foreign),
            is_thumb)
        : morig_build(s->orig_page, (uintptr_t)site, code, s->leg, is_thumb);
    if (!has_original)
        goto fail;
    h = add_handle_locked(s, fake, original_func);
    if (!h)
        goto fail;
#if defined(GPWN_X86_FAMILY)
    if (!x86_near_reaches((uintptr_t)site, (uintptr_t)s->disp_page))
        h->flags = GPWN_X86_LONGHOOK;
#endif
    // dispatcher and site must both land before the caller can see a callable original
    if (!mjump_write(s->disp_page, (uintptr_t)fake, is_thumb)
        || !site_patch(s, s->disp_page)) {
        write_mem(site, code, s->leg);
        goto fail;
    }
    s->next = sites;
    sites = s;
    h->morig = page_entry(s, s->orig_page);
    *original_func = h->morig;
    return h;

fail:
    if (h)
        discard_handle_locked(s, h);
    free_site(s);
    return 0;
}

static void *split_address(void *address, int *is_thumb)
{
    address = pac_strip(address);
#if defined(GPWN_ARCH_ARM)
    *is_thumb = GPWN_IS_THUMB_ADDR(address) ? 1 : 0;
    return GPWN_STRIP_THUMB(address);
#else
    *is_thumb = 0;
    return address;
#endif
}

static gpwn_site *lookup_locked(void *address)
{
    int is_thumb;
    void *site = split_address(address, &is_thumb);
    return find_locked(site, is_thumb);
}

GPWNAPI bool multi_supported(void)
{
    return true;
}

GPWNAPI hook_handle *multi_hook(void *address, void *fake,
    void **original_func, int flags)
{
    (void)flags;
    if (!address || !fake || !original_func)
        return 0;
    fake = pac_strip(fake);
    int is_thumb;
    void *site = split_address(address, &is_thumb);

    pthread_mutex_lock(&mtx);
    gpwn_site *s = find_locked(site, is_thumb);
    hook_handle *h = s ? append_hook_locked(s, fake, original_func)
        : create_site_locked(site, is_thumb, fake, original_func);
    pthread_mutex_unlock(&mtx);
    return h;
}

static bool delete_locked(hook_handle *h)
{
    if (!h || !live_valid(h) || !h->mchained || !h->msite)
        return false;
    gpwn_site *s = h->msite;
    hook_handle *prev = h->mprev;
    hook_handle *next = h->mnext;

    chain_unlink(s, h);
    if (!(s->head ? rebuild_locked(s) : drop_site_locked(s))) {
        chain_link(s, h, prev, next);
        return false;
    }

    live_unregister(h);
    free_hook_page(h->mjump, (size_t)sysconf(_SC_PAGESIZE));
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

static bool set_enabled(hook_handle *h, bool enabled)
{
    pthread_mutex_lock(&mtx);
    bool ok = live_valid(h) && h->msite;
    if (ok && h->menabled != enabled) {
        h->menabled = enabled;
        ok = rebuild_locked(h->msite);
        if (!ok)
            h->menabled = !enabled;
    }
    pthread_mutex_unlock(&mtx);
    return ok;
}

GPWNAPI bool multi_enable(hook_handle *h)
{
    return h && set_enabled(h, true);
}

GPWNAPI bool multi_disable(hook_handle *h)
{
    return h && set_enabled(h, false);
}

static void set_all_enabled_locked(gpwn_site *s, bool enabled)
{
    bool *old = malloc((size_t)s->count * sizeof(*old));
    if (!old)
        return;
    size_t n = 0;
    for (hook_handle *h = s->head; h; h = h->mnext) {
        old[n++] = h->menabled;
        h->menabled = enabled;
    }
    if (!rebuild_locked(s)) {
        n = 0;
        for (hook_handle *h = s->head; h; h = h->mnext)
            h->menabled = old[n++];
    }
    free(old);
}

static void set_all_enabled(void *address, bool enabled)
{
    if (!address)
        return;
    pthread_mutex_lock(&mtx);
    gpwn_site *s = lookup_locked(address);
    if (s)
        set_all_enabled_locked(s, enabled);
    pthread_mutex_unlock(&mtx);
}

GPWNAPI void multi_enable_all(void *address)
{
    set_all_enabled(address, true);
}

GPWNAPI void multi_disable_all(void *address)
{
    set_all_enabled(address, false);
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
    gpwn_site *s = h->msite;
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
    gpwn_site *s = h->msite;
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
    void *r = page_entry(h->msite, h->msite->orig_page);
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
    gpwn_site *s = h->msite;
    if (len)
        *len = s->leg;
    uint8_t *r = s->backup;
    pthread_mutex_unlock(&mtx);
    return r;
}
