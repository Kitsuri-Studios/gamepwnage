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
#include <errno.h>
#include <sys/mman.h>

#include "mem.h"
#include "inlinehook.h"
#include "multihook.h"
#include "hook_shell.h"
#include "steal_check.h"

#if defined(__aarch64__)
#include "armhook.h"
#include "reloc.h"

enum {
    RELOC_OUT_CAP = 256,
    MAX_JUMP_LEN = 32,
};
#define A64_SMALL_MODES (GPWN_AARCH64_MICROHOOK | GPWN_AARCH64_NANOHOOK)

static int a64_allowed(int flags)
{
    int modes = flags & (A64_SMALL_MODES | GPWN_AARCH64_LEGACYHOOK);
    if (!(flags & GPWN_HOOK_FALLBACK))
        return modes;
    if (modes & GPWN_AARCH64_NANOHOOK)
        modes |= GPWN_AARCH64_MICROHOOK;
    return modes | GPWN_AARCH64_LEGACYHOOK;
}

/* adrp x17. 0 when out of range */
static uint32_t encode_adrp(int64_t offset) {
    if(offset <= -((int64_t)1 << 32) || offset >= (((int64_t)1 << 32) - 1))
        return 0;
    int64_t page_offset = offset >> 12;
    uint32_t immlo = (page_offset & 0x3) << 29;
    uint32_t immhi = ((page_offset >> 2) & 0x7FFFF) << 5;
    return 0x90000000 | immhi | immlo | 17;
}

static int64_t trampoline_delta(const hook_handle *handle)
{
    return (int64_t)(uintptr_t)handle->trampoline_addr
        - (int64_t)(uintptr_t)handle->address;
}

static void keep_stolen(hook_handle *handle, const uint8_t *code, size_t len)
{
    memcpy(handle->backup, code, len);
    handle->rbyte_len = len;
}

/* stolen instructions, then a jump back to the rest of the function */
static bool emit_original(const hook_handle *handle, uint8_t *out, size_t cap,
    size_t *len)
{
    gpwn_reloc_result rr;
    uintptr_t site = (uintptr_t)handle->address;
    if (!reloc_aarch64(site, handle->backup, handle->rbyte_len, out, cap, &rr))
        return false;
    *len = rr.reloc_size;
    return reloc_aarch64_emit_jumpback(out, cap, len, site + rr.orig_size);
}

/* adrp x17, trampoline; ldr x17, [x17]; br x17 */
static bool write_micro_shell(const hook_handle *handle)
{
    int64_t page_delta = ((int64_t)handle->trampoline_addr & ~(int64_t)0xfff)
        - ((int64_t)handle->address & ~(int64_t)0xfff);
    uint32_t shell[] = {
        encode_adrp(page_delta), A64_LDR_X17_X17, A64_BR_X17,
    };
    return shell[0] && write_mem(handle->address, shell, sizeof(shell));
}

/* The install functions return the entry that reaches the original, or NULL. */

/* The site is already hooked: keep its shell style, original is the old target. */
static void *install_chained(hook_handle *handle, uintptr_t prev)
{
    uint8_t *tramp = handle->trampoline_addr;
    uint8_t code[sizeof(void *) + MAX_JUMP_LEN];
    size_t entry = 0;
    if (handle->rbyte_len == A64_NANO_SHELL_LEN) {
        if (!reloc_aarch64_emit_jumpback(code, sizeof(code), &entry,
                (uintptr_t)handle->fake))
            return NULL;
    } else if (handle->rbyte_len == A64_MICRO_SHELL_LEN) {
        memcpy(code, &handle->fake, sizeof(void *));
        entry = sizeof(void *);
    }
    size_t len = entry;
    if (!reloc_aarch64_emit_jumpback(code, sizeof(code), &len, prev)
        || !write_mem(tramp, code, len))
        return NULL;

    bool patched;
    handle->flags = GPWN_AARCH64_LEGACYHOOK;
    if (handle->rbyte_len == A64_NANO_SHELL_LEN) {
        handle->flags = GPWN_AARCH64_NANOHOOK;
        patched = a64_write_nano_shell(handle->address, tramp);
    } else if (handle->rbyte_len == A64_MICRO_SHELL_LEN) {
        handle->flags = GPWN_AARCH64_MICROHOOK;
        patched = write_micro_shell(handle);
    } else if (handle->rbyte_len == A64_MULTI_SHELL_LEN) {
        patched = a64_write_multi_shell(handle->address, handle->fake);
    } else {
        patched = arm64_detour((uintptr_t)handle->address,
            (uintptr_t)handle->fake, A64_LEGACY_SHELL_LEN) != 0;
    }
    return patched ? tramp + entry : NULL;
}

/* b trampoline. The trampoline jumps to fake, the original follows it. */
static void *install_nano(hook_handle *handle)
{
    uint8_t *tramp = handle->trampoline_addr;
    uint8_t original[RELOC_OUT_CAP];
    uint8_t code[RELOC_OUT_CAP + MAX_JUMP_LEN];
    size_t original_len;
    size_t entry = 0;
    if (!emit_original(handle, original, sizeof(original), &original_len)
        || !reloc_aarch64_emit_jumpback(code, sizeof(code), &entry,
            (uintptr_t)handle->fake))
        return NULL;
    memcpy(code + entry, original, original_len);
    if (!write_mem(tramp, code, entry + original_len))
        return NULL;

    if (!a64_write_nano_shell(handle->address, tramp))
        return NULL;
    handle->flags = GPWN_AARCH64_NANOHOOK;
    return tramp + entry;
}

/* The trampoline starts with the fake pointer the micro shell loads. */
static void *install_micro(hook_handle *handle)
{
    uint8_t *tramp = handle->trampoline_addr;
    uint8_t code[sizeof(void *) + RELOC_OUT_CAP];
    size_t entry = sizeof(void *);
    size_t original_len;
    memcpy(code, &handle->fake, sizeof(void *));
    if (!emit_original(handle, code + entry, RELOC_OUT_CAP, &original_len)
        || !write_mem(tramp, code, entry + original_len)
        || !write_micro_shell(handle))
        return NULL;
    handle->flags = GPWN_AARCH64_MICROHOOK;
    return tramp + entry;
}

static void *install_legacy(hook_handle *handle)
{
    uint8_t original[RELOC_OUT_CAP];
    size_t original_len;
    if (!emit_original(handle, original, sizeof(original), &original_len)
        || !write_mem(handle->trampoline_addr, original, original_len)
        || !arm64_detour((uintptr_t)handle->address, (uintptr_t)handle->fake,
            A64_LEGACY_SHELL_LEN))
        return NULL;
    handle->flags = GPWN_AARCH64_LEGACYHOOK;
    return handle->trampoline_addr;
}

static bool is_within(int64_t delta, unsigned bits)
{
    return delta >= -((int64_t)1 << bits) && delta < ((int64_t)1 << bits) - 1;
}

static void *install(hook_handle *handle, int flags)
{
    uint8_t code[sizeof(handle->backup)];
    if (!read_mem(code, handle->address, sizeof(code))) {
        GPWN_LOG("hook_addr() error: read_mem() failed.\n");
        return NULL;
    }

    uintptr_t prev = 0;
    size_t shell_len = 0;
    if (a64_read_shell(code, (uintptr_t)handle->address, &prev, &shell_len)
        && prev) {
        keep_stolen(handle, code, shell_len);
        return install_chained(handle, (uintptr_t)pac_strip((void *)prev));
    }

    int allowed = a64_allowed(flags);
    int64_t delta = trampoline_delta(handle);
    if ((allowed & GPWN_AARCH64_NANOHOOK) && is_within(delta, 27)) {
        keep_stolen(handle, code, A64_NANO_SHELL_LEN);
        return install_nano(handle);
    }
    uintptr_t site = (uintptr_t)handle->address;
    if ((allowed & GPWN_AARCH64_MICROHOOK) && is_within(delta, 32)
        && steal_fits(site, A64_MICRO_SHELL_LEN, GPWN_ISA_AARCH64)) {
        keep_stolen(handle, code, A64_MICRO_SHELL_LEN);
        return install_micro(handle);
    }
    if ((allowed & GPWN_AARCH64_LEGACYHOOK)
        && steal_fits(site, A64_LEGACY_SHELL_LEN, GPWN_ISA_AARCH64)) {
        keep_stolen(handle, code, A64_LEGACY_SHELL_LEN);
        return install_legacy(handle);
    }
    return NULL;
}

static hook_handle *hook_small(void *address, void *fake,
    void **original_func, int flags)
{
    hook_handle *handle = calloc(1, sizeof(hook_handle));
    if (!handle) {
        GPWN_LOG("hook_addr() error: calloc() failed.: %s\n", strerror(errno));
        return NULL;
    }
    handle->address = pac_strip(address);
    handle->fake = pac_strip(fake);

    size_t page_size = (size_t)sysconf(_SC_PAGESIZE);
    void *page = mmap_near(handle->address, page_size, PROT_EXEC | PROT_READ);
    if (page == MAP_FAILED) {
        GPWN_LOG("hook_addr() error: mmap() failed.: %s\n", strerror(errno));
        free(handle);
        return NULL;
    }
    handle->trampoline_addr = page;

    void *original = install(handle, flags);
    if (!original) {
        free_hook_page(page, page_size);
        free(handle);
        return NULL;
    }
    *original_func = original;
    return handle;
}
#endif

GPWNAPI hook_handle* hook_addr(void *address, void *fake, void **original_func, int flags) {
    if (!address || !fake || !original_func)
        return 0;
#if defined(__aarch64__)
    if (flags & A64_SMALL_MODES)
        return hook_small(address, fake, original_func, flags);
#endif
    return multi_hook(address, fake, original_func, flags);
}

GPWNAPI bool rm_hook(hook_handle *handle) {
    if (!handle)
        return 0;
    if (handle->mchained)
        return multi_delete(handle);
    // put original stolen bytes back before freeing trampoline
    if (handle->rbyte_len && handle->rbyte_len <= sizeof(handle->backup)) {
        if (!write_mem(handle->address, handle->backup, handle->rbyte_len)) {
            GPWN_LOG("rm_hook() error: write_mem() failed.\n");
            return 0;
        }
    }
    free_hook_page(handle->trampoline_addr, (size_t)sysconf(_SC_PAGESIZE));
    free(handle);
    return 1;
}
