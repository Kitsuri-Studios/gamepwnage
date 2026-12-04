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
#include <sys/mman.h>

#include "mem.h"
#include "nop.h"
#include "proc.h"
#include "inlinehook.h"
#include "multihook.h"
#include "platform.h"

#if defined(__x86_64__) || defined(__amd64__) || defined(__i386__) || defined(__x86__)
#include "hook86.h"
#include "reloc.h"
#elif defined(__arm__) || defined(__aarch64__)
#include "armhook.h"
#include "reloc.h"
#endif

#ifdef __aarch64__
#define AARCH64_LEGACY_HOOKBYTES_LEN 20
#define AARCH64_MICRO_HOOKBYTES_LEN  12
#define AARCH64_NANO_HOOKBYTES_LEN    4
#define AARCH64_MULTI_HOOKBYTES_LEN  16
#define MAX_BUFFERLEN 64
#define RELOC_OUT_CAP 256
#define GPWN_A64_MODE_MASK (GPWN_AARCH64_LEGACYHOOK | GPWN_AARCH64_MICROHOOK | GPWN_AARCH64_NANOHOOK)


static inline int gpwn_a64_write_shell16(void *site, void *dst)
{
    // fixed 16B shell LDR X17 [PC,#8] BR X17 then absolute target
    uint8_t b[AARCH64_MULTI_HOOKBYTES_LEN];
    uint32_t w0 = 0x58000051u;
    uint32_t w1 = 0xd61f0220u;
    uint64_t t = (uint64_t)(uintptr_t)dst;
    memcpy(b, &w0, 4);
    memcpy(b + 4, &w1, 4);
    memcpy(b + 8, &t, 8);
    return write_mem(site, b, sizeof(b));
}

static inline int gpwn_a64_allowed(int flags)
{
    // expand chosen modes when fallback is allowed
    int modes = flags & GPWN_A64_MODE_MASK;
    if (!modes)
        return GPWN_A64_MODE_MASK;
    if (flags & GPWN_HOOK_FALLBACK) {
        int a = modes;
        if (modes & GPWN_AARCH64_NANOHOOK)
            a |= GPWN_AARCH64_MICROHOOK | GPWN_AARCH64_LEGACYHOOK;
        if (modes & GPWN_AARCH64_MICROHOOK)
            a |= GPWN_AARCH64_LEGACYHOOK;
        return a;
    }
    return modes;
}

static inline uint32_t encode_adrp(int64_t offset) {
    // encode ADRP X17 with signed 32 bit page offset
    if(offset <= -((int64_t)1 << 32) || offset >= (((int64_t)1 << 32) - 1))
        return 0;
    int64_t page_offset = offset >> 12;
    uint32_t immlo = (page_offset & 0x3) << 29;
    uint32_t immhi = ((page_offset >> 2) & 0x7FFFF) << 5;
    return 0x90000000 | immhi | immlo | 17;
}
static inline uint32_t encode_b(int32_t offset) {
    // encode near B with signed 26 bit word offset
    if(offset < -((int32_t)1 << 27) || offset >= ((int32_t)1 << 27))
        return 0;
    int32_t imm26 = (int32_t)(offset >> 2);
    uint32_t imm26_masked = (uint32_t)imm26 & 0x03FFFFFF;
    return 0x14000000 | imm26_masked;
}


static int gpwn_a64_chain_prev(const uint8_t *buf, uintptr_t site,
    uintptr_t *prev_out, size_t *steal_out)
{
    // site already hooked recover previous target for chaining
    const uint32_t *w = (const uint32_t *)buf;

    // multi shell LDR X17 BR X17 with absolute target at +8
    if (w[0] == 0x58000051u && w[1] == 0xd61f0220u) {
        uint64_t t;
        memcpy(&t, buf + 8, 8);
        *prev_out = (uintptr_t)t;
        *steal_out = AARCH64_MULTI_HOOKBYTES_LEN;
        return 1;
    }

    // legacy ADR LDR BR with absolute pointer in stolen bytes
    if (w[0] == 0x10000071u && w[1] == 0xf9400231u && w[2] == 0xd61f0220u) {
        uint64_t t;
        memcpy(&t, buf + 12, 8);
        *prev_out = (uintptr_t)t;
        *steal_out = AARCH64_LEGACY_HOOKBYTES_LEN;
        return 1;
    }

    // micro ADRP X17 LDR X17 BR X17 pointer lives on tramp page
    if ((w[0] & 0x9F00001Fu) == 0x90000011u && w[1] == 0xf9400231u
            && w[2] == 0xd61f0220u) {
        uint32_t insn = w[0];
        int64_t immlo = (insn >> 29) & 3;
        int64_t immhi = (insn >> 5) & 0x7FFFF;
        int64_t pageoff = (immhi << 2) | immlo;
        if (pageoff & (1ll << 20))
            pageoff |= ~((1ll << 21) - 1);
        uintptr_t page = (site & ~((uintptr_t)0xfff))
            + (uintptr_t)(pageoff << 12);
        *prev_out = *(const uintptr_t *)page;
        *steal_out = AARCH64_MICRO_HOOKBYTES_LEN;
        return 1;
    }

    return 0;
}
#elif defined(__arm__)
#define ARM_LEGACY_HOOKBYTES_LEN 8
#define ARM_NANO_HOOKBYTES_LEN    4
#define ARM_THUMB_HOOKBYTES_LEN   8
#define MAX_BUFFERLEN 64
#define RELOC_OUT_CAP 256
#define GPWN_ARM_MODE_MASK (GPWN_ARM_LEGACYHOOK | GPWN_ARM_NANOHOOK)

static inline int gpwn_arm_allowed(int flags)
{
    // expand chosen arm modes when fallback is allowed
    int modes = flags & GPWN_ARM_MODE_MASK;
    if (!modes)
        return GPWN_ARM_MODE_MASK;
    if (flags & GPWN_HOOK_FALLBACK) {
        int a = modes;
        if (modes & GPWN_ARM_NANOHOOK)
            a |= GPWN_ARM_LEGACYHOOK;
        return a;
    }
    return modes;
}

static inline uint32_t encode_b_a32(int32_t offset) {
    // encode A32 near B accounting for PC+8
    int32_t word_offset = (offset - 8) >> 2;
    if (word_offset < -0x800000 || word_offset > 0x7FFFFF)
        return 0;
    word_offset &= 0x00FFFFFF;
    return 0xEA000000 | word_offset;
}
#elif defined(__x86_64__) || defined(__amd64__) || defined(__i386__) || defined(__x86__)
#define X86_HOOKBYTES_LEN 16
#define MAX_BUFFERLEN X86_HOOKBYTES_LEN
#endif


#if defined(__x86_64__) || defined(__amd64__) || defined(__i386__) || defined(__x86__)
static inline size_t x86_instruction_length(const uint8_t *code, size_t max_len, int is_64bit) {
	return gpwn_x86_insn_len(code, max_len, is_64bit);
}
#endif

static void fail_handle(hook_handle *handle, size_t page_size) {
    if (handle->trampoline_addr && handle->trampoline_addr != MAP_FAILED)
        munmap(handle->trampoline_addr, page_size);
    free(handle);
}

GPWNAPI hook_handle* hook_addr(void *address, void *fake, void **original_func, int flags) {
    if (!address || !fake || !original_func)
        return 0;
#if defined(__aarch64__)
    // default and legacy only paths use the multi hook site shell
    if (!((flags & GPWN_A64_MODE_MASK)
            & (GPWN_AARCH64_NANOHOOK | GPWN_AARCH64_MICROHOOK)))
        return gpwn_multi_hook(address, fake, original_func, flags);
#else
    // on arm and x86 multi hook owns the classic install
    return gpwn_multi_hook(address, fake, original_func, flags);
#endif
    address = gpwn_pac_strip(address);
    fake = gpwn_pac_strip(fake);
    hook_handle *handle = calloc(1, sizeof(hook_handle));
    if (!handle) {
        GPWN_LOG("hook_addr() error: malloc() failed.: %s\n", strerror(errno));
        return 0;
    }
    size_t page_size = (size_t)sysconf(_SC_PAGESIZE);

#if defined(__arm__)
    // Thumb funcs carry the low bit so strip it before patching
    int is_thumb = GPWN_IS_THUMB_ADDR(address);
    void *patch_addr = GPWN_STRIP_THUMB(address);
    handle->address = patch_addr;
    handle->fake = fake;
    if (is_thumb)
        handle->flags |= GPWN_ARM_THUMB;
#else
    handle->address = address;
    handle->fake = fake;
    void *patch_addr = address;
#endif
    handle->flags |= 0;
    handle->rbyte_len = 0;

    void *aligned_addr = (void *)((uintptr_t)patch_addr & ~(page_size - 1));

    // allocate executable trampoline page near the target when possible
    handle->trampoline_addr = mmap_near(aligned_addr, page_size, PROT_EXEC | PROT_READ);
    if (handle->trampoline_addr == MAP_FAILED) {
        GPWN_LOG("hook_addr() error: mmap() failed.: %s\n", strerror(errno));
        free(handle);
        return 0;
    }

    // read original bytes we may steal for the trampoline
    uint8_t mem_buffer[MAX_BUFFERLEN];
    if (!read_mem(mem_buffer, patch_addr, MAX_BUFFERLEN > 32 ? 32 : MAX_BUFFERLEN)) {
        GPWN_LOG("hook_addr() error: read_mem() failed.\n");
        fail_handle(handle, page_size);
        return 0;
    }

#ifdef __aarch64__
    {
        // trampoline is relocated stolen bytes plus jump back
        size_t steal = AARCH64_LEGACY_HOOKBYTES_LEN;
        int64_t tdelta = (int64_t)(uintptr_t)handle->trampoline_addr
            - (int64_t)(uintptr_t)patch_addr;
        int allowed = gpwn_a64_allowed(flags);

        {
            uintptr_t prev = 0;
            size_t csteal = 0;
            // already hooked so chain to previous fake instead of reloc
            if (gpwn_a64_chain_prev(mem_buffer, (uintptr_t)patch_addr, &prev, &csteal)
                    && prev) {
                prev = (uintptr_t)gpwn_pac_strip((void *)prev);
                memcpy(handle->backup, mem_buffer, csteal);
                handle->rbyte_len = csteal;
                uint8_t tramp[64];
                size_t tlen = 0;

                if (csteal == AARCH64_LEGACY_HOOKBYTES_LEN) {
                    if (!gpwn_reloc_aarch64_emit_jumpback(tramp, sizeof(tramp), &tlen, prev)
                            || !write_mem(handle->trampoline_addr, tramp, tlen)
                            || !arm64_detour((uintptr_t)patch_addr, (uintptr_t)fake,
                                AARCH64_LEGACY_HOOKBYTES_LEN)) {
                        fail_handle(handle, page_size);
                        return 0;
                    }
                    handle->flags = GPWN_AARCH64_LEGACYHOOK;
                    *original_func = handle->trampoline_addr;
                    return handle;
                }

                if (csteal == AARCH64_MULTI_HOOKBYTES_LEN) {
                    // keep 16B multi shell so later jumpbacks stay valid
                    if (!gpwn_reloc_aarch64_emit_jumpback(tramp, sizeof(tramp), &tlen, prev)
                            || !write_mem(handle->trampoline_addr, tramp, tlen)
                            || !gpwn_a64_write_shell16((void *)patch_addr, fake)) {
                        fail_handle(handle, page_size);
                        return 0;
                    }
                    handle->flags = GPWN_AARCH64_LEGACYHOOK;
                    *original_func = handle->trampoline_addr;
                    return handle;
                }

                if (csteal == AARCH64_MICRO_HOOKBYTES_LEN) {
                    memcpy(tramp, &fake, 8);
                    tlen = 8;
                    if (!gpwn_reloc_aarch64_emit_jumpback(tramp, sizeof(tramp), &tlen, prev)
                            || !write_mem(handle->trampoline_addr, tramp, tlen)) {
                        fail_handle(handle, page_size);
                        return 0;
                    }
                    uint32_t hook_bytes[3];
                    hook_bytes[0] = encode_adrp(
                        ((int64_t)handle->trampoline_addr & ~((int64_t)0xfff))
                        - ((int64_t)patch_addr & ~((int64_t)0xfff)));
                    hook_bytes[1] = 0xf9400231;
                    hook_bytes[2] = 0xd61f0220;
                    if (!hook_bytes[0]
                            || !write_mem(patch_addr, hook_bytes, AARCH64_MICRO_HOOKBYTES_LEN)) {
                        fail_handle(handle, page_size);
                        return 0;
                    }
                    handle->flags = GPWN_AARCH64_MICROHOOK;
                    *original_func = (void *)((uintptr_t)handle->trampoline_addr + 8);
                    return handle;
                }

            }
        }

        // nano near B when trampoline is within +/-128MiB
        if ((allowed & GPWN_AARCH64_NANOHOOK) &&
            tdelta >= -((int64_t)1 << 27) && tdelta < (((int64_t)1 << 27) - 1)) {
            steal = AARCH64_NANO_HOOKBYTES_LEN;
            memcpy(handle->backup, mem_buffer, steal);
            handle->rbyte_len = steal;
            uint8_t reloc_buf[RELOC_OUT_CAP];
            gpwn_reloc_result rr;
            if (!gpwn_reloc_aarch64((uintptr_t)patch_addr, mem_buffer, steal,
                    reloc_buf, sizeof(reloc_buf), &rr)) {
                fail_handle(handle, page_size);
                return 0;
            }
            size_t tlen = rr.reloc_size;
            if (!gpwn_reloc_aarch64_emit_jumpback(reloc_buf, sizeof(reloc_buf), &tlen,
                    (uintptr_t)patch_addr + rr.orig_size)) {
                fail_handle(handle, page_size);
                return 0;
            }

            // tramp jumps to fake first then runs relocated original
            uint8_t tramp[RELOC_OUT_CAP + 32];
            size_t toff = 0;
            if (!gpwn_reloc_aarch64_emit_jumpback(tramp, sizeof(tramp), &toff, (uintptr_t)fake)) {
                fail_handle(handle, page_size);
                return 0;
            }
            size_t orig_off = toff;
            memcpy(tramp + toff, reloc_buf, tlen);
            toff += tlen;
            if (!write_mem(handle->trampoline_addr, tramp, toff)) {
                fail_handle(handle, page_size);
                return 0;
            }
            uint32_t b_opcode = encode_b((int32_t)tdelta);
            if (!b_opcode || !write_mem(patch_addr, &b_opcode, 4)) {
                fail_handle(handle, page_size);
                return 0;
            }
            handle->flags = GPWN_AARCH64_NANOHOOK;
            *original_func = (void *)((uintptr_t)handle->trampoline_addr + orig_off);
            return handle;
        }

        // micro ADRP when trampoline is within signed 32 bit page range
        if ((allowed & GPWN_AARCH64_MICROHOOK) &&
            tdelta >= -((int64_t)1 << 32) && tdelta < (((int64_t)1 << 32) - 1)) {
            steal = AARCH64_MICRO_HOOKBYTES_LEN;
            memcpy(handle->backup, mem_buffer, steal);
            handle->rbyte_len = steal;
            uint8_t reloc_buf[RELOC_OUT_CAP];
            gpwn_reloc_result rr;
            if (!gpwn_reloc_aarch64((uintptr_t)patch_addr, mem_buffer, steal,
                    reloc_buf, sizeof(reloc_buf), &rr)) {
                fail_handle(handle, page_size);
                return 0;
            }
            size_t tlen = rr.reloc_size;
            if (!gpwn_reloc_aarch64_emit_jumpback(reloc_buf, sizeof(reloc_buf), &tlen,
                    (uintptr_t)patch_addr + rr.orig_size)) {
                fail_handle(handle, page_size);
                return 0;
            }
            uint8_t tramp[RELOC_OUT_CAP + 16];
            memcpy(tramp, &fake, 8);
            memcpy(tramp + 8, reloc_buf, tlen);
            if (!write_mem(handle->trampoline_addr, tramp, 8 + tlen)) {
                fail_handle(handle, page_size);
                return 0;
            }
            uint32_t hook_bytes[3];
            hook_bytes[0] = encode_adrp(((int64_t)handle->trampoline_addr & ~((int64_t)0xfff))
                - ((int64_t)patch_addr & ~((int64_t)0xfff)));
            hook_bytes[1] = 0xf9400231;
            hook_bytes[2] = 0xd61f0220;
            if (!hook_bytes[0] || !write_mem(patch_addr, hook_bytes, AARCH64_MICRO_HOOKBYTES_LEN)) {
                fail_handle(handle, page_size);
                return 0;
            }
            handle->flags = GPWN_AARCH64_MICROHOOK;
            *original_func = (void *)((uintptr_t)handle->trampoline_addr + 8);
            return handle;
        }

        // legacy ADR LDR BR stores absolute pointer in stolen bytes
        if (allowed & GPWN_AARCH64_LEGACYHOOK) {
            steal = AARCH64_LEGACY_HOOKBYTES_LEN;
            memcpy(handle->backup, mem_buffer, steal);
            handle->rbyte_len = steal;
            uint8_t reloc_buf[RELOC_OUT_CAP];
            gpwn_reloc_result rr;
            if (!gpwn_reloc_aarch64((uintptr_t)patch_addr, mem_buffer, steal,
                    reloc_buf, sizeof(reloc_buf), &rr)) {
                fail_handle(handle, page_size);
                return 0;
            }
            size_t tlen = rr.reloc_size;
            if (!gpwn_reloc_aarch64_emit_jumpback(reloc_buf, sizeof(reloc_buf), &tlen,
                    (uintptr_t)patch_addr + rr.orig_size)) {
                fail_handle(handle, page_size);
                return 0;
            }
            if (!write_mem(handle->trampoline_addr, reloc_buf, tlen)) {
                fail_handle(handle, page_size);
                return 0;
            }
            if (!arm64_detour((uintptr_t)patch_addr, (uintptr_t)fake, AARCH64_LEGACY_HOOKBYTES_LEN)) {
                fail_handle(handle, page_size);
                return 0;
            }
            handle->flags = GPWN_AARCH64_LEGACYHOOK;
            *original_func = handle->trampoline_addr;
            return handle;
        }
    }
#elif defined(__arm__)
    {
        int64_t tdelta = (int64_t)(uintptr_t)handle->trampoline_addr
            - (int64_t)(uintptr_t)patch_addr;
        int allowed = gpwn_arm_allowed(flags);
        size_t steal;

        // Thumb needs different steal length and thumb_detour
        if (is_thumb) {
            size_t need = ((uintptr_t)patch_addr & 2) ? 10 : ARM_THUMB_HOOKBYTES_LEN;
            steal = gpwn_thumb_steal_len(mem_buffer, need,
                MAX_BUFFERLEN > 32 ? 32 : MAX_BUFFERLEN);
            if (!steal) {
                GPWN_LOG("hook_addr() error: thumb steal len failed.\n");
                fail_handle(handle, page_size);
                return 0;
            }
            memcpy(handle->backup, mem_buffer, steal);
            handle->rbyte_len = steal;
            uint8_t reloc_buf[RELOC_OUT_CAP];
            gpwn_reloc_result rr;
            if (!gpwn_reloc_arm((uintptr_t)patch_addr, mem_buffer, steal, 1,
                    reloc_buf, sizeof(reloc_buf), &rr)) {
                fail_handle(handle, page_size);
                return 0;
            }
            size_t tlen = rr.reloc_size;
            if (!gpwn_reloc_arm_emit_jumpback(reloc_buf, sizeof(reloc_buf), &tlen,
                    (uintptr_t)patch_addr + rr.orig_size, 1)) {
                fail_handle(handle, page_size);
                return 0;
            }
            if (!write_mem(handle->trampoline_addr, reloc_buf, tlen)) {
                fail_handle(handle, page_size);
                return 0;
            }
            if (!thumb_detour((uintptr_t)patch_addr, (uintptr_t)fake, steal)) {
                fail_handle(handle, page_size);
                return 0;
            }
            handle->flags = GPWN_ARM_LEGACYHOOK | GPWN_ARM_THUMB;
            *original_func = GPWN_SET_THUMB(handle->trampoline_addr);
            return handle;
        }

        // A32 nano near B when trampoline is in range
        if ((allowed & GPWN_ARM_NANOHOOK) &&
            tdelta >= -((int64_t)1 << 27) && tdelta < (((int64_t)1 << 27) - 1)) {
            steal = ARM_NANO_HOOKBYTES_LEN;
            memcpy(handle->backup, mem_buffer, steal);
            handle->rbyte_len = steal;
            uint8_t reloc_buf[RELOC_OUT_CAP];
            gpwn_reloc_result rr;
            if (!gpwn_reloc_arm((uintptr_t)patch_addr, mem_buffer, steal, 0,
                    reloc_buf, sizeof(reloc_buf), &rr)) {
                fail_handle(handle, page_size);
                return 0;
            }
            size_t tlen = rr.reloc_size;
            if (!gpwn_reloc_arm_emit_jumpback(reloc_buf, sizeof(reloc_buf), &tlen,
                    (uintptr_t)patch_addr + rr.orig_size, 0)) {
                fail_handle(handle, page_size);
                return 0;
            }
            uint8_t tramp[RELOC_OUT_CAP + 16];
            size_t toff = 0;
            if (!gpwn_reloc_arm_emit_jumpback(tramp, sizeof(tramp), &toff, (uintptr_t)fake, 0)) {
                fail_handle(handle, page_size);
                return 0;
            }
            size_t orig_off = toff;
            memcpy(tramp + toff, reloc_buf, tlen);
            toff += tlen;
            if (!write_mem(handle->trampoline_addr, tramp, toff)) {
                fail_handle(handle, page_size);
                return 0;
            }
            uint32_t b_opcode = encode_b_a32((int32_t)tdelta);
            if (!b_opcode || !write_mem(patch_addr, &b_opcode, 4)) {
                fail_handle(handle, page_size);
                return 0;
            }
            handle->flags = GPWN_ARM_NANOHOOK;
            *original_func = (void *)((uintptr_t)handle->trampoline_addr + orig_off);
            return handle;
        }

        // A32 legacy absolute LDR PC detour
        if (allowed & GPWN_ARM_LEGACYHOOK) {
            steal = ARM_LEGACY_HOOKBYTES_LEN;
            memcpy(handle->backup, mem_buffer, steal);
            handle->rbyte_len = steal;
            uint8_t reloc_buf[RELOC_OUT_CAP];
            gpwn_reloc_result rr;
            if (!gpwn_reloc_arm((uintptr_t)patch_addr, mem_buffer, steal, 0,
                    reloc_buf, sizeof(reloc_buf), &rr)) {
                fail_handle(handle, page_size);
                return 0;
            }
            size_t tlen = rr.reloc_size;
            if (!gpwn_reloc_arm_emit_jumpback(reloc_buf, sizeof(reloc_buf), &tlen,
                    (uintptr_t)patch_addr + rr.orig_size, 0)) {
                fail_handle(handle, page_size);
                return 0;
            }
            if (!write_mem(handle->trampoline_addr, reloc_buf, tlen)) {
                fail_handle(handle, page_size);
                return 0;
            }
            if (!arm32_detour((uintptr_t)patch_addr, (uintptr_t)fake, ARM_LEGACY_HOOKBYTES_LEN)) {
                fail_handle(handle, page_size);
                return 0;
            }
            handle->flags = GPWN_ARM_LEGACYHOOK;
            *original_func = handle->trampoline_addr;
            return handle;
        }
    }
#elif defined(__x86_64__) || defined(__amd64__) || defined(__i386__) || defined(__x86__)
    {
        size_t inst_len = 0;
        // trampoline must stay within signed 32 bit relative range
        if ((address - handle->trampoline_addr > 2147483647) ||
            (address - handle->trampoline_addr < -2147483648)) {
            GPWN_LOG("hook_addr() error: memory isn't in range, hook failed.\n");
            fail_handle(handle, page_size);
            return 0;
        }
        // prefer short relative JMP when fake is close enough
        if ((fake - address - 5 < (intptr_t)2147483647) &&
            (fake - address - 5 > (intptr_t)-2147483648)) {
            do {
#if defined(__x86_64__) || defined(__amd64__)
                inst_len += x86_instruction_length(mem_buffer + inst_len, MAX_BUFFERLEN, 1);
#else
                inst_len += x86_instruction_length(mem_buffer + inst_len, MAX_BUFFERLEN, 0);
#endif
            } while (inst_len < 5 && inst_len < MAX_BUFFERLEN);
            handle->rbyte_len = inst_len;
            memcpy(handle->backup, mem_buffer, inst_len);
            handle->flags = GPWN_X86_SHORTHOOK;
            {
#if defined(__x86_64__) || defined(__amd64__)
                int is64 = 1;
#else
                int is64 = 0;
#endif
                uint8_t reloc_buf[MAX_BUFFERLEN];
                memcpy(reloc_buf, mem_buffer, inst_len);
                if (!gpwn_x86_reloc(reloc_buf, (uintptr_t)handle->trampoline_addr,
                        mem_buffer, (uintptr_t)address, inst_len, is64)) {
                    fail_handle(handle, page_size);
                    return 0;
                }
                if (!write_mem(handle->trampoline_addr, reloc_buf, inst_len)) {
                    fail_handle(handle, page_size);
                    return 0;
                }
            }
            if (!hook_x86((void *)((uintptr_t)handle->trampoline_addr + inst_len),
                    (void *)((uintptr_t)address + inst_len), 5)) {
                fail_handle(handle, page_size);
                return 0;
            }
            if (!hook_x86(address, fake, inst_len)) {
                fail_handle(handle, page_size);
                return 0;
            }
            *original_func = handle->trampoline_addr;
            return handle;
        }
        // long hook when fake is outside signed E9 range
        {
#if defined(__x86_64__) || defined(__amd64__)
            int is64 = 1;
            size_t need = 6;
#else
            int is64 = 0;
            size_t need = 6;
#endif
            inst_len = 0;
            do {
                size_t l = x86_instruction_length(mem_buffer + inst_len,
                    MAX_BUFFERLEN - inst_len, is64);
                if (!l)
                    break;
                inst_len += l;
            } while (inst_len < need && inst_len < MAX_BUFFERLEN);
            if (inst_len < need) {
                fail_handle(handle, page_size);
                return 0;
            }
            handle->rbyte_len = inst_len;
            memcpy(handle->backup, mem_buffer, inst_len);
            handle->flags = GPWN_X86_LONGHOOK;
#if defined(__x86_64__) || defined(__amd64__)
            // FF 25 through pointer parked at trampoline head
            if (!write_mem(handle->trampoline_addr, &fake, sizeof(void *))) {
                fail_handle(handle, page_size);
                return 0;
            }
            {
                uint8_t reloc_buf[MAX_BUFFERLEN];
                memcpy(reloc_buf, mem_buffer, inst_len);
                if (!gpwn_x86_reloc(reloc_buf,
                        (uintptr_t)handle->trampoline_addr + sizeof(void *),
                        mem_buffer, (uintptr_t)address, inst_len, 1)) {
                    fail_handle(handle, page_size);
                    return 0;
                }
                if (!write_mem((uint8_t *)handle->trampoline_addr + sizeof(void *),
                        reloc_buf, inst_len)) {
                    fail_handle(handle, page_size);
                    return 0;
                }
            }
            if (!hook_x86((uint8_t *)handle->trampoline_addr + sizeof(void *) + inst_len,
                    (uint8_t *)address + inst_len, 5)) {
                fail_handle(handle, page_size);
                return 0;
            }
            uint8_t jmprel[6] = {0xFF, 0x25, 0, 0, 0, 0};
            *(int32_t *)(jmprel + 2) = (int32_t)((uintptr_t)handle->trampoline_addr
                - ((uintptr_t)address + 6));
            if (!patch_nop(address, inst_len)
                    || !write_mem(address, jmprel, sizeof(jmprel))) {
                fail_handle(handle, page_size);
                return 0;
            }
            *original_func = (uint8_t *)handle->trampoline_addr + sizeof(void *);
            return handle;
#else
            // push/ret abs shell at site, trampoline holds relocated original
            {
                uint8_t reloc_buf[MAX_BUFFERLEN];
                memcpy(reloc_buf, mem_buffer, inst_len);
                if (!gpwn_x86_reloc(reloc_buf, (uintptr_t)handle->trampoline_addr,
                        mem_buffer, (uintptr_t)address, inst_len, 0)) {
                    fail_handle(handle, page_size);
                    return 0;
                }
                if (!write_mem(handle->trampoline_addr, reloc_buf, inst_len)) {
                    fail_handle(handle, page_size);
                    return 0;
                }
            }
            {
                uint8_t jb[16];
                size_t jn = gpwn_x86_emit_abs_jump(jb,
                    (uintptr_t)address + inst_len);
                if (!jn || !write_mem((uint8_t *)handle->trampoline_addr + inst_len,
                        jb, jn)) {
                    fail_handle(handle, page_size);
                    return 0;
                }
            }
            {
                uint8_t shell[16];
                size_t sn = gpwn_x86_emit_abs_jump(shell, (uintptr_t)fake);
                if (!sn || sn > inst_len) {
                    fail_handle(handle, page_size);
                    return 0;
                }
                if (!patch_nop(address, inst_len)
                        || !write_mem(address, shell, sn)) {
                    fail_handle(handle, page_size);
                    return 0;
                }
            }
            *original_func = handle->trampoline_addr;
            return handle;
#endif
        }
    }
#endif
    fail_handle(handle, page_size);
    return 0;
}

GPWNAPI bool rm_hook(hook_handle *handle) {
    if (!handle)
        return 0;
    if (handle->mchained)
        return gpwn_multi_delete(handle);
    // put original stolen bytes back before freeing trampoline
    if (handle->rbyte_len && handle->rbyte_len <= sizeof(handle->backup)) {
        if (!write_mem(handle->address, handle->backup, handle->rbyte_len)) {
            GPWN_LOG("rm_hook() error: write_mem() failed.\n");
            return 0;
        }
    }
    if (handle->trampoline_addr)
        munmap(handle->trampoline_addr, sysconf(_SC_PAGESIZE));
    free(handle);
    return 1;
}
