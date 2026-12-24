/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#pragma once

#include "platform.h"

#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>

#include "mem.h"
#include "proc.h"

/* page must come from mmap_near, which records it in the maps cache */
static inline void free_hook_page(void *page, size_t page_size) {
    if (!page)
        return;
    munmap(page, page_size);
    proc_maps_forget((uintptr_t)page, page_size);
}

#if defined(__aarch64__)
enum {
    A64_NANO_SHELL_LEN   = 4,
    A64_MICRO_SHELL_LEN  = 12,
    A64_MULTI_SHELL_LEN  = 16,
    A64_LEGACY_SHELL_LEN = 20,
};
static const uint32_t A64_LDR_X17_PC8 = 0x58000051u;  // ldr x17, #8
static const uint32_t A64_ADR_X17_PC12 = 0x10000071u; // adr x17, #12
static const uint32_t A64_LDR_X17_X17 = 0xf9400231u;  // ldr x17, [x17]
static const uint32_t A64_BR_X17 = 0xd61f0220u;       // br x17

/* ldr x17, #8; br x17; .quad dst */
static inline bool a64_write_multi_shell(void *site, void *dst) {
    const uint32_t code[2] = { A64_LDR_X17_PC8, A64_BR_X17 };
    uint8_t shell[A64_MULTI_SHELL_LEN];
    memcpy(shell, code, sizeof(code));
    memcpy(shell + sizeof(code), &dst, sizeof(dst));
    return write_mem(site, shell, sizeof(shell));
}

/* b dst. false when dst is out of its +-128 MiB range */
static inline bool a64_write_nano_shell(void *site, const void *dst) {
    int64_t delta = (int64_t)((intptr_t)dst - (intptr_t)site);
    if (delta < -((int64_t)1 << 27) || delta >= ((int64_t)1 << 27))
        return false;
    uint32_t b = 0x14000000u | ((uint32_t)(delta >> 2) & 0x03ffffffu);
    return write_mem(site, &b, sizeof(b));
}

/* target and length of a hook shell already sitting at site. a function that
 * is just a branch reads as a nano shell, which hooks it correctly too. */
static inline bool a64_read_shell(const uint8_t *code, uintptr_t site,
    uintptr_t *target, size_t *shell_len) {
    uint32_t w[3];
    memcpy(w, code, sizeof(w));

    int is_b = (w[0] & 0xfc000000u) == 0x14000000u;
    if (is_b) {
        int64_t words = (int64_t)(w[0] & 0x03ffffffu);
        if (words & (1 << 25))
            words -= 1 << 26;
        *target = site + (uintptr_t)(words * 4);
        *shell_len = A64_NANO_SHELL_LEN;
        return true;
    }
    if (w[0] == A64_LDR_X17_PC8 && w[1] == A64_BR_X17) {
        memcpy(target, code + 8, sizeof(*target));
        *shell_len = A64_MULTI_SHELL_LEN;
        return true;
    }
    if (w[1] != A64_LDR_X17_X17 || w[2] != A64_BR_X17)
        return false;
    if (w[0] == A64_ADR_X17_PC12) {
        memcpy(target, code + 12, sizeof(*target));
        *shell_len = A64_LEGACY_SHELL_LEN;
        return true;
    }
    int is_adrp_x17 = (w[0] & 0x9f00001fu) == 0x90000011u;
    if (is_adrp_x17) {
        int64_t pages = (((w[0] >> 5) & 0x7ffff) << 2) | ((w[0] >> 29) & 3);
        if (pages & (1ll << 20))
            pages -= 1ll << 21;
        uintptr_t page = (site & ~(uintptr_t)0xfff) + (uintptr_t)(pages * 4096);
        *target = *(const uintptr_t *)page;
        *shell_len = A64_MICRO_SHELL_LEN;
        return true;
    }
    return false;
}
#endif
