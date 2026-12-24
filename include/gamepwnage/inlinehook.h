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
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct hook_handle {
    void *address;          // where the hook was placed
    void *fake;             // replacement function
    void *trampoline_addr;  // page holding the relocated original bytes
    size_t rbyte_len;       // how many original bytes were stolen
    int flags;              // hook style and architecture bits
    uint8_t backup[32];     // original bytes so we can restore later

    bool mchained;          // true when this handle lives in a multi chain
    bool menabled;          // whether this multi hook is currently active
    void *morig;            // callable entry that reaches the previous link
    void **morig_slot;      // caller pointer we keep updated for original
    void *mjump;            // private jump page used between chain links
    struct gpwn_site *msite;// shared site that owns this chain
    struct hook_handle *mprev;
    struct hook_handle *mnext;
} hook_handle;

// allow falling back to a larger hook style when the small one cannot fit
#define GPWN_HOOK_FALLBACK 0x100

#if defined(__aarch64__)
#define GPWN_AARCH64_LEGACYHOOK 0x1 // ADR LDR BR absolute shell 20 bytes
#define GPWN_AARCH64_MICROHOOK  0x2 // ADRP LDR BR shell 12 bytes
#define GPWN_AARCH64_NANOHOOK   0x4 // near B shell 4 bytes
#elif defined(__arm__)
#define GPWN_ARM_LEGACYHOOK     0x1 // absolute LDR PC shell
#define GPWN_ARM_NANOHOOK       0x2 // near B shell 4 bytes
#define GPWN_ARM_THUMB          0x10 // site was entered as Thumb
#elif defined(__x86_64__) || defined(__amd64__)
#define GPWN_X86_SHORTHOOK      0x1 // relative JMP E9 when fake is close
#define GPWN_X86_64_LONGHOOK    0x2 // FF 25 absolute jump through a pointer
#define GPWN_X86_LONGHOOK       GPWN_X86_64_LONGHOOK
#elif defined(__i386__) || defined(__x86__)
#define GPWN_X86_SHORTHOOK      0x1 // relative JMP E9 when fake is close
#define GPWN_X86_LONGHOOK       0x2 // push imm32; ret when fake is far
#endif


// NULL when no jump fits, such as in a function shorter than the jump
GPWNAPI hook_handle* hook_addr(void *address, void *fake, void **original_func, int flags);
GPWNAPI bool rm_hook(hook_handle *handle);

#ifdef __cplusplus
}
#endif
