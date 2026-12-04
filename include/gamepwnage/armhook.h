/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#pragma once

#include "platform.h"

#include <stddef.h>
#include <stdint.h>
#include "platform.h"

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__aarch64__)
// aarch64 absolute detour ADR LDR X17 BR X17
GPWNAPI uintptr_t arm64_detour(uintptr_t addr, uintptr_t branchaddr, size_t len);
#elif defined(__arm__)
// A32 absolute detour LDR PC [PC,#-4]
GPWNAPI uintptr_t arm32_detour(uintptr_t addr, uintptr_t branchaddr, size_t len);
// Thumb absolute detour also handles halfword misalignment
GPWNAPI uintptr_t thumb_detour(uintptr_t addr, uintptr_t branchaddr, size_t len);
#endif

#ifdef __cplusplus
}
#endif
