/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#pragma once

#include "platform.h"

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// Copy bytes while temporarily adjusting page protection when needed.
GPWNAPI bool write_mem(void *dest, void *src, size_t len);
// Write only when the destination still matches the expected bytes.
GPWNAPI bool write_mem_expect(void *dest, void *src, size_t len, const void *expect);
GPWNAPI bool read_mem(void *dest, void *src, size_t len);
GPWNAPI void clear_cache(void *start, void *end);

// Walk a pointer chain by applying each offset in order.
GPWNAPI uintptr_t get_addr(uintptr_t Baseaddr, uintptr_t offsets[], int TotalOffset);
// Map anonymous memory as close to the hint as the kernel allows.
GPWNAPI void *mmap_near(void *hint, size_t size, int prot);

#ifdef __cplusplus
}
#endif
