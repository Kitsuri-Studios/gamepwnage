/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#pragma once

#include <stddef.h>
#include <stdint.h>

enum { X86_ABS_JUMP_MAX = 14 };

/* The trampoline that runs the len stolen bytes at src_addr and resumes behind
 * them. dst_addr is where out will execute. Returns its size, 0 on failure. */
size_t x86_build_original(uint8_t *out, size_t cap, uintptr_t dst_addr,
	const uint8_t *src, uintptr_t src_addr, size_t len);
