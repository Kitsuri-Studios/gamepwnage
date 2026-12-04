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
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
	size_t orig_size;
	size_t reloc_size;
} gpwn_reloc_result;

#if defined(__arm__)

GPWNAPI bool gpwn_reloc_arm(uintptr_t src_vmaddr, const void *src, size_t want_len,
	int is_thumb, uint8_t *out, size_t out_cap, gpwn_reloc_result *res);

GPWNAPI bool gpwn_reloc_arm_emit_jumpback(uint8_t *out, size_t out_cap,
	size_t *inout_len, uintptr_t continue_addr, int is_thumb);

GPWNAPI size_t gpwn_thumb_steal_len(const void *src, size_t min_len, size_t max_len);
#endif

#if defined(__aarch64__)
GPWNAPI bool gpwn_reloc_aarch64(uintptr_t src_vmaddr, const void *src, size_t want_len,
	uint8_t *out, size_t out_cap, gpwn_reloc_result *res);

GPWNAPI bool gpwn_reloc_aarch64_emit_jumpback(uint8_t *out, size_t out_cap,
	size_t *inout_len, uintptr_t continue_addr);
#endif

#if defined(__x86_64__) || defined(__amd64__) || defined(__i386__) || defined(__x86__)

typedef struct {
	size_t len;
	int modrm_off;
	int disp_off;
	int disp_size;
	int rip_rel;
	int imm_off;
	int imm_size;
	int opcode;
	int two_byte;
} gpwn_x86d;

GPWNAPI size_t gpwn_x86_decode(const uint8_t *code, size_t max_len,
	int is_64bit, gpwn_x86d *d);

static inline size_t gpwn_x86_insn_len(const uint8_t *code, size_t max_len,
	int is_64bit)
{
	return gpwn_x86_decode(code, max_len, is_64bit, 0);
}

GPWNAPI bool gpwn_x86_reloc(void *out, uintptr_t dst_addr,
	const void *src, uintptr_t src_addr, size_t len, int is_64bit);

GPWNAPI size_t gpwn_x86_emit_abs_jump(void *out, uintptr_t dst);

#endif

#ifdef __cplusplus
}
#endif
