/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#include "platform.h"

#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <limits.h>

#include "hook86.h"
#include "insn_layout.h"
#include "original_x86.h"
#include "reloc.h"
#include "mem.h"

static int x86_is_get_pc_thunk(const uint8_t *p, int *out_reg)
{
	// mov reg [esp]; ret  aka get_pc_thunk
	if (p[0] != 0x8B || p[2] != 0x24 || p[3] != 0xC3)
		return 0;
	if ((p[1] & 0xC7) != 0x04)
		return 0;
	if (out_reg)
		*out_reg = (p[1] >> 3) & 7;
	return 1;
}

static int x86_is_pop_reg(uint8_t b, int *out_reg)
{
	if (b < 0x58 || b > 0x5F)
		return 0;
	if (out_reg)
		*out_reg = b - 0x58;
	return 1;
}

GPWNAPI size_t x86d_decode(const uint8_t *code, size_t max_len,
	int is_64bit, gpwn_x86d *d)
{
	gpwn_x86d tmp;
	x86_layout insn;

	if (!d)
		d = &tmp;
	*d = (gpwn_x86d){ .modrm_off = -1, .disp_off = -1, .imm_off = -1 };
	if (!code || !x86_read_layout(code, max_len, is_64bit != 0, &insn))
		return 0;

	d->len = insn.len;
	d->opcode = insn.opcode;
	d->two_byte = insn.map != X86_MAP_PRIMARY;
	d->rip_rel = insn.is_rip_rel;
	if (insn.has_modrm)
		d->modrm_off = (int)insn.modrm_off;
	if (insn.disp_size) {
		d->disp_off = (int)insn.disp_off;
		d->disp_size = (int)insn.disp_size;
	}
	if (insn.imm_size) {
		d->imm_off = (int)insn.imm_off;
		d->imm_size = (int)insn.imm_size;
	}
	return insn.len;
}

static int x86_try_gotpc_call(uint8_t *o, const uint8_t *s, size_t off,
	size_t len, uintptr_t src_addr, const gpwn_x86d *d, int is_64bit)
{
	// rewrite get_pc_thunk / call+pop into mov reg, orig_next so GOT add stays valid
	if (is_64bit || d->two_byte || d->opcode != 0xE8 || d->imm_size != 4)
		return 0;

	int32_t rel;
	memcpy(&rel, s + off + d->imm_off, 4);
	uintptr_t insn_end = src_addr + off + d->len;
	uintptr_t target = insn_end + (int64_t)rel;
	int reg = -1;
	int hit = 0;

	if (rel == 0 && off + d->len < len &&
		x86_is_pop_reg(s[off + d->len], &reg)) {
		hit = 1;
	} else if (target >= src_addr && target < src_addr + len) {
		size_t toff = (size_t)(target - src_addr);
		if (x86_is_pop_reg(s[toff], &reg))
			hit = 1;
	} else {
		uint8_t th[4];
		if (read_mem(th, (void *)target, 4) && x86_is_get_pc_thunk(th, &reg))
			hit = 1;
	}

	if (!hit || reg < 0)
		return 0;

	uint32_t imm = (uint32_t)insn_end;
	o[off] = (uint8_t)(0xB8 + reg);
	memcpy(o + off + 1, &imm, 4);

	// knock out the matching pop if it sat in the steal window
	if (off + d->len < len && x86_is_pop_reg(s[off + d->len], &reg))
		o[off + d->len] = 0x90;
	else if (target >= src_addr && target < src_addr + len) {
		size_t toff = (size_t)(target - src_addr);
		if (toff < len && x86_is_pop_reg(s[toff], &reg))
			o[toff] = 0x90;
	}
	return 1;
}

typedef struct {
	uint8_t *out;
	uintptr_t dst_addr;
	uintptr_t src_addr;
	size_t len;
	int is_64bit;
	size_t stub_at; // offset in out where the next jump stub goes
	size_t stub_end; // equal to stub_at when stubs are not allowed
} x86_copy;

static int fits_signed(int64_t v, size_t bytes)
{
	int64_t limit = (int64_t)1 << (bytes * 8 - 1);
	return v >= -limit && v < limit;
}

static int is_rel_branch(const gpwn_x86d *d)
{
	if (d->two_byte)
		return d->opcode >= 0x80 && d->opcode <= 0x8F && d->imm_size >= 2;
	return d->opcode == 0xE8 || d->opcode == 0xE9 || d->opcode == 0xEB
		|| (d->opcode >= 0x70 && d->opcode <= 0x7F)
		|| (d->opcode >= 0xE0 && d->opcode <= 0xE3);
}

static int64_t branch_distance(const x86_copy *copy, size_t insn_end,
	uintptr_t target)
{
	intptr_t rel = (intptr_t)(target - (copy->dst_addr + insn_end));
	return copy->is_64bit ? rel : (int32_t)rel;
}

/* point a branch at its old target, through a jump stub when that is too far */
static bool retarget_branch(x86_copy *copy, const gpwn_x86d *d, size_t off)
{
	size_t size = (size_t)d->imm_size;
	uint8_t *field = copy->out + off + d->imm_off;
	size_t insn_end = off + d->len;
	int32_t rel = 0;
	memcpy(&rel, field, size);
	if (size < sizeof(rel)) {
		int unused = 32 - (int)size * 8;
		rel = (int32_t)((uint32_t)rel << unused) >> unused;
	}
	uintptr_t target = copy->src_addr + insn_end + (uintptr_t)(intptr_t)rel;

	// branches that land inside stolen range follow the copy
	if (target - copy->src_addr < copy->len)
		target = copy->dst_addr + (target - copy->src_addr);
	int64_t moved = branch_distance(copy, insn_end, target);
	if (!fits_signed(moved, size)) {
		moved = (int64_t)copy->stub_at - (int64_t)insn_end;
		if (copy->stub_end - copy->stub_at < X86_ABS_JUMP_MAX
			|| !fits_signed(moved, size))
			return false;
		copy->stub_at += x86_emit_abs_jump(copy->out + copy->stub_at,
			target);
	}
	memcpy(field, &moved, size);
	return true;
}

static bool copy_stolen(x86_copy *copy, const uint8_t *src)
{
	size_t len = copy->len;

	memcpy(copy->out, src, len);
	for (size_t off = 0; off < len;) {
		gpwn_x86d d;
		size_t insn_len = x86d_decode(src + off, len - off, copy->is_64bit,
			&d);
		if (!insn_len)
			return false;

		if (x86_try_gotpc_call(copy->out, src, off, len, copy->src_addr, &d,
				copy->is_64bit)) {
			off += insn_len;
			continue;
		}
		if (d.rip_rel) {
			int32_t disp;
			memcpy(&disp, src + off + d.disp_off, sizeof(disp));
			int64_t moved = (int64_t)disp + (int64_t)copy->src_addr
				- (int64_t)copy->dst_addr;
			if (!fits_signed(moved, sizeof(disp)))
				return false;
			disp = (int32_t)moved;
			memcpy(copy->out + off + d.disp_off, &disp, sizeof(disp));
		}
		if (is_rel_branch(&d) && !retarget_branch(copy, &d, off))
			return false;
		off += insn_len;
	}
	return true;
}

GPWNAPI bool x86_reloc(void *out, uintptr_t dst_addr,
	const void *src, uintptr_t src_addr, size_t len, int is_64bit)
{
	if (!out || !src || !len)
		return false;
	x86_copy copy = {
		.out = out,
		.dst_addr = dst_addr,
		.src_addr = src_addr,
		.len = len,
		.is_64bit = is_64bit,
	};
	return copy_stolen(&copy, src);
}

size_t x86_build_original(uint8_t *out, size_t cap, uintptr_t dst_addr,
	const uint8_t *src, uintptr_t src_addr, size_t len)
{
	if (cap < len + X86_ABS_JUMP_MAX)
		return 0;
	x86_copy copy = {
		.out = out,
		.dst_addr = dst_addr,
		.src_addr = src_addr,
		.len = len,
		.is_64bit = sizeof(void *) == 8,
		.stub_end = cap,
	};
	copy.stub_at = len + x86_emit_abs_jump(out + len, src_addr + len);
	return copy_stolen(&copy, src) ? copy.stub_at : 0;
}

GPWNAPI size_t x86_emit_abs_jump(void *out, uintptr_t dst)
{
	if (!out)
		return 0;
	uint8_t *p = (uint8_t *)out;
#if defined(__x86_64__) || defined(__amd64__)
	// FF 25 00 00 00 00 + abs64 pointer
	p[0] = 0xFF;
	p[1] = 0x25;
	p[2] = 0x00;
	p[3] = 0x00;
	p[4] = 0x00;
	p[5] = 0x00;
	uint64_t a = (uint64_t)dst;
	memcpy(p + 6, &a, 8);
	return 14;
#else
	// push imm32; ret
	uint32_t a = (uint32_t)dst;
	p[0] = 0x68;
	memcpy(p + 1, &a, 4);
	p[5] = 0xC3;
	return 6;
#endif
}
