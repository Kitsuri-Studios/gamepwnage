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
#include "reloc.h"
#include "mem.h"

static int x86_is_get_pc_thunk(const uint8_t *p, int *out_reg)
{
	// mov reg, [esp]; ret  — classic __x86.get_pc_thunk.*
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

GPWNAPI size_t gpwn_x86_decode(const uint8_t *code, size_t max_len,
	int is_64bit, gpwn_x86d *d)
{
	// decode one insn enough to know length and relocatable fields
	gpwn_x86d tmp;
	if (!d)
		d = &tmp;
	d->len = 0;
	d->modrm_off = -1;
	d->disp_off = -1;
	d->disp_size = 0;
	d->rip_rel = 0;
	d->imm_off = -1;
	d->imm_size = 0;
	d->opcode = 0;
	d->two_byte = 0;
	if (!code || max_len == 0)
		return 0;

	size_t offset = 0;
	uint8_t byte;
	int has_66 = 0, has_67 = 0;
	int rex_w = 0;

	// consume prefixes before the real opcode byte
	while (offset < max_len) {
		byte = code[offset];

		if (is_64bit && (byte >= 0x40 && byte <= 0x4F)) {
			rex_w = (byte & 0x08) != 0;
			offset++;
			continue;
		}

		if (byte == 0xF0 || byte == 0xF2 || byte == 0xF3 ||
			byte == 0x2E || byte == 0x36 || byte == 0x3E ||
			byte == 0x26 || byte == 0x64 || byte == 0x65) {
			offset++;
			continue;
		}

		if (byte == 0x66) { has_66 = 1; offset++; continue; }
		if (byte == 0x67) { has_67 = 1; offset++; continue; }

		break;
	}

	if (offset >= max_len)
		return 0;

	byte = code[offset++];
	uint8_t opcode = byte;

	// detect 0F / 0F 38 / 0F 3A multi byte opcode escapes
	int two_byte = 0;
	int three_byte = 0;
	if (byte == 0x0F) {
		if (offset >= max_len)
			return 0;
		two_byte = 1;
		byte = code[offset++];
		opcode = byte;

		if (byte == 0x38 || byte == 0x3A) {
			if (offset >= max_len)
				return 0;
			three_byte = 1;
			byte = code[offset++];
			opcode = byte;
		}
	}
	d->opcode = opcode;
	d->two_byte = two_byte;

	int has_modrm = 0;
	int imm_size = 0;
	int addr16 = (!is_64bit && has_67) || (is_64bit && has_67);

	if (three_byte) {
		has_modrm = 1;
		if (code[offset - 2] == 0x3A)
			imm_size = 1;
	} else if (two_byte) {
		if (opcode == 0x05 || opcode == 0x06 || opcode == 0x07 ||
			opcode == 0x08 || opcode == 0x09 || opcode == 0x0B ||
			opcode == 0x30 || opcode == 0x31 || opcode == 0x32 ||
			opcode == 0x33 || opcode == 0x34 || opcode == 0x35 ||
			opcode == 0x37 || opcode == 0xA0 || opcode == 0xA1 ||
			opcode == 0xA2 || opcode == 0xA8 || opcode == 0xA9 ||
			opcode == 0xAA || opcode == 0xC8 || opcode == 0xC9 ||
			opcode == 0xD7) {
			has_modrm = 0;
		} else {
			has_modrm = 1;
		}

		if ((opcode >= 0x80 && opcode <= 0x8F)) {
			imm_size = 4;
		} else if (opcode == 0xA4 || opcode == 0xAC || opcode == 0xBA ||
			opcode == 0x70 || opcode == 0x71 || opcode == 0x72 ||
			opcode == 0x73 || opcode == 0xA5 || opcode == 0xAD ||
			opcode == 0xC2 || opcode == 0xC4 || opcode == 0xC5 ||
			opcode == 0xC6) {
			imm_size = 1;
		}
	} else {
		if ((opcode >= 0x00 && opcode <= 0x03) || (opcode >= 0x08 && opcode <= 0x0B) ||
			(opcode >= 0x10 && opcode <= 0x13) || (opcode >= 0x18 && opcode <= 0x1B) ||
			(opcode >= 0x20 && opcode <= 0x23) || (opcode >= 0x28 && opcode <= 0x2B) ||
			(opcode >= 0x30 && opcode <= 0x33) || (opcode >= 0x38 && opcode <= 0x3B) ||
			(opcode >= 0x60 && opcode <= 0x63) || (opcode >= 0x80 && opcode <= 0x8F) ||
			(opcode >= 0xC0 && opcode <= 0xC1) || (opcode >= 0xC4 && opcode <= 0xC7) ||
			(opcode >= 0xD0 && opcode <= 0xD3) || (opcode >= 0xD8 && opcode <= 0xDF) ||
			(opcode >= 0xF6 && opcode <= 0xF7) ||
			(opcode >= 0xFE && opcode <= 0xFF) || opcode == 0x69 || opcode == 0x6B) {
			has_modrm = 1;
		}

		if (opcode >= 0xB0 && opcode <= 0xB7) {
			imm_size = 1;
		} else if (opcode >= 0xB8 && opcode <= 0xBF) {
			if (rex_w)
				imm_size = 8;
			else if (has_66)
				imm_size = 2;
			else
				imm_size = 4;
		} else if (opcode == 0xE8 || opcode == 0xE9) {
			imm_size = has_66 ? 2 : 4;
		} else if (opcode == 0xEB || (opcode >= 0x70 && opcode <= 0x7F) ||
			(opcode >= 0xE0 && opcode <= 0xE3)) {
			imm_size = 1;
		} else if (opcode == 0xC2 || opcode == 0xCA) {
			imm_size = 2;
		} else if (opcode == 0xC8) {
			imm_size = 3;
		} else if (opcode == 0x6A || opcode == 0xCD || opcode == 0xA8 ||
			opcode == 0xD4 || opcode == 0xD5 ||
			(opcode >= 0xE4 && opcode <= 0xE7)) {
			imm_size = 1;
		} else if (opcode == 0x68 || opcode == 0xA9 ||
			opcode == 0x05 || opcode == 0x0D || opcode == 0x15 ||
			opcode == 0x1D || opcode == 0x25 || opcode == 0x2D ||
			opcode == 0x35 || opcode == 0x3D) {
			imm_size = has_66 ? 2 : 4;
		} else if (opcode == 0x04 || opcode == 0x0C || opcode == 0x14 ||
			opcode == 0x1C || opcode == 0x24 || opcode == 0x2C ||
			opcode == 0x34 || opcode == 0x3C) {
			imm_size = 1;
		} else if (opcode == 0xA0 || opcode == 0xA1 || opcode == 0xA2 || opcode == 0xA3) {
			if (is_64bit && !has_67)
				imm_size = 8;
			else if (addr16)
				imm_size = 2;
			else
				imm_size = 4;
		} else if (opcode == 0x9A || opcode == 0xEA) {
			imm_size = has_66 ? 4 : 6;
		}

		if (has_modrm) {
			if (opcode == 0x80 || opcode == 0x82 || opcode == 0xC6) {
				imm_size = 1;
			} else if (opcode == 0x81 || opcode == 0xC7) {
				imm_size = has_66 ? 2 : 4;
			} else if (opcode == 0x83) {
				imm_size = 1;
			} else if (opcode == 0x69) {
				imm_size = has_66 ? 2 : 4;
			} else if (opcode == 0x6B) {
				imm_size = 1;
			} else if (opcode == 0xC0 || opcode == 0xC1) {
				imm_size = 1;
			}
		}
	}

	if (has_modrm) {
		if (offset >= max_len)
			return 0;
		d->modrm_off = (int)offset;
		uint8_t modrm = code[offset++];

		uint8_t mod = (modrm >> 6) & 0x3;
		uint8_t reg = (modrm >> 3) & 0x7;
		uint8_t rm = modrm & 0x7;

		// F6/F7 /0 /1 take an immediate, other groups do not
		if (!two_byte && !three_byte && (opcode == 0xF6 || opcode == 0xF7)) {
			if (reg == 0 || reg == 1)
				imm_size = (opcode == 0xF6) ? 1 : (has_66 ? 2 : 4);
			else
				imm_size = 0;
		}

		if (addr16 && !is_64bit) {
			// 16-bit addressing: no SIB, rm=6 + mod0 => disp16
			if (mod == 1) {
				d->disp_off = (int)offset;
				d->disp_size = 1;
				offset += 1;
			} else if (mod == 2 || (mod == 0 && rm == 6)) {
				d->disp_off = (int)offset;
				d->disp_size = 2;
				offset += 2;
			}
		} else if (mod != 3 && rm == 4) {
			if (offset >= max_len)
				return 0;
			uint8_t sib = code[offset++];
			uint8_t base = sib & 0x7;

			if (mod == 0 && base == 5) {
				d->disp_off = (int)offset;
				d->disp_size = 4;
				d->rip_rel = is_64bit ? 1 : 0;
				offset += 4;
			} else if (mod == 1) {
				d->disp_off = (int)offset;
				d->disp_size = 1;
				offset += 1;
			} else if (mod == 2) {
				d->disp_off = (int)offset;
				d->disp_size = 4;
				offset += 4;
			}
		} else {
			if (mod == 1) {
				d->disp_off = (int)offset;
				d->disp_size = 1;
				offset += 1;
			} else if (mod == 2) {
				d->disp_off = (int)offset;
				d->disp_size = 4;
				offset += 4;
			} else if (mod == 0 && rm == 5) {
				d->disp_off = (int)offset;
				d->disp_size = 4;
				d->rip_rel = is_64bit ? 1 : 0;
				offset += 4;
			}
		}
	}

	if (imm_size) {
		d->imm_off = (int)offset;
		d->imm_size = imm_size;
	}
	offset += imm_size;

	if (offset > max_len)
		return 0;

	d->len = offset;
	return offset;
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

GPWNAPI bool gpwn_x86_reloc(void *out, uintptr_t dst_addr,
	const void *src, uintptr_t src_addr, size_t len, int is_64bit)
{
	// copy stolen bytes and fix PC rel branches and RIP rel loads
	if (!out || !src || !len)
		return false;
	memcpy(out, src, len);
	uint8_t *o = (uint8_t *)out;
	const uint8_t *s = (const uint8_t *)src;
	size_t off = 0;

	while (off < len) {
		gpwn_x86d d;
		size_t l = gpwn_x86_decode(s + off, len - off, is_64bit, &d);
		if (!l)
			return false;

		if (x86_try_gotpc_call(o, s, off, len, src_addr, &d, is_64bit)) {
			off += l;
			continue;
		}

		// adjust RIP relative disp for the new trampoline address
		if (d.rip_rel && d.disp_size == 4) {
			int32_t disp;
			memcpy(&disp, o + off + d.disp_off, 4);
			int64_t delta = (int64_t)src_addr - (int64_t)dst_addr;
			disp = (int32_t)((int64_t)disp + delta);
			memcpy(o + off + d.disp_off, &disp, 4);
		}

		// retarget relative JMP/CALL/Jcc keep in-steal targets inside copy
		int rel = 0;
		size_t ibsz = 0;
		if (!d.two_byte && (d.opcode == 0xE8 || d.opcode == 0xE9)) {
			rel = 1;
			ibsz = (size_t)d.imm_size;
		} else if (d.two_byte && d.opcode >= 0x80 && d.opcode <= 0x8F) {
			rel = 1;
			ibsz = 4;
		} else if (!d.two_byte && (d.opcode == 0xEB || d.opcode == 0xE3 ||
			(d.opcode >= 0x70 && d.opcode <= 0x7F) ||
			(d.opcode >= 0xE0 && d.opcode <= 0xE2))) {
			rel = 1;
			ibsz = 1;
		}
		if (rel && d.imm_size == (int)ibsz && ibsz) {
			uintptr_t insn_end_src = src_addr + off + l;
			uintptr_t insn_end_dst = dst_addr + off + l;
			int64_t target;
			if (ibsz == 4) {
				int32_t r;
				memcpy(&r, s + off + d.imm_off, 4);
				target = (int64_t)insn_end_src + r;
			} else if (ibsz == 2) {
				int16_t r;
				memcpy(&r, s + off + d.imm_off, 2);
				target = (int64_t)insn_end_src + r;
			} else {
				int8_t r;
				memcpy(&r, s + off + d.imm_off, 1);
				target = (int64_t)insn_end_src + r;
			}

			// branches that land inside stolen range follow the copy
			if (target >= (int64_t)src_addr && target < (int64_t)(src_addr + len))
				target = (int64_t)dst_addr + (target - (int64_t)src_addr);
			int64_t nrel = target - (int64_t)insn_end_dst;
			if (ibsz == 4) {
				if (nrel < INT32_MIN || nrel > INT32_MAX)
					return false;
				int32_t r = (int32_t)nrel;
				memcpy(o + off + d.imm_off, &r, 4);
			} else if (ibsz == 2) {
				if (nrel < INT16_MIN || nrel > INT16_MAX)
					return false;
				int16_t r = (int16_t)nrel;
				memcpy(o + off + d.imm_off, &r, 2);
			} else {
				if (nrel < INT8_MIN || nrel > INT8_MAX)
					return false;
				int8_t r = (int8_t)nrel;
				memcpy(o + off + d.imm_off, &r, 1);
			}
		}
		off += l;
	}
	return true;
}

GPWNAPI size_t gpwn_x86_emit_abs_jump(void *out, uintptr_t dst)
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
