#include <stdint.h>
#include <string.h>

#include "arch/decode.h"
#include "arch/aarch64_decode.h"
#include "arch/aarch64_prologue.h"
#include "arch/arm_decode.h"
#include "arch/x86_decode.h"
#include "arch/x86_prologue.h"
#include "tester/suite.h"

static int test_isa_host(void)
{
	gpwn_isa isa = isa_host();

	TEST_REQUIRE(isa != GPWN_ISA_HOST, "isa host unset");
	return 0;
}

static int test_a64_bl_adr(void)
{
	uintptr_t pc = 0x1000;
	uint32_t bl = 0x94000000u | 4u; /* +16 */
	uint32_t b = 0x14000000u | 8u;  /* +32 */
	uint32_t adr;

	TEST_REQUIRE(a64_is_bl(bl) && !a64_is_b(bl), "a64 bl class");
	TEST_REQUIRE(a64_b_bl_target(bl, pc) == pc + 16, "a64 bl tgt");
	TEST_REQUIRE(a64_is_b(b) && !a64_is_bl(b), "a64 b class");
	TEST_REQUIRE(a64_b_bl_target(b, pc) == pc + 32, "a64 b tgt");

	/* adr x0, pc+8  immlo=0 immhi=2 */
	adr = 0x10000000u | (2u << 5);
	TEST_REQUIRE(a64_is_adr(adr), "a64 adr class");
	TEST_REQUIRE(a64_adr_target(adr, pc) == pc + 8, "a64 adr tgt");
	TEST_REQUIRE(a64_rd(adr) == 0, "a64 adr rd");
	return 0;
}

static int test_a64_prologue(void)
{
	uint32_t pac = 0xD503233Fu; /* paciasp */
	uint32_t stp = 0xA9BF7BFDu; /* stp x29,x30,[sp,#-16]! */
	uint32_t junk = 0xD503201Fu; /* nop */

	TEST_REQUIRE(a64_is_prol(pac)
		&& a64_prol_kind(&pac, 1) == GPWN_A64_PROL_PAC, "a64 pac prol");
	TEST_REQUIRE(a64_is_prol(stp)
		&& a64_prol_kind(&stp, 1) == GPWN_A64_PROL_STP_FP_LR,
		"a64 stp prol");
	TEST_REQUIRE(!a64_is_prol(junk)
		&& a64_prol_kind(&junk, 1) == GPWN_A64_PROL_NONE, "a64 nop prol");
	return 0;
}

static int test_a32_bl(void)
{
	uintptr_t pc = 0x2000;
	/* bl pc+8 : imm24 = 0 (a32 pc+8 already baked in decode?) */
	uint32_t bl = 0xEB000000u;
	uintptr_t tgt;

	TEST_REQUIRE(a32_is_bl(bl), "a32 bl class");
	tgt = a32_b_bl_target(bl, pc);
	TEST_REQUIRE(tgt == pc + 8, "a32 bl tgt");
	return 0;
}

static int test_x86_call(void)
{
	uint8_t call64[] = { 0xE8, 0x10, 0x00, 0x00, 0x00 };
	uint8_t jmp32[] = { 0xE9, 0x20, 0x00, 0x00, 0x00 };
	gpwn_x86_insn insn;
	uintptr_t pc = 0x4000;

	TEST_REQUIRE(x86_decode(call64, sizeof(call64), 1, &insn)
		&& insn.is_call && insn.has_rel32 && insn.len == 5, "x64 call");
	TEST_REQUIRE(x86_rel_target(pc, insn.len, insn.rel32) == pc + 5 + 0x10,
		"x64 call tgt");
	TEST_REQUIRE(x86_decode(jmp32, sizeof(jmp32), 0, &insn)
		&& insn.is_jmp && insn.has_rel32, "x86 jmp");
	TEST_REQUIRE(x86_rel_target(pc, insn.len, insn.rel32) == pc + 5 + 0x20,
		"x86 jmp tgt");
	return 0;
}

static int test_x86_vex(void)
{
	uint8_t vaddps[] = { 0xc5, 0xf4, 0x58, 0xc2 };
	uint8_t vzero[] = { 0xc5, 0xf8, 0x77 };
	uint8_t evex[] = { 0x62, 0xf1, 0x7c, 0x48, 0x58, 0xc2 };
	gpwn_x86_insn insn;

	memset(&insn, 0, sizeof(insn));
	TEST_REQUIRE(x86_decode(vaddps, sizeof(vaddps), 1, &insn)
		&& insn.len == 4, "vex vaddps length");
	memset(&insn, 0, sizeof(insn));
	TEST_REQUIRE(x86_decode(vzero, sizeof(vzero), 1, &insn)
		&& insn.len == 3, "vex vzeroupper length");
	memset(&insn, 0, sizeof(insn));
	TEST_REQUIRE(x86_decode(evex, sizeof(evex), 1, &insn)
		&& insn.len == 6, "evex vaddps length");
	return 0;
}

static int test_x86_prologue(void)
{
	uint8_t push_rbp[] = { 0x55, 0x48, 0x89, 0xE5 }; /* push rbp; mov rbp,rsp */
	uint8_t endbr64[] = { 0xF3, 0x0F, 0x1E, 0xFA };
	uint8_t junk[] = { 0x90, 0x90 };

	TEST_REQUIRE(x86_prol_kind(push_rbp, sizeof(push_rbp), 1)
		!= GPWN_X86_PROL_NONE, "x64 frame prol");
	TEST_REQUIRE(x86_prol_kind(endbr64, sizeof(endbr64), 1)
		!= GPWN_X86_PROL_NONE, "x64 endbr prol");
	TEST_REQUIRE(x86_prol_kind(junk, sizeof(junk), 1)
		== GPWN_X86_PROL_NONE, "x64 nop prol");
	return 0;
}

static int test_a64_imm_load(void)
{
	uint32_t movz;
	uint32_t enc;
	gpwn_imm_load il;
	gpwn_imm_load via;

	TEST_REQUIRE(a64_enc_mov_imm(&movz, 1, 50, 0) == 4, "a64 enc movz w");
	TEST_REQUIRE(movz == 0x52800641u, "a64 movz w1#50 word");
	TEST_REQUIRE(a64_imm_load(movz, 0, &il)
		&& !il.partial && il.rd == 1 && il.imm == 50, "a64 movz decode");
	TEST_REQUIRE(insn_imm_load(&movz, 4, GPWN_ISA_AARCH64, &via)
		&& via.imm == 50 && via.rd == 1, "a64 insn_imm_load");
	TEST_REQUIRE(enc_mov_imm(&enc, 4, GPWN_ISA_AARCH64, 1, 50) == 4
		&& enc == movz, "a64 enc_mov_imm");
	return 0;
}

static int test_a32_imm_load(void)
{
	uint32_t mov;
	gpwn_imm_load il;

	TEST_REQUIRE(a32_enc_mov_imm(&mov, 1, 50) == 4, "a32 enc mov");
	TEST_REQUIRE(a32_imm_load(mov, 0, &il)
		&& il.rd == 1 && il.imm == 50, "a32 mov decode");
	return 0;
}

static int test_thumb_mov_w(void)
{
	static const uint16_t mov_w_r8_50[2] = {0xf04f, 0x0832};
	static const uint16_t movs_w_r3_7[2] = {0xf05f, 0x0307};
	static const uint16_t orr_w_r8_r1_50[2] = {0xf041, 0x0832};
	gpwn_imm_load il;

	TEST_REQUIRE(thumb_imm_load(mov_w_r8_50, 4, 0, &il)
		&& il.rd == 8 && il.imm == 50 && il.len == 4, "mov.w decode");
	TEST_REQUIRE(thumb_imm_load(movs_w_r3_7, 4, 0, &il)
		&& il.rd == 3 && il.imm == 7, "movs.w decode");
	TEST_REQUIRE(!thumb_imm_load(orr_w_r8_r1_50, 4, 0, &il),
		"orr.w is not a load");
	return 0;
}

static int test_x86_imm_load(void)
{
	uint8_t buf[16];
	size_t n;
	gpwn_imm_load il;

	n = x86_enc_mov_imm(buf, sizeof(buf), 1, 1, 50);
	TEST_REQUIRE(n >= 5, "x64 enc mov");
	TEST_REQUIRE(x86_imm_load(buf, n, 1, &il)
		&& il.rd == 1 && il.imm == 50, "x64 mov decode");
	return 0;
}

TEST_MAIN("decode",
	TEST_CASE(test_isa_host),
	TEST_CASE(test_a64_bl_adr),
	TEST_CASE(test_a64_prologue),
	TEST_CASE(test_a32_bl),
	TEST_CASE(test_x86_call),
	TEST_CASE(test_x86_vex),
	TEST_CASE(test_x86_prologue),
	TEST_CASE(test_a64_imm_load),
	TEST_CASE(test_a32_imm_load),
	TEST_CASE(test_thumb_mov_w),
	TEST_CASE(test_x86_imm_load))
