#include <string.h>
#include <stdint.h>
#include <sys/mman.h>
#include <unistd.h>

#include "arch/arm_decode.h"
#include "reloc.h"
#include "tester/suite.h"

#if defined(__arm__)

static uint32_t word_at(const uint8_t *out, size_t off)
{
	uint32_t w;

	memcpy(&w, out + off, 4);
	return w;
}

static int test_a32_bl_shell(void)
{
	uint32_t code = 0xeb000000u;
	uint8_t out[64];
	gpwn_reloc_result res;
	uint32_t ldr;
	uint32_t lit;

	memset(out, 0, sizeof(out));
	memset(&res, 0, sizeof(res));
	TEST_REQUIRE(reloc_arm(0x1000, &code, 4, 0, out, sizeof(out), &res),
		"a32 bl reloc failed");
	TEST_REQUIRE(res.orig_size == 4 && res.reloc_size == 16, "a32 bl sizes");
	ldr = word_at(out, 0);
	TEST_REQUIRE((ldr & 0xffff0000u) == 0xe59f0000u, "a32 bl first word is not LDR");
	TEST_REQUIRE((ldr & 0xfffu) == 4, "a32 bl literal offset");
	lit = word_at(out, 12);
	TEST_REQUIRE(lit == 0x1008u, "a32 bl literal must be the branch target");
	TEST_REQUIRE(word_at(out, 4) == 0xe12fff3cu, "a32 bl second word is not BLX");
	TEST_REQUIRE(word_at(out, 8) == 0xea000000u, "a32 bl skip is not B");
	TEST_REQUIRE(word_at(out, 8) != 0x1008u, "a32 bl skip shadowed the literal");
	return 0;
}

static int test_a32_cond_branch_shell(void)
{
	uint32_t code = 0x0a000001u;
	uint8_t out[64];
	gpwn_reloc_result res;
	uint32_t br;
	int32_t imm;
	size_t target;

	memset(out, 0, sizeof(out));
	memset(&res, 0, sizeof(res));
	TEST_REQUIRE(reloc_arm(0x1000, &code, 4, 0, out, sizeof(out), &res),
		"a32 cond branch reloc failed");
	TEST_REQUIRE(res.reloc_size == 24, "a32 cond branch size");
	br = word_at(out, 0);
	TEST_REQUIRE((br >> 28) == 0u, "a32 cond branch lost EQ");
	imm = (int32_t)(br & 0x00ffffffu);
	if (imm & 0x00800000)
		imm |= ~0x00ffffff;
	target = (size_t)(imm * 4 + 8);
	TEST_REQUIRE(target == 8, "a32 cond taken path must land at the LDR");
	TEST_REQUIRE((word_at(out, target) & 0xffff0000u) == 0xe59f0000u,
		"a32 cond taken path did not enter the literal load");
	TEST_REQUIRE((word_at(out, target) & 0xfffu) == 4, "a32 cond literal offset");
	TEST_REQUIRE(word_at(out, 20) == 0x100cu, "a32 cond literal target");
	TEST_REQUIRE((word_at(out, 4) & 0x0e000000u) == 0x0a000000u,
		"a32 cond fallthrough is not B");
	TEST_REQUIRE(word_at(out, 12) == 0xe12fff1cu, "a32 cond third word is not BX");
	return 0;
}

static int test_a32_cond_bl_shell(void)
{
	uint32_t code = 0x0b000001u;
	uint8_t out[64];
	gpwn_reloc_result res;

	memset(out, 0, sizeof(out));
	memset(&res, 0, sizeof(res));
	TEST_REQUIRE(reloc_arm(0x1000, &code, 4, 0, out, sizeof(out), &res),
		"a32 cond bl reloc failed");
	TEST_REQUIRE((word_at(out, 0) >> 28) == 0u, "a32 cond bl predicate");
	TEST_REQUIRE(word_at(out, 12) == 0xe12fff3cu, "a32 cond bl is not BLX");
	TEST_REQUIRE(word_at(out, 16) == 0xea000000u, "a32 cond bl return skip");
	TEST_REQUIRE(word_at(out, 20) == 0x100cu, "a32 cond bl literal");
	return 0;
}

static int test_a32_blx_immediate(void)
{
	uint32_t code = 0xfa000000u;
	uint32_t hcode = 0xfb000000u;
	uint8_t out[64];
	gpwn_reloc_result res;

	memset(out, 0, sizeof(out));
	memset(&res, 0, sizeof(res));
	TEST_REQUIRE(reloc_arm(0x1000, &code, 4, 0, out, sizeof(out), &res),
		"a32 blx reloc failed");
	TEST_REQUIRE(res.reloc_size == 16, "a32 blx size");
	TEST_REQUIRE(word_at(out, 0) == 0xe59fc004u, "a32 blx shell ldr");
	TEST_REQUIRE(word_at(out, 12) == 0x1009u, "a32 blx lost the thumb bit");
	memset(out, 0, sizeof(out));
	memset(&res, 0, sizeof(res));
	TEST_REQUIRE(reloc_arm(0x1000, &hcode, 4, 0, out, sizeof(out), &res),
		"a32 blx h reloc failed");
	TEST_REQUIRE(word_at(out, 12) == 0x100bu, "a32 blx h bit not preserved");
	return 0;
}

static int test_a32_blx_predicate(void)
{
	TEST_REQUIRE(a32_is_blx_imm(0xfa000000u), "a32 blx predicate");
	TEST_REQUIRE(!a32_is_b_bl(0xfa000000u), "blx must not match the b/bl mask");
	TEST_REQUIRE(!a32_is_bl(0xfb000000u), "blx must not match bl");
	TEST_REQUIRE(a32_is_b_bl(0xea000000u) && !a32_is_bl(0xea000000u), "a32 b");
	TEST_REQUIRE(a32_is_bl(0xeb000000u), "a32 bl");
	return 0;
}

static int test_thumb_it_steal_len(void)
{
	uint16_t code[6] = {
		0xbf00, 0xbf00, 0xbf00, 0xbf00, 0xbf00, 0xbf00
	};
	size_t max_len = sizeof(code);

	code[0] = 0xbf08;
	TEST_REQUIRE(thumb_steal_len(code, 2, max_len) == 4, "it mask 8 length");
	code[0] = 0xbf04;
	TEST_REQUIRE(thumb_steal_len(code, 2, max_len) == 6, "it mask 4 length");
	code[0] = 0xbf02;
	TEST_REQUIRE(thumb_steal_len(code, 2, max_len) == 8, "it mask 2 length");
	code[0] = 0xbf01;
	TEST_REQUIRE(thumb_steal_len(code, 2, max_len) == 10, "it mask 1 length");
	code[0] = 0xbf0c;
	TEST_REQUIRE(thumb_steal_len(code, 2, max_len) == 6, "it mask c length");
	code[0] = 0xbf06;
	TEST_REQUIRE(thumb_steal_len(code, 2, max_len) == 8, "it mask 6 length");
	code[0] = 0xbf00;
	TEST_REQUIRE(thumb_steal_len(code, 2, max_len) == 2, "plain nop length");
	return 0;
}

static int test_thumb_it_reloc(void)
{
	uint16_t code[2] = {0xbf08, 0x4600};
	uint8_t out[64];
	gpwn_reloc_result res;
	uint16_t w0, w1;

	memset(out, 0, sizeof(out));
	memset(&res, 0, sizeof(res));
	TEST_REQUIRE(reloc_arm(0x1000, code, 4, 1, out, sizeof(out), &res),
		"thumb it reloc failed");
	TEST_REQUIRE(res.orig_size == 4 && res.reloc_size == 4, "thumb it sizes");
	memcpy(&w0, out, 2);
	memcpy(&w1, out + 2, 2);
	TEST_REQUIRE(w0 == 0xbf08 && w1 == 0x4600, "thumb it words");
	return 0;
}

static int test_thumb_tbb_tbh(void)
{
	uint16_t tbb[2] = {0xe8df, 0xf000};
	uint16_t tbh[2] = {0xe8df, 0xf010};
	uint8_t out[128];
	gpwn_reloc_result res;
	uint16_t hw[64];
	size_t n;
	size_t i;
	int tbb_byte = 0;
	int tbh_half = 0;

	memset(out, 0, sizeof(out));
	memset(&res, 0, sizeof(res));
	TEST_REQUIRE(reloc_arm(0x1000, tbb, 4, 1, out, sizeof(out), &res),
		"thumb tbb reloc failed");
	n = res.reloc_size / 2;
	memcpy(hw, out, n * 2);
	for (i = 0; i + 1 < n; i++) {
		if (hw[i] == 0xf811 && hw[i + 1] == 0x2000)
			tbb_byte = 1;
		if (hw[i] == 0xf831)
			tbh_half = 1;
	}
	TEST_REQUIRE(tbb_byte, "tbb index must not be scaled in the table address");
	TEST_REQUIRE(!tbh_half, "tbb emitted a halfword load");
	TEST_REQUIRE(hw[n - 1] == 0x4760, "tbb bx ip");
	memset(out, 0, sizeof(out));
	memset(&res, 0, sizeof(res));
	TEST_REQUIRE(reloc_arm(0x1000, tbh, 4, 1, out, sizeof(out), &res),
		"thumb tbh reloc failed");
	n = res.reloc_size / 2;
	memcpy(hw, out, n * 2);
	for (i = 0; i + 1 < n; i++) {
		if (hw[i] == 0xf831 && hw[i + 1] == 0x2010)
			tbh_half = 1;
	}
	TEST_REQUIRE(tbh_half, "tbh index must be scaled by two");
	return 0;
}

/* every sequence must return the same value from its original and new address */
static int test_a32_pc_operands_run(void)
{
	static const struct {
		const char *name;
		uint32_t words[3];
		size_t n;
	} cases[] = {
		{ "add r0, pc, r0", {0xe08f0000}, 1 },
		{ "add r0, r0, pc", {0xe080000f}, 1 },
		{ "add r0, pc, #16", {0xe28f0010}, 1 },
		{ "sub r0, pc, #16", {0xe24f0010}, 1 },
		{ "mov r0, pc", {0xe1a0000f}, 1 },
		{ "ldr r0, [pc, r0]", {0xe79f0000}, 1 },
		{ "ldr r0, [pc, #4]", {0xe59f0004}, 1 },
		{ "ldrb r0, [pc, #5]", {0xe5df0005}, 1 },
		{ "ldrh r0, [pc, #6]", {0xe1df00b6}, 1 },
		{ "cmp r0, #0; addne r0, pc, #8", {0xe3500000, 0x128f0008}, 2 },
		{ "cmp r0, #0; ldrne r0, [pc, #4]", {0xe3500000, 0x159f0004}, 2 },
		{ "cmp r0, #0; ldreq r0, [pc, r0]", {0xe3500000, 0x079f0000}, 2 },
		{ "add ip, pc, ip", {0xe1a0c000, 0xe08fc00c, 0xe1a0000c}, 3 },
		{ "ldr ip, [pc, ip]", {0xe1a0c000, 0xe79fc00c, 0xe1a0000c}, 3 },
		{ "vldr s0, [pc, #4]; vmov r0, s0", {0xed9f0a01, 0xee100a10}, 2 },
		{ "movw r0, #0xf00f; movt r0, #0xf00f",
			{0xe30f000f, 0xe34f000f}, 2 },
	};
	const uint32_t bx_lr = 0xe12fff1eu;
	size_t ps = (size_t)sysconf(_SC_PAGESIZE);
	uint8_t *src = mmap(0, ps * 2, PROT_READ | PROT_WRITE | PROT_EXEC,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uint8_t *dst = src + ps;

	TEST_REQUIRE(src != MAP_FAILED, "a32 run mmap");
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		size_t len = cases[i].n * 4;
		gpwn_reloc_result res;

		for (size_t at = 0; at < 64; at++)
			src[at] = (uint8_t)(at * 7 + 1);
		memcpy(src, cases[i].words, len);
		memcpy(src + len, &bx_lr, 4);
		TEST_REQUIRE(reloc_arm((uintptr_t)src, src, len, 0, dst, ps, &res),
			cases[i].name);
		memcpy(dst + res.reloc_size, &bx_lr, 4);
		__builtin___clear_cache((char *)src, (char *)src + ps * 2);
		for (int arg = 0; arg <= 16; arg += 4)
			TEST_REQUIRE(((int (*)(int))src)(arg) == ((int (*)(int))dst)(arg),
				cases[i].name);
	}
	munmap(src, ps * 2);
	return 0;
}

static int test_a32_pc_operand_refused(void)
{
	const uint32_t ldr_pc_pc_ip = 0xe79ff10cu;
	uint8_t out[64];
	gpwn_reloc_result res;

	TEST_REQUIRE(!reloc_arm(0x1000, &ldr_pc_pc_ip, 4, 0, out, sizeof(out), &res),
		"a jump leaves no room to restore the spilled register");
	return 0;
}

TEST_MAIN("reloc-arm-extra",
	TEST_CASE(test_a32_pc_operands_run),
	TEST_CASE(test_a32_pc_operand_refused),
	TEST_CASE(test_a32_bl_shell),
	TEST_CASE(test_a32_cond_branch_shell),
	TEST_CASE(test_a32_cond_bl_shell),
	TEST_CASE(test_a32_blx_immediate),
	TEST_CASE(test_a32_blx_predicate),
	TEST_CASE(test_thumb_it_steal_len),
	TEST_CASE(test_thumb_it_reloc),
	TEST_CASE(test_thumb_tbb_tbh))

#else

static int test_arm_only(void)
{
	return 0;
}

TEST_MAIN("reloc-arm-extra", TEST_CASE(test_arm_only))

#endif
