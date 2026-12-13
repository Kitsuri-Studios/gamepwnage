#include <string.h>
#include <stdint.h>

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

TEST_MAIN("reloc-arm-extra",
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
