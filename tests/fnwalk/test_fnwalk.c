#include <stdint.h>
#include <string.h>

#include "fnwalk.h"
#include "tester/suite.h"

static int test_is_prologue(void)
{
	uint32_t a64_stp = 0xA9BF7BFDu;
	uint8_t x64_push[] = { 0x55, 0x48, 0x89, 0xE5 };
	uint8_t junk[] = { 0x90, 0x90, 0x90, 0x90 };

	TEST_REQUIRE(is_prologue(&a64_stp, 4, GPWN_ISA_AARCH64),
		"fnwalk a64 prol");
	TEST_REQUIRE(is_prologue(x64_push, sizeof(x64_push), GPWN_ISA_X64),
		"fnwalk x64 prol");
	TEST_REQUIRE(!is_prologue(junk, sizeof(junk), GPWN_ISA_X64),
		"fnwalk junk prol");
	return 0;
}

static int test_fn_bls_a64(void)
{
	uint32_t code[6];
	gpwn_xref out[8];
	size_t n;
	void *nth;

	code[0] = 0xA9BF7BFDu; /* stp */
	code[1] = 0x94000000u | 4u; /* bl +16 */
	code[2] = 0xD503201Fu; /* nop */
	code[3] = 0x94000000u | 1u; /* bl +4 */
	code[4] = 0xD503201Fu;
	code[5] = 0xD65F03C0u; /* ret */

	n = fn_bls(code, sizeof(code), GPWN_ISA_AARCH64, out, 8);
	TEST_REQUIRE(n == 2, "fn bls count");
	TEST_REQUIRE((uintptr_t)out[0].target
		== (uintptr_t)&code[1] + 16, "fn bls 0");
	TEST_REQUIRE((uintptr_t)out[1].target
		== (uintptr_t)&code[3] + 4, "fn bls 1");
	nth = fn_bl_nth(code, sizeof(code), GPWN_ISA_AARCH64, 1);
	TEST_REQUIRE(nth == out[1].target, "fn bl nth");
	return 0;
}

static int test_find_bytes_mask(void)
{
	uint8_t fn[] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 };
	uint8_t pat[] = { 0x33, 0x44 };
	uint8_t mpat[] = { 0x00, 0x55 };
	uint8_t mask[] = { 0x00, 0xff };
	void *hit;

	hit = fn_find_bytes(fn, sizeof(fn), pat, sizeof(pat));
	TEST_REQUIRE(hit == (void *)(fn + 2), "fn find bytes");
	hit = fn_find_mask(fn, sizeof(fn), mpat, mask, sizeof(mpat));
	TEST_REQUIRE(hit == (void *)(fn + 3), "fn find mask");
	hit = fn_find_u32_mask(fn, sizeof(fn), 0x44332211u, 0xffffffffu);
	TEST_REQUIRE(hit == (void *)fn, "fn find u32");
	return 0;
}

static int test_call_cluster(void)
{
	uint32_t code[5];
	uintptr_t callees[8];
	size_t n;

	code[0] = 0xA9BF7BFDu;
	code[1] = 0x94000000u | 3u; /* bl +12 */
	code[2] = 0x94000000u | 2u; /* bl +8 -> same tgt */
	code[3] = 0xD503201Fu;
	code[4] = 0xD65F03C0u;

	n = fn_call_cluster(code, sizeof(code), GPWN_ISA_AARCH64,
		callees, 8);
	TEST_REQUIRE(n == 1, "call cluster uniq");
	TEST_REQUIRE(callees[0] == (uintptr_t)&code[1] + 12, "call cluster tgt");
	return 0;
}

static int test_nano_target_x86(void)
{
	uint8_t code[32];
	uint8_t indirect[32];
	uintptr_t target = (uintptr_t)code + 4096;
	int32_t rel;
	int32_t disp;
	uintptr_t ptr = target;

	memset(code, 0x90, sizeof(code));
	code[0] = 0xf3;
	code[1] = 0x0f;
	code[2] = 0x1e;
	code[3] = 0xfa;
	code[4] = 0xe9;
	rel = (int32_t)(target - ((uintptr_t)code + 9));
	memcpy(code + 5, &rel, sizeof(rel));
	TEST_REQUIRE(nano_target(code, sizeof(code), GPWN_ISA_X64)
		== (void *)target, "nano endbr rel32");

	memset(indirect, 0x90, sizeof(indirect));
	indirect[0] = 0xff;
	indirect[1] = 0x25;
	disp = 10;
	memcpy(indirect + 2, &disp, sizeof(disp));
	memcpy(indirect + 16, &ptr, sizeof(ptr));
	TEST_REQUIRE(nano_target(indirect, sizeof(indirect), GPWN_ISA_X64)
		== (void *)target, "nano rip indirect");
	return 0;
}

static int test_fn_match(void)
{
	uint32_t code[4] = {
		0xA9BF7BFDu,
		0xD503201Fu,
		0x11223344u,
		0xD65F03C0u,
	};
	gpwn_fn_pred pred;

	memset(&pred, 0, sizeof(pred));
	pred.u32 = 0x11223344u;
	pred.umask = 0xffffffffu;
	TEST_REQUIRE(fn_match(code, GPWN_ISA_AARCH64, &pred), "fn match");
	pred.prologue = 1;
	TEST_REQUIRE(fn_match(code, GPWN_ISA_AARCH64, &pred),
		"fn match prol");
	pred.prologue = -1;
	TEST_REQUIRE(!fn_match(code, GPWN_ISA_AARCH64, &pred),
		"fn match no prol");
	return 0;
}

TEST_MAIN("fnwalk",
	TEST_CASE(test_is_prologue),
	TEST_CASE(test_fn_bls_a64),
	TEST_CASE(test_find_bytes_mask),
	TEST_CASE(test_call_cluster),
	TEST_CASE(test_nano_target_x86),
	TEST_CASE(test_fn_match))
