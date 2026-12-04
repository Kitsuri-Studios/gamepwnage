#include <string.h>
#include <stdint.h>

#include "reloc.h"
#include "tester/suite.h"

#if defined(__aarch64__)
#include "victim.h"

static int test_a64_emit_jumpback(void)
{
	uint8_t out[64];
	size_t len = 0;

	TEST_REQUIRE(gpwn_reloc_aarch64_emit_jumpback(out, sizeof(out), &len,
		0x1000), "a64 jumpback");
	TEST_REQUIRE(len >= 16, "a64 jumpback len");
	return 0;
}

static int test_a64_reloc_plain(void)
{
	uint32_t src[2] = {0xd503201fu, 0xd65f03c0u};
	uint8_t out[64];
	gpwn_reloc_result rr;

	memset(&rr, 0, sizeof(rr));
	TEST_REQUIRE(gpwn_reloc_aarch64((uintptr_t)src, src, 8, out, sizeof(out), &rr),
		"a64 reloc plain");
	TEST_REQUIRE(rr.orig_size == 8 && rr.reloc_size >= 8, "a64 reloc sizes");
	return 0;
}

TEST_MAIN("reloc",
	TEST_CASE(test_a64_emit_jumpback),
	TEST_CASE(test_a64_reloc_plain))

#elif defined(__arm__)

static int test_arm_emit_jumpback(void)
{
	uint8_t out[64];
	size_t len = 0;

	TEST_REQUIRE(gpwn_reloc_arm_emit_jumpback(out, sizeof(out), &len, 0x1000, 0),
		"a32 jumpback");
	TEST_REQUIRE(len >= 8, "a32 jumpback len");
	len = 0;
	TEST_REQUIRE(gpwn_reloc_arm_emit_jumpback(out, sizeof(out), &len, 0x1001, 1),
		"thumb jumpback");
	TEST_REQUIRE(len >= 8, "thumb jumpback len");
	return 0;
}

static int test_arm_steal_len(void)
{
	uint16_t src[8] = {0xbf00, 0xbf00, 0xbf00, 0xbf00, 0xbf00, 0xbf00, 0xbf00, 0xbf00};
	size_t n = gpwn_thumb_steal_len(src, 8, sizeof(src));

	TEST_REQUIRE(n >= 8, "thumb steal len");
	return 0;
}

TEST_MAIN("reloc",
	TEST_CASE(test_arm_emit_jumpback),
	TEST_CASE(test_arm_steal_len))

#elif defined(__x86_64__) || defined(__amd64__) || defined(__i386__) || defined(__x86__)
#include "hook86.h"

static int test_x86_reloc_branch(void)
{
	uint8_t src[5] = {0xe9, 0x00, 0x00, 0x00, 0x00};
	uint8_t out[5] = {0};
	int32_t rel = 0;

	TEST_REQUIRE(gpwn_x86_reloc(out, 0x2000, src, 0x1000, 5, 1), "x86 reloc jmp");
	memcpy(&rel, out + 1, 4);
	TEST_REQUIRE(rel == (int32_t)(0x1000 - 0x2000), "x86 reloc jmp slide");
	return 0;
}

TEST_MAIN("reloc",
	TEST_CASE(test_x86_reloc_branch))

#else
static int test_unsupported(void)
{
	return 0;
}

TEST_MAIN("reloc",
	TEST_CASE(test_unsupported))
#endif
