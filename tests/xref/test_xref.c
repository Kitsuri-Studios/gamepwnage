#include <stdint.h>
#include <string.h>

#include "xref.h"
#include "memscan.h"
#include "tester/suite.h"

/* unique marker so find_str can hit this binary */
static const char gpwn_xref_needle[] = "gpwn_xref_unique_needle_9f3a";

static int test_bytes_find(void)
{
	static const uint8_t hay[] = { 1, 2, 3, 4, 5, 6, 7, 8 };
	static const uint8_t needle[] = { 3, 4, 5 };
	void *hit;
	void *again;

	hit = bytes_find(hay, sizeof(hay), needle, sizeof(needle), 0);
	TEST_REQUIRE(hit == (void *)(hay + 2), "bytes find");
	again = bytes_find(hay, sizeof(hay), needle, sizeof(needle),
		(uint8_t *)hit + 1);
	TEST_REQUIRE(!again, "bytes find after");
	TEST_REQUIRE(!bytes_find(hay, sizeof(hay), needle, 9, 0),
		"bytes find oversize");
	return 0;
}

static int test_xref_buf_a64_bl(void)
{
	uintptr_t va = 0x1000;
	uintptr_t tgt = va + 16;
	uint32_t code[4];
	gpwn_xref out[4];
	size_t n;

	code[0] = 0xD503201Fu; /* nop */
	code[1] = 0x94000000u | 2u; /* bl +8 from pc=0x1004 -> 0x100c? wait */
	/* bl at va+4: imm=3 -> tgt = (va+4)+12 = va+16 */
	code[1] = 0x94000000u | 3u;
	code[2] = 0xD503201Fu;
	code[3] = 0xD65F03C0u; /* ret */

	n = xref_buf(code, sizeof(code), va, tgt, GPWN_XREF_BL,
		GPWN_ISA_AARCH64, out, 4);
	TEST_REQUIRE(n == 1 && out[0].kind == GPWN_XREF_BL, "a64 bl xref n");
	TEST_REQUIRE((uintptr_t)out[0].site == va + 4
		&& (uintptr_t)out[0].target == tgt, "a64 bl xref site");
	return 0;
}

static int test_xref_buf_x64_call(void)
{
	uintptr_t va = 0x4000;
	uint8_t code[16];
	gpwn_xref out[4];
	size_t n;
	uintptr_t site = va + 2;
	uintptr_t tgt = site + 5 + 0x10;

	memset(code, 0x90, sizeof(code));
	code[2] = 0xE8;
	code[3] = 0x10;
	code[4] = 0x00;
	code[5] = 0x00;
	code[6] = 0x00;

	n = xref_buf(code, sizeof(code), va, tgt, GPWN_XREF_BL,
		GPWN_ISA_X64, out, 4);
	TEST_REQUIRE(n == 1 && (uintptr_t)out[0].site == site
		&& (uintptr_t)out[0].target == tgt, "x64 call xref");
	return 0;
}

static int test_find_str_self(void)
{
	void *hit;

	hit = find_str(0, gpwn_xref_needle, GPWN_STR_NUL | GPWN_STR_ANY_READ);
	TEST_REQUIRE(hit != 0, "find_str self");
	TEST_REQUIRE(strcmp((const char *)hit, gpwn_xref_needle) == 0,
		"find_str content");
	return 0;
}

TEST_MAIN("xref",
	TEST_CASE(test_bytes_find),
	TEST_CASE(test_xref_buf_a64_bl),
	TEST_CASE(test_xref_buf_x64_call),
	TEST_CASE(test_find_str_self))
