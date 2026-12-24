#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "fnwalk.h"
#include "proc.h"
#include "tester/suite.h"

static int check_fn_span_missing(void)
{
	uint8_t code[64];
	size_t span;

	memset(code, 0x90, sizeof(code));
	span = fn_span(code, sizeof(code), GPWN_ISA_X64);
	TEST_REQUIRE(span == 0, "fn_span missing boundary");
	return 0;
}

static int check_fn_span_map_clamp(void)
{
	long ps = sysconf(_SC_PAGESIZE);
	uint8_t *p;
	uint8_t *code;
	size_t span;

	if (ps <= 0)
		return 0;
	p = mmap(NULL, (size_t)ps * 2, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	TEST_REQUIRE(p != MAP_FAILED, "mmap span clamp");
	TEST_REQUIRE(mprotect(p + (size_t)ps, (size_t)ps, PROT_NONE) == 0,
		"mprotect span guard");
	code = p + (size_t)ps - 16;
	memset(code, 0x90, 16);
	span = fn_span(code, 1u << 20, GPWN_ISA_X64);
	TEST_REQUIRE(span == 0, "fn_span clamped remainder");
	munmap(p, (size_t)ps * 2);
	return 0;
}

static int check_adr_back_map_start(void)
{
	static const gpwn_isa isas[] = {
		GPWN_ISA_AARCH64, GPWN_ISA_ARM, GPWN_ISA_THUMB,
	};
	const uint32_t adr_x0_pc8 = 0x10000040u;
	size_t ps = (size_t)sysconf(_SC_PAGESIZE);
	uintptr_t targets[4];
	uint8_t *p = mmap(NULL, ps * 2, PROT_NONE,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uint8_t *code = p + ps;

	TEST_REQUIRE(p != MAP_FAILED, "mmap adr guard");
	TEST_REQUIRE(mprotect(code, ps, PROT_READ | PROT_WRITE) == 0,
		"mprotect adr page");
	proc_maps_invalidate();
	for (size_t i = 0; i < sizeof(isas) / sizeof(isas[0]); i++) {
		TEST_REQUIRE(adr_back_n(code + 16, 0, isas[i], targets, 4, 0) == 0,
			"adr_back_n hit in zeros");
		TEST_REQUIRE(adr_back_n(code, 0, isas[i], targets, 4, 0) == 0,
			"adr_back_n at the map start");
	}
	memcpy(code, &adr_x0_pc8, sizeof(adr_x0_pc8));
	TEST_REQUIRE(adr_back_n(code + 16, 0, GPWN_ISA_AARCH64, targets, 4, 0) == 1
		&& targets[0] == (uintptr_t)code + 8, "adr_back_n first word");
	munmap(p, ps * 2);
	return 0;
}

static int check_fn_span_boundary(void)
{
	uint8_t code[64];
	size_t span;

	memset(code, 0x90, sizeof(code));
	code[0] = 0x55;
	code[1] = 0x48;
	code[2] = 0x89;
	code[3] = 0xe5;
	code[20] = 0x55;
	code[21] = 0x48;
	code[22] = 0x89;
	code[23] = 0xe5;
	span = fn_span(code, sizeof(code), GPWN_ISA_X64);
	TEST_REQUIRE(span == 20, "fn_span next prologue");
	return 0;
}

static int check_fn_next_thumb(void)
{
	uint8_t code[8] = {
		0x00, 0xbf, 0x00, 0xb5, 0x00, 0xbf, 0x00, 0xbf,
	};
	void *tagged = (void *)((uintptr_t)code | 1u);
	void *next;

	next = fn_next(tagged, sizeof(code), GPWN_ISA_THUMB);
	TEST_REQUIRE(next == (void *)(code + 2), "fn_next thumb base");
	return 0;
}

static int check_fn_find_u32_odd(void)
{
	uint8_t code[] = {
		0xaa, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
	};
	void *hit;

	hit = fn_find_u32_mask(code, sizeof(code), 0x44332211u, 0xffffffffu);
	TEST_REQUIRE(hit == (void *)(code + 1), "fn_find_u32 odd offset");
	return 0;
}

static int check_pred_prologue_window(void)
{
	uint32_t code[16];
	gpwn_fn_pred pred;

	memset(code, 0, sizeof(code));
	code[0] = 0xD10003FFu; /* sub sp, sp, #0 */
	code[1] = 0xD503201Fu;
	code[2] = 0xD503201Fu;
	code[3] = 0xD503201Fu;
	code[4] = 0xD503201Fu;
	code[5] = 0xD503201Fu;
	code[6] = 0xD503201Fu;
	code[7] = 0xD503201Fu;
	code[8] = 0xA9007BFDu; /* stp x29, x30, [sp] */
	code[9] = 0xD503201Fu;
	code[10] = 0xD503201Fu;

	memset(&pred, 0, sizeof(pred));
	pred.prologue = 1;
	TEST_REQUIRE(fn_match(code, GPWN_ISA_AARCH64, &pred),
		"pred prologue 48 bytes");
	return 0;
}

TEST_MAIN("fnwalk_extra",
	TEST_CASE(check_fn_span_missing),
	TEST_CASE(check_fn_span_map_clamp),
	TEST_CASE(check_adr_back_map_start),
	TEST_CASE(check_fn_span_boundary),
	TEST_CASE(check_fn_next_thumb),
	TEST_CASE(check_fn_find_u32_odd),
	TEST_CASE(check_pred_prologue_window))
