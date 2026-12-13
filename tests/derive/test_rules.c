#include <stdint.h>
#include <string.h>

#include "derive.h"
#include "tester/suite.h"

static void put_rel32(uint8_t *at, uintptr_t next, uintptr_t target)
{
	int32_t delta = (int32_t)(target - next);

	memcpy(at, &delta, sizeof(delta));
}

static int check_rule_nano(void)
{
	uint8_t code[16];
	uintptr_t target = (uintptr_t)code + 0x200;
	gpwn_slot slots[] = {
		{ "stub", (uintptr_t)code, GPWN_SLOT_HAND | GPWN_SLOT_HIT },
		{ "leaf", 0, 0 },
	};
	gpwn_derive_rule rules[] = {
		{
			.op = GPWN_DRV_NANO,
			.flags = GPWN_DRV_F_REQ,
			.out = "leaf",
			.in = "stub",
			.max_fwd = sizeof(code),
		},
	};
	gpwn_derive_ctx ctx;
	gpwn_derive_report rep;

	memset(code, 0x90, sizeof(code));
	code[0] = 0xe9;
	put_rel32(code + 1, (uintptr_t)code + 5, target);
	memset(&ctx, 0, sizeof(ctx));
	memset(&rep, 0, sizeof(rep));
	ctx.isa = GPWN_ISA_X64;
	TEST_REQUIRE(derive_run(&ctx, slots, 2, rules, 1, &rep) == 0 && rep.ok,
		"nano rule failed");
	TEST_REQUIRE(slots[1].addr == target, "nano rule target");
	return 0;
}

static int check_rule_calls(void)
{
	uint8_t code[32];
	uintptr_t one = (uintptr_t)code + 0x100;
	uintptr_t two = (uintptr_t)code + 0x200;
	const char *outs[] = { "one", "two" };
	gpwn_slot slots[] = {
		{ "fn", (uintptr_t)code, GPWN_SLOT_HAND | GPWN_SLOT_HIT },
		{ "one", 0, 0 },
		{ "two", 0, 0 },
	};
	gpwn_derive_rule rules[] = {
		{
			.op = GPWN_DRV_CALL_CLUSTER,
			.flags = GPWN_DRV_F_REQ,
			.in = "fn",
			.outs = outs,
			.nouts = 2,
			.max_fwd = sizeof(code),
		},
	};
	gpwn_derive_ctx ctx;
	gpwn_derive_report rep;

	memset(code, 0x90, sizeof(code));
	code[0] = 0xe8;
	put_rel32(code + 1, (uintptr_t)code + 5, one);
	code[5] = 0xe8;
	put_rel32(code + 6, (uintptr_t)code + 10, one);
	code[10] = 0xe8;
	put_rel32(code + 11, (uintptr_t)code + 15, two);
	code[15] = 0xc3;
	memset(&ctx, 0, sizeof(ctx));
	memset(&rep, 0, sizeof(rep));
	ctx.isa = GPWN_ISA_X64;
	ctx.fn_span = sizeof(code);
	TEST_REQUIRE(derive_run(&ctx, slots, 3, rules, 1, &rep) == 0 && rep.ok,
		"call cluster failed");
	TEST_REQUIRE(slots[1].addr == one, "call cluster first");
	TEST_REQUIRE(slots[2].addr == two, "call cluster second");
	return 0;
}

static int check_rule_call_nth(void)
{
	uint8_t code[32];
	uintptr_t one = (uintptr_t)code + 0x100;
	uintptr_t two = (uintptr_t)code + 0x200;
	gpwn_slot slots[] = {
		{ "fn", (uintptr_t)code, GPWN_SLOT_HAND | GPWN_SLOT_HIT },
		{ "second", 0, 0 },
	};
	gpwn_derive_rule rules[] = {
		{
			.op = GPWN_DRV_BL_NTH,
			.flags = GPWN_DRV_F_REQ,
			.out = "second",
			.in = "fn",
			.nth = 1,
			.max_fwd = sizeof(code),
		},
	};
	gpwn_derive_ctx ctx;
	gpwn_derive_report rep;

	memset(code, 0x90, sizeof(code));
	code[0] = 0xe8;
	put_rel32(code + 1, (uintptr_t)code + 5, one);
	code[5] = 0xe8;
	put_rel32(code + 6, (uintptr_t)code + 10, two);
	code[10] = 0xc3;
	memset(&ctx, 0, sizeof(ctx));
	memset(&rep, 0, sizeof(rep));
	ctx.isa = GPWN_ISA_X64;
	ctx.fn_span = sizeof(code);
	TEST_REQUIRE(derive_run(&ctx, slots, 2, rules, 1, &rep) == 0 && rep.ok,
		"call nth failed");
	TEST_REQUIRE(slots[1].addr == two, "call nth target");
	return 0;
}

static int check_rule_data_ref(void)
{
	uint8_t code[16];
	uintptr_t target = (uintptr_t)code + 0x200;
	gpwn_slot slots[] = {
		{ "fn", (uintptr_t)code, GPWN_SLOT_HAND | GPWN_SLOT_HIT },
		{ "data", 0, 0 },
	};
	gpwn_derive_rule rules[] = {
		{
			.op = GPWN_DRV_DATA_REF,
			.flags = GPWN_DRV_F_REQ,
			.out = "data",
			.in = "fn",
			.max_fwd = sizeof(code),
		},
	};
	gpwn_derive_ctx ctx;
	gpwn_derive_report rep;

	memset(code, 0x90, sizeof(code));
	code[0] = 0x48;
	code[1] = 0x8b;
	code[2] = 0x05;
	put_rel32(code + 3, (uintptr_t)code + 7, target);
	code[7] = 0xc3;
	memset(&ctx, 0, sizeof(ctx));
	memset(&rep, 0, sizeof(rep));
	ctx.isa = GPWN_ISA_X64;
	ctx.fn_span = sizeof(code);
	TEST_REQUIRE(derive_run(&ctx, slots, 2, rules, 1, &rep) == 0 && rep.ok,
		"data ref failed");
	TEST_REQUIRE(slots[1].addr == target, "data ref target");
	return 0;
}

static int check_rule_find_mask(void)
{
	uint8_t code[] = { 0x90, 0x90, 0xaa, 0xbb, 0xcc, 0xdd, 0xc3 };
	const uint8_t pat[] = { 0xaa, 0x00, 0xcc, 0x00 };
	const uint8_t mask[] = { 0xff, 0x00, 0xff, 0x00 };
	gpwn_slot slots[] = {
		{ "fn", (uintptr_t)code, GPWN_SLOT_HAND | GPWN_SLOT_HIT },
		{ "hit", 0, 0 },
	};
	gpwn_derive_rule rules[] = {
		{
			.op = GPWN_DRV_FIND_MASK,
			.flags = GPWN_DRV_F_REQ,
			.out = "hit",
			.in = "fn",
			.pat = pat,
			.bmask = mask,
			.plen = sizeof(pat),
			.max_fwd = sizeof(code),
		},
	};
	gpwn_derive_ctx ctx;
	gpwn_derive_report rep;

	memset(&ctx, 0, sizeof(ctx));
	memset(&rep, 0, sizeof(rep));
	ctx.isa = GPWN_ISA_X64;
	ctx.fn_span = sizeof(code);
	TEST_REQUIRE(derive_run(&ctx, slots, 2, rules, 1, &rep) == 0 && rep.ok,
		"find mask failed");
	TEST_REQUIRE(slots[1].addr == (uintptr_t)(code + 2), "find mask hit");
	return 0;
}

static int check_rule_fn_start(void)
{
	uint8_t code[64];
	void *start = code + 16;
	void *site = code + 24;
	gpwn_slot slots[] = {
		{ "site", (uintptr_t)site, GPWN_SLOT_HAND | GPWN_SLOT_HIT },
		{ "start", 0, 0 },
	};
	gpwn_derive_rule rules[] = {
		{
			.op = GPWN_DRV_FN_START,
			.flags = GPWN_DRV_F_REQ,
			.out = "start",
			.in = "site",
			.max_back = sizeof(code),
		},
	};
	gpwn_derive_ctx ctx;
	gpwn_derive_report rep;

	memset(code, 0x90, sizeof(code));
	code[16] = 0x55;
	code[17] = 0x48;
	code[18] = 0x89;
	code[19] = 0xe5;
	memset(&ctx, 0, sizeof(ctx));
	memset(&rep, 0, sizeof(rep));
	ctx.isa = GPWN_ISA_X64;
	TEST_REQUIRE(derive_run(&ctx, slots, 2, rules, 1, &rep) == 0 && rep.ok,
		"fn start failed");
	TEST_REQUIRE(slots[1].addr == (uintptr_t)start, "fn start target");
	return 0;
}

static int check_rule_next_fn(void)
{
	uint8_t code[64];
	void *second = code + 24;
	gpwn_slot slots[] = {
		{ "fn", (uintptr_t)code, GPWN_SLOT_HAND | GPWN_SLOT_HIT },
		{ "next", 0, 0 },
	};
	gpwn_derive_rule rules[] = {
		{
			.op = GPWN_DRV_NEXT_FN,
			.flags = GPWN_DRV_F_REQ,
			.out = "next",
			.in = "fn",
			.max_fwd = sizeof(code),
		},
	};
	gpwn_derive_ctx ctx;
	gpwn_derive_report rep;

	memset(code, 0x90, sizeof(code));
	code[0] = 0x55;
	code[1] = 0x48;
	code[2] = 0x89;
	code[3] = 0xe5;
	code[24] = 0x55;
	code[25] = 0x48;
	code[26] = 0x89;
	code[27] = 0xe5;
	memset(&ctx, 0, sizeof(ctx));
	memset(&rep, 0, sizeof(rep));
	ctx.isa = GPWN_ISA_X64;
	TEST_REQUIRE(derive_run(&ctx, slots, 2, rules, 1, &rep) == 0 && rep.ok,
		"next fn failed");
	TEST_REQUIRE(slots[1].addr == (uintptr_t)second, "next fn target");
	return 0;
}

TEST_MAIN("rules",
	TEST_CASE(check_rule_nano),
	TEST_CASE(check_rule_calls),
	TEST_CASE(check_rule_call_nth),
	TEST_CASE(check_rule_data_ref),
	TEST_CASE(check_rule_find_mask),
	TEST_CASE(check_rule_fn_start),
	TEST_CASE(check_rule_next_fn))
