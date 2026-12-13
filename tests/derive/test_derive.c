#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "derive.h"
#include "tester/suite.h"

/* sum of derive_run time. the matrix runner prints it after every arch. */
static long g_unit_us;
static int g_unit_hooked;

static void unit_stat_dump(void)
{
	const char *path = getenv("GPWN_STAT_FILE");
	FILE *f;

	if (!path || !path[0])
		return;
	f = fopen(path, "a");
	if (!f)
		return;
	fprintf(f, "unit %ld\n", g_unit_us);
	fclose(f);
}

static void unit_add(const struct timespec *t0)
{
	struct timespec t1;
	clock_gettime(CLOCK_MONOTONIC, &t1);
	g_unit_us += (long)(t1.tv_sec - t0->tv_sec) * 1000000L
		+ (t1.tv_nsec - t0->tv_nsec) / 1000L;
	if (!g_unit_hooked) {
		atexit(unit_stat_dump);
		g_unit_hooked = 1;
	}
}

static int test_slot_find(void)
{
	gpwn_slot slots[] = {
		{ "a", 0x10, GPWN_SLOT_HAND | GPWN_SLOT_HIT },
		{ "b", 0, 0 },
	};

	TEST_REQUIRE(slot_find(slots, 2, "a") == &slots[0], "slot find");
	TEST_REQUIRE(slot_get(slots, 2, "a") == 0x10, "slot get");
	TEST_REQUIRE(!slot_find(slots, 2, "nope"), "slot miss");
	TEST_REQUIRE(slot_get(slots, 2, "nope") == 0, "slot get miss");
	return 0;
}

static int test_derive_set_copy(void)
{
	gpwn_slot slots[] = {
		{ "base_fn", 0, GPWN_SLOT_REQ },
		{ "twin", 0, 0 },
	};
	gpwn_derive_rule rules[] = {
		{
			.op = GPWN_DRV_SET,
			.flags = GPWN_DRV_F_REQ,
			.out = "base_fn",
			.rva = 0x1234,
		},
		{
			.op = GPWN_DRV_COPY,
			.flags = GPWN_DRV_F_REQ,
			.out = "twin",
			.in = "base_fn",
		},
	};
	gpwn_derive_ctx ctx;
	gpwn_derive_report rep;
	int ok;

	memset(&ctx, 0, sizeof(ctx));
	memset(&rep, 0, sizeof(rep));
	ctx.base = 0x100000;
	ctx.isa = GPWN_ISA_AARCH64;

	{
		struct timespec t0;
		clock_gettime(CLOCK_MONOTONIC, &t0);
		ok = derive_run(&ctx, slots, 2, rules, 2, &rep);
		unit_add(&t0);
	}
	TEST_REQUIRE(ok == 0 && rep.ok, "derive ok");
	TEST_REQUIRE(slots[0].addr == 0x101234, "derive set");
	TEST_REQUIRE(slots[1].addr == 0x101234, "derive copy");
	TEST_REQUIRE((slots[0].flags & GPWN_SLOT_HIT)
		&& (slots[0].flags & GPWN_SLOT_DERIVED), "derive flags");
	return 0;
}

static int test_derive_find_bytes(void)
{
	static uint8_t blob[] = {
		0xA9, 0xBF, 0x7B, 0xFD,
		0xDE, 0xAD, 0xBE, 0xEF,
		0xD6, 0x5F, 0x03, 0xC0,
	};
	gpwn_slot slots[] = {
		{ "fn", (uintptr_t)blob, GPWN_SLOT_HAND | GPWN_SLOT_HIT },
		{ "pat", 0, 0 },
	};
	static const uint8_t needle[] = { 0xDE, 0xAD, 0xBE, 0xEF };
	gpwn_derive_rule rules[] = {
		{
			.op = GPWN_DRV_FIND_BYTES,
			.flags = GPWN_DRV_F_REQ,
			.out = "pat",
			.in = "fn",
			.pat = needle,
			.plen = sizeof(needle),
			.max_fwd = sizeof(blob),
		},
	};
	gpwn_derive_ctx ctx;
	gpwn_derive_report rep;
	int ok;

	memset(&ctx, 0, sizeof(ctx));
	memset(&rep, 0, sizeof(rep));
	ctx.isa = GPWN_ISA_AARCH64;
	ctx.fn_span = sizeof(blob);

	{
		struct timespec t0;
		clock_gettime(CLOCK_MONOTONIC, &t0);
		ok = derive_run(&ctx, slots, 2, rules, 1, &rep);
		unit_add(&t0);
	}
	TEST_REQUIRE(ok == 0 && rep.ok, "derive find ok");
	TEST_REQUIRE(slots[1].addr == (uintptr_t)(blob + 4), "derive find hit");
	return 0;
}

static int test_derive_req_miss(void)
{
	gpwn_slot slots[] = {
		{ "ghost", 0, GPWN_SLOT_REQ },
	};
	gpwn_derive_rule rules[] = {
		{
			.op = GPWN_DRV_COPY,
			.flags = GPWN_DRV_F_REQ,
			.out = "ghost",
			.in = "missing",
		},
	};
	gpwn_derive_ctx ctx;
	gpwn_derive_report rep;
	int ok;

	memset(&ctx, 0, sizeof(ctx));
	memset(&rep, 0, sizeof(rep));
	ctx.base = 1;

	{
		struct timespec t0;
		clock_gettime(CLOCK_MONOTONIC, &t0);
		ok = derive_run(&ctx, slots, 1, rules, 1, &rep);
		unit_add(&t0);
	}
	TEST_REQUIRE(ok != 0 && !rep.ok, "derive miss");
	return 0;
}

TEST_MAIN("derive",
	TEST_CASE(test_slot_find),
	TEST_CASE(test_derive_set_copy),
	TEST_CASE(test_derive_find_bytes),
	TEST_CASE(test_derive_req_miss))
