#include "inlinehook.h"
#include "mem.h"
#include "multihook.h"
#include "platform.h"
#include "proc.h"
#include "victim.h"
#include "tester/suite.h"

#include <string.h>

static int g_hook_hits;
static int (*g_add_orig)(int, int);
static victim_big_t (*g_big_orig)(uint64_t);

static int hook_add(int a, int b)
{
	g_hook_hits++;
	return g_add_orig(a, b) + 100;
}

static victim_big_t hook_big(uint64_t seed)
{
	victim_big_t r;

	g_hook_hits++;
	r = g_big_orig(seed);
	r.a ^= 0x1111;
	return r;
}

static int test_guards(void)
{
	int (*o)(int, int) = 0;
	void *t = (void *)test_guards;

	TEST_REQUIRE(!hook_addr(0, t, (void **)&o, 0)
		&& !hook_addr(t, 0, (void **)&o, 0)
		&& !hook_addr(t, t, 0, 0), "hook_addr junk passed");
	TEST_REQUIRE(!rm_hook(0), "rm_hook null passed");
	return 0;
}

static int test_add_hook(void)
{
	hook_handle *h;

	g_hook_hits = 0;
	victim_hits = 0;
	TEST_REQUIRE(victim_add(2, 3) == 5, "baseline add");
	h = hook_addr((void *)victim_add, (void *)hook_add, (void **)&g_add_orig, 0);
	TEST_REQUIRE(h != 0, "hook_addr add");
	TEST_REQUIRE(victim_add(2, 3) == 105, "hooked add value");
	TEST_REQUIRE(g_hook_hits >= 1, "hook not entered");
	TEST_REQUIRE(victim_hits >= 2, "orig not called via tramp");
	TEST_REQUIRE(rm_hook(h), "rm_hook add");
	TEST_REQUIRE(victim_add(2, 3) == 5, "restored add");
	return 0;
}

static int test_big_return(void)
{
#if !defined(__aarch64__)
	(void)hook_big;
	return 0;
#else
	hook_handle *h;
	victim_big_t b0;
	victim_big_t b1;

	g_hook_hits = 0;
	victim_hits = 0;
	b0 = victim_big(10);
	TEST_REQUIRE(b0.a == 10 && b0.d == 13, "baseline big");
	h = hook_addr((void *)victim_big, (void *)hook_big, (void **)&g_big_orig, 0);
	TEST_REQUIRE(h != 0, "hook_addr big");
	b1 = victim_big(10);
	TEST_REQUIRE(b1.a == (10ull ^ 0x1111) && b1.d == 13, "hooked big X8 path");
	TEST_REQUIRE(g_hook_hits >= 1, "big hook not entered");
	TEST_REQUIRE(rm_hook(h), "rm_hook big");
	b0 = victim_big(10);
	TEST_REQUIRE(b0.a == 10, "restored big");
	return 0;
#endif
}

#if defined(__aarch64__)
static int (*g_ldr_orig)(int);
static int (*g_pac_orig)(int, int);

static int hook_ldr(int x)
{
	g_hook_hits++;
	return g_ldr_orig(x) + 1;
}

static int hook_pac_add(int a, int b)
{
	g_hook_hits++;
	return g_pac_orig(a, b) + 1;
}

static int test_pac_strip_hook(void)
{
	void *raw = (void *)victim_add;
	void *tagged = (void *)((uintptr_t)raw | (0xABull << 56));
	void *stripped = pac_strip(tagged);
	hook_handle *h;

	TEST_REQUIRE(stripped == raw, "pac strip top-byte");
	TEST_REQUIRE(pac_strip(raw) == raw, "pac strip clean");
	g_hook_hits = 0;
	g_pac_orig = 0;
	h = hook_addr(tagged, (void *)hook_pac_add, (void **)&g_pac_orig, 0);
	TEST_REQUIRE(h && g_pac_orig, "hook tagged addr");
	TEST_REQUIRE(victim_add(2, 3) == 6, "hooked via pac-tagged ptr");
	TEST_REQUIRE(g_hook_hits >= 1, "pac hook not entered");
	TEST_REQUIRE(rm_hook(h), "rm pac hook");
	TEST_REQUIRE(victim_add(2, 3) == 5, "restored after pac hook");
	return 0;
}

static int (*g_outer_orig)(int, int);

static int hook_outer_add(int a, int b)
{
	return g_outer_orig(a, b) + 1000;
}

static int check_small_hook(int inner_mode, int outer_mode)
{
	uint8_t before[32];
	uint8_t after[32];
	hook_handle *inner;
	hook_handle *outer;
	void *inner_page;

	TEST_REQUIRE(read_mem(before, (void *)victim_add, sizeof(before)), "read site");
	inner = hook_addr((void *)victim_add, (void *)hook_add,
		(void **)&g_add_orig, inner_mode);
	TEST_REQUIRE(inner != 0, "inner hook");
	TEST_REQUIRE(victim_add(2, 3) == 105, "inner value");
	outer = hook_addr((void *)victim_add, (void *)hook_outer_add,
		(void **)&g_outer_orig, outer_mode);
	TEST_REQUIRE(outer != 0, "outer hook");
	TEST_REQUIRE(victim_add(2, 3) == 1105, "chained value");
	TEST_REQUIRE(rm_hook(outer), "rm outer");
	TEST_REQUIRE(victim_add(2, 3) == 105, "inner value after rm outer");
	inner_page = inner->trampoline_addr;
	TEST_REQUIRE(rm_hook(inner), "rm inner");
	TEST_REQUIRE(victim_add(2, 3) == 5, "restored value");
	TEST_REQUIRE(read_mem(after, (void *)victim_add, sizeof(after)), "reread site");
	TEST_REQUIRE(memcmp(before, after, sizeof(before)) == 0, "restored bytes");
	if (inner_page)
		TEST_REQUIRE(get_prot((uintptr_t)inner_page) == -1,
			"freed trampoline still listed as mapped");
	return 0;
}

static int test_every_mode_stacks(void)
{
	static const int modes[] = {
		0,
		GPWN_AARCH64_MICROHOOK,
		GPWN_AARCH64_NANOHOOK,
		GPWN_AARCH64_MICROHOOK | GPWN_HOOK_FALLBACK,
		GPWN_AARCH64_NANOHOOK | GPWN_HOOK_FALLBACK,
	};
	enum { MODES = sizeof(modes) / sizeof(modes[0]) };

	for (size_t i = 0; i < MODES * MODES; i++) {
		int inner = modes[i / MODES];
		int outer = modes[i % MODES];
		if (check_small_hook(inner, outer)) {
			fprintf(stderr, "inner mode %#x outer mode %#x\n",
				inner, outer);
			return 1;
		}
	}
	return 0;
}

static int (*g_third_orig)(int, int);

static int hook_third_add(int a, int b)
{
	return g_third_orig(a, b) + 10000;
}

/* a multi chain on top of a small hook toggles without touching the inner one */
static int test_chain_over_small_hook(void)
{
	static const int inner_modes[] = {
		GPWN_AARCH64_NANOHOOK, GPWN_AARCH64_MICROHOOK,
	};

	for (size_t i = 0; i < 2; i++) {
		hook_handle *inner = hook_addr((void *)victim_add, (void *)hook_add,
			(void **)&g_add_orig, inner_modes[i]);
		hook_handle *second = multi_hook((void *)victim_add,
			(void *)hook_outer_add, (void **)&g_outer_orig, 0);
		hook_handle *third = multi_hook((void *)victim_add,
			(void *)hook_third_add, (void **)&g_third_orig, 0);

		TEST_REQUIRE(inner && second && third, "chain install");
		TEST_REQUIRE(victim_add(2, 3) == 11105, "chain value");
		TEST_REQUIRE(multi_disable(second) && victim_add(2, 3) == 10105,
			"chain without the middle");
		multi_disable_all((void *)victim_add);
		TEST_REQUIRE(victim_add(2, 3) == 105, "only the small hook");
		multi_enable_all((void *)victim_add);
		TEST_REQUIRE(victim_add(2, 3) == 11105, "chain enabled again");
		multi_delete_all((void *)victim_add);
		TEST_REQUIRE(victim_add(2, 3) == 105, "chain removed");
		TEST_REQUIRE(rm_hook(inner) && victim_add(2, 3) == 5, "inner removed");
	}
	return 0;
}

static int test_ldr_literal_reload(void)
{
	hook_handle *h;
	uint32_t seven = 7;
	uint32_t mutated = 100;
	int via_tramp;

	g_hook_hits = 0;
	g_ldr_orig = 0;
	TEST_REQUIRE(write_mem(&victim_ldr_lit_pool, &seven, sizeof(seven)),
		"pool init");
	TEST_REQUIRE(victim_ldr_lit(3) == 10, "ldr lit baseline");
	h = hook_addr((void *)victim_ldr_lit, (void *)hook_ldr, (void **)&g_ldr_orig, 0);
	TEST_REQUIRE(h && g_ldr_orig, "hook ldr lit");
	TEST_REQUIRE(victim_ldr_lit(3) == 11, "hooked ldr lit");
	TEST_REQUIRE(write_mem(&victim_ldr_lit_pool, &mutated, sizeof(mutated)),
		"pool mutate");
	via_tramp = g_ldr_orig(3);
	TEST_REQUIRE(via_tramp == 103, "ldr lit tramp not reloading pool");
	TEST_REQUIRE(rm_hook(h), "rm ldr lit");
	write_mem(&victim_ldr_lit_pool, &seven, sizeof(seven));
	TEST_REQUIRE(victim_ldr_lit(3) == 10, "restored ldr lit");
	return 0;
}
#endif

TEST_MAIN("inlinehook",
	TEST_CASE(test_guards),
	TEST_CASE(test_add_hook),
	TEST_CASE(test_big_return)
#if defined(__aarch64__)
	, TEST_CASE(test_pac_strip_hook)
	, TEST_CASE(test_ldr_literal_reload)
	, TEST_CASE(test_every_mode_stacks)
	, TEST_CASE(test_chain_over_small_hook)
#endif
)
