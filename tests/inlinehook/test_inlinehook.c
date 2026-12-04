#include "inlinehook.h"
#include "mem.h"
#include "platform.h"
#include "victim.h"
#include "tester/suite.h"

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
	void *stripped = gpwn_pac_strip(tagged);
	hook_handle *h;

	TEST_REQUIRE(stripped == raw, "pac strip top-byte");
	TEST_REQUIRE(gpwn_pac_strip(raw) == raw, "pac strip clean");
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
#endif
)
