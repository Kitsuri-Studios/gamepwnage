#include "inlinehook.h"
#include "multihook.h"
#include "victim.h"
#include "tester/suite.h"

static int g_h1, g_h2, g_h3;
static int (*g_o1)(int, int);
static int (*g_o2)(int, int);
static int (*g_o3)(int, int);

static int fake1(int a, int b)
{
	g_h1++;
	return g_o1(a, b) + 10;
}

static int fake2(int a, int b)
{
	g_h2++;
	return g_o2(a, b) + 100;
}

static int fake3(int a, int b)
{
	g_h3++;
	return g_o3(a, b) + 1000;
}

static int call_add(int a, int b)
{
	int (*volatile v)(int, int) = victim_add;
	return v(a, b);
}

static int test_supported(void)
{
	TEST_REQUIRE(gpwn_multi_supported(), "multi_supported false");
	return 0;
}

static int test_null_args(void)
{
	int (*o)(int, int) = 0;

	TEST_REQUIRE(!gpwn_multi_hook(0, (void *)fake1, (void **)&o, 0), "hook null addr");
	TEST_REQUIRE(!gpwn_multi_hook((void *)victim_add, 0, (void **)&o, 0), "hook null fake");
	TEST_REQUIRE(!gpwn_multi_hook((void *)victim_add, (void *)fake1, 0, 0), "hook null orig slot");
	TEST_REQUIRE(!gpwn_multi_enable(0) && !gpwn_multi_disable(0) && !gpwn_multi_delete(0),
		"null handle toggle");
	TEST_REQUIRE(!gpwn_multi_count(0) && !gpwn_multi_total(0) && !gpwn_multi_last(0),
		"null introspect");
	TEST_REQUIRE(!gpwn_multi_prev(0) && !gpwn_multi_next(0), "null walk");
	TEST_REQUIRE(!gpwn_multi_old_func(0) && !gpwn_multi_orig_func(0), "null func");
	TEST_REQUIRE(!gpwn_multi_backups(0, 0), "null backups");
	gpwn_multi_enable_all(0);
	gpwn_multi_disable_all(0);
	gpwn_multi_delete_all(0);
	return 0;
}

static int test_single(void)
{
	hook_handle *h;
	size_t len = 0;
	uint8_t *b;

	gpwn_multi_delete_all((void *)victim_add);
	g_h1 = 0;
	g_o1 = 0;
	TEST_REQUIRE(call_add(2, 3) == 5, "single baseline");
	h = gpwn_multi_hook((void *)victim_add, (void *)fake1, (void **)&g_o1, 0);
	TEST_REQUIRE(h && g_o1, "single hook");
	TEST_REQUIRE(call_add(2, 3) == 15, "single hooked value");
	TEST_REQUIRE(g_h1 >= 1, "single not entered");
	TEST_REQUIRE(gpwn_multi_count(h) == 1 && gpwn_multi_total((void *)victim_add) == 1,
		"single count");
	TEST_REQUIRE(gpwn_multi_last((void *)victim_add) == h, "single last");
	TEST_REQUIRE(!gpwn_multi_prev(h) && !gpwn_multi_next(h), "single walk");
	TEST_REQUIRE(gpwn_multi_old_func(h) == gpwn_multi_orig_func(h), "single old != orig");
	TEST_REQUIRE(gpwn_multi_orig_func(h) != 0, "single no orig");
	b = gpwn_multi_backups(h, &len);
	TEST_REQUIRE(b && len && len <= 32, "single backups");
	TEST_REQUIRE(gpwn_multi_disable(h), "single disable");
	TEST_REQUIRE(call_add(2, 3) == 5, "single disabled value");
	TEST_REQUIRE(gpwn_multi_enable(h), "single enable");
	TEST_REQUIRE(call_add(2, 3) == 15, "single re-enabled value");
	TEST_REQUIRE(gpwn_multi_delete(h), "single delete");
	TEST_REQUIRE(call_add(2, 3) == 5, "single restored");
	TEST_REQUIRE(gpwn_multi_total((void *)victim_add) == 0, "single total after delete");
	return 0;
}

static int test_chain(void)
{
	hook_handle *h1;
	hook_handle *h2;
	hook_handle *h3;

	gpwn_multi_delete_all((void *)victim_add);
	g_h1 = g_h2 = g_h3 = 0;
	g_o1 = g_o2 = g_o3 = 0;
	h1 = gpwn_multi_hook((void *)victim_add, (void *)fake1, (void **)&g_o1, 0);
	h2 = gpwn_multi_hook((void *)victim_add, (void *)fake2, (void **)&g_o2, 0);
	h3 = gpwn_multi_hook((void *)victim_add, (void *)fake3, (void **)&g_o3, 0);
	TEST_REQUIRE(h1 && h2 && h3, "chain hook");
	TEST_REQUIRE(gpwn_multi_total((void *)victim_add) == 3, "chain total");
	TEST_REQUIRE(gpwn_multi_count(h1) == 1 && gpwn_multi_count(h2) == 2
		&& gpwn_multi_count(h3) == 3, "chain count");
	TEST_REQUIRE(!gpwn_multi_prev(h1) && !gpwn_multi_next(h3), "chain ends");
	TEST_REQUIRE(gpwn_multi_next(h1) == h2 && gpwn_multi_prev(h3) == h2
		&& gpwn_multi_next(h2) == h3 && gpwn_multi_prev(h2) == h1, "chain links");
	TEST_REQUIRE(gpwn_multi_last((void *)victim_add) == h3, "chain last");
	TEST_REQUIRE(gpwn_multi_orig_func(h1) == gpwn_multi_orig_func(h2)
		&& gpwn_multi_orig_func(h2) == gpwn_multi_orig_func(h3)
		&& gpwn_multi_orig_func(h1), "chain orig");
	TEST_REQUIRE(gpwn_multi_old_func(h1) == gpwn_multi_orig_func(h1), "chain old h1");
	TEST_REQUIRE(gpwn_multi_old_func(h2) == (void *)fake1, "chain old h2");
	TEST_REQUIRE(gpwn_multi_old_func(h3) == (void *)fake2, "chain old h3");
	TEST_REQUIRE(call_add(2, 3) == 5 + 10 + 100 + 1000, "chain hooked value");
	TEST_REQUIRE(g_h1 && g_h2 && g_h3, "chain not all entered");
	TEST_REQUIRE(gpwn_multi_disable(h2), "chain disable mid");
	TEST_REQUIRE(call_add(2, 3) == 5 + 10 + 1000, "chain disabled mid value");
	TEST_REQUIRE(gpwn_multi_enable(h2), "chain enable mid");
	TEST_REQUIRE(call_add(2, 3) == 5 + 10 + 100 + 1000, "chain re-enabled value");
	gpwn_multi_disable_all((void *)victim_add);
	TEST_REQUIRE(call_add(2, 3) == 5, "chain disable_all value");
	gpwn_multi_enable_all((void *)victim_add);
	TEST_REQUIRE(call_add(2, 3) == 5 + 10 + 100 + 1000, "chain enable_all value");
	TEST_REQUIRE(gpwn_multi_delete(h2), "chain delete mid");
	TEST_REQUIRE(gpwn_multi_total((void *)victim_add) == 2, "chain total after del");
	TEST_REQUIRE(gpwn_multi_next(h1) == h3 && gpwn_multi_prev(h3) == h1, "chain relink");
	TEST_REQUIRE(gpwn_multi_old_func(h3) == (void *)fake1, "chain old after del");
	TEST_REQUIRE(call_add(2, 3) == 5 + 10 + 1000, "chain value after del");
	gpwn_multi_delete_all((void *)victim_add);
	TEST_REQUIRE(call_add(2, 3) == 5, "chain restored");
	TEST_REQUIRE(gpwn_multi_total((void *)victim_add) == 0, "chain total after nuke");
	return 0;
}

static int test_delete_head(void)
{
	hook_handle *h1;
	hook_handle *h2;

	gpwn_multi_delete_all((void *)victim_add);
	g_h1 = g_h2 = 0;
	g_o1 = g_o2 = 0;
	h1 = gpwn_multi_hook((void *)victim_add, (void *)fake1, (void **)&g_o1, 0);
	h2 = gpwn_multi_hook((void *)victim_add, (void *)fake2, (void **)&g_o2, 0);
	TEST_REQUIRE(h1 && h2, "delhead hook");
	TEST_REQUIRE(gpwn_multi_delete(h1), "delhead delete");
	TEST_REQUIRE(gpwn_multi_total((void *)victim_add) == 1, "delhead total");
	TEST_REQUIRE(call_add(2, 3) == 5 + 100, "delhead value");
	gpwn_multi_delete_all((void *)victim_add);
	TEST_REQUIRE(call_add(2, 3) == 5, "delhead restored");
	return 0;
}

static int test_shared_site(void)
{
	int (*inline_orig)(int, int) = 0;
	int (*volatile vmul)(int, int) = victim_mul;
	hook_handle *in;
	hook_handle *m;

	gpwn_multi_delete_all((void *)victim_mul);
	g_h1 = g_h2 = 0;
	g_o1 = g_o2 = 0;
	TEST_REQUIRE(vmul(2, 3) == 6, "shared baseline");
	in = hook_addr((void *)victim_mul, (void *)fake1, (void **)&inline_orig, 0);
	TEST_REQUIRE(in && inline_orig, "shared inline hook");
	g_o1 = inline_orig;
	TEST_REQUIRE(vmul(2, 3) == 16, "shared inline value");
	TEST_REQUIRE(gpwn_multi_total((void *)victim_mul) == 1, "shared total 1");
	m = gpwn_multi_hook((void *)victim_mul, (void *)fake2, (void **)&g_o2, 0);
	TEST_REQUIRE(m && g_o2, "shared multi hook");
	TEST_REQUIRE(gpwn_multi_total((void *)victim_mul) == 2, "shared total 2");
	TEST_REQUIRE(gpwn_multi_old_func(m) == (void *)fake1, "shared old");
	TEST_REQUIRE(gpwn_multi_orig_func(m) == gpwn_multi_orig_func(in), "shared orig");
	TEST_REQUIRE(vmul(2, 3) == 116, "shared stacked value");
	TEST_REQUIRE(gpwn_multi_delete(m), "shared delete multi");
	TEST_REQUIRE(gpwn_multi_total((void *)victim_mul) == 1, "shared total after del");
	TEST_REQUIRE(vmul(2, 3) == 16, "shared inline survives");
	TEST_REQUIRE(rm_hook(in), "shared rm inline");
	TEST_REQUIRE(vmul(2, 3) == 6, "shared restored");
	TEST_REQUIRE(gpwn_multi_total((void *)victim_mul) == 0, "shared total 0");
	return 0;
}

TEST_MAIN("multihook",
	TEST_CASE(test_supported),
	TEST_CASE(test_null_args),
	TEST_CASE(test_single),
	TEST_CASE(test_chain),
	TEST_CASE(test_delete_head),
	TEST_CASE(test_shared_site))
