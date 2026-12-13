#include <string.h>

#include "plthook.h"
#include "tester/suite.h"

int hookme_cmp(const char *a, const char *b);

static int g_plt_hits;
static int (*g_plt_orig)(const char *, const char *);

static int fake_strcmp(const char *a, const char *b)
{
	g_plt_hits++;
	return g_plt_orig(a, b) + 1;
}

static int test_guards(void)
{
	TEST_REQUIRE(!hook_plt("nope-lib-xyz", "strcmp", (void *)fake_strcmp,
		(void **)&g_plt_orig), "plt junk lib passed");
	TEST_REQUIRE(!hook_plt(0, "nope-sym-xyz", (void *)fake_strcmp,
		(void **)&g_plt_orig), "plt junk sym passed");
	return 0;
}

static int test_main_strcmp(void)
{
	volatile char a1[] = "abc";
	volatile char a2[] = "abc";
	volatile char b1[] = "abd";
	int base_eq = strcmp((const char *)a1, (const char *)a2);
	int base_lt = strcmp((const char *)a1, (const char *)b1);
	plthook_handle *h;

	TEST_REQUIRE(base_eq == 0 && base_lt != 0, "plt baseline");
	g_plt_hits = 0;
	g_plt_orig = 0;
	h = hook_plt(0, "strcmp", (void *)fake_strcmp, (void **)&g_plt_orig);
	TEST_REQUIRE(h && g_plt_orig, "plt hook");
	TEST_REQUIRE(strcmp((const char *)a1, (const char *)a2) == base_eq + 1,
		"plt hooked value");
	TEST_REQUIRE(strcmp((const char *)a1, (const char *)b1) == base_lt + 1,
		"plt hooked diff");
	TEST_REQUIRE(g_plt_hits > 0, "plt not entered");
	rm_hook_plt(h);
	rm_hook_plt(0);
	TEST_REQUIRE(strcmp((const char *)a1, (const char *)a2) == base_eq,
		"plt restored");
	return 0;
}

static int test_lib_path(void)
{
	volatile char a1[] = "abc";
	volatile char a2[] = "abc";
	int base_eq = strcmp((const char *)a1, (const char *)a2);
	int base_me = hookme_cmp((const char *)a1, (const char *)a2);
	plthook_handle *h2;

	TEST_REQUIRE(base_me == 0, "plt lib baseline");
	g_plt_hits = 0;
	h2 = hook_plt("libhookme.so", "strcmp", (void *)fake_strcmp,
		(void **)&g_plt_orig);
	TEST_REQUIRE(h2 != 0, "plt lib hook");
	TEST_REQUIRE(hookme_cmp((const char *)a1, (const char *)a2) == base_me + 1,
		"plt lib hooked value");
	TEST_REQUIRE(strcmp((const char *)a1, (const char *)a2) == base_eq,
		"plt lib main untouched");
	TEST_REQUIRE(g_plt_hits > 0, "plt lib not entered");
	rm_hook_plt(h2);
	TEST_REQUIRE(hookme_cmp((const char *)a1, (const char *)a2) == base_me,
		"plt lib restored");
	return 0;
}

TEST_MAIN("plthook",
	TEST_CASE(test_guards),
	TEST_CASE(test_main_strcmp),
	TEST_CASE(test_lib_path))
