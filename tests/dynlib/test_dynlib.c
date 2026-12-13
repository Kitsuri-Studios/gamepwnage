#include <stdlib.h>

#include "dynlib.h"
#include "proc.h"
#include "tester/suite.h"

static int test_guards(void)
{
	TEST_REQUIRE(!gpwn_dlsym(0, "malloc") && !gpwn_dlsym("libc.so.6", 0)
		&& !gpwn_dlsym("", "") && !gpwn_dlsym("nope-lib-xyz", "malloc"),
		"dlsym junk passed");
	return 0;
}

static int test_malloc_sym(void)
{
	const char *libs[] = {"libc.so.6", "libc.so", "libc", 0};
	void *found = 0;
	int i;

	for (i = 0; libs[i] && !found; i++) {
		if (get_proc_map_count(libs[i]))
			found = gpwn_dlsym(libs[i], "malloc");
	}
	TEST_REQUIRE(found != 0, "dlsym malloc miss");
#if !defined(__SANITIZE_ADDRESS__)
	{
		void *(*alloc)(size_t) = found;
		void *p = alloc(16);
		TEST_REQUIRE(p != 0, "dlsym malloc call");
		free(p);
	}
#endif
	return 0;
}

TEST_MAIN("dynlib",
	TEST_CASE(test_guards),
	TEST_CASE(test_malloc_sym))
