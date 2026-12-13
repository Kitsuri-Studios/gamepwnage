#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dynlib.h"
#include "tester/suite.h"

__attribute__((visibility("default")))
int gpwn_test_main_export(void)
{
	return 42;
}

static int test_guards(void)
{
	TEST_REQUIRE(gpwn_dlsym(NULL, "malloc") == NULL, "null lib accepted");
	TEST_REQUIRE(gpwn_dlsym("", "malloc") == NULL, "empty lib accepted");
	TEST_REQUIRE(gpwn_dlsym("libc.so.6", NULL) == NULL, "null sym accepted");
	TEST_REQUIRE(gpwn_dlsym("libc.so.6", "") == NULL, "empty sym accepted");
	TEST_REQUIRE(gpwn_dlsym("no-such-lib-gpwn.so", "malloc") == NULL,
		"missing lib accepted");
	TEST_REQUIRE(gpwn_dlsym("libc.so.6", "gpwn_no_such_symbol_xyz") == NULL,
		"missing symbol accepted");
	return 0;
}

static int test_malloc(void)
{
	void *sym = gpwn_dlsym("libc.so.6", "malloc");
	void *free_sym = gpwn_dlsym("libc.so.6", "free");
	void *mem;

	TEST_REQUIRE(sym != NULL, "malloc not resolved");
	TEST_REQUIRE(free_sym != NULL, "free not resolved");
	mem = ((void *(*)(size_t))sym)(64);
	TEST_REQUIRE(mem != NULL, "resolved malloc failed");
	memset(mem, 0xa5, 64);
	((void (*)(void *))free_sym)(mem);
	return 0;
}

static int test_ifunc(void)
{
	void *sym = gpwn_dlsym("libc.so.6", "memcpy");
	char src[64];
	char dst[64];

	TEST_REQUIRE(sym != NULL, "memcpy not resolved");
	memset(src, 0x5a, sizeof(src));
	memset(dst, 0, sizeof(dst));
	((void *(*)(void *, const void *, size_t))sym)(dst, src, sizeof(src));
	TEST_REQUIRE(memcmp(src, dst, sizeof(src)) == 0, "ifunc memcpy wrong");
	return 0;
}

static int test_main_executable(void)
{
	char exe[4096];
	ssize_t n;
	const char *base;
	void *sym;

	n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
	TEST_REQUIRE(n > 0, "readlink self exe");
	exe[n] = '\0';
	base = strrchr(exe, '/');
	base = base ? base + 1 : exe;
	sym = gpwn_dlsym(base, "gpwn_test_main_export");
	TEST_REQUIRE(sym != NULL, "main executable symbol not resolved");
	TEST_REQUIRE(sym == (void *)&gpwn_test_main_export, "wrong main exe address");
	TEST_REQUIRE(((int (*)(void))sym)() == 42, "main exe symbol call failed");
	return 0;
}

static int test_versioned_symbol(void)
{
	void *free_sym = gpwn_dlsym("libc.so.6", "free");
	void *malloc_sym = gpwn_dlsym("libc.so.6", "malloc");
	void *mem = NULL;

	TEST_REQUIRE(free_sym != NULL, "free not resolved");
	TEST_REQUIRE(malloc_sym != NULL, "malloc not resolved");
	mem = ((void *(*)(size_t))malloc_sym)(16);
	TEST_REQUIRE(mem != NULL, "malloc failed");
	((void (*)(void *))free_sym)(mem);
	return 0;
}

TEST_MAIN("dynlib_extra",
	TEST_CASE(test_guards),
	TEST_CASE(test_malloc),
	TEST_CASE(test_ifunc),
	TEST_CASE(test_main_executable),
	TEST_CASE(test_versioned_symbol))
