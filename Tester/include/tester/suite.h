#pragma once

#include <stddef.h>
#include "assert.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct test_case {
	const char *name;
	test_fn fn;
} test_case;

static inline int test_run_suite(const char *suite, const test_case *cases, size_t count)
{
	int rc = 0;
	size_t i;

	printf("suite %s\n", suite);
	for (i = 0; i < count; i++)
		rc |= test_run(cases[i].name, cases[i].fn);
	if (rc)
		fprintf(stderr, "SOME %s TESTS FAILED\n", suite);
	else
		printf("ALL %s OK\n", suite);
	return rc;
}

#define TEST_CASE(fn) { #fn, fn }

#define TEST_MAIN(suite_name, ...) \
int main(void) \
{ \
	static const test_case cases[] = { __VA_ARGS__ }; \
	return test_run_suite(suite_name, cases, sizeof(cases) / sizeof(cases[0])); \
}

#ifdef __cplusplus
}
#endif
