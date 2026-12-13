#pragma once

#include <stdio.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef int (*test_fn)(void);

static inline int test_fail(const char *msg)
{
	fprintf(stderr, "FAIL: %s\n", msg);
	return 1;
}

static inline int test_run(const char *name, test_fn fn)
{
	int rc = fn();
	if (rc)
		fprintf(stderr, "FAIL suite: %s\n", name);
	else
		printf("OK  %s\n", name);
	return rc;
}

#define TEST_REQUIRE(cond, msg) do { \
	if (!(cond)) \
		return test_fail(msg); \
} while (0)

#define TEST_EXPECT(cond, msg) TEST_REQUIRE(cond, msg)

#ifdef __cplusplus
}
#endif
