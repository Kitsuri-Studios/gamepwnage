#include <string.h>
#include <stdio.h>
#include <stdint.h>

#include "extras.h"
#include "logger.h"
#include "tester/suite.h"

typedef struct {
	uint64_t key;
	unsigned id;
} radix_row;

static void span_mark(void *arg, size_t begin, size_t end)
{
	unsigned *buf = arg;

	for (size_t i = begin; i < end; i++)
		buf[i] = 1;
}

static int test_logger(void)
{
	TEST_REQUIRE(!set_log_file(0) && !set_log_file(""),
		"log junk passed");
	TEST_REQUIRE(set_log_file("/tmp/gpwn_test.log"), "log file");
	remove("/tmp/gpwn_test.log");
	TEST_REQUIRE(!set_log_file("/proc/self/mem"), "log bad path ok");
	return 0;
}

static int test_radix(void)
{
	radix_row rows[4] = {
		{ 40, 0 }, { 10, 1 }, { 30, 2 }, { 20, 3 },
	};

	TEST_REQUIRE(radix_u64(rows, 4, sizeof(rows[0]), 0), "radix ok");
	TEST_REQUIRE(rows[0].key == 10 && rows[1].key == 20
		&& rows[2].key == 30 && rows[3].key == 40, "radix order");
	TEST_REQUIRE(!radix_u64(0, 4, 8, 0), "radix null");
	TEST_REQUIRE(radix_u64(rows, 1, sizeof(rows[0]), 0), "radix tiny");
	return 0;
}

static int test_parallel(void)
{
	unsigned marks[64];
	unsigned i;

	memset(marks, 0, sizeof(marks));
	TEST_REQUIRE(cpu_count() >= 1, "cpu count");
	TEST_REQUIRE(parallel_span(64, 4, span_mark, marks), "parallel");
	for (i = 0; i < 64; i++)
		TEST_REQUIRE(marks[i] == 1, "parallel cover");
	return 0;
}

TEST_MAIN("extras",
	TEST_CASE(test_logger),
	TEST_CASE(test_radix),
	TEST_CASE(test_parallel))
