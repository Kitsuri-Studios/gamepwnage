#include <stdint.h>
#include <stdlib.h>
#include <sys/mman.h>

#include "proc.h"
#include "tester/suite.h"

static int test_map_count(void)
{
	unsigned int n = get_proc_map_count(0);

	TEST_REQUIRE(n > 0, "proc count zero");
	TEST_REQUIRE(get_proc_map_count("libc") > 0, "proc no libc maps");
	return 0;
}

static int test_map_fill(void)
{
	unsigned int n = get_proc_map_count(0);
	proc_map *m;
	unsigned int got;

	m = calloc(n, sizeof(*m));
	TEST_REQUIRE(m != 0, "proc calloc");
	got = get_proc_map(0, m, n);
	free(m);
	TEST_REQUIRE(got > 0, "proc map zero");
	return 0;
}

static int test_prot_and_unmapped(void)
{
	volatile int stacky = 0;
	int p;
	void *un;
	void *mod;

	p = get_prot((uintptr_t)test_prot_and_unmapped);
	TEST_REQUIRE((p & PROT_READ) && (p & PROT_EXEC), "proc code prot");
	p = get_prot((uintptr_t)&stacky);
	TEST_REQUIRE((p & PROT_READ) && (p & PROT_WRITE), "proc stack prot");
	un = find_unmapped((void *)test_prot_and_unmapped, 4096);
	TEST_REQUIRE(un != 0 && (((uintptr_t)un & 0xfffu) == 0), "proc unmapped");
	mod = get_module_addr(0, 0);
	TEST_REQUIRE(mod != 0, "proc module addr");
	return 0;
}

TEST_MAIN("proc",
	TEST_CASE(test_map_count),
	TEST_CASE(test_map_fill),
	TEST_CASE(test_prot_and_unmapped))
