#include <string.h>
#include <unistd.h>
#include <sys/mman.h>

#include "nop.h"
#include "proc.h"
#include "tester/suite.h"

static int test_patch_bytes(void)
{
	size_t ps = (size_t)sysconf(_SC_PAGESIZE);
	uint8_t *scratch = mmap(0, ps, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	int i;

	TEST_REQUIRE(scratch != MAP_FAILED, "nop mmap");
	memset(scratch, 0xcc, ps);
#if defined(__x86_64__) || defined(__amd64__) || defined(__i386__) || defined(__x86__)
	TEST_REQUIRE(patch_nop(scratch, 5), "nop x86");
	for (i = 0; i < 5; i++)
		TEST_REQUIRE(scratch[i] == 0x90, "nop x86 bytes");
#elif defined(__aarch64__)
	{
		static const uint8_t n[4] = {0x1f, 0x20, 0x03, 0xd5};
		TEST_REQUIRE(patch_nop(scratch, 8), "nop a64");
		TEST_REQUIRE(!memcmp(scratch, n, 4) && !memcmp(scratch + 4, n, 4),
			"nop a64 bytes");
		TEST_REQUIRE(!patch_nop(scratch, 6), "nop a64 bad len passed");
	}
#elif defined(__arm__)
	{
		static const uint8_t n[4] = {0x00, 0x00, 0xa0, 0xe1};
		TEST_REQUIRE(patch_nop(scratch, 4), "nop a32");
		TEST_REQUIRE(!memcmp(scratch, n, 4), "nop a32 bytes");
		TEST_REQUIRE(!patch_nop(scratch, 6), "nop a32 bad len passed");
	}
#endif
	{
		void *un = find_unmapped(scratch, ps);
		if (un)
			TEST_REQUIRE(!patch_nop(un, 16), "nop unmapped passed");
	}
	munmap(scratch, ps);
	return 0;
}

TEST_MAIN("nop",
	TEST_CASE(test_patch_bytes))
