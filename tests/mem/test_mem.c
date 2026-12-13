#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <limits.h>

#include "mem.h"
#include "proc.h"
#include "tester/suite.h"

static int test_read_write(void)
{
	volatile uint32_t cell = 0xdeadbeefu;
	uint32_t tmp = 0;
	uint32_t nv = 0x12345678u;

	TEST_REQUIRE(read_mem(&tmp, (void *)&cell, sizeof(tmp)) && tmp == 0xdeadbeefu,
		"read_mem");
	TEST_REQUIRE(write_mem((void *)&cell, &nv, sizeof(nv)) && cell == nv,
		"write_mem");
	clear_cache((void *)&cell, (char *)&cell + sizeof(cell));
	return 0;
}

static int test_write_expect(void)
{
	volatile uint32_t cell = 0x11111111u;
	uint32_t want = 0x22222222u;
	uint32_t expect = 0x11111111u;
	uint32_t bad = 0xdeadbeefu;

	TEST_REQUIRE(write_mem_expect((void *)&cell, &want, sizeof(want), &expect),
		"expect write");
	TEST_REQUIRE(cell == want, "expect value");
	TEST_REQUIRE(!write_mem_expect((void *)&cell, &want, sizeof(want), &bad),
		"expect mismatch passed");
	TEST_REQUIRE(!write_mem_expect(0, &want, sizeof(want), &expect),
		"expect null passed");
	return 0;
}

static int test_get_addr(void)
{
	uintptr_t c2 = 0x7777u;
	uintptr_t c1 = (uintptr_t)&c2;
	uintptr_t c0 = (uintptr_t)&c1;
	uintptr_t offs[2] = {0, 0};
	uintptr_t slot[2] = {0xABCDu, 0};
	uintptr_t leaf = (uintptr_t)&slot[0];
	uintptr_t root = (uintptr_t)&leaf;
	uintptr_t off1[1] = {sizeof(uintptr_t)};
	uintptr_t z = 0;
	uintptr_t mid = (uintptr_t)&z;
	uintptr_t top = (uintptr_t)&mid;

	TEST_REQUIRE(get_addr(c0, offs, 2) == c2, "get_addr chain");
	TEST_REQUIRE(get_addr(root, off1, 1) == (uintptr_t)&slot[0] + sizeof(uintptr_t),
		"get_addr offset");
	TEST_REQUIRE(!get_addr(0, offs, 2) && !get_addr(c0, 0, 2)
		&& !get_addr(c0, offs, 0) && !get_addr(c0, offs, -1),
		"get_addr guards");
	TEST_REQUIRE(!get_addr(top, offs, 2), "get_addr null mid");
	return 0;
}

static int test_mmap_near(void)
{
	size_t ps = (size_t)sysconf(_SC_PAGESIZE);
	void *p = mmap_near((void *)test_mmap_near, ps, PROT_READ | PROT_WRITE);
	uint8_t tmp = 0;
	void *best;
	void *skip[1];
	void *next;

	TEST_REQUIRE(p != MAP_FAILED && p != 0, "mmap_near");
	memset(p, 0x41, ps);
	TEST_REQUIRE(read_mem(&tmp, p, 1) && tmp == 0x41, "mmap_near rw");
#if defined(__x86_64__) || defined(__amd64__)
	{
		uintptr_t d = (uintptr_t)p > (uintptr_t)test_mmap_near
			? (uintptr_t)p - (uintptr_t)test_mmap_near
			: (uintptr_t)test_mmap_near - (uintptr_t)p;
		TEST_REQUIRE(d < (uintptr_t)INT32_MAX, "mmap_near far");
	}
#endif
	munmap(p, ps);

	best = find_unmapped((void *)test_mmap_near, ps);
	TEST_REQUIRE(best != 0, "unmapped best");
	skip[0] = best;
	next = find_unmapped_skip((void *)test_mmap_near, ps, skip, 1);
	TEST_REQUIRE(next != best, "unmapped_skip same");
	TEST_REQUIRE(!next || (((uintptr_t)next & (ps - 1)) == 0),
		"unmapped_skip align");
	return 0;
}

static int test_cross_vma(void)
{
	size_t ps = (size_t)sysconf(_SC_PAGESIZE);
	uint8_t *p = mmap(0, ps * 2, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uint32_t src = 0x11223344u;
	uint32_t dst = 0;
	int rc = 0;

	TEST_REQUIRE(p != MAP_FAILED, "cross vma mmap");
	if (mprotect(p, ps, PROT_READ) != 0
		|| mprotect(p + ps, ps, PROT_READ | PROT_WRITE) != 0) {
		munmap(p, ps * 2);
		return test_fail("cross vma mprotect");
	}
	proc_maps_invalidate();
	if (!write_mem(p + ps - 2, &src, sizeof(src)))
		rc = test_fail("cross vma write");
	proc_maps_invalidate();
	if (rc == 0 && (get_prot((uintptr_t)(p + ps)) & PROT_WRITE) == 0)
		rc = test_fail("cross vma write lost neighbour prot");
	if (rc == 0 && !read_mem(&dst, p + ps - 2, sizeof(dst)))
		rc = test_fail("cross vma read");
	proc_maps_invalidate();
	if (rc == 0 && (get_prot((uintptr_t)(p + ps)) & PROT_WRITE) == 0)
		rc = test_fail("cross vma read lost neighbour prot");
	munmap(p, ps * 2);
	return rc;
}

TEST_MAIN("mem",
	TEST_CASE(test_read_write),
	TEST_CASE(test_write_expect),
	TEST_CASE(test_get_addr),
	TEST_CASE(test_mmap_near),
	TEST_CASE(test_cross_vma))
