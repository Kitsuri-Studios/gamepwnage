#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>

#include "memscan.h"
#include "tester/suite.h"

static int test_bad_and_null(void)
{
	TEST_REQUIRE(!sigscan_setup("ZZ ZZ", 0, 0), "sigscan bad sig passed");
	TEST_REQUIRE(!sigscan_setup(0, 0, 0), "sigscan null sig passed");
	TEST_REQUIRE(!sigscan_setup("", 0, 0), "sigscan empty sig passed");
	TEST_REQUIRE(get_sigscan_result(0) == (void *)-1, "sigscan null handle");
	TEST_REQUIRE(sigscan_status(0) == -1, "sigscan null status");
	sigscan_cleanup(0);
	return 0;
}

static int test_find_blob(void)
{
	size_t ps = (size_t)sysconf(_SC_PAGESIZE);
	uint8_t *reg = mmap(0, ps * 2, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uint8_t blob[32];
	uint8_t *plant;
	char sigstr[128];
	sigscan_handle *h;
	void *r = 0;
	int found = 0;
	int i;
	int n = 0;
	uint32_t st = 0x9e3779b9u;
	static const uint8_t mark[8] = {0x47, 0x50, 0x57, 0x4e, 0x54, 0x45, 0x53, 0x54};

	TEST_REQUIRE(reg != MAP_FAILED, "sigscan mmap");
	memcpy(blob, mark, 8);
	for (i = 8; i < 32; i++) {
		st ^= st << 13;
		st ^= st >> 17;
		st ^= st << 5;
		blob[i] = (uint8_t)(st >> ((i % 4) * 8));
	}
	plant = reg + 1024;
	memcpy(plant, blob, sizeof(blob));
	for (i = 0; i < 32; i++)
		n += snprintf(sigstr + n, sizeof(sigstr) - (size_t)n,
			"%s%02X", i ? " " : "", blob[i]);

	h = sigscan_setup(sigstr, 0, 0);
	TEST_REQUIRE(h != 0, "sigscan setup");
	for (i = 0; i < 16 && r != (void *)-1; i++) {
		r = get_sigscan_result(h);
		if (r == (void *)plant) {
			found = 1;
			break;
		}
	}
	sigscan_cleanup(h);
	TEST_REQUIRE(found, "sigscan miss");

	{
		uint8_t sig[4] = {blob[8], blob[9], 0x00, blob[11]};
		uint8_t mask[4] = {0xff, 0xff, 0x00, 0xff};
		found = 0;
		r = 0;
		h = sigscan_setup_raw(sig, mask, 4, 0, 0);
		TEST_REQUIRE(h != 0, "sigscan raw setup");
		for (i = 0; i < 64 && r != (void *)-1; i++) {
			r = get_sigscan_result(h);
			if (r == (void *)(plant + 8)) {
				found = 1;
				break;
			}
		}
		sigscan_cleanup(h);
		TEST_REQUIRE(found, "sigscan raw miss");
	}
	munmap(reg, ps * 2);
	return 0;
}

static int test_nibble_wildcard(void)
{
	size_t ps = (size_t)sysconf(_SC_PAGESIZE);
	uint8_t *reg = mmap(0, ps, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uint8_t *plant;
	uint8_t blob[4] = { 0xab, 0xcd, 0xef, 0x12 };
	sigscan_handle *h;
	void *r;
	int found = 0;

	TEST_REQUIRE(reg != MAP_FAILED, "nibble mmap");
	plant = reg + 128;
	memcpy(plant, blob, sizeof(blob));
	h = sigscan_setup("AB C? EF 12", 0, 0);
	TEST_REQUIRE(h != 0, "nibble setup");
	for (int i = 0; i < 16; i++) {
		r = get_sigscan_result(h);
		if (r == (void *)-1)
			break;
		if (r == (void *)plant) {
			found = 1;
			break;
		}
	}
	TEST_REQUIRE(sigscan_status(h) == 1, "nibble scan status");
	sigscan_cleanup(h);
	munmap(reg, ps);
	TEST_REQUIRE(found, "nibble wildcard miss");
	return 0;
}

static int test_exec_finds_every_hit(void)
{
#if defined(__aarch64__)
	static const size_t offsets[] = {64, 72, 256};
#else
	static const size_t offsets[] = {64, 74, 256};
#endif
	enum { HITS = sizeof(offsets) / sizeof(offsets[0]) };
	/* volatile keeps the finished pattern out of this binary's own code */
	volatile uint8_t seed = 0x91;
	uint8_t mark[8];
	uint8_t mask[8];
	size_t ps = (size_t)sysconf(_SC_PAGESIZE);
	uint8_t *code = mmap(0, ps, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	sigscan_handle *h;

	TEST_REQUIRE(code != MAP_FAILED, "exec mmap");
	for (size_t i = 0; i < sizeof(mark); i++) {
		mark[i] = (uint8_t)(seed + i * 0x3b);
		mask[i] = 0xff;
	}
	for (size_t i = 0; i < HITS; i++)
		memcpy(code + offsets[i], mark, sizeof(mark));
	TEST_REQUIRE(mprotect(code, ps, PROT_READ | PROT_EXEC) == 0,
		"exec mprotect");
	h = sigscan_setup_raw(mark, mask, sizeof(mark), 0, GPWN_SIGSCAN_XMEM);
	TEST_REQUIRE(h != 0, "exec setup");
	for (size_t i = 0; i < HITS; i++)
		TEST_REQUIRE(get_sigscan_result(h) == (void *)(code + offsets[i]),
			"exec scan skipped a hit");
	TEST_REQUIRE(get_sigscan_result(h) == (void *)-1, "exec scan extra hit");
	sigscan_cleanup(h);
	munmap(code, ps);
	return 0;
}

/* long enough for the widest SIMD compare, with junk under the ignored bits */
static int test_raw_partial_mask(void)
{
	volatile uint8_t seed = 0x17;
	uint8_t sig[40];
	uint8_t mask[40];
	size_t ps = (size_t)sysconf(_SC_PAGESIZE);
	uint8_t *reg = mmap(0, ps, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uint8_t *plant = reg + 128;
	sigscan_handle *h;
	void *r = 0;

	TEST_REQUIRE(reg != MAP_FAILED, "partial mmap");
	for (size_t i = 0; i < sizeof(sig); i++) {
		plant[i] = (uint8_t)(seed + i * 0x2d);
		mask[i] = i % 3 ? 0xff : 0xf0;
		sig[i] = plant[i] ^ (uint8_t)~mask[i];
	}
	h = sigscan_setup_raw(sig, mask, sizeof(sig), 0, GPWN_SIGSCAN_WMEM);
	TEST_REQUIRE(h != 0, "partial setup");
	while (r != (void *)plant && r != (void *)-1)
		r = get_sigscan_result(h);
	sigscan_cleanup(h);
	munmap(reg, ps);
	TEST_REQUIRE(r == (void *)plant, "ignored signature bits were compared");
	return 0;
}

TEST_MAIN("memscan",
	TEST_CASE(test_bad_and_null),
	TEST_CASE(test_find_blob),
	TEST_CASE(test_nibble_wildcard),
	TEST_CASE(test_exec_finds_every_hit),
	TEST_CASE(test_raw_partial_mask))
