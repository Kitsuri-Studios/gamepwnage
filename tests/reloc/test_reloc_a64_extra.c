#include <string.h>
#include <stdint.h>
#include <sys/mman.h>
#include <unistd.h>

#include "reloc.h"
#include "tester/suite.h"

#if defined(__aarch64__)

static uint32_t word_at(const uint8_t *out, size_t off)
{
	uint32_t w;

	memcpy(&w, out + off, 4);
	return w;
}

static uint64_t qword_at(const uint8_t *out, size_t off)
{
	uint64_t v;

	memcpy(&v, out + off, 8);
	return v;
}

static int test_a64_bl_shell(void)
{
	uint32_t code = 0x94000010u;
	uint8_t out[64];
	gpwn_reloc_result res;

	memset(out, 0, sizeof(out));
	memset(&res, 0, sizeof(res));
	TEST_REQUIRE(reloc_aarch64((uintptr_t)&code, &code, 4, out, sizeof(out), &res),
		"a64 bl reloc failed");
	TEST_REQUIRE(res.orig_size == 4 && res.reloc_size == 20, "a64 bl sizes");
	TEST_REQUIRE(word_at(out, 0) == 0x58000071u, "a64 bl ldr x17");
	TEST_REQUIRE(word_at(out, 4) == 0xd63f0220u, "a64 bl must use blr");
	TEST_REQUIRE(word_at(out, 8) == 0x14000003u, "a64 bl return skip");
	TEST_REQUIRE(qword_at(out, 12) == (uint64_t)(uintptr_t)&code + 0x40,
		"a64 bl target");
	return 0;
}

static int test_a64_intra_branch(void)
{
	uint32_t code[3] = {0x14000002u, 0xd503201fu, 0xd503201fu};
	uint8_t out[64];
	gpwn_reloc_result res;

	memset(out, 0, sizeof(out));
	memset(&res, 0, sizeof(res));
	TEST_REQUIRE(reloc_aarch64((uintptr_t)code, code, sizeof(code), out, sizeof(out), &res),
		"a64 intra branch reloc failed");
	TEST_REQUIRE(res.orig_size == 12 && res.reloc_size == 24, "a64 intra sizes");
	TEST_REQUIRE(word_at(out, 0) == 0x58000051u, "a64 intra ldr");
	TEST_REQUIRE(word_at(out, 4) == 0xd61f0220u, "a64 intra br");
	TEST_REQUIRE(qword_at(out, 8) == (uint64_t)(uintptr_t)out + 20,
		"a64 forward branch must target the relocated copy");
	TEST_REQUIRE(word_at(out, 16) == 0xd503201fu, "a64 intra first nop");
	TEST_REQUIRE(word_at(out, 20) == 0xd503201fu, "a64 intra second nop");
	return 0;
}

static int test_a64_back_branch(void)
{
	uint32_t code[2] = {0xd503201fu, 0x17ffffffu};
	uint8_t out[64];
	gpwn_reloc_result res;

	memset(out, 0, sizeof(out));
	memset(&res, 0, sizeof(res));
	TEST_REQUIRE(reloc_aarch64((uintptr_t)code, code, sizeof(code), out, sizeof(out), &res),
		"a64 back branch reloc failed");
	TEST_REQUIRE(qword_at(out, 12) == (uint64_t)(uintptr_t)out,
		"a64 backward branch must target the relocated copy");
	return 0;
}

static int test_a64_cond_branch_label(void)
{
	uint32_t code[3] = {0x54000040u, 0xd2800220u, 0xd2800440u};
	uint8_t out[64];
	gpwn_reloc_result res;

	memset(out, 0, sizeof(out));
	memset(&res, 0, sizeof(res));
	TEST_REQUIRE(reloc_aarch64((uintptr_t)code, code, sizeof(code), out, sizeof(out), &res),
		"a64 b.cond reloc failed");
	TEST_REQUIRE(word_at(out, 0) == 0x54000040u, "a64 b.cond taken branch");
	TEST_REQUIRE(word_at(out, 4) == 0x14000005u, "a64 b.cond skip");
	TEST_REQUIRE(qword_at(out, 16) == (uint64_t)(uintptr_t)out + 28,
		"a64 b.cond target must be the relocated copy");
	TEST_REQUIRE(word_at(out, 24) == 0xd2800220u, "a64 b.cond fallthrough insn");
	return 0;
}

static int test_a64_pool_stop(void)
{
	uint32_t code[4] = {0x58000040u, 0x14000002u, 0x11223344u, 0x55667788u};
	uint8_t out[64];
	gpwn_reloc_result res;

	memset(out, 0, sizeof(out));
	memset(&res, 0, sizeof(res));
	TEST_REQUIRE(reloc_aarch64((uintptr_t)code, code, 12, out, sizeof(out), &res),
		"a64 pool reloc failed");
	TEST_REQUIRE(res.orig_size == 12, "a64 pool orig size");
	TEST_REQUIRE(res.reloc_size == 32, "a64 pool must stop before the data");
	TEST_REQUIRE(word_at(out, 0) == 0x58000040u, "a64 pool inline ldr");
	TEST_REQUIRE(word_at(out, 1 * 4) == 0x14000003u, "a64 pool inline skip");
	TEST_REQUIRE(word_at(out, 2 * 4) == 0x11223344u, "a64 pool low word");
	TEST_REQUIRE(word_at(out, 3 * 4) == 0x55667788u, "a64 pool high word");
	TEST_REQUIRE(word_at(out, 4 * 4) == 0x58000051u, "a64 pool next insn");
	TEST_REQUIRE(qword_at(out, 24) == (uint64_t)(uintptr_t)code + 0xcu,
		"a64 pool branch target");

	memset(out, 0, sizeof(out));
	memset(&res, 0, sizeof(res));
	TEST_REQUIRE(reloc_aarch64((uintptr_t)code, code, 16, out, sizeof(out), &res),
		"a64 pool wide reloc failed");
	TEST_REQUIRE(res.orig_size == 16 && res.reloc_size == 32,
		"a64 window ending inside the pool must stay consistent");
	return 0;
}

static int test_a64_read_guard(void)
{
	long page = sysconf(_SC_PAGESIZE);
	uint8_t *mem;
	uint8_t *src;
	uint32_t ldr = 0x58000040u;
	uint32_t b = 0x14000000u;
	uint8_t out[64];
	gpwn_reloc_result res;
	int ok;

	if (page <= 0)
		return test_fail("a64 read guard: page size");
	mem = mmap(0, (size_t)page * 2, PROT_READ | PROT_WRITE | PROT_EXEC,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (mem == MAP_FAILED)
		return test_fail("a64 read guard: mmap");
	src = mem + page - 12;
	memset(src, 0, 12);
	memcpy(src, &ldr, 4);
	memcpy(src + 4, &b, 4);
	if (munmap(mem + page, (size_t)page) != 0) {
		munmap(mem, (size_t)page);
		return test_fail("a64 read guard: munmap");
	}
	memset(out, 0, sizeof(out));
	memset(&res, 0, sizeof(res));
	ok = reloc_aarch64((uintptr_t)src, src, 12, out, sizeof(out), &res);
	munmap(mem, (size_t)page);
	TEST_REQUIRE(!ok, "a64 must fail cleanly on an unreadable literal");
	return 0;
}

TEST_MAIN("reloc-a64-extra",
	TEST_CASE(test_a64_bl_shell),
	TEST_CASE(test_a64_intra_branch),
	TEST_CASE(test_a64_back_branch),
	TEST_CASE(test_a64_cond_branch_label),
	TEST_CASE(test_a64_pool_stop),
	TEST_CASE(test_a64_read_guard))

#else

static int test_a64_only(void)
{
	return 0;
}

TEST_MAIN("reloc-a64-extra", TEST_CASE(test_a64_only))

#endif
