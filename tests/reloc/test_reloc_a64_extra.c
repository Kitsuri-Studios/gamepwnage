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

static int test_a64_branch_outside(void)
{
	uint32_t code[2] = {0x54000040u, 0xd503201fu}; /* b.eq behind the code */
	uint8_t out[64];
	gpwn_reloc_result res;

	TEST_REQUIRE(reloc_aarch64((uintptr_t)code, code, sizeof(code), out, sizeof(out), &res),
		"a64 b.cond reloc failed");
	TEST_REQUIRE(word_at(out, 0) == 0x54000040u, "a64 b.cond taken branch");
	TEST_REQUIRE(word_at(out, 4) == 0x14000005u, "a64 b.cond skip");
	TEST_REQUIRE(qword_at(out, 16) == (uint64_t)(uintptr_t)code + 8,
		"a64 b.cond target");
	TEST_REQUIRE(word_at(out, 24) == 0xd503201fu, "a64 b.cond fallthrough insn");
	return 0;
}

/* run the relocated code from another address than it was written to, which is
 * how the hook engine uses it, and compare with the source */
static int test_a64_stolen_branches_run(void)
{
	enum { INSNS = 6, LAST_ARG = 3 };
	static const struct {
		const char *name;
		uint32_t code[INSNS];
	} cases[] = {
		{ "b forward", {0x14000002, 0xd2800220, 0x91000400, 0xd503201f,
			0xd503201f, 0xd503201f} },
		{ "cbz forward", {0xb4000060, 0xd2800220, 0x91000400, 0x91000800,
			0xd503201f, 0xd503201f} },
		{ "cbnz w backward", {0xd2800061, 0x91001400, 0x51000421,
			0x35ffffc1, 0xd503201f, 0xd503201f} },
		{ "b.eq forward", {0xf100041f, 0x54000060, 0xd2800220, 0x91000400,
			0x91000800, 0xd503201f} },
		{ "tbz forward", {0x36080060, 0xd2800220, 0x91000400, 0x91000800,
			0xd503201f, 0xd503201f} },
		{ "tbnz x bit 63", {0xb7f80040, 0x91000400, 0x91000800, 0xd503201f,
			0xd503201f, 0xd503201f} },
		{ "bl forward", {0xaa1e03e9, 0x94000002, 0xd2800220, 0x91000400,
			0xaa0903fe, 0xd503201f} },
		{ "stolen and outside", {0xb4000060, 0xb4000160, 0x91000400,
			0x91000800, 0xd503201f, 0xd503201f} },
	};
	const uint32_t ret = 0xd65f03c0u;
	size_t ps = (size_t)sysconf(_SC_PAGESIZE);
	uint8_t *src = mmap(0, ps * 2, PROT_READ | PROT_WRITE | PROT_EXEC,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uint8_t *dst = src + ps;

	TEST_REQUIRE(src != MAP_FAILED, "a64 run mmap");
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		const size_t len = sizeof(cases[i].code);
		uint8_t out[256];
		gpwn_reloc_result res;

		memcpy(src, cases[i].code, len);
		for (size_t off = len; off < len + 32; off += 4)
			memcpy(src + off, &ret, 4);
		TEST_REQUIRE(reloc_aarch64((uintptr_t)src, src, len, out,
			sizeof(out), &res), cases[i].name);
		memcpy(dst, out, res.reloc_size);
		memcpy(dst + res.reloc_size, &ret, 4);
		memset(out, 0, sizeof(out));
		__builtin___clear_cache((char *)src, (char *)src + ps * 2);
		for (long arg = 0; arg <= LAST_ARG; arg++)
			TEST_REQUIRE(((long (*)(long))src)(arg)
				== ((long (*)(long))dst)(arg), cases[i].name);
	}
	munmap(src, ps * 2);
	return 0;
}

static int test_a64_adr_into_stolen(void)
{
	uint32_t code[4] = {0x10000040u, 0xd65f03c0u, 0x64636261u, 0u};
	uint32_t self[4] = {0x10000000u, 0xd65f03c0u, 0u, 0u};
	uint8_t out[128];
	gpwn_reloc_result res;

	TEST_REQUIRE(!reloc_aarch64((uintptr_t)code, code, 16, out, sizeof(out), &res),
		"a64 adr to data the hook overwrites");
	TEST_REQUIRE(reloc_aarch64((uintptr_t)self, self, 16, out, sizeof(out), &res),
		"a64 adr to the function itself");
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
	TEST_CASE(test_a64_branch_outside),
	TEST_CASE(test_a64_stolen_branches_run),
	TEST_CASE(test_a64_adr_into_stolen),
	TEST_CASE(test_a64_pool_stop),
	TEST_CASE(test_a64_read_guard))

#else

static int test_a64_only(void)
{
	return 0;
}

TEST_MAIN("reloc-a64-extra", TEST_CASE(test_a64_only))

#endif
