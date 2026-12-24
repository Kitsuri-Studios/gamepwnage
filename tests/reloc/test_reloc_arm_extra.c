#include <string.h>
#include <stdint.h>
#include <sys/mman.h>
#include <unistd.h>

#include "arch/arm_decode.h"
#include "reloc.h"
#include "tester/suite.h"

#if defined(__arm__)

static uint32_t word_at(const uint8_t *out, size_t off)
{
	uint32_t w;

	memcpy(&w, out + off, 4);
	return w;
}

static int test_a32_bl_shell(void)
{
	uint32_t code = 0xeb000000u;
	uint8_t out[64];
	gpwn_reloc_result res;
	uint32_t ldr;
	uint32_t lit;

	memset(out, 0, sizeof(out));
	memset(&res, 0, sizeof(res));
	TEST_REQUIRE(reloc_arm(0x1000, &code, 4, 0, out, sizeof(out), &res),
		"a32 bl reloc failed");
	TEST_REQUIRE(res.orig_size == 4 && res.reloc_size == 16, "a32 bl sizes");
	ldr = word_at(out, 0);
	TEST_REQUIRE((ldr & 0xffff0000u) == 0xe59f0000u, "a32 bl first word is not LDR");
	TEST_REQUIRE((ldr & 0xfffu) == 4, "a32 bl literal offset");
	lit = word_at(out, 12);
	TEST_REQUIRE(lit == 0x1008u, "a32 bl literal must be the branch target");
	TEST_REQUIRE(word_at(out, 4) == 0xe12fff3cu, "a32 bl second word is not BLX");
	TEST_REQUIRE(word_at(out, 8) == 0xea000000u, "a32 bl skip is not B");
	TEST_REQUIRE(word_at(out, 8) != 0x1008u, "a32 bl skip shadowed the literal");
	return 0;
}

static int test_a32_cond_branch_shell(void)
{
	uint32_t code = 0x0a000001u;
	uint8_t out[64];
	gpwn_reloc_result res;

	TEST_REQUIRE(reloc_arm(0x1000, &code, 4, 0, out, sizeof(out), &res),
		"a32 cond branch reloc failed");
	TEST_REQUIRE(res.reloc_size == 12, "a32 cond branch size");
	TEST_REQUIRE(word_at(out, 0) == 0x059ff000u,
		"a32 cond branch is not ldreq pc, [pc]");
	TEST_REQUIRE(word_at(out, 4) == 0xea000000u,
		"a32 cond fallthrough is not B over the literal");
	TEST_REQUIRE(word_at(out, 8) == 0x100cu, "a32 cond literal target");
	return 0;
}

static int test_a32_cond_bl_shell(void)
{
	uint32_t code = 0x0b000001u;
	uint8_t out[64];
	gpwn_reloc_result res;

	TEST_REQUIRE(reloc_arm(0x1000, &code, 4, 0, out, sizeof(out), &res),
		"a32 cond bl reloc failed");
	TEST_REQUIRE(word_at(out, 0) == 0x1a000003u, "a32 cond bl skip is not bne");
	TEST_REQUIRE(word_at(out, 8) == 0xe12fff3cu, "a32 cond bl is not BLX");
	TEST_REQUIRE(word_at(out, 12) == 0xea000000u, "a32 cond bl return skip");
	TEST_REQUIRE(word_at(out, 16) == 0x100cu, "a32 cond bl literal");
	return 0;
}

static int test_a32_blx_immediate(void)
{
	uint32_t code = 0xfa000000u;
	uint32_t hcode = 0xfb000000u;
	uint8_t out[64];
	gpwn_reloc_result res;

	memset(out, 0, sizeof(out));
	memset(&res, 0, sizeof(res));
	TEST_REQUIRE(reloc_arm(0x1000, &code, 4, 0, out, sizeof(out), &res),
		"a32 blx reloc failed");
	TEST_REQUIRE(res.reloc_size == 16, "a32 blx size");
	TEST_REQUIRE(word_at(out, 0) == 0xe59fc004u, "a32 blx shell ldr");
	TEST_REQUIRE(word_at(out, 12) == 0x1009u, "a32 blx lost the thumb bit");
	memset(out, 0, sizeof(out));
	memset(&res, 0, sizeof(res));
	TEST_REQUIRE(reloc_arm(0x1000, &hcode, 4, 0, out, sizeof(out), &res),
		"a32 blx h reloc failed");
	TEST_REQUIRE(word_at(out, 12) == 0x100bu, "a32 blx h bit not preserved");
	return 0;
}

static int test_a32_blx_predicate(void)
{
	TEST_REQUIRE(a32_is_blx_imm(0xfa000000u), "a32 blx predicate");
	TEST_REQUIRE(!a32_is_b_bl(0xfa000000u), "blx must not match the b/bl mask");
	TEST_REQUIRE(!a32_is_bl(0xfb000000u), "blx must not match bl");
	TEST_REQUIRE(a32_is_b_bl(0xea000000u) && !a32_is_bl(0xea000000u), "a32 b");
	TEST_REQUIRE(a32_is_bl(0xeb000000u), "a32 bl");
	return 0;
}

static int test_thumb_it_steal_len(void)
{
	uint16_t code[6] = {
		0xbf00, 0xbf00, 0xbf00, 0xbf00, 0xbf00, 0xbf00
	};
	size_t max_len = sizeof(code);

	code[0] = 0xbf08;
	TEST_REQUIRE(thumb_steal_len(code, 2, max_len) == 4, "it mask 8 length");
	code[0] = 0xbf04;
	TEST_REQUIRE(thumb_steal_len(code, 2, max_len) == 6, "it mask 4 length");
	code[0] = 0xbf02;
	TEST_REQUIRE(thumb_steal_len(code, 2, max_len) == 8, "it mask 2 length");
	code[0] = 0xbf01;
	TEST_REQUIRE(thumb_steal_len(code, 2, max_len) == 10, "it mask 1 length");
	code[0] = 0xbf0c;
	TEST_REQUIRE(thumb_steal_len(code, 2, max_len) == 6, "it mask c length");
	code[0] = 0xbf06;
	TEST_REQUIRE(thumb_steal_len(code, 2, max_len) == 8, "it mask 6 length");
	code[0] = 0xbf00;
	TEST_REQUIRE(thumb_steal_len(code, 2, max_len) == 2, "plain nop length");
	return 0;
}

static int test_thumb_it_reloc(void)
{
	uint16_t code[2] = {0xbf08, 0x4600};
	uint8_t out[64];
	gpwn_reloc_result res;
	uint16_t w0, w1;

	memset(out, 0, sizeof(out));
	memset(&res, 0, sizeof(res));
	TEST_REQUIRE(reloc_arm(0x1000, code, 4, 1, out, sizeof(out), &res),
		"thumb it reloc failed");
	TEST_REQUIRE(res.orig_size == 4 && res.reloc_size == 4, "thumb it sizes");
	memcpy(&w0, out, 2);
	memcpy(&w1, out + 2, 2);
	TEST_REQUIRE(w0 == 0xbf08 && w1 == 0x4600, "thumb it words");
	return 0;
}

static int test_thumb_tbb_tbh(void)
{
	uint16_t tbb[2] = {0xe8df, 0xf000};
	uint16_t tbh[2] = {0xe8df, 0xf010};
	uint8_t out[128];
	gpwn_reloc_result res;
	uint16_t hw[64];
	size_t n;
	size_t i;
	int tbb_byte = 0;
	int tbh_half = 0;

	memset(out, 0, sizeof(out));
	memset(&res, 0, sizeof(res));
	TEST_REQUIRE(reloc_arm(0x1000, tbb, 4, 1, out, sizeof(out), &res),
		"thumb tbb reloc failed");
	n = res.reloc_size / 2;
	memcpy(hw, out, n * 2);
	for (i = 0; i + 1 < n; i++) {
		if (hw[i] == 0xf811 && hw[i + 1] == 0x2000)
			tbb_byte = 1;
		if (hw[i] == 0xf831)
			tbh_half = 1;
	}
	TEST_REQUIRE(tbb_byte, "tbb index must not be scaled in the table address");
	TEST_REQUIRE(!tbh_half, "tbb emitted a halfword load");
	TEST_REQUIRE(hw[n - 1] == 0xbd06, "tbb pops its target into pc");
	memset(out, 0, sizeof(out));
	memset(&res, 0, sizeof(res));
	TEST_REQUIRE(reloc_arm(0x1000, tbh, 4, 1, out, sizeof(out), &res),
		"thumb tbh reloc failed");
	n = res.reloc_size / 2;
	memcpy(hw, out, n * 2);
	for (i = 0; i + 1 < n; i++) {
		if (hw[i] == 0xf831 && hw[i + 1] == 0x2010)
			tbh_half = 1;
	}
	TEST_REQUIRE(tbh_half, "tbh index must be scaled by two");
	return 0;
}

/* every sequence must return the same value from its original and new address */
static int test_a32_pc_operands_run(void)
{
	static const struct {
		const char *name;
		uint32_t words[3];
		size_t n;
	} cases[] = {
		{ "add r0, pc, r0", {0xe08f0000}, 1 },
		{ "add r0, r0, pc", {0xe080000f}, 1 },
		{ "add r0, pc, #16", {0xe28f0010}, 1 },
		{ "sub r0, pc, #16", {0xe24f0010}, 1 },
		{ "mov r0, pc", {0xe1a0000f}, 1 },
		{ "ldr r0, [pc, r0]", {0xe79f0000}, 1 },
		{ "ldr r0, [pc, #4]", {0xe59f0004}, 1 },
		{ "ldrb r0, [pc, #5]", {0xe5df0005}, 1 },
		{ "ldrh r0, [pc, #6]", {0xe1df00b6}, 1 },
		{ "cmp r0, #0; addne r0, pc, #8", {0xe3500000, 0x128f0008}, 2 },
		{ "cmp r0, #0; ldrne r0, [pc, #4]", {0xe3500000, 0x159f0004}, 2 },
		{ "cmp r0, #0; ldreq r0, [pc, r0]", {0xe3500000, 0x079f0000}, 2 },
		{ "add ip, pc, ip", {0xe1a0c000, 0xe08fc00c, 0xe1a0000c}, 3 },
		{ "ldr ip, [pc, ip]", {0xe1a0c000, 0xe79fc00c, 0xe1a0000c}, 3 },
		{ "vldr s0, [pc, #4]; vmov r0, s0", {0xed9f0a01, 0xee100a10}, 2 },
		{ "movw r0, #0xf00f; movt r0, #0xf00f",
			{0xe30f000f, 0xe34f000f}, 2 },
	};
	const uint32_t bx_lr = 0xe12fff1eu;
	size_t ps = (size_t)sysconf(_SC_PAGESIZE);
	uint8_t *src = mmap(0, ps * 2, PROT_READ | PROT_WRITE | PROT_EXEC,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uint8_t *dst = src + ps;

	TEST_REQUIRE(src != MAP_FAILED, "a32 run mmap");
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		size_t len = cases[i].n * 4;
		gpwn_reloc_result res;

		for (size_t at = 0; at < 64; at++)
			src[at] = (uint8_t)(at * 7 + 1);
		memcpy(src, cases[i].words, len);
		memcpy(src + len, &bx_lr, 4);
		TEST_REQUIRE(reloc_arm((uintptr_t)src, src, len, 0, dst, ps, &res),
			cases[i].name);
		memcpy(dst + res.reloc_size, &bx_lr, 4);
		__builtin___clear_cache((char *)src, (char *)src + ps * 2);
		for (int arg = 0; arg <= 16; arg += 4)
			TEST_REQUIRE(((int (*)(int))src)(arg) == ((int (*)(int))dst)(arg),
				cases[i].name);
	}
	munmap(src, ps * 2);
	return 0;
}

enum { MAX_CODE = 32, RET_FILL = 1, LAST_ARG = 16 };

typedef struct {
	const char *name;
	uint8_t code[MAX_CODE];
	size_t len;
	size_t stolen; /* leading bytes that move to the trampoline */
	int flags; /* RET_FILL: bx lr behind the code, else a byte pattern */
} moved_code;

/* Hook the code by hand: relocate into a scratch buffer, copy that to its
 * page, trash the stolen bytes. The results must not change. */
static int check_moved(const moved_code *c, uint8_t *site, uint8_t *page,
	int is_thumb)
{
	int (*fn)(int) = (int (*)(int))((uintptr_t)site | (unsigned)is_thumb);
	int (*moved)(int) = (int (*)(int))((uintptr_t)page | (unsigned)is_thumb);
	const uint32_t ret = is_thumb ? 0x47704770u : 0xe12fff1eu;
	int want[LAST_ARG + 1];
	uint8_t out[256];
	gpwn_reloc_result res;

	for (size_t i = 0; i < 64; i++)
		site[i] = c->flags & RET_FILL ? (uint8_t)(ret >> (i % 4 * 8))
			: (uint8_t)(i * 7 + 1);
	memcpy(site, c->code, c->len);
	if (!(c->flags & RET_FILL))
		memcpy(site + c->len, &ret, is_thumb ? 2 : 4);
	__builtin___clear_cache((char *)site, (char *)site + 64);
	for (int arg = 0; arg <= LAST_ARG; arg += 4)
		want[arg] = fn(arg);

	TEST_REQUIRE(reloc_arm((uintptr_t)site, site, c->stolen, is_thumb, out,
		sizeof(out), &res), c->name);
	TEST_REQUIRE(res.orig_size == c->stolen, c->name);
	TEST_REQUIRE(reloc_arm_emit_jumpback(out, sizeof(out), &res.reloc_size,
		(uintptr_t)site + c->stolen, is_thumb), c->name);
	memcpy(page, out, res.reloc_size);
	memset(site, 0xff, c->stolen);
	__builtin___clear_cache((char *)page, (char *)page + sizeof(out));
	__builtin___clear_cache((char *)site, (char *)site + 64);
	for (int arg = 0; arg <= LAST_ARG; arg += 4)
		TEST_REQUIRE(moved(arg) == want[arg], c->name);
	return 0;
}

#define HW(x) (uint8_t)((x) & 0xff), (uint8_t)((x) >> 8)
#define W32(x) HW((x) & 0xffff), HW((x) >> 16)

static int test_thumb_moved_code_runs(void)
{
	static const moved_code cases[] = {
		{ "ldr r0, [pc, #4]", {HW(0x4801)}, 2, 2, 0 },
		{ "ldr.w r0, [pc, #8]", {HW(0xf8df), HW(0x0008)}, 4, 4, 0 },
		{ "ldr.w r0, [pc, #-4]", {HW(0xbf00), HW(0xbf00), HW(0xf85f),
			HW(0x0004)}, 8, 8, 0 },
		{ "ldrb.w r0, [pc, #5]", {HW(0xf89f), HW(0x0005)}, 4, 4, 0 },
		{ "ldrsb.w r0, [pc, #28]", {HW(0xf99f), HW(0x001c)}, 4, 4, 0 },
		{ "ldrsh.w r0, [pc, #30]", {HW(0xf9bf), HW(0x001e)}, 4, 4, 0 },
		{ "pld [pc, #8]", {HW(0xf89f), HW(0xf008)}, 4, 4, 0 },
		{ "ldr.w ip keeps r3", {HW(0x4603), HW(0xf8df), HW(0xc008),
			HW(0x4463), HW(0x4618)}, 10, 10, 0 },
		{ "add r1, pc keeps ip", {HW(0x4684), HW(0x4479), HW(0x4660)}, 6, 6,
			0 },
		{ "vldr keeps ip", {HW(0x4684), HW(0xed9f), HW(0x0a02), HW(0x4660)},
			8, 8, 0 },
		{ "adr r0, #8", {HW(0xa002)}, 2, 2, 0 },
		{ "adr.w r0, #16", {HW(0xf20f), HW(0x0010)}, 4, 4, 0 },
		{ "adr.w r0, #-16", {HW(0xf2af), HW(0x0010)}, 4, 4, 0 },
		{ "movw r0, #0xf123", {HW(0xf24f), HW(0x1023)}, 4, 4, 0 },
		{ "movt r0, #0xf123", {HW(0xf2cf), HW(0x1023)}, 4, 4, 0 },
		{ "mov r0, pc", {HW(0x4678)}, 2, 2, 0 },
		{ "add r0, pc", {HW(0x4478)}, 2, 2, 0 },
		{ "add ip, pc", {HW(0x4684), HW(0x44fc), HW(0x4660)}, 6, 6, 0 },
		{ "vldr s0, [pc, #8]", {HW(0xed9f), HW(0x0a02), HW(0xee10),
			HW(0x0a10)}, 8, 8, 0 },
		{ "vldr d0, [pc, #8]", {HW(0xed9f), HW(0x0b02), HW(0xec51),
			HW(0x0b10), HW(0x4408)}, 10, 10, 0 },
		{ "ldrd r0, r1, [pc, #8]", {HW(0xe9df), HW(0x0102), HW(0x4408)},
			6, 6, 0 },
		{ "tbb [pc, r0]", {HW(0x0880), HW(0xe8df), HW(0xf000),
			3, 5, 7, 9, 3, 0, HW(0x200a), HW(0x4770), HW(0x200b),
			HW(0x4770), HW(0x200c), HW(0x4770), HW(0x200d), HW(0x4770)},
			28, 6, RET_FILL },
		{ "cbz forward", {HW(0xb100), HW(0x3001), HW(0x3002)}, 6, 6,
			RET_FILL },
		{ "cbnz outside", {HW(0xb930), HW(0x3001)}, 4, 4, RET_FILL },
		{ "beq forward", {HW(0x2804), HW(0xd000), HW(0x3001), HW(0x3002)},
			8, 8, RET_FILL },
		{ "bne outside", {HW(0x2804), HW(0xd104), HW(0x3001)}, 6, 6,
			RET_FILL },
		{ "bne backward", {HW(0x2103), HW(0x3005), HW(0x3901), HW(0xd1fc)},
			8, 8, RET_FILL },
		{ "beq.w forward", {HW(0x2804), HW(0xf000), HW(0x8001), HW(0x3001),
			HW(0x3002)}, 10, 10, RET_FILL },
		{ "b forward", {HW(0xe000), HW(0x3001), HW(0x3002)}, 6, 6,
			RET_FILL },
		{ "b.w forward", {HW(0xf000), HW(0xb801), HW(0x3001), HW(0x3002)},
			8, 8, RET_FILL },
		{ "b.w outside", {HW(0xf000), HW(0xb808), HW(0x3001)}, 6, 6,
			RET_FILL },
		{ "bl forward", {HW(0x4671), HW(0xf000), HW(0xf801), HW(0x3001),
			HW(0x3002), HW(0x468e)}, 12, 12, RET_FILL },
		{ "bl outside", {HW(0x4671), HW(0xf000), HW(0xf808), HW(0x3001),
			HW(0x468e)}, 10, 10, RET_FILL },
		{ "ite eq with ldr", {HW(0x2804), HW(0xbf0c), HW(0x4801),
			HW(0x2007)}, 8, 8, 0 },
		{ "itt ne plain", {HW(0x2804), HW(0xbf1c), HW(0x3001), HW(0x3002)},
			8, 8, RET_FILL },
		{ "it eq with b", {HW(0x2804), HW(0xbf08), HW(0xe004), HW(0x3001)},
			8, 8, RET_FILL },
		{ "it eq with add pc", {HW(0x2804), HW(0xbf08), HW(0x4478)}, 6, 6,
			0 },
	};
	size_t ps = (size_t)sysconf(_SC_PAGESIZE);
	uint8_t *mem = mmap(0, ps * 2, PROT_READ | PROT_WRITE | PROT_EXEC,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	int failed = 0;

	TEST_REQUIRE(mem != MAP_FAILED, "moved mmap");
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		failed |= check_moved(&cases[i], mem + 64, mem + ps, 1);
		failed |= check_moved(&cases[i], mem + 66, mem + ps, 1);
	}
	munmap(mem, ps * 2);
	return failed;
}

static int test_a32_moved_code_runs(void)
{
	static const moved_code cases[] = {
		{ "bne backward", {W32(0xe3a01003), W32(0xe2800005),
			W32(0xe2511001), W32(0x1afffffc)}, 16, 16, RET_FILL },
		{ "beq forward", {W32(0xe3500004), W32(0x0a000000),
			W32(0xe2800001), W32(0xe2800002)}, 16, 16, RET_FILL },
		{ "ldr and add pc keep ip", {W32(0xe1a0c000), W32(0xe59f1004),
			W32(0xe08f2001), W32(0xe1a0000c)}, 16, 16, 0 },
		{ "beq outside keeps ip", {W32(0xe1a0c000), W32(0xe3500004),
			W32(0x0a000002), W32(0xe1a0000c), W32(0xe12fff1e),
			W32(0xe12fff1e), W32(0xe28c0009)}, 28, 12, RET_FILL },
		{ "push and pop pc", {W32(0xe92d4010), W32(0xe8bd8010)}, 8, 8,
			RET_FILL },
	};
	size_t ps = (size_t)sysconf(_SC_PAGESIZE);
	uint8_t *mem = mmap(0, ps * 2, PROT_READ | PROT_WRITE | PROT_EXEC,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	int failed = 0;

	TEST_REQUIRE(mem != MAP_FAILED, "a32 moved mmap");
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
		failed |= check_moved(&cases[i], mem + 64, mem + ps, 0);
	munmap(mem, ps * 2);
	return failed;
}

/* small getters keep their literal inside the bytes a hook overwrites */
static int test_thumb_stolen_literals(void)
{
	static const moved_code cases[] = {
		{ "ldr r0", {HW(0x4800), HW(0x4770), W32(0x12345678)}, 8, 8, 0 },
		{ "ldrsh.w r0", {HW(0xf9bf), HW(0x0004), HW(0x4770), HW(0xbf00),
			HW(0x8765), HW(0xbf00)}, 12, 12, 0 },
		{ "vldr d0", {HW(0xed9f), HW(0x0b02), HW(0xec51), HW(0x0b10),
			HW(0x4408), HW(0x4770), W32(0x11111111), W32(0x22222222)},
			20, 20, 0 },
	};
	size_t ps = (size_t)sysconf(_SC_PAGESIZE);
	uint8_t *mem = mmap(0, ps * 2, PROT_READ | PROT_WRITE | PROT_EXEC,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	int failed = 0;

	TEST_REQUIRE(mem != MAP_FAILED, "stolen literal mmap");
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
		failed |= check_moved(&cases[i], mem + 64, mem + ps, 1);
	munmap(mem, ps * 2);
	return failed;
}

static int test_thumb_refused(void)
{
	static const struct {
		const char *name;
		uint16_t code[4];
	} cases[] = {
		{ "bx pc", {0x4778, 0xbf00, 0xbf00, 0xbf00} },
		{ "add pc, r0", {0x4487, 0xbf00, 0xbf00, 0xbf00} },
		{ "adr to overwritten data", {0xa000, 0x4770, 0x6261, 0x0063} },
		{ "tbb with an overwritten table", {0xe8df, 0xf000, 0x0201, 0xbf00} },
	};

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		uint8_t out[128];
		gpwn_reloc_result res;
		TEST_REQUIRE(!reloc_arm(0x1000, cases[i].code, 8, 1, out,
			sizeof(out), &res), cases[i].name);
	}
	return 0;
}

static int test_a32_pc_operand_refused(void)
{
	const uint32_t ldr_pc_pc_ip = 0xe79ff10cu;
	uint8_t out[64];
	gpwn_reloc_result res;

	TEST_REQUIRE(!reloc_arm(0x1000, &ldr_pc_pc_ip, 4, 0, out, sizeof(out), &res),
		"a jump leaves no room to restore the spilled register");
	return 0;
}

TEST_MAIN("reloc-arm-extra",
	TEST_CASE(test_a32_pc_operands_run),
	TEST_CASE(test_a32_pc_operand_refused),
	TEST_CASE(test_a32_moved_code_runs),
	TEST_CASE(test_thumb_moved_code_runs),
	TEST_CASE(test_thumb_stolen_literals),
	TEST_CASE(test_thumb_refused),
	TEST_CASE(test_a32_bl_shell),
	TEST_CASE(test_a32_cond_branch_shell),
	TEST_CASE(test_a32_cond_bl_shell),
	TEST_CASE(test_a32_blx_immediate),
	TEST_CASE(test_a32_blx_predicate),
	TEST_CASE(test_thumb_it_steal_len),
	TEST_CASE(test_thumb_it_reloc),
	TEST_CASE(test_thumb_tbb_tbh))

#else

static int test_arm_only(void)
{
	return 0;
}

TEST_MAIN("reloc-arm-extra", TEST_CASE(test_arm_only))

#endif
