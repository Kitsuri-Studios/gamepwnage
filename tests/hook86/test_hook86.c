#include <string.h>
#include <unistd.h>
#include <sys/mman.h>

#include "tester/suite.h"

#if !(defined(__x86_64__) || defined(__amd64__) || defined(__i386__) || defined(__x86__))

static int test_skip(void)
{
	return 0;
}

TEST_MAIN("hook86",
	TEST_CASE(test_skip))

#else

#include "arch/x86_decode.h"
#include "hook86.h"
#include "inlinehook.h"
#include "reloc.h"

static int test_decode(void)
{
	gpwn_x86d d;
	uint8_t call[5] = {0xe8, 1, 2, 3, 4};
	uint8_t mov[3] = {0x8b, 0x43, 0x10};
	uint8_t rip[6] = {0x8b, 0x05, 0, 0, 0, 0};
	uint8_t trunc[3] = {0xe9, 1, 2};
	uint8_t f6_imm[3] = {0xf6, 0xc0, 0x12};
	uint8_t f6_noimm[2] = {0xf6, 0xd0};
	uint8_t enter[4] = {0xc8, 0x10, 0x00, 0x02};
	uint8_t a8[2] = {0xa8, 0x7f};
	uint8_t x87[2] = {0xd9, 0xc0};

	TEST_REQUIRE(x86d_decode((uint8_t *)"\x90", 1, 1, &d) == 1, "x86 nop len");
	TEST_REQUIRE(x86d_decode((uint8_t *)"\xc3", 1, 1, &d) == 1, "x86 ret len");
	TEST_REQUIRE(x86d_decode(call, 5, 1, &d) == 5 && d.imm_off == 1
		&& d.imm_size == 4, "x86 call len");
	TEST_REQUIRE(x86d_decode(mov, 3, 1, &d) == 3 && d.modrm_off == 1
		&& d.disp_off == 2 && d.disp_size == 1, "x86 modrm");
	TEST_REQUIRE(x86d_decode(rip, 6, 1, &d) == 6 && d.rip_rel, "x86 riprel 64");
	TEST_REQUIRE(x86d_decode(rip, 6, 0, &d) == 6 && !d.rip_rel, "x86 riprel 32");
	TEST_REQUIRE(x86d_decode(f6_imm, 3, 0, &d) == 3 && d.imm_size == 1,
		"x86 f6 imm");
	TEST_REQUIRE(x86d_decode(f6_noimm, 2, 0, &d) == 2 && d.imm_size == 0,
		"x86 f6 noimm");
	TEST_REQUIRE(x86d_decode(enter, 4, 0, &d) == 4 && d.imm_size == 3,
		"x86 enter");
	TEST_REQUIRE(x86d_decode(a8, 2, 0, &d) == 2 && d.imm_size == 1, "x86 a8");
	TEST_REQUIRE(x86d_decode(x87, 2, 0, &d) == 2 && d.modrm_off == 1, "x86 x87");
	TEST_REQUIRE(!x86d_decode(0, 4, 1, &d)
		&& !x86d_decode((uint8_t *)"\x90", 0, 1, &d), "x86 null passed");
	TEST_REQUIRE(!x86d_decode(trunc, 3, 1, &d), "x86 trunc passed");
	return 0;
}

/* lengths as objdump prints them */
static int test_lengths(void)
{
	enum { X86 = 1, X64 = 2, BOTH = 3 };
	static const struct {
		const char *name;
		uint8_t code[12];
		size_t len;
		int modes;
	} cases[] = {
		{ "je rel32", {0x0f, 0x84, 0x65, 0x1e, 0x07, 0x8c}, 6, BOTH },
		{ "jg rel32 with a sib like byte", {0x0f, 0x8f, 0x04, 0x25, 0, 0}, 6,
			BOTH },
		{ "bswap eax", {0x0f, 0xc8, 0x84, 0x24}, 2, BOTH },
		{ "push fs", {0x0f, 0xa0, 0x84, 0x24}, 2, BOTH },
		{ "shld ebp, esp, cl", {0x0f, 0xa5, 0xe5, 0xc8}, 3, BOTH },
		{ "shld edx, eax, 5", {0x0f, 0xa4, 0xc2, 0x05}, 4, BOTH },
		{ "pshufd xmm0, xmm0, 0", {0x66, 0x0f, 0x70, 0xc0, 0}, 5, BOTH },
		{ "cmpps xmm4, xmm6, 4", {0x0f, 0xc2, 0xe6, 0x04}, 4, BOTH },
		{ "mov cr6, rbp", {0x0f, 0x22, 0x35, 0xed}, 3, BOTH },
		{ "vmovss xmm0, [mem]", {0xc5, 0xfa, 0x10, 0x05, 0, 0, 0, 0}, 8,
			BOTH },
		{ "vzeroupper", {0xc5, 0xf8, 0x77, 0xc3}, 3, BOTH },
		{ "vperm2f128", {0xc4, 0xe3, 0x7d, 0x06, 0xc1, 0x20}, 6, BOTH },
		{ "vaddps zmm", {0x62, 0xf1, 0x7c, 0x48, 0x58, 0xc2}, 6, BOTH },
		{ "les eax, [eax]", {0xc4, 0x00, 0x90}, 2, X86 },
		{ "pusha", {0x60, 0x84, 0x24}, 1, X86 },
		{ "mov eax, [bx+si+4]", {0x67, 0x8b, 0x40, 0x04}, 4, X86 },
		{ "tls call", {0x66, 0x66, 0x48, 0xe8, 1, 2, 3, 4}, 8, X64 },
		{ "xor rax, imm32", {0x66, 0x48, 0x35, 1, 2, 3, 4}, 7, X64 },
		{ "mov eax, moffs with 67", {0x67, 0xa1, 1, 2, 3, 4}, 6, X64 },
	};

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		for (int is_64 = 0; is_64 <= 1; is_64++) {
			gpwn_x86_insn insn;
			gpwn_x86d d;
			size_t cap = sizeof(cases[i].code);

			if (!(cases[i].modes & (is_64 ? X64 : X86)))
				continue;
			TEST_REQUIRE(x86d_decode(cases[i].code, cap, is_64, &d)
				== cases[i].len, cases[i].name);
			TEST_REQUIRE(x86_decode(cases[i].code, cap, is_64, &insn)
				&& insn.len == cases[i].len, cases[i].name);
			TEST_REQUIRE(!x86d_decode(cases[i].code, cases[i].len - 1,
				is_64, &d), cases[i].name);
		}
	}
	return 0;
}

static int (*original)(void);

static int replacement(void)
{
	return original() + 100;
}

static int hook_and_compare(uint8_t *code, const char *name)
{
	int (*fn)(void) = (int (*)(void))code;
	int want = fn();
	hook_handle *h = hook_addr(code, (void *)replacement,
		(void **)&original, 0);

	TEST_REQUIRE(h != 0, name);
	TEST_REQUIRE(original() == want, name);
	TEST_REQUIRE(fn() == want + 100, name);
	TEST_REQUIRE(rm_hook(h), name);
	TEST_REQUIRE(fn() == want, name);
	return 0;
}

static int test_hook_entry_forms(void)
{
	static const uint8_t return_42[] = {0xb8, 42, 0, 0, 0, 0xc3};
	static const uint8_t return_7[] = {0xb8, 7, 0, 0, 0, 0xc3};
	/* xor eax, eax sets ZF in every case, the taken branch goes to +0x40 */
	static const struct {
		const char *name;
		uint8_t code[8];
		size_t len;
	} branches[] = {
		{ "je rel8 taken", {0x31, 0xc0, 0x74, 0x3c}, 4 },
		{ "jne rel8 not taken", {0x31, 0xc0, 0x75, 0x3c}, 4 },
		{ "je rel32 taken", {0x31, 0xc0, 0x0f, 0x84, 0x38, 0, 0, 0}, 8 },
		{ "jne rel32 not taken", {0x31, 0xc0, 0x0f, 0x85, 0x38, 0, 0, 0},
			8 },
		{ "two rel8", {0x31, 0xc0, 0x75, 0x3c, 0x74, 0x3a}, 6 },
		{ "je rel8 inside the stolen bytes", {0x31, 0xc0, 0x74, 0x00}, 4 },
	};
	size_t ps = (size_t)sysconf(_SC_PAGESIZE);
	uint8_t *page = mmap(0, ps, PROT_READ | PROT_WRITE | PROT_EXEC,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	TEST_REQUIRE(page != MAP_FAILED, "entry forms mmap");
	for (size_t i = 0; i < sizeof(branches) / sizeof(branches[0]); i++) {
		memset(page, 0xcc, 128);
		memcpy(page, branches[i].code, branches[i].len);
		memcpy(page + branches[i].len, return_7, sizeof(return_7));
		memcpy(page + 0x40, return_42, sizeof(return_42));
		if (hook_and_compare(page, branches[i].name))
			return 1;
	}
	if (__builtin_cpu_supports("avx")) {
		static const uint8_t vmovd_ret[] = {0xc5, 0xf9, 0x7e, 0xc0, 0xc3};
		uint8_t vmovss[8] = {0xc5, 0xfa, 0x10, 0x05};
		uint32_t disp = sizeof(void *) == 8 ? 0x40 - sizeof(vmovss)
			: (uint32_t)(uintptr_t)(page + 0x40);
		memcpy(vmovss + 4, &disp, sizeof(disp));
		memcpy(page, vmovss, sizeof(vmovss));
		memcpy(page + sizeof(vmovss), vmovd_ret, sizeof(vmovd_ret));
		if (hook_and_compare(page, "vmovss literal"))
			return 1;
	}
	munmap(page, ps);
	return 0;
}

static int test_rip_out_of_range(void)
{
	uint8_t mov_rip[6] = {0x8b, 0x05, 0x10, 0x20, 0, 0};
	uint8_t out[6];
	const uint64_t src = 0x100000000ull;
	int32_t disp;

	if (sizeof(void *) != 8)
		return 0;
	TEST_REQUIRE(x86_reloc(out, (uintptr_t)(src + 0x1000), mov_rip,
		(uintptr_t)src, 6, 1), "near rip reloc");
	memcpy(&disp, out + 2, 4);
	TEST_REQUIRE(disp == 0x1010, "near rip disp");
	TEST_REQUIRE(!x86_reloc(out, (uintptr_t)(src + 0x90000000ull), mov_rip,
		(uintptr_t)src, 6, 1), "far rip disp was truncated");
	return 0;
}

static int test_abs_and_reloc(void)
{
	uint8_t out[14];
	uint8_t src[3] = {0x90, 0x90, 0xc3};
	uint8_t plain[3] = {0};
	uint8_t rs[6] = {0x8b, 0x05, 0, 0, 0, 0};
	uint8_t ro[6] = {0};
	int32_t disp = 0;
#if defined(__x86_64__) || defined(__amd64__)
	uint64_t v = 0;

	TEST_REQUIRE(x86_emit_abs_jump(out, 0x1122334455667788ull) == 14,
		"x86 abs len");
	TEST_REQUIRE(out[0] == 0xff && out[1] == 0x25, "x86 abs bytes");
	memcpy(&v, out + 6, 8);
	TEST_REQUIRE(v == 0x1122334455667788ull, "x86 abs addr");
#else
	uint32_t v = 0;

	TEST_REQUIRE(x86_emit_abs_jump(out, 0x11223344u) == 6, "x86 abs len");
	TEST_REQUIRE(out[0] == 0x68 && out[5] == 0xc3, "x86 abs bytes");
	memcpy(&v, out + 1, 4);
	TEST_REQUIRE(v == 0x11223344u, "x86 abs addr");
#endif
	TEST_REQUIRE(!x86_emit_abs_jump(0, 0), "x86 abs null passed");
	TEST_REQUIRE(x86_reloc(plain, 0x2000, src, 0x1000, 3, 1), "x86 reloc plain");
	TEST_REQUIRE(!memcmp(plain, src, 3), "x86 reloc bytes");
	TEST_REQUIRE(x86_reloc(ro, 0x2000, rs, 0x1000, 6, 1), "x86 reloc rip");
	memcpy(&disp, ro + 2, 4);
	TEST_REQUIRE(disp == (int32_t)(0x1000 - 0x2000), "x86 reloc slide");
	TEST_REQUIRE(!x86_reloc(plain, 0x2000, src, 0x1000, 0, 1)
		&& !x86_reloc(0, 0, src, 0x1000, 3, 1), "x86 reloc junk");
	return 0;
}

static int test_gotpc(void)
{
	size_t ps = (size_t)sysconf(_SC_PAGESIZE);
	uint8_t *page = mmap(0, ps, PROT_READ | PROT_WRITE | PROT_EXEC,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uint8_t out[16];
	uint32_t imm = 0;

	TEST_REQUIRE(page != MAP_FAILED, "gotpc mmap");

	// call+0 pop ebx then add: rewrite call to mov ebx next
	page[0] = 0xe8;
	page[1] = 0;
	page[2] = 0;
	page[3] = 0;
	page[4] = 0;
	page[5] = 0x5b;
	page[6] = 0x81;
	page[7] = 0xc3;
	page[8] = 0x78;
	page[9] = 0x56;
	page[10] = 0x34;
	page[11] = 0x12;

	TEST_REQUIRE(x86_reloc(out, (uintptr_t)page + 0x1000, page,
		(uintptr_t)page, 12, 0), "gotpc callpop reloc");
	TEST_REQUIRE(out[0] == 0xbb, "gotpc mov ebx");
	memcpy(&imm, out + 1, 4);
	TEST_REQUIRE(imm == (uint32_t)((uintptr_t)page + 5), "gotpc pc imm");
	TEST_REQUIRE(out[5] == 0x90, "gotpc pop nop");
	TEST_REQUIRE(out[6] == 0x81 && out[7] == 0xc3, "gotpc add kept");

	// external __x86.get_pc_thunk.bx
	page[0x40] = 0x8b;
	page[0x41] = 0x1c;
	page[0x42] = 0x24;
	page[0x43] = 0xc3;
	{
		int32_t rel = (int32_t)((uintptr_t)(page + 0x40) - ((uintptr_t)page + 5));
		page[0] = 0xe8;
		memcpy(page + 1, &rel, 4);
		page[5] = 0x81;
		page[6] = 0xc3;
		page[7] = 1;
		page[8] = 2;
		page[9] = 3;
		page[10] = 4;
	}
	TEST_REQUIRE(x86_reloc(out, (uintptr_t)page + 0x2000, page,
		(uintptr_t)page, 11, 0), "gotpc thunk reloc");
	TEST_REQUIRE(out[0] == 0xbb, "gotpc thunk mov");
	memcpy(&imm, out + 1, 4);
	TEST_REQUIRE(imm == (uint32_t)((uintptr_t)page + 5), "gotpc thunk imm");
	TEST_REQUIRE(out[5] == 0x81 && out[6] == 0xc3, "gotpc thunk add");

	munmap(page, ps);
	return 0;
}

static int test_live_patch(void)
{
	size_t ps = (size_t)sysconf(_SC_PAGESIZE);
	uint8_t *stub = mmap(0, ps, PROT_READ | PROT_WRITE | PROT_EXEC,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uintptr_t back;

	TEST_REQUIRE(stub != MAP_FAILED, "x86 stub mmap");
	memset(stub, 0x90, 16);
	stub[5] = 0xc3;
	TEST_REQUIRE(!hook_x86(stub, stub, 4), "x86 short passed");
	back = hook_x86(stub, stub, 5);
	TEST_REQUIRE(back == (uintptr_t)stub + 5 && stub[0] == 0xe9, "x86 patch");
	munmap(stub, ps);
	return 0;
}

TEST_MAIN("hook86",
	TEST_CASE(test_decode),
	TEST_CASE(test_lengths),
	TEST_CASE(test_hook_entry_forms),
	TEST_CASE(test_rip_out_of_range),
	TEST_CASE(test_abs_and_reloc),
	TEST_CASE(test_gotpc),
	TEST_CASE(test_live_patch))
#endif
