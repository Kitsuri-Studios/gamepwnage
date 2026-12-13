#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "derive.h"
#include "mem.h"
#include "proc.h"
#include "reloc.h"
#include "arch/x86_decode.h"
#include "arch/arm_decode.h"
#include "tester/suite.h"

#if defined(__x86_64__) || defined(__amd64__) || defined(__i386__) || defined(__x86__)
#define GPWN_HAVE_X86D 1
#endif

#if defined(__x86_64__) || defined(__amd64__)
#include "hook86.h"
#define GPWN_HAVE_X86HOOK 1
#endif

#if defined(__x86_64__) || defined(__amd64__) || defined(__i386__) || defined(__x86__)
#define GPWN_PAT_RET ".byte 0xc3\n"
#elif defined(__aarch64__)
#define GPWN_PAT_RET ".inst 0xd65f03c0\n"
#elif defined(__arm__)
#define GPWN_PAT_RET ".inst 0x4770\n"
#endif

__asm__(
".pushsection .text\n"
".globl gpwn_pat_blob\n"
"gpwn_pat_blob:\n"
".byte 0x6b,0xa7,0x3c,0xd1,0x84,0x5e,0xf2,0x09\n"
GPWN_PAT_RET
".popsection\n");
extern const unsigned char gpwn_pat_blob[];

static int check_x86_mov_len(void)
{
	uint8_t code[] = { 0xb8, 0x44, 0x33, 0x22, 0x11 };
	gpwn_x86_insn insn;

	memset(&insn, 0, sizeof(insn));
	TEST_REQUIRE(x86_decode(code, sizeof(code), 1, &insn), "mov decode failed");
	TEST_REQUIRE(insn.len == 5, "mov eax,imm32 length");
	return 0;
}

static int check_x86_push_len(void)
{
	uint8_t code[] = { 0x68, 0x44, 0x33, 0x22, 0x11 };
	gpwn_x86_insn insn;

	memset(&insn, 0, sizeof(insn));
	TEST_REQUIRE(x86_decode(code, sizeof(code), 1, &insn), "push decode failed");
	TEST_REQUIRE(insn.len == 5, "push imm32 length");
	return 0;
}

static int check_x86_add_len(void)
{
	uint8_t code[] = { 0x05, 0x44, 0x33, 0x22, 0x11 };
	gpwn_x86_insn insn;

	memset(&insn, 0, sizeof(insn));
	TEST_REQUIRE(x86_decode(code, sizeof(code), 1, &insn), "add decode failed");
	TEST_REQUIRE(insn.len == 5, "add eax,imm32 length");
	return 0;
}

#ifdef GPWN_HAVE_X86D
static int check_x86_sib_base(void)
{
	uint8_t code[] = { 0x48, 0x8b, 0x04, 0x25, 0x78, 0x56, 0x34, 0x12 };
	gpwn_x86d insn;

	memset(&insn, 0, sizeof(insn));
	TEST_REQUIRE(x86d_decode(code, sizeof(code), 1, &insn), "sib decode failed");
	TEST_REQUIRE(insn.len == 8, "sib length");
	TEST_REQUIRE(!insn.rip_rel, "sib base 5 is absolute");
	return 0;
}
#endif

static int check_x86_syscall_len(void)
{
	uint8_t code[8] = { 0x0f, 0x05, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90 };
	gpwn_x86_insn insn;

	memset(&insn, 0, sizeof(insn));
	TEST_REQUIRE(x86_decode(code, sizeof(code), 1, &insn), "syscall decode failed");
	TEST_REQUIRE(insn.len == 2, "syscall length");
	return 0;
}

static int check_thumb_adr_target(void)
{
	TEST_REQUIRE(t32_adr_target(0xf20f, 0x0000, 0x1002) == 0x1004,
		"thumb adr target alignment");
	TEST_REQUIRE(t32_ldr_lit_target(0xf8df, 0x1004, 0x1002) == 0x1008,
		"thumb ldr literal alignment");
	return 0;
}

static int check_patch_span(void)
{
	long page = sysconf(_SC_PAGESIZE);
	uint8_t *mem;
	uint32_t value = 0x11223344u;
	int rc = 0;

	mem = mmap(0, (size_t)page * 2, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	TEST_REQUIRE(mem != MAP_FAILED, "span mmap failed");
	if (mprotect(mem, (size_t)page, PROT_READ) != 0
		|| mprotect(mem + page, (size_t)page, PROT_READ | PROT_WRITE) != 0) {
		munmap(mem, (size_t)page * 2);
		return test_fail("span mprotect failed");
	}
	proc_maps_invalidate();
	if ((get_prot((uintptr_t)mem) & PROT_WRITE) != 0
		|| (get_prot((uintptr_t)(mem + page)) & PROT_WRITE) == 0) {
		munmap(mem, (size_t)page * 2);
		return test_fail("span setup wrong");
	}
	if (!write_mem(mem + page - 2, &value, sizeof(value)))
		rc = test_fail("span write failed");
	proc_maps_invalidate();
	if (rc == 0 && (get_prot((uintptr_t)(mem + page)) & PROT_WRITE) == 0)
		rc = test_fail("write_mem cleared the neighbour write bit");
	munmap(mem, (size_t)page * 2);
	return rc;
}

#ifdef GPWN_HAVE_X86HOOK
static int check_x86_hook_range(void)
{
	long page = sysconf(_SC_PAGESIZE);
	uint8_t *mem = mmap(0, (size_t)page, PROT_READ | PROT_WRITE | PROT_EXEC,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	void *far = (void *)0x100000000ULL;
	int ok = 0;

	TEST_REQUIRE(mem != MAP_FAILED, "hook range mmap failed");
	memset(mem, 0x90, 16);
	hook_x86(mem, far, 16);
	if (mem[0] == 0xe9) {
		int32_t rel;
		memcpy(&rel, mem + 1, sizeof(rel));
		ok = (uintptr_t)((int64_t)(uintptr_t)mem + 5 + rel) == (uintptr_t)far;
	} else if (mem[0] == 0xff && mem[1] == 0x25) {
		int32_t disp;
		void *ptr;
		memcpy(&disp, mem + 2, sizeof(disp));
		memcpy(&ptr, mem + 6 + disp, sizeof(ptr));
		ok = ptr == far;
	}
	munmap(mem, (size_t)page);
	TEST_REQUIRE(ok, "hook_x86 wrapped a far target");
	return 0;
}
#endif

static int check_rule_pat_unique(void)
{
	char dir[512];
	char exe[256];
	gpwn_slot slots[] = {
		{ "hit", 0, GPWN_SLOT_REQ },
	};
	gpwn_derive_rule rules[] = {
		{
			.op = GPWN_DRV_BYTE_PAT,
			.flags = GPWN_DRV_F_REQ | GPWN_DRV_F_UNIQUE,
			.out = "hit",
			.str = "6B A7 3C D1 84 5E F2 09",
		},
	};
	gpwn_derive_ctx ctx;
	gpwn_derive_report rep;

	TEST_REQUIRE(GetExePath(dir, sizeof(dir), exe, sizeof(exe)), "exe path failed");
	memset(&ctx, 0, sizeof(ctx));
	memset(&rep, 0, sizeof(rep));
	ctx.isa = GPWN_ISA_X64;
	ctx.lib = exe;
	TEST_REQUIRE(derive_run(&ctx, slots, 1, rules, 1, &rep) == 0
		&& rep.ok, "byte_pat unique miss");
	TEST_REQUIRE(slots[0].addr == (uintptr_t)gpwn_pat_blob, "byte_pat unique hit");
	return 0;
}

#if defined(__arm__)
static int check_arm_branch_patch(void)
{
	uint32_t code = 0x0a000001u;
	uint8_t out[64];
	gpwn_reloc_result res;
	uint32_t word0;
	int32_t imm;
	int32_t at;

	memset(out, 0, sizeof(out));
	memset(&res, 0, sizeof(res));
	TEST_REQUIRE(reloc_arm(0x1000, &code, 4, 0, out, sizeof(out), &res),
		"arm branch reloc failed");
	memcpy(&word0, out, 4);
	imm = (int32_t)(word0 & 0x00ffffffu);
	if (imm & 0x00800000)
		imm |= ~0x00ffffff;
	at = 2 + imm;
	TEST_REQUIRE(at >= 0 && (size_t)(at + 1) <= sizeof(out) / 4,
		"arm branch target out of range");
	{
		uint32_t target;
		memcpy(&target, out + at * 4, 4);
		TEST_REQUIRE((target & 0x0fff0000u) == 0x059f0000u,
			"conditional branch skips the literal load");
	}
	return 0;
}

static int check_arm_call_patch(void)
{
	uint32_t code = 0xeb000000u;
	uint8_t out[64];
	gpwn_reloc_result res;
	uint32_t ldr;
	uint32_t literal;
	unsigned imm12;
	uintptr_t at;

	memset(out, 0, sizeof(out));
	memset(&res, 0, sizeof(res));
	TEST_REQUIRE(reloc_arm(0x1000, &code, 4, 0, out, sizeof(out), &res),
		"arm call reloc failed");
	memcpy(&ldr, out, 4);
	imm12 = ldr & 0xfffu;
	at = (uintptr_t)out + 8 + imm12;
	TEST_REQUIRE(at + 4 <= (uintptr_t)out + sizeof(out), "arm call literal out of range");
	memcpy(&literal, (void *)at, 4);
	TEST_REQUIRE(literal == 0x1008u, "call shell loads the wrong literal");
	return 0;
}

static int check_arm_call_thumb(void)
{
	uint32_t code = 0xfa000000u;
	uint8_t out[64];
	gpwn_reloc_result res;
	uint32_t ldr;
	uint32_t literal;
	unsigned imm12;
	uintptr_t at;

	memset(out, 0, sizeof(out));
	memset(&res, 0, sizeof(res));
	TEST_REQUIRE(reloc_arm(0x1000, &code, 4, 0, out, sizeof(out), &res),
		"arm blx reloc failed");
	memcpy(&ldr, out, 4);
	imm12 = ldr & 0xfffu;
	at = (uintptr_t)out + 8 + imm12;
	TEST_REQUIRE(at + 4 <= (uintptr_t)out + sizeof(out), "arm blx literal out of range");
	memcpy(&literal, (void *)at, 4);
	TEST_REQUIRE(literal == 0x1009u, "blx target lost the thumb bit");
	return 0;
}

static int check_thumb_it_span(void)
{
	uint16_t code[] = { 0xbf08, 0xbf00, 0xbf00, 0xbf00, 0xbf00 };
	size_t len = thumb_steal_len(code, 2, sizeof(code));

	TEST_REQUIRE(len == 4, "it block stole too many instructions");
	return 0;
}
#endif

TEST_MAIN("bugs",
	TEST_CASE(check_x86_mov_len),
	TEST_CASE(check_x86_push_len),
	TEST_CASE(check_x86_add_len),
	TEST_CASE(check_x86_syscall_len),
	TEST_CASE(check_thumb_adr_target),
#ifdef GPWN_HAVE_X86D
	TEST_CASE(check_x86_sib_base),
#endif
#ifdef GPWN_HAVE_X86HOOK
	TEST_CASE(check_x86_hook_range),
#endif
	TEST_CASE(check_rule_pat_unique),
	TEST_CASE(check_patch_span)
#if defined(__arm__)
	, TEST_CASE(check_arm_branch_patch)
	, TEST_CASE(check_arm_call_patch)
	, TEST_CASE(check_arm_call_thumb)
	, TEST_CASE(check_thumb_it_span)
#endif
)
