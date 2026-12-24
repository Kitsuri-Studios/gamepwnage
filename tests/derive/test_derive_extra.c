#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <pthread.h>
#include <dlfcn.h>
#include <sys/mman.h>

#include "derive.h"
#include "fnwalk.h"
#include "xref.h"
#include "proc.h"
#include "arch/decode.h"
#include "tester/suite.h"

static void put_rel32(uint8_t *at, uintptr_t next, uintptr_t target)
{
	int32_t delta = (int32_t)(target - next);

	memcpy(at, &delta, sizeof(delta));
}

static int check_bl_where_span(void)
{
	uint8_t code[64];
	uintptr_t target = (uintptr_t)(code + 40);
	gpwn_slot slots[] = {
		{ "fn", (uintptr_t)code, GPWN_SLOT_HAND | GPWN_SLOT_HIT },
		{ "callee", 0, 0 },
	};
	gpwn_derive_rule rules[] = {
		{
			.op = GPWN_DRV_BL_WHERE,
			.flags = GPWN_DRV_F_REQ | GPWN_DRV_F_PROL,
			.out = "callee",
			.in = "fn",
			.max_fwd = sizeof(code),
		},
	};
	gpwn_derive_ctx ctx;
	gpwn_derive_report rep;
	gpwn_xref refs[8];
	size_t nr;

	memset(code, 0x90, sizeof(code));
	code[0] = 0x55;
	code[1] = 0x48;
	code[2] = 0x89;
	code[3] = 0xe5;
	code[9] = 0xc3;
	code[12] = 0xe8;
	put_rel32(code + 13, (uintptr_t)code + 17, target);
	code[40] = 0x55;
	code[41] = 0x48;
	code[42] = 0x89;
	code[43] = 0xe5;
	nr = fn_bls(code, sizeof(code), GPWN_ISA_X64, refs, 8);
	TEST_REQUIRE(nr == 1 && (uintptr_t)refs[0].target == target,
		"bl_where call beyond span exists");
	memset(&ctx, 0, sizeof(ctx));
	memset(&rep, 0, sizeof(rep));
	ctx.isa = GPWN_ISA_X64;
	ctx.fn_span = sizeof(code);
	TEST_REQUIRE(derive_run(&ctx, slots, 2, rules, 1, &rep) != 0,
		"bl_where expanded past span");
	TEST_REQUIRE(slots[1].addr == 0, "bl_where no expanded hit");
	return 0;
}

static int check_data_ref_span(void)
{
	uint8_t code[64];
	uintptr_t target = (uintptr_t)(code + 40);
	gpwn_slot slots[] = {
		{ "fn", (uintptr_t)code, GPWN_SLOT_HAND | GPWN_SLOT_HIT },
		{ "data", 0, 0 },
	};
	gpwn_derive_rule rules[] = {
		{
			.op = GPWN_DRV_DATA_REF,
			.flags = GPWN_DRV_F_REQ,
			.out = "data",
			.in = "fn",
			.max_fwd = sizeof(code),
		},
	};
	gpwn_derive_ctx ctx;
	gpwn_derive_report rep;
	gpwn_xref refs[8];
	size_t nr;

	memset(code, 0x90, sizeof(code));
	code[0] = 0x55;
	code[1] = 0x48;
	code[2] = 0x89;
	code[3] = 0xe5;
	code[9] = 0xc3;
	code[12] = 0x48;
	code[13] = 0x8b;
	code[14] = 0x05;
	put_rel32(code + 15, (uintptr_t)code + 19, target);
	nr = fn_data_refs(code, sizeof(code), GPWN_ISA_X64, refs, 8);
	TEST_REQUIRE(nr == 1 && (uintptr_t)refs[0].target == target,
		"data ref beyond span exists");
	memset(&ctx, 0, sizeof(ctx));
	memset(&rep, 0, sizeof(rep));
	ctx.isa = GPWN_ISA_X64;
	ctx.fn_span = sizeof(code);
	TEST_REQUIRE(derive_run(&ctx, slots, 2, rules, 1, &rep) != 0,
		"data_ref expanded past span");
	TEST_REQUIRE(slots[1].addr == 0, "data_ref no expanded hit");
	return 0;
}

static int check_cluster_partial(void)
{
	uint8_t code[32];
	uintptr_t one = (uintptr_t)code + 0x100;
	const char *outs[] = { "one", "two" };
	gpwn_slot slots[] = {
		{ "fn", (uintptr_t)code, GPWN_SLOT_HAND | GPWN_SLOT_HIT },
		{ "one", 0, 0 },
		{ "two", 0, 0 },
	};
	gpwn_derive_rule rules[] = {
		{
			.op = GPWN_DRV_CALL_CLUSTER,
			.in = "fn",
			.outs = outs,
			.nouts = 2,
			.max_fwd = sizeof(code),
		},
	};
	gpwn_derive_ctx ctx;
	gpwn_derive_report rep;

	memset(code, 0x90, sizeof(code));
	code[0] = 0xe8;
	put_rel32(code + 1, (uintptr_t)code + 5, one);
	code[5] = 0xc3;
	memset(&ctx, 0, sizeof(ctx));
	memset(&rep, 0, sizeof(rep));
	ctx.isa = GPWN_ISA_X64;
	ctx.fn_span = sizeof(code);
	TEST_REQUIRE(derive_run(&ctx, slots, 3, rules, 1, &rep) == 0 && rep.ok,
		"cluster partial run");
	TEST_REQUIRE(slots[1].addr == one, "cluster partial first");
	TEST_REQUIRE(slots[2].addr == 0, "cluster partial second empty");
	return 0;
}

static int check_cluster_short_req(void)
{
	uint8_t code[32];
	uintptr_t one = (uintptr_t)code + 0x100;
	const char *outs[] = { "one", "two" };
	gpwn_slot slots[] = {
		{ "fn", (uintptr_t)code, GPWN_SLOT_HAND | GPWN_SLOT_HIT },
		{ "one", 0, 0 },
		{ "two", 0, 0 },
	};
	gpwn_derive_rule rules[] = {
		{
			.op = GPWN_DRV_CALL_CLUSTER,
			.flags = GPWN_DRV_F_REQ,
			.in = "fn",
			.outs = outs,
			.nouts = 2,
			.max_fwd = sizeof(code),
		},
	};
	gpwn_derive_ctx ctx;
	gpwn_derive_report rep;

	memset(code, 0x90, sizeof(code));
	code[0] = 0xe8;
	put_rel32(code + 1, (uintptr_t)code + 5, one);
	code[5] = 0xc3;
	memset(&ctx, 0, sizeof(ctx));
	memset(&rep, 0, sizeof(rep));
	ctx.isa = GPWN_ISA_X64;
	ctx.fn_span = sizeof(code);
	TEST_REQUIRE(derive_run(&ctx, slots, 3, rules, 1, &rep) != 0,
		"cluster short req fails");
	TEST_REQUIRE(slots[1].addr == one, "cluster short fills existing");
	TEST_REQUIRE(slots[2].addr == 0, "cluster short missing empty");
	return 0;
}

static int check_multi_flag(void)
{
	uint8_t code[64];
	uintptr_t t1 = (uintptr_t)(code + 32);
	uintptr_t t2 = (uintptr_t)(code + 40);
	gpwn_slot slots[] = {
		{ "fn", (uintptr_t)code, GPWN_SLOT_HAND | GPWN_SLOT_HIT },
		{ "pick", 0, 0 },
	};
	gpwn_derive_rule rules[] = {
		{
			.op = GPWN_DRV_BL_WHERE,
			.flags = GPWN_DRV_F_UNIQUE | GPWN_DRV_F_PROL,
			.out = "pick",
			.in = "fn",
			.max_fwd = sizeof(code),
		},
	};
	gpwn_derive_ctx ctx;
	gpwn_derive_report rep;

	memset(code, 0x90, sizeof(code));
	code[0] = 0xe8;
	put_rel32(code + 1, (uintptr_t)code + 5, t1);
	code[5] = 0xe8;
	put_rel32(code + 6, (uintptr_t)code + 10, t2);
	code[10] = 0xc3;
	code[32] = 0x55;
	code[33] = 0x48;
	code[34] = 0x89;
	code[35] = 0xe5;
	code[40] = 0x55;
	code[41] = 0x48;
	code[42] = 0x89;
	code[43] = 0xe5;
	memset(&ctx, 0, sizeof(ctx));
	memset(&rep, 0, sizeof(rep));
	ctx.isa = GPWN_ISA_X64;
	ctx.fn_span = sizeof(code);
	TEST_REQUIRE(derive_run(&ctx, slots, 2, rules, 1, &rep) != 0,
		"multi rule fails");
	TEST_REQUIRE(rep.multi == 1, "multi count");
	TEST_REQUIRE((slots[1].flags & GPWN_SLOT_MULTI) != 0,
		"multi slot flag");
	return 0;
}

#define BIG_N 2000
#define BIG_FSZ 32
#define BIG_THREADS 8
#define BIG_ITERS 32

static uint8_t *g_big_mod;
static char g_big_lib[512];
static int g_big_fail;
static int g_big_why;
static volatile int g_big_target;
static __attribute__((noinline)) int big_target_fn(void)
{
	return g_big_target;
}

static void big_fail(int why)
{
	__atomic_store_n(&g_big_why, why, __ATOMIC_RELAXED);
	__atomic_store_n(&g_big_fail, 1, __ATOMIC_RELAXED);
}

static void big_marker(int i, uint8_t out[8])
{
	uint32_t v = (uint32_t)i;

	for (int k = 0; k < 8; k++) {
		out[k] = (uint8_t)(0x41 + (v & 0xfu));
		v >>= 4;
	}
}

static void big_make_functions(void)
{
	for (int i = 0; i < BIG_N; i++) {
		uint8_t *f = g_big_mod + (size_t)i * BIG_FSZ;
		uint8_t marker[8];

		big_marker(i, marker);
		memset(f, 0x90, BIG_FSZ);
		f[0] = 0x55;
		f[1] = 0x48;
		f[2] = 0x89;
		f[3] = 0xe5;
		f[4] = 0x48;
		f[5] = 0xb8;
		memcpy(f + 6, marker, sizeof(marker));
		f[16] = 0xe8;
		put_rel32(f + 17, (uintptr_t)f + 21,
			(uintptr_t)(g_big_mod + (size_t)(i + 1) * BIG_FSZ));
		f[21] = 0xc3;
	}
}

static void *big_worker(void *arg)
{
	int id = (int)(intptr_t)arg;

	for (int it = 0; it < BIG_ITERS; it++) {
		int i = (id + it * BIG_THREADS) % (BIG_N - 1);
		uint8_t *fn = g_big_mod + (size_t)i * BIG_FSZ;
		uintptr_t next = (uintptr_t)(g_big_mod + (size_t)(i + 1) * BIG_FSZ);
		uint8_t needle[8];
		gpwn_slot slots[] = {
			{ "fn", 0, 0 },
			{ "pat", 0, 0 },
			{ "next", 0, 0 },
			{ "callee", 0, 0 },
		};
		gpwn_derive_rule rules[] = {
			{
				.op = GPWN_DRV_SET,
				.flags = GPWN_DRV_F_REQ,
				.out = "fn",
				.rva = (uintptr_t)fn - (uintptr_t)g_big_mod,
			},
			{
				.op = GPWN_DRV_FIND_BYTES,
				.flags = GPWN_DRV_F_REQ,
				.out = "pat",
				.in = "fn",
				.pat = needle,
				.plen = sizeof(needle),
				.max_fwd = BIG_FSZ,
			},
			{
				.op = GPWN_DRV_NEXT_FN,
				.flags = GPWN_DRV_F_REQ,
				.out = "next",
				.in = "fn",
				.max_fwd = 2 * BIG_FSZ,
			},
			{
				.op = GPWN_DRV_BL_NTH,
				.flags = GPWN_DRV_F_REQ,
				.out = "callee",
				.in = "fn",
				.max_fwd = 2 * BIG_FSZ,
			},
		};
		gpwn_derive_ctx ctx;
		gpwn_derive_report rep;
		gpwn_xref xo[4];
		size_t nx;

		big_marker(i, needle);
		memset(&ctx, 0, sizeof(ctx));
		memset(&rep, 0, sizeof(rep));
		ctx.base = (uintptr_t)g_big_mod;
		ctx.lib = g_big_lib;
		ctx.isa = GPWN_ISA_X64;
		ctx.fn_span = 2 * BIG_FSZ;
		ctx.max_back = 64;
		int drc = derive_run(&ctx, slots, 4, rules, 4, &rep);
		if (drc != 0 || !rep.ok) {
			fprintf(stderr, "derive fail i=%d rc=%d rule=%u msg=%s\n",
				i, drc, rep.rule_i, rep.msg ? rep.msg : "-");
			big_fail(1);
			continue;
		}
		if (slots[0].addr != (uintptr_t)fn
			|| slots[1].addr != (uintptr_t)fn + 6
			|| slots[2].addr != next
			|| slots[3].addr != next) {
			big_fail(2);
			continue;
		}
		nx = xref_buf(fn, 24, (uintptr_t)fn, next, GPWN_XREF_BL,
			GPWN_ISA_X64, xo, 4);
		if (nx != 1 || (uintptr_t)xo[0].site != (uintptr_t)fn + 16
			|| (uintptr_t)xo[0].target != next)
			big_fail(3);
		if ((it & 7) == 0) {
			gpwn_xref xr[8];
			size_t nr = xref_n(g_big_lib, (void *)&g_big_target,
				GPWN_XREF_RIP, xr, 8);
			for (size_t j = 0; j < nr; j++) {
				if (xr[j].target != (void *)&g_big_target
					|| !(get_prot((uintptr_t)xr[j].site)
						& PROT_EXEC))
					big_fail(4);
			}
		}
	}
	return NULL;
}

static int check_many_functions(void)
{
	size_t len = (size_t)BIG_N * BIG_FSZ;
	pthread_t th[BIG_THREADS];
	Dl_info di;
	int rc = 0;

	g_big_mod = mmap(NULL, len, PROT_READ | PROT_WRITE | PROT_EXEC,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (g_big_mod == MAP_FAILED) {
		g_big_mod = mmap(NULL, len, PROT_READ | PROT_WRITE,
			MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		TEST_REQUIRE(g_big_mod != MAP_FAILED, "mmap synthetic module");
	}
	memset(&di, 0, sizeof(di));
	TEST_REQUIRE(dladdr((void *)big_target_fn, &di) != 0
		&& di.dli_fname && di.dli_fname[0], "dladdr test module");
	snprintf(g_big_lib, sizeof(g_big_lib), "%s", di.dli_fname);
	big_make_functions();
	(void)get_map_end((uintptr_t)g_big_mod);
	{
		gpwn_xref warm[1];
		(void)xref_n(g_big_lib, (void *)&g_big_target, GPWN_XREF_RIP,
			warm, 1);
	}

	int created = 0;
	for (int i = 0; i < BIG_THREADS; i++) {
		if (pthread_create(&th[i], NULL, big_worker,
			(void *)(intptr_t)i) != 0) {
			rc = 1;
			break;
		}
		created++;
	}
	for (int i = 0; i < created; i++)
		pthread_join(th[i], NULL);
	TEST_REQUIRE(rc == 0, "thread create");
	if (__atomic_load_n(&g_big_fail, __ATOMIC_RELAXED) != 0)
		fprintf(stderr, "big fail code=%d\n",
			__atomic_load_n(&g_big_why, __ATOMIC_RELAXED));
	TEST_REQUIRE(__atomic_load_n(&g_big_fail, __ATOMIC_RELAXED) == 0,
		"concurrent derive/xref");
	munmap(g_big_mod, len);
	return 0;
}

static int check_find_imm(void)
{
	uint8_t code[64];
	size_t n;
	gpwn_isa isa = isa_host();
	gpwn_slot slots[] = {
		{ "fn", (uintptr_t)code, GPWN_SLOT_HAND | GPWN_SLOT_HIT },
		{ "site", 0, GPWN_SLOT_REQ },
	};
	gpwn_derive_rule rules[] = {
		{
			.op = GPWN_DRV_FIND_IMM,
			.flags = GPWN_DRV_F_REQ,
			.out = "site",
			.in = "fn",
			.rd = 1,
			.imm = 50,
			.max_fwd = sizeof(code),
		},
	};
	gpwn_derive_ctx ctx;
	gpwn_derive_report rep;
	gpwn_imm_load il;

	memset(code, 0xcc, sizeof(code));
	n = enc_mov_imm(code, sizeof(code), isa, 1, 50);
	TEST_REQUIRE(n != 0, "enc_mov_imm host");
	TEST_REQUIRE(insn_imm_load(code, n, isa, &il)
		&& il.imm == 50 && il.rd == 1 && !il.partial,
		"insn_imm_load host");
	TEST_REQUIRE(fn_find_imm(code, sizeof(code), isa, 1, 50) == code,
		"fn_find_imm");
	memset(&ctx, 0, sizeof(ctx));
	memset(&rep, 0, sizeof(rep));
	ctx.isa = isa;
	ctx.fn_span = sizeof(code);
	TEST_REQUIRE(!derive_run(&ctx, slots, 2, rules, 1, &rep),
		"FIND_IMM derive");
	TEST_REQUIRE(slots[1].addr == (uintptr_t)code, "FIND_IMM site");
	return 0;
}

static int check_match_imm_where(void)
{
	uint8_t code[96];
	uint8_t *callee = code + 48;
	size_t n;
	gpwn_isa isa;
	gpwn_slot slots[] = {
		{ "fn", (uintptr_t)code, GPWN_SLOT_HAND | GPWN_SLOT_HIT },
		{ "hit", 0, GPWN_SLOT_REQ },
	};
	gpwn_derive_rule rules[] = {
		{
			.op = GPWN_DRV_BL_WHERE,
			.flags = GPWN_DRV_F_REQ,
			.out = "hit",
			.in = "fn",
			.match_imm = 1,
			.rd = 1,
			.imm = 50,
			.max_fwd = sizeof(code),
			.size_min = 1,
		},
	};
	gpwn_derive_ctx ctx;
	gpwn_derive_report rep;

#if defined(__x86_64__) || defined(_M_X64)
	isa = GPWN_ISA_X64;
	memset(code, 0x90, sizeof(code));
	code[0] = 0x55;
	code[1] = 0x48;
	code[2] = 0x89;
	code[3] = 0xe5;
	code[4] = 0xe8;
	put_rel32(code + 5, (uintptr_t)code + 9, (uintptr_t)callee);
	code[9] = 0xc3;
	callee[0] = 0x55;
	callee[1] = 0x48;
	callee[2] = 0x89;
	callee[3] = 0xe5;
	n = enc_mov_imm(callee + 4, 32, isa, 1, 50);
	TEST_REQUIRE(n != 0, "callee enc");
	callee[4 + n] = 0xc3;
#else
	(void)n;
	(void)callee;
	(void)rules;
	(void)slots;
	(void)ctx;
	(void)rep;
	(void)isa;
	fprintf(stderr, "soft skip match_imm_where non-x64\n");
	return 0;
#endif
	memset(&ctx, 0, sizeof(ctx));
	memset(&rep, 0, sizeof(rep));
	ctx.isa = isa;
	ctx.fn_span = sizeof(code);
	TEST_REQUIRE(!derive_run(&ctx, slots, 2, rules, 1, &rep),
		"BL_WHERE match_imm");
	TEST_REQUIRE(slots[1].addr == (uintptr_t)callee, "match_imm callee");
	return 0;
}

static __attribute__((noinline)) int caller_leaf(volatile int *p)
{
	return *p + 3;
}

static __attribute__((noinline)) int leaf_caller(volatile int *p)
{
	return caller_leaf(p) * 5;
}

static int check_bl_caller_u32(void)
{
	volatile int v = 1;
	gpwn_slot slots[] = {
		{ "leaf", (uintptr_t)caller_leaf, GPWN_SLOT_HAND | GPWN_SLOT_HIT },
		{ "caller", 0, 0 },
	};
	gpwn_derive_rule rule = {
		.op = GPWN_DRV_BL_CALLER,
		.flags = GPWN_DRV_F_REQ,
		.out = "caller",
		.in = "leaf",
		.xref_kinds = GPWN_XREF_BL,
	};
	gpwn_derive_ctx ctx = { .lib = "gpwn_test_derive_extra" };
	gpwn_derive_report rep;

	TEST_REQUIRE(leaf_caller(&v) == 20, "bl_caller victim");
	TEST_REQUIRE(derive_run(&ctx, slots, 2, &rule, 1, &rep) == 0
		&& slots[1].addr, "bl_caller without a filter");
	slots[1].addr = 0;
	/* v keeps the needle out of any literal pool */
	rule.u32 = 0x9e3779b9u ^ ((uint32_t)v * 0x01010101u);
	rule.mask = 0xffffffffu;
	TEST_REQUIRE(derive_run(&ctx, slots, 2, &rule, 1, &rep) != 0
		&& !slots[1].addr, "bl_caller ignored the u32 filter");
	return 0;
}

TEST_MAIN("derive_extra",
	TEST_CASE(check_bl_where_span),
	TEST_CASE(check_data_ref_span),
	TEST_CASE(check_cluster_partial),
	TEST_CASE(check_cluster_short_req),
	TEST_CASE(check_multi_flag),
	TEST_CASE(check_many_functions),
	TEST_CASE(check_find_imm),
	TEST_CASE(check_match_imm_where),
	TEST_CASE(check_bl_caller_u32))
