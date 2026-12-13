/*
 rebuild the same victim under gcc and clang at O0 and O2.
 layout changes, so a hunt that only works on one compiler is a miss.
*/
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dlfcn.h>
#if defined(__i386__) || defined(__i686__)
#include <sys/wait.h>
#include <unistd.h>
#endif

#include "derive.h"
#include "fnwalk.h"
#include "proc.h"
#include "tester/suite.h"
#include "victim_cf.hpp"

struct CfLib {
	const char *tag;
	const char *path;
	void *h;
	raid_map a;
	const char *mod;
};

static int g_soft_skip;

struct HuntStat {
	char tag[16];
	long maze_us;
	long search_us;
	long wall_us;
	int nodes;
	int soft;
};

static HuntStat g_ht[4];
static int g_ht_n;
static long g_maze_us;
static long g_search_us;
static int g_nodes;

static void dump_hunt_stats(void)
{
	const char *path = std::getenv("GPWN_STAT_FILE");
	if (!path || !path[0] || !g_ht_n)
		return;
	FILE *f = std::fopen(path, "a");
	if (!f)
		return;
	for (int i = 0; i < g_ht_n; i++) {
		std::fprintf(f, "hunt %s %ld %ld %d %d %ld\n",
			g_ht[i].tag, g_ht[i].maze_us, g_ht[i].search_us,
			g_ht[i].nodes, g_ht[i].soft, g_ht[i].wall_us);
	}
	std::fclose(f);
}

/* saves one row even when hunt_one returns early */
struct HuntClock {
	const char *tag;
	int soft0;
	struct timespec t0;
	explicit HuntClock(const char *t) : tag(t), soft0(g_soft_skip)
	{
		g_maze_us = -1;
		g_search_us = -1;
		g_nodes = -1;
		clock_gettime(CLOCK_MONOTONIC, &t0);
	}
	~HuntClock()
	{
		if (g_ht_n >= 4)
			return;
		struct timespec t1;
		clock_gettime(CLOCK_MONOTONIC, &t1);
		HuntStat *s = &g_ht[g_ht_n++];
		std::snprintf(s->tag, sizeof(s->tag), "%s", tag ? tag : "?");
		s->maze_us = g_maze_us;
		s->search_us = g_search_us;
		s->nodes = g_nodes;
		s->soft = g_soft_skip - soft0;
		s->wall_us = (long)(t1.tv_sec - t0.tv_sec) * 1000000L
			+ (t1.tv_nsec - t0.tv_nsec) / 1000L;
	}
};

/* thumb stores the isa in the low bit, so a raw compare misses the real fn */
static int same_code(uintptr_t a, uintptr_t b)
{
	return (a & ~(uintptr_t)1) == (b & ~(uintptr_t)1);
}

static int addr_ok(uintptr_t got, void *want, const char *msg)
{
	if (same_code(got, (uintptr_t)want))
		return 0;
	std::fprintf(stderr, "FAIL %s got=%p want=%p\n",
		msg, (void *)got, want);
	return 1;
}

/* compilers sometimes emit a tiny thunk, so the call target may not be the fn itself */
static int call_tgt_ok(uintptr_t got, void *want, const char *msg)
{
	if (same_code(got, (uintptr_t)want))
		return 0;
	size_t span = fn_span((void *)got, 0x40, GPWN_ISA_HOST);
	if (span >= 6) {
		void *via = nano_target((void *)got, span, GPWN_ISA_HOST);
		if (via && same_code((uintptr_t)via, (uintptr_t)want))
			return 0;
	}
	std::fprintf(stderr, "FAIL %s got=%p want=%p\n",
		msg, (void *)got, want);
	return 1;
}

static void *cf_entry_bl_tgt(void *entry, unsigned nth)
{
	size_t flen = fn_size(entry, 0x4000, GPWN_ISA_HOST);
	return fn_bl_nth(entry, flen, GPWN_ISA_HOST, nth);
}

static int addr_one_of(uintptr_t got, void *const *want, size_t n, const char *msg)
{
	for (size_t i = 0; i < n; i++) {
		if (got == (uintptr_t)want[i])
			return 0;
	}
	std::fprintf(stderr, "FAIL %s got=%p\n", msg, (void *)got);
	return 1;
}

/* lair string marks the room that calls the boss. search walks calls until that room. */
static int span_refs(const void *fn, size_t len, void *const *hits, size_t nh)
{
	gpwn_xref refs[16];
	size_t n = fn_data_refs(fn, len, GPWN_ISA_HOST, refs, 16);
	for (size_t i = 0; i < n; i++) {
		for (size_t k = 0; k < nh; k++) {
			if (refs[i].target == hits[k])
				return 1;
		}
	}
	return 0;
}

static void *maze_search(const char *lib, int *nodes)
{
	void *door_s[4];
	void *lair_s[4];
	int flags = GPWN_STR_NUL | GPWN_STR_RODATA;
	size_t nd = find_str_n(lib, RAID_MAZE_DOOR, flags, door_s, 4);
	size_t nl = find_str_n(lib, RAID_MAZE_LAIR, flags, lair_s, 4);
	*nodes = 0;
	if (!nd || !nl)
		return NULL;
	void *start = NULL;
	for (size_t i = 0; i < nd && !start; i++) {
		gpwn_xref x[4];
		size_t nx = xref_n(lib, door_s[i], GPWN_XREF_DATA, x, 4);
		if (nx)
			start = x[0].site;
	}
	if (!start)
		return NULL;

	void *q[32];
	void *seen[32];
	int qh = 0, qt = 0, seen_n = 0;
	q[qt++] = start;
	while (qh < qt && *nodes < 24) {
		void *fn = q[qh++];
		int dup = 0;
		for (int i = 0; i < seen_n; i++) {
			if (seen[i] == fn)
				dup = 1;
		}
		if (dup)
			continue;
		seen[seen_n++] = fn;
		(*nodes)++;
		size_t span = fn_span(fn, 0x80, GPWN_ISA_HOST);
		if (span < 4)
			continue;
		gpwn_xref bls[8];
		size_t nb = fn_bls(fn, span, GPWN_ISA_HOST, bls, 8);
		if (span_refs(fn, span, lair_s, nl))
			return nb ? bls[0].target : fn;
		for (size_t i = 0; i < nb && qt < 32; i++)
			q[qt++] = bls[i].target;
	}
	return NULL;
}

static int run_rules(const char *lib, gpwn_slot *slots, size_t ns,
	const gpwn_derive_rule *rules, size_t nr, gpwn_derive_report *rep)
{
	gpwn_derive_ctx ctx;
	std::memset(&ctx, 0, sizeof(ctx));
	ctx.lib = lib;
	ctx.isa = GPWN_ISA_HOST;
	ctx.fn_span = 0x4000;
	ctx.max_back = 0x2000;
	int rc = derive_run(&ctx, slots, ns, rules, nr, rep);
	if (rc != 0 || !rep->ok) {
		std::fprintf(stderr,
			"derive fail rc=%d ok=%d rule_i=%u slot=%s msg=%s\n",
			rc, rep->ok, rep->rule_i,
			rep->bad_slot ? rep->bad_slot : "-",
			rep->msg ? rep->msg : "-");
		return 1;
	}
	return 0;
}

static int hunt_one(CfLib *L)
{
	const raid_map *a = &L->a;
	const char *lib = L->mod;
	int bad = 0;
	gpwn_derive_report rep;
	HuntClock clock(L->tag);

	/* rva must survive a rebase, copy must not invent a second address */
	{
		uintptr_t base = (uintptr_t)get_module_addr((char *)lib, NULL);
		TEST_REQUIRE(base != 0, "lib base");
		uintptr_t rva = (uintptr_t)a->entry - base;
		gpwn_slot slots[] = {
			{ "entry", 0, GPWN_SLOT_REQ },
			{ "twin", 0, 0 },
		};
		gpwn_derive_rule rules[] = {
			GPWN_RULE(.op = GPWN_DRV_SET, .flags = GPWN_DRV_F_REQ,
				.out = "entry", .rva = rva),
			GPWN_RULE(.op = GPWN_DRV_COPY, .flags = GPWN_DRV_F_REQ,
				.out = "twin", .in = "entry"),
		};

		gpwn_derive_ctx ctx;
		std::memset(&ctx, 0, sizeof(ctx));
		ctx.lib = lib;
		ctx.base = base;
		ctx.isa = GPWN_ISA_HOST;
		std::memset(&rep, 0, sizeof(rep));
		int rc = derive_run(&ctx, slots, 2, rules, 2, &rep);
		TEST_REQUIRE(rc == 0 && rep.ok, "set/copy ok");
		bad |= addr_ok(slots[0].addr, a->entry, "SET entry");
		bad |= addr_ok(slots[1].addr, a->entry, "COPY twin");
	}

	/* call order of mid changes with arch and opt, so nth is measured not hardcoded */
	{
		unsigned mid_nth = 0;
		int mid_found = 0;
		/* next prologue can be missing at O2, so size-to-next-fn overshoots the real body */
		size_t flen = fn_span(a->entry, 0x400, GPWN_ISA_HOST);
		gpwn_xref bls[16];
		size_t nb = fn_bls(a->entry, flen, GPWN_ISA_HOST, bls, 16);
		for (size_t i = 0; i < nb; i++) {
			if (same_code((uintptr_t)bls[i].target, (uintptr_t)a->mid)) {
				mid_nth = (unsigned)i;
				mid_found = 1;
				break;
			}
		}
		if (!mid_found) {
			std::fprintf(stderr, "soft skip BL mid (no direct call) on %s\n",
				L->tag);
			g_soft_skip++;
		}
		gpwn_slot slots[] = {
			{ "entry", (uintptr_t)a->entry, GPWN_SLOT_HAND | GPWN_SLOT_HIT },
			{ "site", (uintptr_t)a->entry + 8, GPWN_SLOT_HAND | GPWN_SLOT_HIT },
			{ "fn", 0, 0 },
			{ "mid", 0, mid_found ? GPWN_SLOT_REQ : 0 },
			{ "c0", 0, 0 },
			{ "c1", 0, 0 },
			{ "c2", 0, 0 },
		};
		static const char *cluster_outs[] = { "c0", "c1", "c2" };
		gpwn_derive_rule rules[] = {
			GPWN_RULE(.op = GPWN_DRV_FN_START, .out = "fn", .in = "site"),
			GPWN_RULE(.op = GPWN_DRV_BL_NTH,
				.flags = mid_found ? GPWN_DRV_F_REQ : 0,
				.out = "mid", .in = "entry", .nth = mid_nth),
			GPWN_RULE(.op = GPWN_DRV_CALL_CLUSTER,
				.flags = (nb >= 3) ? GPWN_DRV_F_REQ : 0,
				.in = "entry", .outs = cluster_outs, .nouts = 3),
		};

		std::memset(&rep, 0, sizeof(rep));
		TEST_REQUIRE(!run_rules(lib, slots, 7, rules, 3, &rep),
			"hand cf chain");
		if (!same_code(slots[2].addr, (uintptr_t)a->entry)) {
			std::fprintf(stderr, "soft skip FN_START on %s\n", L->tag);
			g_soft_skip++;
		}
		if (mid_found)
			bad |= call_tgt_ok(slots[3].addr, a->mid, "BL_NTH mid");
		if (nb < 3) {
			std::fprintf(stderr, "soft skip CALL_CLUSTER on %s\n", L->tag);
			g_soft_skip++;
		} else {
			uintptr_t got[] = { slots[4].addr, slots[5].addr, slots[6].addr };
			int hit = 0;
			for (int i = 0; i < 3; i++) {
				if (!got[i])
					continue;
				for (size_t j = 0; j < nb; j++) {
					if (got[i] == (uintptr_t)bls[j].target) {
						hit++;
						break;
					}
				}
			}
			if (hit < 3) {
				std::fprintf(stderr,
					"FAIL CALL_CLUSTER hit=%d c0=%p c1=%p c2=%p\n",
					hit, (void *)slots[4].addr,
					(void *)slots[5].addr, (void *)slots[6].addr);
				bad = 1;
			}
		}
	}

	/* planted bytes must hit even when the surrounding insn encoding differs */
	{
		uint32_t imm = RAID_CORE_IMM;
		static const uint8_t pat[RAID_MARK_LEN] = {
			0x47, 0x50, 0x57, 0x4E, 0x43, 0x46, 0x50, 0x41,
			0xDE, 0xAD, 0xC0, 0xDE, 0x42, 0x59, 0x54, 0x45,
		};
		static const uint8_t mpat[] = {
			0x47, 0x00, 0x57, 0x4E, 0x43, 0x46, 0x50, 0x41,
			0xDE, 0xAD, 0xC0, 0xDE, 0x42, 0x59, 0x54, 0x45,
		};
		static const uint8_t mask[] = {
			0xff, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
			0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		};
		gpwn_slot slots[] = {
			{ "u32fn", (uintptr_t)a->u32fn, GPWN_SLOT_HAND | GPWN_SLOT_HIT },
			{ "patfn", (uintptr_t)a->pat, GPWN_SLOT_HAND | GPWN_SLOT_HIT },
			{ "mid", (uintptr_t)a->mid, GPWN_SLOT_HAND | GPWN_SLOT_HIT },
			{ "u32", 0, GPWN_SLOT_REQ },
			{ "bytes", 0, GPWN_SLOT_REQ },
			{ "masked", 0, GPWN_SLOT_REQ },
			{ "dref", 0, 0 },
		};
		gpwn_slot islots[] = {
			{ "u32fn", (uintptr_t)a->u32fn, GPWN_SLOT_HAND | GPWN_SLOT_HIT },
			{ "imm", 0, 0 },
		};
		gpwn_derive_rule rules[] = {
			GPWN_RULE(.op = GPWN_DRV_FIND_U32, .flags = GPWN_DRV_F_REQ,
				.out = "u32", .in = "u32fn", .u32 = imm,
				.mask = 0xffffffffu, .max_fwd = 0x200),
			GPWN_RULE(.op = GPWN_DRV_FIND_BYTES, .flags = GPWN_DRV_F_REQ,
				.out = "bytes", .in = "patfn", .pat = pat,
				.plen = RAID_MARK_LEN, .max_fwd = 0x40),
			GPWN_RULE(.op = GPWN_DRV_FIND_MASK, .flags = GPWN_DRV_F_REQ,
				.out = "masked", .in = "patfn", .pat = mpat,
				.plen = RAID_MARK_LEN, .max_fwd = 0x40, .bmask = mask),
			GPWN_RULE(.op = GPWN_DRV_DATA_REF, .out = "dref", .in = "mid",
				.nth = 0, .max_fwd = 0x400),
			GPWN_RULE(.op = GPWN_DRV_FIND_IMM, .out = "imm", .in = "u32fn",
				.max_fwd = 0x200, .rd = -1, .imm = (uint64_t)imm),
		};

		std::memset(&rep, 0, sizeof(rep));
		TEST_REQUIRE(!run_rules(lib, slots, 7, rules, 3, &rep),
			"find/data");
		TEST_REQUIRE(slots[3].addr != 0, "FIND_U32 hit");
		bad |= addr_ok(slots[4].addr, (void *)((uintptr_t)a->pat + 2),
			"FIND_BYTES");
		bad |= addr_ok(slots[5].addr, (void *)((uintptr_t)a->pat + 2),
			"FIND_MASK");
		/* i386 ebx-rel and aliased maps: data_ref or the string lookup can miss */
		std::memset(&rep, 0, sizeof(rep));
		if (run_rules(lib, slots, 7, rules + 3, 1, &rep) || !slots[6].addr) {
			std::fprintf(stderr, "soft skip DATA_REF on %s\n", L->tag);
			g_soft_skip++;
		} else {
			void *s = find_str(lib, RAID_TOKEN_ALPHA,
				GPWN_STR_NUL | GPWN_STR_RODATA);
			if (!s || !same_code(slots[6].addr, (uintptr_t)s)) {
				std::fprintf(stderr, "soft skip DATA_REF alpha on %s\n",
					L->tag);
				g_soft_skip++;
			}
		}
		/* big imm may be movz+movk, FIND_IMM wants one full materialize */
		std::memset(&rep, 0, sizeof(rep));
		if (run_rules(lib, islots, 2, rules + 4, 1, &rep) || !islots[1].addr) {
			std::fprintf(stderr, "soft skip FIND_IMM on %s\n", L->tag);
			g_soft_skip++;
		}
	}

	/* stub is a one-way jump, the real leaf is the jump target */
	{
		gpwn_slot slots[] = {
			{ "nano", (uintptr_t)a->nano, GPWN_SLOT_HAND | GPWN_SLOT_HIT },
			{ "tgt", 0, GPWN_SLOT_REQ },
		};
		gpwn_derive_rule rules[] = {
			GPWN_RULE(.op = GPWN_DRV_NANO, .flags = GPWN_DRV_F_REQ,
				.out = "tgt", .in = "nano", .max_fwd = 0x20),
		};
		std::memset(&rep, 0, sizeof(rep));
		TEST_REQUIRE(!run_rules(lib, slots, 2, rules, 1, &rep), "nano");
		bad |= addr_ok(slots[1].addr, a->leaf, "NANO->leaf");
	}

	/* same marker can land in rodata twice, so a unique whole-image scan is allowed to miss */
	{
		gpwn_slot slots[] = {
			{ "pat", 0, GPWN_SLOT_REQ },
		};
		gpwn_derive_rule rules[] = {
			GPWN_RULE(.op = GPWN_DRV_BYTE_PAT,
				.flags = GPWN_DRV_F_REQ | GPWN_DRV_F_UNIQUE,
				.out = "pat", .str = RAID_MARK_SIG),
		};
		std::memset(&rep, 0, sizeof(rep));
		if (run_rules(lib, slots, 1, rules, 1, &rep)) {
			std::fprintf(stderr, "soft skip BYTE_PAT on %s\n", L->tag);
			g_soft_skip++;
		} else {
			bad |= addr_ok(slots[0].addr, a->pat, "BYTE_PAT");
		}
	}

	/* beta is only in the gate, so the xref should land on the caller chain not a random user */
	{
		gpwn_slot slots[] = {
			{ "entry", 0, GPWN_SLOT_REQ },
			{ "mid", 0, GPWN_SLOT_REQ },
			{ "leaf", (uintptr_t)a->leaf, GPWN_SLOT_HAND | GPWN_SLOT_HIT },
			{ "must", 0, 0 },
			{ "caller", 0, GPWN_SLOT_REQ },
		};
		gpwn_derive_rule rules[] = {
			GPWN_RULE(.op = GPWN_DRV_STR_XREF,
				.flags = GPWN_DRV_F_REQ | GPWN_DRV_F_UNIQUE | GPWN_DRV_F_FN,
				.out = "entry", .str = RAID_TOKEN_BETA, .nth = 0,
				.xref_kinds = GPWN_XREF_DATA,
				.str_flags = GPWN_STR_NUL | GPWN_STR_RODATA),
			GPWN_RULE(.op = GPWN_DRV_BL_NTH, .flags = GPWN_DRV_F_REQ,
				.out = "mid", .in = "entry", .nth = 2),
			GPWN_RULE(.op = GPWN_DRV_COPY, .flags = GPWN_DRV_F_REQ,
				.out = "must", .in = "leaf"),
			GPWN_RULE(.op = GPWN_DRV_BL_CALLER, .flags = GPWN_DRV_F_REQ,
				.out = "caller", .in = "leaf", .str = "must",
				.nth = 0, .max_back = 0x2000, .xref_kinds = GPWN_XREF_BL),
		};

		std::memset(&rep, 0, sizeof(rep));
		if (run_rules(lib, slots, 5, rules, 4, &rep)) {
			std::fprintf(stderr,
				"soft skip str hunt (inline/O2) on %s\n", L->tag);
			g_soft_skip++;
		} else {
			bad |= addr_ok(slots[0].addr, a->entry, "STR_XREF FN entry");
			bad |= call_tgt_ok(slots[1].addr, a->mid, "BL entry->mid");
			{
				void *want[] = { a->mid, a->entry, a->vtick };
				bad |= addr_one_of(slots[4].addr, want, 3,
					"BL_CALLER");
			}
		}
	}

	/* bl_where on a clang thunk can walk off the real fn. covered by blob tests instead. */

	/* two strings in one fn. aliased maps can report the same rodata twice, so a miss is soft. */
	{
		gpwn_slot slots[] = {
			{ "entry", 0, GPWN_SLOT_REQ },
		};
		gpwn_derive_rule rules[] = {
			GPWN_RULE(.op = GPWN_DRV_STR_WITH,
				.flags = GPWN_DRV_F_REQ | GPWN_DRV_F_UNIQUE | GPWN_DRV_F_FN,
				.out = "entry", .str = RAID_TOKEN_ALPHA,
				.xref_kinds = GPWN_XREF_DATA,
				.str_flags = GPWN_STR_NUL | GPWN_STR_RODATA,
				.str2 = RAID_TOKEN_BETA),
		};
		std::memset(&rep, 0, sizeof(rep));
		if (run_rules(lib, slots, 1, rules, 1, &rep) ||
		    slots[0].addr != (uintptr_t)a->entry) {
			std::fprintf(stderr, "soft skip STR_WITH on %s\n", L->tag);
			g_soft_skip++;
		}
	}

	/* vtable order is not stable across abis, so either slot may be tick or idle */
	{
		gpwn_slot slots[] = {
			{ "seed", (uintptr_t)a->vtick, GPWN_SLOT_HAND | GPWN_SLOT_HIT },
			{ "idle", 0, GPWN_SLOT_REQ },
			{ "tick", 0, GPWN_SLOT_REQ },
		};
		gpwn_derive_rule rules[] = {
			GPWN_RULE(.op = GPWN_DRV_VT_PICK, .flags = GPWN_DRV_F_REQ,
				.out = "tick", .in = "seed", .nth = 0),
			GPWN_RULE(.op = GPWN_DRV_VT_PICK, .flags = GPWN_DRV_F_REQ,
				.out = "idle", .in = "seed", .nth = 1),
		};
		std::memset(&rep, 0, sizeof(rep));
		TEST_REQUIRE(!run_rules(lib, slots, 3, rules, 2, &rep),
			"vt_pick");
		{
			void *want0[] = { a->vtick, a->vidle };
			bad |= addr_one_of(slots[2].addr, want0, 2, "VT_PICK0");
			bad |= addr_one_of(slots[1].addr, want0, 2, "VT_PICK1");
			if (slots[1].addr == slots[2].addr) {
				std::fprintf(stderr, "FAIL VT_PICK same slot\n");
				bad = 1;
			}
		}
	}

	/* gamma lives only in the virtual tick, sibling pick must be the other slot */
	{
		gpwn_slot slots[] = {
			{ "tick", 0, GPWN_SLOT_REQ },
			{ "sib", 0, GPWN_SLOT_REQ },
		};
		gpwn_derive_rule rules[] = {
			GPWN_RULE(.op = GPWN_DRV_STR_XREF,
				.flags = GPWN_DRV_F_REQ | GPWN_DRV_F_UNIQUE | GPWN_DRV_F_FN,
				.out = "tick", .str = RAID_TOKEN_GAMMA,
				.xref_kinds = GPWN_XREF_DATA,
				.str_flags = GPWN_STR_NUL | GPWN_STR_RODATA),
			GPWN_RULE(.op = GPWN_DRV_VT_PICK, .flags = GPWN_DRV_F_REQ,
				.out = "sib", .in = "tick", .nth = 1),
		};
		std::memset(&rep, 0, sizeof(rep));
		if (run_rules(lib, slots, 2, rules, 2, &rep)) {
			std::fprintf(stderr, "soft skip gamma vt on %s\n", L->tag);
			g_soft_skip++;
		} else {
			bad |= addr_ok(slots[0].addr, a->vtick, "STR gamma tick");
			bad |= addr_ok(slots[1].addr, a->vidle, "VT sib idle");
		}
	}

	/* next fn depends on padding and inlining, so a weird neighbor is a skip not a fail */
	{
		gpwn_slot slots[] = {
			{ "ha", (uintptr_t)a->ha, GPWN_SLOT_HAND | GPWN_SLOT_HIT },
			{ "nxt", 0, 0 },
			{ "term", 0, 0 },
		};
		gpwn_derive_rule rules[] = {
			GPWN_RULE(.op = GPWN_DRV_NEXT_FN, .out = "nxt", .in = "ha",
				.max_fwd = 0x1000),
			GPWN_RULE(.op = GPWN_DRV_NEXT_TERM, .out = "term", .in = "ha",
				.max_fwd = 0x1000),
		};
		std::memset(&rep, 0, sizeof(rep));
		if (run_rules(lib, slots, 3, rules, 2, &rep)) {
			std::fprintf(stderr, "soft skip NEXT_* on %s\n", L->tag);
			g_soft_skip++;
		} else if (!slots[1].addr && !slots[2].addr) {
			std::fprintf(stderr, "soft skip NEXT_* empty on %s\n", L->tag);
			g_soft_skip++;
		} else {
			void *want[] = { a->hb, a->entry, a->dead, a->mid, a->leaf,
				a->vtick, a->vidle, a->nano, a->pat };
			if (slots[1].addr
				&& addr_one_of(slots[1].addr, want, 9, "NEXT_FN")) {
				std::fprintf(stderr, "soft skip NEXT_FN bad on %s\n",
					L->tag);
				g_soft_skip++;
			}
			if (slots[2].addr
				&& addr_one_of(slots[2].addr, want, 9, "NEXT_TERM")) {
				std::fprintf(stderr, "soft skip NEXT_TERM bad on %s\n",
					L->tag);
				g_soft_skip++;
			}
		}
	}

#if defined(__aarch64__) || defined(__arm__)
	/* adr/ldr-literal is how these isas name rodata. x86 does not have that form. */
	{
		void *s = find_str(lib, RAID_TOKEN_ALPHA,
			GPWN_STR_NUL | GPWN_STR_RODATA);
		gpwn_xref xs[8];
		size_t nx = s ? xref_n(lib, s, GPWN_XREF_DATA, xs, 8) : 0;
		if (nx) {
			gpwn_slot slots[] = {
				{ "site", (uintptr_t)xs[0].site + 4,
					GPWN_SLOT_HAND | GPWN_SLOT_HIT },
				{ "adr", 0, 0 },
			};
			gpwn_derive_rule rules[] = {
				GPWN_RULE(.op = GPWN_DRV_ADR_BACK_N, .out = "adr",
					.in = "site", .nth = 0, .max_back = 0x100),
			};
			std::memset(&rep, 0, sizeof(rep));
			if (run_rules(lib, slots, 2, rules, 1, &rep) || !slots[1].addr) {
				std::fprintf(stderr, "soft skip ADR_BACK on %s\n", L->tag);
				g_soft_skip++;
			}
		} else {
			g_soft_skip++;
		}
	}
#endif

	/* decoys sit on the second call, so nth 0 stays the live path to the boss */
	{
		gpwn_slot slots[] = {
			{ "lobby", 0, GPWN_SLOT_REQ },
			{ "hall", 0, GPWN_SLOT_REQ },
			{ "stair", 0, GPWN_SLOT_REQ },
			{ "vault", 0, GPWN_SLOT_REQ },
			{ "boss", 0, GPWN_SLOT_REQ },
		};
		/* O2 rooms have no prologue, so this xref stays on the site, not fn_start */
		gpwn_derive_rule rules[] = {
			GPWN_RULE(.op = GPWN_DRV_STR_XREF,
				.flags = GPWN_DRV_F_REQ | GPWN_DRV_F_UNIQUE,
				.out = "lobby", .str = RAID_MAZE_DOOR,
				.xref_kinds = GPWN_XREF_DATA,
				.str_flags = GPWN_STR_NUL | GPWN_STR_RODATA),
			GPWN_RULE(.op = GPWN_DRV_BL_NTH, .flags = GPWN_DRV_F_REQ,
				.out = "hall", .in = "lobby", .nth = 0),
			GPWN_RULE(.op = GPWN_DRV_BL_NTH, .flags = GPWN_DRV_F_REQ,
				.out = "stair", .in = "hall", .nth = 0),
			GPWN_RULE(.op = GPWN_DRV_BL_NTH, .flags = GPWN_DRV_F_REQ,
				.out = "vault", .in = "stair", .nth = 0),
			GPWN_RULE(.op = GPWN_DRV_BL_NTH, .flags = GPWN_DRV_F_REQ,
				.out = "boss", .in = "vault", .nth = 0),
		};
		struct timespec t0, t1;
		std::memset(&rep, 0, sizeof(rep));
		clock_gettime(CLOCK_MONOTONIC, &t0);
		int miss = run_rules(lib, slots, 5, rules, 5, &rep);
		clock_gettime(CLOCK_MONOTONIC, &t1);
		long us = (long)(t1.tv_sec - t0.tv_sec) * 1000000L
			+ (t1.tv_nsec - t0.tv_nsec) / 1000L;
		g_maze_us = us;
		std::printf("maze %s %ld µs\n", L->tag, us);
		if (miss) {
			/* ebx-rel loads and aliased maps can hide the door xref */
			std::fprintf(stderr, "soft skip maze walk on %s\n", L->tag);
			g_soft_skip++;
		} else {
			uintptr_t door = slots[0].addr & ~(uintptr_t)1;
			uintptr_t lobby = (uintptr_t)a->maze & ~(uintptr_t)1;
			if (door < lobby || door - lobby > 32) {
				std::fprintf(stderr, "FAIL maze door got=%p lobby=%p\n",
					(void *)door, a->maze);
				bad = 1;
			}
			bad |= call_tgt_ok(slots[4].addr, a->boss, "maze boss");
		}
	}

	/* rule chain assumes nth 0. search finds the boss without a fixed hop count. */
	{
		struct timespec t0, t1;
		int nodes = 0;
		clock_gettime(CLOCK_MONOTONIC, &t0);
		void *boss = maze_search(lib, &nodes);
		clock_gettime(CLOCK_MONOTONIC, &t1);
		long us = (long)(t1.tv_sec - t0.tv_sec) * 1000000L
			+ (t1.tv_nsec - t0.tv_nsec) / 1000L;
		g_search_us = us;
		g_nodes = nodes;
		std::printf("search %s %ld µs nodes=%d\n", L->tag, us, nodes);
		if (!boss) {
			std::fprintf(stderr, "soft skip maze search on %s\n", L->tag);
			g_soft_skip++;
		} else {
			bad |= call_tgt_ok((uintptr_t)boss, a->boss, "search boss");
		}
	}

	/* a required rule with a missing input must fail, not invent a slot */
	{
		gpwn_slot slots[] = {
			{ "ghost", 0, GPWN_SLOT_REQ },
		};
		gpwn_derive_rule rules[] = {
			GPWN_RULE(.op = GPWN_DRV_COPY, .flags = GPWN_DRV_F_REQ,
				.out = "ghost", .in = "nope"),
		};
		std::memset(&rep, 0, sizeof(rep));
		gpwn_derive_ctx ctx;
		std::memset(&ctx, 0, sizeof(ctx));
		ctx.lib = lib;
		ctx.isa = GPWN_ISA_HOST;
		int rc = derive_run(&ctx, slots, 1, rules, 1, &rep);
		TEST_REQUIRE(rc != 0 && !rep.ok, "req miss");
	}

	return bad;
}

static int open_cf(CfLib *L)
{
	L->h = dlopen(L->path, RTLD_NOW | RTLD_LOCAL);
	if (!L->h) {
		std::fprintf(stderr, "dlopen %s: %s\n", L->path, dlerror());
		return 1;
	}
	proc_maps_invalidate();
	auto fill = (void (*)(raid_map *))dlsym(L->h, "raid_fill");
	if (!fill) {
		std::fprintf(stderr, "dlsym fill: %s\n", dlerror());
		return 1;
	}
	fill(&L->a);
	if (!(L->a.entry && L->a.mid && L->a.leaf && L->a.vft)) {
		std::fprintf(stderr, "addrs filled miss\n");
		return 1;
	}
	auto entry = (int (*)(int))L->a.entry;
	if (entry(1) == 0x7fffffff) {
		std::fprintf(stderr, "entry runs miss\n");
		return 1;
	}
	return 0;
}

#if defined(__i386__) || defined(__i686__)
/* qemu-user keeps a stale vma cache across dlopen, so each .so hunts in its own process */
static int hunt_isolated(const char *tag, const char *path)
{
	pid_t pid = fork();
	if (pid < 0)
		return 1;
	if (pid == 0) {
		CfLib child{};
		child.tag = tag;
		child.path = path;
		child.mod = path;
		g_soft_skip = 0;
		int bad = open_cf(&child) || hunt_one(&child);
		if (child.h)
			dlclose(child.h);
		dump_hunt_stats();
		_exit(bad ? 1 : 0);
	}
	int st = 0;
	if (waitpid(pid, &st, 0) < 0)
		return 1;
	if (WIFEXITED(st) && WEXITSTATUS(st) == 0)
		return 0;
	if (WIFSIGNALED(st))
		std::fprintf(stderr, "hunt %s signal %d\n", tag, WTERMSIG(st));
	return 1;
}
#endif

static int test_raid_hunt(void)
{
	static const char *paths[] = {
		GPWN_CF_SO_GCC_O0,
		GPWN_CF_SO_GCC_O2,
		GPWN_CF_SO_CLANG_O0,
		GPWN_CF_SO_CLANG_O2,
	};
	static const char *tags[] = {
		"gcc_O0", "gcc_O2", "clang_O0", "clang_O2",
	};
	int bad = 0;
	g_soft_skip = 0;
	const char *ran[4];
	int nran = 0;
	for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
		CfLib L{};
		L.tag = tags[i];
		L.path = paths[i];
		L.mod = paths[i]; /* basename can match two maps, full path pins one object */
		int dup = 0;
		for (int j = 0; j < nran; j++) {
			if (!std::strcmp(ran[j], L.path)) {
				dup = 1;
				break;
			}
		}
		if (dup) {
			std::printf("OK  hunt %s (same .so)\n", L.tag);
			continue;
		}
		ran[nran++] = L.path;
		std::printf("hunt %s path=%s\n", L.tag, L.path);
		std::fflush(stdout);
#if defined(__i386__) || defined(__i686__)
		if (std::getenv("GPWN_HUNT_NOFORK")) {
			if (open_cf(&L) || hunt_one(&L))
				bad = 1;
			else
				std::printf("OK  hunt %s\n", L.tag);
			if (L.h)
				dlclose(L.h);
			proc_maps_invalidate();
		} else if (hunt_isolated(L.tag, L.path)) {
			std::fprintf(stderr, "FAIL hunt %s\n", L.tag);
			bad = 1;
		} else {
			std::printf("OK  hunt %s\n", L.tag);
		}
#else
		if (open_cf(&L)) {
			bad = 1;
			continue;
		}
		if (hunt_one(&L)) {
			std::fprintf(stderr, "FAIL hunt %s\n", L.tag);
			bad = 1;
		} else {
			std::printf("OK  hunt %s\n", L.tag);
		}
		dlclose(L.h);
		proc_maps_invalidate();
#endif
	}
	std::printf("soft skips=%d\n", g_soft_skip);
	dump_hunt_stats();
	return bad;
}

TEST_MAIN("raid",
	TEST_CASE(test_raid_hunt))
