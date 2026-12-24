#include <stdint.h>

#include "vftable.h"
#include "proc.h"
#include "tester/suite.h"

static int real_vfn(void)
{
	return 7;
}

static int fake_vfn(void)
{
	return 8;
}

static int other_vfn(void)
{
	return 9;
}

static int test_guards(void)
{
	TEST_REQUIRE(!get_vftable_ptr(0, "Boss") && !get_vftable_ptr("", "")
		&& !get_vftable_ptr("nope-lib-xyz", "Nope"), "vft junk passed");
	TEST_REQUIRE(!hook_vft(0, 0, (void *)fake_vfn)
		&& !hook_vft((void **)real_vfn, 0, 0), "hook_vft junk passed");
	TEST_REQUIRE(!vt_of(0), "vt_of null");
	return 0;
}

static int test_vt_of(void)
{
	void *slots[2];
	struct {
		void **vt;
		int pad;
	} obj;

	slots[0] = (void *)real_vfn;
	slots[1] = (void *)fake_vfn;
	obj.vt = slots;
	obj.pad = 0;
	TEST_REQUIRE(vt_of(&obj) == slots, "vt_of");
	TEST_REQUIRE(vt_of(&obj)[0] == (void *)real_vfn, "vt_of slot0");
	return 0;
}

static int test_slot_swap(void)
{
	void *vt[1];
	void *old;
	int (*call)(void);

	vt[0] = (void *)real_vfn;
	old = hook_vft(vt, 0, (void *)fake_vfn);
	TEST_REQUIRE(old == (void *)real_vfn && vt[0] == (void *)fake_vfn, "vft swap");
	call = (int (*)(void))vt[0];
	TEST_REQUIRE(call() == 8, "vft call");
	TEST_REQUIRE(hook_vft(vt, 0, old) != 0, "vft restore swap");
	TEST_REQUIRE(vt[0] == (void *)real_vfn, "vft restore");
	return 0;
}

/* initialized so it lives in a map named after this binary */
static void *volatile g_fake_vt[3] = { (void *)real_vfn };

static int test_is_code(void)
{
	volatile int stacky = 0;

	TEST_REQUIRE(is_code((uintptr_t)real_vfn, 0), "is_code fn");
	TEST_REQUIRE(!is_code((uintptr_t)&stacky, 0), "is_code stack");
	TEST_REQUIRE(!is_code(0, 0), "is_code null");
	return 0;
}

static int test_vt_find(void)
{
	gpwn_vt out[4];
	uintptr_t slots[8];
	size_t nout = 0;
	size_t nslots;
	uintptr_t picked;

	g_fake_vt[0] = (void *)real_vfn;
	g_fake_vt[1] = (void *)fake_vfn;
	g_fake_vt[2] = (void *)other_vfn;

	TEST_REQUIRE(vt_find((uintptr_t)real_vfn, 0, out, 4, &nout) == 0
		&& nout >= 1, "vt_find hit");
	nslots = vt_slots((uintptr_t)real_vfn, 0, slots, 8);
	TEST_REQUIRE(nslots >= 1, "vt_slots");
	picked = vt_pick((uintptr_t)real_vfn, 0, 0, 0, GPWN_ISA_HOST);
	TEST_REQUIRE(picked != 0, "vt_pick");
	return 0;
}

/* absent from every other table: the library's own cache is scanned too */
static int late_vfn(void)
{
	return 10;
}

static int slots_hold(uintptr_t fn, uintptr_t want)
{
	uintptr_t slots[64];
	size_t n = vt_slots(fn, "gpwn_test_vftable", slots, 64);

	for (size_t i = 0; i < n; i++) {
		if (slots[i] == want)
			return 1;
	}
	return 0;
}

static int test_slots_cache_key(void)
{
	uintptr_t slots[8];
	uintptr_t added = (uintptr_t)late_vfn;

	proc_maps_invalidate();
	g_fake_vt[0] = (void *)real_vfn;
	g_fake_vt[1] = (void *)fake_vfn;
	g_fake_vt[2] = 0;
	TEST_REQUIRE(slots_hold((uintptr_t)fake_vfn, (uintptr_t)real_vfn)
		&& !slots_hold((uintptr_t)fake_vfn, added), "slots before the change");
	TEST_REQUIRE(vt_slots((uintptr_t)fake_vfn, "libc.so", slots, 8) == 0,
		"slots cached for one library returned for another");
	g_fake_vt[2] = (void *)late_vfn;
	proc_maps_invalidate();
	TEST_REQUIRE(slots_hold((uintptr_t)fake_vfn, added),
		"slots survived proc_maps_invalidate");
	return 0;
}

TEST_MAIN("vftable",
	TEST_CASE(test_guards),
	TEST_CASE(test_vt_of),
	TEST_CASE(test_slot_swap),
	TEST_CASE(test_is_code),
	TEST_CASE(test_vt_find),
	TEST_CASE(test_slots_cache_key))
