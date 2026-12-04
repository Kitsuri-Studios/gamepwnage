#include "vftable.h"
#include "tester/suite.h"

static int real_vfn(void)
{
	return 7;
}

static int fake_vfn(void)
{
	return 8;
}

static int test_guards(void)
{
	TEST_REQUIRE(!get_vftable_ptr(0, "Boss") && !get_vftable_ptr("", "")
		&& !get_vftable_ptr("nope-lib-xyz", "Nope"), "vft junk passed");
	TEST_REQUIRE(!hook_vft(0, 0, (void *)fake_vfn)
		&& !hook_vft((void **)real_vfn, 0, 0), "hook_vft junk passed");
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

TEST_MAIN("vftable",
	TEST_CASE(test_guards),
	TEST_CASE(test_slot_swap))
