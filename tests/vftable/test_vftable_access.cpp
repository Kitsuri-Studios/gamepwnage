#include "vftable.h"
#include "tester/suite.h"

struct Dummy {
	void **vt;
	int tag;
	float gamma;
};

static int test_member_at(void)
{
	void *slots[1] = { reinterpret_cast<void *>(0x1111) };
	Dummy d{};
	d.vt = slots;
	d.tag = 42;
	d.gamma = 2.2f;

	TEST_REQUIRE(gpwn::vt_of(&d) == slots, "vt_of cpp");
	TEST_REQUIRE(gpwn::member_at<int>(&d, offsetof(Dummy, tag)) == 42, "member_at int");
	TEST_REQUIRE(gpwn::member_at<float>(&d, offsetof(Dummy, gamma)) == 2.2f,
		"member_at float");
	gpwn::member_at<int>(&d, offsetof(Dummy, tag)) = 7;
	TEST_REQUIRE(d.tag == 7, "member_at write");
	return 0;
}

TEST_MAIN("vftable_access",
	TEST_CASE(test_member_at))
