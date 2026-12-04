#include <string.h>
#include <stdio.h>

#include "extras.h"
#include "logger.h"
#include "tester/suite.h"

static int test_exe_path(void)
{
	char dir[4096] = {0};
	char exe[1024] = {0};
	size_t dl;

	TEST_REQUIRE(GetExePath(dir, sizeof(dir), exe, sizeof(exe))
		&& dir[0] && exe[0], "exepath");
	dl = strlen(dir);
	TEST_REQUIRE(dir[dl - 1] == '/', "exepath slash");
	TEST_REQUIRE(!GetExePath(dir, 2, exe, sizeof(exe)), "exepath tiny dir");
	return 0;
}

static int test_prot_str(void)
{
	TEST_REQUIRE(GetPROTfromStr("rwx") == 7 && GetPROTfromStr("r--") == 1
		&& GetPROTfromStr("r-x") == 5 && GetPROTfromStr("---") == 0
		&& GetPROTfromStr("RWX") == 7 && GetPROTfromStr(0) == 0,
		"protstr");
	return 0;
}

static int test_logger(void)
{
	TEST_REQUIRE(!gpwn_set_log_file(0) && !gpwn_set_log_file(""),
		"log junk passed");
	TEST_REQUIRE(gpwn_set_log_file("/tmp/gpwn_test.log"), "log file");
	remove("/tmp/gpwn_test.log");
	TEST_REQUIRE(!gpwn_set_log_file("/proc/self/mem"), "log bad path ok");
	return 0;
}

TEST_MAIN("extras",
	TEST_CASE(test_exe_path),
	TEST_CASE(test_prot_str),
	TEST_CASE(test_logger))
