#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>

#include "gpwn_signal.h"
#include "tester/suite.h"

static volatile int g_usr1_hit;

static void on_usr1(int sig, siginfo_t *info, void *ucontext)
{
	(void)info;
	(void)ucontext;
	if (sig == SIGUSR1)
		g_usr1_hit = 1;
}

static int nested_frame(void **frames, int max)
{
	return gpwn_backtrace(frames, max);
}

static int test_signal_hook(void)
{
	g_usr1_hit = 0;
	TEST_REQUIRE(gpwn_signal_hook(SIGUSR1, on_usr1), "hook usr1");
	raise(SIGUSR1);
	TEST_REQUIRE(g_usr1_hit == 1, "usr1 not hit");
	TEST_REQUIRE(gpwn_signal_unhook(SIGUSR1), "unhook usr1");
	return 0;
}

static int test_bt(void)
{
	void *frames[32];
	int n;
	char buf[256];

	n = nested_frame(frames, 32);
	TEST_REQUIRE(n > 0, "backtrace empty");
	TEST_REQUIRE(gpwn_format_frame(frames[0], buf, sizeof(buf)), "format frame");
	TEST_REQUIRE(buf[0] != '\0', "format empty");
	return 0;
}

static int test_crash_init(void)
{
	char path[] = "/tmp/gpwn_crash_testXXXXXX";
	int fd;

	fd = mkstemp(path);
	TEST_REQUIRE(fd >= 0, "mkstemp");
	close(fd);

	TEST_REQUIRE(gpwn_crash_init(GPWN_CRASH_ALTSTACK | GPWN_CRASH_CHAIN), "crash init");
	TEST_REQUIRE(gpwn_crash_is_active(), "crash not active");
	TEST_REQUIRE(gpwn_crash_set_dump_file(path), "dump file");
	gpwn_crash_manual_dump("tester");
	gpwn_crash_shutdown();
	TEST_REQUIRE(!gpwn_crash_is_active(), "crash still active");
	unlink(path);
	return 0;
}

static void probe_nop(void)
{
}

static int test_sigill_probe(void)
{
	TEST_REQUIRE(gpwn_sigill_probe(probe_nop) == 1, "probe legal fn");
	return 0;
}

TEST_MAIN("signal",
	TEST_CASE(test_signal_hook),
	TEST_CASE(test_bt),
	TEST_CASE(test_crash_init),
	TEST_CASE(test_sigill_probe))
