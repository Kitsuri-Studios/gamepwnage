#define _GNU_SOURCE
#include <signal.h>
#include <string.h>
#include <unistd.h>

#include "gpwn_signal.h"
#include "tester/suite.h"

static volatile sig_atomic_t g_prev_hits;
static volatile sig_atomic_t g_hook_hits;

static void previous_usr1(int sig)
{
	(void)sig;
	g_prev_hits++;
}

static void hooked_usr1(int sig, siginfo_t *info, void *ucontext)
{
	(void)sig;
	(void)info;
	(void)ucontext;
	g_hook_hits++;
}

static int install_previous(int signum)
{
	struct sigaction sa;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = previous_usr1;
	sa.sa_flags = SA_RESTART;
	sigemptyset(&sa.sa_mask);
	return sigaction(signum, &sa, NULL) == 0;
}

static int test_hook_and_restore(void)
{
	TEST_REQUIRE(install_previous(SIGUSR1), "install previous");
	g_prev_hits = 0;
	g_hook_hits = 0;
	TEST_REQUIRE(signal_hook(SIGUSR1, hooked_usr1), "hook usr1");
	raise(SIGUSR1);
	TEST_REQUIRE(g_hook_hits == 1, "hook did not run");
	TEST_REQUIRE(g_prev_hits == 0, "previous handler ran while hooked");
	TEST_REQUIRE(signal_unhook(SIGUSR1), "unhook usr1");
	raise(SIGUSR1);
	TEST_REQUIRE(g_prev_hits == 1, "previous handler not restored");
	TEST_REQUIRE(g_hook_hits == 1, "hook ran after unhook");
	signal(SIGUSR1, SIG_DFL);
	return 0;
}

static int test_double_hook(void)
{
	g_hook_hits = 0;
	TEST_REQUIRE(signal_hook(SIGUSR1, hooked_usr1), "first hook");
	TEST_REQUIRE(signal_hook(SIGUSR1, hooked_usr1), "re-hook");
	raise(SIGUSR1);
	TEST_REQUIRE(g_hook_hits == 1, "re-hook did not run");
	TEST_REQUIRE(signal_unhook(SIGUSR1), "unhook");
	signal(SIGUSR1, SIG_DFL);
	return 0;
}

static void probe_legal(void)
{
}

#if defined(__x86_64__) || defined(__i386__)
static void probe_illegal(void)
{
	__asm__ __volatile__("ud2");
}
#elif defined(__aarch64__)
static void probe_illegal(void)
{
	__asm__ __volatile__(".inst 0x00000000");
}
#elif defined(__arm__)
static void probe_illegal(void)
{
#ifdef __thumb__
	__asm__ __volatile__(".inst 0xde00");
#else
	__asm__ __volatile__(".inst 0xe7f000f0");
#endif
}
#endif

static int test_sigill_probe(void)
{
	TEST_REQUIRE(sigill_probe(probe_legal) == 1, "legal probe failed");
#if defined(__x86_64__) || defined(__i386__) || defined(__aarch64__) || defined(__arm__)
	TEST_REQUIRE(sigill_probe(probe_illegal) == 0, "illegal probe accepted");
#endif
	return 0;
}

static int test_probe_restores_handler(void)
{
	struct sigaction sa;

	TEST_REQUIRE(install_previous(SIGILL), "install SIGILL handler");
	TEST_REQUIRE(sigill_probe(probe_legal) == 1, "probe over user handler");
	g_prev_hits = 0;
	raise(SIGILL);
	TEST_REQUIRE(g_prev_hits == 1, "probe did not restore SIGILL handler");
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = SIG_DFL;
	sigemptyset(&sa.sa_mask);
	sigaction(SIGILL, &sa, NULL);
	return 0;
}

TEST_MAIN("signal_extra",
	TEST_CASE(test_hook_and_restore),
	TEST_CASE(test_double_hook),
	TEST_CASE(test_sigill_probe),
	TEST_CASE(test_probe_restores_handler))
