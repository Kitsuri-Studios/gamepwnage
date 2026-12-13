#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdint.h>

#include "gpwn_signal.h"
#include "tester/suite.h"

static volatile int g_child_wr = -1;

static void old_segv_handler(int sig, siginfo_t *info, void *ucontext)
{
	char c = 'B';

	(void)sig;
	(void)info;
	(void)ucontext;
	if (g_child_wr >= 0)
		(void)write(g_child_wr, &c, 1);
}

static void parent_alarm(int sig)
{
	(void)sig;
	_exit(99);
}

static int wait_child(pid_t pid)
{
	struct sigaction sa;
	int status = -1;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = parent_alarm;
	sigemptyset(&sa.sa_mask);
	sigaction(SIGALRM, &sa, NULL);
	alarm(10);
	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR) {
			alarm(0);
			return -1;
		}
	}
	alarm(0);
	return status;
}

static int make_temp(char *path, size_t len)
{
	int fd;

	if (snprintf(path, len, "/tmp/gpwn_crash_extraXXXXXX") >= (int)len)
		return -1;
	fd = mkstemp(path);
	if (fd >= 0)
		close(fd);
	return fd >= 0 ? 0 : -1;
}

static int read_file(const char *path, char *buf, size_t len)
{
	int fd = open(path, O_RDONLY);
	ssize_t n;

	if (fd < 0)
		return -1;
	n = read(fd, buf, len - 1);
	close(fd);
	if (n < 0)
		return -1;
	buf[n] = '\0';
	return 0;
}

static int test_no_chain_terminates(void)
{
	char path[64];
	char body[4096];
	pid_t pid;
	int status;

	TEST_REQUIRE(make_temp(path, sizeof(path)) == 0, "mkstemp");
	pid = fork();
	TEST_REQUIRE(pid >= 0, "fork");
	if (pid == 0) {
		alarm(5);
		if (!crash_init(0))
			_exit(2);
		crash_set_dump_file(path);
		*(volatile int *)(uintptr_t)16 = 1;
		_exit(3);
	}
	status = wait_child(pid);
	TEST_REQUIRE(status >= 0, "waitpid");
	TEST_REQUIRE(!WIFSIGNALED(status) || WTERMSIG(status) != SIGALRM,
		"child hung without chain");
	TEST_REQUIRE(WIFEXITED(status), "no-chain child did not exit");
	TEST_REQUIRE(WEXITSTATUS(status) == 1, "no-chain handler did not _exit(1)");
	TEST_REQUIRE(read_file(path, body, sizeof(body)) == 0, "read dump");
	TEST_REQUIRE(strstr(body, "GPWN CRASH REPORT") != NULL, "no crash header");
	unlink(path);
	return 0;
}

static int test_chain_default_terminates(void)
{
	char path[64];
	pid_t pid;
	int status;

	TEST_REQUIRE(make_temp(path, sizeof(path)) == 0, "mkstemp");
	pid = fork();
	TEST_REQUIRE(pid >= 0, "fork");
	if (pid == 0) {
		alarm(5);
		crash_set_dump_file(path);
		if (!crash_init(GPWN_CRASH_CHAIN))
			_exit(2);
		*(volatile int *)(uintptr_t)16 = 1;
		_exit(3);
	}
	status = wait_child(pid);
	TEST_REQUIRE(status >= 0, "waitpid");
	TEST_REQUIRE(!WIFSIGNALED(status) || WTERMSIG(status) != SIGALRM,
		"chained child hung");
	TEST_REQUIRE(WIFSIGNALED(status), "chained child did not die");
	TEST_REQUIRE(WTERMSIG(status) == SIGSEGV, "chained child died on wrong signal");
	unlink(path);
	return 0;
}

static int test_chain_calls_previous(void)
{
	int fds[2];
	pid_t pid;
	int status;
	char c = 0;
	ssize_t n;

	TEST_REQUIRE(pipe(fds) == 0, "pipe");
	pid = fork();
	TEST_REQUIRE(pid >= 0, "fork");
	if (pid == 0) {
		struct sigaction sa;

		alarm(5);
		close(fds[0]);
		g_child_wr = fds[1];
		memset(&sa, 0, sizeof(sa));
		sa.sa_sigaction = old_segv_handler;
		sa.sa_flags = SA_SIGINFO;
		sigemptyset(&sa.sa_mask);
		if (sigaction(SIGSEGV, &sa, NULL) != 0)
			_exit(2);
		crash_set_dump_file("/dev/null");
		if (!crash_init(GPWN_CRASH_CHAIN))
			_exit(2);
		*(volatile int *)(uintptr_t)16 = 1;
		_exit(3);
	}
	close(fds[1]);
	status = wait_child(pid);
	n = read(fds[0], &c, 1);
	close(fds[0]);
	TEST_REQUIRE(status >= 0, "waitpid");
	TEST_REQUIRE(!WIFSIGNALED(status) || WTERMSIG(status) != SIGALRM,
		"chained child hung");
	TEST_REQUIRE(n == 1 && c == 'B', "previous handler was not chained");
	TEST_REQUIRE(WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV,
		"chain did not re-raise the fault");
	return 0;
}

static int test_dump_has_stack(void)
{
	char path[64];
	char body[8192];
	pid_t pid;
	int status;

	TEST_REQUIRE(make_temp(path, sizeof(path)) == 0, "mkstemp");
	pid = fork();
	TEST_REQUIRE(pid >= 0, "fork");
	if (pid == 0) {
		alarm(5);
		crash_set_dump_file(path);
		if (!crash_init(GPWN_CRASH_CHAIN | GPWN_CRASH_ALTSTACK))
			_exit(2);
		*(volatile int *)(uintptr_t)16 = 1;
		_exit(3);
	}
	status = wait_child(pid);
	TEST_REQUIRE(status >= 0, "waitpid");
	TEST_REQUIRE(WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV,
		"chained child did not die on SIGSEGV");
	TEST_REQUIRE(read_file(path, body, sizeof(body)) == 0, "read dump");
	TEST_REQUIRE(strstr(body, "=== STACK ===") != NULL, "no stack section");
	TEST_REQUIRE(strstr(body, "Signal: SIGSEGV") != NULL, "no signal line");
	unlink(path);
	return 0;
}

static int (*g_real_sigaction)(int, const struct sigaction *, struct sigaction *);
static int g_sigaction_calls;
static int g_sigaction_fail_at = -1;

#if defined(__GLIBC__)
int sigaction(int signum, const struct sigaction *act, struct sigaction *oldact)
{
	if (!g_real_sigaction) {
		void *p = dlsym(RTLD_NEXT, "sigaction");
		memcpy(&g_real_sigaction, &p, sizeof(p));
	}
	g_sigaction_calls++;
	if (g_sigaction_fail_at >= 0 && g_sigaction_calls == g_sigaction_fail_at) {
		errno = EINVAL;
		return -1;
	}
	if (!g_real_sigaction)
		return -1;
	return g_real_sigaction(signum, act, oldact);
}
#endif

static int handler_matches(int sig, const struct sigaction *want)
{
	struct sigaction cur;

	if (sigaction(sig, NULL, &cur) != 0)
		return 0;
	if ((want->sa_flags & SA_SIGINFO) || (cur.sa_flags & SA_SIGINFO))
		return cur.sa_sigaction == want->sa_sigaction;
	return cur.sa_handler == want->sa_handler;
}

static int test_rollback_on_failure(void)
{
#if !defined(__GLIBC__)
	return 0;
#else
	static const int sigs[] = { SIGSEGV, SIGBUS, SIGFPE, SIGILL };
	struct sigaction before[sizeof(sigs) / sizeof(sigs[0])];
	stack_t ss;
	size_t i;
	int ok = 1;

	crash_shutdown();
	for (i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++)
		ok &= sigaction(sigs[i], NULL, &before[i]) == 0;
	TEST_REQUIRE(ok, "snapshot handlers");
	g_sigaction_calls = 0;
	g_sigaction_fail_at = 3;
	TEST_REQUIRE(crash_init(GPWN_CRASH_ALTSTACK | GPWN_CRASH_CHAIN) == 0,
		"partial init was reported as success");
	g_sigaction_fail_at = -1;
	TEST_REQUIRE(!crash_is_active(), "active after failed init");
	for (i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++)
		TEST_REQUIRE(handler_matches(sigs[i], &before[i]),
			"handler not rolled back");
	memset(&ss, 0, sizeof(ss));
	TEST_REQUIRE(sigaltstack(NULL, &ss) == 0, "sigaltstack query");
	TEST_REQUIRE((ss.ss_flags & SS_DISABLE) != 0, "altstack not removed");
	TEST_REQUIRE(crash_init(GPWN_CRASH_CHAIN), "init after rollback");
	crash_shutdown();
	return 0;
#endif
}

static int test_init_shutdown_cycle(void)
{
	char path[64];
	char body[4096];

	TEST_REQUIRE(make_temp(path, sizeof(path)) == 0, "mkstemp");
	crash_set_dump_file(path);
	TEST_REQUIRE(crash_init(GPWN_CRASH_ALTSTACK | GPWN_CRASH_CHAIN), "init");
	TEST_REQUIRE(crash_is_active(), "not active");
	crash_manual_dump("cycle");
	crash_shutdown();
	TEST_REQUIRE(!crash_is_active(), "still active");
	TEST_REQUIRE(read_file(path, body, sizeof(body)) == 0, "read dump");
	TEST_REQUIRE(strstr(body, "cycle") != NULL, "manual reason missing");
	TEST_REQUIRE(crash_init(GPWN_CRASH_CHAIN), "re-init");
	crash_shutdown();
	crash_set_dump_file(NULL);
	unlink(path);
	return 0;
}

TEST_MAIN("crash_extra",
	TEST_CASE(test_no_chain_terminates),
	TEST_CASE(test_chain_default_terminates),
	TEST_CASE(test_chain_calls_previous),
	TEST_CASE(test_dump_has_stack),
	TEST_CASE(test_init_shutdown_cycle),
	TEST_CASE(test_rollback_on_failure))
