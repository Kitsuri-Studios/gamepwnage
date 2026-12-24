/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#ifdef GPWN_USING_BUILD_CONFIG
#include "config.h"
#else
#ifndef GPWNAPI
#define GPWNAPI
#endif
#ifndef GPWN_BKND
#define GPWN_BKND
#endif
#endif

#include "platform.h"
#include "gpwn_signal.h"
#include "logger.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/syscall.h>

#if !defined(__linux__)

GPWNAPI int crash_init(unsigned int flags)
{
	(void)flags;
	return 0;
}

GPWNAPI void crash_shutdown(void)
{
}

GPWNAPI void crash_set_callback(gpwn_crash_callback_t cb)
{
	(void)cb;
}

GPWNAPI int crash_set_dump_file(const char *path)
{
	(void)path;
	return 0;
}

GPWNAPI void crash_manual_dump(const char *reason)
{
	(void)reason;
}

GPWNAPI int crash_is_active(void)
{
	return 0;
}

#else

#define GPWN_CRASH_MAX_FRAMES 64
#define GPWN_CRASH_PATH_MAX 512
#define GPWN_CRASH_TEXT_MAX 256

static const int g_crash_sigs[] = {
	SIGSEGV,
	SIGBUS,
	SIGFPE,
	SIGILL,
	SIGABRT,
	SIGTRAP,
#ifdef SIGSYS
	SIGSYS,
#endif
};

struct gpwn_crash_state {
	int active;
	int in_handler;
	unsigned int flags;
	gpwn_crash_callback_t cb;
	char dump_path[GPWN_CRASH_PATH_MAX];
	int dump_fd;
	struct sigaction old[sizeof(g_crash_sigs) / sizeof(g_crash_sigs[0])];
	size_t installed;
	void *altstack_mem;
	int altstack_active;
};

static struct gpwn_crash_state g_crash = { .dump_fd = -1 };

static int crash_sig_index(int sig)
{
	size_t i;

	for (i = 0; i < sizeof(g_crash_sigs) / sizeof(g_crash_sigs[0]); i++) {
		if (g_crash_sigs[i] == sig)
			return (int)i;
	}
	return -1;
}

static pid_t get_tid(void)
{
#if defined(__NR_gettid)
	return (pid_t)syscall(__NR_gettid);
#else
	return getpid();
#endif
}

static void write_all(int fd, const char *s, size_t n)
{
	while (n > 0) {
		ssize_t w = write(fd, s, n);

		if (w > 0) {
			s += w;
			n -= (size_t)w;
			continue;
		}
		if (w < 0 && errno == EINTR)
			continue;
		return;
	}
}

#define WRITE_LIT(fd, lit) write_all((fd), (lit), sizeof(lit) - 1)

static size_t text_len(const char *s, size_t max)
{
	size_t n = 0;

	while (n < max && s[n])
		n++;
	return n;
}

static void write_text(int fd, const char *s)
{
	if (s)
		write_all(fd, s, text_len(s, GPWN_CRASH_TEXT_MAX));
}

static void write_uint(int fd, unsigned int v)
{
	char tmp[3 * sizeof(v)];
	char *p = tmp + sizeof(tmp);

	do {
		*--p = (char)('0' + (v % 10u));
		v /= 10u;
	} while (v);
	write_all(fd, p, (size_t)(tmp + sizeof(tmp) - p));
}

static void write_hex_ptr(int fd, uintptr_t v)
{
	char tmp[2 + sizeof(uintptr_t) * 2 + 1];
	char *p = tmp + sizeof(tmp) - 1;
	const char *dig = "0123456789abcdef";

	*p = '\0';
	do {
		*--p = dig[v & 0xf];
		v >>= 4;
	} while (v);
	*--p = 'x';
	*--p = '0';
	write_all(fd, p, (size_t)(tmp + sizeof(tmp) - 1 - p));
}

static int open_dump_path(void)
{
	int fd;

	if (!g_crash.dump_path[0])
		return -1;
	do {
		fd = open(g_crash.dump_path,
			O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
	} while (fd < 0 && errno == EINTR);
	return fd;
}

static int dump_target_fd(void)
{
	return g_crash.dump_fd >= 0 ? g_crash.dump_fd : STDERR_FILENO;
}

static const char *sig_name(int sig)
{
	switch (sig) {
	case SIGSEGV: return "SIGSEGV";
	case SIGBUS:  return "SIGBUS";
	case SIGFPE:  return "SIGFPE";
	case SIGILL:  return "SIGILL";
	case SIGABRT: return "SIGABRT";
	case SIGTRAP: return "SIGTRAP";
#ifdef SIGSYS
	case SIGSYS:  return "SIGSYS";
#endif
	default:      return "UNKNOWN";
	}
}

static void dump_stack_to_fd(int fd, ucontext_t *uc)
{
	void *frames[GPWN_CRASH_MAX_FRAMES];
	int n;
	int i;

	WRITE_LIT(fd, "\n=== STACK ===\n");
	if (uc)
		n = gpwn_backtrace_from_ucontext(uc, frames, GPWN_CRASH_MAX_FRAMES);
	else
		n = gpwn_backtrace(frames, GPWN_CRASH_MAX_FRAMES);

	for (i = 0; i < n; i++) {
		WRITE_LIT(fd, "  #");
		write_uint(fd, (unsigned int)i);
		WRITE_LIT(fd, ": ");
		write_hex_ptr(fd, (uintptr_t)frames[i]);
		WRITE_LIT(fd, "\n");
	}
}

static void write_crash_body(int fd, int sig, siginfo_t *info, void *ucontext, const char *reason)
{
	gpwn_crash_info ci;

	ci.signal = sig;
	ci.code = info ? info->si_code : 0;
	ci.fault_addr = info ? info->si_addr : 0;
	ci.pid = (int)getpid();
	ci.tid = (int)get_tid();

	WRITE_LIT(fd, "========================================\n");
	WRITE_LIT(fd, "       GPWN CRASH REPORT\n");
	WRITE_LIT(fd, "========================================\n");
	if (reason) {
		WRITE_LIT(fd, "Reason: ");
		write_text(fd, reason);
		WRITE_LIT(fd, "\n");
	}
	WRITE_LIT(fd, "Signal: ");
	write_text(fd, sig_name(sig));
	WRITE_LIT(fd, "\n");
	WRITE_LIT(fd, "Fault: ");
	write_hex_ptr(fd, (uintptr_t)ci.fault_addr);
	WRITE_LIT(fd, "\n");
	WRITE_LIT(fd, "Pid: ");
	write_uint(fd, (unsigned int)ci.pid);
	WRITE_LIT(fd, " Tid: ");
	write_uint(fd, (unsigned int)ci.tid);
	WRITE_LIT(fd, "\n");

	dump_stack_to_fd(fd, (ucontext_t *)ucontext);
	WRITE_LIT(fd, "========================================\n");

	if (g_crash.cb)
		g_crash.cb(&ci);
}

static void chain_terminate(int sig)
{
	struct sigaction dfl;
	sigset_t set;
	pid_t pid = getpid();
	pid_t tid = get_tid();

	memset(&dfl, 0, sizeof(dfl));
	dfl.sa_handler = SIG_DFL;
	sigemptyset(&dfl.sa_mask);
	if (sigaction(sig, &dfl, NULL) != 0)
		_exit(1);
	sigemptyset(&set);
	sigaddset(&set, sig);
	if (sigprocmask(SIG_UNBLOCK, &set, NULL) != 0)
		_exit(1);
#if defined(SYS_tgkill)
	if (syscall(SYS_tgkill, pid, tid, sig) == 0)
		_exit(1);
#endif
	raise(sig);
	_exit(1);
}

static void crash_handler(int sig, siginfo_t *info, void *ucontext)
{
	int fd;
	int idx;

	if (__sync_lock_test_and_set(&g_crash.in_handler, 1))
		_exit(1);

	fd = dump_target_fd();
	write_crash_body(fd, sig, info, ucontext, 0);

	if (g_crash.flags & GPWN_CRASH_CHAIN) {
		idx = crash_sig_index(sig);
		if (idx >= 0) {
			struct sigaction *old = &g_crash.old[idx];

			if (old->sa_flags & SA_SIGINFO) {
				if (old->sa_sigaction)
					old->sa_sigaction(sig, info, ucontext);
			} else if (old->sa_handler != SIG_DFL && old->sa_handler != SIG_IGN) {
				old->sa_handler(sig);
			}
		}
		chain_terminate(sig);
	}

	_exit(1);
}

static void setup_altstack(void)
{
	stack_t ss;
	size_t sz;

	if (g_crash.altstack_mem)
		return;
	sz = (size_t)SIGSTKSZ * 4;
	g_crash.altstack_mem = malloc(sz);
	if (!g_crash.altstack_mem)
		return;
	memset(&ss, 0, sizeof(ss));
	ss.ss_sp = g_crash.altstack_mem;
	ss.ss_size = sz;
	if (sigaltstack(&ss, NULL) == 0)
		g_crash.altstack_active = 1;
	else {
		free(g_crash.altstack_mem);
		g_crash.altstack_mem = NULL;
	}
}

static void teardown_altstack(void)
{
	stack_t ss;

	if (!g_crash.altstack_mem)
		return;
	if (g_crash.altstack_active) {
		memset(&ss, 0, sizeof(ss));
		ss.ss_flags = SS_DISABLE;
		sigaltstack(&ss, NULL);
		g_crash.altstack_active = 0;
	}
	free(g_crash.altstack_mem);
	g_crash.altstack_mem = NULL;
}

static void close_dump_fd(void)
{
	if (g_crash.dump_fd >= 0) {
		close(g_crash.dump_fd);
		g_crash.dump_fd = -1;
	}
}

GPWNAPI int crash_init(unsigned int flags)
{
	struct sigaction sa;
	size_t i;
	void *prime[1];

	if (g_crash.active || g_crash.installed)
		crash_shutdown();

	g_crash.flags = flags;
	if (flags & GPWN_CRASH_ALTSTACK)
		setup_altstack();
	if (g_crash.dump_path[0] && g_crash.dump_fd < 0)
		g_crash.dump_fd = open_dump_path();

	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = crash_handler;
	sa.sa_flags = SA_SIGINFO | SA_RESTART;
	if (flags & GPWN_CRASH_ALTSTACK)
		sa.sa_flags |= SA_ONSTACK;
	sigemptyset(&sa.sa_mask);

	for (i = 0; i < sizeof(g_crash_sigs) / sizeof(g_crash_sigs[0]); i++) {
		if (sigaction(g_crash_sigs[i], &sa, &g_crash.old[i]) != 0) {
			size_t j;

			for (j = 0; j < i; j++)
				sigaction(g_crash_sigs[j], &g_crash.old[j], NULL);
			g_crash.installed = 0;
			g_crash.flags = 0;
			close_dump_fd();
			teardown_altstack();
			return 0;
		}
	}
	g_crash.installed = i;
	g_crash.active = 1;
	(void)gpwn_backtrace(prime, 1);
	return 1;
}

GPWNAPI void crash_shutdown(void)
{
	size_t i;

	if (!g_crash.active && !g_crash.installed && !g_crash.altstack_mem) {
		close_dump_fd();
		return;
	}

	for (i = 0; i < g_crash.installed; i++)
		sigaction(g_crash_sigs[i], &g_crash.old[i], NULL);
	g_crash.installed = 0;
	g_crash.active = 0;
	g_crash.in_handler = 0;
	g_crash.flags = 0;
	g_crash.cb = 0;
	close_dump_fd();
	teardown_altstack();
}

GPWNAPI void crash_set_callback(gpwn_crash_callback_t cb)
{
	g_crash.cb = cb;
}

GPWNAPI int crash_set_dump_file(const char *path)
{
	close_dump_fd();
	if (!path || !*path) {
		g_crash.dump_path[0] = '\0';
		return 1;
	}
	strncpy(g_crash.dump_path, path, sizeof(g_crash.dump_path) - 1);
	g_crash.dump_path[sizeof(g_crash.dump_path) - 1] = '\0';
	g_crash.dump_fd = open_dump_path();
	return 1;
}

GPWNAPI void crash_manual_dump(const char *reason)
{
	int fd = dump_target_fd();

	write_crash_body(fd, 0, 0, 0, reason ? reason : "manual");
	if (fd != STDERR_FILENO)
		fsync(fd);
	GPWN_LOG("crash_manual_dump: %s\n", reason ? reason : "manual");
}

GPWNAPI int crash_is_active(void)
{
	return g_crash.active;
}

#endif
