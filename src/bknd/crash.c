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

GPWNAPI int gpwn_crash_init(unsigned int flags)
{
	(void)flags;
	return 0;
}

GPWNAPI void gpwn_crash_shutdown(void)
{
}

GPWNAPI void gpwn_crash_set_callback(gpwn_crash_callback_t cb)
{
	(void)cb;
}

GPWNAPI int gpwn_crash_set_dump_file(const char *path)
{
	(void)path;
	return 0;
}

GPWNAPI void gpwn_crash_manual_dump(const char *reason)
{
	(void)reason;
}

GPWNAPI int gpwn_crash_is_active(void)
{
	return 0;
}

#else

extern volatile int gpwn_sig_probe_active;

#define GPWN_CRASH_MAX_FRAMES 64
#define GPWN_CRASH_PATH_MAX 512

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
	struct sigaction old[sizeof(g_crash_sigs) / sizeof(g_crash_sigs[0])];
	void *altstack_mem;
};

static struct gpwn_crash_state g_crash;

static int crash_sig_index(int sig)
{
	size_t i;

	for (i = 0; i < sizeof(g_crash_sigs) / sizeof(g_crash_sigs[0]); i++) {
		if (g_crash_sigs[i] == sig)
			return (int)i;
	}
	return -1;
}

static pid_t gpwn_get_tid(void)
{
#if defined(__NR_gettid)
	return (pid_t)syscall(__NR_gettid);
#else
	return getpid();
#endif
}

static void write_str(int fd, const char *s)
{
	size_t n;

	if (fd < 0 || !s)
		return;
	n = strlen(s);
	if (n)
		(void)write(fd, s, n);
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
	write_str(fd, p);
}

static int open_dump_fd(void)
{
	int fd = -1;

	if (g_crash.dump_path[0]) {
		fd = open(g_crash.dump_path, O_WRONLY | O_CREAT | O_APPEND, 0644);
		if (fd >= 0)
			return fd;
	}
	if (gpwn_flog)
		return fileno(gpwn_flog);
	return STDERR_FILENO;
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
	char line[384];

	write_str(fd, "\n=== STACK ===\n");
	if (uc)
		n = gpwn_backtrace_from_ucontext(uc, frames, GPWN_CRASH_MAX_FRAMES);
	else
		n = gpwn_backtrace(frames, GPWN_CRASH_MAX_FRAMES);

	for (i = 0; i < n; i++) {
		if (gpwn_format_frame(frames[i], line, sizeof(line))) {
			write_str(fd, "  #");
			{
				char num[16];
				snprintf(num, sizeof(num), "%d", i);
				write_str(fd, num);
			}
			write_str(fd, ": ");
			write_str(fd, line);
			write_str(fd, "\n");
		} else {
			write_str(fd, "  #");
			write_hex_ptr(fd, (uintptr_t)frames[i]);
			write_str(fd, "\n");
		}
	}
}

static void write_crash_body(int fd, int sig, siginfo_t *info, void *ucontext, const char *reason)
{
	gpwn_crash_info ci;

	memset(&ci, 0, sizeof(ci));
	ci.signal = sig;
	ci.code = info ? info->si_code : 0;
	ci.fault_addr = info ? info->si_addr : 0;
	ci.pid = (int)getpid();
	ci.tid = (int)gpwn_get_tid();

	write_str(fd, "========================================\n");
	write_str(fd, "       GPWN CRASH REPORT\n");
	write_str(fd, "========================================\n");
	if (reason) {
		write_str(fd, "Reason: ");
		write_str(fd, reason);
		write_str(fd, "\n");
	}
	write_str(fd, "Signal: ");
	write_str(fd, sig_name(sig));
	write_str(fd, "\n");
	write_str(fd, "Fault: ");
	write_hex_ptr(fd, (uintptr_t)ci.fault_addr);
	write_str(fd, "\n");
	{
		char buf[64];
		snprintf(buf, sizeof(buf), "Pid: %d Tid: %d\n", ci.pid, ci.tid);
		write_str(fd, buf);
	}

	dump_stack_to_fd(fd, (ucontext_t *)ucontext);
	write_str(fd, "========================================\n");

	if (g_crash.cb)
		g_crash.cb(&ci);
}

static void gpwn_crash_handler(int sig, siginfo_t *info, void *ucontext)
{
	int fd;
	int idx;

	if (gpwn_sig_probe_active)
		return;

	if (__sync_lock_test_and_set(&g_crash.in_handler, 1))
		_exit(1);

	fd = open_dump_fd();
	write_crash_body(fd, sig, info, ucontext, 0);
	if (fd >= 0 && fd != STDERR_FILENO && (!gpwn_flog || fd != fileno(gpwn_flog))) {
		fsync(fd);
		close(fd);
	}

	if (g_crash.flags & GPWN_CRASH_CHAIN) {
		idx = crash_sig_index(sig);
		g_crash.in_handler = 0;
		if (idx >= 0) {
			struct sigaction *old = &g_crash.old[idx];
			if (old->sa_flags & SA_SIGINFO) {
				if (old->sa_sigaction)
					old->sa_sigaction(sig, info, ucontext);
			} else if (old->sa_handler != SIG_DFL && old->sa_handler != SIG_IGN) {
				old->sa_handler(sig);
			} else {
				signal(sig, SIG_DFL);
				raise(sig);
			}
		}
		return;
	}

	_exit(1);
}

static void setup_altstack(void)
{
	stack_t ss;
	size_t sz;

	if (g_crash.altstack_mem)
		return;
	sz = SIGSTKSZ * 4;
	g_crash.altstack_mem = malloc(sz);
	if (!g_crash.altstack_mem)
		return;
	memset(&ss, 0, sizeof(ss));
	ss.ss_sp = g_crash.altstack_mem;
	ss.ss_size = sz;
	sigaltstack(&ss, NULL);
}

GPWNAPI int gpwn_crash_init(unsigned int flags)
{
	struct sigaction sa;
	size_t i;

	if (g_crash.active)
		gpwn_crash_shutdown();

	g_crash.flags = flags;
	if (flags & GPWN_CRASH_ALTSTACK)
		setup_altstack();

	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = gpwn_crash_handler;
	sa.sa_flags = SA_SIGINFO | SA_RESTART;
	if (flags & GPWN_CRASH_ALTSTACK)
		sa.sa_flags |= SA_ONSTACK;
	sigemptyset(&sa.sa_mask);

	for (i = 0; i < sizeof(g_crash_sigs) / sizeof(g_crash_sigs[0]); i++) {
		if (sigaction(g_crash_sigs[i], &sa, &g_crash.old[i]) != 0) {
			gpwn_crash_shutdown();
			return 0;
		}
	}
	g_crash.active = 1;
	return 1;
}

GPWNAPI void gpwn_crash_shutdown(void)
{
	size_t i;

	if (!g_crash.active && !g_crash.altstack_mem)
		return;

	for (i = 0; i < sizeof(g_crash_sigs) / sizeof(g_crash_sigs[0]); i++) {
		if (g_crash.active)
			sigaction(g_crash_sigs[i], &g_crash.old[i], NULL);
	}
	g_crash.active = 0;
	g_crash.in_handler = 0;
	g_crash.cb = 0;
}

GPWNAPI void gpwn_crash_set_callback(gpwn_crash_callback_t cb)
{
	g_crash.cb = cb;
}

GPWNAPI int gpwn_crash_set_dump_file(const char *path)
{
	if (!path || !*path) {
		g_crash.dump_path[0] = '\0';
		return 1;
	}
	strncpy(g_crash.dump_path, path, sizeof(g_crash.dump_path) - 1);
	g_crash.dump_path[sizeof(g_crash.dump_path) - 1] = '\0';
	return 1;
}

GPWNAPI void gpwn_crash_manual_dump(const char *reason)
{
	int fd;

	fd = open_dump_fd();
	write_crash_body(fd, 0, 0, 0, reason ? reason : "manual");
	if (fd >= 0 && fd != STDERR_FILENO && (!gpwn_flog || fd != fileno(gpwn_flog))) {
		fsync(fd);
		close(fd);
	}
	GPWN_LOG("gpwn_crash_manual_dump: %s\n", reason ? reason : "manual");
}

GPWNAPI int gpwn_crash_is_active(void)
{
	return g_crash.active;
}

#endif
