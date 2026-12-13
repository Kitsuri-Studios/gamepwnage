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

#include <string.h>
#include <errno.h>
#include <setjmp.h>
#include <signal.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/syscall.h>

#if !defined(__linux__)

GPWNAPI int signal_hook(int signum, gpwn_sig_handler_t handler)
{
	(void)signum;
	(void)handler;
	return 0;
}

GPWNAPI int signal_unhook(int signum)
{
	(void)signum;
	return 0;
}

GPWNAPI int sigill_probe(void (*fn)(void))
{
	(void)fn;
	return 0;
}

volatile int gpwn_sig_probe_active = 0;

#else

#define GPWN_SIG_SLOTS NSIG

struct gpwn_sig_slot {
	int hooked;
	gpwn_sig_handler_t handler;
	struct sigaction old;
};

static struct gpwn_sig_slot g_slots[GPWN_SIG_SLOTS];
volatile int gpwn_sig_probe_active = 0;

static void raise_default(int sig)
{
	struct sigaction dfl;
	sigset_t set;
	pid_t pid = getpid();
	pid_t tid = getpid();

	memset(&dfl, 0, sizeof(dfl));
	dfl.sa_handler = SIG_DFL;
	sigemptyset(&dfl.sa_mask);
	if (sigaction(sig, &dfl, NULL) != 0)
		return;
	sigemptyset(&set);
	sigaddset(&set, sig);
	if (sigprocmask(SIG_UNBLOCK, &set, NULL) != 0)
		return;
#if defined(__NR_gettid)
	tid = (pid_t)syscall(__NR_gettid);
#endif
#if defined(SYS_tgkill)
	syscall(SYS_tgkill, pid, tid, sig);
#else
	raise(sig);
#endif
}

static void chain_previous(int sig, siginfo_t *info, void *ucontext, const struct sigaction *old)
{
	if (old->sa_flags & SA_SIGINFO) {
		if (old->sa_sigaction)
			old->sa_sigaction(sig, info, ucontext);
		else
			raise_default(sig);
		return;
	}
	if (old->sa_handler == SIG_IGN)
		return;
	if (old->sa_handler == SIG_DFL || !old->sa_handler) {
		raise_default(sig);
		return;
	}
	old->sa_handler(sig);
}

static void sig_dispatch(int sig, siginfo_t *info, void *ucontext)
{
	struct gpwn_sig_slot *slot;
	gpwn_sig_handler_t h;
	struct sigaction old;

	if (sig < 0 || sig >= GPWN_SIG_SLOTS)
		return;
	slot = &g_slots[sig];
	h = __atomic_load_n(&slot->handler, __ATOMIC_ACQUIRE);
	if (h) {
		h(sig, info, ucontext);
		return;
	}
	old = slot->old;
	chain_previous(sig, info, ucontext, &old);
}

GPWNAPI int signal_hook(int signum, gpwn_sig_handler_t handler)
{
	struct sigaction sa;

	if (signum <= 0 || signum >= GPWN_SIG_SLOTS || !handler)
		return 0;
	if (g_slots[signum].hooked)
		signal_unhook(signum);

	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = sig_dispatch;
	sa.sa_flags = SA_SIGINFO | SA_RESTART;
	sigemptyset(&sa.sa_mask);

	__atomic_store_n(&g_slots[signum].handler, handler, __ATOMIC_RELEASE);
	if (sigaction(signum, &sa, &g_slots[signum].old) != 0) {
		__atomic_store_n(&g_slots[signum].handler, (gpwn_sig_handler_t)0,
			__ATOMIC_RELEASE);
		return 0;
	}
	g_slots[signum].hooked = 1;
	return 1;
}

GPWNAPI int signal_unhook(int signum)
{
	if (signum <= 0 || signum >= GPWN_SIG_SLOTS)
		return 0;
	if (!g_slots[signum].hooked)
		return 0;
	if (sigaction(signum, &g_slots[signum].old, NULL) != 0)
		return 0;
	__atomic_store_n(&g_slots[signum].handler, (gpwn_sig_handler_t)0,
		__ATOMIC_RELEASE);
	g_slots[signum].hooked = 0;
	return 1;
}

static _Thread_local sigjmp_buf g_probe_jmp;
static _Thread_local volatile int g_probe_hit;

static void probe_sigill(int sig, siginfo_t *info, void *ucontext)
{
	(void)sig;
	(void)info;
	(void)ucontext;
	g_probe_hit = 1;
	siglongjmp(g_probe_jmp, 1);
}

GPWNAPI int sigill_probe(void (*fn)(void))
{
	struct sigaction sa;
	struct sigaction old;
	int ok;

	if (!fn)
		return 0;

	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = probe_sigill;
	sa.sa_flags = SA_SIGINFO;
	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGILL, &sa, &old) != 0)
		return 0;

	g_probe_hit = 0;
	gpwn_sig_probe_active = 1;
	if (sigsetjmp(g_probe_jmp, 1) == 0) {
		fn();
		ok = 1;
	} else {
		ok = 0;
	}
	gpwn_sig_probe_active = 0;
	sigaction(SIGILL, &old, NULL);
	return ok && !g_probe_hit;
}

#endif
