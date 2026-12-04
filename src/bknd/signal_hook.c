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

#if !defined(__linux__)

GPWNAPI int gpwn_signal_hook(int signum, gpwn_sig_handler_t handler)
{
	(void)signum;
	(void)handler;
	return 0;
}

GPWNAPI int gpwn_signal_unhook(int signum)
{
	(void)signum;
	return 0;
}

GPWNAPI int gpwn_sigill_probe(void (*fn)(void))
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

static void gpwn_sig_dispatch(int sig, siginfo_t *info, void *ucontext)
{
	gpwn_sig_handler_t h;

	if (sig < 0 || sig >= GPWN_SIG_SLOTS)
		return;
	h = g_slots[sig].handler;
	if (h)
		h(sig, info, ucontext);
}

GPWNAPI int gpwn_signal_hook(int signum, gpwn_sig_handler_t handler)
{
	struct sigaction sa;

	if (signum <= 0 || signum >= GPWN_SIG_SLOTS || !handler)
		return 0;
	if (g_slots[signum].hooked)
		gpwn_signal_unhook(signum);

	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = gpwn_sig_dispatch;
	sa.sa_flags = SA_SIGINFO | SA_RESTART;
	sigemptyset(&sa.sa_mask);
	if (sigaction(signum, &sa, &g_slots[signum].old) != 0)
		return 0;
	g_slots[signum].handler = handler;
	g_slots[signum].hooked = 1;
	return 1;
}

GPWNAPI int gpwn_signal_unhook(int signum)
{
	if (signum <= 0 || signum >= GPWN_SIG_SLOTS)
		return 0;
	if (!g_slots[signum].hooked)
		return 0;
	if (sigaction(signum, &g_slots[signum].old, NULL) != 0)
		return 0;
	g_slots[signum].handler = 0;
	g_slots[signum].hooked = 0;
	memset(&g_slots[signum].old, 0, sizeof(g_slots[signum].old));
	return 1;
}

static sigjmp_buf g_probe_jmp;
static volatile int g_probe_hit;

static void gpwn_probe_sigill(int sig, siginfo_t *info, void *ucontext)
{
	(void)sig;
	(void)info;
	(void)ucontext;
	g_probe_hit = 1;
	siglongjmp(g_probe_jmp, 1);
}

GPWNAPI int gpwn_sigill_probe(void (*fn)(void))
{
	struct sigaction sa;
	struct sigaction old;
	int ok;

	if (!fn)
		return 0;

	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = gpwn_probe_sigill;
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
