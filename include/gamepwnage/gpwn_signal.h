/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#pragma once

#include "platform.h"

#include <signal.h>
#include <stddef.h>
#include <ucontext.h>

#ifdef __cplusplus
extern "C" {
#endif

#define GPWN_CRASH_CHAIN    (1u << 0)
#define GPWN_CRASH_ALTSTACK (1u << 1)

typedef void (*gpwn_sig_handler_t)(int sig, siginfo_t *info, void *ucontext);

typedef struct {
	int signal;
	int code;
	void *fault_addr;
	int pid;
	int tid;
} gpwn_crash_info;

typedef void (*gpwn_crash_callback_t)(const gpwn_crash_info *info);

GPWNAPI int signal_hook(int signum, gpwn_sig_handler_t handler);
GPWNAPI int signal_unhook(int signum);

GPWNAPI int crash_init(unsigned int flags);
GPWNAPI void crash_shutdown(void);
GPWNAPI void crash_set_callback(gpwn_crash_callback_t cb);
GPWNAPI int crash_set_dump_file(const char *path);
GPWNAPI void crash_manual_dump(const char *reason);
GPWNAPI int crash_is_active(void);

GPWNAPI int gpwn_backtrace(void **frames, int max);
GPWNAPI int gpwn_backtrace_from_ucontext(ucontext_t *uc, void **frames, int max);
GPWNAPI int gpwn_format_frame(void *pc, char *buf, size_t buflen);

/* Compatibility aliases; hidden and weak so libc backtrace is not interposed. */
int backtrace(void **frames, int max);
int backtrace_from_ucontext(ucontext_t *uc, void **frames, int max);
GPWNAPI int format_frame(void *pc, char *buf, size_t buflen);

GPWNAPI int sigill_probe(void (*fn)(void));

#ifdef __cplusplus
}
#endif
