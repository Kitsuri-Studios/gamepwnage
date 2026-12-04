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

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <dlfcn.h>

#if !defined(__linux__)

GPWNAPI int gpwn_backtrace(void **frames, int max)
{
	(void)frames;
	(void)max;
	return 0;
}

GPWNAPI int gpwn_backtrace_from_ucontext(ucontext_t *uc, void **frames, int max)
{
	(void)uc;
	(void)frames;
	(void)max;
	return 0;
}

GPWNAPI int gpwn_format_frame(void *pc, char *buf, size_t buflen)
{
	if (!buf || buflen == 0)
		return 0;
	snprintf(buf, buflen, "%p", pc);
	return 0;
}

#else

static const char *path_basename(const char *path)
{
	const char *base = path;

	for (const char *p = path; *p; p++) {
		if (*p == '/')
			base = p + 1;
	}
	return (base && *base) ? base : path;
}

static int hex_digit(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

static uintptr_t parse_hex(const char *s, const char **end_out)
{
	uintptr_t v = 0;
	int d;

	while ((d = hex_digit(*s)) >= 0) {
		v = (v << 4) | (uintptr_t)d;
		s++;
	}
	if (end_out)
		*end_out = s;
	return v;
}

static int format_pc_module(char *out, size_t out_sz, uintptr_t pc)
{
	int maps_fd;
	char buf[1024];
	size_t fill = 0;
	int found = 0;

	if (!out || out_sz == 0)
		return 0;
	out[0] = '\0';

	maps_fd = open("/proc/self/maps", O_RDONLY);
	if (maps_fd < 0) {
		snprintf(out, out_sz, "<no maps>");
		return 0;
	}

	while (!found) {
		ssize_t n = read(maps_fd, buf + fill, sizeof(buf) - 1 - fill);
		char *line;
		char *next;
		size_t remain;

		if (n <= 0)
			break;
		fill += (size_t)n;
		buf[fill] = '\0';

		line = buf;
		while ((next = strchr(line, '\n')) != NULL) {
			const char *p;
			uintptr_t start;
			uintptr_t end;
			uintptr_t file_off;
			int f;

			*next = '\0';
			p = line;
			start = parse_hex(p, &p);
			if (*p != '-') {
				line = next + 1;
				continue;
			}
			p++;
			end = parse_hex(p, &p);
			while (*p == ' ')
				p++;
			while (*p && *p != ' ')
				p++;
			while (*p == ' ')
				p++;
			file_off = parse_hex(p, &p);
			for (f = 0; f < 2; f++) {
				while (*p == ' ')
					p++;
				while (*p && *p != ' ')
					p++;
			}
			while (*p == ' ')
				p++;

			if (pc >= start && pc < end) {
				if (*p) {
					snprintf(out, out_sz, "%s +0x%lx",
						path_basename(p),
						(unsigned long)((pc - start) + file_off));
				} else {
					snprintf(out, out_sz, "[anon] +0x%lx",
						(unsigned long)(pc - start));
				}
				found = 1;
				break;
			}
			line = next + 1;
		}

		if (found)
			break;

		remain = 0;
		if (line >= buf && line < buf + fill) {
			remain = fill - (size_t)(line - buf);
			if (remain > 0 && remain < sizeof(buf))
				memmove(buf, line, remain);
			else
				remain = 0;
		}
		fill = remain;
	}

	close(maps_fd);
	if (!found)
		snprintf(out, out_sz, "<unknown>");
	return found;
}

static int walk_fp_chain(void **frames, int max, uintptr_t pc, uintptr_t fp, uintptr_t lr)
{
	int n = 0;
	int i;

	if (!frames || max <= 0)
		return 0;

	if (pc > 0x1000 && n < max)
		frames[n++] = (void *)pc;

	if (lr > 0x1000 && lr != pc && n < max)
		frames[n++] = (void *)lr;

	for (i = 0; i < 64 && fp > 0x1000 && (fp & (sizeof(void *) - 1)) == 0 && n < max; i++) {
		uintptr_t *frame_ptr = (uintptr_t *)fp;
		uintptr_t next_fp;
		uintptr_t ret;

		next_fp = frame_ptr[0];
		ret = frame_ptr[1];
		if (ret > 0x1000)
			frames[n++] = (void *)ret;
		if (next_fp <= fp)
			break;
		fp = next_fp;
	}
	return n;
}

GPWNAPI int gpwn_backtrace(void **frames, int max)
{
	uintptr_t pc = 0;
	uintptr_t fp = 0;
	uintptr_t lr = 0;

	if (!frames || max <= 0)
		return 0;

#if defined(__aarch64__)
	__asm__ __volatile__("adr %0, ." : "=r"(pc));
	__asm__ __volatile__("mov %0, x29" : "=r"(fp));
	__asm__ __volatile__("mov %0, x30" : "=r"(lr));
#elif defined(__arm__)
	__asm__ __volatile__("mov %0, pc" : "=r"(pc));
	__asm__ __volatile__("mov %0, r11" : "=r"(fp));
	__asm__ __volatile__("mov %0, lr" : "=r"(lr));
#elif defined(__x86_64__)
	__asm__ __volatile__("lea (%%rip), %0" : "=r"(pc));
	__asm__ __volatile__("mov %%rbp, %0" : "=r"(fp));
	lr = 0;
#elif defined(__i386__)
	__asm__ __volatile__("call 1f; 1: pop %0" : "=r"(pc));
	__asm__ __volatile__("mov %%ebp, %0" : "=r"(fp));
	lr = 0;
#else
	(void)pc;
	(void)fp;
	(void)lr;
	return 0;
#endif
	return walk_fp_chain(frames, max, pc, fp, lr);
}

GPWNAPI int gpwn_backtrace_from_ucontext(ucontext_t *uc, void **frames, int max)
{
	uintptr_t pc = 0;
	uintptr_t fp = 0;
	uintptr_t lr = 0;

	if (!uc || !frames || max <= 0)
		return 0;

#if defined(__aarch64__)
	pc = (uintptr_t)uc->uc_mcontext.pc;
	fp = (uintptr_t)uc->uc_mcontext.regs[29];
	lr = (uintptr_t)uc->uc_mcontext.regs[30];
#elif defined(__arm__)
	pc = (uintptr_t)uc->uc_mcontext.arm_pc;
	fp = (uintptr_t)uc->uc_mcontext.arm_fp;
	lr = (uintptr_t)uc->uc_mcontext.arm_lr;
#elif defined(__x86_64__)
	pc = (uintptr_t)uc->uc_mcontext.gregs[REG_RIP];
	fp = (uintptr_t)uc->uc_mcontext.gregs[REG_RBP];
	lr = 0;
#elif defined(__i386__)
	pc = (uintptr_t)uc->uc_mcontext.gregs[REG_EIP];
	fp = (uintptr_t)uc->uc_mcontext.gregs[REG_EBP];
	lr = 0;
#else
	(void)uc;
	return 0;
#endif
	return walk_fp_chain(frames, max, pc, fp, lr);
}

GPWNAPI int gpwn_format_frame(void *pc, char *buf, size_t buflen)
{
	char mod[256];
	Dl_info info;
	uintptr_t addr;

	if (!buf || buflen == 0)
		return 0;
	addr = (uintptr_t)pc;
	format_pc_module(mod, sizeof(mod), addr);
	if (dladdr(pc, &info) && info.dli_sname) {
		snprintf(buf, buflen, "%s  %s+0x%lx",
			mod,
			info.dli_sname,
			(unsigned long)(addr - (uintptr_t)info.dli_saddr));
	} else {
		snprintf(buf, buflen, "%s", mod);
	}
	return 1;
}

#endif
