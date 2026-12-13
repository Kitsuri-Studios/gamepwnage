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

#if defined(__GNUC__)
#define GPWN_LOCAL __attribute__((visibility("hidden")))
#define GPWN_WEAK __attribute__((weak))
#else
#define GPWN_LOCAL
#define GPWN_WEAK
#endif

#define GPWN_BT_MAX_WALK 64
#define GPWN_BT_STACK_SPAN ((uintptr_t)64 * 1024 * 1024)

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

GPWN_LOCAL GPWN_WEAK int backtrace(void **frames, int max)
{
	return gpwn_backtrace(frames, max);
}

GPWN_LOCAL GPWN_WEAK int backtrace_from_ucontext(ucontext_t *uc, void **frames, int max)
{
	return gpwn_backtrace_from_ucontext(uc, frames, max);
}

GPWNAPI GPWN_WEAK int format_frame(void *pc, char *buf, size_t buflen)
{
	return gpwn_format_frame(pc, buf, buflen);
}

#else

#include <sys/mman.h>
#include <sys/syscall.h>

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

static size_t bt_page_size(void)
{
	static size_t page_size;

	if (page_size == 0) {
		long v = sysconf(_SC_PAGESIZE);

		page_size = v > 0 ? (size_t)v : 4096;
	}
	return page_size;
}

static int addr_mapped(uintptr_t addr, size_t len)
{
	size_t ps = bt_page_size();
	uintptr_t page;
	uintptr_t last;
	unsigned char vec;

	if (len == 0)
		return 1;
	if (addr > UINTPTR_MAX - len)
		return 0;
	page = addr & ~(uintptr_t)(ps - 1);
	last = (addr + len - 1) & ~(uintptr_t)(ps - 1);
	while (page <= last) {
#if defined(SYS_mincore)
		if (syscall(SYS_mincore, (void *)page, ps, &vec) != 0)
			return 0;
#else
		if (mincore((void *)page, ps, &vec) != 0)
			return 0;
#endif
		if (page > UINTPTR_MAX - ps)
			break;
		page += ps;
	}
	return 1;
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

static int walk_fp_chain(void **frames, int max, uintptr_t pc, uintptr_t fp,
	uintptr_t lr, uintptr_t sp)
{
	int n = 0;
	int i;

	if (!frames || max <= 0)
		return 0;

	if (pc > 0x1000 && n < max)
		frames[n++] = (void *)pc;

	if (lr > 0x1000 && lr != pc && n < max)
		frames[n++] = (void *)lr;

	if (fp <= 0x1000 || fp < sp || fp - sp > GPWN_BT_STACK_SPAN)
		return n;
	if ((fp & (sizeof(uintptr_t) - 1)) != 0)
		return n;

	for (i = 0; i < GPWN_BT_MAX_WALK && n < max; i++) {
		uintptr_t *frame_ptr;
		uintptr_t next_fp;
		uintptr_t ret;

		if (fp < sp || fp - sp > GPWN_BT_STACK_SPAN)
			break;
		if (!addr_mapped(fp, sizeof(uintptr_t) * 2))
			break;
		frame_ptr = (uintptr_t *)fp;
		next_fp = frame_ptr[0];
		ret = frame_ptr[1];
		if (ret > 0x1000 && addr_mapped(ret, 1))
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
	uintptr_t sp = 0;

	if (!frames || max <= 0)
		return 0;

#if defined(__aarch64__)
	__asm__ __volatile__("adr %0, ." : "=r"(pc));
	__asm__ __volatile__("mov %0, x29" : "=r"(fp));
	__asm__ __volatile__("mov %0, x30" : "=r"(lr));
	__asm__ __volatile__("mov %0, sp" : "=r"(sp));
#elif defined(__arm__)
	__asm__ __volatile__("mov %0, pc" : "=r"(pc));
	__asm__ __volatile__("mov %0, r11" : "=r"(fp));
	__asm__ __volatile__("mov %0, lr" : "=r"(lr));
	__asm__ __volatile__("mov %0, sp" : "=r"(sp));
#elif defined(__x86_64__)
	__asm__ __volatile__("lea (%%rip), %0" : "=r"(pc));
	__asm__ __volatile__("mov %%rbp, %0" : "=r"(fp));
	__asm__ __volatile__("mov %%rsp, %0" : "=r"(sp));
	lr = 0;
#elif defined(__i386__)
	__asm__ __volatile__("call 1f; 1: pop %0" : "=r"(pc));
	__asm__ __volatile__("mov %%ebp, %0" : "=r"(fp));
	__asm__ __volatile__("mov %%esp, %0" : "=r"(sp));
	lr = 0;
#else
	(void)pc;
	(void)fp;
	(void)lr;
	(void)sp;
	return 0;
#endif
	return walk_fp_chain(frames, max, pc, fp, lr, sp);
}

GPWNAPI int gpwn_backtrace_from_ucontext(ucontext_t *uc, void **frames, int max)
{
	uintptr_t pc = 0;
	uintptr_t fp = 0;
	uintptr_t lr = 0;
	uintptr_t sp = 0;

	if (!uc || !frames || max <= 0)
		return 0;

#if defined(__aarch64__)
	pc = (uintptr_t)uc->uc_mcontext.pc;
	fp = (uintptr_t)uc->uc_mcontext.regs[29];
	lr = (uintptr_t)uc->uc_mcontext.regs[30];
	sp = (uintptr_t)uc->uc_mcontext.sp;
#elif defined(__arm__)
	pc = (uintptr_t)uc->uc_mcontext.arm_pc;
	fp = (uintptr_t)uc->uc_mcontext.arm_fp;
	lr = (uintptr_t)uc->uc_mcontext.arm_lr;
	sp = (uintptr_t)uc->uc_mcontext.arm_sp;
#elif defined(__x86_64__)
	pc = (uintptr_t)uc->uc_mcontext.gregs[REG_RIP];
	fp = (uintptr_t)uc->uc_mcontext.gregs[REG_RBP];
	sp = (uintptr_t)uc->uc_mcontext.gregs[REG_RSP];
	lr = 0;
#elif defined(__i386__)
	pc = (uintptr_t)uc->uc_mcontext.gregs[REG_EIP];
	fp = (uintptr_t)uc->uc_mcontext.gregs[REG_EBP];
	sp = (uintptr_t)uc->uc_mcontext.gregs[REG_ESP];
	lr = 0;
#else
	(void)uc;
	return 0;
#endif
	return walk_fp_chain(frames, max, pc, fp, lr, sp);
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

GPWN_LOCAL GPWN_WEAK int backtrace(void **frames, int max)
{
	return gpwn_backtrace(frames, max);
}

GPWN_LOCAL GPWN_WEAK int backtrace_from_ucontext(ucontext_t *uc, void **frames, int max)
{
	return gpwn_backtrace_from_ucontext(uc, frames, max);
}

GPWNAPI GPWN_WEAK int format_frame(void *pc, char *buf, size_t buflen)
{
	return gpwn_format_frame(pc, buf, buflen);
}

#endif
