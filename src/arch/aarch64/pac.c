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

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include "platform.h"
#include "gpwn_signal.h"

#if defined(__aarch64__)

#if defined(__has_include)
#if __has_include(<ptrauth.h>)
#include <ptrauth.h>
#define GPWN_HAVE_PTRAUTH 1
#endif
#if __has_include(<sys/auxv.h>)
#include <sys/auxv.h>
#define GPWN_HAVE_AUXV 1
#endif
#if __has_include(<asm/hwcap.h>)
#include <asm/hwcap.h>
#endif
#endif

#ifndef HWCAP_PACA
#define HWCAP_PACA (1ULL << 30)
#endif

#define GPWN_VA48_MASK 0x0000ffffffffffffull
#define GPWN_VA52_MASK 0x000fffffffffffffull

uintptr_t xpaci(uintptr_t x);

static unsigned g_va_bits;

static int hexval(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

static uintptr_t maps_max_end(void)
{
	char buf[4096];
	size_t fill = 0;
	uintptr_t max_end = 0;
	int fd = open("/proc/self/maps", O_RDONLY);

	if (fd < 0)
		return 0;

	for (;;) {
		ssize_t n = read(fd, buf + fill, sizeof(buf) - fill - 1);
		char *line;
		char *next;

		if (n <= 0)
			break;
		fill += (size_t)n;
		buf[fill] = '\0';
		line = buf;
		while ((next = strchr(line, '\n')) != NULL) {
			const char *p = line;
			uintptr_t start = 0;
			uintptr_t end = 0;
			int d;

			*next = '\0';
			while ((d = hexval(*p)) >= 0) {
				start = (start << 4) | (uintptr_t)d;
				p++;
			}
			if (*p == '-') {
				p++;
				while ((d = hexval(*p)) >= 0) {
					end = (end << 4) | (uintptr_t)d;
					p++;
				}
				if (end > max_end)
					max_end = end;
			}
			line = next + 1;
		}
		if (line > buf) {
			size_t remain = fill - (size_t)(line - buf);

			memmove(buf, line, remain);
			fill = remain;
		} else if (fill < sizeof(buf) - 1) {
			/* keep the partial line for the next read */
		} else {
			fill = 0;
		}
	}
	close(fd);
	return max_end;
}

static int high_va_probe(void)
{
	static const uintptr_t hints[] = {
		(uintptr_t)1 << 48,
		(uintptr_t)1 << 49,
		(uintptr_t)1 << 50,
		(uintptr_t)1 << 51,
	};
	long page = sysconf(_SC_PAGESIZE);
	size_t i;

	if (page <= 0)
		page = 4096;
	for (i = 0; i < sizeof(hints) / sizeof(hints[0]); i++) {
		int flags = MAP_PRIVATE | MAP_ANONYMOUS
#ifdef MAP_NORESERVE
			| MAP_NORESERVE
#endif
			;
#if defined(SYS_mmap)
		long r = syscall(SYS_mmap, (void *)hints[i], (size_t)page,
			PROT_NONE, flags, -1, 0);
		uintptr_t got;

		if (r < 0 && r > -4096)
			continue;
		got = (uintptr_t)r;
		syscall(SYS_munmap, (void *)got, (size_t)page);
#else
		void *p = mmap((void *)hints[i], (size_t)page, PROT_NONE,
			flags, -1, 0);
		uintptr_t got;

		if (p == MAP_FAILED)
			continue;
		got = (uintptr_t)p;
		munmap(p, (size_t)page);
#endif
		if (got >= ((uintptr_t)1 << 48))
			return 1;
	}
	return 0;
}

static unsigned detect_va_bits(void)
{
	if (maps_max_end() > GPWN_VA48_MASK)
		return 52;
	if (high_va_probe())
		return 52;
	return 48;
}

static unsigned va_bits(void)
{
	unsigned bits = __atomic_load_n(&g_va_bits, __ATOMIC_ACQUIRE);

	if (bits == 0) {
		bits = detect_va_bits();
		__atomic_store_n(&g_va_bits, bits, __ATOMIC_RELEASE);
	}
	return bits;
}

static uintptr_t va_canon(uintptr_t x)
{
	if (va_bits() >= 52)
		return x & GPWN_VA52_MASK;
	return x & GPWN_VA48_MASK;
}

static void try_xpaci(void)
{
	(void)xpaci(0x1234);
}

static int cpu_has_paca(void)
{
	static int cached = -1;

	if (cached >= 0)
		return cached;
	cached = 0;
#if defined(GPWN_HAVE_AUXV)
	{
		unsigned long h = getauxval(AT_HWCAP);

		if (!(h & HWCAP_PACA))
			return cached;
	}
#else
	return cached;
#endif
	cached = sigill_probe(try_xpaci) ? 1 : 0;
	return cached;
}

GPWNAPI void *pac_strip(void *p)
{
	uintptr_t x;

	if (!p)
		return p;
#if defined(GPWN_HAVE_PTRAUTH) && (defined(__PTRAUTH_INTRINSICS__) || defined(__arm64e__))
	return ptrauth_strip(p, ptrauth_key_asia);
#endif
	x = (uintptr_t)p;
	if (cpu_has_paca())
		x = xpaci(x);
	return (void *)va_canon(x);
}

#endif
