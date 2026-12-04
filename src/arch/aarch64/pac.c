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

uintptr_t gpwn_xpaci(uintptr_t x);

static uintptr_t gpwn_va_canon(uintptr_t x)
{
	return x & 0x0000ffffffffffffull;
}

static void gpwn_try_xpaci(void)
{
	(void)gpwn_xpaci(0x1234);
}

static int gpwn_cpu_has_paca(void)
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
	cached = gpwn_sigill_probe(gpwn_try_xpaci) ? 1 : 0;
	return cached;
}

GPWNAPI void *gpwn_pac_strip(void *p)
{
	uintptr_t x;

	if (!p)
		return p;
#if defined(GPWN_HAVE_PTRAUTH) && (defined(__PTRAUTH_INTRINSICS__) || defined(__arm64e__))
	return ptrauth_strip(p, ptrauth_key_asia);
#endif
	x = (uintptr_t)p;
	if (gpwn_cpu_has_paca())
		x = gpwn_xpaci(x);
	return (void *)gpwn_va_canon(x);
}

#endif
