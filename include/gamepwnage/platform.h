/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#pragma once

#include <stddef.h>


#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#if defined(__linux__) && defined(__GLIBC__) && !defined(__USE_GNU)
#define __USE_GNU
#endif

#ifdef GPWN_USING_BUILD_CONFIG
#include "config.h"
#else
#ifndef GPWNAPI
#define GPWNAPI
#endif
#ifdef GPWN_DEBUG
#ifndef GPWN_BKND
#define GPWN_BKND
#endif

#if defined(__SANITIZE_ADDRESS__)
extern void *__asan_region_is_poisoned(void *beg, size_t size);
#define GPWN_ASAN_POISONED(p, n) (__asan_region_is_poisoned((void *)(p), (n)) != 0)
#else
#define GPWN_ASAN_POISONED(p, n) 0
#endif
#else
#ifndef GPWN_BKND
#define GPWN_BKND static
#endif
#endif
#if defined(GPWN_LOGGING) || defined(GPWN_DEBUG)
#include <stdio.h>
extern FILE *gpwn_flog;
GPWNAPI void gpwn_log(const char *fmt, ...);
#define GPWN_LOG(...) gpwn_log(__VA_ARGS__)
#else
#define GPWN_LOG(...)
#endif
#endif

#ifndef GPWN_BKND
#define GPWN_BKND
#endif

#if defined(__SANITIZE_ADDRESS__)
extern void *__asan_region_is_poisoned(void *beg, size_t size);
#define GPWN_ASAN_POISONED(p, n) (__asan_region_is_poisoned((void *)(p), (n)) != 0)
#else
#define GPWN_ASAN_POISONED(p, n) 0
#endif

#if defined(__ANDROID__)
#  define GPWN_OS_ANDROID 1
#elif defined(__linux__)
#  define GPWN_OS_LINUX 1
#endif

#if defined(__aarch64__)
#  define GPWN_ARCH_AARCH64 1
#elif defined(__arm__)
#  define GPWN_ARCH_ARM 1
#elif defined(__x86_64__) || defined(__amd64__)
#  define GPWN_ARCH_X64 1
#elif defined(__i386__) || defined(__i686__) || defined(__x86__)
#  define GPWN_ARCH_X86 1
#endif


// Thumb function pointers carry the low bit. Keep helpers for that bit.
#define GPWN_THUMB_BIT        1u
#define GPWN_IS_THUMB_ADDR(a) (((uintptr_t)(a) & GPWN_THUMB_BIT) != 0)
#define GPWN_STRIP_THUMB(a)   ((void *)((uintptr_t)(a) & ~(uintptr_t)GPWN_THUMB_BIT))
#define GPWN_SET_THUMB(a)     ((void *)((uintptr_t)(a) | (uintptr_t)GPWN_THUMB_BIT))

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__aarch64__)
// Remove a pointer authentication code when the CPU uses one.
GPWNAPI void *pac_strip(void *p);
#else
static inline void *pac_strip(void *p) { return p; }
#endif

#ifdef __cplusplus
}
#endif
