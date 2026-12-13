/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#pragma once

#include "platform.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* stable 11-bit lsd. u64 key sits at key_off. 1 ok, 0 on bad args or oom. */
GPWNAPI int radix_u64(void *base, size_t n, size_t stride, size_t key_off);

#define GPWN_PARALLEL_MAX 32u

typedef void (*gpwn_span_fn)(void *arg, size_t begin, size_t end);

/* online cpu count, at least 1 */
GPWNAPI unsigned cpu_count(void);

/* split [0, n) across nthreads. 0 means cpu count. spans run once, then join. */
GPWNAPI int parallel_span(size_t n, unsigned nthreads,
    gpwn_span_fn fn, void *arg);

#ifdef __cplusplus
}
#endif
