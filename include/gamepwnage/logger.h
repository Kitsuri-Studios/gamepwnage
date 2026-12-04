/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#pragma once

// including this header turns logging on
#ifndef GPWN_LOGGING
#define GPWN_LOGGING 1
#endif

#include "platform.h"
#include <stdio.h>

// platform/config may have already made GPWN_LOG a no-op so force it on
#undef GPWN_LOG
#define GPWN_LOG(...) gpwn_log(__VA_ARGS__)

#ifdef __cplusplus
extern "C" {
#endif

extern FILE *gpwn_flog;

// send later log output to this append only file instead of stderr
GPWNAPI int gpwn_set_log_file(char *file);

GPWNAPI void gpwn_log(const char *fmt, ...);

#ifdef __cplusplus
}
#endif
