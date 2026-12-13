/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#ifndef GPWN_CONFIG_H_
#define GPWN_CONFIG_H_

#ifdef EXPORT_SYM
    #define GPWNAPI __attribute__((visibility("default")))
#else
    #define GPWNAPI __attribute__((visibility("hidden")))
#endif

#ifdef GPWN_DEBUG
    // keep backend helpers visible in debug builds
    #define GPWN_BKND
#else
    // hide backend helpers in release builds
    #define GPWN_BKND static
#endif

// GPWN_DEBUG also turns logging on or set GPWN_LOGGING / include logger.h
#if defined(GPWN_LOGGING) || defined(GPWN_DEBUG)
    #include <stdio.h>
    extern FILE *gpwn_flog;
    GPWNAPI void gpwn_log(const char *fmt, ...);
    #define GPWN_LOG(...) gpwn_log(__VA_ARGS__)
#else
    #define GPWN_LOG(...)
#endif

#endif
