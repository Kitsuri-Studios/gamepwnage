/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#pragma once

#include "platform.h"

#ifdef __cplusplus
extern "C" {
#endif

// Resolve a symbol from a loaded library without going through dlsym.
GPWNAPI void *gpwn_dlsym(const char *libname, const char *symname);

#ifdef __cplusplus
}
#endif
