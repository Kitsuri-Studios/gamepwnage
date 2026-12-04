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

// Find the class vtable either by symbol or by scanning typeinfo.
GPWNAPI void **get_vftable_ptr(const char *libname, const char *classname);
// Replace one virtual method slot and return the previous function.
GPWNAPI void *hook_vft(void **vftable, size_t idx, void *newfunc);

#ifdef __cplusplus
}
#endif
