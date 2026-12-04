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


// Fill directory and or exename buffers from /proc/self/exe. Either may be null.
GPWNAPI int GetExePath(char *directory, size_t dir_cap,
    char *exename, size_t exe_cap);
// Convert a simple rwx style string into PROT flags.
GPWNAPI int GetPROTfromStr(char *permission_str);

#ifdef __cplusplus
}
#endif
