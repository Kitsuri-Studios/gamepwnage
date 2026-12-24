/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#pragma once

#include "platform.h"

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    void **addr;      // first GOT slot that was rewritten
    void *original;   // callable previous function, not the lazy resolver
    void **addr2;     // optional second slot (JMPREL + GLOB_DAT)
    void *original2;  // saved value of addr2
    void *installed;  // value written into the slots
} plthook_handle;

GPWNAPI plthook_handle *hook_plt(
    const char *libname, const char *symname,
    void *fake, void **original
);
// restore every slot; false leaves the handle live so the caller can retry
GPWNAPI bool rm_hook_plt_ex(plthook_handle *handle);
GPWNAPI void rm_hook_plt(plthook_handle *handle);

#ifdef __cplusplus
}
#endif
