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
#include <stdint.h>
#include "inlinehook.h"

#ifdef __cplusplus
extern "C" {
#endif


GPWNAPI bool multi_supported(void);

// install or append a hook that can share one site with other hooks
// NULL when no jump fits, such as in a function shorter than the jump
GPWNAPI hook_handle *multi_hook(void *address, void *fake,
    void **original_func, int flags);

GPWNAPI bool multi_enable(hook_handle *h);
GPWNAPI bool multi_disable(hook_handle *h);
GPWNAPI bool multi_delete(hook_handle *h);

// apply enable disable or delete to every hook on one address
GPWNAPI void multi_enable_all(void *address);
GPWNAPI void multi_disable_all(void *address);
GPWNAPI void multi_delete_all(void *address);

GPWNAPI int multi_count(hook_handle *h);
GPWNAPI int multi_total(void *address);
GPWNAPI hook_handle *multi_last(void *address);
// best-effort links; use multi_snapshot for a stable walk under the lock
GPWNAPI hook_handle *multi_prev(hook_handle *h);
GPWNAPI hook_handle *multi_next(hook_handle *h);
// copy up to max live handles; out NULL counts; returns the number copied
GPWNAPI size_t multi_snapshot(void *address, hook_handle **out, size_t max);
// true only while the handle owns a live chain entry
GPWNAPI bool multi_is_live(hook_handle *h);
GPWNAPI void *multi_old_func(hook_handle *h);
GPWNAPI void *multi_orig_func(hook_handle *h);
GPWNAPI uint8_t *multi_backups(hook_handle *h, size_t *len);

#ifdef __cplusplus
}
#endif
