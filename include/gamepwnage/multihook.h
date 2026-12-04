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


GPWNAPI bool gpwn_multi_supported(void);

// install or append a hook that can share one site with other hooks
GPWNAPI hook_handle *gpwn_multi_hook(void *address, void *fake,
    void **original_func, int flags);

GPWNAPI bool gpwn_multi_enable(hook_handle *h);
GPWNAPI bool gpwn_multi_disable(hook_handle *h);
GPWNAPI bool gpwn_multi_delete(hook_handle *h);

// apply enable disable or delete to every hook on one address
GPWNAPI void gpwn_multi_enable_all(void *address);
GPWNAPI void gpwn_multi_disable_all(void *address);
GPWNAPI void gpwn_multi_delete_all(void *address);

GPWNAPI int gpwn_multi_count(hook_handle *h);
GPWNAPI int gpwn_multi_total(void *address);
GPWNAPI hook_handle *gpwn_multi_last(void *address);
GPWNAPI hook_handle *gpwn_multi_prev(hook_handle *h);
GPWNAPI hook_handle *gpwn_multi_next(hook_handle *h);
GPWNAPI void *gpwn_multi_old_func(hook_handle *h);
GPWNAPI void *gpwn_multi_orig_func(hook_handle *h);
GPWNAPI uint8_t *gpwn_multi_backups(hook_handle *h, size_t *len);

#ifdef __cplusplus
}
#endif
