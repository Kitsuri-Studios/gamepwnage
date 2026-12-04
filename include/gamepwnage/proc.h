/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#pragma once

#include "platform.h"

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uintptr_t start; // first byte of the mapped range
    uintptr_t end;   // first byte after the mapped range
    int prot;        // PROT flags parsed from the maps line
} proc_map;

GPWNAPI unsigned int get_proc_map_count(const char *module);
GPWNAPI unsigned int get_proc_map(const char *module, proc_map *map_array, unsigned int max_map_count);
GPWNAPI void *get_module_addr(char *_module, char *_permissions);
GPWNAPI int get_prot(uintptr_t addr);
GPWNAPI void *find_unmapped(void *target, size_t size);

// Like find_unmapped but skips page bases that already failed to map.
GPWNAPI void *find_unmapped_skip(void *target, size_t size,
    void **skip, int nskip);

#ifdef __cplusplus
}
#endif
