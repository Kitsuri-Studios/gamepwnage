/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#pragma once

#include "proc.h"

// caller frees. NULL when nothing matches or the read fails.
proc_map *proc_maps_alloc(const char *module, unsigned int *count);

// a copy of the cached get_lib_maps answer. caller frees.
proc_map *lib_maps_copy(const char *module, unsigned int *count);

// 0 when addr is not mapped
int proc_map_at(uintptr_t addr, proc_map *out);

// goes up with every proc_maps_invalidate
unsigned int proc_maps_generation(void);
