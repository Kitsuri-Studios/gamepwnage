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
    uintptr_t start; /* start of map */
    uintptr_t end;   /* end of map */
    int prot;        /* PROT flags */
} proc_map;

GPWNAPI unsigned int get_proc_map_count(const char *module);
GPWNAPI unsigned int get_proc_map(const char *module, proc_map *map_array, unsigned int max_map_count);
/* cached maps for one module NULL = all. proc_maps_invalidate frees them, so
 * do not hold them while another thread may call it */
GPWNAPI int get_lib_maps(const char *module, proc_map **out, unsigned int *nout);
GPWNAPI void *get_module_addr(char *_module, char *_permissions);
GPWNAPI int get_prot(uintptr_t addr);
GPWNAPI uintptr_t get_map_end(uintptr_t addr);
GPWNAPI void proc_maps_invalidate(void);
/* keep the cached map table in sync after an internal mmap/munmap */
GPWNAPI void proc_maps_note(uintptr_t start, size_t len, int prot);
GPWNAPI void proc_maps_forget(uintptr_t start, size_t len);
/* /proc/self/mem peek. 1 ok, 0 on fail / hole (no SIGBUS) */
GPWNAPI int get_proc_mem(uintptr_t addr, void *dst, size_t n);
/* rwx str -> PROT flags */
GPWNAPI int GetPROTfromStr(char *permission_str);
/* /proc/self/exe -> dir and/or basename. either buf may be null */
GPWNAPI int GetExePath(char *directory, size_t dir_cap,
    char *exename, size_t exe_cap);
/* addr in r-x map. lib NULL = any */
GPWNAPI int is_code(uintptr_t addr, const char *lib);
GPWNAPI void *find_unmapped(void *target, size_t size);

GPWNAPI void *find_unmapped_skip(void *target, size_t size,
    void **skip, int nskip);

#ifdef __cplusplus
}
#endif
