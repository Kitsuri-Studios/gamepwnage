/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#include "platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include "proc.h"

GPWNAPI unsigned int get_proc_map_count(const char *module) {
    FILE* fd = fopen("/proc/self/maps", "r");
    if (!fd) {
        GPWN_LOG("get_proc_map_count() failed: Can't open map...\n");
        return 0;
    }

    char line[1024];
    unsigned int idx = 0;
    while (fgets(line, sizeof(line), fd) != NULL) {
        // Count maps that mention the module name when one was given.
        if (module) {
            if (!strstr(line, module))
                continue;
        }
        idx++;
    }
    fclose(fd);
    return idx;
}
GPWNAPI unsigned int get_proc_map(const char *module,
    proc_map *map_array, unsigned int max_map_count)  {
    FILE* fd = fopen("/proc/self/maps", "r");
    if (!fd) {
        GPWN_LOG("get_proc_map() failed: Can't open map...\n");
        return 0;
    }

    char line[1024];
    unsigned int idx = 0;
    char prot_str[5];
    while (fgets(line, sizeof(line), fd) != NULL && idx < max_map_count) {
        if (module) {
            if (!strstr(line, module))
                continue;
        }

        // Parse start end and the rwx permission string from the maps line.
        unsigned long start = 0, end = 0;
        if (sscanf(line, "%lx-%lx %4s", &start, &end, prot_str) != 3)
            continue;
        map_array[idx].start = (uintptr_t)start;
        map_array[idx].end = (uintptr_t)end;
        map_array[idx].prot = 0;
        if (prot_str[0] == 'r')
            map_array[idx].prot |= PROT_READ;
        if (prot_str[1] == 'w')
            map_array[idx].prot |= PROT_WRITE;
        if (prot_str[2] == 'x')
            map_array[idx].prot |= PROT_EXEC;
        idx++;
    }
    fclose(fd);
    return idx;
}
GPWNAPI void *get_module_addr(
    char *_module, char *_permissions)
{
    unsigned int map_count = get_proc_map_count(_module);
    if(!map_count)
        return 0;
    proc_map *maps = calloc(map_count, sizeof(proc_map));
    if(!maps)
        return 0;
    map_count = get_proc_map(_module, maps, map_count);
    uintptr_t addr = 0;
    // Pick the first map when no permission filter was given.
    if(!_permissions || strlen(_permissions) < 3) {
        addr = maps[0].start;
    } else {
        int prot = 0;
        if(_permissions[0] == 'r')
            prot |= PROT_READ;
        if(_permissions[1] == 'w')
            prot |= PROT_WRITE;
        if(_permissions[2] == 'x')
            prot |= PROT_EXEC;
        // Find the first map that has at least the requested permissions.
        for(unsigned int i = 0; i < map_count; i++) {

            if((maps[i].prot & prot) == prot) {
                addr = maps[i].start;
                break;
            }
        }
    }
    free(maps);
    return (void*) addr;
}
GPWNAPI int get_prot(uintptr_t addr)
{
    unsigned int map_count = get_proc_map_count(0);
    if(!map_count)
        return -1;
    proc_map *maps = calloc(map_count, sizeof(proc_map));
    if(!maps)
        return -1;
    map_count = get_proc_map(0, maps, map_count);
    // Return the protection of the map that contains this address.
    int prot = -1;
    for(unsigned int i = 0; i < map_count; i++) {
        if(addr >= maps[i].start
        && addr < maps[i].end) {
            prot = maps[i].prot;
            break;
        }
    }
    free(maps);
    return prot;
}
static uintptr_t gpwn_mmap_min_addr(void)
{
    // Cache the lowest address the kernel will let us map.
    static uintptr_t cached;
    static int inited;
    if (inited)
        return cached;
    inited = 1;
    cached = 0x10000u;
    FILE *f = fopen("/proc/sys/vm/mmap_min_addr", "r");
    if (f) {
        unsigned long v = 0;
        if (fscanf(f, "%lu", &v) == 1)
            cached = (uintptr_t)v;
        fclose(f);
    }
    return cached;
}

static int gpwn_slot_ok(uintptr_t slot, size_t size, uintptr_t min_addr)
{
    if (slot < min_addr)
        return 0;
    if (size && slot + size < slot)
        return 0;
    return 1;
}

static uintptr_t gpwn_abs_dist(uintptr_t a, uintptr_t b)
{
    return (a >= b) ? (a - b) : (b - a);
}

static int gpwn_skip_hit(uintptr_t slot, size_t page_size,
    const uintptr_t *skip, int nskip)
{
    uintptr_t pg = slot & ~(page_size - 1);
    for (int i = 0; i < nskip; i++) {
        if (skip[i] == pg)
            return 1;
    }
    return 0;
}

static void gpwn_consider_slot(uintptr_t slot, size_t size, uintptr_t min_addr,
    uintptr_t target, uintptr_t *best, uintptr_t *best_dist,
    size_t page_size, const uintptr_t *skip, int nskip)
{
    if (!gpwn_slot_ok(slot, size, min_addr))
        return;
    if (nskip > 0 && gpwn_skip_hit(slot, page_size, skip, nskip))
        return;
    uintptr_t d = gpwn_abs_dist(slot, target);
    if (!*best || d < *best_dist) {
        *best = slot;
        *best_dist = d;
    }
}


static void gpwn_consider_gap(uintptr_t gap_lo, uintptr_t gap_hi_end, size_t size,
    uintptr_t min_addr, uintptr_t target, uintptr_t *best, uintptr_t *best_dist,
    size_t page_size, const uintptr_t *skip, int nskip)
{
    // Place size bytes inside this free gap as close to the target as we can.
    if (gap_hi_end < gap_lo || gap_hi_end - gap_lo < size)
        return;
    uintptr_t gap_hi = gap_hi_end - size;
    uintptr_t slot;
    if (target <= gap_lo)
        slot = gap_lo;
    else if (target >= gap_hi)
        slot = gap_hi;
    else
        slot = target;
    gpwn_consider_slot(slot, size, min_addr, target, best, best_dist,
        page_size, skip, nskip);
}

GPWNAPI void *find_unmapped_skip(void *target, size_t size,
    void **skip, int nskip)
{
    unsigned int map_count = get_proc_map_count(0);
    proc_map *maps = calloc(map_count, sizeof(proc_map));
    if (!maps)
        return 0;
    unsigned int rd_map_count = get_proc_map(0, maps, map_count);
    if (!rd_map_count) {
        free(maps);
        return 0;
    }
    uintptr_t t = (uintptr_t)target;
    uintptr_t min_addr = gpwn_mmap_min_addr();
    uintptr_t best = 0;
    uintptr_t best_dist = 0;
    size_t page_size = (size_t)sysconf(_SC_PAGESIZE);
    uintptr_t sk[8];
    int nsk = 0;
    if (skip && nskip > 0) {
        nsk = nskip > 8 ? 8 : nskip;
        for (int i = 0; i < nsk; i++)
            sk[i] = (uintptr_t)skip[i] & ~(page_size - 1);
    }

    // Check the gap below the first mapped region.
    if (maps[0].start >= size)
        gpwn_consider_gap(min_addr, maps[0].start, size, min_addr, t,
            &best, &best_dist, page_size, sk, nsk);

    // Check the gaps between consecutive mapped regions.
    for (unsigned int i = 0; i + 1 < rd_map_count; i++) {
        if (maps[i + 1].start > maps[i].end)
            gpwn_consider_gap(maps[i].end, maps[i + 1].start, size, min_addr, t,
                &best, &best_dist, page_size, sk, nsk);
    }

    // Soft cap after the last map so we stay near without searching forever.
    {
        uintptr_t last_end = maps[rd_map_count - 1].end;
        uintptr_t soft = last_end + (256ull << 20);
        if (soft > last_end)
            gpwn_consider_gap(last_end, soft, size, min_addr, t,
                &best, &best_dist, page_size, sk, nsk);
    }

    free(maps);
    return (void *)best;
}

GPWNAPI void* find_unmapped(void *target, size_t size) {
    return find_unmapped_skip(target, size, 0, 0);
}
