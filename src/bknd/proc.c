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
#include <errno.h>
#include <limits.h>
#include <unistd.h>
#include <fcntl.h>
#include <libgen.h>
#include <sys/mman.h>
#include "proc.h"

GPWNAPI int GetPROTfromStr(char *permission_str)
{
    if (!permission_str)
        return 0;
    int prot = 0;
    for (size_t i = 0; permission_str[i]; i++) {
        char c = permission_str[i];
        if (c == 'r' || c == 'R')
            prot |= PROT_READ;
        if (c == 'w' || c == 'W')
            prot |= PROT_WRITE;
        if (c == 'x' || c == 'X')
            prot |= PROT_EXEC;
    }
    return prot;
}

GPWNAPI int GetExePath(char *directory, size_t dir_cap,
    char *exename, size_t exe_cap)
{
    if ((directory && dir_cap < 2) || (exename && exe_cap < 1))
        return 0;
    if (!directory && !exename)
        return 0;

    char path[PATH_MAX];
    ssize_t len = readlink("/proc/self/exe", path, sizeof(path) - 1);
    if (len < 0) {
        GPWN_LOG("readlink() error: can't fetch exe path: %s\n", strerror(errno));
        return 0;
    }
    if ((size_t)len >= sizeof(path) - 1) {
        GPWN_LOG("readlink() error: exe path too long\n");
        return 0;
    }
    path[len] = '\0';

    char path_dir[PATH_MAX];
    char path_base[PATH_MAX];
    memcpy(path_dir, path, (size_t)len + 1);
    memcpy(path_base, path, (size_t)len + 1);

    if (directory) {
        char *d = dirname(path_dir);
        size_t n = strlen(d);
        if (n + 2 > dir_cap)
            return 0;
        memcpy(directory, d, n);
        directory[n] = '/';
        directory[n + 1] = '\0';
    }
    if (exename) {
        char *b = basename(path_base);
        size_t n = strlen(b);
        if (n + 1 > exe_cap)
            return 0;
        memcpy(exename, b, n + 1);
    }
    return 1;
}

GPWNAPI unsigned int get_proc_map_count(const char *module) {
    FILE* fd = fopen("/proc/self/maps", "r");
    if (!fd) {
        GPWN_LOG("get_proc_map_count() failed: Can't open map...\n");
        return 0;
    }

    char line[1024];
    unsigned int idx = 0;
    while (fgets(line, sizeof(line), fd) != NULL) {
        // count must match the later fill, so a name filter applies here too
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
    FILE* fd;
    if (!map_array || !max_map_count)
        return 0;
    fd = fopen("/proc/self/maps", "r");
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

        // maps is text. a short sscanf is the only layout we trust.
        unsigned long start = 0, end = 0;
        if (sscanf(line, "%lx-%lx %4s", &start, &end, prot_str) != 3)
            continue;
        map_array[idx].start = (uintptr_t)start;
        map_array[idx].end = (uintptr_t)end;
        map_array[idx].prot = GetPROTfromStr(prot_str);
        idx++;
    }
    fclose(fd);
    return idx;
}

typedef struct gpwn_lib_maps {
    char *name;
    int all;
    proc_map *maps;
    unsigned int count;
    struct gpwn_lib_maps *next;
} gpwn_lib_maps;

static gpwn_lib_maps *g_lib_cache;

static void drop_lib_maps(void) {
    gpwn_lib_maps *it = g_lib_cache;
    while (it) {
        gpwn_lib_maps *next = it->next;
        free(it->name);
        free(it->maps);
        free(it);
        it = next;
    }
    g_lib_cache = 0;
}

GPWNAPI int get_lib_maps(const char *module, proc_map **out, unsigned int *nout) {
    int all;
    gpwn_lib_maps *it;

    if (!out || !nout)
        return 0;
    all = !module;
    for (it = g_lib_cache; it; it = it->next) {
        if (it->all != all)
            continue;
        if (all || (it->name && module && strcmp(it->name, module) == 0)) {
            *out = it->maps;
            *nout = it->count;
            return 1;
        }
    }
    unsigned int n = get_proc_map_count(module);
    if (!n)
        return 0;
    gpwn_lib_maps *entry = calloc(1, sizeof(gpwn_lib_maps));
    if (!entry)
        return 0;
    entry->maps = calloc(n, sizeof(proc_map));
    if (!entry->maps) {
        free(entry);
        return 0;
    }
    entry->all = all;
    if (module) {
        entry->name = strdup(module);
        if (!entry->name) {
            free(entry->maps);
            free(entry);
            return 0;
        }
    }
    entry->count = get_proc_map(module, entry->maps, n);
    if (!entry->count) {
        free(entry->name);
        free(entry->maps);
        free(entry);
        return 0;
    }
    entry->next = g_lib_cache;
    g_lib_cache = entry;
    *out = entry->maps;
    *nout = entry->count;
    return 1;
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
    if (!map_count) {
        free(maps);
        return 0;
    }
    uintptr_t addr = 0;
    // no perm filter means the load base, which is the first map for that name
    if(!_permissions || strlen(_permissions) < 3) {
        addr = maps[0].start;
    } else {
        int prot = GetPROTfromStr(_permissions);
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
static proc_map *g_pm;
static unsigned int g_pm_n;
static unsigned int g_pm_cap;
static int g_pm_loaded;

static void load_proc_maps(void)
{
    unsigned int n = get_proc_map_count(0);
    if (n > g_pm_cap) {
        proc_map *next = realloc(g_pm, n * sizeof(proc_map));
        if (!next) {
            g_pm_n = 0;
            g_pm_loaded = 1;
            return;
        }
        g_pm = next;
        g_pm_cap = n;
    }
    if (n)
        n = get_proc_map(0, g_pm, n);
    g_pm_n = n;
    g_pm_loaded = 1;
}

static const proc_map *find_map(uintptr_t addr, int refresh)
{
    unsigned int lo;
    unsigned int hi;

    if (!g_pm_loaded || refresh)
        load_proc_maps();
    lo = 0;
    hi = g_pm_n;
    while (lo < hi) {
        unsigned int mid = lo + (hi - lo) / 2;
        if (addr < g_pm[mid].start)
            hi = mid;
        else if (addr >= g_pm[mid].end)
            lo = mid + 1;
        else
            return &g_pm[mid];
    }
    return 0;
}

GPWNAPI void proc_maps_note(uintptr_t start, size_t len, int prot)
{
    unsigned int lo;
    unsigned int hi;
    unsigned int i;

    if (!g_pm_loaded || !len)
        return;
    if (start + len < start)
        return;
    if (g_pm_n == g_pm_cap) {
        unsigned int cap = g_pm_cap ? g_pm_cap * 2 : 128;
        proc_map *next = realloc(g_pm, cap * sizeof(proc_map));
        if (!next) {
            g_pm_loaded = 0;
            return;
        }
        g_pm = next;
        g_pm_cap = cap;
    }
    lo = 0;
    hi = g_pm_n;
    while (lo < hi) {
        unsigned int mid = lo + (hi - lo) / 2;
        if (g_pm[mid].start < start)
            lo = mid + 1;
        else
            hi = mid;
    }
    proc_maps_forget(start, len);
    lo = 0;
    hi = g_pm_n;
    while (lo < hi) {
        unsigned int mid = lo + (hi - lo) / 2;
        if (g_pm[mid].start < start)
            lo = mid + 1;
        else
            hi = mid;
    }
    i = lo;
    memmove(&g_pm[i + 1], &g_pm[i], (g_pm_n - i) * sizeof(proc_map));
    g_pm[i].start = start;
    g_pm[i].end = start + len;
    g_pm[i].prot = prot;
    g_pm_n++;
}

GPWNAPI void proc_maps_forget(uintptr_t start, size_t len)
{
    unsigned int i = 0;
    uintptr_t end = start + len;

    if (!g_pm_loaded || !len || end < start)
        return;
    while (i < g_pm_n) {
        proc_map *m = &g_pm[i];
        if (m->end <= start || m->start >= end) {
            i++;
            continue;
        }
        if (start <= m->start && end >= m->end) {
            memmove(&g_pm[i], &g_pm[i + 1],
                (g_pm_n - i - 1) * sizeof(proc_map));
            g_pm_n--;
            continue;
        }
        if (start <= m->start) {
            m->start = end;
            i++;
            continue;
        }
        if (end >= m->end) {
            m->end = start;
            i++;
            continue;
        }
        if (g_pm_n == g_pm_cap) {
            unsigned int cap = g_pm_cap ? g_pm_cap * 2 : 128;
            proc_map *next = realloc(g_pm, cap * sizeof(proc_map));
            if (!next) {
                g_pm_loaded = 0;
                return;
            }
            g_pm = next;
            g_pm_cap = cap;
            m = &g_pm[i];
        }
        memmove(&g_pm[i + 2], &g_pm[i + 1],
            (g_pm_n - i - 1) * sizeof(proc_map));
        g_pm[i + 1] = *m;
        g_pm[i + 1].start = end;
        m->end = start;
        g_pm_n++;
        i += 2;
    }
}

GPWNAPI int get_prot(uintptr_t addr)
{
    const proc_map *m = find_map(addr, 0);
    if (!m)
        m = find_map(addr, 1);
    return m ? m->prot : -1;
}
GPWNAPI uintptr_t get_map_end(uintptr_t addr)
{
    // callers clamp scans to the map end so they do not walk into the next vma
    const proc_map *m = find_map(addr, 0);
    if (!m)
        m = find_map(addr, 1);
    return m ? m->end : 0;
}

/* dlopen moves mappings. a cached /proc/self/maps points at the old layout. */
GPWNAPI void proc_maps_invalidate(void)
{
    g_pm_loaded = 0;
    drop_lib_maps();
}

GPWNAPI int get_proc_mem(uintptr_t addr, void *dst, size_t n)
{
    static int fd = -2;
    size_t done = 0;
    uint8_t *out = dst;

    if (!dst || !n)
        return 0;
    if (fd == -2)
        fd = open("/proc/self/mem", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        fd = -2;
        return 0;
    }
    while (done < n) {
        ssize_t got = pread(fd, out + done, n - done,
            (off_t)(addr + done));
        if (got < 0) {
            if (errno == EINTR)
                continue;
            return 0;
        }
        if (!got)
            return 0;
        done += (size_t)got;
    }
    return 1;
}

GPWNAPI int is_code(uintptr_t addr, const char *lib)
{
    if (!addr)
        return 0;
    if (!lib) {
        int p = get_prot(addr);
        return p >= 0 && (p & PROT_EXEC) != 0;
    }
    proc_map *maps = 0;
    unsigned int n = 0;
    if (!get_lib_maps(lib, &maps, &n))
        return 0;
    for (unsigned int i = 0; i < n; i++) {
        if (addr >= maps[i].start && addr < maps[i].end)
            return (maps[i].prot & PROT_EXEC) != 0;
    }
    return 0;
}
static uintptr_t mmap_min_addr(void){
    // mmap_min_addr does not change during the process. read it once.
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

static int slot_fits(uintptr_t slot, size_t size, uintptr_t min_addr)
{
    if (slot < min_addr)
        return 0;
    if (size && slot + size < slot)
        return 0;
    return 1;
}

static uintptr_t abs_dist(uintptr_t a, uintptr_t b)
{
    return (a >= b) ? (a - b) : (b - a);
}

static int skip_hit(uintptr_t slot, size_t page_size,
    const uintptr_t *skip, int nskip)
{
    uintptr_t pg = slot & ~(page_size - 1);
    for (int i = 0; i < nskip; i++) {
        if (skip[i] == pg)
            return 1;
    }
    return 0;
}

static void consider_slot(uintptr_t slot, size_t size, uintptr_t min_addr,
    uintptr_t target, uintptr_t *best, uintptr_t *best_dist,
    size_t page_size, const uintptr_t *skip, int nskip)
{
    if (!slot_fits(slot, size, min_addr))
        return;
    if (nskip > 0 && skip_hit(slot, page_size, skip, nskip))
        return;
    uintptr_t d = abs_dist(slot, target);
    if (!*best || d < *best_dist) {
        *best = slot;
        *best_dist = d;
    }
}


static void consider_gap(uintptr_t gap_lo, uintptr_t gap_hi_end, size_t size,
    uintptr_t min_addr, uintptr_t target, uintptr_t *best, uintptr_t *best_dist,
    size_t page_size, const uintptr_t *skip, int nskip)
{
    // hooks want a nearby page. pick the free byte in this hole closest to the target.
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
    consider_slot(slot, size, min_addr, target, best, best_dist,
        page_size, skip, nskip);
}

GPWNAPI void *find_unmapped_skip(void *target, size_t size,
    void **skip, int nskip)
{
    if (!g_pm_loaded)
        load_proc_maps();
    if (!g_pm_n)
        return 0;
    const proc_map *maps = g_pm;
    unsigned int rd_map_count = g_pm_n;
    uintptr_t t = (uintptr_t)target;
    uintptr_t min_addr = mmap_min_addr();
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

    // the hole under the first vma is still a legal place to map
    if (maps[0].start >= size)
        consider_gap(min_addr, maps[0].start, size, min_addr, t,
            &best, &best_dist, page_size, sk, nsk);

    // free space only exists between maps. overlapping vmas have no hole.
    for (unsigned int i = 0; i + 1 < rd_map_count; i++) {
        if (maps[i + 1].start > maps[i].end)
            consider_gap(maps[i].end, maps[i + 1].start, size, min_addr, t,
                &best, &best_dist, page_size, sk, nsk);
    }

    // stop 256mb past the last map. further holes are useless for a near hook.
    {
        uintptr_t last_end = maps[rd_map_count - 1].end;
        uintptr_t soft = last_end + (256ull << 20);
        if (soft > last_end)
            consider_gap(last_end, soft, size, min_addr, t,
                &best, &best_dist, page_size, sk, nsk);
    }

    return (void *)best;
}

GPWNAPI void* find_unmapped(void *target, size_t size) {
    return find_unmapped_skip(target, size, 0, 0);
}
