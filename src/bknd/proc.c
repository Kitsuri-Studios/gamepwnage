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
#include <pthread.h>
#include <stdatomic.h>
#include <sys/mman.h>
#include "proc.h"
#include "proc_maps.h"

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

static int parse_map_line(const char *line, const char *module, proc_map *out)
{
    unsigned long start;
    unsigned long end;
    char prot[5];

    if (module && !strstr(line, module))
        return 0;
    if (sscanf(line, "%lx-%lx %4s", &start, &end, prot) != 3)
        return 0;
    out->start = (uintptr_t)start;
    out->end = (uintptr_t)end;
    out->prot = GetPROTfromStr(prot);
    return 1;
}

GPWNAPI unsigned int get_proc_map_count(const char *module) {
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) {
        GPWN_LOG("get_proc_map_count() failed: Can't open map...\n");
        return 0;
    }

    char line[1024];
    proc_map parsed;
    unsigned int count = 0;
    while (fgets(line, sizeof(line), f))
        count += (unsigned int)parse_map_line(line, module, &parsed);
    fclose(f);
    return count;
}

GPWNAPI unsigned int get_proc_map(const char *module,
    proc_map *map_array, unsigned int max_map_count) {
    if (!map_array || !max_map_count)
        return 0;
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) {
        GPWN_LOG("get_proc_map() failed: Can't open map...\n");
        return 0;
    }

    char line[1024];
    unsigned int count = 0;
    while (count < max_map_count && fgets(line, sizeof(line), f))
        count += (unsigned int)parse_map_line(line, module, &map_array[count]);
    fclose(f);
    return count;
}

static int reserve_maps(proc_map **maps, unsigned int *cap, unsigned int need)
{
    if (need <= *cap)
        return 1;
    unsigned int grown = *cap ? *cap * 2 : 128;
    while (grown < need)
        grown *= 2;
    proc_map *next = realloc(*maps, grown * sizeof(proc_map));
    if (!next)
        return 0;
    *maps = next;
    *cap = grown;
    return 1;
}

static int read_maps_into(const char *module, proc_map **maps,
    unsigned int *cap, unsigned int *count)
{
    *count = 0;
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) {
        GPWN_LOG("read_maps_into() failed: Can't open map...\n");
        return 0;
    }

    char line[1024];
    int ok = 1;
    while (fgets(line, sizeof(line), f)) {
        if (!reserve_maps(maps, cap, *count + 1)) {
            *count = 0;
            ok = 0;
            break;
        }
        *count += (unsigned int)parse_map_line(line, module, &(*maps)[*count]);
    }
    fclose(f);
    return ok;
}

proc_map *proc_maps_alloc(const char *module, unsigned int *count)
{
    proc_map *maps = NULL;
    unsigned int cap = 0;
    if (read_maps_into(module, &maps, &cap, count) && *count)
        return maps;
    free(maps);
    return NULL;
}

// guards every cache below. never held while calling back into this API.
static pthread_mutex_t g_maps_lock = PTHREAD_MUTEX_INITIALIZER;

typedef struct gpwn_lib_maps {
    char *name; // NULL holds every map in the process
    proc_map *maps;
    unsigned int count;
    struct gpwn_lib_maps *next;
} gpwn_lib_maps;

static gpwn_lib_maps *g_lib_cache;

static void drop_lib_maps_locked(void) {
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

static const gpwn_lib_maps *lib_maps_locked(const char *module) {
    for (gpwn_lib_maps *it = g_lib_cache; it; it = it->next) {
        int same = module ? it->name && strcmp(it->name, module) == 0
            : !it->name;
        if (same)
            return it;
    }

    gpwn_lib_maps *entry = calloc(1, sizeof(*entry));
    if (!entry)
        return NULL;
    entry->maps = proc_maps_alloc(module, &entry->count);
    if (module)
        entry->name = strdup(module);
    if (!entry->maps || (module && !entry->name)) {
        free(entry->name);
        free(entry->maps);
        free(entry);
        return NULL;
    }
    entry->next = g_lib_cache;
    g_lib_cache = entry;
    return entry;
}

GPWNAPI int get_lib_maps(const char *module, proc_map **out, unsigned int *nout) {
    if (!out || !nout)
        return 0;
    pthread_mutex_lock(&g_maps_lock);
    const gpwn_lib_maps *lib = lib_maps_locked(module);
    if (lib) {
        *out = lib->maps;
        *nout = lib->count;
    }
    pthread_mutex_unlock(&g_maps_lock);
    return lib != NULL;
}

proc_map *lib_maps_copy(const char *module, unsigned int *count)
{
    proc_map *copy = NULL;
    pthread_mutex_lock(&g_maps_lock);
    const gpwn_lib_maps *lib = lib_maps_locked(module);
    if (lib)
        copy = malloc(lib->count * sizeof(*copy));
    if (copy) {
        memcpy(copy, lib->maps, lib->count * sizeof(*copy));
        *count = lib->count;
    }
    pthread_mutex_unlock(&g_maps_lock);
    return copy;
}

GPWNAPI void *get_module_addr(
    char *_module, char *_permissions)
{
    unsigned int count;
    proc_map *maps = proc_maps_alloc(_module, &count);
    if (!maps)
        return 0;
    uintptr_t addr = 0;
    // no perm filter means the load base, which is the first map for that name
    if (!_permissions || strlen(_permissions) < 3) {
        addr = maps[0].start;
    } else {
        int prot = GetPROTfromStr(_permissions);
        for (unsigned int i = 0; i < count; i++) {
            if ((maps[i].prot & prot) == prot) {
                addr = maps[i].start;
                break;
            }
        }
    }
    free(maps);
    return (void *)addr;
}

static proc_map *g_pm;
static unsigned int g_pm_n;
static unsigned int g_pm_cap;
static int g_pm_loaded;
static atomic_uint g_pm_generation;

static void load_proc_maps_locked(void)
{
    read_maps_into(NULL, &g_pm, &g_pm_cap, &g_pm_n);
    g_pm_loaded = 1;
}

// index of the first cached map that ends after addr
static unsigned int first_map_after(uintptr_t addr)
{
    unsigned int lo = 0;
    unsigned int hi = g_pm_n;

    while (lo < hi) {
        unsigned int mid = lo + (hi - lo) / 2;
        if (g_pm[mid].end <= addr)
            lo = mid + 1;
        else if (g_pm[mid].start > addr)
            hi = mid;
        else
            return mid;
    }
    return lo;
}

static const proc_map *find_map_locked(uintptr_t addr)
{
    for (int attempt = 0; attempt < 2; attempt++) {
        int refresh = attempt > 0;
        if (!g_pm_loaded || refresh)
            load_proc_maps_locked();
        unsigned int i = first_map_after(addr);
        if (i < g_pm_n && addr >= g_pm[i].start)
            return &g_pm[i];
    }
    return NULL;
}

static void forget_locked(uintptr_t start, size_t len);

static void note_locked(uintptr_t start, size_t len, int prot)
{
    if (!g_pm_loaded || !len || start + len < start)
        return;
    forget_locked(start, len);
    if (!g_pm_loaded)
        return;
    if (!reserve_maps(&g_pm, &g_pm_cap, g_pm_n + 1)) {
        g_pm_loaded = 0;
        return;
    }
    unsigned int i = first_map_after(start);
    memmove(&g_pm[i + 1], &g_pm[i], (g_pm_n - i) * sizeof(proc_map));
    g_pm[i].start = start;
    g_pm[i].end = start + len;
    g_pm[i].prot = prot;
    g_pm_n++;
}

static void forget_locked(uintptr_t start, size_t len)
{
    uintptr_t end = start + len;

    if (!g_pm_loaded || !len || end < start)
        return;
    unsigned int first = first_map_after(start);
    if (first == g_pm_n || g_pm[first].start >= end)
        return;

    int splits_one_map = g_pm[first].start < start && g_pm[first].end > end;
    if (splits_one_map) {
        if (!reserve_maps(&g_pm, &g_pm_cap, g_pm_n + 1)) {
            g_pm_loaded = 0;
            return;
        }
        memmove(&g_pm[first + 1], &g_pm[first],
            (g_pm_n - first) * sizeof(proc_map));
        g_pm[first].end = start;
        g_pm[first + 1].start = end;
        g_pm_n++;
        return;
    }

    if (g_pm[first].start < start)
        g_pm[first++].end = start;
    unsigned int keep = first;
    while (keep < g_pm_n && g_pm[keep].end <= end)
        keep++;
    if (keep < g_pm_n && g_pm[keep].start < end)
        g_pm[keep].start = end;
    memmove(&g_pm[first], &g_pm[keep], (g_pm_n - keep) * sizeof(proc_map));
    g_pm_n -= keep - first;
}

GPWNAPI void proc_maps_note(uintptr_t start, size_t len, int prot)
{
    pthread_mutex_lock(&g_maps_lock);
    note_locked(start, len, prot);
    pthread_mutex_unlock(&g_maps_lock);
}

GPWNAPI void proc_maps_forget(uintptr_t start, size_t len)
{
    pthread_mutex_lock(&g_maps_lock);
    forget_locked(start, len);
    pthread_mutex_unlock(&g_maps_lock);
}

int proc_map_at(uintptr_t addr, proc_map *out)
{
    pthread_mutex_lock(&g_maps_lock);
    const proc_map *m = find_map_locked(addr);
    if (m)
        *out = *m;
    pthread_mutex_unlock(&g_maps_lock);
    return m != NULL;
}

GPWNAPI int get_prot(uintptr_t addr)
{
    proc_map m;
    return proc_map_at(addr, &m) ? m.prot : -1;
}
GPWNAPI uintptr_t get_map_end(uintptr_t addr)
{
    // callers clamp scans to the map end so they do not walk into the next vma
    proc_map m;
    return proc_map_at(addr, &m) ? m.end : 0;
}

/* dlopen moves mappings. a cached /proc/self/maps points at the old layout. */
GPWNAPI void proc_maps_invalidate(void)
{
    pthread_mutex_lock(&g_maps_lock);
    g_pm_loaded = 0;
    drop_lib_maps_locked();
    pthread_mutex_unlock(&g_maps_lock);
    atomic_fetch_add(&g_pm_generation, 1);
}

unsigned int proc_maps_generation(void)
{
    return atomic_load(&g_pm_generation);
}

static int proc_mem_fd(void)
{
    static atomic_int shared = -1;
    int fd = atomic_load(&shared);
    if (fd >= 0)
        return fd;
    fd = open("/proc/self/mem", O_RDONLY | O_CLOEXEC);
    int first = -1;
    if (fd >= 0 && !atomic_compare_exchange_strong(&shared, &first, fd)) {
        close(fd);
        return first;
    }
    return fd;
}

GPWNAPI int get_proc_mem(uintptr_t addr, void *dst, size_t n)
{
    size_t done = 0;
    uint8_t *out = dst;

    if (!dst || !n)
        return 0;
    int fd = proc_mem_fd();
    if (fd < 0)
        return 0;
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
    int prot = 0;
    pthread_mutex_lock(&g_maps_lock);
    const gpwn_lib_maps *maps = lib_maps_locked(lib);
    for (unsigned int i = 0; maps && i < maps->count; i++) {
        if (addr >= maps->maps[i].start && addr < maps->maps[i].end) {
            prot = maps->maps[i].prot;
            break;
        }
    }
    pthread_mutex_unlock(&g_maps_lock);
    return (prot & PROT_EXEC) != 0;
}

static uintptr_t mmap_min_addr_locked(void)
{
    static uintptr_t cached;
    if (cached)
        return cached;
    uintptr_t min_addr = 0x10000u;
    FILE *f = fopen("/proc/sys/vm/mmap_min_addr", "r");
    if (f) {
        unsigned long v = 0;
        if (fscanf(f, "%lu", &v) == 1 && v)
            min_addr = (uintptr_t)v;
        fclose(f);
    }
    cached = min_addr;
    return min_addr;
}

#define MAX_SKIPPED_SLOTS 8

typedef struct {
    uintptr_t target;
    size_t size;
    uintptr_t min_addr;
    uintptr_t page_mask;
    uintptr_t skip[MAX_SKIPPED_SLOTS];
    int nskip;
    uintptr_t best;
    uintptr_t best_dist;
} gap_search;

static int is_skipped(const gap_search *s, uintptr_t slot)
{
    for (int i = 0; i < s->nskip; i++) {
        if (s->skip[i] == (slot & s->page_mask))
            return 1;
    }
    return 0;
}

static void consider_gap(gap_search *s, uintptr_t gap_start, uintptr_t gap_end)
{
    if (gap_end < gap_start || gap_end - gap_start < s->size)
        return;
    uintptr_t last_slot = gap_end - s->size;
    uintptr_t slot = s->target;
    if (slot < gap_start)
        slot = gap_start;
    if (slot > last_slot)
        slot = last_slot;
    if (slot < s->min_addr || is_skipped(s, slot))
        return;
    uintptr_t dist = slot >= s->target ? slot - s->target : s->target - slot;
    if (!s->best || dist < s->best_dist) {
        s->best = slot;
        s->best_dist = dist;
    }
}

static void *find_unmapped_locked(void *target, size_t size,
    void **skip, int nskip)
{
    if (!g_pm_loaded)
        load_proc_maps_locked();
    if (!g_pm_n)
        return 0;

    gap_search s = {
        .target = (uintptr_t)target,
        .size = size,
        .min_addr = mmap_min_addr_locked(),
        .page_mask = ~((uintptr_t)sysconf(_SC_PAGESIZE) - 1),
    };
    for (int i = 0; skip && i < nskip && i < MAX_SKIPPED_SLOTS; i++)
        s.skip[s.nskip++] = (uintptr_t)skip[i] & s.page_mask;

    if (g_pm[0].start >= size)
        consider_gap(&s, s.min_addr, g_pm[0].start);
    for (unsigned int i = 0; i + 1 < g_pm_n; i++)
        consider_gap(&s, g_pm[i].end, g_pm[i + 1].start);

    // further holes are useless for a near hook
    const uintptr_t max_past_last_map = 256u << 20;
    uintptr_t last_end = g_pm[g_pm_n - 1].end;
    if (last_end + max_past_last_map > last_end)
        consider_gap(&s, last_end, last_end + max_past_last_map);

    return (void *)s.best;
}

GPWNAPI void *find_unmapped_skip(void *target, size_t size,
    void **skip, int nskip)
{
    pthread_mutex_lock(&g_maps_lock);
    void *slot = find_unmapped_locked(target, size, skip, nskip);
    pthread_mutex_unlock(&g_maps_lock);
    return slot;
}

GPWNAPI void* find_unmapped(void *target, size_t size) {
    return find_unmapped_skip(target, size, 0, 0);
}
