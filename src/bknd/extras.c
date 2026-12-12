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
#include <unistd.h>
#include <string.h>
#include <stdint.h>
#include <pthread.h>
#include <sched.h>
#include <fcntl.h>

#include <sys/mman.h>

#include "extras.h"

typedef struct {
    uint64_t w0, w1, w2;
} gpwn_w24;

/* xref row. plain move, same as the old in-file sort */
static int radix_24(gpwn_w24 *a, size_t n) {
    static const unsigned bits[6] = { 11, 11, 11, 11, 11, 9 };
    gpwn_w24 *tmp;
    gpwn_w24 *buf[2];
    unsigned shift = 0;
    int cur = 0;
    tmp = (gpwn_w24 *)malloc(n * sizeof(gpwn_w24));
    if (!tmp)
        return 0;
    buf[0] = a;
    buf[1] = tmp;
    for (int pass = 0; pass < 6; pass++) {
        size_t count[2048];
        unsigned nb = 1u << bits[pass];
        unsigned mask = nb - 1u;
        unsigned used = 0;
        gpwn_w24 *src = buf[cur];
        gpwn_w24 *dst = buf[cur ^ 1];
        size_t sum = 0;
        memset(count, 0, nb * sizeof(size_t));
        for (size_t i = 0; i < n; i++)
            count[(src[i].w0 >> shift) & mask]++;
        for (unsigned b = 0; b < nb; b++) {
            if (count[b])
                used++;
        }
        if (used > 1) {
            for (unsigned b = 0; b < nb; b++) {
                size_t c = count[b];
                count[b] = sum;
                sum += c;
            }
            for (size_t i = 0; i < n; i++) {
                unsigned b = (unsigned)((src[i].w0 >> shift) & mask);
                dst[count[b]++] = src[i];
            }
            cur ^= 1;
        }
        shift += bits[pass];
    }
    if (cur == 1)
        memcpy(a, tmp, n * sizeof(gpwn_w24));
    free(tmp);
    return 1;
}

/* stride must be a constant or each row calls memcpy */
static inline int radix_fixed(unsigned char *base, size_t n, size_t key_off,
    size_t stride) __attribute__((always_inline));

static inline int radix_fixed(unsigned char *base, size_t n, size_t key_off,
    size_t stride) {
    static const unsigned bits[6] = { 11, 11, 11, 11, 11, 9 };
    unsigned char *tmp;
    unsigned char *buf[2];
    unsigned shift = 0;
    int cur = 0;
    tmp = (unsigned char *)malloc(n * stride);
    if (!tmp)
        return 0;
    buf[0] = base;
    buf[1] = tmp;
    for (int pass = 0; pass < 6; pass++) {
        size_t count[2048];
        unsigned nb = 1u << bits[pass];
        unsigned mask = nb - 1u;
        unsigned used = 0;
        unsigned char *src = buf[cur];
        unsigned char *dst = buf[cur ^ 1];
        size_t sum = 0;
        memset(count, 0, nb * sizeof(size_t));
        for (size_t i = 0; i < n; i++) {
            uint64_t k;
            memcpy(&k, src + i * stride + key_off, sizeof(k));
            count[(k >> shift) & mask]++;
        }
        for (unsigned b = 0; b < nb; b++) {
            if (count[b])
                used++;
        }
        if (used > 1) {
            for (unsigned b = 0; b < nb; b++) {
                size_t c = count[b];
                count[b] = sum;
                sum += c;
            }
            for (size_t i = 0; i < n; i++) {
                uint64_t k;
                unsigned b;
                memcpy(&k, src + i * stride + key_off, sizeof(k));
                b = (unsigned)((k >> shift) & mask);
                memcpy(dst + count[b] * stride, src + i * stride, stride);
                count[b]++;
            }
            cur ^= 1;
        }
        shift += bits[pass];
    }
    if (cur == 1)
        memcpy(base, tmp, n * stride);
    free(tmp);
    return 1;
}

GPWNAPI int radix_u64(void *base, size_t n, size_t stride, size_t key_off) {
    if (!base && n >= 2)
        return 0;
    if (n < 2)
        return 1;
    if (key_off > (size_t)-1 - sizeof(uint64_t))
        return 0;
    if (stride < key_off + sizeof(uint64_t) || stride > (size_t)-1 / n)
        return 0;
    if (stride == 16)
        return radix_fixed((unsigned char *)base, n, key_off, 16);
    if (stride == 24 && key_off == 0)
        return radix_24((gpwn_w24 *)base, n);
    if (stride == 24)
        return radix_fixed((unsigned char *)base, n, key_off, 24);
    if (stride == 32)
        return radix_fixed((unsigned char *)base, n, key_off, 32);
    return radix_fixed((unsigned char *)base, n, key_off, stride);
}

GPWNAPI unsigned cpu_count(void) {
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    if (n < 1)
        return 1;
    if (n > 256)
        return 256;
    return (unsigned)n;
}

static unsigned g_big_cpu[GPWN_PARALLEL_MAX];
static unsigned g_big_n;

static unsigned cpu_cap(unsigned cpu) {
    char path[96];
    char buf[32];
    int fd;
    long v;
    unsigned n;
    snprintf(path, sizeof(path),
        "/sys/devices/system/cpu/cpu%u/cpu_capacity", cpu);
    fd = open(path, O_RDONLY);
    if (fd < 0) {
        snprintf(path, sizeof(path),
            "/sys/devices/system/cpu/cpu%u/cpufreq/cpuinfo_max_freq", cpu);
        fd = open(path, O_RDONLY);
    }
    if (fd < 0)
        return 0;
    n = (unsigned)read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n == 0 || n >= sizeof(buf))
        return 0;
    buf[n] = 0;
    v = strtol(buf, NULL, 10);
    if (v < 0)
        return 0;
    return (unsigned)v;
}

static void big_init_once(void) {
    typedef struct { unsigned cpu; unsigned cap; } gpwn_cpu_rank;
    gpwn_cpu_rank rank[256];
    long conf;
    unsigned n = 0;
    conf = sysconf(_SC_NPROCESSORS_CONF);
    if (conf < 1)
        conf = sysconf(_SC_NPROCESSORS_ONLN);
    if (conf < 1)
        return;
    if (conf > 256)
        conf = 256;
    for (long c = 0; c < conf; c++) {
        unsigned cap = cpu_cap((unsigned)c);
        if (!cap)
            continue;
        rank[n].cpu = (unsigned)c;
        rank[n].cap = cap;
        n++;
    }
    if (!n)
        return;
    for (unsigned i = 1; i < n; i++) {
        gpwn_cpu_rank key = rank[i];
        unsigned j = i;
        while (j && rank[j - 1].cap < key.cap) {
            rank[j] = rank[j - 1];
            j--;
        }
        rank[j] = key;
    }
    {
        unsigned keep = rank[0].cap;
        unsigned floor = keep - keep / 4u;
        g_big_n = 0;
        for (unsigned i = 0; i < n && g_big_n < GPWN_PARALLEL_MAX; i++) {
            if (rank[i].cap < floor)
                break;
            g_big_cpu[g_big_n++] = rank[i].cpu;
        }
    }
}

static pthread_once_t g_big_once = PTHREAD_ONCE_INIT;

static void pin_worker(unsigned id) {
    cpu_set_t set;
    pthread_once(&g_big_once, big_init_once);
    if (!g_big_n)
        return;
    CPU_ZERO(&set);
    CPU_SET((int)g_big_cpu[id % g_big_n], &set);
    (void)sched_setaffinity(0, sizeof(set), &set);
}

typedef struct {
    gpwn_span_fn fn;
    void *arg;
    size_t begin;
    size_t end;
    unsigned id;
} gpwn_span_job;

static void *span_tramp(void *p) {
    gpwn_span_job *j = (gpwn_span_job *)p;
    pin_worker(j->id);
    j->fn(j->arg, j->begin, j->end);
    return NULL;
}

GPWNAPI int parallel_span(size_t n, unsigned nthreads,
    gpwn_span_fn fn, void *arg) {
    gpwn_span_job jobs[GPWN_PARALLEL_MAX];
    pthread_t th[GPWN_PARALLEL_MAX];
    unsigned live = 0;
    size_t cursor = 0;
    size_t base;
    size_t rem;
    if (!fn)
        return 0;
    if (n == 0)
        return 1;
    if (nthreads == 0)
        nthreads = cpu_count();
    if (nthreads > GPWN_PARALLEL_MAX)
        nthreads = GPWN_PARALLEL_MAX;
    if (nthreads > n)
        nthreads = (unsigned)n;
    if (nthreads < 2) {
        fn(arg, 0, n);
        return 1;
    }
    base = n / nthreads;
    rem = n % nthreads;
    for (unsigned i = 0; i < nthreads; i++) {
        size_t len = base + (i < rem ? 1u : 0u);
        jobs[i].fn = fn;
        jobs[i].arg = arg;
        jobs[i].begin = cursor;
        jobs[i].end = cursor + len;
        jobs[i].id = i;
        cursor += len;
    }
    for (unsigned i = 0; i + 1 < nthreads; i++) {
        if (pthread_create(&th[live], NULL, span_tramp, &jobs[i]) != 0)
            break;
        live++;
    }
    for (unsigned i = live; i < nthreads; i++)
        fn(arg, jobs[i].begin, jobs[i].end);
    for (unsigned i = 0; i < live; i++)
        pthread_join(th[i], NULL);
    return 1;
}
