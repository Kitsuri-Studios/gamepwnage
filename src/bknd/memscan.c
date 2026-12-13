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
#include <ctype.h>
#include <string.h>
#include <sys/mman.h>
#include "proc.h"
#include "memscan.h"
static inline uint8_t hextonib(char hex);
GPWN_BKND size_t parse_sigpattern(const char *in_pattern,
    byte **sigbyte, byte **mask) {
    const char *p = in_pattern;
    size_t cap;
    size_t head = 0;

    if (!in_pattern || !sigbyte || !mask)
        return (size_t)-1;
    cap = (strlen(in_pattern) / 2) + 2;
    *sigbyte = calloc(cap, 1);
    *mask = calloc(cap, 1);
    if (!*sigbyte || !*mask) {
        free(*sigbyte);
        free(*mask);
        return (size_t)-1;
    }
    while (*p) {
        int hi;
        int lo;
        if (isspace((unsigned char)*p)) {
            p++;
            continue;
        }
        if (p[0] == '?' && (!p[1] || isspace((unsigned char)p[1]))) {
            head++;
            p++;
            continue;
        }
        if (p[1] == '\0' || isspace((unsigned char)p[1]))
            goto bad;
        hi = p[0] == '?' ? 0 : isxdigit((unsigned char)p[0]) ? hextonib(p[0]) : -1;
        lo = p[1] == '?' ? 0 : isxdigit((unsigned char)p[1]) ? hextonib(p[1]) : -1;
        if (hi < 0 || lo < 0)
            goto bad;
        (*sigbyte)[head] = (byte)((hi << 4) | lo);
        (*mask)[head] = (byte)((p[0] == '?' ? 0 : 0xf0) | (p[1] == '?' ? 0 : 0x0f));
        head++;
        p += 2;
    }
    return head;
bad:
    free(*sigbyte);
    free(*mask);
    return (size_t)-1;
}
GPWN_BKND size_t search_sigpattern_hybrid(byte *data, size_t data_len,
    byte *sigbyte, byte *mask, size_t sig_len, size_t block_size);
GPWNAPI sigscan_handle *sigscan_setup(const char *signature_str,
    const char *libname, int flags) {
    sigscan_handle *handle;

    if (!signature_str || !*signature_str)
        return 0;
    handle = malloc(sizeof(sigscan_handle));
    if(!handle) {
        GPWN_LOG("sigscan_setup() failed : "
            "malloc() couldn't allocate memory\n");
        return 0;
    }
    handle->flags = flags;
    handle->next = 0;
    handle->cache = 0;
    handle->done = 0;
    handle->error = 0;
    handle->done = 0;
    handle->error = 0;
    if(libname)
        handle->libname = strdup(libname);
    else
        handle->libname = 0;
    handle->sig_size = parse_sigpattern(signature_str, &handle->sig, &handle->mask);
    if(handle->sig_size == (size_t)-1) {
        GPWN_LOG("sigscan_setup() failed : "
            "invalid signature string\n");
        if(handle->libname)
            free(handle->libname);
        free(handle);
        return 0;
    }
    return handle;
}
GPWNAPI sigscan_handle *sigscan_setup_raw(byte *sigbyte, byte *mask,
    size_t sig_size, const char *libname, int flags) {
    // raw path is for a caller that already split pattern and wildcards
    sigscan_handle *handle;

    if (!sigbyte || !mask || !sig_size)
        return 0;
    handle = malloc(sizeof(sigscan_handle));
    if(!handle) {
        GPWN_LOG("sigscan_setup_raw() failed : "
            "malloc() couldn't allocate memory\n");
        return 0;
    }
    handle->flags = flags;
    handle->next = 0;
    handle->cache = 0;
    handle->done = 0;
    handle->error = 0;
    handle->done = 0;
    handle->error = 0;
    if(libname)
        handle->libname = strdup(libname);
    else
        handle->libname = 0;
    handle->sig = malloc(sig_size);
    if(!handle->sig) {
        GPWN_LOG("sigscan_setup_raw() failed : "
            "malloc() couldn't allocate memory\n");
        if(handle->libname)
            free(handle->libname);
        free(handle);
        return 0;
    }
    handle->mask = malloc(sig_size);
    if(!handle->mask) {
        GPWN_LOG("sigscan_setup_raw() failed : "
            "malloc() couldn't allocate memory\n");
        free(handle->sig);
        if(handle->libname)
            free(handle->libname);
        free(handle);
        return 0;
    }
    memcpy(handle->sig, sigbyte, sig_size);
    memcpy(handle->mask, mask, sig_size);
    // a wild byte must not be required to match, even if the pat still has junk there
    for(size_t i = 0; i < sig_size; i++) {
        if(!handle->mask[i])
            handle->sig[i] = 0;
    }
    handle->sig_size = sig_size;
    return handle;
}
typedef struct {
    proc_map *maps;
    unsigned int count;
    int loaded;
} scan_cache;

GPWNAPI void sigscan_cleanup(sigscan_handle *handle) {
    if(!handle)
        return;
    if(handle->libname)
        free(handle->libname);
    if(handle->cache) {
        scan_cache *cache = handle->cache;
        free(cache->maps);
        free(cache);
    }
    free(handle->sig);
    free(handle->mask);
    free(handle);
}

GPWNAPI int sigscan_status(sigscan_handle *handle) {
    if (!handle || handle->error)
        return -1;
    return handle->done ? 0 : 1;
}

GPWNAPI void *get_sigscan_result(sigscan_handle *handle) {
    if(!handle || handle->next == (void*)-1)
        return (void*)-1;
    int required_prot = PROT_READ;
    int block_size = 1;
    if(handle->flags & GPWN_SIGSCAN_WMEM)
        required_prot |= PROT_WRITE;
    if(handle->flags & GPWN_SIGSCAN_XMEM) {
        required_prot |= PROT_EXEC;
#if defined(__aarch64__) || defined(__arm__)
        block_size = 4;
#endif
    }
    scan_cache *cache = handle->cache;
    if(!cache) {
        cache = calloc(1, sizeof(scan_cache));
        if(!cache) {
            handle->error = 1;
            return (void*) -1;
        }
        handle->cache = cache;
    }
    if(!cache->loaded) {
        unsigned int map_count = get_proc_map_count(handle->libname);
        if(!map_count) {
            GPWN_LOG("get_sigscan_result() failed : "
                "couldn't retrieve map_count.\n");
            handle->error = 1;
            return (void*) -1;
        }
        cache->maps = calloc(map_count, sizeof(proc_map));
        if(!cache->maps) {
            GPWN_LOG("get_sigscan_result() failed : "
                "calloc() couldn't allocate memory\n");
            handle->error = 1;
            return (void*) -1;
        }
        cache->count = get_proc_map(handle->libname, cache->maps, map_count);
        if(!cache->count) {
            GPWN_LOG("get_sigscan_result() failed : "
                "couldn't retrieve memory map.\n");
            free(cache->maps);
            cache->maps = 0;
            handle->error = 1;
            return (void*) -1;
        }
        cache->loaded = 1;
    }
    proc_map *maps = cache->maps;
    unsigned int map_count = cache->count;
    // wrong prot faults or hits data the sig was never meant for
    for(unsigned int i = 0; i < map_count; i++) {
        size_t map_len = maps[i].end - maps[i].start;
        if(map_len < handle->sig_size)
            continue;
        if((handle->flags & GPWN_SIGSCAN_FORCEMODE)
            && (maps[i].prot & required_prot) != required_prot) {
            if(mprotect(
                    (void*) maps[i].start,
                    map_len,
                    maps[i].prot | required_prot) == 0)
                maps[i].prot |= required_prot;
        }
        if((maps[i].prot & required_prot) != required_prot)
            continue;
        byte *data;
        size_t data_len;
        size_t offset;
        if(!handle->next || (uintptr_t) handle->next < maps[i].start) {
            data = (byte*) maps[i].start;
            data_len = map_len;
        } else if (
            (uintptr_t) handle->next >= maps[i].start
            && maps[i].end >= handle->sig_size
            && (uintptr_t) handle->next <= maps[i].end - handle->sig_size
        ) {
            data = (byte*) handle->next;
            data_len = maps[i].end - (size_t) handle->next;
        } else {
            continue;
        }
#if defined(__SANITIZE_ADDRESS__)
        if (data_len > (1u << 20))
            continue;
#endif
        offset = search_sigpattern_hybrid(data, data_len,
            handle->sig, handle->mask, handle->sig_size, block_size);
        if(offset != (size_t)-1) {
            handle->next = data + offset + 1;
            return data + offset;
        }
    }
    handle->next = (void*)-1;
    handle->done = 1;
    return (void*) -1;
}
static inline uint8_t hextonib(char hex) {
    if(hex >= '0' && hex <= '9')
        return hex - '0';
    else if(hex >= 'a' && hex <= 'f')
        return hex - 'a' + 0xa;
    else if(hex >= 'A' && hex <= 'F')
        return hex - 'A' + 0xa;
    return 0;
}
#if defined(USING_AVX2)
#include <immintrin.h>
static inline char cmp256(__m256i *data, __m256i *sig, __m256i *mask) {
    __m256i diff = _mm256_xor_si256(
        _mm256_and_si256(_mm256_loadu_si256(data), _mm256_loadu_si256(mask)),
        _mm256_loadu_si256(sig)
    );
    return _mm256_testz_si256(diff, diff);
}
static inline char cmp128(__m128i *data, __m128i *sig, __m128i *mask) {
    __m128i diff = _mm_xor_si128(
        _mm_and_si128(_mm_loadu_si128(data), _mm_loadu_si128(mask)),
        _mm_loadu_si128(sig)
    );
    return _mm_testz_si128(diff, diff);
}
#elif defined(USING_NEON)
#include <arm_neon.h>
static inline char cmp128(uint64x2_t *data, uint64x2_t *sig, uint64x2_t *mask) {
    uint64x2_t diff = veorq_u64(
        vandq_u64(vld1q_u64((uint64_t*)data), vld1q_u64((uint64_t*)mask)),
        vld1q_u64((uint64_t*)sig)
    );
    return (vgetq_lane_u64(diff, 0) | vgetq_lane_u64(diff, 1)) == 0;
}
#endif
typedef struct {
    size_t anchor_idx;
    size_t right_idx;
    byte anchor_byte;
    int has_anchor;
    int use_bmh;
    uint8_t bmh_skip[256];
} sigscan_ctx;
static int sig_has_partial_mask(const byte *mask, size_t sig_len) {
    for(size_t i = 0; i < sig_len; i++) {
        if(mask[i] != 0 && mask[i] != 0xff)
            return 1;
    }
    return 0;
}
static uint8_t sig_anchor_score(byte b) {
    if(b == 0x00 || b == 0xff)
        return 0;


    static const uint64_t hot_mask[4] = {
        0x000200070380fffeULL,
        0x001e070601100703ULL,
        0x0001070000920001ULL,
        0x2200008300400000ULL
    };
    if((hot_mask[b >> 6] >> (b & 63)) & 1)
        return 16;
    return 220;
}
static void sigscan_ctx_init(sigscan_ctx *ctx, const byte *sig, const byte *mask,
    size_t sig_len) {
    ctx->has_anchor = 0;
    ctx->use_bmh = 0;
    ctx->anchor_idx = 0;
    ctx->right_idx = 0;
    ctx->anchor_byte = 0;
    if(!sig_len)
        return;
    size_t fixed = 0;
    size_t first_fixed = 0;
    int have_first = 0;
    size_t best_i = 0;
    uint8_t best_r = 0;
    int have_best = 0;
    for(size_t i = 0; i < sig_len; i++) {
        if(mask[i] != 0xff)
            continue;
        fixed++;
        ctx->right_idx = i;
        if(!have_first) {
            first_fixed = i;
            have_first = 1;
        }
        uint8_t r = sig_anchor_score(sig[i]);
        if(!have_best || r > best_r || (r == best_r && i < best_i)) {
            best_r = r;
            best_i = i;
            have_best = 1;
        }
    }
    if(have_best && best_r > 0) {
        ctx->has_anchor = 1;
        ctx->anchor_idx = best_i;
        ctx->anchor_byte = sig[best_i];
    } else if(have_first) {
        ctx->has_anchor = 1;
        ctx->anchor_idx = first_fixed;
        ctx->anchor_byte = sig[first_fixed];
    }
    if(sig_has_partial_mask(mask, sig_len))
        return;
    if(fixed < 2 || sig_len < 4)
        return;
    uint8_t def = (ctx->right_idx >= 255) ? 255 : (uint8_t)(ctx->right_idx + 1);
    for(int i = 0; i < 256; i++)
        ctx->bmh_skip[i] = def;
    for(size_t i = 0; i < ctx->right_idx; i++) {
        if(mask[i] != 0xff)
            continue;
        uint8_t shift = (uint8_t)(ctx->right_idx - i);
        if(shift < 1)
            shift = 1;
        ctx->bmh_skip[sig[i]] = shift;
    }
    size_t wildcard_shift = ctx->right_idx + 1;
    for(size_t i = 0; i < ctx->right_idx; i++)
        if(mask[i] == 0)
            wildcard_shift = ctx->right_idx - i;
    if(wildcard_shift < 255)
        for(int i = 0; i < 256; i++)
            if(ctx->bmh_skip[i] > wildcard_shift)
                ctx->bmh_skip[i] = (uint8_t)wildcard_shift;
    ctx->use_bmh = 1;
}
static int sig_matches(const byte *data, const byte *sigbyte, const byte *mask,
    size_t sig_len) {
    size_t j = 0;
#if defined(USING_AVX2)
    for(; j + 32 <= sig_len; j += 32) {
        if(!cmp256(
                (__m256i*)(data + j),
                (__m256i*)(sigbyte + j),
                (__m256i*)(mask + j)))
            return 0;
    }
    for(; j + 16 <= sig_len; j += 16) {
        if(!cmp128(
                (__m128i*)(data + j),
                (__m128i*)(sigbyte + j),
                (__m128i*)(mask + j)))
            return 0;
    }
#elif defined(USING_NEON)
    for(; j + 16 <= sig_len; j += 16) {
        if(!cmp128(
                (uint64x2_t*)(data + j),
                (uint64x2_t*)(sigbyte + j),
                (uint64x2_t*)(mask + j)))
            return 0;
    }
#endif
#ifdef __LP64__
    for(; j + 8 <= sig_len; j += 8) {
        uint64_t dv, sv, mv;
        __builtin_memcpy(&dv, data + j, 8);
        __builtin_memcpy(&sv, sigbyte + j, 8);
        __builtin_memcpy(&mv, mask + j, 8);
        if((dv & mv) != (sv & mv))
            return 0;
    }
#endif
    for(; j + 4 <= sig_len; j += 4) {
        uint32_t dv, sv, mv;
        __builtin_memcpy(&dv, data + j, 4);
        __builtin_memcpy(&sv, sigbyte + j, 4);
        __builtin_memcpy(&mv, mask + j, 4);
        if((dv & mv) != (sv & mv))
            return 0;
    }
    for(; j < sig_len; j++) {
        if((data[j] & mask[j]) != (sigbyte[j] & mask[j]))
            return 0;
    }
    return 1;
}
static size_t sigscan_bmh_shift(const sigscan_ctx *ctx, const byte *data,
    size_t off) {
    uint8_t shift = ctx->bmh_skip[data[off + ctx->right_idx]];
    return shift ? shift : 1;
}
GPWN_BKND size_t search_sigpattern_hybrid(byte *data, size_t data_len,
    byte *sigbyte, byte *mask, size_t sig_len, size_t block_size) {
    if(block_size == 0 || sig_len == 0 || data_len < sig_len)
        return (size_t)-1;

    sigscan_ctx ctx;
    sigscan_ctx_init(&ctx, sigbyte, mask, sig_len);

    if(ctx.has_anchor) {
        const byte *p = data;
        const byte *anchor_end = data + data_len - sig_len + ctx.anchor_idx + 1;
        size_t alignment_mask = block_size - 1;

        while(p < anchor_end) {
            size_t search_len = (size_t)(anchor_end - p);
            const byte *hit = memchr(p, ctx.anchor_byte, search_len);
            if(!hit)
                break;

            p = hit;
            size_t pos = (size_t)(p - data);
            if(pos < ctx.anchor_idx) {
                p++;
                continue;
            }

            size_t off = pos - ctx.anchor_idx;
            if(off + sig_len > data_len) {
                p++;
                continue;
            }

            if(block_size > 1 && (off & alignment_mask) != 0) {
                size_t next_aligned_off = (off + block_size) & ~alignment_mask;
                const byte *next_p = data + next_aligned_off + ctx.anchor_idx;
                p = next_p > hit + 1 ? next_p : hit + 1;
                continue;
            }

            if(sig_matches(data + off, sigbyte, mask, sig_len))
                return off;

            if(ctx.use_bmh) {
                size_t min_off = off + sigscan_bmh_shift(&ctx, data, off);
                const byte *bmh_p = data + min_off + ctx.anchor_idx;
                p = bmh_p > hit + 1 ? bmh_p : hit + 1;
            } else {
                p = hit + 1;
            }
        }
        return (size_t)-1;
    }

    for(size_t i = 0; i <= data_len - sig_len; i += block_size) {
        if(sig_matches(data + i, sigbyte, mask, sig_len))
            return i;
    }
    return (size_t)-1;
}

GPWNAPI void *bytes_find(const void *hay, size_t hay_len,
    const void *needle, size_t needle_len, void *after)
{
    const unsigned char *base;
    const unsigned char *end;
    const unsigned char *start;

    if (!hay || !needle || !needle_len || hay_len < needle_len)
        return NULL;
    base = (const unsigned char *)hay;
    end = base + hay_len;
    start = base;
    if (after) {
        uintptr_t a = (uintptr_t)after;
        if (a < (uintptr_t)base)
            start = base;
        else if (a >= (uintptr_t)end)
            return NULL;
        else
            start = (const unsigned char *)after + 1;
    }
    if ((size_t)(end - start) < needle_len)
        return NULL;
#if defined(_GNU_SOURCE) || defined(__GLIBC__) || defined(__ANDROID__)
    return memmem(start, (size_t)(end - start), needle, needle_len);
#else
    for (const unsigned char *p = start; p + needle_len <= end; p++) {
        if (memcmp(p, needle, needle_len) == 0)
            return (void *)p;
    }
    return NULL;
#endif
}
