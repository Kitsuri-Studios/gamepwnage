/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#pragma once

#include "platform.h"
#include "arch/decode.h"
#include "memscan.h"

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define GPWN_STR_NUL      1  /* trailing \0 */
#define GPWN_STR_RODATA   2  /* r-- then r */
#define GPWN_STR_ANY_READ 4  /* any r */

#define GPWN_XREF_ADR       (1u << 0)  /* adr */
#define GPWN_XREF_ADRP_ADD  (1u << 1)  /* adrp+add */
#define GPWN_XREF_ADRP_LDR  (1u << 2)  /* adrp+ldr */
#define GPWN_XREF_LDR_LIT   (1u << 3)  /* ldr literal */
#define GPWN_XREF_BL        (1u << 4)  /* bl */
#define GPWN_XREF_B         (1u << 5)  /* b */
#define GPWN_XREF_RIP       (1u << 6)  /* x64 rip rel */
#define GPWN_XREF_DATA \
    (GPWN_XREF_ADR | GPWN_XREF_ADRP_ADD | GPWN_XREF_ADRP_LDR \
     | GPWN_XREF_LDR_LIT | GPWN_XREF_RIP)
#define GPWN_XREF_CODE      (GPWN_XREF_BL | GPWN_XREF_B)
#define GPWN_XREF_ALL       (GPWN_XREF_DATA | GPWN_XREF_CODE)

typedef struct {
    void *site;
    void *target;
    unsigned kind;
} gpwn_xref;

#define GPWN_XREF_FOLLOW 32u  /* insns after adrp */

GPWNAPI void *find_str(const char *libname, const char *str, int flags);
GPWNAPI void *find_str_from(const char *libname, const char *str,
    int flags, void *after);
GPWNAPI size_t find_str_n(const char *libname, const char *str,
    int flags, void **out, size_t max);

GPWNAPI void *xref_first(const char *libname, void *target, unsigned kinds);
GPWNAPI size_t xref_n(const char *libname, void *target, unsigned kinds,
    gpwn_xref *out, size_t max);
GPWNAPI int xref_cache(const char *libname);
GPWNAPI void xref_invalidate(void);

/* isa != HOST for offline buf */
GPWNAPI size_t xref_buf(const void *code, size_t code_len, uintptr_t code_va,
    uintptr_t target_va, unsigned kinds, gpwn_isa isa,
    gpwn_xref *out, size_t max);

GPWNAPI void *str_xref(const char *libname, const char *str,
    int str_flags, unsigned xref_kinds);

GPWNAPI size_t str_xref_with(const char *libname, const char *str,
    const char *with_str, int str_flags, unsigned xref_kinds,
    gpwn_xref *out, size_t max);

GPWNAPI void *adr_back(void *site, size_t max_back, gpwn_isa isa,
    uintptr_t *out_tgt);

#ifdef __cplusplus
}


namespace gpwn {

inline void *find_str(const char *lib, const char *str,
    int flags = GPWN_STR_NUL | GPWN_STR_RODATA) {
    return ::find_str(lib, str, flags);
}

inline void *find_str_from(const char *lib, const char *str, void *after,
    int flags = GPWN_STR_NUL | GPWN_STR_RODATA) {
    return ::find_str_from(lib, str, flags, after);
}

inline size_t find_str_n(const char *lib, const char *str,
    void **out, size_t max, int flags = GPWN_STR_NUL | GPWN_STR_RODATA) {
    return ::find_str_n(lib, str, flags, out, max);
}

template <size_t N>
inline size_t find_str_n(const char *lib, const char *str, void *(&out)[N],
    int flags = GPWN_STR_NUL | GPWN_STR_RODATA) {
    return ::find_str_n(lib, str, flags, out, N);
}

inline void *bytes_find(const void *hay, size_t hay_len,
    const void *needle, size_t needle_len, void *after = nullptr) {
    return ::bytes_find(hay, hay_len, needle, needle_len, after);
}

template <size_t N>
inline void *bytes_find(const void *hay, size_t hay_len,
    const uint8_t (&needle)[N], void *after = nullptr) {
    return ::bytes_find(hay, hay_len, needle, N, after);
}

inline void *xref_first(const char *lib, void *target,
    unsigned kinds = GPWN_XREF_DATA) {
    return ::xref_first(lib, target, kinds);
}

inline size_t xref_n(const char *lib, void *target, gpwn_xref *out, size_t max,
    unsigned kinds = GPWN_XREF_DATA) {
    return ::xref_n(lib, target, kinds, out, max);
}

inline int xref_cache(const char *lib) {
    return ::xref_cache(lib);
}

inline void xref_invalidate() {
    ::xref_invalidate();
}

template <size_t N>
inline size_t xref_n(const char *lib, void *target, gpwn_xref (&out)[N],
    unsigned kinds = GPWN_XREF_DATA) {
    return ::xref_n(lib, target, kinds, out, N);
}

inline size_t xref_buf(const void *code, size_t code_len, uintptr_t code_va,
    uintptr_t target_va, gpwn_xref *out, size_t max,
    unsigned kinds = GPWN_XREF_DATA, gpwn_isa isa = GPWN_ISA_HOST) {
    return ::xref_buf(code, code_len, code_va, target_va, kinds, isa,
        out, max);
}

template <size_t N>
inline size_t xref_buf(const void *code, size_t code_len, uintptr_t code_va,
    uintptr_t target_va, gpwn_xref (&out)[N],
    unsigned kinds = GPWN_XREF_DATA, gpwn_isa isa = GPWN_ISA_HOST) {
    return ::xref_buf(code, code_len, code_va, target_va, kinds, isa,
        out, N);
}

inline void *str_xref(const char *lib, const char *str,
    int str_flags = GPWN_STR_NUL | GPWN_STR_RODATA,
    unsigned xref_kinds = GPWN_XREF_DATA) {
    return ::str_xref(lib, str, str_flags, xref_kinds);
}

inline size_t str_xref_with(const char *lib, const char *str, const char *with_str,
    gpwn_xref *out, size_t max,
    int str_flags = GPWN_STR_NUL | GPWN_STR_RODATA,
    unsigned xref_kinds = GPWN_XREF_DATA) {
    return ::str_xref_with(lib, str, with_str, str_flags, xref_kinds, out, max);
}

template <size_t N>
inline size_t str_xref_with(const char *lib, const char *str, const char *with_str,
    gpwn_xref (&out)[N],
    int str_flags = GPWN_STR_NUL | GPWN_STR_RODATA,
    unsigned xref_kinds = GPWN_XREF_DATA) {
    return ::str_xref_with(lib, str, with_str, str_flags, xref_kinds, out, N);
}

inline void *adr_back(void *site, size_t max_back = 256,
    gpwn_isa isa = GPWN_ISA_HOST, uintptr_t *out_tgt = nullptr) {
    return ::adr_back(site, max_back, isa, out_tgt);
}

inline void *adr_back(void *site, uintptr_t &out_tgt, size_t max_back = 256,
    gpwn_isa isa = GPWN_ISA_HOST) {
    return ::adr_back(site, max_back, isa, &out_tgt);
}

} // namespace gpwn

#endif
