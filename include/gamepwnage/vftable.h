/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#pragma once

#include "platform.h"
#include "fnwalk.h"
#include "proc.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

GPWNAPI void **get_vftable_ptr(const char *libname, const char *classname);
GPWNAPI void *hook_vft(void **vftable, size_t idx, void *newfunc);

/* obj* -> vt* without the void*** cast soup */
static inline void **vt_of(const void *obj) {
    if (!obj)
        return NULL;
    return *(void ***)(uintptr_t)obj;
}

typedef struct {
    uintptr_t head;   /* first fn gpwn_slot */
    uintptr_t slot0;  /* addr of head */
    size_t    count;
    size_t    idx;
} gpwn_vt;

GPWNAPI int vt_find(uintptr_t fn, const char *lib,
    gpwn_vt *out, size_t max, size_t *nout);

/* cached. before Android 11 call proc_maps_invalidate after a dlclose */
GPWNAPI size_t vt_slots(uintptr_t fn, const char *lib,
    uintptr_t *out, size_t max);

GPWNAPI uintptr_t vt_pick(uintptr_t fn, const gpwn_fn_pred *pred,
    unsigned nth, const char *lib, gpwn_isa isa);
GPWNAPI uintptr_t vt_pick_unique(uintptr_t fn, const gpwn_fn_pred *pred,
    const char *lib, gpwn_isa isa);

#ifdef __cplusplus
}


namespace gpwn {

inline void **vt_of(const void *obj) {
    return ::vt_of(obj);
}

template <typename T>
inline T &member_at(void *obj, size_t off) {
    return *reinterpret_cast<T *>(reinterpret_cast<uintptr_t>(obj) + off);
}

template <typename T>
inline const T &member_at(const void *obj, size_t off) {
    return *reinterpret_cast<const T *>(reinterpret_cast<uintptr_t>(obj) + off);
}

inline int vt_find(uintptr_t fn, const char *lib, gpwn_vt *out, size_t max,
    size_t *nout = nullptr) {
    return ::vt_find(fn, lib, out, max, nout);
}

template <size_t N>
inline size_t vt_find(uintptr_t fn, const char *lib, gpwn_vt (&out)[N]) {
    size_t n = 0;
    ::vt_find(fn, lib, out, N, &n);
    return n;
}

inline size_t vt_slots(uintptr_t fn, const char *lib, uintptr_t *out, size_t max) {
    return ::vt_slots(fn, lib, out, max);
}

inline uintptr_t vt_pick(uintptr_t fn, const gpwn_fn_pred &pred, unsigned nth = 0,
    const char *lib = nullptr, gpwn_isa isa = GPWN_ISA_HOST) {
    return ::vt_pick(fn, &pred, nth, lib, isa);
}

inline uintptr_t vt_pick_unique(uintptr_t fn, const gpwn_fn_pred &pred,
    const char *lib = nullptr, gpwn_isa isa = GPWN_ISA_HOST) {
    return ::vt_pick_unique(fn, &pred, lib, isa);
}

inline uintptr_t vt_slot(uintptr_t fn, unsigned nth, const char *lib = nullptr) {
    return ::vt_pick(fn, nullptr, nth, lib, GPWN_ISA_HOST);
}

inline bool is_code(uintptr_t addr, const char *lib = nullptr) {
    return ::is_code(addr, lib) != 0;
}

} // namespace gpwn

#endif
