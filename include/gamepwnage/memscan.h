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

#ifdef __cplusplus
extern "C" {
#endif

typedef unsigned char byte;
typedef struct {
    int flags;      // which map permissions and modes to use
    void *next;     // resume cursor after the last hit
    size_t sig_size;// number of signature bytes
    byte* sig;      // pattern bytes with wildcards cleared to zero
    byte* mask;     // nonzero where the pattern byte must match
    char *libname;  // optional module name filter from maps
    void *cache;    // private map snapshot reused by every result
    int done;       // scan reached the end of the maps
    int error;      // a map or allocation failure stopped the scan
} sigscan_handle;

#define GPWN_SIGSCAN_XMEM       1       // require executable maps
#define GPWN_SIGSCAN_WMEM       1 << 1  // require writable maps
#define GPWN_SIGSCAN_FORCEMODE  1 << 3  // try mprotect when perms are missing

GPWNAPI sigscan_handle *sigscan_setup(const char *signature_str,
    const char *libname, int flags);
GPWNAPI sigscan_handle *sigscan_setup_raw(byte *sigbyte, byte *mask,
    size_t sig_size, const char *libname, int flags);
GPWNAPI void sigscan_cleanup(sigscan_handle *handle);
// Return the next match or a sentinel when the scan is finished.
GPWNAPI void *get_sigscan_result(sigscan_handle *handle);
/* 1 active, 0 done, -1 error */
GPWNAPI int sigscan_status(sigscan_handle *handle);

/* memmem in buffer. after = resume past prior hit, or null */
GPWNAPI void *bytes_find(const void *hay, size_t hay_len,
    const void *needle, size_t needle_len, void *after);

#ifdef __cplusplus
}
#endif
