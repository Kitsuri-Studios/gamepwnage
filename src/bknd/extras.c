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
#include <errno.h>
#include <limits.h>

#include <sys/mman.h>
#include <libgen.h>

#include "extras.h"

GPWNAPI int GetExePath(char *directory, size_t dir_cap,
    char *exename, size_t exe_cap)
{
    if ((directory && dir_cap < 2) || (exename && exe_cap < 1))
        return 0;
    if (!directory && !exename)
        return 0;

    // Resolve the absolute path of the running executable.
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

    // dirname and basename both may mutate their buffers so keep copies.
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

GPWNAPI int GetPROTfromStr(char *permission_str)
{
    // Turn a simple rwx style string into PROT flags.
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
