/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#include "platform.h"
#include "arch/x86_prologue.h"

GPWNAPI size_t x86_prol_len(gpwn_x86_prol k, int is_64) {
    (void)is_64;
    switch (k) {
    case GPWN_X86_PROL_ENDBR64:
    case GPWN_X86_PROL_ENDBR32:
        return 4;
    case GPWN_X86_PROL_CLASSIC:
        return is_64 ? 4 : 3; /* 55 48 89 e5 / 55 89 e5 */
    case GPWN_X86_PROL_PUSH_RBP:
        return 1;
    case GPWN_X86_PROL_SUB_RSP:
        return 4; /* 48 83 ec xx */
    default:
        return 0;
    }
}

GPWNAPI gpwn_x86_prol x86_prol_kind(const uint8_t *p, size_t avail, int is_64) {
    if (!p || !avail)
        return GPWN_X86_PROL_NONE;
    if (avail >= 4 && p[0] == 0xf3 && p[1] == 0x0f && p[2] == 0x1e) {
        if (p[3] == 0xfa)
            return GPWN_X86_PROL_ENDBR64;
        if (p[3] == 0xfb)
            return GPWN_X86_PROL_ENDBR32;
    }
    if (p[0] == 0x55) {
        if (is_64 && avail >= 4 && p[1] == 0x48 && p[2] == 0x89 && p[3] == 0xe5)
            return GPWN_X86_PROL_CLASSIC;
        if (!is_64 && avail >= 3 && p[1] == 0x89 && p[2] == 0xe5)
            return GPWN_X86_PROL_CLASSIC;
        return GPWN_X86_PROL_PUSH_RBP;
    }
    if (is_64 && avail >= 4 && p[0] == 0x48 && p[1] == 0x83 && p[2] == 0xec)
        return GPWN_X86_PROL_SUB_RSP;
    if (is_64 && avail >= 4 && p[0] == 0x48 && p[1] == 0x81 && p[2] == 0xec)
        return GPWN_X86_PROL_SUB_RSP;
    return GPWN_X86_PROL_NONE;
}
