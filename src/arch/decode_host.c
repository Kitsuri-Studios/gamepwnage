/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#include "platform.h"
#include "arch/decode.h"

GPWNAPI gpwn_isa isa_host(void) {
#if defined(__aarch64__)
    return GPWN_ISA_AARCH64;
#elif defined(__arm__)
#ifdef __thumb__
    return GPWN_ISA_THUMB;
#else
    return GPWN_ISA_ARM;
#endif
#elif defined(__x86_64__) || defined(__amd64__)
    return GPWN_ISA_X64;
#elif defined(__i386__) || defined(__i686__) || defined(__x86__)
    return GPWN_ISA_X86;
#else
    return GPWN_ISA_HOST;
#endif
}
