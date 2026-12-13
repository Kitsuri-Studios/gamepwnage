/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#include "platform.h"
#include "arch/decode.h"
#include "arch/aarch64_decode.h"
#include "arch/arm_decode.h"
#include "arch/x86_decode.h"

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

GPWNAPI int insn_imm_load(const void *code, size_t max, gpwn_isa isa,
    gpwn_imm_load *out) {
    uintptr_t pc = (uintptr_t)code;

    if (!code || !out || !max)
        return 0;
    if (isa == GPWN_ISA_HOST)
        isa = isa_host();

    switch (isa) {
    case GPWN_ISA_AARCH64: {
        uint32_t i;
        if (max < 4)
            return 0;
        i = *(const uint32_t *)code;
        return a64_imm_load(i, pc, out);
    }
    case GPWN_ISA_ARM: {
        uint32_t i;
        if (max < 4)
            return 0;
        i = *(const uint32_t *)code;
        return a32_imm_load(i, pc, out);
    }
    case GPWN_ISA_THUMB:
        return thumb_imm_load((const uint16_t *)code, max, pc, out);
    case GPWN_ISA_X86:
        return x86_imm_load((const uint8_t *)code, max, 0, out);
    case GPWN_ISA_X64:
        return x86_imm_load((const uint8_t *)code, max, 1, out);
    default:
        return 0;
    }
}

GPWNAPI size_t enc_mov_imm(void *out, size_t max, gpwn_isa isa,
    unsigned rd, uint64_t imm) {
    if (!out || !max)
        return 0;
    if (isa == GPWN_ISA_HOST)
        isa = isa_host();

    switch (isa) {
    case GPWN_ISA_AARCH64: {
        uint32_t word;
        size_t n;
        int is64 = imm > 0xffffffffull;
        if (max < 4)
            return 0;
        /* w-form when value fits: games often materialize small ids that way */
        n = a64_enc_mov_imm(&word, rd, imm, is64);
        if (!n)
            return 0;
        *(uint32_t *)out = word;
        return n;
    }
    case GPWN_ISA_ARM: {
        uint32_t word;
        size_t n;
        if (max < 4)
            return 0;
        n = a32_enc_mov_imm(&word, rd, imm);
        if (!n)
            return 0;
        *(uint32_t *)out = word;
        return n;
    }
    case GPWN_ISA_THUMB:
        return thumb_enc_mov_imm((uint16_t *)out, max / 2, rd, imm);
    case GPWN_ISA_X86:
        return x86_enc_mov_imm((uint8_t *)out, max, 0, rd, imm);
    case GPWN_ISA_X64:
        return x86_enc_mov_imm((uint8_t *)out, max, 1, rd, imm);
    default:
        return 0;
    }
}
