/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#pragma once

#include "decode.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    size_t len;
    uint8_t opcode;
    int is_64;
    int has_rel32;
    int32_t rel32;
    int is_rip_rel;
    int32_t rip_disp;
    int is_call;
    int is_jmp;
    int is_jcc;
    int is_indirect; /* ff/2 /4 */
} gpwn_x86_insn;

GPWNAPI int x86_decode(const uint8_t *p, size_t max_len, int is_64,
    gpwn_x86_insn *out);

GPWNAPI uintptr_t x86_rel_target(uintptr_t pc, size_t insn_len, int32_t rel);
GPWNAPI uintptr_t x86_rip_target(uintptr_t pc, size_t insn_len, int32_t disp);

GPWNAPI int x86_imm_load(const uint8_t *p, size_t max_len, int is_64,
    gpwn_imm_load *out);
GPWNAPI size_t x86_enc_mov_imm(uint8_t *out, size_t max, int is_64,
    unsigned rd, uint64_t imm);

#ifdef __cplusplus
}
#endif
