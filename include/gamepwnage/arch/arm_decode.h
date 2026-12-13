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

GPWNAPI int a32_is_b_bl(uint32_t i);
GPWNAPI int a32_is_bl(uint32_t i);
GPWNAPI int a32_is_blx_imm(uint32_t i);
GPWNAPI int a32_is_ldr_lit(uint32_t i);
GPWNAPI int a32_is_adr(uint32_t i);

GPWNAPI uintptr_t a32_b_bl_target(uint32_t i, uintptr_t pc);
GPWNAPI uintptr_t a32_blx_imm_target(uint32_t i, uintptr_t pc);
GPWNAPI uintptr_t a32_ldr_lit_target(uint32_t i, uintptr_t pc);
GPWNAPI uintptr_t a32_adr_target(uint32_t i, uintptr_t pc);

GPWNAPI int thumb_is32(uint16_t hw1);
GPWNAPI size_t thumb_len(uint16_t hw1);

GPWNAPI int t16_is_adr(uint16_t i);
GPWNAPI int t16_is_ldr_lit(uint16_t i);
GPWNAPI int t16_is_b(uint16_t i);
GPWNAPI int t16_is_b_cond(uint16_t i);
GPWNAPI int t16_is_cbz(uint16_t i);

GPWNAPI uintptr_t t16_adr_target(uint16_t i, uintptr_t pc);
GPWNAPI uintptr_t t16_ldr_lit_target(uint16_t i, uintptr_t pc);
GPWNAPI uintptr_t t16_b_target(uint16_t i, uintptr_t pc);
GPWNAPI uintptr_t t16_b_cond_target(uint16_t i, uintptr_t pc);
GPWNAPI uintptr_t t16_cbz_target(uint16_t i, uintptr_t pc);

GPWNAPI int t32_is_bl(uint16_t hw1, uint16_t hw2);
GPWNAPI int t32_is_b(uint16_t hw1, uint16_t hw2);
GPWNAPI int t32_is_adr(uint16_t hw1, uint16_t hw2);
GPWNAPI int t32_is_ldr_lit(uint16_t hw1, uint16_t hw2);

GPWNAPI uintptr_t t32_bl_target(uint16_t hw1, uint16_t hw2, uintptr_t pc);
GPWNAPI uintptr_t t32_b_target(uint16_t hw1, uint16_t hw2, uintptr_t pc);
GPWNAPI uintptr_t t32_adr_target(uint16_t hw1, uint16_t hw2, uintptr_t pc);
GPWNAPI uintptr_t t32_ldr_lit_target(uint16_t hw1, uint16_t hw2, uintptr_t pc);

GPWNAPI int a32_imm_load(uint32_t i, uintptr_t pc, gpwn_imm_load *out);
GPWNAPI size_t a32_enc_mov_imm(uint32_t *out, unsigned rd, uint64_t imm);

GPWNAPI int thumb_imm_load(const uint16_t *code, size_t max_bytes, uintptr_t pc,
    gpwn_imm_load *out);
GPWNAPI size_t thumb_enc_mov_imm(uint16_t *out, size_t max_hw, unsigned rd,
    uint64_t imm);

#ifdef __cplusplus
}
#endif
