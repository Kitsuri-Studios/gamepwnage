/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* numbered as in the VEX and EVEX map field */
typedef enum {
    X86_MAP_PRIMARY = 0,
    X86_MAP_0F = 1,
    X86_MAP_0F38 = 2,
    X86_MAP_0F3A = 3,
} x86_map;

typedef struct {
    size_t len;
    uint8_t map; // x86_map, or an EVEX map above it
    uint8_t opcode;
    bool is_vex; // VEX or EVEX
    bool is_rip_rel;
    bool has_modrm;
    uint8_t modrm;
    size_t modrm_off;
    size_t disp_off;
    size_t disp_size; // 0 when there is none
    size_t imm_off;
    size_t imm_size; // 0 when there is none
} x86_layout;

/* false when code is cut off by max_len */
bool x86_read_layout(const uint8_t *code, size_t max_len, bool is_64,
    x86_layout *out);

static inline bool x86_is_ret(const x86_layout *insn) {
    return insn->map == X86_MAP_PRIMARY
        && (insn->opcode == 0xc3 || insn->opcode == 0xc2);
}
