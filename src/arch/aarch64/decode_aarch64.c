/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#include "platform.h"
#include "arch/aarch64_decode.h"

GPWNAPI int a64_is_adr(uint32_t i) {
    return (i & 0x9f000000u) == 0x10000000u;
}
GPWNAPI int a64_is_adrp(uint32_t i) {
    return (i & 0x9f000000u) == 0x90000000u;
}
GPWNAPI int a64_is_b(uint32_t i) {
    return (i & 0xfc000000u) == 0x14000000u;
}
GPWNAPI int a64_is_bl(uint32_t i) {
    return (i & 0xfc000000u) == 0x94000000u;
}
GPWNAPI int a64_is_br(uint32_t i) {
    /* br xn */
    return (i & 0xfffffc1fu) == 0xd61f0000u;
}
GPWNAPI int a64_is_b_cond(uint32_t i) {
    return (i & 0xff000010u) == 0x54000000u;
}
GPWNAPI int a64_is_cbz(uint32_t i) {
    return (i & 0x7e000000u) == 0x34000000u;
}
GPWNAPI int a64_is_tbz(uint32_t i) {
    return (i & 0x7e000000u) == 0x36000000u;
}
GPWNAPI int a64_is_ldr_lit(uint32_t i) {
    /* ldr/ldrsw literal */
    return (i & 0x3b000000u) == 0x18000000u;
}
GPWNAPI int a64_is_add_imm(uint32_t i) {
    /* add x,x,#imm12 */
    return (i & 0xffc00000u) == 0x91000000u;
}
GPWNAPI int a64_is_ldr_uoff64(uint32_t i) {
    return (i & 0xffc00000u) == 0xf9400000u;
}
GPWNAPI int a64_is_ldr_uoff32(uint32_t i) {
    return (i & 0xffc00000u) == 0xb9400000u;
}

GPWNAPI unsigned a64_rd(uint32_t i) { return i & 0x1fu; }
GPWNAPI unsigned a64_rn(uint32_t i) { return (i >> 5) & 0x1fu; }
GPWNAPI unsigned a64_rt(uint32_t i) { return i & 0x1fu; }

GPWNAPI uintptr_t a64_adr_target(uint32_t i, uintptr_t pc) {
    int64_t imm = (int64_t)bits32(i, 29, 30)
        | ((int64_t)bits32(i, 5, 23) << 2);
    return pc + (uintptr_t)sx64(imm, 21);
}

GPWNAPI uintptr_t a64_adrp_page(uint32_t i, uintptr_t pc) {
    int64_t imm = (int64_t)bits32(i, 29, 30)
        | ((int64_t)bits32(i, 5, 23) << 2);
    imm = sx64(imm, 21) << 12;
    return (pc & ~0xfffull) + (uintptr_t)imm;
}

GPWNAPI uintptr_t a64_b_bl_target(uint32_t i, uintptr_t pc) {
    int64_t imm = sx64(i & 0x3ffffff, 26) << 2;
    return pc + (uintptr_t)imm;
}

GPWNAPI uintptr_t a64_b_cond_target(uint32_t i, uintptr_t pc) {
    int64_t imm = sx64(bits32(i, 5, 23), 19) << 2;
    return pc + (uintptr_t)imm;
}

GPWNAPI uintptr_t a64_cbz_target(uint32_t i, uintptr_t pc) {
    int64_t imm = sx64(bits32(i, 5, 23), 19) << 2;
    return pc + (uintptr_t)imm;
}

GPWNAPI uintptr_t a64_tbz_target(uint32_t i, uintptr_t pc) {
    int64_t imm = sx64(bits32(i, 5, 18), 14) << 2;
    return pc + (uintptr_t)imm;
}

GPWNAPI uintptr_t a64_ldr_lit_target(uint32_t i, uintptr_t pc) {
    int64_t imm = sx64(bits32(i, 5, 23), 19) << 2;
    return pc + (uintptr_t)imm;
}

GPWNAPI unsigned a64_add_imm12(uint32_t i) {
    return bits32(i, 10, 21);
}

GPWNAPI unsigned a64_ldr_uoff_imm12(uint32_t i) {
    return bits32(i, 10, 21);
}
