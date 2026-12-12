/*
 gamepwnage -- Cross Platform Game Hacking API(s)
 Copyright (c) 2020-2024 bitware and onwards Kitsuri Studios. All rights reserved.

 "gamepwnage" is released under the New BSD license (see LICENSE.txt).
 Go to the project home page for more info:
 https://github.com/Kitsuri-Studios/gamepwnage
*/

#pragma once

#include "arch/decode.h"

#ifdef __cplusplus
extern "C" {
#endif

GPWNAPI int a64_is_adr(uint32_t i);
GPWNAPI int a64_is_adrp(uint32_t i);
GPWNAPI int a64_is_b(uint32_t i);
GPWNAPI int a64_is_bl(uint32_t i);
GPWNAPI int a64_is_br(uint32_t i); /* br xn */
GPWNAPI int a64_is_b_cond(uint32_t i);
GPWNAPI int a64_is_cbz(uint32_t i); /* cbz/cbnz */
GPWNAPI int a64_is_tbz(uint32_t i); /* tbz/tbnz */
GPWNAPI int a64_is_ldr_lit(uint32_t i);
GPWNAPI int a64_is_add_imm(uint32_t i); /* add x,#imm12 */
GPWNAPI int a64_is_ldr_uoff64(uint32_t i); /* ldr x,[xn,#imm] */
GPWNAPI int a64_is_ldr_uoff32(uint32_t i); /* ldr w,[xn,#imm] */

GPWNAPI unsigned a64_rd(uint32_t i);
GPWNAPI unsigned a64_rn(uint32_t i);
GPWNAPI unsigned a64_rt(uint32_t i);

GPWNAPI uintptr_t a64_adr_target(uint32_t i, uintptr_t pc);
GPWNAPI uintptr_t a64_adrp_page(uint32_t i, uintptr_t pc);
GPWNAPI uintptr_t a64_b_bl_target(uint32_t i, uintptr_t pc);
GPWNAPI uintptr_t a64_b_cond_target(uint32_t i, uintptr_t pc);
GPWNAPI uintptr_t a64_cbz_target(uint32_t i, uintptr_t pc);
GPWNAPI uintptr_t a64_tbz_target(uint32_t i, uintptr_t pc);
GPWNAPI uintptr_t a64_ldr_lit_target(uint32_t i, uintptr_t pc);

GPWNAPI unsigned a64_add_imm12(uint32_t i);
GPWNAPI unsigned a64_ldr_uoff_imm12(uint32_t i);

#ifdef __cplusplus
}
#endif
