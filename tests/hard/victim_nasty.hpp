#pragma once

#include <cstdint>

namespace gpwn_hard {

using fn_i2i = int (*)(int);
using fn_f2f = float (*)(float);
using fn_d2d = double (*)(double);

fn_i2i get_switchy_ptr();
fn_i2i get_bitops_ptr();
fn_f2f get_floaty_ptr();
fn_d2d get_doubly_ptr();
fn_i2i get_many_args_gate_ptr();

#if defined(__aarch64__)
fn_i2i get_a64_cbz_ptr();
fn_i2i get_a64_adrp_ptr();
fn_i2i get_a64_simd_lit_ptr();
fn_i2i get_a64_ldrsw_ptr();
#endif

#if defined(__arm__)
fn_i2i get_thumb_cbz_ptr();
fn_i2i get_thumb_adrw_ptr();
fn_i2i get_thumb_ldrw_ptr();
#endif

} // namespace gpwn_hard
