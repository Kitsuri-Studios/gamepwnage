#include "victim_nasty.hpp"

extern "C" {
#if defined(__aarch64__)
int gpwn_a64_cbz(int);
int gpwn_a64_adrp(int);
int gpwn_a64_simd_lit(int);
int gpwn_a64_ldrsw(int);
#endif
#if defined(__arm__)
int gpwn_thumb_cbz(int);
int gpwn_thumb_adrw(int);
int gpwn_thumb_ldrw(int);
#endif
}

namespace gpwn_hard {

#if defined(__aarch64__)
fn_i2i get_a64_cbz_ptr() { return &gpwn_a64_cbz; }
fn_i2i get_a64_adrp_ptr() { return &gpwn_a64_adrp; }
fn_i2i get_a64_simd_lit_ptr() { return &gpwn_a64_simd_lit; }
fn_i2i get_a64_ldrsw_ptr() { return &gpwn_a64_ldrsw; }
#endif

#if defined(__arm__)
fn_i2i get_thumb_cbz_ptr() { return &gpwn_thumb_cbz; }
fn_i2i get_thumb_adrw_ptr() { return &gpwn_thumb_adrw; }
fn_i2i get_thumb_ldrw_ptr() { return &gpwn_thumb_ldrw; }
#endif

} // namespace gpwn_hard
