#include "victim_nasty.hpp"

extern "C" {
#if defined(__aarch64__)
int a64_cbz(int);
int a64_adrp(int);
int a64_simd_lit(int);
int a64_ldrsw(int);
#endif
#if defined(__arm__)
int thumb_cbz(int);
int thumb_adrw(int);
int thumb_ldrw(int);
#endif
}

namespace gpwn_hard {

#if defined(__aarch64__)
fn_i2i get_a64_cbz_ptr() { return &a64_cbz; }
fn_i2i get_a64_adrp_ptr() { return &a64_adrp; }
fn_i2i get_a64_simd_lit_ptr() { return &a64_simd_lit; }
fn_i2i get_a64_ldrsw_ptr() { return &a64_ldrsw; }
#endif

#if defined(__arm__)
fn_i2i get_thumb_cbz_ptr() { return &thumb_cbz; }
fn_i2i get_thumb_adrw_ptr() { return &thumb_adrw; }
fn_i2i get_thumb_ldrw_ptr() { return &thumb_ldrw; }
#endif

} // namespace gpwn_hard
