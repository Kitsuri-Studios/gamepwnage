#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int victim_add(int a, int b);
int victim_mul(int a, int b);

typedef struct {
	uint64_t a, b, c, d;
} victim_big_t;

victim_big_t victim_big(uint64_t seed);
int victim_pc_rel(int x);

#if defined(__aarch64__)
int victim_ldr_lit(int x);
extern unsigned int victim_ldr_lit_pool;
#endif

extern volatile int victim_hits;

#ifdef __cplusplus
}
#endif
