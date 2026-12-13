#include "victim.h"

volatile int victim_hits;

int victim_add(int a, int b)
{
	victim_hits++;
	return a + b;
}

int victim_mul(int a, int b)
{
	victim_hits++;
	return a * b;
}

victim_big_t victim_big(uint64_t seed)
{
	victim_big_t r;

	victim_hits++;
	r.a = seed;
	r.b = seed + 1;
	r.c = seed + 2;
	r.d = seed + 3;
	return r;
}

#if defined(__aarch64__)
__attribute__((naked)) int victim_pc_rel(int x)
{
	__asm__ volatile(
		"adr x1, 1f\n"
		"ldr w1, [x1]\n"
		"add w0, w0, w1\n"
		"ret\n"
		"1:\n"
		".word 7\n"
	);
}
#elif defined(__arm__)
__attribute__((naked)) int victim_pc_rel(int x)
{
	__asm__ volatile(
		"ldr r1, 1f\n"
		"add r0, r0, r1\n"
		"bx lr\n"
		".align 2\n"
		"1:\n"
		".word 7\n"
	);
}
#else
int victim_pc_rel(int x)
{
	victim_hits++;
	return x + 7;
}
#endif
