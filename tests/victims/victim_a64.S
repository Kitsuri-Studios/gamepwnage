#if defined(__aarch64__)
	.text
	.align 2
	.global victim_ldr_lit
	.type victim_ldr_lit, %function
victim_ldr_lit:
	ldr	w1, victim_ldr_lit_pool
	add	w0, w0, w1
	ret
	.nop
	.nop
	.nop
	.nop
	.align 2
	.global victim_ldr_lit_pool
	.type victim_ldr_lit_pool, %object
victim_ldr_lit_pool:
	.word	7
	.size victim_ldr_lit_pool, 4
	.size victim_ldr_lit, .-victim_ldr_lit
#endif
