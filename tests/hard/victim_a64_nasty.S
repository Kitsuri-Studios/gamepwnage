#if defined(__aarch64__)
	.text
	.align 2

	/* pad to >=20B so legacy steal wont eat next symbol */

	.global gpwn_a64_cbz
	.type gpwn_a64_cbz, %function
gpwn_a64_cbz:
	cbz	w0, 1f
	add	w0, w0, #3
	ret
1:
	mov	w0, #42
	ret
	nop
	nop
	.size gpwn_a64_cbz, .-gpwn_a64_cbz

	.global gpwn_a64_adrp
	.type gpwn_a64_adrp, %function
gpwn_a64_adrp:
	adrp	x1, gpwn_a64_adrp_pool
	add	x1, x1, :lo12:gpwn_a64_adrp_pool
	ldr	w1, [x1]
	add	w0, w0, w1
	ret
	nop
	.size gpwn_a64_adrp, .-gpwn_a64_adrp

	.global gpwn_a64_simd_lit
	.type gpwn_a64_simd_lit, %function
gpwn_a64_simd_lit:
	ldr	s0, gpwn_a64_simd_pool
	fmov	w1, s0
	add	w0, w0, w1
	ret
	nop
	nop
	.size gpwn_a64_simd_lit, .-gpwn_a64_simd_lit

	.global gpwn_a64_ldrsw
	.type gpwn_a64_ldrsw, %function
gpwn_a64_ldrsw:
	ldrsw	x1, gpwn_a64_ldrsw_pool
	add	w0, w0, w1
	ret
	nop
	nop
	nop
	.size gpwn_a64_ldrsw, .-gpwn_a64_ldrsw

	.data
	.align 2
	.global gpwn_a64_adrp_pool
gpwn_a64_adrp_pool:
	.word	9

	.align 2
	.global gpwn_a64_simd_pool
gpwn_a64_simd_pool:
	.word	0x41000000	/* 8.0f */

	.align 2
	.global gpwn_a64_ldrsw_pool
gpwn_a64_ldrsw_pool:
	.word	-4
#endif
	.section .note.GNU-stack,"",@progbits
