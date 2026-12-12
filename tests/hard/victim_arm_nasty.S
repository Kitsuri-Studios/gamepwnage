#if defined(__arm__)
	.syntax unified
	.thumb
	.text
	.align 2

	.global thumb_cbz
	.thumb_func
	.type thumb_cbz, %function
thumb_cbz:
	cbz	r0, 1f
	adds	r0, #3
	bx	lr
1:
	movs	r0, #42
	bx	lr
	nop
	nop
	nop
	nop
	.size thumb_cbz, .-thumb_cbz

	.global thumb_adrw
	.thumb_func
	.type thumb_adrw, %function
thumb_adrw:
	ldr	r1, =gpwn_thumb_adrw_pool
	ldr	r1, [r1]
	adds	r0, r0, r1
	bx	lr
	/* pad past 8B steal before any litpool */
	nop
	nop
	nop
	nop
	nop
	nop
	nop
	nop
	.ltorg
	.size thumb_adrw, .-thumb_adrw

	.global thumb_ldrw
	.thumb_func
	.type thumb_ldrw, %function
thumb_ldrw:
	ldr	r1, =gpwn_thumb_ldrw_pool
	ldr	r1, [r1]
	adds	r0, r0, r1
	bx	lr
	nop
	nop
	nop
	nop
	nop
	nop
	nop
	nop
	.ltorg
	.size thumb_ldrw, .-thumb_ldrw

	.section .note.GNU-stack,"",%progbits

	.data
	.align 2
	.global gpwn_thumb_adrw_pool
gpwn_thumb_adrw_pool:
	.word	9

	.align 2
	.global gpwn_thumb_ldrw_pool
gpwn_thumb_ldrw_pool:
	.word	11
#endif
