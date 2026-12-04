#if defined(__arm__)
	.syntax unified
	.thumb
	.text
	.align 2

	.global gpwn_thumb_cbz
	.thumb_func
	.type gpwn_thumb_cbz, %function
gpwn_thumb_cbz:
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
	.size gpwn_thumb_cbz, .-gpwn_thumb_cbz

	.global gpwn_thumb_adrw
	.thumb_func
	.type gpwn_thumb_adrw, %function
gpwn_thumb_adrw:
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
	.size gpwn_thumb_adrw, .-gpwn_thumb_adrw

	.global gpwn_thumb_ldrw
	.thumb_func
	.type gpwn_thumb_ldrw, %function
gpwn_thumb_ldrw:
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
	.size gpwn_thumb_ldrw, .-gpwn_thumb_ldrw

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
