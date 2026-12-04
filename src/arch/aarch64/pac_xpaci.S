	.arch armv8-a
	.text
	.align 2
	.global gpwn_xpaci
	.type gpwn_xpaci, %function
gpwn_xpaci:
	/* xpaci x0 .inst so no +pauth march needed */
	.inst 0xdac1401f
	ret
	.size gpwn_xpaci, .-gpwn_xpaci
