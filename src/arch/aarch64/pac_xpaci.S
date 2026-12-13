	.arch armv8-a
	.text
	.align 2
	.global xpaci
	.type xpaci, %function
xpaci:
	/* xpaci x0 .inst so no +pauth march needed */
	.inst 0xdac1401f
	ret
	.size xpaci, .-xpaci
