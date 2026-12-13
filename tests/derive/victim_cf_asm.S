/* fixed bytes the compiler would rewrite. not a real call target. */

#if defined(__x86_64__) || defined(__amd64__)

	.section .text
	.globl raid_stub
	.type raid_stub, @function
raid_stub:
	jmp raid_core
	.size raid_stub, .-raid_stub

	.globl raid_mark
	.type raid_mark, @function
	.align 16
raid_mark:
	push %rax
	pop %rax
	.byte 0x47, 0x50, 0x57, 0x4E, 0x43, 0x46, 0x50, 0x41
	.byte 0xDE, 0xAD, 0xC0, 0xDE, 0x42, 0x59, 0x54, 0x45
	ret
	.size raid_mark, .-raid_mark

	.globl raid_imm
	.type raid_imm, @function
	.align 4
raid_imm:
	.long 0x9E3779B9
	ret
	.size raid_imm, .-raid_imm

#elif defined(__i386__)

	.section .text
	.globl raid_stub
	.type raid_stub, @function
raid_stub:
	jmp raid_core
	.size raid_stub, .-raid_stub

	.globl raid_mark
	.type raid_mark, @function
	.align 16
raid_mark:
	push %eax
	pop %eax
	.byte 0x47, 0x50, 0x57, 0x4E, 0x43, 0x46, 0x50, 0x41
	.byte 0xDE, 0xAD, 0xC0, 0xDE, 0x42, 0x59, 0x54, 0x45
	ret
	.size raid_mark, .-raid_mark

	.globl raid_imm
	.type raid_imm, @function
	.align 4
raid_imm:
	.long 0x9E3779B9
	ret
	.size raid_imm, .-raid_imm

#elif defined(__aarch64__)

	.section .text
	.globl raid_stub
	.type raid_stub, %function
raid_stub:
	b raid_core
	.size raid_stub, .-raid_stub

	.globl raid_mark
	.type raid_mark, %function
	.align 4
raid_mark:
	/* 50 58 matches the x86 push/pop prefix so the byte scan anchor is the same */
	.byte 0x50, 0x58
	.byte 0x47, 0x50, 0x57, 0x4E, 0x43, 0x46, 0x50, 0x41
	.byte 0xDE, 0xAD, 0xC0, 0xDE, 0x42, 0x59, 0x54, 0x45
	ret
	.size raid_mark, .-raid_mark

	.globl raid_imm
	.type raid_imm, %function
	.align 4
raid_imm:
	.long 0x9E3779B9
	ret
	.size raid_imm, .-raid_imm

#elif defined(__arm__)

	.syntax unified
	.thumb
	.section .text
	.globl raid_stub
	.type raid_stub, %function
	.thumb_func
raid_stub:
	b raid_core
	.size raid_stub, .-raid_stub

	.globl raid_mark
	.type raid_mark, %function
	.thumb_func
	.align 2
raid_mark:
	.byte 0x50, 0x58
	.byte 0x47, 0x50, 0x57, 0x4E, 0x43, 0x46, 0x50, 0x41
	.byte 0xDE, 0xAD, 0xC0, 0xDE, 0x42, 0x59, 0x54, 0x45
	bx lr
	.size raid_mark, .-raid_mark

	.globl raid_imm
	.type raid_imm, %function
	.thumb_func
	.align 2
raid_imm:
	.long 0x9E3779B9
	bx lr
	.size raid_imm, .-raid_imm

#else
#error "victim_cf_asm: unsupported arch"
#endif

#if defined(__linux__)
	.section .note.GNU-stack,"",%progbits
#endif
