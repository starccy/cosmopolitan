/*-*- mode:unix-assembly; indent-tabs-mode:t; tab-width:8; coding:utf-8     -*-│
│ vi: set noet ft=asm ts=8 sw=8 fenc=utf-8                                 :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2020 Justine Alexandra Roberts Tunney                              │
│                                                                              │
│ Permission to use, copy, modify, and/or distribute this software for         │
│ any purpose with or without fee is hereby granted, provided that the         │
│ above copyright notice and this permission notice appear in all copies.      │
│                                                                              │
│ THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL                │
│ WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED                │
│ WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE             │
│ AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL         │
│ DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR        │
│ PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER               │
│ TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR             │
│ PERFORMANCE OF THIS SOFTWARE.                                                │
╚─────────────────────────────────────────────────────────────────────────────*/
#include "libc/sysv/consts/nrlinux.h"
#include "libc/macros.h"
.privileged

//	Linux Signal Trampoline (HOLY CODE)
#ifdef __x86_64__
//	the fde covers the byte before __restore_rt, which is what unwinders
//	look up for a return address, and reads the registers out of the
//	ucontext_t the kernel put at %rsp
	.cfi_startproc simple
	.cfi_signal_frame
	.cfi_escape 0x0f,4,0x77,0xa0,0x01,0x06	// cfa = uc_mcontext.rsp
	.cfi_escape 0x10,8,2,0x77,0x28	// r8 at %rsp+40
	.cfi_escape 0x10,9,2,0x77,0x30	// r9 at %rsp+48
	.cfi_escape 0x10,10,2,0x77,0x38	// r10 at %rsp+56
	.cfi_escape 0x10,11,3,0x77,0xc0,0x00	// r11 at %rsp+64
	.cfi_escape 0x10,12,3,0x77,0xc8,0x00	// r12 at %rsp+72
	.cfi_escape 0x10,13,3,0x77,0xd0,0x00	// r13 at %rsp+80
	.cfi_escape 0x10,14,3,0x77,0xd8,0x00	// r14 at %rsp+88
	.cfi_escape 0x10,15,3,0x77,0xe0,0x00	// r15 at %rsp+96
	.cfi_escape 0x10,5,3,0x77,0xe8,0x00	// rdi at %rsp+104
	.cfi_escape 0x10,4,3,0x77,0xf0,0x00	// rsi at %rsp+112
	.cfi_escape 0x10,6,3,0x77,0xf8,0x00	// rbp at %rsp+120
	.cfi_escape 0x10,3,3,0x77,0x80,0x01	// rbx at %rsp+128
	.cfi_escape 0x10,1,3,0x77,0x88,0x01	// rdx at %rsp+136
	.cfi_escape 0x10,0,3,0x77,0x90,0x01	// rax at %rsp+144
	.cfi_escape 0x10,2,3,0x77,0x98,0x01	// rcx at %rsp+152
	.cfi_escape 0x10,16,3,0x77,0xa8,0x01	// rip at %rsp+168
#elif defined(__aarch64__)
//	the same for the rt_sigframe at sp, siginfo_t then ucontext_t
	.cfi_startproc simple
	.cfi_signal_frame
	.cfi_return_column 32
	.cfi_escape 0x0f,4,0x8f,0xb0,0x04,0x06	// cfa = uc_mcontext.sp
	.cfi_escape 0x10,0,3,0x8f,0xb8,0x02	// x0 at sp+312
	.cfi_escape 0x10,1,3,0x8f,0xc0,0x02	// x1 at sp+320
	.cfi_escape 0x10,2,3,0x8f,0xc8,0x02	// x2 at sp+328
	.cfi_escape 0x10,3,3,0x8f,0xd0,0x02	// x3 at sp+336
	.cfi_escape 0x10,4,3,0x8f,0xd8,0x02	// x4 at sp+344
	.cfi_escape 0x10,5,3,0x8f,0xe0,0x02	// x5 at sp+352
	.cfi_escape 0x10,6,3,0x8f,0xe8,0x02	// x6 at sp+360
	.cfi_escape 0x10,7,3,0x8f,0xf0,0x02	// x7 at sp+368
	.cfi_escape 0x10,8,3,0x8f,0xf8,0x02	// x8 at sp+376
	.cfi_escape 0x10,9,3,0x8f,0x80,0x03	// x9 at sp+384
	.cfi_escape 0x10,10,3,0x8f,0x88,0x03	// x10 at sp+392
	.cfi_escape 0x10,11,3,0x8f,0x90,0x03	// x11 at sp+400
	.cfi_escape 0x10,12,3,0x8f,0x98,0x03	// x12 at sp+408
	.cfi_escape 0x10,13,3,0x8f,0xa0,0x03	// x13 at sp+416
	.cfi_escape 0x10,14,3,0x8f,0xa8,0x03	// x14 at sp+424
	.cfi_escape 0x10,15,3,0x8f,0xb0,0x03	// x15 at sp+432
	.cfi_escape 0x10,16,3,0x8f,0xb8,0x03	// x16 at sp+440
	.cfi_escape 0x10,17,3,0x8f,0xc0,0x03	// x17 at sp+448
	.cfi_escape 0x10,18,3,0x8f,0xc8,0x03	// x18 at sp+456
	.cfi_escape 0x10,19,3,0x8f,0xd0,0x03	// x19 at sp+464
	.cfi_escape 0x10,20,3,0x8f,0xd8,0x03	// x20 at sp+472
	.cfi_escape 0x10,21,3,0x8f,0xe0,0x03	// x21 at sp+480
	.cfi_escape 0x10,22,3,0x8f,0xe8,0x03	// x22 at sp+488
	.cfi_escape 0x10,23,3,0x8f,0xf0,0x03	// x23 at sp+496
	.cfi_escape 0x10,24,3,0x8f,0xf8,0x03	// x24 at sp+504
	.cfi_escape 0x10,25,3,0x8f,0x80,0x04	// x25 at sp+512
	.cfi_escape 0x10,26,3,0x8f,0x88,0x04	// x26 at sp+520
	.cfi_escape 0x10,27,3,0x8f,0x90,0x04	// x27 at sp+528
	.cfi_escape 0x10,28,3,0x8f,0x98,0x04	// x28 at sp+536
	.cfi_escape 0x10,29,3,0x8f,0xa0,0x04	// x29 at sp+544
	.cfi_escape 0x10,30,3,0x8f,0xa8,0x04	// x30 at sp+552
	.cfi_escape 0x10,32,3,0x8f,0xb8,0x04	// pc at sp+568
#endif
__restore_bt:
	nop
	.endfn	__restore_bt,globl,hidden
	nop	// gap so that __get_symbol(st, addr - 1) fails
	.balign	16
__restore_rt:					// @see gdb/amd64-linux-tdep.c
#ifdef __x86_64__
	mov	$__NR_linux_sigreturn,%rax	// [sic]
	syscall
	.cfi_endproc
#elif defined(__aarch64__)
	mov	x8,#139				// __NR_rt_sigreturn
	svc	#0
	.cfi_endproc
#elif defined(__powerpc64__)
	li	0,172				// __NR_rt_sigreturn
	sc
#endif /* __x86_64__ */
	.balign	16
	.endfn	__restore_rt,globl,hidden
