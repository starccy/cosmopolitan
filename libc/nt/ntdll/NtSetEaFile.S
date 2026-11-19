#include "libc/nt/ntdllimport.h"
.ntimp	NtSetEaFile,NtSetEaFile

	.text.windows
	.ftrace1
NtSetEaFile:
	.ftrace2
#ifdef __x86_64__
	push	%rbp
	mov	%rsp,%rbp
	mov	__imp_NtSetEaFile(%rip),%rax
	jmp	__sysv2nt
#elif defined(__aarch64__)
	mov	x0,#0
	ret
#endif
	.endfn	NtSetEaFile,globl
	.previous
