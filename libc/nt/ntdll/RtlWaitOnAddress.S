#include "libc/nt/ntdllimport.h"
.ntimp	RtlWaitOnAddress,RtlWaitOnAddress

	.text.windows
	.ftrace1
RtlWaitOnAddress:
	.ftrace2
#ifdef __x86_64__
	push	%rbp
	mov	%rsp,%rbp
	mov	__imp_RtlWaitOnAddress(%rip),%rax
	jmp	__sysv2nt
#elif defined(__aarch64__)
	mov	x0,#0
	ret
#endif
	.endfn	RtlWaitOnAddress,globl
	.previous
