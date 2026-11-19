#include "libc/nt/ntdllimport.h"
.ntimp	RtlDosPathNameToNtPathName_U_WithStatus,RtlDosPathNameToNtPathName_U_WithStatus

	.text.windows
	.ftrace1
RtlDosPathNameToNtPathName_U_WithStatus:
	.ftrace2
#ifdef __x86_64__
	push	%rbp
	mov	%rsp,%rbp
	mov	__imp_RtlDosPathNameToNtPathName_U_WithStatus(%rip),%rax
	jmp	__sysv2nt
#elif defined(__aarch64__)
	mov	x0,#0
	ret
#endif
	.endfn	RtlDosPathNameToNtPathName_U_WithStatus,globl
	.previous
