#include "libc/nt/codegen.h"
.imp	kernel32,__imp_SetInformationJobObject,SetInformationJobObject

	.text.windows
	.ftrace1
SetInformationJobObject:
	.ftrace2
#ifdef __x86_64__
	push	%rbp
	mov	%rsp,%rbp
	mov	__imp_SetInformationJobObject(%rip),%rax
	jmp	__sysv2nt
#elif defined(__aarch64__)
	mov	x0,#0
	ret
#endif
	.endfn	SetInformationJobObject,globl
	.previous
