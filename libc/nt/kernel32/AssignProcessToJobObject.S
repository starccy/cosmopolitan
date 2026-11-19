#include "libc/nt/codegen.h"
.imp	kernel32,__imp_AssignProcessToJobObject,AssignProcessToJobObject

	.text.windows
	.ftrace1
AssignProcessToJobObject:
	.ftrace2
#ifdef __x86_64__
	push	%rbp
	mov	%rsp,%rbp
	mov	__imp_AssignProcessToJobObject(%rip),%rax
	jmp	__sysv2nt
#elif defined(__aarch64__)
	mov	x0,#0
	ret
#endif
	.endfn	AssignProcessToJobObject,globl
	.previous
