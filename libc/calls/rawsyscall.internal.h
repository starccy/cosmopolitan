#ifndef COSMOPOLITAN_LIBC_CALLS_RAWSYSCALL_INTERNAL_H_
#define COSMOPOLITAN_LIBC_CALLS_RAWSYSCALL_INTERNAL_H_
COSMOPOLITAN_C_START_

// a linux system call by number, the kernel's -errno turned into
// errno and -1 like syscall() does
long __raw_syscall_linux(long, long, long, long, long, long, long);

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_CALLS_RAWSYSCALL_INTERNAL_H_ */
