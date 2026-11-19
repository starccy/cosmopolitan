#include "libc/calls/rawsyscall.internal.h"
#include "libc/errno.h"

long __raw_syscall_linux(long nr, long a, long b, long c, long d,
                                       long e, long f) {
  long rc;
#ifdef __x86_64__
  register long r10 asm("r10") = d;
  register long r8 asm("r8") = e;
  register long r9 asm("r9") = f;
  asm volatile("syscall"
               : "=a"(rc)
               : "0"(nr), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
               : "rcx", "r11", "memory");
#elif defined(__aarch64__)
  register long x8 asm("x8") = nr;
  register long x0 asm("x0") = a;
  register long x1 asm("x1") = b;
  register long x2 asm("x2") = c;
  register long x3 asm("x3") = d;
  register long x4 asm("x4") = e;
  register long x5 asm("x5") = f;
  asm volatile("svc\t0"
               : "+r"(x0)
               : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
               : "memory");
  rc = x0;
#else
#error "unsupported architecture"
#endif
  if (rc < 0 && rc > -4096) {
    errno = -rc;
    return -1;
  }
  return rc;
}
