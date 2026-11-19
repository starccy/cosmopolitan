#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/sysv/errfuns.h"

int __errno_xnu2linux(int);

// xnu's getdirentries64, which the syscall table doesn't carry: the
// records have 64-bit inode numbers and the seek offset of each entry
ssize_t __xnu_getdirentries64(int fd, void *buf, size_t len, int64_t *basep) {
#if defined(__aarch64__)
  if (!IsXnu())
    return enosys();
  register long x0 asm("x0") = fd;
  register long x1 asm("x1") = (long)buf;
  register long x2 asm("x2") = (long)len;
  register long x3 asm("x3") = (long)basep;
  register long x16 asm("x16") = 344;
  long err;
  asm volatile("svc\t0x80\n\tcset\t%1, cs"
               : "+r"(x0), "=r"(err)
               : "r"(x1), "r"(x2), "r"(x3), "r"(x16)
               : "memory", "cc");
  if (err) {
    errno = __errno_xnu2linux(x0);
    return -1;
  }
  return x0;
#else
  return enosys();
#endif
}
