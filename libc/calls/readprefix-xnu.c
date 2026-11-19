#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/struct/iovec.h"
#include "libc/calls/struct/iovec.internal.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/kprintf.h"
#include "libc/mem/alloca.h"
#include "libc/runtime/runtime.h"
#include "libc/runtime/stack.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/s.h"
#include "libc/sysv/errfuns.h"

// the bytes of a buffer before its first page that can't be read
static size_t GoodPrefix(const char *buf, size_t len) {
  size_t page = __pagesize;
  const char *end = buf + len;
  for (const char *p = buf; p < end; p = (const char *)(((uintptr_t)p + page) & -page))
    if (kisdangerous(p))
      return p - buf;
  return len;
}

// xnu refuses a read into a buffer that goes bad part way through,
// where linux reads up to the bad page and answers with that much. a
// regular file's bytes stay put, so its read is made again for the
// part of the buffer that's good; a pipe or socket may already have
// lost the bytes the refused read took, so that stays EFAULT. called
// after EFAULT; `off` is -1 for a plain read
ssize_t __xnu_read_prefix(int fd, const struct iovec *iov, int iovlen,
                          int64_t off) {
  struct stat st;
  if (!IsXnu() || iovlen < 1 || iovlen > 1024)
    return efault();
  if (fstat(fd, &st) == -1 || !S_ISREG(st.st_mode))
    return efault();
  int n = 0;
  size_t nbytes = iovlen * sizeof(struct iovec);
#pragma GCC push_options
#pragma GCC diagnostic ignored "-Walloca-larger-than="
  struct iovec *cut = alloca(nbytes);
#pragma GCC pop_options
  CheckLargeStackAllocation(cut, nbytes);
  bool bad = false;
  for (int i = 0; i < iovlen && !bad; ++i) {
    size_t good = GoodPrefix(iov[i].iov_base, iov[i].iov_len);
    if (good < iov[i].iov_len)
      bad = true;
    if (good) {
      cut[n].iov_base = iov[i].iov_base;
      cut[n].iov_len = good;
      ++n;
    }
  }
  if (!bad || !n)
    return efault();
  if (off < 0)
    return n == 1 ? sys_read(fd, cut[0].iov_base, cut[0].iov_len)
                  : sys_readv(fd, cut, n);
  return n == 1 ? sys_pread(fd, cut[0].iov_base, cut[0].iov_len, off, off)
                : sys_preadv(fd, cut, n, off, off);
}
