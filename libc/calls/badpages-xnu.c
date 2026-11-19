#include "libc/calls/struct/iovec.h"
#include "libc/calls/struct/iovec.internal.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/calls/syscall_support-sysv.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/mem/alloca.h"
#include "libc/runtime/runtime.h"
#include "libc/runtime/stack.h"
#include "libc/runtime/syslib.internal.h"
#include "libc/sysv/errfuns.h"

// a write with a page it can't read somewhere in its buffers is EFAULT
// whole on xnu, where linux writes what comes before the page. the
// pages are tried one at a time with mach_vm_read_overwrite(), which
// says KERN_INVALID_ADDRESS for one that's PROT_NONE or past the end of
// the file under it, and the write is done again up to there
static struct {
  int (*read)(uint32_t, uint64_t, uint64_t, uint64_t, uint64_t *);
  uint32_t *task;
} g_vmread;

static bool Load(void) {
  void *h;
  if (g_vmread.task)
    return true;
  if (!__syslib || !(h = __syslib->__dlopen("/usr/lib/libSystem.B.dylib", 2)))
    return false;
  if (!(g_vmread.read = __syslib->__dlsym(h, "mach_vm_read_overwrite")))
    return false;
  g_vmread.task = __syslib->__dlsym(h, "mach_task_self_");
  return !!g_vmread.task;
}

static bool Readable(const char *p) {
  char c;
  uint64_t n;
  return !g_vmread.read(*g_vmread.task, (uintptr_t)p, 1, (uintptr_t)&c, &n);
}

/**
 * Returns how many bytes from the start of `iov` xnu can read: all of
 * them, or up to the first page it can't.
 */
size_t __readable_prefix_xnu(const struct iovec *iov, int iovlen) {
  if (!Load())
    return 0;
  size_t total = 0;
  for (int i = 0; i < iovlen; ++i) {
    const char *p = iov[i].iov_base, *e = p + iov[i].iov_len;
    while (p < e) {
      if (!Readable(p))
        return total;
      const char *next = (const char *)(((uintptr_t)p | (__pagesize - 1)) + 1);
      if (next > e)
        next = e;
      total += next - p;
      p = next;
    }
  }
  return total;
}

/**
 * Does a pwritev() that xnu said EFAULT to again, up to the page it
 * couldn't read; -1 w/ EFAULT when it can't read the first one.
 */
ssize_t __pwritev_partial_xnu(int fd, const struct iovec *iov, int iovlen,
                              int64_t off) {
  size_t n = __readable_prefix_xnu(iov, iovlen);
  if (!n)
    return efault();
#pragma GCC push_options
#pragma GCC diagnostic ignored "-Walloca-larger-than="
  struct iovec *iov2 = alloca(iovlen * sizeof(struct iovec));
  CheckLargeStackAllocation(iov2, iovlen * sizeof(struct iovec));
#pragma GCC pop_options
  int m = 0;
  for (int i = 0; i < iovlen && n; ++i) {
    iov2[m] = iov[i];
    if (iov2[m].iov_len > n)
      iov2[m].iov_len = n;
    n -= iov2[m].iov_len;
    ++m;
  }
  if (m == 1)
    return sys_pwrite(fd, iov2[0].iov_base, iov2[0].iov_len, off, off);
  return sys_pwritev(fd, iov2, m, off, off);
}
