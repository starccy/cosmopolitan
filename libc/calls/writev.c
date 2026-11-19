/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2020 Justine Alexandra Roberts Tunney                              │
│                                                                              │
│ Permission to use, copy, modify, and/or distribute this software for         │
│ any purpose with or without fee is hereby granted, provided that the         │
│ above copyright notice and this permission notice appear in all copies.      │
│                                                                              │
│ THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL                │
│ WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED                │
│ WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE             │
│ AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL         │
│ DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR        │
│ PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER               │
│ TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR             │
│ PERFORMANCE OF THIS SOFTWARE.                                                │
╚─────────────────────────────────────────────────────────────────────────────*/
#include "libc/calls/calls.h"
#include "libc/calls/cp.internal.h"
#include "libc/calls/fasync.internal.h"
#include "libc/calls/internal.h"
#include "libc/calls/struct/iovec.internal.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/errno.h"
#include "libc/intrin/describeflags.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/likely.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/weaken.h"
#include "libc/procfs/procfs.internal.h"
#include "libc/limits.h"
#include "libc/runtime/stack.h"
#include "libc/sock/internal.h"
#include "libc/stdckdint.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/vga/vga.internal.h"
#include "libc/sysv/consts/in.h"
#include "libc/runtime/runtime.h"

// a write for __xnu_unix_send(), which shapes it like linux's
static ssize_t XnuWrite(struct XnuIo *a, int flags) {
  if (a->iovlen == 1)
    return sys_write(a->fd, a->iov[0].iov_base, a->iov[0].iov_len);
  return sys_writev(a->fd, a->iov, a->iovlen);
}

static size_t SumIovecBytes(const struct iovec *iov, int iovlen) {
  size_t count = 0;
  for (int i = 0; i < iovlen; ++i)
    if (ckd_add(&count, count, iov[i].iov_len))
      count = SIZE_MAX;
  return count;
}

static ssize_t writev_impl(int fd, const struct iovec *iov, int iovlen) {
  if (fd < 0)
    return ebadf();
  if (iovlen < 0)
    return einval();
  if (__isfdkind(fd, kFdZip))
    return ebadf();  // posix specifies this when not open()'d for writing
  if (__isfdkind(fd, kFdProc))
    return _weaken(__procfs_write)(
        (struct ProcfsHandle *)(intptr_t)__get_pib()->fds.p[fd].handle, iov,
        iovlen, -1);
  if (IsXnu() && _weaken(__rdonly_xnu) && _weaken(__rdonly_xnu)(fd))
    return ebadf();
  // no buffers at all writes nothing on linux, where xnu says EINVAL
  if (!iovlen && IsXnu())
    return sys_write(fd, "", 0);
  if ((IsXnu() || IsWindows()) && __memfd_sealed) {
    size_t n = SumIovecBytes(iov, iovlen), m;
    if (n && (m = __memfd_limit(fd, -1, n)) < n)
      return m ? eperm() : -1;
  }

  if (iovlen) {
    if (kisdangerous(iov))
      return efault();
    for (int i = 0; i < iovlen; ++i)
      if (iov[i].iov_len ? kisdangerous(iov[i].iov_base)
                         : !IsLinux() && (uintptr_t)iov[i].iov_base >> 47)
        return efault();
  }

  // XNU and BSDs will EINVAL if requested bytes exceeds INT_MAX
  // this is inconsistent with Linux which ignores huge requests
  if (!IsLinux()) {
    size_t sum, remain = 0x7fffffff & -(size_t)__pagesize;
    if ((sum = SumIovecBytes(iov, iovlen)) > remain) {
      struct iovec *iov2;
#pragma GCC push_options
#pragma GCC diagnostic ignored "-Walloca-larger-than="
#pragma GCC diagnostic ignored "-Wanalyzer-out-of-bounds"
      iov2 = alloca(iovlen * sizeof(struct iovec));
      CheckLargeStackAllocation(iov2, iovlen * sizeof(struct iovec));
#pragma GCC pop_options
      for (int i = 0; i < iovlen; ++i) {
        iov2[i] = iov[i];
        if (remain >= iov2[i].iov_len) {
          remain -= iov2[i].iov_len;
        } else {
          iov2[i].iov_len = remain;
          remain = 0;
        }
      }
      iov = iov2;
    }
  }

  if (__isfdkind(fd, kFdEvent))
    return __eventfd_write(fd, iov[0].iov_base, iovlen ? iov[0].iov_len : 0);

  if (IsXnu() && _weaken(__xnu_unix_send)) {
    return _weaken(__xnu_unix_send)(fd, 0, XnuWrite,
                                    &(struct XnuIo){fd, iov, iovlen});
  } else if (IsLinux() || IsXnu() || IsFreebsd() || IsOpenbsd() || IsNetbsd()) {
    if (iovlen == 1) {
      return sys_write(fd, iov[0].iov_base, iov[0].iov_len);
    } else {
      return sys_writev(fd, iov, iovlen);
    }
  } else if (fd >= __get_pib()->fds.n) {
    return ebadf();
  } else if (IsMetal()) {
    return sys_writev_metal(__get_pib()->fds.p + fd, iov, iovlen);
  } else if (IsWindows()) {
    ssize_t rc = sys_writev_nt(fd, iov, iovlen);
    if (rc > 0 && _weaken(__fasync_wrote))
      _weaken(__fasync_wrote)(fd);
    return rc;
  } else {
    return enosys();
  }
}

/**
 * Writes data from multiple buffers.
 *
 * This is the same thing as write() except it has multiple buffers.
 * This yields a performance boost in situations where it'd be expensive
 * to stitch data together using memcpy() or issuing multiple syscalls.
 * This wrapper is implemented so that writev() calls where iovlen<2 may
 * be passed to the kernel as write() instead. This yields a 100 cycle
 * performance boost in the case of a single small iovec.
 *
 * Please note that it's not an error for a short write to happen. This
 * can happen in the kernel if EINTR happens after some of the write has
 * been committed. It can also happen if we need to polyfill this system
 * call using write().
 *
 * It's possible for file write request to be partially completed. For
 * example, if the sum of `iov` lengths exceeds 0x7ffff000 then bytes
 * beyond that will be ignored. This is a Linux behavior that Cosmo
 * polyfills across platforms.
 *
 * @return number of bytes actually handed off, or -1 w/ errno
 * @cancelationpoint
 * @restartable
 */
ssize_t writev(int fd, const struct iovec *iov, int iovlen) {
  ssize_t rc;
  BEGIN_CANCELATION_POINT;
  rc = writev_impl(fd, iov, iovlen);
  END_CANCELATION_POINT;
  if (!IsLinux() && _weaken(__ioacct))
    _weaken(__ioacct)(true, rc);
  if (rc > 0 && __inotify_watching && _weaken(__ino_fd))
    _weaken(__ino_fd)(fd, IN_MODIFY);
  STRACE("writev(%d, %s, %d) → %'ld% m", fd,
         DescribeIovec(rc != -1 ? rc : -2, iov, iovlen), iovlen, rc);
  return rc;
}
