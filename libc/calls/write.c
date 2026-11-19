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
#include "libc/calls/cp.internal.h"
#include "libc/calls/fasync.internal.h"
#include "libc/calls/internal.h"
#include "libc/calls/struct/iovec.h"
#include "libc/calls/struct/iovec.internal.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/weaken.h"
#include "libc/procfs/procfs.internal.h"
#include "libc/runtime/zipos.internal.h"
#include "libc/sock/sock.h"
#include "libc/stdio/sysparam.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/sysv/consts/in.h"
#include "libc/runtime/runtime.h"

// a write for __xnu_unix_send(), which shapes it like linux's
static ssize_t XnuWrite(struct XnuIo *a, int flags) {
  if (a->iovlen == 1)
    return sys_write(a->fd, a->iov[0].iov_base, a->iov[0].iov_len);
  return sys_writev(a->fd, a->iov, a->iovlen);
}

/**
 * Writes data to file descriptor.
 *
 * This function changes the current file position. For documentation
 * on file position behaviors and gotchas, see the lseek() function.
 * This function may be used on socket file descriptors, including on
 * Windows.
 *
 * @param fd is open file descriptor
 * @param buf is copied from, cf. copy_file_range(), sendfile(), etc.
 * @param size is always saturated to 0x7ffff000 automatically
 * @return [1..size] bytes on success, or -1 w/ errno; noting zero is
 *     impossible unless size was passed as zero to do an error check
 * @raise EBADF if `fd` is negative or not an open file descriptor
 * @raise EBADF if `fd` wasn't opened with `O_WRONLY` or `O_RDWR`
 * @raise EPIPE if `fd` is a pipe whose other reader end was closed,
 *     after the `SIGPIPE` signal was delivered, blocked, or ignored
 * @raise EFBIG if `RLIMIT_FSIZE` soft limit was exceeded, after the
 *     `SIGXFSZ` signal was either delivered, blocked, or ignored
 * @raise EFAULT if `size` is nonzero and `buf` points to bad memory
 * @raise EPERM if pledge() is in play without the stdio promise
 * @raise ENOSPC if device containing `fd` is full
 * @raise EIO if low-level i/o error happened
 * @raise EINTR if signal was delivered instead
 * @raise ECANCELED if thread was cancelled in masked mode
 * @raise EAGAIN if `O_NONBLOCK` is in play and write needs to block
 * @raise ENOBUFS if kernel lacked internal resources; which FreeBSD
 *     and XNU say could happen with sockets, and OpenBSD documents it
 *     as a general possibility; whereas other system don't specify it
 * @raise ENXIO is specified only by POSIX and XNU when a request is
 *     made of a nonexistent device or outside device capabilities
 * @cancelationpoint
 * @asyncsignalsafe
 * @restartable
 * @vforksafe
 */
ssize_t write(int fd, const void *buf, size_t size) {
  ssize_t rc;
  BEGIN_CANCELATION_POINT;

  // XNU and BSDs will EINVAL if requested bytes exceeds INT_MAX
  // this is inconsistent with Linux which ignores huge requests
  size = MIN(size, 0x7fffffff & -(size_t)__pagesize);

  if (fd < 0) {
    rc = ebadf();
  } else if (size && kisdangerous(buf)) {
    rc = efault();
  } else if ((IsXnu() || IsWindows()) && size && __memfd_sealed &&
             !(size = __memfd_limit(fd, -1, size))) {
    rc = -1;
  } else if (__isfdkind(fd, kFdProc) && _weaken(__procfs_write)) {
    rc = _weaken(__procfs_write)(
        (struct ProcfsHandle *)(intptr_t)__get_pib()->fds.p[fd].handle,
        &(struct iovec){(void *)buf, size}, 1, -1);
  } else if (__isfdkind(fd, kFdZip) || __isfdkind(fd, kFdProc)) {
    rc = ebadf();  // posix specifies this when not open()'d for writing
  } else if (__isfdkind(fd, kFdEvent)) {
    rc = __eventfd_write(fd, buf, size);
  } else if (IsXnu() && fd < __get_pib()->fds.n &&
             __get_pib()->fds.p[fd].devfull) {
    rc = size ? enospc() : 0;
  } else if (IsXnu() && _weaken(__rdonly_xnu) && _weaken(__rdonly_xnu)(fd)) {
    rc = ebadf();
  } else if (IsXnu() && _weaken(__xnu_unix_send)) {
    rc = _weaken(__xnu_unix_send)(
        fd, 0, XnuWrite,
        &(struct XnuIo){fd, &(struct iovec){(void *)buf, size}, 1});
  } else if (IsLinux() || IsXnu() || IsFreebsd() || IsOpenbsd() || IsNetbsd()) {
    rc = sys_write(fd, buf, size);
  } else if (fd >= __get_pib()->fds.n) {
    rc = ebadf();
  } else if (IsMetal()) {
    rc = sys_writev_metal(__get_pib()->fds.p + fd,
                          &(struct iovec){(void *)buf, size}, 1);
  } else if (IsWindows()) {
    rc = sys_writev_nt(fd, &(struct iovec){(void *)buf, size}, 1);
    if (rc > 0 && _weaken(__fasync_wrote))
      _weaken(__fasync_wrote)(fd);
  } else {
    rc = enosys();
  }

  END_CANCELATION_POINT;
  if (!IsLinux() && _weaken(__ioacct))
    _weaken(__ioacct)(true, rc);
  if (rc > 0 && __inotify_watching && _weaken(__ino_fd))
    _weaken(__ino_fd)(fd, IN_MODIFY);
  DATATRACE("write(%d, %#.*hhs%s, %'zu) → %'zd% m", fd, MAX(0, MIN(40, rc)),
            buf, rc > 40 ? "..." : "", size, rc);
  return rc;
}
