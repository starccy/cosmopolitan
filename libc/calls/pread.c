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
#include "libc/assert.h"
#include "libc/calls/calls.h"
#include "libc/calls/cp.internal.h"
#include "libc/calls/internal.h"
#include "libc/calls/struct/iovec.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/struct/iovec.internal.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/weaken.h"
#include "libc/macros.h"
#include "libc/runtime/runtime.h"
#include "libc/runtime/zipos.internal.h"
#include "libc/stdio/sysparam.h"
#include "libc/sysv/consts/s.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/procfs/procfs.internal.h"
#include "libc/sysv/consts/in.h"

/**
 * Reads from file at offset.
 *
 * This function never changes the current position of `fd`.
 *
 * @param fd is something open()'d earlier, noting pipes might not work
 * @param buf is copied into, cf. copy_file_range(), sendfile(), etc.
 * @param size is always saturated to 0x7ffff000 automatically
 * @param offset is bytes from start of file at which read begins
 * @return [1..size] bytes on success, 0 on EOF, or -1 w/ errno; with
 *     exception of size==0, in which case return zero means no error
 * @raise ESPIPE if `fd` isn't seekable
 * @raise EINVAL if `offset` is negative
 * @raise EBADF if `fd` isn't an open file descriptor
 * @raise EIO if a complicated i/o error happened
 * @raise EINTR if signal was delivered instead
 * @raise ECANCELED if thread was cancelled in masked mode
 * @see pwrite(), write()
 * @cancelationpoint
 * @asyncsignalsafe
 * @vforksafe
 */
// linux says a pipe or socket can't seek before it looks at the mode
// the fd was opened with, xnu looks at the mode first
void __espipe_xnu(int fd) {
  struct stat st;
  int e = errno;
  if (!fstat(fd, &st) && (S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode)))
    e = ESPIPE;
  errno = e;
}

ssize_t pread(int fd, void *buf, size_t size, int64_t offset) {
  ssize_t rc;
  BEGIN_CANCELATION_POINT;

  // XNU and BSDs will EINVAL if requested bytes exceeds INT_MAX
  // this is inconsistent with Linux which ignores huge requests
  size = MIN(size, 0x7fffffff & -(size_t)__pagesize);

  if (offset < 0 || (int64_t)((uint64_t)offset + size) < 0) {
    rc = einval();
  } else if (fd < 0) {
    rc = ebadf();
  } else if (__isfdkind(fd, kFdProc)) {
    rc = _weaken(__procfs_read)((struct ProcfsHandle *)(intptr_t)__get_pib()->fds.p[fd].handle, (struct iovec[]){{buf, size}}, 1, offset);
  } else if (__isfdkind(fd, kFdZip)) {
    rc = _weaken(__zipos_read)(
        (struct ZiposHandle *)(intptr_t)__get_pib()->fds.p[fd].handle,
        (struct iovec[]){{buf, size}}, 1, offset);
  } else if (IsXnu() && __opath_xnu(fd)) {
    rc = ebadf();
  } else if (!IsWindows()) {
    rc = sys_pread(fd, buf, size, offset, offset);
    if (rc == -1 && errno == EFAULT && IsXnu())
      rc = __xnu_read_prefix(fd, &(struct iovec){buf, size}, 1, offset);
    // a terminal isn't seekable, which xnu reports as ENXIO
    if (rc == -1 && errno == ENXIO && IsXnu() && isatty(fd))
      errno = ESPIPE;
    if (rc == -1 && errno == EBADF && IsXnu())
      __espipe_xnu(fd);
  } else if (__isfdkind(fd, kFdSocket) ||
             (__isfdkind(fd, kFdFile) &&
              ((__get_pib()->fds.p[fd].mode & 0170000) == 0010000 ||
               __get_pib()->fds.p[fd].type == kFifoMark))) {
    rc = espipe();
  } else if (__isfdkind(fd, kFdFile) || __isfdkind(fd, kFdDevNull) ||
             __isfdkind(fd, kFdDevRandom)) {
    rc = sys_read_nt(fd, (struct iovec[]){{buf, size}}, 1, offset);
  } else if (__isfdopen(fd)) {
    rc = espipe();
  } else {
    rc = ebadf();
  }
  npassert(rc == -1 || (size_t)rc <= size);

  END_CANCELATION_POINT;
  if (!IsLinux() && _weaken(__ioacct))
    _weaken(__ioacct)(false, rc);
  if (rc > 0 && __inotify_watching && _weaken(__ino_fd))
    _weaken(__ino_fd)(fd, IN_ACCESS);
  DATATRACE("pread(%d, [%#.*hhs%s], %'zu, %'zd) → %'zd% m", fd,
            MAX(0, MIN(40, rc)), buf, rc > 40 ? "..." : "", size, offset, rc);
  return rc;
}

__weak_reference(pread, pread64);
