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
#include "libc/calls/struct/iovec.internal.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/calls/syscall_support-sysv.internal.h"
#include "libc/errno.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/weaken.h"
#include "libc/procfs/procfs.internal.h"
#include "libc/macros.h"
#include "libc/stdio/sysparam.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/consts/in.h"
#include "libc/runtime/runtime.h"

/**
 * Writes to file at offset.
 *
 * This function never changes the current position of `fd`.
 *
 * @param fd is something open()'d earlier, noting pipes might not work
 * @param buf is copied from, cf. copy_file_range(), sendfile(), etc.
 * @param size is always saturated to 0x7ffff000 automatically
 * @param offset is bytes from start of file at which write begins,
 *     which can exceed or overlap the end of file, in which case your
 *     file will be extended
 * @return [1..size] bytes on success, or -1 w/ errno; noting zero is
 *     impossible unless size was passed as zero to do an error check
 * @see pread(), write()
 * @cancelationpoint
 * @asyncsignalsafe
 * @vforksafe
 */
ssize_t pwrite(int fd, const void *buf, size_t size, int64_t offset) {
  ssize_t rc;
  size_t wrote;
  BEGIN_CANCELATION_POINT;

  // XNU and BSDs will EINVAL if requested bytes exceeds INT_MAX
  // this is inconsistent with Linux which ignores huge requests
  size = MIN(size, 0x7fffffff & -(size_t)__pagesize);

  if (offset < 0 || (int64_t)((uint64_t)offset + size) < 0) {
    rc = einval();
  } else if (fd < 0) {
    rc = ebadf();
  } else if (__isfdkind(fd, kFdZip)) {
    rc = ebadf();
  } else if (IsXnu() && _weaken(__rdonly_xnu) && _weaken(__rdonly_xnu)(fd)) {
    rc = ebadf();
  } else if ((IsXnu() || IsWindows()) && size && __memfd_sealed &&
             !(size = __memfd_limit(fd, offset, size))) {
    rc = -1;
  } else if (__isfdkind(fd, kFdProc)) {
    rc = _weaken(__procfs_write)(
        (struct ProcfsHandle *)(intptr_t)__get_pib()->fds.p[fd].handle,
        (struct iovec[]){{(void *)buf, size}}, 1, offset);
  } else if (!IsWindows()) {
    rc = sys_pwrite(fd, buf, size, offset, offset);
    if (rc == -1 && errno == EFAULT && IsXnu() && size)
      rc = __pwritev_partial_xnu(fd, &(struct iovec){(void *)buf, size}, 1,
                                 offset);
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
    rc = sys_write_nt(fd, (struct iovec[]){{(void *)buf, size}}, 1, offset);
  } else if (__isfdopen(fd)) {
    rc = espipe();
  } else {
    return ebadf();
  }
  if (rc != -1) {
    wrote = (size_t)rc;
    if (!wrote) {
      npassert(size == 0);
    } else {
      npassert(wrote <= size);
    }
  }

  END_CANCELATION_POINT;
  if (!IsLinux() && _weaken(__ioacct))
    _weaken(__ioacct)(true, rc);
  if (rc > 0 && __inotify_watching && _weaken(__ino_fd))
    _weaken(__ino_fd)(fd, IN_MODIFY);
  DATATRACE("pwrite(%d, %#.*hhs%s, %'zu, %'zd) → %'zd% m", fd,
            MAX(0, MIN(40, rc)), buf, rc > 40 ? "..." : "", size, offset, rc);
  return rc;
}

__weak_reference(pwrite, pwrite64);
