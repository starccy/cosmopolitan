/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2025 Justine Alexandra Roberts Tunney                              │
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
#include "libc/calls/internal.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/intrin/describeflags.h"
#include "libc/intrin/strace.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"

#define o_nonblock 0004
#define o_append   0010
#define o_async    0100
#define o_direct   (IsFreebsd() ? 0x00010000 : IsNetbsd() ? 0x00080000 : 0)

static int __unxoflags(int flags) {
  if (flags == -1)
    return -1;
  if (IsLinux())
    return flags;
  int flags2 = flags & O_ACCMODE;
  if (flags & 4)
    flags2 |= O_NONBLOCK;
  if (flags & 8)
    flags2 |= O_APPEND;
  if (flags & 0x40)
    flags2 |= O_ASYNC;
  if (flags & 128)
    flags2 |= O_SYNC;
  if (flags & (IsXnu()       ? 0x00400000
               : IsFreebsd() ? 0x01000000
               : IsOpenbsd() ? 0x00000080
               : IsNetbsd()  ? 0x00010000
                             : 0))
    flags2 |= O_DSYNC;
  if (flags & (IsFreebsd() ? 0x00010000 : IsNetbsd() ? 0x00080000 : 0))
    flags2 |= O_DIRECT;
  if (flags & (IsXnu()       ? 0x01000000
               : IsFreebsd() ? 0x00100000
               : IsOpenbsd() ? 0x00010000
               : IsNetbsd()  ? 0x00400000
                             : 0))
    flags2 |= O_CLOEXEC;
  if (IsXnu() && (flags & 0x00040000))
    flags2 |= O_DIRECT;  // FNOCACHE, which F_NOCACHE sets
  if (IsXnu() && (flags & 0x00008000))
    flags2 |= _O_PATH;  // O_EVTONLY is what xoflags() made of O_PATH
  return flags2;
}

// a pidfd or signalfd on xnu, whose kqueue has no flags: the table
// keeps them
struct Fd *__kqfd_xnu(int fd) {
  struct Fds *fds = &__get_pib()->fds;
  if (!IsXnuSilicon() || fd < 0 || fd >= fds->n ||
      (!fds->p[fd].xnupidfd && !fds->p[fd].xnusigfd))
    return 0;
  return fds->p + fd;
}

// O_PATH on xnu is O_EVTONLY, which reads, maps and ioctls like an
// O_RDONLY descriptor. the table marks it, with the open's O_NOFOLLOW
// (2) and O_DIRECTORY (4) for F_GETFL
int __opath_xnu(int fd) {
  struct Fds *fds = &__get_pib()->fds;
  if (!IsXnu() || fd < 0 || fd >= fds->n)
    return 0;
  return fds->p[fd].xnuopath;
}

/**
 * Whether `fd` was opened for neither reading nor writing on xnu, which
 * reads and writes refuse the way linux does.
 */
bool __noaccess_xnu(int fd) {
  return (__opath_xnu(fd) & 8) != 0;
}

int __fcntl_getfl(int fd) {
  int rc;
  struct Fd *kq;
  int opath;
  if ((kq = __kqfd_xnu(fd))) {
    rc = kq->flags & (O_ACCMODE | O_NONBLOCK | O_ASYNC);
  } else if ((opath = __opath_xnu(fd)) & 1) {
    rc = _O_PATH | (opath & 2 ? O_NOFOLLOW : 0) | (opath & 4 ? O_DIRECTORY : 0);
  } else if (opath & 8) {
    rc = __sys_fcntl(fd, F_GETFL, 0);
    if (rc != -1)
      rc = (__unxoflags(rc) & ~O_ACCMODE) | O_ACCMODE;
  } else if (__isfdkind(fd, kFdZip) || __isfdkind(fd, kFdProc)) {
    goto WindowsImpl;
  } else if (!IsWindows()) {
    rc = __sys_fcntl(fd, F_GETFL, 0);
    if (rc != -1 && !IsLinux())
      rc = __unxoflags(rc);
    // linux's open() adds O_LARGEFILE: a file, a directory, a device or
    // a named fifo has it, a pipe, a socket or a kqueue (no device) not
    struct stat st;
    if (rc != -1 && IsXnu() && !fstat(fd, &st) && st.st_dev)
      rc |= O_LARGEFILE;
    if (rc != -1 && IsXnu() && fd < __get_pib()->fds.n &&
        __get_pib()->fds.p[fd].xnurdonly)
      rc = (rc & ~O_ACCMODE) | O_RDONLY;
  } else if (__isfdopen(fd)) {
  WindowsImpl:
    rc = __get_pib()->fds.p[fd].flags;
    if (rc & _O_PATH) {
      rc &= _O_PATH | O_NOFOLLOW | O_DIRECTORY;
    } else {
      rc &= O_ACCMODE | O_APPEND | O_DIRECT | O_NONBLOCK | O_SYNC | O_DSYNC |
            O_NOATIME | O_ASYNC | O_LARGEFILE;
    }
  } else {
    rc = ebadf();
  }
  STRACE("fcntl(%d, F_GETFL) → %s% m", fd, DescribeOpenFlags(rc));
  return rc;
}
