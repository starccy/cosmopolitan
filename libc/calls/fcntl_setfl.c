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
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/calls/syscall_support-sysv.internal.h"
#include "libc/dce.h"
#include "libc/intrin/describeflags.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/weaken.h"
#include "libc/calls/fasync.internal.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/errfuns.h"

int __fcntl_setfl(int fd, ...) {
  int rc;
  int arg;
  va_list va;
  va_start(va, fd);
  arg = va_arg(va, int);
  va_end(va);
  struct Fd *kq;
  if ((kq = __kqfd_xnu(fd))) {
    kq->flags = (kq->flags & O_ACCMODE) | (arg & (O_NONBLOCK | O_ASYNC));
    rc = 0;
  } else if ((__opath_xnu(fd) & 1)) {
    rc = ebadf();
  } else if (__isfdkind(fd, kFdZip) || __isfdkind(fd, kFdProc)) {
    if (arg & O_APPEND) {
      rc = einval();
    } else {
      rc = 0;
    }
  } else if (IsXnu()) {
    // linux changes only these, xnu's F_SETFL also takes O_SYNC. O_DIRECT
    // is xnu's F_NOCACHE, and O_ASYNC is told to fasync-xnu.c, as the
    // kernel never knows an owner
    int old = __sys_fcntl(fd, F_GETFL, 0);
    int flags = __xoflags(arg & (O_APPEND | O_NONBLOCK | O_DIRECT | O_NOATIME |
                                 O_ASYNC));
    if (old == -1 || flags == -1) {
      rc = -1;
    } else if ((rc = __sys_fcntl(fd, F_SETFL, flags | (old & 0x80))) != -1) {
      if (((old >> 6) ^ (flags >> 6)) & 1 && _weaken(__fasync_toggle_xnu))
        _weaken(__fasync_toggle_xnu)(fd, flags & 0x40);
      if (!(old & 0x40000) != !(arg & O_DIRECT))
        __sys_fcntl(fd, 48 /* F_NOCACHE */, !!(arg & O_DIRECT));
      if (__isfdkind(fd, kFdEvent)) {
        struct Fd *f = __get_pib()->fds.p + fd;
        f->flags = (f->flags & ~O_NONBLOCK) | (arg & O_NONBLOCK);
      }
    }
  } else if (!IsWindows()) {
    int flags = __xoflags(arg);
    if (flags != -1) {
      rc = __sys_fcntl(fd, F_SETFL, flags);
      // the inotify read path takes the entry's word for it
      if (rc != -1 && __isfdkind(fd, kFdEvent)) {
        struct Fd *f = __get_pib()->fds.p + fd;
        f->flags = (f->flags & ~O_NONBLOCK) | (arg & O_NONBLOCK);
      }
    } else {
      rc = -1;
    }
  } else if (__isfdopen(fd)) {
    rc = sys_fcntl_nt_setfl(&__get_pib()->fds.p[fd], arg);
  } else {
    rc = ebadf();
  }
  STRACE("fcntl(%d, F_SETFL, %s) → %d% m", fd, DescribeOpenFlags(arg), rc);
  return rc;
}
