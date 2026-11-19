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
#include "libc/calls/internal.h"
#include "libc/calls/syscall-nt.internal.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/calls/state.internal.h"
#include "libc/errno.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/weaken.h"
#include "libc/sock/internal.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/consts/in.h"

/**
 * Changes file permissions via open()'d file descriptor.
 *
 * @param mode contains octal flags (base 8)
 * @raise EROFS if `fd` is a `/zip/...` file
 * @asyncsignalsafe
 * @see chmod()
 */
int fchmod(int fd, uint32_t mode) {
  int rc;
  if (__isfdkind(fd, kFdZip)) {
    rc = erofs();
  } else if (IsXnu() && (__opath_xnu(fd) & 1)) {
    rc = ebadf();
  } else if (IsLinux() || IsXnu() || IsFreebsd() || IsOpenbsd() || IsNetbsd()) {
    rc = sys_fchmod(fd, mode);
    if (!rc && __inotify_watching && _weaken(__ino_fd))
      _weaken(__ino_fd)(fd, IN_ATTRIB | __INO_INODE_LEVEL);
    // linux lets a unix socket's mode be set before bind() makes its
    // file, which then gets that mode; xnu has no mode on a socket, so
    // the descriptor keeps it for bind(), see bind.c
    if (rc == -1 && errno == EINVAL && IsXnu() && _weaken(__xnu_sock_type) &&
        _weaken(__xnu_sock_type)(fd) != -1) {
      __fds_lock();
      if ((rc = __ensurefds_unlocked(fd)) != -1) {
        __get_pib()->fds.p[fd].mode = 0140000 | (mode & 07777);
        rc = 0;
      }
      __fds_unlock();
    }
  } else if (IsWindows() && (__isfdkind(fd, kFdSocket) ||
                              (__isfdkind(fd, kFdFile) &&
                               (__get_pib()->fds.p[fd].mode & 0170000) ==
                                   0140000))) {
    // a socket's mode is its inode's, which bind() gives the file it
    // makes, see bind-nt.c
    __get_pib()->fds.p[fd].mode = 0140000 | (mode & 07777);
    rc = 0;
  } else if (IsWindows()) {
    rc = sys_fchmod_nt(fd, mode);
    if (!rc && __inotify_watching && _weaken(__ino_fd))
      _weaken(__ino_fd)(fd, IN_ATTRIB | __INO_INODE_LEVEL);
  } else {
    rc = enosys();
  }
  STRACE("fchmod(%d, %#o) → %d% m", fd, mode, rc);
  return rc;
}
