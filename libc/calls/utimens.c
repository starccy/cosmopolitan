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
#include "libc/calls/internal.h"
#include "libc/calls/struct/timespec.internal.h"
#include "libc/calls/struct/timeval.internal.h"
#include "libc/calls/syscall_support-sysv.internal.h"
#include "libc/dce.h"
#include "libc/intrin/describeflags.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/weaken.h"
#include "libc/procfs/procfs.internal.h"
#include "libc/calls/struct/stat.h"
#include "libc/str/str.h"
#include "libc/runtime/zipos.internal.h"
#include "libc/sysv/consts/at.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/sysv/consts/utime.h"
#include "libc/sysv/consts/o.h"
#include "libc/intrin/fds.h"

int __utimens(int fd, const char *path, const struct timespec ts[2],
              int flags) {
  int rc;
  struct ZiposUri zipname;
  struct stat pst;
  if (flags & AT_EMPTY_PATH) {
    if (path && !*path)
      path = 0;
    flags &= ~AT_EMPTY_PATH;
  }
  // linux with no path: the descriptor, which must be one, and may
  // not be O_PATH
  if ((IsXnu() || IsWindows()) && !path) {
    if (fd == AT_FDCWD)
      return efault();
    if (IsXnu() && (__opath_xnu(fd) & 1))
      return ebadf();
    if (IsWindows() && __isfdopen(fd) &&
        (__get_pib()->fds.p[fd].flags & _O_PATH))
      return ebadf();
  }
  // linux checks the nanoseconds first, and does nothing at all when
  // both times are UTIME_OMIT, not even look the path up
  if (!IsLinux() && ts) {
    for (int i = 0; i < 2; ++i)
      if (ts[i].tv_nsec != UTIME_NOW && ts[i].tv_nsec != UTIME_OMIT &&
          (ts[i].tv_nsec < 0 || ts[i].tv_nsec >= 1000000000))
        return einval();
    if (ts[0].tv_nsec == UTIME_OMIT && ts[1].tv_nsec == UTIME_OMIT &&
        !(flags & ~AT_SYMLINK_NOFOLLOW))
      return 0;
  }
  if (IsMetal()) {
    rc = enosys();
  } else if ((flags & ~AT_SYMLINK_NOFOLLOW)) {
    rc = einval();  // unsupported flag
  } else if (__isfdkind(fd, kFdZip) ||
             (path && (_weaken(__zipos_parseuri) &&
                       _weaken(__zipos_parseuri)(path, &zipname) != -1))) {
    rc = erofs();
  } else if (path && _weaken(__procfs_stat) && !strncmp(path, "/proc", 5) &&
             (!path[5] || path[5] == '/') &&
             (rc = _weaken(__procfs_stat)(AT_FDCWD, path, &pst, 0)) != -2) {
    // the tree's entries are the kernel's, not the caller's to change
    char target[PATH_MAX];
    if (rc) {
    } else if (!(flags & AT_SYMLINK_NOFOLLOW) &&
               _weaken(__procfs_target)(path, target, sizeof(target))) {
      rc = __utimens(AT_FDCWD, target, ts, flags);
    } else {
      int who = _weaken(__procfs_owner)(path);
      rc = who == 2 ? 0 : who == 1 ? eperm() : eacces();
    }
  } else if (IsXnu()) {
    rc = sys_utimensat_xnu(fd, path, ts, flags);
  } else if (IsLinux() && !__is_linux_2_6_23()) {
    rc = sys_utimensat_old(fd, path, ts, flags);
  } else if (IsLinux() || IsFreebsd() || IsOpenbsd() || IsNetbsd()) {
    rc = sys_utimensat(fd, path, ts, flags);
  } else if (IsWindows()) {
    rc = sys_utimensat_nt(fd, path, ts, flags);
  } else if (IsMetal()) {
    rc = enosys();
  } else {
    rc = enosys();
  }
  if (!rc && __inotify_watching && _weaken(__ino_utimes))
    _weaken(__ino_utimes)(fd, path, ts, !!(flags & AT_SYMLINK_NOFOLLOW));
  return rc;
}
