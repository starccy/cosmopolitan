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
#include "libc/calls/syscall-nt.internal.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/intrin/describeflags.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/weaken.h"
#include "libc/procfs/procfs.internal.h"
#include "libc/calls/struct/stat.h"
#include "libc/str/str.h"
#include "libc/runtime/zipos.internal.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/consts/at.h"
#include "libc/calls/internal.h"
#include "libc/sysv/consts/in.h"

/**
 * Changes owner and/or group of path.
 *
 * @param dirfd is open()'d relative-to directory, or AT_FDCWD, etc.
 * @param uid is user id, or -1 to not change
 * @param gid is group id, or -1 to not change
 * @param flags can have AT_SYMLINK_NOFOLLOW, etc.
 * @return 0 on success, or -1 w/ errno
 * @raise EROFS if `dirfd` or `path` use zip file system
 * @see chown(), lchown() for shorthand notation
 * @see /etc/passwd for user ids
 * @see /etc/group for group ids
 * @asyncsignalsafe
 */
int fchownat(int dirfd, const char *path, uint32_t uid, uint32_t gid,
             int flags) {
  int rc, hflags;
  struct stat pst;
  if (kisdangerous(path)) {
    rc = efault();
  } else if ((hflags = __at2host(flags)) == -1) {
    rc = einval();
  } else if (_weaken(__zipos_notat) &&
             (rc = __zipos_notat(dirfd, path)) == -1) {
    rc = erofs();
  } else if (_weaken(__procfs_stat) && !strncmp(path, "/proc", 5) &&
             (!path[5] || path[5] == '/') &&
             (rc = _weaken(__procfs_stat)(AT_FDCWD, path, &pst, 0)) != -2) {
    // the tree's entries are the kernel's, not the caller's to change
    char target[PATH_MAX];
    if (rc) {
    } else if (!(flags & AT_SYMLINK_NOFOLLOW) &&
               _weaken(__procfs_target)(path, target, sizeof(target))) {
      rc = fchownat(AT_FDCWD, target, uid, gid, flags);
    } else if (!(_weaken(__procfs_owner)(path) == 2 &&
                 (uid == -1u || uid == getuid()) &&
                 (gid == -1u || gid == getgid()))) {
      rc = eperm();
    }
  } else if (IsWindows()) {
    rc = sys_fchownat_nt(dirfd, path, uid, gid, flags);
    if (!rc && __inotify_watching && _weaken(__ino_path))
      _weaken(__ino_path)(dirfd, path, IN_ATTRIB,
                          !!(flags & AT_SYMLINK_NOFOLLOW));
  } else if (IsXnu() && (flags & AT_EMPTY_PATH) && path && !*path) {
    // xnu has no AT_EMPTY_PATH: the descriptor itself, O_PATH included
    rc = sys_fchown(dirfd, uid, gid);
  } else {
    rc = sys_fchownat(__dirfd2host(dirfd), path, uid, gid, hflags);
    if (!rc && __inotify_watching && _weaken(__ino_path))
      _weaken(__ino_path)(dirfd, path, IN_ATTRIB,
                          !!(flags & AT_SYMLINK_NOFOLLOW));
  }
  STRACE("fchownat(%s, %#s, %d, %d, %#b) → %d% m", DescribeDirfd(dirfd), path,
         uid, gid, flags, rc);
  return rc;
}
