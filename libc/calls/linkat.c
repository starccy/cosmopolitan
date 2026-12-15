/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2021 Justine Alexandra Roberts Tunney                              │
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
#include "libc/runtime/zipos.internal.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/consts/at.h"
#include "libc/mem/alloca.h"
#include "libc/calls/internal.h"
#include "libc/sysv/consts/in.h"

/**
 * Creates hard filesystem link.
 *
 * This allows two names to point to the same file data on disk. They
 * can only be differentiated by examining the inode number.
 *
 * @param flags can have AT_EMPTY_PATH or AT_SYMLINK_FOLLOW
 * @return 0 on success, or -1 w/ errno
 * @raise EROFS if either path is under /zip/...
 * @asyncsignalsafe
 */
int linkat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath,
           int flags) {
  int rc, hflags;
  if (kisdangerous(oldpath) || kisdangerous(newpath)) {
    rc = efault();
  } else if ((flags & ~(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH)) ||
             (hflags = __at2host(flags)) == -1) {
    rc = einval();
  } else if (_weaken(__zipos_notat) &&
             ((rc = __zipos_notat(olddirfd, oldpath)) == -1 ||
              (rc = __zipos_notat(newdirfd, newpath)) == -1)) {
    rc = erofs();
  } else if (IsXnu() && (flags & AT_EMPTY_PATH) && !*oldpath) {
    // xnu has no AT_EMPTY_PATH: the descriptor's path is linked, which
    // linux allows a process its own files without a capability
    char *p = alloca(1024);
    if (__sys_fcntl(olddirfd, 50 /* F_GETPATH */, p) == -1) {
      rc = -1;
    } else {
      rc = sys_linkat(AT_FDCWD, p, __dirfd2host(newdirfd), newpath, 0);
    }
  } else if (!IsWindows()) {
    ++__ino_going;
    rc = sys_linkat(__dirfd2host(olddirfd), oldpath, __dirfd2host(newdirfd),
                    newpath, hflags);
    if (!rc && __inotify_watching && _weaken(__ino_linked))
      _weaken(__ino_linked)(olddirfd, oldpath, newdirfd, newpath);
    --__ino_going;
  } else {
    ++__ino_going;
    rc = sys_linkat_nt(olddirfd, oldpath, newdirfd, newpath, flags);
    if (!rc && __inotify_watching && _weaken(__ino_linked))
      _weaken(__ino_linked)(olddirfd, oldpath, newdirfd, newpath);
    --__ino_going;
  }
  STRACE("linkat(%s, %#s, %s, %#s, %#b) → %d% m", DescribeDirfd(olddirfd),
         oldpath, DescribeDirfd(newdirfd), newpath, flags, rc);
  return rc;
}
