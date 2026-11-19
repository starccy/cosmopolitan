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
#include "libc/calls/syscall-nt.internal.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/intrin/strace.h"
#include "libc/calls/fasync.internal.h"
#include "libc/calls/internal.h"
#include "libc/calls/struct/stat.h"
#include "libc/errno.h"
#include "libc/sysv/consts/lock.h"
#include "libc/sysv/consts/s.h"
#include "libc/sysv/errfuns.h"

/**
 * Acquires lock on file.
 *
 * Please note multiple file descriptors means multiple locks.
 *
 * @param op can have LOCK_{SH,EX,NB,UN} for shared, exclusive,
 *     non-blocking, and unlocking
 * @return 0 on success, or -1 w/ errno
 * @cancelationpoint
 * @restartable
 */
int flock(int fd, int op) {
  int rc;
  BEGIN_CANCELATION_POINT;

  if (IsXnu()) {
    // linux checks the operation before the descriptor
    struct stat st;
    if ((op & LOCK_UN) ? (op & ~(LOCK_UN | LOCK_NB))
                       : (op & ~(LOCK_SH | LOCK_EX | LOCK_NB)) ||
                             !(op & LOCK_SH) == !(op & LOCK_EX)) {
      rc = einval();
    } else if ((__opath_xnu(fd) & 1)) {
      rc = ebadf();
    } else if ((rc = sys_flock(fd, op)) == -1 && errno == EOPNOTSUPP &&
               !fstat(fd, &st) &&
               (S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode))) {
      rc = __flockpipe_xnu(fd, &st, op);
    }
  } else if (!IsWindows()) {
    rc = sys_flock(fd, op);
  } else {
    rc = sys_flock_nt(fd, op);
  }

  END_CANCELATION_POINT;
  STRACE("flock(%d, %d) → %d% m", fd, op, rc);
  return rc;
}
