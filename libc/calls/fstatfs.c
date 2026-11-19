/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2022 Justine Alexandra Roberts Tunney                              │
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
#include "libc/calls/internal.h"
#include "libc/calls/struct/statfs-meta.internal.h"
#include "libc/calls/struct/statfs.internal.h"
#include "libc/calls/struct/stat.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/runtime/runtime.h"
#include "libc/sysv/consts/s.h"
#include "libc/intrin/fds.h"
#include "libc/str/str.h"
#include "libc/intrin/strace.h"
#include "libc/runtime/stack.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/procfs/procfs.internal.h"
#include "libc/intrin/weaken.h"
#include "libc/mem/alloca.h"
#include "libc/calls/syscall-sysv.internal.h"

/**
 * Returns information about filesystem.
 *
 * @return 0 on success, or -1 w/ errno
 * @raise ENOTSUP if /zip path
 * @cancelationpoint
 */
int fstatfs(int fd, struct statfs *sf) {
#pragma GCC push_options
#pragma GCC diagnostic ignored "-Wframe-larger-than="
  union statfs_meta m;
  CheckLargeStackAllocation(&m, sizeof(m));
#pragma GCC pop_options
  int rc;
  BEGIN_CANCELATION_POINT;

  if (__isfdkind(fd, kFdProc) && _weaken(__procfs_statfs)) {
    _weaken(__procfs_statfs)("/proc", sf);
    rc = 0;
  } else if (__isfdkind(fd, kFdZip) || __isfdkind(fd, kFdProc)) {
    rc = enotsup();
  } else if (!IsWindows()) {
    struct stat st;
    if ((rc = sys_fstatfs(fd, &m)) != -1) {
      statfs2cosmo(sf, &m);
      // /dev/shm is a directory of ours on xnu, see devshm-xnu.c
      char *p;
      if (IsXnu() && (p = alloca(1024)) &&
          __sys_fcntl(fd, 50 /* F_GETPATH */, p) != -1 &&
          strstr(p, "/.ape-devshm"))
        sf->f_type = 0x01021994;
    } else if (IsXnu() && errno == EINVAL && !fstat(fd, &st) &&
               (S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode))) {
      // pipes and sockets sit on linux's pipefs and sockfs
      bzero(sf, sizeof(*sf));
      sf->f_type = S_ISSOCK(st.st_mode) ? 0x534f434b : 0x50495045;
      sf->f_bsize = sf->f_frsize = getpagesize();
      sf->f_namelen = 255;
      rc = 0;
    }
  } else if (__isfdopen(fd)) {
    struct Fd *f = __get_pib()->fds.p + fd;
    if (f->kind == kFdSocket || (f->mode & 0170000) == 0010000) {
      // pipes and sockets sit on linux's pipefs and sockfs
      bzero(sf, sizeof(*sf));
      sf->f_type = f->kind == kFdSocket ? 0x534f434b : 0x50495045;
      sf->f_bsize = sf->f_frsize = 4096;
      sf->f_namelen = 255;
      rc = 0;
    } else {
      rc = sys_fstatfs_nt(f->handle, sf);
    }
  } else {
    rc = ebadf();
  }

  END_CANCELATION_POINT;
  STRACE("fstatfs(%d, [%s]) → %d% m", fd, DescribeStatfs(rc, sf));
  return rc;
}

__weak_reference(fstatfs, fstatfs64);
