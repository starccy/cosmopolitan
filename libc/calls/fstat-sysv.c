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
#include "libc/calls/struct/metastat.internal.h"
#include "libc/calls/struct/stat.internal.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/calls/calls.h"
#include "libc/sysv/consts/s.h"

// the two ends of a pipe are one inode on linux. xnu numbers each end
// by its handle, and proc_info knows the other's: the smaller is the
// pair's. a named fifo has a device, an anonymous pipe hasn't
static void PipeIno(int fd, struct stat *st) {
  uint64_t pi[23];  // proc_fileinfo, vinfo_stat, handle, peer, status
  int e = errno;
  if (sys_proc_info(3 /* PIDFDINFO */, getpid(), 6 /* PIPEINFO */, fd, pi,
                    sizeof(pi)) >= 176 &&
      pi[21] && pi[21] < st->st_ino)
    st->st_ino = pi[21];
  errno = e;
}

int32_t sys_fstat(int32_t fd, struct stat *st) {
  void *p;
  union metastat ms;
  if (st) {
    p = &ms;
  } else {
    p = 0;
  }
  if (__sys_fstat(fd, p) != -1) {
    __stat2cosmo(st, &ms);
    if (IsXnu() && st && S_ISFIFO(st->st_mode) && !st->st_dev)
      PipeIno(fd, st);
    return 0;
  } else {
    return -1;
  }
}
