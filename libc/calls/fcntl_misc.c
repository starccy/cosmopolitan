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
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/intrin/kprintf.h"
#include "libc/runtime/runtime.h"
#include "libc/limits.h"
#include "libc/errno.h"
#include "libc/intrin/describeflags.h"
#include "libc/intrin/strace.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/errfuns.h"
#include "libc/calls/fasync.internal.h"
#include "libc/calls/internal.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/pipesz.internal.h"
#include "libc/nt/enum/filetype.h"
#include "libc/nt/files.h"
#include "libc/calls/calls.h"
#include "libc/calls/struct/stat.h"
#include "libc/sysv/consts/s.h"
#include "libc/sysv/pib.h"

int __fcntl_misc(int fd, int cmd, ...) {
  int rc;
  va_list va;
  uintptr_t arg;
  va_start(va, cmd);
  arg = va_arg(va, uintptr_t);
  va_end(va);
  if (IsWindows() && (cmd == F_GETPIPE_SZ || cmd == F_SETPIPE_SZ)) {
    rc = __pipe_fcntl_sz_nt(fd, cmd, arg);
  } else if (IsXnu() && (cmd == F_GETPIPE_SZ || cmd == F_SETPIPE_SZ)) {
    // a pipe grows to 64kb for a big write and no further. a named fifo
    // is a unix socket pair underneath and holds 8kb
    struct stat st;
    if (fstat(fd, &st) == -1) {
      rc = -1;
    } else if (!S_ISFIFO(st.st_mode)) {
      rc = ebadf();
    } else if (cmd == F_SETPIPE_SZ && arg > 1u << 31) {
      rc = einval();  // past what linux rounds up to a power of two
    } else {
      int cap = st.st_dev ? 8192 : 65536;
      rc = cmd == F_GETPIPE_SZ || arg <= cap ? cap : eperm();
    }
  } else if (IsWindows() && (cmd == F_SETOWN || cmd == F_GETOWN ||
                             cmd == F_SETOWN_EX || cmd == F_GETOWN_EX ||
                             cmd == F_SETSIG || cmd == F_GETSIG)) {
    rc = __fasync_fcntl(fd, cmd, arg);
  } else if (IsWindows() || IsMetal()) {
    rc = einval();
  } else if (IsXnu() && (cmd == F_SETOWN || cmd == F_GETOWN ||
                          cmd == F_SETOWN_EX || cmd == F_GETOWN_EX ||
                          cmd == F_SETSIG || cmd == F_GETSIG)) {
    rc = __fasync_fcntl_xnu(fd, cmd, arg);
  } else if (!IsLinux() && (cmd == F_SETSIG || cmd == F_GETSIG ||
                            cmd == F_SETOWN_EX || cmd == F_GETOWN_EX)) {
    rc = einval();
  } else {
    rc = __sys_fcntl(fd, cmd, arg);
  }
  STRACE("fcntl(%d, %s, %ld) → %d% m", fd, DescribeFcntlCmd(cmd), arg, rc);
  return rc;
}
