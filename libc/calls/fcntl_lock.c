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
#include "libc/calls/cp.internal.h"
#include "libc/calls/flocks.h"
#include "libc/dce.h"
#include "libc/calls/internal.h"
#include "libc/calls/struct/flock.internal.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/calls/syscall_support-sysv.internal.h"
#include "libc/intrin/describeflags.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/kprintf.h"
#include "libc/nt/enum/fileflagandattributes.h"
#include "libc/nt/enum/filetype.h"
#include "libc/nt/files.h"
#include "libc/nt/struct/byhandlefileinformation.h"
#include "libc/sysv/consts/o.h"
#include "libc/calls/struct/stat.h"
#include "libc/errno.h"
#include "libc/sysv/consts/s.h"
#include "libc/intrin/strace.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/consts/host.internal.h"

__HOSTCONST(int, F_GETLK);
__HOSTCONST(int, F_SETLK);
__HOSTCONST(int, F_SETLKW);

static int lockcmd2host(int cmd) {
  if (cmd == F_GETLK)
    return __host_F_GETLK;
  if (cmd == F_SETLK)
    return __host_F_SETLK;
  if (cmd == F_SETLKW)
    return __host_F_SETLKW;
  // the open file description locks: linux's own numbers, xnu's from
  // its fcntl.h (F_OFD_SETLK 90, F_OFD_SETLKW 91, F_OFD_GETLK 92)
  if (IsXnu())
    return cmd == F_OFD_SETLK ? 90 : cmd == F_OFD_SETLKW ? 91 : 92;
  return cmd;
}
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"

static bool __isdirhandle_nt(int64_t h) {
  struct NtByHandleFileInformation wst;
  return GetFileInformationByHandle(h, &wst) &&
         (wst.dwFileAttributes & kNtFileAttributeDirectory);
}

// linux takes record locks on pipes, sockets and its synthetic files;
// nothing here can hold a range on them, so a lock is granted and a
// query finds the range free
// whether the locks on it go by byte range, which only a disk file's
// do. the handle is asked once: the answer can't change and takes three
// system calls, each dearer than the lock itself
static bool __islockable_nt(struct Fd *f) {
  if (!f->lockable)
    f->lockable = f->kind == kFdFile &&
                          GetFileType(f->handle) == kNtFileTypeDisk &&
                          !__isdirhandle_nt(f->handle)
                      ? 1
                      : 2;
  return f->lockable == 1;
}

static int fcntl_lock_rangeless(struct flock *l, int cmd) {
  bool get = cmd == F_GETLK || cmd == F_OFD_GETLK;
  if (l->l_type != F_RDLCK && l->l_type != F_WRLCK &&
      (l->l_type != F_UNLCK || get))
    return einval();
  if (get)
    l->l_type = F_UNLCK;
  return 0;
}

// a pipe, a fifo or a socket
static bool __israngeless_xnu(int fd) {
  struct stat st;
  int e = errno;
  bool r = !fstat(fd, &st) && (S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode));
  errno = e;
  return r;
}

int __fcntl_lock(int fd, int cmd, ...) {
  int rc;
  va_list va;
  uintptr_t arg;
  va_start(va, cmd);
  arg = va_arg(va, uintptr_t);
  va_end(va);
  if (__isfdkind(fd, kFdZip)) {
    rc = einval();
  } else if (!IsLinux() && !kisdangerous((void *)arg) &&
             (cmd == F_OFD_GETLK || cmd == F_OFD_SETLK ||
              cmd == F_OFD_SETLKW) &&
             ((struct flock *)arg)->l_pid) {
    rc = einval();
  } else if (IsXnu() && (__isfdkind(fd, kFdProc) || __israngeless_xnu(fd))) {
    // xnu locks vnodes of files only, and says EBADF for the rest
    struct flock *l = (struct flock *)arg;
    int acc = __isfdkind(fd, kFdProc) ? __get_pib()->fds.p[fd].flags & O_ACCMODE
                                      : __sys_fcntl(fd, F_GETFL, 0) & 3;
    if (kisdangerous(l)) {
      rc = efault();
    } else if ((l->l_type == F_RDLCK && acc == O_WRONLY) ||
               (l->l_type == F_WRLCK && acc == O_RDONLY)) {
      rc = ebadf();
    } else {
      rc = fcntl_lock_rangeless(l, cmd);
    }
  } else if (!IsWindows()) {
    // the caller's struct is only written to by F_GETLK
    struct flock fl;
    if (kisdangerous((void *)arg)) {
      rc = efault();
    } else {
      fl = *(struct flock *)arg;
      cosmo2flock((uintptr_t)&fl);
      if (cmd == F_SETLKW || cmd == F_OFD_SETLKW) {
        BEGIN_CANCELATION_POINT;
        rc = __sys_fcntl_cp(fd, lockcmd2host(cmd), (uintptr_t)&fl);
        END_CANCELATION_POINT;
      } else {
        rc = __sys_fcntl(fd, lockcmd2host(cmd), (uintptr_t)&fl);
      }
      if (rc != -1 && (cmd == F_GETLK || cmd == F_OFD_GETLK)) {
        flock2cosmo((uintptr_t)&fl);
        *(struct flock *)arg = fl;
      }
    }
  } else if (__isfdopen(fd)) {
    BLOCK_SIGNALS;
    struct Fd *f = __get_pib()->fds.p + fd;
    struct flock *l = (struct flock *)arg;
    int acc = f->flags & O_ACCMODE;
    if (kisdangerous(l)) {
      rc = efault();
    } else if ((f->flags & _O_PATH) ||
               (l->l_type == F_RDLCK && acc == O_WRONLY) ||
               (l->l_type == F_WRLCK && acc == O_RDONLY)) {
      // the lock type needs the matching access
      rc = ebadf();
    } else if (!__islockable_nt(f)) {
      rc = fcntl_lock_rangeless(l, cmd);
    } else if (f->cursor || f->kind == kFdFile) {
      // an append-only file has no cursor, and can still be locked
      rc = __flocks_fcntl(f, fd, cmd, arg, _SigMask);
    } else {
      rc = ebadf();
    }
    ALLOW_SIGNALS;
  } else {
    rc = ebadf();
  }
  STRACE("fcntl(%d, %s, %s) → %d% m", fd, DescribeFcntlCmd(cmd),
         DescribeFlock(cmd, (struct flock *)arg), rc);
  return rc;
}
