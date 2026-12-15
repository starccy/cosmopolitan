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
#include "libc/calls/fifo.internal.h"
#include "libc/intrin/weaken.h"
#include "libc/calls/calls.h"
#include "libc/sysv/consts/o.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/calls/syscall_support-sysv.internal.h"
#include "libc/dce.h"
#include "libc/str/str.h"
#include "libc/limits.h"
#include "libc/calls/internal.h"
#include "libc/errno.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/strace.h"
#include "libc/sysv/consts/at.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/s.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/consts/in.h"

/**
 * Creates filesystem inode.
 *
 * @param mode is octal mode, e.g. 0600; needs to be or'd with one of:
 *     S_IFDIR: directory
 *     S_IFIFO: named pipe
 *     S_IFREG: regular file
 *    S_IFSOCK: named socket
 *     S_IFBLK: block device (root has authorization)
 *     S_IFCHR: character device (root has authorization)
 * @param dev it's complicated
 * @return 0 on success, or -1 w/ errno
 * @asyncsignalsafe
 */
int mknod(const char *path, uint32_t mode, uint64_t dev) {
  int e, rc;
  char devshm[PATH_MAX];
  path = __xnu_devshm(path, devshm, sizeof(devshm));
  if (!IsLinux() && ((mode & S_IFMT) == S_IFREG || !(mode & S_IFMT))) {
    // made with open(), which isn't an open to inotify
    ++__ino_going;
    __inotify_busy = true;
    if ((rc = open(path, O_WRONLY | O_CREAT | O_EXCL, mode & ~S_IFMT)) != -1) {
      close(rc);
      rc = 0;
    }
    __inotify_busy = false;
    if (!rc && __inotify_watching && _weaken(__ino_path))
      _weaken(__ino_path)(AT_FDCWD, path, IN_CREATE, true);
    --__ino_going;
    return rc;
  }
  if ((mode & S_IFMT) == S_IFDIR)
    return eperm();
  if (kisdangerous(path)) {
    rc = efault();
  } else if (__is_evil_path(path)) {
    rc = eilseq();
  } else if (IsXnu() && (mode & S_IFMT) == S_IFIFO) {
    // xnu's mknod() wants root for a fifo too; mkfifo() doesn't
    rc = sys_mkfifo(path, mode & 07777);
  } else if (IsXnu() && (mode & S_IFMT) == S_IFSOCK &&
             _weaken(__mknod_socket_xnu)) {
    rc = _weaken(__mknod_socket_xnu)(path, mode);
  } else if (!IsWindows()) {
    // TODO(jart): Whys there code out there w/ S_xxx passed via dev?
    e = errno;
    rc = sys_mknod(path, mode, dev);
    if (rc == -1 && errno == ENOSYS) {
      errno = e;
      rc = sys_mknodat(__dirfd2host(AT_FDCWD), path, mode, dev);
    }
  } else if ((mode & S_IFMT) == S_IFIFO) {
    rc = __mkfifo_nt(AT_FDCWD, path, mode);
  } else {
    rc = enosys();
  }
  STRACE("mknod(%#s, %#o, %#lx) → %d% m", path, mode, dev, rc);
  return rc;
}
