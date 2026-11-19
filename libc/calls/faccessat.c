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
#include "libc/calls/exesuffix.internal.h"
#include "libc/limits.h"
#include "libc/calls/internal.h"
#include "libc/calls/syscall-nt.internal.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/fmt/itoa.h"
#include "libc/intrin/describeflags.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/weaken.h"
#include "libc/mem/alloca.h"
#include "libc/runtime/zipos.internal.h"
#include "libc/sysv/consts/at.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/ok.h"
#include "libc/sysv/errfuns.h"
#include "libc/procfs/procfs.internal.h"

#define DescribeAccessMode(amode) _DescribeAccessMode(alloca(13), amode)
static char *_DescribeAccessMode(char buf[13], int amode) {
  switch (amode) {
    case F_OK:
      return "F_OK";
    case R_OK:
      return "R_OK";
    case W_OK:
      return "W_OK";
    case X_OK:
      return "X_OK";
    case R_OK | W_OK:
      return "R_OK|W_OK";
    case R_OK | X_OK:
      return "R_OK|X_OK";
    case W_OK | X_OK:
      return "W_OK|X_OK";
    case R_OK | W_OK | X_OK:
      return "R_OK|W_OK|X_OK";
    default:
      FormatOctal32(buf, amode, true);
      return buf;
  }
}

/**
 * Checks if effective user can access path in particular ways.
 *
 * @param dirfd is normally AT_FDCWD but if it's an open directory and
 *     file is a relative path, then file is opened relative to dirfd
 * @param path is a filename or directory
 * @param amode can be `F_OK` or a mixture of `R_OK`, `W_OK`, and `X_OK`
 * @param flags can have `AT_EACCESS` and/or `AT_SYMLINK_NOFOLLOW`
 * @return 0 if ok, or -1 and sets errno
 * @raise EINVAL if `amode` or `flags` had invalid values
 * @raise EINVAL if `AT_SYMLINK_NOFOLLOW` is used on FreeBSD
 * @raise EPERM if pledge() is in play without rpath promise
 * @raise EACCES if access for requested `amode` would be denied
 * @raise ENOTDIR if a directory component in `path` exists as non-directory
 * @raise EILSEQ on Windows if `path` has bad utf-8 of control characters
 * @raise ENOENT if component of `path` doesn't exist or `path` is empty
 * @note on Linux `flags` is only supported on Linux 5.8+
 * @asyncsignalsafe
 */
int faccessat(int dirfd, const char *path, int amode, int flags) {
  int rc = __faccessat_plain(dirfd, path, amode, flags);
  if (rc == -1 && IsWindows() && errno == ENOENT) {
    char buf[PATH_MAX];
    if (__exe_suffix_nt(dirfd, path, buf, __exe_miss_dir_nt()))
      rc = __faccessat_plain(dirfd, buf, amode, flags);
  }
  return rc;
}

// faccessat() without the executable suffix retry
int __faccessat_plain(int dirfd, const char *path, int amode, int flags) {
  int e, rc;
  struct ZiposUri zipname;
  int zr;
  char zbuf[ZIPOS_PATH_MAX + 8];
  if (kisdangerous(path)) {
    rc = efault();
  } else if ((flags & ~(AT_SYMLINK_NOFOLLOW | AT_EACCESS)) ||
             !(amode == F_OK || !(amode & ~(R_OK | W_OK | X_OK)))) {
    rc = einval();
  } else if (_weaken(__procfs_access) &&
             (rc = _weaken(__procfs_access)(dirfd, path, amode)) != -2) {
    // the /proc emulation answered
  } else if ((zr = __zipos_resolve(&dirfd, &path, zbuf, sizeof(zbuf),
                                   &zipname)) == -1) {
    rc = -1;
  } else if (zr) {
    rc = _weaken(__zipos_access)(&zipname, amode);
  } else if (!IsWindows()) {
    e = errno;
    if (!flags)
      goto NoFlags;
    if ((rc = sys_faccessat2(dirfd, path, amode, flags)) == -1) {
      if (errno == ENOSYS) {
        errno = e;
      NoFlags:
        rc = sys_faccessat(__dirfd2host(dirfd), path, amode,
                           __faccessat2host(flags));
      }
    }
  } else {
    rc = sys_faccessat_nt(dirfd, path, amode, flags);
  }
  STRACE("faccessat(%s, %#s, %s, %#x) → %d% m", DescribeDirfd(dirfd), path,
         DescribeAccessMode(amode), flags, rc);
  return rc;
}
