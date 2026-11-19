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
#include "libc/calls/syscall_support-sysv.internal.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/struct/stat.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/dce.h"
#include "libc/limits.h"
#include "libc/errno.h"
#include "libc/fmt/itoa.h"
#include "libc/intrin/describeflags.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/weaken.h"
#include "libc/log/log.h"
#include "libc/mem/alloca.h"
#include "libc/runtime/zipos.internal.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/at.h"
#include "libc/sysv/consts/s.h"
#include "libc/sysv/errfuns.h"
#include "libc/procfs/procfs.internal.h"

static inline const char *__strace_fstatat_flags(char buf[12], int flags) {
  if (flags == AT_SYMLINK_NOFOLLOW)
    return "AT_SYMLINK_NOFOLLOW";
  FormatInt32(buf, flags);
  return buf;
}

/**
 * Returns information about thing.
 *
 * On Windows, this implementation changes the file access time.
 *
 * On Windows, this implementation always sets `st_uid` and `st_gid` to
 * `getuid()` and `getgid()`. Anyone who relies upon the information to
 * secure a multi-tenant personal computer should consider improving it
 * and further note that the `st_mode` group / other bits will be clear
 *
 * @param dirfd is normally `AT_FDCWD` but if it's an open directory and
 *     file is a relative path, then `path` becomes relative to `dirfd`
 * @param st is where the result is stored
 * @param flags can have `AT_SYMLINK_NOFOLLOW`
 * @raise EACCES if denied access to component in path prefix
 * @raise EIO if i/o error occurred while reading from filesystem
 * @raise ELOOP if a symbolic link loop exists in `path`
 * @raise ENAMETOOLONG if a component in `path` exceeds `NAME_MAX`
 * @raise ENOENT on empty string or if component in path doesn't exist
 * @raise ENOTDIR if a parent component existed that wasn't a directory
 * @raise EILSEQ if `path` contains illegal UTF-8 sequences (Windows/MacOS)
 * @raise ENOTDIR if `path` is relative and `dirfd` isn't an open directory
 * @raise ENOEXEC if `path` is a zip path and this executable isn't a zip file
 * @raise ENOMEM if insufficient memory was available to the implementation
 * @raise EILSEQ on Windows if `path` has bad utf-8 of control characters
 * @raise ELOOP may ahappen if `SYMLOOP_MAX` symlinks were dereferenced
 * @raise ENAMETOOLONG if resolved `path` exceeded `PATH_MAX`
 * @raise EFAULT if `path` or `st` point to invalid memory
 * @raise EINVAL if `flags` has unsupported bits
 * @return 0 on success, or -1 w/ errno
 * @see S_ISDIR(st.st_mode), S_ISREG()
 * @asyncsignalsafe
 * @vforksafe
 */
int fstatat(int dirfd, const char *path, struct stat *st, int flags) {
  int rc = __fstatat_plain(dirfd, path, st, flags);
  if (rc == -1 && IsWindows() && errno == ENOENT) {
    char buf[PATH_MAX];
    if (__exe_suffix_nt(dirfd, path, buf, __exe_miss_dir_nt()))
      rc = __fstatat_plain(dirfd, buf, st, flags);
  }
  return rc;
}

// fstatat() without the executable suffix retry
int __fstatat_plain(int dirfd, const char *path, struct stat *st, int flags) {
  // execve() depends on this
  int rc;
  int e0 = errno;
  struct ZiposUri zipname;
  int zr;
  char zbuf[ZIPOS_PATH_MAX + 8];
  if (flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH | AT_NO_AUTOMOUNT)) {
    rc = einval();
  } else if (kisdangerous(path) || kisdangerous(st)) {
    rc = efault();
  } else if ((flags & AT_EMPTY_PATH) && !*path) {
    // the descriptor itself, the way linux reads an empty path
    if (dirfd == AT_FDCWD) {
      rc = __fstatat_plain(dirfd, ".", st, flags & ~AT_EMPTY_PATH);
    } else {
      rc = fstat(dirfd, st);
    }
  } else if (_weaken(__procfs_stat) &&
             (rc = _weaken(__procfs_stat)(dirfd, path, st, flags)) != -2) {
    // the /proc emulation answered
  } else if ((zr = __zipos_resolve(&dirfd, &path, zbuf, sizeof(zbuf),
                                   &zipname)) == -1) {
    rc = -1;
  } else if (zr) {
    rc = _weaken(__zipos_stat)(&zipname, st);
  } else if (IsLinux() || IsXnu() || IsFreebsd() || IsOpenbsd() || IsNetbsd()) {
    char pts[64];
    if (IsXnu() && __ptsname_xnu(path, pts))
      path = pts;
    if (IsXnu())
      path = __xnu_devshm(path, alloca(1024), 1024);
    rc = sys_fstatat(dirfd, path, st, flags);
    // a path past xnu's 1024 bytes that linux would take
    if (rc == -1 && IsXnu() && errno == ENAMETOOLONG &&
        strlen(path) < PATH_MAX) {
      char *shortp = alloca(1024);
      if (!__xnu_shorten_path(dirfd, path, !!(flags & AT_SYMLINK_NOFOLLOW),
                              shortp))
        rc = sys_fstatat(dirfd, shortp, st, flags);
    }
    // a symbolic link's mode is always 0777 on linux
    if (!rc && IsXnu() && S_ISLNK(st->st_mode))
      st->st_mode |= 0777;
    if (rc == -1 && IsXnu() && _weaken(__procfs_stat) &&
        !(flags & AT_SYMLINK_NOFOLLOW) &&
        (errno == ENOENT || errno == ENOTDIR)) {
      // a link into a virtual tree, which the kernel can't resolve
      int e = errno;
      char next[PATH_MAX];
      int r = __follow_link(dirfd, path, errno == ENOTDIR, next);
      if (r == 1) {
        if (__follow_link_depth < 40) {
          ++__follow_link_depth;
          rc = fstatat(dirfd, next, st, flags);
          --__follow_link_depth;
          if (!rc)
            errno = e0;
        } else {
          rc = eloop();
        }
      } else if (r == 0) {
        errno = e;
      }
    }
  } else if (IsWindows()) {
    rc = sys_fstatat_nt(dirfd, path, st, flags);
  } else {
    rc = enosys();
  }
  STRACE("fstatat(%s, %#s, [%s], %s) → %d% m", DescribeDirfd(dirfd), path,
         DescribeStat(rc, st), __strace_fstatat_flags(alloca(12), flags), rc);
  return rc;
}

__weak_reference(fstatat, fstatat64);
