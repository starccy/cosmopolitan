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
#include "libc/calls/internal.h"
#include "libc/calls/pty.internal.h"
#include "libc/intrin/weaken.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/calls/struct/stat.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/errno.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/kprintf.h"
#include "libc/limits.h"
#include "libc/nt/createfile.h"
#include "libc/nt/enum/accessmask.h"
#include "libc/nt/enum/creationdisposition.h"
#include "libc/nt/enum/fileflagandattributes.h"
#include "libc/nt/enum/filesharemode.h"
#include "libc/nt/enum/status.h"
#include "libc/nt/errors.h"
#include "libc/nt/ntdll.h"
#include "libc/nt/process.h"
#include "libc/nt/runtime.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/at.h"
#include "libc/sysv/consts/fileno.h"
#include "libc/sysv/consts/s.h"
#include "libc/sysv/errfuns.h"

static int Atoi(const char *str) {
  int c;
  unsigned x = 0;
  if (!*str)
    return -1;
  while ((c = *str++)) {
    if ('0' <= c && c <= '9') {
      x *= 10;
      x += c - '0';
    } else {
      return -1;
    }
  }
  return x;
}

// whether the last component is . or .. or the path ends in a slash;
// those name the directory itself, never a link to it
textwindows static bool NamesDirectoryItself(const char *path) {
  size_t n = strlen(path);
  if (!n)
    return false;
  if (path[n - 1] == '/' || path[n - 1] == '\\')
    return true;
  const char *b = path + n;
  while (b > path && b[-1] != '/' && b[-1] != '\\')
    --b;
  return b[0] == '.' && (!b[1] || (b[1] == '.' && !b[2]));
}

textwindows int sys_fstatat_nt(int dirfd, const char *path, struct stat *st,
                               int flags) {

  if ((flags & AT_SYMLINK_NOFOLLOW) && NamesDirectoryItself(path))
    flags &= ~AT_SYMLINK_NOFOLLOW;

  // the devices open-nt.c makes up, answered the same way here
  char devbuf[32];
  const char *dev = __devname(path, devbuf);
  if (dev) {
    int fd;
    if (!*dev) {
      return sys_fstat_nt_devdir(1, st);
    } else if (!strcmp(dev, "pts")) {
      return sys_fstat_nt_devdir(2, st);
    } else if (!strcmp(dev, "fd")) {
      return sys_fstat_nt_devdir(3, st);
    } else if (!strcmp(dev, "tty")) {
      return sys_fstat_nt_char(kFdConsole, st);
    } else if (!strcmp(dev, "null")) {
      return sys_fstat_nt_char(kFdDevNull, st);
    } else if (!strcmp(dev, "ptmx") && _weaken(__pty_stat_node_nt)) {
      return _weaken(__pty_stat_node_nt)(-1, st);
    } else if (!strcmp(dev, "random") || !strcmp(dev, "urandom") ||
               !strcmp(dev, "zero") || !strcmp(dev, "full") ||
               !strcmp(dev, "ptmx")) {
      return sys_fstat_nt_char(kFdDevRandom, st);
    } else if (!strcmp(dev, "stdin")) {
      fd = STDIN_FILENO;
    } else if (!strcmp(dev, "stdout")) {
      fd = STDOUT_FILENO;
    } else if (!strcmp(dev, "stderr")) {
      fd = STDERR_FILENO;
    } else if (startswith(dev, "fd/")) {
      fd = Atoi(dev + 3);
    } else if (startswith(dev, "pts/") && _weaken(__pty_exists_nt)) {
      if ((fd = Atoi(dev + 4)) != -1 && _weaken(__pty_exists_nt)(fd))
        return _weaken(__pty_stat_node_nt)(fd, st);
      return enoent();
    } else {
      fd = -2;  // a name that isn't ours
    }
    if (fd != -2) {
      if (fd == -1 || !__isfdopen(fd))
        return enoent();
      return sys_fstat_nt(fd, st);
    }
  }

  // convert path from utf-8 to utf-16
  uint16_t path16[PATH_MAX];
  if (__mkntpathat(dirfd, path, path16) == -1)
    return -1;

  // open the file for its attributes. a data open is what makes a
  // network share acquire a lease, tens of milliseconds per file the
  // first time; the attributes come without one. the first two bytes
  // decide the executable bit of a regular file whose name does not, so
  // such a name gets data access too, except on a share, where it gets
  // a second, data, open below once it's known to be a regular file
  int rc;
  int64_t fh;
  int e0 = errno;
  bool follow = false;
  uint32_t dwShareMode =
      kNtFileShareRead | kNtFileShareWrite | kNtFileShareDelete;
  int byname = IsWindowsExecutableName(path16);
  bool share = path16[0] == '\\' && path16[1] == '\\' &&
               !(path16[2] == '?' && path16[3] == '\\' && path16[4] &&
                 path16[5] == ':');
  // the extended attributes hold the mode, see lxmode-nt.c
  uint32_t dwAccess = kNtFileReadAttributes | kNtFileReadEa |
                      (byname == -1 && !share ? kNtFileReadData : 0);
  // the last component is opened as itself first, even when it's to
  // be followed: a name that isn't there is then known not to be a link
  // windows couldn't follow without asking again, and a link is opened
  // a second time, followed
  bool linkfirst = !(flags & AT_SYMLINK_NOFOLLOW);
  bool sawlink = false;
  int lxstate;
  BLOCK_SIGNALS;
TryAgain:
  if ((fh = CreateFile(
           path16, dwAccess, dwShareMode, 0, kNtOpenExisting,
           kNtFileAttributeNormal | kNtFileFlagBackupSemantics |
               ((flags & AT_SYMLINK_NOFOLLOW) || linkfirst
                    ? kNtFileFlagOpenReparsePoint
                    : 0),
           0)) != -1) {
    rc = sys_fstat_nt_handle_lx(fh, path16, byname == 1, st, 0444, &lxstate);
    if (linkfirst && !rc && S_ISLNK(st->st_mode)) {
      CloseHandle(fh);
      linkfirst = false;
      sawlink = true;
      goto TryAgain;
    }
    bool sniff = !rc && byname == -1 && lxstate != 3 &&
                 S_ISREG(st->st_mode) && !(st->st_mode & 0111);
    if (sniff && (dwAccess & kNtFileReadData)) {
      if (IsWindowsExecutableHandle(fh, path16, true))
        st->st_mode |= 0111;
      CloseHandle(fh);
    } else {
      CloseHandle(fh);
      if (sniff && share &&
          (fh = CreateFile(path16, kNtFileGenericRead, dwShareMode, 0,
                           kNtOpenExisting,
                           kNtFileAttributeNormal | kNtFileFlagBackupSemantics,
                           0)) != -1) {
        if (IsWindowsExecutable(fh, path16))
          st->st_mode |= 0111;
        CloseHandle(fh);
      }
    }
  } else {
    uint32_t dwErrorCode = GetLastError();
    // a file being deleted is gone as far as linux is concerned
    if (dwErrorCode == kNtErrorAccessDenied &&
        RtlGetLastNtStatus() == kNtStatusDeletePending) {
      dwErrorCode = kNtErrorFileNotFound;
      SetLastError(dwErrorCode);
    }
    // one whose data may not be read is asked without, and so is one
    // whose extended attributes may not be. what can't be read can't be
    // sniffed either
    if (dwErrorCode == kNtErrorAccessDenied && (dwAccess & kNtFileReadData)) {
      dwAccess &= ~kNtFileReadData;
      goto TryAgain;
    }
    if (dwErrorCode == kNtErrorAccessDenied && (dwAccess & kNtFileReadEa)) {
      dwAccess = kNtFileReadAttributes;
      goto TryAgain;
    }
    if (!(flags & AT_SYMLINK_NOFOLLOW) &&
               dwErrorCode == kNtErrorCantAccessFile) {
      // ERROR_CANT_ACCESS_FILE (1920) usually means that the I/O system
      // a WSL symlink is accessed from WIN32 API. Falling back with the
      // failed to traverse a filesystem reparse point. For example when
      // details of the link itself is better than providing nothing. It
      // should never be like this on UNIX but Windows gets a bit screwy
      flags |= AT_SYMLINK_NOFOLLOW;
      goto TryAgain;
    } else {
      rc = __fix_enotdir(__winerr(), path16);
      // a missing last component asked about as itself is no link; a
      // missing parent may be one, which "not a directory" points to
      follow = !(flags & AT_SYMLINK_NOFOLLOW) &&
               (dwErrorCode == kNtErrorFileNotFound ||
                dwErrorCode == kNtErrorPathNotFound) &&
               (!linkfirst || errno == ENOTDIR);
    }
  }
  ALLOW_SIGNALS;
  if (follow) {
    // a link into a virtual tree, which windows can't resolve
    int e = errno;
    char next[PATH_MAX];
    int r = __follow_link_nt(dirfd, path, errno == ENOTDIR, next);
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
    } else {
      rc = -1;
    }
  }
  // the suffix retry reads the last error, see exesuffix-nt.c:
  // ERROR_FILE_NOT_FOUND says the directory is there and the name isn't,
  // a missing name reached through a link leaves another one
  if (rc == -1 && errno == ENOENT && (sawlink || follow))
    SetLastError(kNtErrorCantResolveFilename);
  return rc;
}
