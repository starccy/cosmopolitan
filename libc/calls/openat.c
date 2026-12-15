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
#include "libc/assert.h"
#include "libc/calls/calls.h"
#include "libc/calls/cp.internal.h"
#include "libc/calls/internal.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/struct/stat.h"
#include "libc/sysv/consts/s.h"
#include "libc/calls/syscall-nt.internal.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/calls/syscall_support-sysv.internal.h"
#include "libc/dce.h"
#include "libc/limits.h"
#include "libc/errno.h"
#include "libc/fmt/itoa.h"
#include "libc/intrin/describeflags.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/weaken.h"
#include "libc/log/log.h"
#include "libc/runtime/runtime.h"
#include "libc/runtime/zipos.internal.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/at.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/errfuns.h"
#include "libc/procfs/procfs.internal.h"

/**
 * Opens file.
 *
 * Here's an example of how a file can be created:
 *
 *     int fd = openat(AT_FDCWD, "hi.txt", O_CREAT | O_WRONLY | O_TRUNC, 0644);
 *     write(fd, "hello\n", 6);
 *     close(fd);
 *
 * Here's an example of how that file could read back into memory:
 *
 *     char data[513] = {0};
 *     int fd = openat(AT_FDCWD, "hi.txt", O_RDONLY);
 *     read(fd, data, 512);
 *     close(fd);
 *     assert(!strcmp(data, "hello\n"));
 *
 * If your main() source file has this statement:
 *
 *     __static_yoink("zipos");
 *
 * Then you can read zip assets by adding a `"/zip/..."` prefix to `path`, e.g.
 *
 *     // run `zip program.com hi.txt` beforehand
 *     openat(AT_FDCWD, "/zip/hi.txt", O_RDONLY);
 *
 * Cosmopolitan uses tricks like `/C/Windows` to make UNIX-like
 * filesystem paths possible on Windows. To understand better how this
 * works, read the documentation for __mkntpath() and __getcosmosdrive().
 *
 * On Windows, Cosmopolitan emulates the following device files, which
 * must be specified as an absolute case-sensitive UNIX style path:
 *
 * - `/dev/null` using `CreateFile(u"NUL")`
 * - `/dev/random` using ProcessPrng()
 * - `/dev/urandom` using ProcessPrng()
 * - `/dev/zero`, reading zeros
 * - `/dev/stdin` using `dup(0)`
 * - `/dev/stdout` using `dup(1)`
 * - `/dev/stderr` using `dup(2)`
 * - `/dev/fd/x` using `dup(x)`
 *
 * To prevent the most outrageously evil kinds of files from being
 * created, this wrapper may raise `EILSEQ` in some cases when When
 * `O_CREAT` is used, and the file doesn't currently exist. You're not
 * allowed to create a file with a newline character. You're also not
 * allowed to create a filename that has malformed or overlong utf-8
 * sequences. However you can still operate on ones that do exist.
 *
 * @param dirfd is normally `AT_FDCWD` but if it's an open directory and
 *     `path` names a relative path then it's opened relative to `dirfd`
 * @param path is a UTF-8 string naming a filesystem entity
 * @param flags must have one of the following under the `O_ACCMODE` bits:
 *     - `O_RDONLY`     to open `path` for reading only
 *     - `O_WRONLY`     to open `path` for writing
 *     - `O_RDWR`       to open `path` for reading and writing
 *     The following may optionally be bitwise or'd into `flags`:
 *     - `O_CREAT`      create file if it doesn't exist
 *     - `O_TRUNC`      automatic `ftruncate(fd,0)` if exists (atomic on unix)
 *     - `O_CLOEXEC`    automatic close() upon execve()
 *     - `O_EXCL`       exclusive access (see below)
 *     - `O_APPEND`     open file for appending only
 *     - `O_NOFOLLOW`   fail with ELOOP if it's a symlink
 *     - `O_NONBLOCK`   asks read/write to fail with `EAGAIN` rather than block
 *     - `O_UNLINK`     delete file automatically on close
 *     - `O_NOCTTY`     prevents `path` from becoming the controlling terminal
 *     - `O_DIRECTORY`  advisory feature for avoiding accidentally opening files
 *     - `O_SYNC`       makes file operations synchronize appropriately
 *     - `O_DSYNC`      makes write() flush data asap (10x-1000x slower!)
 *     - `O_RSYNC`      makes read() flush data asap (10x-1000x slower!)
 *     - `O_DIRECT`     bypass kernel cache when doing read/write (10x slower!)
 *     - `O_NOATIME`    don't record access time (zero on non-Linux)
 *     There are three regular combinations for the above flags:
 *     - `O_RDONLY`: Opens existing file for reading. If it doesn't
 *       exist then nil is returned and errno will be `ENOENT` (or in
 *       some other cases `ENOTDIR`).
 *     - `O_WRONLY|O_CREAT|O_TRUNC`: Creates file. If it already
 *       exists, then the existing copy is destroyed and the opened
 *       file will start off with a length of zero. This is the
 *       behavior of the traditional creat() system call.
 *     - `O_WRONLY|O_CREAT|O_EXCL`: Create file only if doesn't exist
 *       already. If it does exist then `nil` is returned along with
 *       `errno` set to `EEXIST`.
 * @param mode is an octal user/group/other permission signifier that's
 *     ignored if `O_CREAT` isn't passed in `flags`; when creating files
 *     you'll usually want `mode` to be `0644` which enables global read
 *     and only permits the owner to write; or when creating executables
 *     you'll usually want `mode` to be `0755` which is the same, except
 *     the executable bit is set thrice too
 * @return file descriptor (which needs to be close()'d), or -1 w/ errno
 * @raise EPERM if pledge() is in play w/o appropriate rpath/wpath/cpath
 * @raise EPERM if `mode & 07000` is not authorized or nonzero on Windows
 * @raise EACCES if unveil() is in play and didn't unveil your `path` path
 * @raise EACCES if we don't have permission to search a component of `path`
 * @raise EACCES if file exists but requested `flags & O_ACCMODE` was denied
 * @raise EACCES if file doesn't exist and parent dir lacks write permissions
 * @raise EACCES if `O_TRUNC` was specified in `flags` but writing was denied
 * @raise ENOTSUP if `path` is on zip file system and `dirfd` isn't `AT_FDCWD`
 * @raise ENOEXEC if `path` is a zip path and this executable isn't a zip file
 * @raise ENOTDIR if a directory component in `path` exists as non-directory
 * @raise ENOTDIR if `path` ends with a trailing slash and refers to a file
 * @raise ENOTDIR if `path` is relative and `dirfd` isn't an open directory
 * @raise ENOTDIR if `path` isn't a directory and `O_DIRECTORY` was passed
 * @raise EILSEQ if creating file and last component of `path` had newline
 * @raise EILSEQ if creating and last component had trailing dots or spaces
 * @raise EILSEQ on Windows if `path` has bad utf-8 of control characters
 * @raise EROFS when writing is requested w/ `path` on read-only filesystem
 * @raise ENAMETOOLONG if symlink-resolved `path` length exceeds `PATH_MAX`
 * @raise ENAMETOOLONG if component in `path` exists longer than `NAME_MAX`
 * @raise ENOTSUP if `path` is on zip file system and process is vfork()'d
 * @raise ENOSPC if file system is full when `path` would be `O_CREAT`ed
 * @raise EINTR if we needed to block and a signal was delivered instead
 * @raise EEXIST if `O_CREAT|O_EXCL` are used and `path` already existed
 * @raise EINVAL if ASCII control codes are used in `path` on Windows
 * @raise EINVAL if `O_UNLINK` is used without `O_CREAT|O_EXCL`
 * @raise EINVAL if `flags` contains unsupported bits
 * @raise ECANCELED if thread was cancelled in masked mode
 * @raise ENOENT if `path` doesn't exist when `O_CREAT` isn't in `flags`
 * @raise ENOENT if `path` points to a string that's empty
 * @raise ENOMEM if insufficient memory was available to implementation
 * @raise EMFILE if process `RLIMIT_NOFILE` has been reached
 * @raise ENFILE if system-wide file limit has been reached
 * @raise EOPNOTSUPP if `path` names a named socket
 * @raise EFAULT if `path` points to invalid memory
 * @raise ETXTBSY if writing is requested on `path` that's being executed
 * @raise ELOOP if `flags` had `O_NOFOLLOW` and `path` is a symbolic link
 * @raise ELOOP if a loop was detected resolving components of `path`
 * @raise EISDIR if writing is requested and `path` names a directory
 * @cancelationpoint
 * @asyncsignalsafe
 * @restartable
 * @vforksafe
 */
int openat(int dirfd, const char *path, int flags, ...) {
  int rc;
  int e0 = errno;
  va_list va;
  unsigned mode;
  struct stat st;
  struct ZiposUri zipname;
  int zr;
  char zbuf[ZIPOS_PATH_MAX + 8];
  va_start(va, flags);
  mode = va_arg(va, unsigned);
  va_end(va);
  BEGIN_CANCELATION_POINT;

  // the kernel's /proc/self/exe is the ape loader, and the other systems
  // have no such file
  if (!kisdangerous(path) && path[0] == '/' && path[1] == 'p' &&
      __is_own_exe_link(path))
    path = GetProgramExecutableName();
  if (kisdangerous(path)) {
    rc = efault();
  } else if ((flags & O_CREAT) && __is_evil_path(path) &&
             fstatat(dirfd, path, &st, AT_SYMLINK_NOFOLLOW)) {
    rc = eilseq();
  } else if ((flags & O_UNLINK) &&
             (flags & (O_CREAT | O_EXCL)) != (O_CREAT | O_EXCL)) {
    // O_UNLINK is a non-standard cosmo extension; we've chosen bits for
    // this magic number which we believe are unlikely to interfere with
    // the bits chosen by operating systems both today and in the future
    // however, due to the risks here and the irregularity of using this
    // feature for anything but temporary files, we are going to prevent
    // the clever use cases for now; please file an issue if you want it
    rc = einval();
  } else if ((zr = __zipos_resolve(&dirfd, &path, zbuf, sizeof(zbuf),
                                   &zipname)) == -1) {
    rc = -1;
  } else if (zr) {
    if (!__vforked) {
      if (_weaken(__zipos_wopen) &&
          ((flags & (O_CREAT | O_TRUNC | O_APPEND)) ||
           (flags & O_ACCMODE) != O_RDONLY)) {
        rc = _weaken(__zipos_wopen)(&zipname, path, flags, mode);
      } else {
        rc = _weaken(__zipos_open)(&zipname, flags);
      }
    } else {
      rc = enotsup();
    }
  } else if (IsLinux() && path[0] == '/' && path[1] == 'p' &&
             (rc = __open_own_cmdline(path, flags)) != -2) {
    // the kernel's copy has the ape loader in front
  } else if (_weaken(__procfs_open) &&
             (rc = _weaken(__procfs_open)(dirfd, path, flags, mode)) != -2) {
    // the /proc emulation answered
    if (rc != -1 && (IsXnu() || IsWindows()) && __inotify_watching)
      __ino_open(rc, dirfd, path, flags, true);
  } else if (IsLinux() || IsXnu() || IsFreebsd() || IsOpenbsd() || IsNetbsd()) {
    // openat unix userspace
    char pts[64];
    if (IsXnu() && __ptsname_xnu(path, pts))
      path = pts;
    if (IsXnu())
      path = __xnu_devshm(path, alloca(1024), 1024);
    // linux's /dev/full, which xnu hasn't, is /dev/zero with a mark that
    // makes writes ENOSPC; and a character device takes O_CREAT and
    // O_TRUNC on linux
    bool full = IsXnu() && !strcmp(path, "/dev/full");
    bool null = IsXnu() && !strcmp(path, "/dev/null");
    if (full)
      path = "/dev/zero";
    if (full || null || (IsXnu() && !strcmp(path, "/dev/zero"))) {
      flags &= ~O_TRUNC;
      if (!(flags & O_EXCL))
        flags &= ~O_CREAT;
    }
    // for the inotify events on a file this process makes, see inoself.c
    bool existed = !IsXnu() || !__inotify_watching || !(flags & O_CREAT) ||
                   !fstatat(dirfd, path, &(struct stat){0}, 0);
    if (!existed)
      ++__ino_going;
    // linux opens a file for neither reading nor writing with O_WRONLY
    // | O_RDWR, which xnu refuses; see __opath_xnu() for the mark
    bool noacc = IsXnu() && (flags & O_ACCMODE) == O_ACCMODE;
    if (noacc)
      flags &= ~O_ACCMODE;
    rc = sys_openat(dirfd, path, flags & ~O_UNLINK, mode);
    if (rc != -1 && noacc) {
      __fds_lock();
      if (__ensurefds_unlocked(rc) != -1)
        __get_pib()->fds.p[rc].xnuopath = 8;
      __fds_unlock();
    }
    if (rc != -1 && IsXnu() && !strcmp(path, "/dev/ptmx"))
      __ptmx_opened_xnu(rc);
    // xnu won't mmap() /dev/zero; the mark lets mmap() map anonymous
    // memory for it, the way linux does
    if (rc != -1 && (full || null || (IsXnu() && !strcmp(path, "/dev/zero")))) {
      __fds_lock();
      if (__ensurefds_unlocked(rc) != -1) {
        __get_pib()->fds.p[rc].devzero = !full && !null;
        __get_pib()->fds.p[rc].devfull = full;
        __get_pib()->fds.p[rc].devnull = null;
      }
      __fds_unlock();
    }
    if (rc != -1 && IsXnu())
      __pts_opened_xnu(rc, path);
    if (rc != -1 && IsXnu() && !(flags & O_NOCTTY))
      __pts_ctty_xnu(rc, path);
    // xnu refuses to open a socket's file with EOPNOTSUPP, linux ENXIO
    if (rc == -1 && IsXnu() && errno == EOPNOTSUPP) {
      struct stat st;
      int e2 = errno;
      if (!fstatat(dirfd, path, &st, 0) && S_ISSOCK(st.st_mode))
        errno = ENXIO;
      else
        errno = e2;
    }
    if (rc == -1 && IsXnu() && _weaken(__procfs_open) &&
        !(flags & (O_CREAT | O_NOFOLLOW)) &&
        (errno == ENOENT || errno == ENOTDIR)) {
      // a link into a virtual tree, which the kernel can't resolve
      int e = errno;
      char next[PATH_MAX];
      int r = __follow_link(dirfd, path, errno == ENOTDIR, next);
      if (r == 1) {
        if (__follow_link_depth < 40) {
          ++__follow_link_depth;
          rc = openat(dirfd, next, flags, mode);
          --__follow_link_depth;
          if (rc != -1)
            errno = e0;
        } else {
          rc = eloop();
        }
      } else if (r == 0) {
        errno = e;
      }
    }
    if (rc != -1) {
      // openat succeeded
      if (IsXnu() && (flags & (O_CREAT | O_ACCMODE | O_DIRECTORY)) == O_CREAT) {
        // xnu opens a directory read only with O_CREAT, linux refuses
        struct stat st;
        if (!fstat(rc, &st) && S_ISDIR(st.st_mode)) {
          sys_close(rc);
          rc = eisdir();
        }
      }
      if (rc != -1 && IsXnu() && (flags & O_DIRECT) && !(flags & _O_PATH)) {
        // linux refuses O_DIRECT on a directory
        struct stat st;
        if (!fstat(rc, &st) && S_ISDIR(st.st_mode)) {
          sys_close(rc);
          rc = einval();
        } else {
          __sys_fcntl(rc, 48 /* F_NOCACHE */, 1);
        }
      }
      if (rc != -1 && IsXnu() && __inotify_watching)
        __ino_open(rc, dirfd, path, flags, existed);
      if (!existed)
        --__ino_going;
      if (rc != -1 && IsXnu() && (flags & _O_PATH)) {
        if (!(flags & O_NONBLOCK))
          __sys_fcntl(rc, F_SETFL, 0);
        __fds_lock();
        if (__ensurefds_unlocked(rc) != -1)
          __get_pib()->fds.p[rc].xnuopath =
              1 | (flags & O_NOFOLLOW ? 2 : 0) | (flags & O_DIRECTORY ? 4 : 0);
        __fds_unlock();
      }
      if (flags & O_UNLINK) {
        // Implement Cosmopolitan O_UNLINK extension for UNIX
        // This cannot fail since we require O_CREAT / O_EXCL
        unassert(!sys_unlinkat(__dirfd2host(dirfd), path, 0));
      }
    } else {
      // openat failed
      if (!existed)
        --__ino_going;
      size_t n;
      if (IsXnu() && (flags & O_CREAT) && errno == ENOENT &&
          (n = strlen(path)) > 1 && path[n - 1] == '/' && n < PATH_MAX) {
        // linux says EISDIR for O_CREAT of "name/" in a directory that
        // exists, xnu ENOENT
        char parent[PATH_MAX];
        memcpy(parent, path, n + 1);
        while (n > 1 && parent[n - 1] == '/')
          parent[--n] = 0;
        while (n && parent[n - 1] != '/')
          parent[--n] = 0;
        struct stat st;
        bool isdir = !fstatat(dirfd, n ? parent : ".", &st, 0) &&
                     S_ISDIR(st.st_mode);
        errno = isdir ? EISDIR : ENOENT;
      }
      if (IsFreebsd() && errno == EMLINK) {
        // Address FreeBSD divergence from IEEE Std 1003.1-2008 (POSIX.1)
        // in the case when O_NOFOLLOW is used, but fails due to symlink.
        errno = ELOOP;
      }
      if (IsNetbsd() && errno == EFTYPE) {
        // Address NetBSD divergence from IEEE Std 1003.1-2008 (POSIX.1)
        // in the case when O_NOFOLLOW is used but fails due to symlink.
        errno = ELOOP;
      }
    }
  } else if (IsMetal()) {
    rc = sys_openat_metal(dirfd, path, flags, mode);
  } else if (IsWindows()) {
    // for the inotify events on a file this process makes, see inoself.c
    bool existed = !__inotify_watching || !(flags & O_CREAT) ||
                   !fstatat(dirfd, path, &(struct stat){0}, 0);
    if (!existed)
      ++__ino_going;
    // O_CREAT of "name/" is EISDIR on linux, unless name is a file
    size_t n = strlen(path);
    struct stat st;
    int sr;
    if ((flags & O_CREAT) && n && path[n - 1] == '/' &&
        ((sr = fstatat(dirfd, path, &st, 0)) || S_ISDIR(st.st_mode))) {
      rc = sr && errno == ENOTDIR ? -1 : eisdir();
    } else {
      // a 64-bit kernel marks every open() description with O_LARGEFILE
      rc = sys_open_nt(dirfd, path, flags, mode);
    }
    if (rc != -1 && !(flags & _O_PATH))
      __get_pib()->fds.p[rc].flags |= O_LARGEFILE;
    if (rc != -1 && __inotify_watching)
      __ino_open(rc, dirfd, path, flags, existed);
    if (!existed)
      --__ino_going;
  } else {
    rc = enosys();
  }

  END_CANCELATION_POINT;
  STRACE("openat(%s, %#s, %s%s) → %d% m", DescribeDirfd(dirfd), path,
         DescribeOpenFlags(flags), DescribeOpenMode(flags, mode), rc);
  return rc;
}

__weak_reference(openat, openat64);
