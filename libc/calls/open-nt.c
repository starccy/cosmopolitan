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
#include "libc/calls/fifo.internal.h"
#include "libc/intrin/maps.h"
#include "libc/intrin/weaken.h"
#include "libc/calls/internal.h"
#include "libc/calls/pty.internal.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/struct/stat.internal.h"
#include "libc/sysv/consts/at.h"
#include "libc/sysv/consts/s.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/calls/syscall-nt.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/ctype.h"
#include "libc/errno.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/pgrp.h"
#include "libc/intrin/kprintf.h"
#include "libc/macros.h"
#include "libc/nt/console.h"
#include "libc/nt/createfile.h"
#include "libc/nt/enum/accessmask.h"
#include "libc/nt/enum/creationdisposition.h"
#include "libc/nt/enum/fileflagandattributes.h"
#include "libc/nt/enum/fileinfobyhandleclass.h"
#include "libc/nt/enum/io.h"
#include "libc/nt/enum/filesharemode.h"
#include "libc/nt/enum/filetype.h"
#include "libc/nt/errors.h"
#include "libc/nt/files.h"
#include "libc/nt/struct/byhandlefileinformation.h"
#include "libc/nt/enum/fsinformationclass.h"
#include "libc/nt/ntdll.h"
#include "libc/nt/struct/iostatusblock.h"
#include "libc/nt/process.h"
#include "libc/nt/runtime.h"
#include "libc/nt/struct/filebasicinfo.h"
#include "libc/nt/struct/fileattributetaginformation.h"
#include "libc/nt/synchronization.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/fileno.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"

textwindows static int sys_open_nt_atoi(const char *str) {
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

textwindows static bool sys_open_nt_ishiddenpath(const char16_t *p, int n) {
  int i = n;
  while (i) {
    if (p[i - 1] == '\\')
      break;
    --i;
  }
  if (i < n)
    if (p[i] == '.')
      return true;
  return false;
}

// O_PATH opens a handle for fstat(), fchdir() and openat() only. it asks
// for the attributes alone, so the file needs no read permission and the
// open takes no part in sharing checks. O_NOFOLLOW opens a symbolic link
// as itself. a reparse point that is not a link, a unix socket file say,
// opens as itself too, the way a plain O_PATH open does on linux
textwindows static intptr_t sys_open_nt_path(char16_t *path16,
                                             uint32_t flags) {
  int64_t hand;
  uint32_t attr = kNtFileAttributeNormal | kNtFileFlagBackupSemantics;
  uint32_t share = kNtFileShareRead | kNtFileShareWrite | kNtFileShareDelete;
  if (flags & O_NOFOLLOW)
    attr |= kNtFileFlagOpenReparsePoint;
  hand = CreateFile(path16, kNtFileReadAttributes, share, &kNtIsInheritable,
                    kNtOpenExisting, attr, 0);
  if (hand == -1 && !(flags & O_NOFOLLOW)) {
    uint32_t e = GetLastError();
    uint32_t fattr = GetFileAttributes(path16);
    if (fattr != -1u && (fattr & kNtFileAttributeReparsePoint)) {
      struct NtFileAttributeTagInformation tag;
      hand = CreateFile(path16, kNtFileReadAttributes, share,
                        &kNtIsInheritable, kNtOpenExisting,
                        attr | kNtFileFlagOpenReparsePoint, 0);
      if (hand != -1 &&
          (!GetFileInformationByHandleEx(hand, kNtFileAttributeTagInfo, &tag,
                                         sizeof(tag)) ||
           tag.ReparseTag == kNtIoReparseTagSymlink ||
           tag.ReparseTag == kNtIoReparseTagMountPoint)) {
        // a dangling link stays an error
        CloseHandle(hand);
        hand = -1;
      }
    }
    if (hand == -1)
      SetLastError(e);
  }
  if (hand == -1)
    __winerr();
  if (hand != -1 && (flags & O_DIRECTORY)) {
    struct NtByHandleFileInformation wst;
    if (!GetFileInformationByHandle(hand, &wst) ||
        !(wst.dwFileAttributes & kNtFileAttributeDirectory)) {
      CloseHandle(hand);
      return enotdir();
    }
    // a symbolic link to a directory opened as itself carries the
    // directory attribute; linux says the link is not a directory
    if ((flags & O_NOFOLLOW) &&
        (wst.dwFileAttributes & kNtFileAttributeReparsePoint)) {
      struct NtFileAttributeTagInformation tag;
      if (GetFileInformationByHandleEx(hand, kNtFileAttributeTagInfo, &tag,
                                       sizeof(tag)) &&
          (tag.ReparseTag == kNtIoReparseTagSymlink ||
           tag.ReparseTag == kNtIoReparseTagMountPoint)) {
        CloseHandle(hand);
        return enotdir();
      }
    }
  }
  return __fix_enotdir(hand, path16);
}

// whether the file is an afunix socket's, which CreateFile() refuses
// with ERROR_CANT_ACCESS_FILE unless asked for the reparse point itself
textwindows static bool IsAfUnixFile(const char16_t *path16) {
  int64_t h = CreateFile(
      path16, kNtFileReadAttributes,
      kNtFileShareRead | kNtFileShareWrite | kNtFileShareDelete, 0,
      kNtOpenExisting,
      kNtFileFlagBackupSemantics | kNtFileFlagOpenReparsePoint, 0);
  if (h == -1)
    return false;
  struct NtFileAttributeTagInformation tag;
  bool ok = GetFileInformationByHandleEx(h, kNtFileAttributeTagInfo, &tag,
                                         sizeof(tag)) &&
            (tag.FileAttributes & kNtFileAttributeReparsePoint) &&
            tag.ReparseTag == kNtIoReparseTagAfUnix;
  CloseHandle(h);
  return ok;
}

// what each drive letter holds, once looked at, see sys_open_nt_impl()
enum { kDriveUnknown, kDriveLocal, kDriveOther };
static char g_drivekind[26];

textwindows static intptr_t sys_open_nt_impl(int dirfd, const char *path,
                                             uint32_t flags, int32_t mode,
                                             uint32_t extra_attr,
                                             sigset_t waitmask, struct Fd *f) {

  // join(topath(dirfd), path) and translate from utf-8 to utf-16
  int path16len;
  char16_t path16[PATH_MAX];
  if ((path16len = __mkntpathat(dirfd, path, path16)) == -1)
    return -1;

  if (flags & _O_PATH)
    return sys_open_nt_path(path16, flags);

  // a read-only open of something that has to exist already needs no
  // look at the attributes first: CreateFile() with backup semantics
  // takes files and directories alike, and read() on a directory is
  // EISDIR from the error win32 gives. every other case wants them
  bool fast = (flags & O_ACCMODE) == O_RDONLY &&
              !(flags & (O_CREAT | O_EXCL | O_TRUNC | O_NOFOLLOW | O_UNLINK |
                         _O_TMPFILE | O_DIRECT));

  // implement no follow flag
  // you can't open symlinks; use readlink
  // this flag only applies to the final path component
  uint32_t fattr = fast ? -1u : GetFileAttributes(path16);
  if (fattr != -1u && (fattr & kNtFileAttributeReparsePoint) &&
      !((flags & O_CREAT) && (flags & O_EXCL)) && __fifo_path_nt(path16))
    return __fifo_open_nt(path16, flags, waitmask, f);
  bool nofollow = flags & O_NOFOLLOW;
  if (flags & O_NOFOLLOW) {
    if (fattr != -1u && (fattr & kNtFileAttributeReparsePoint))
      return eloop();
    flags &= ~O_NOFOLLOW;  // don't actually pass this to win32
  }

  // handle some obvious cases while we have the attributes
  // we should ideally resolve symlinks ourself before doing this
  if (fattr != -1u) {
    if ((flags & O_CREAT) && (flags & O_EXCL))
      return eexist();
    // GetFileAttributes() doesn't follow symlinks, but win32 symlinks
    // have a directory status bit, which is set when the link is made
    if (fattr & kNtFileAttributeDirectory) {
      if ((flags & O_ACCMODE) != O_RDONLY || (flags & (O_CREAT | O_TRUNC)))
        // tried to open directory for writing. note that our
        // undocumented O_TMPFILE support on windows requires that a
        // filename be passed, rather than a directory like linux.
        return eisdir();
      if (flags & O_DIRECT)
        return einval();
      // on posix, the o_directory flag is an advisory safeguard that
      // isn't required. on windows, it's mandatory for opening a dir
      flags |= O_DIRECTORY;
    } else {
      // we know for certain file isn't a directory
      if (flags & O_DIRECTORY)
        return enotdir();
    }
  }

  // translate posix flags to win32 flags
  uint32_t perm, share, disp, attr;
  if (GetNtOpenFlags(flags, mode, &perm, &share, &disp, &attr) == -1)
    return -1;

  // set hidden attribute on new files if last component starts with dot
  if (flags & O_CREAT)
    if (sys_open_nt_ishiddenpath(path16, path16len))
      attr |= kNtFileAttributeHidden;

  // the mode parameter should do nothing when file already exists
  if (fattr != -1u) {
    perm |= kNtGenericExecute;
    attr &= ~kNtFileAttributeReadonly;
  }
  if (fast) {
    perm |= kNtGenericExecute;
    attr |= kNtFileFlagBackupSemantics;
  }

  // a file that exists is opened as it is and cut below, which keeps
  // its attributes and extended attributes, the stored mode among them.
  // kNtTruncateExisting and kNtCreateAlways would replace them
  bool cut = false;
  if (flags & O_TRUNC) {
    if (fattr != -1u) {
      disp = (flags & O_CREAT) ? kNtOpenAlways : kNtOpenExisting;
      cut = true;
    } else if (disp == kNtTruncateExisting) {
      return __fix_enotdir(enotdir(), path16);
    }
  }

  // the check above can be raced by a link put in place before the open,
  // so a link is opened as itself and refused on the handle below
  if (nofollow) {
    attr |= kNtFileFlagOpenReparsePoint;
    perm |= kNtFileReadAttributes;
  }

  // optimistically request fchmod() permissions
  uint32_t extra_perm = kNtFileReadAttributes | kNtFileWriteAttributes |
                        kNtReadControl | kNtWriteDac;

  // an append-only handle has neither read nor write data access, and
  // LockFileEx wants one of them for flock()
  if ((flags & O_ACCMODE) == O_WRONLY && (flags & O_APPEND) &&
      !(flags & O_DIRECT))
    extra_perm |= kNtFileReadData;

  // open file, following symlinks
  // a file on a local drive is opened for synchronous i/o, which takes
  // the fast path through the i/o manager. what the wait on an
  // overlapped operation buys, a blocking call a signal can end, a
  // local disk never needs. network drives, pipes and devices keep the
  // overlapped handle
  int drive = -1;
  if (extra_attr & kNtFileFlagOverlapped) {
    const char16_t *d = path16;
    if (d[0] == '\\' && d[1] == '\\' && d[2] == '?' && d[3] == '\\')
      d += 4;
    if (d[1] == ':' && (d[2] == '\\' || !d[2]) && isalpha(d[0]))
      drive = (d[0] | 32) - 'a';
    if (drive != -1 && g_drivekind[drive] != kDriveOther)
      extra_attr &= ~kNtFileFlagOverlapped;
    else
      drive = -1;
  }
  // a file that isn't there yet and whose mode has to be stored is
  // created with it
  int64_t hand = -1;
  bool stored = false;
  if (!fast && fattr == -1u && (flags & O_CREAT) && (mode & 07777) != 0664 &&
      (hand = __lxmode_create_nt(path16, perm | extra_perm, share,
                                 attr | extra_attr,
                                 S_IFREG | (mode & 07777))) != -1)
    stored = true;
  if (hand == -1)
    hand = CreateFile(path16, perm | extra_perm, share, &kNtIsInheritable,
                      disp, attr | extra_attr, 0);

  // try again without greedy permissions if needed
  // our CreateFile() wrapper also retries without exec
  if (hand == -1)
    if (GetLastError() == kNtErrorAccessDenied ||
        GetLastError() == kNtErrorSharingViolation)
      hand = CreateFile(path16, perm, share, &kNtIsInheritable, disp,
                        attr | extra_attr, 0);

  uint32_t err = hand == -1 ? GetLastError() : 0;

  // a fifo, which the fast path didn't look for
  if (hand == -1 && fast && err == kNtErrorCantAccessFile &&
      __fifo_path_nt(path16))
    return __fifo_open_nt(path16, flags, waitmask, f);

  // a unix socket's file, which opens only as its reparse point and
  // which linux refuses with ENXIO
  if (hand == -1 && err == kNtErrorCantAccessFile && IsAfUnixFile(path16))
    return enxio();

  // set errno on error. a running image is opened for writing with
  // ETXTBSY on linux; windows holds it without write sharing
  if (hand == -1) {
    if (err == kNtErrorSharingViolation &&
        ((flags & O_ACCMODE) != O_RDONLY || (flags & O_TRUNC)) &&
        __nt_image_busy(path16))
      return etxtbsy();
    SetLastError(err);
    __winerr();
  }

  // make it possible to create an unreadable file
  if (hand != -1 && !fast)
    if (fattr == -1u)
      if (~mode & 0400)
        RestrictFileWin32(hand, kNtFileReadData);

  // a new file's mode other than the 0664 stat() would make of it is
  // stored, see lxmode-nt.c
  if (hand != -1 && !stored && !fast && fattr == -1u && (flags & O_CREAT) &&
      (mode & 07777) != 0664)
    __lxmode_put_nt(hand, S_IFREG | (mode & 07777));

  // an existing file's stored mode refuses its owner what it doesn't
  // grant, as linux does to anyone but root
  uint32_t lxmode;
  if (hand != -1 && (fast || fattr != -1u) && __lxmode_get_nt(hand, &lxmode) &&
      (((flags & O_ACCMODE) != O_WRONLY && !(lxmode & 0400)) ||
       ((flags & O_ACCMODE) != O_RDONLY && !(lxmode & 0200)))) {
    CloseHandle(hand);
    return eacces();
  }

  if (hand != -1 && nofollow) {
    struct NtFileAttributeTagInformation tag;
    if (!GetFileInformationByHandleEx(hand, kNtFileAttributeTagInfo, &tag,
                                      sizeof(tag))) {
      __winerr();
      CloseHandle(hand);
      return -1;
    }
    if (tag.FileAttributes & kNtFileAttributeReparsePoint) {
      CloseHandle(hand);
      return eloop();
    }
  }

  // O_TRUNC of a file that was there. a handle without write access
  // to the data (read-only, append-only) is cut through a second one
  if (hand != -1 && cut) {
    int64_t zero = 0;
    int64_t h2 = -1;
    bool ok = SetFileInformationByHandle(hand, kNtFileEndOfFileInfo, &zero,
                                         sizeof(zero));
    if (!ok && GetLastError() == kNtErrorAccessDenied &&
        (h2 = ReOpenFile(hand, kNtFileWriteData,
                         kNtFileShareRead | kNtFileShareWrite |
                             kNtFileShareDelete,
                         0)) != -1)
      ok = SetFileInformationByHandle(h2, kNtFileEndOfFileInfo, &zero,
                                      sizeof(zero));
    // a view of ours stops the cut, see mmap.c
    if (!ok && GetLastError() == kNtErrorUserMappedFile &&
        _weaken(__nt_truncate_views))
      ok = !_weaken(__nt_truncate_views)(h2 != -1 ? h2 : hand, 0);
    else if (!ok && GetLastError() == kNtErrorSharingViolation &&
             __nt_image_busy(path16))
      etxtbsy();
    else if (!ok)
      __winerr();
    if (h2 != -1)
      CloseHandle(h2);
    if (!ok) {
      CloseHandle(hand);
      return -1;
    }
  }

  // O_DIRECTORY on the fast path is checked on the handle
  if (hand != -1 && fast && (flags & O_DIRECTORY)) {
    struct NtByHandleFileInformation wst;
    if (!GetFileInformationByHandle(hand, &wst) ||
        !(wst.dwFileAttributes & kNtFileAttributeDirectory)) {
      CloseHandle(hand);
      return enotdir();
    }
  }

  // what got opened for synchronous i/o has to be a local disk file
  if (hand != -1 && drive != -1) {
    struct NtIoStatusBlock io;
    struct {
      uint32_t DeviceType;
      uint32_t Characteristics;
    } dev = {0};
    bool local =
        !NtQueryVolumeInformationFile(hand, &io, &dev, sizeof(dev),
                                      kNtFileFsDeviceInformation) &&
        (dev.DeviceType == 7 || dev.DeviceType == 8 || dev.DeviceType == 2 ||
         dev.DeviceType == 3 || dev.DeviceType == 0x24) &&
        !(dev.Characteristics & 0x10);  // FILE_REMOTE_DEVICE
    if (local) {
      g_drivekind[drive] = kDriveLocal;
      f->disk = 1;
    } else {
      // a device name inside a local path (C:\x\nul) isn't the drive's
      if (dev.Characteristics & 0x10)
        g_drivekind[drive] = kDriveOther;
      int64_t h2 = ReOpenFile(hand, perm, share, attr | kNtFileFlagOverlapped);
      if (h2 == -1)
        h2 = CreateFile(path16, perm, share, &kNtIsInheritable,
                        kNtOpenExisting, attr | kNtFileFlagOverlapped, 0);
      if (h2 != -1) {
        CloseHandle(hand);
        hand = h2;
      }
    }
  }

  return __fix_enotdir(hand, path16);
}

textwindows static bool sys_open_nt_used_explicit_drive_letter(const char *p) {
  if (p[0] == '/' && isalpha(p[1]) && (!p[2] || p[2] == '/'))
    return true;
  if (isalpha(p[0]) && (!p[1] || p[1] == '/'))
    if (__get_pib()->cwd[0] == '/' && !__get_pib()->cwd[1])
      return true;
  return false;
}

// what the name says about executability, so fstat() needn't read the
// file to find out; see IsWindowsExecutableName()
textwindows static char sys_open_nt_exec_by_name(const char *file) {
  char16_t name16[PATH_MAX];
  size_t n = strlen(file);
  if (n >= PATH_MAX)
    return 0;
  for (size_t i = 0; i <= n; ++i)
    name16[i] = file[i] & 255;
  int rc = IsWindowsExecutableName(name16);
  return rc == -1 ? 0 : rc + 1;
}

textwindows static int sys_open_nt_file(int dirfd, const char *file,
                                        uint32_t flags, int32_t mode,
                                        size_t fd, sigset_t waitmask) {
  intptr_t handle;
  __get_pib()->fds.p[fd].disk = 0;
  if ((handle = sys_open_nt_impl(dirfd, file, flags, mode,
                                 kNtFileFlagOverlapped, waitmask,
                                 __get_pib()->fds.p + fd)) != -1) {
    __get_pib()->fds.p[fd].handle = handle;
    __get_pib()->fds.p[fd].flags = flags;
    __get_pib()->fds.p[fd].mode = mode;
    __get_pib()->fds.p[fd].used_explicit_drive_letter =
        sys_open_nt_used_explicit_drive_letter(file);
    __get_pib()->fds.p[fd].exec = sys_open_nt_exec_by_name(file);
    // overlapped or not, the position is the cursor's
    __get_pib()->fds.p[fd].syncio = 2;
    if ((!(flags & O_APPEND) || (flags & O_ACCMODE) != O_WRONLY) &&
        __get_pib()->fds.p[fd].type != kFifoMark) {
      __fds_lock();
      __get_pib()->fds.p[fd].cursor = __cursor_new();
      __fds_unlock();
      if (__get_pib()->fds.p[fd].cursor)
        __get_pib()->fds.p[fd].cursor->shared->cursorio = 1;
    }
    __get_pib()->fds.p[fd].kind = kFdFile;
    return fd;
  } else {
    return -1;
  }
}

textwindows static int sys_open_nt_special(int fd, int flags, int mode,
                                           int kind, const char16_t *name) {
  __get_pib()->fds.p[fd].handle =
      CreateFile(name, kNtGenericRead | kNtGenericWrite,
                 kNtFileShareRead | kNtFileShareWrite, &kNtIsInheritable,
                 kNtOpenExisting, 0, 0);
  __get_pib()->fds.p[fd].flags = flags;
  __get_pib()->fds.p[fd].mode = mode;
  __get_pib()->fds.p[fd].kind = kind;
  return fd;
}

textwindows static int sys_open_nt_no_handle(int fd, int flags, int mode,
                                             int kind) {
  __get_pib()->fds.p[fd].mode = mode;
  __get_pib()->fds.p[fd].flags = flags;
  __get_pib()->fds.p[fd].handle = -1;
  __get_pib()->fds.p[fd].kind = kind;
  return fd;
}

textwindows static int sys_open_nt_dup(int fd, int flags, int mode, int oldfd) {
  int64_t handle;
  if (!__isfdopen(oldfd))
    return enoent();
  if (DuplicateHandle(GetCurrentProcess(), __get_pib()->fds.p[oldfd].handle,
                      GetCurrentProcess(), &handle, 0, true,
                      kNtDuplicateSameAccess)) {
    __get_pib()->fds.p[fd] = __get_pib()->fds.p[oldfd];
    __get_pib()->fds.p[fd].handle = handle;
    __get_pib()->fds.p[fd].mode = mode;
    __cursor_ref(__get_pib()->fds.p[fd].cursor);
    if (__get_pib()->fds.p[fd].type == kFifoMark &&
        __get_pib()->fds.p[fd].kind == kFdFile && _weaken(__fifo_dup_nt))
      _weaken(__fifo_dup_nt)(__get_pib()->fds.p + fd);
    sys_fcntl_nt_setfl(&__get_pib()->fds.p[fd], flags);
    return fd;
  } else {
    return __winerr();
  }
}

textwindows static int sys_open_nt_dispatch(int dirfd, const char *file,
                                            uint32_t flags, int32_t mode,
                                            int fd, sigset_t waitmask) {
  int oldfd;
  char devbuf[32];
  const char *dev = __devname(file, devbuf);
  if (dev) {
    // the directories, listed by dirstream.c
    int devdir = !*dev ? 1 : !strcmp(dev, "pts") ? 2 : !strcmp(dev, "fd") ? 3 : 0;
    if (devdir) {
      if ((flags & O_ACCMODE) != O_RDONLY)
        return eisdir();
      __get_pib()->fds.p[fd].devdir = devdir;
      return sys_open_nt_no_handle(fd, flags, mode, kFdDevRandom);
    }
    if (flags & O_DIRECTORY)
      return enotdir();
    if (!strcmp(dev, "tty")) {
      int ctty = _weaken(__ctty_get) ? _weaken(__ctty_get)() : 0;
      if (ctty < 0)
        return enxio();
      if (ctty > 0 && _weaken(__pty_open_slave_nt))
        return _weaken(__pty_open_slave_nt)(fd, ctty - 1, flags | O_NOCTTY,
                                            mode);
      return sys_open_nt_special(fd, flags, mode, kFdConsole, u"CONIN$");
    }
    if (!strcmp(dev, "null"))
      return sys_open_nt_special(fd, flags, mode, kFdDevNull, u"NUL");
    if (!strcmp(dev, "urandom") || !strcmp(dev, "random"))
      return sys_open_nt_no_handle(fd, flags, mode, kFdDevRandom);
    if (!strcmp(dev, "zero")) {
      __get_pib()->fds.p[fd].devzero = true;
      return sys_open_nt_no_handle(fd, flags, mode, kFdDevRandom);
    }
    if (!strcmp(dev, "full")) {
      __get_pib()->fds.p[fd].devfull = true;
      return sys_open_nt_no_handle(fd, flags, mode, kFdDevRandom);
    }
    if (!strcmp(dev, "stdin"))
      return sys_open_nt_dup(fd, flags, mode, STDIN_FILENO);
    if (!strcmp(dev, "stdout"))
      return sys_open_nt_dup(fd, flags, mode, STDOUT_FILENO);
    if (!strcmp(dev, "stderr"))
      return sys_open_nt_dup(fd, flags, mode, STDERR_FILENO);
    if (startswith(dev, "fd/"))
      if ((oldfd = sys_open_nt_atoi(dev + 3)) != -1)
        return sys_open_nt_dup(fd, flags, mode, oldfd);
    if (startswith(dev, "pts/") && _weaken(__pty_open_slave_nt))
      if ((oldfd = sys_open_nt_atoi(dev + 4)) != -1)
        return _weaken(__pty_open_slave_nt)(fd, oldfd, flags, mode);
#if SupportsWindows()
    // a program that only opens /dev/ptmx and uses the pty ioctls has
    // nothing else linking pty-nt.c in, so this reference is a strong one
    if (!strcmp(dev, "ptmx"))
      return __pty_open_master_nt(fd, flags);
#endif
  }
  // "." of a directory descriptor is that directory, handle and all. a
  // reopen by name is refused once the directory is unlinked (delete
  // pending), which linux doesn't mind
  // a relative path against a descriptor that isn't a directory: linux
  // says ENOTDIR, NT would resolve the handle's path and follow a
  // symbolic link opened as itself (O_PATH|O_NOFOLLOW)
  if (dirfd != AT_FDCWD && *file && *file != '/' && __isfdkind(dirfd, kFdFile) &&
      (__get_pib()->fds.p[dirfd].flags & _O_PATH)) {
    struct stat st;
    if (!sys_fstat_nt(dirfd, &st) && !S_ISDIR(st.st_mode))
      return enotdir();
  }

  // an O_PATH descriptor's handle can't list the directory, so that
  // one is reopened by name
  if (dirfd != AT_FDCWD && file[0] == '.' &&
      (!file[1] || (file[1] == '/' && !file[2 + strspn(file + 2, "/")])) &&
      (flags & O_ACCMODE) == O_RDONLY &&
      !(flags & (O_CREAT | O_TRUNC | O_EXCL | _O_PATH)) &&
      __isfdkind(dirfd, kFdFile) &&
      !(__get_pib()->fds.p[dirfd].flags & _O_PATH)) {
    struct stat st;
    if (!sys_fstat_nt(dirfd, &st) && S_ISDIR(st.st_mode)) {
      int rc = sys_open_nt_dup(fd, flags, mode, dirfd);
      if (rc != -1)
        __get_pib()->fds.p[fd].flags = flags;  // the open's, not the dup'd
      return rc;
    }
  }
  return sys_open_nt_file(dirfd, file, flags, mode, fd, waitmask);
}

textwindows int sys_open_nt(int dirfd, const char *file, uint32_t flags,
                            int32_t mode) {
  int newfd;
  int e0 = errno;
  mode &= ~__get_pib()->umask;
  if (!(flags & O_CREAT))
    mode = 0;
  if (mode & 07000)
    return eperm();
  BLOCK_SIGNALS;
  if ((newfd = __reservefd(-1)) != -1) {
    if (sys_open_nt_dispatch(dirfd, file, flags, mode, newfd, _SigMask) !=
        -1) {
      __get_pib()->fds.p[newfd].was_created_during_vfork = __vforked;
    } else {
      __releasefd(newfd);
      newfd = -1;
    }
  }
  ALLOW_SIGNALS;
  if (newfd == -1 && !(flags & (O_CREAT | O_NOFOLLOW)) &&
      (errno == ENOENT || errno == ENOTDIR)) {
    // a link into a virtual tree, which windows can't resolve
    int e = errno;
    char next[PATH_MAX];
    int r = __follow_link_nt(dirfd, file, errno == ENOTDIR, next);
    if (r == 1) {
      if (__follow_link_depth < 40) {
        ++__follow_link_depth;
        newfd = openat(dirfd, next, flags, mode);
        --__follow_link_depth;
        if (newfd != -1)
          errno = e0;
      } else {
        newfd = eloop();
      }
    } else if (r == 0) {
      errno = e;
    }
  }
  return newfd;
}
