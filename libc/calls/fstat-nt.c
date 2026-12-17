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
#include "libc/sysv/consts/af.h"
#include "libc/calls/internal.h"
#include "libc/calls/pty.internal.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/struct/stat.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/cosmotime.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/fmt/wintime.internal.h"
#include "libc/intrin/fds.h"
#include "libc/macros.h"
#include "libc/nt/enum/fileflagandattributes.h"
#include "libc/nt/enum/fileinfobyhandleclass.h"
#include "libc/nt/enum/filetype.h"
#include "libc/nt/enum/io.h"
#include "libc/nt/files.h"
#include "libc/nt/struct/iostatusblock.h"
#include "libc/nt/enum/fsinformationclass.h"
#include "libc/nt/ntdll.h"
#include "libc/nt/struct/byhandlefileinformation.h"
#include "libc/nt/struct/filebasicinfo.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/s.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"

uint64_t __nt_socket_inode(int);

// linux's layout (glibc's makedev), since programs built against the
// linux abi split st_dev with that formula and statx hands out the parts
#define MAKEDEV(major, minor)                                              \
  ((uint64_t)((major) & 0xfffff000) << 32 | ((major) & 0x00000fff) << 8 | \
   ((minor) & 0xffffff00) << 12 | ((minor) & 0x000000ff))

textwindows dontinline static int sys_fstat_nt_symsize(
    int64_t hSymlink, uint32_t *opt_out_ReparseTag) {
  char path8[PATH_MAX];
  return __readntsym(hSymlink, path8, opt_out_ReparseTag);
}

textwindows int sys_fstat_nt_char(int kind, struct stat *st) {
  bzero(st, sizeof(*st));
  st->st_blksize = 512;
  st->st_mode = S_IFCHR | 0666;
  st->st_dev = MAKEDEV(kind, 0);
  st->st_ino = 0;
  return 0;
}

// /dev, /dev/pts and /dev/fd, which exist only as names here
textwindows int sys_fstat_nt_devdir(int which, struct stat *st) {
  bzero(st, sizeof(*st));
  st->st_blksize = 512;
  st->st_mode = S_IFDIR | 0755;
  st->st_nlink = 2;
  st->st_dev = MAKEDEV(kFdDevRandom, 0);
  st->st_ino = 0x646576 + which;
  return 0;
}

textwindows int sys_fstat_nt(int fd, struct stat *st) {
  if (fd + 0u >= __get_pib()->fds.n)
    return ebadf();
  // a socketpair(SOCK_DGRAM / SOCK_SEQPACKET) end is a message pipe
  // underneath, see socketpair-nt.c; the record remembers it's a socket
  if (__get_pib()->fds.p[fd].kind == kFdFile &&
      (__get_pib()->fds.p[fd].mode & S_IFMT) == S_IFSOCK) {
    bzero(st, sizeof(*st));
    st->st_blksize = 512;
    st->st_mode = S_IFSOCK | (__get_pib()->fds.p[fd].mode & 07777);
    st->st_dev = MAKEDEV(kFdSocket, 0);
    st->st_ino = fd;
    return 0;
  }
  if (__get_pib()->fds.p[fd].pty && _weaken(__pty_fstat_nt))
    return _weaken(__pty_fstat_nt)(__get_pib()->fds.p + fd, st);
  switch (__get_pib()->fds.p[fd].kind) {
    case kFdEmpty:
      return ebadf();
    case kFdDevRandom:
      if (__get_pib()->fds.p[fd].devdir)
        return sys_fstat_nt_devdir(__get_pib()->fds.p[fd].devdir, st);
      return sys_fstat_nt_char(kFdDevRandom, st);
    case kFdConsole:
    case kFdDevNull:
      return sys_fstat_nt_char(__get_pib()->fds.p[fd].kind, st);
    case kFdEvent:
    case kFdEpoll:
      bzero(st, sizeof(*st));
      st->st_blksize = 512;
      st->st_mode = S_IFREG | 0600;
      st->st_ino = fd;
      return 0;
    case kFdSocket:
      bzero(st, sizeof(*st));
      st->st_blksize = 512;
      // linux's socket inodes are 0777 until fchmod() changes them
      st->st_mode = (__get_pib()->fds.p[fd].mode & S_IFMT) == S_IFSOCK
                        ? __get_pib()->fds.p[fd].mode
                        : S_IFSOCK | 0777;
      st->st_dev = MAKEDEV(kFdSocket, 0);
      st->st_ino = fd;
      // an inet socket is known by the inode /proc/net gives it
      if ((__get_pib()->fds.p[fd].family == AF_INET ||
           __get_pib()->fds.p[fd].family == AF_INET6) &&
          _weaken(__nt_socket_inode))
        st->st_ino = _weaken(__nt_socket_inode)(fd);
      return 0;
    default:
      // if the file was opened, then we know it's at least readable
      if (sys_fstat_nt_handle_exec(__get_pib()->fds.p[fd].handle, 0,
                                   __get_pib()->fds.p[fd].exec - 1, st,
                                   0444) == -1)
        return -1;
      if (__get_pib()->fds.p[fd].kind == kFdFile &&
          __get_pib()->fds.p[fd].type == kFifoMark && _weaken(__fifo_stat_nt))
        _weaken(__fifo_stat_nt)(__get_pib()->fds.p + fd, st);
      return 0;
  }
}

textwindows int sys_fstat_nt_handle(int64_t handle, const char16_t *path,
                                    struct stat *out_st, int mode) {
  return sys_fstat_nt_handle_lx(handle, path, -1, out_st, mode, 0);
}

textwindows int sys_fstat_nt_handle_exec(int64_t handle, const char16_t *path,
                                         int exec, struct stat *out_st,
                                         int mode) {
  return sys_fstat_nt_handle_lx(handle, path, exec, out_st, mode, 0);
}

// what GetFileInformationByHandle() says, from one FileStatLxInformation
// query and one for the volume serial, where it takes two of its own and
// FileStatLxInformation would still be wanted for the mode
textwindows static bool sys_fstat_nt_info(int64_t handle, uint32_t ft,
                                          struct NtByHandleFileInformation *w,
                                          struct NtFileStatLx *lx,
                                          bool *haslx) {
  struct {
    int64_t VolumeCreationTime;
    uint32_t VolumeSerialNumber;
    uint32_t VolumeLabelLength;
    bool SupportsObjects;
    char16_t VolumeLabel[34];
  } vol;
  struct NtIoStatusBlock iosb;
  int32_t st;
  *haslx = false;
  // a label longer than the buffer still leaves the serial filled in
  if (ft == kNtFileTypeDisk && __statlx_nt(handle, lx) &&
      ((st = NtQueryVolumeInformationFile(handle, &iosb, &vol, sizeof(vol),
                                          kNtFileFsVolumeInformation)) >= 0 ||
       st == (int32_t)0x80000005 /* STATUS_BUFFER_OVERFLOW */)) {
    *haslx = true;
    w->dwFileAttributes = lx->FileAttributes;
    w->ftCreationFileTime.dwLowDateTime = lx->CreationTime;
    w->ftCreationFileTime.dwHighDateTime = lx->CreationTime >> 32;
    w->ftLastAccessFileTime.dwLowDateTime = lx->LastAccessTime;
    w->ftLastAccessFileTime.dwHighDateTime = lx->LastAccessTime >> 32;
    w->ftLastWriteFileTime.dwLowDateTime = lx->LastWriteTime;
    w->ftLastWriteFileTime.dwHighDateTime = lx->LastWriteTime >> 32;
    w->dwVolumeSerialNumber = vol.VolumeSerialNumber;
    w->nFileSizeLow = lx->EndOfFile;
    w->nFileSizeHigh = lx->EndOfFile >> 32;
    w->nNumberOfLinks = lx->NumberOfLinks;
    w->nFileIndexLow = lx->FileId;
    w->nFileIndexHigh = lx->FileId >> 32;
    return true;
  }
  return GetFileInformationByHandle(handle, w);
}

// `exec` is 0 or 1 when the caller already knows whether the file counts
// as an executable, and -1 to look at the name and then the content.
// `*lxstate` gets 3 when the file has a stored mode, see lxmode-nt.c
textwindows int sys_fstat_nt_handle_lx(int64_t handle, const char16_t *path,
                                       int exec, struct stat *out_st,
                                       int mode, int *lxstate) {

  // Always set st_blksize to avoid divide by zero issues.
  // The Linux kernel sets this for /dev/tty and similar too.
  struct stat st = {0};
  st.st_blksize = 4096;
  st.st_gid = st.st_uid = sys_getuid_nt();

  // get file type
  uint32_t ft = GetFileType(handle);

  // get file information
  struct NtByHandleFileInformation wst;
  struct NtFileStatLx lxi;
  bool haslx;
  if (lxstate)
    *lxstate = 0;
  if (sys_fstat_nt_info(handle, ft, &wst, &lxi, &haslx)) {
    st.st_mode = mode;
    if ((wst.dwFileAttributes & kNtFileAttributeDirectory) ||
        (ft == kNtFileTypeDisk &&
         (exec != -1 ? exec : IsWindowsExecutable(handle, path))))
      st.st_mode |= 0111;
    st.st_flags = wst.dwFileAttributes;
    // on a directory the attribute only matters with a stored mode,
    // which replaces this one below, see __dir_readonly_nt()
    if (!(wst.dwFileAttributes & kNtFileAttributeReadonly) ||
        (wst.dwFileAttributes & kNtFileAttributeDirectory))
      st.st_mode |= 0220;
    if (wst.dwFileAttributes & kNtFileAttributeReparsePoint) {
      st.st_mode |= S_IFLNK;
    } else if (wst.dwFileAttributes & kNtFileAttributeDirectory) {
      st.st_mode |= S_IFDIR;
    } else if (ft == kNtFileTypeDisk) {
      st.st_mode |= S_IFREG;
    } else if (ft == kNtFileTypeChar) {
      st.st_mode |= S_IFCHR;
    } else if (ft == kNtFileTypePipe) {
      st.st_mode |= S_IFIFO;
    }
    st.st_atim = FileTimeToTimeSpec(wst.ftLastAccessFileTime);
    st.st_mtim = FileTimeToTimeSpec(wst.ftLastWriteFileTime);
    struct timespec birth = FileTimeToTimeSpec(wst.ftCreationFileTime);
    st.st_birthtime = birth.tv_sec;
    st.st_birthtimensec = birth.tv_nsec;
    // compute time of last status change
    if (timespec_cmp(st.st_atim, st.st_mtim) > 0) {
      st.st_ctim = st.st_atim;
    } else {
      st.st_ctim = st.st_mtim;
    }
    st.st_size = (wst.nFileSizeHigh + 0ull) << 32 | wst.nFileSizeLow;
    st.st_dev = MAKEDEV(0, wst.dwVolumeSerialNumber);
    st.st_ino = (wst.nFileIndexHigh + 0ull) << 32 | wst.nFileIndexLow;
    st.st_nlink = wst.nNumberOfLinks;

    // if it's a symbolic link, then calculate the utf-8 length of its
    // content in a way that's consistent with readlinkat()
    if (S_ISLNK(st.st_mode) && !st.st_size) {
      int e = errno;
      uint32_t ReparseTag;
      int size = sys_fstat_nt_symsize(handle, &ReparseTag);
      if (size != -1) {
        st.st_size = size;
        st.st_mode = S_IFLNK | 0777;
      } else if (errno == ENOLINK) {
        errno = e;
        if (ReparseTag == kNtIoReparseTagAfUnix) {
          // surprise! it's a unix domain named socket
          st.st_mode &= ~S_IFMT;
          st.st_mode |= S_IFSOCK;
        } else if (ReparseTag == kNtIoReparseTagLxFifo) {
          // a fifo, made by mkfifo() here or in wsl
          st.st_mode &= ~S_IFMT;
          st.st_mode |= S_IFIFO;
        } else {
          // there's many other reparse tags. for example, ones exist
          // that let wsl create blk/fifo/chr files. but cosmopolitan
          // doesn't know how to use those and treats them as regular
          st.st_mode &= ~S_IFMT;
          st.st_mode |= S_IFREG;
        }
      } else {
        return -1;
      }
    }

    // the mode a chmod(), mkdir() or open() stored, see lxmode-nt.c,
    // and the time of the last status change ntfs keeps
    uint32_t lxmode;
    int64_t ctime;
    int lx;
    if (haslx) {
      ctime = lxi.ChangeTime;
      lxmode = lxi.LxMode;
      lx = lxi.LxFlags & LX_FILE_METADATA_HAS_MODE ? 3 : 1;
    } else {
      lx = ft == kNtFileTypeDisk ? __lxinfo_get_nt(handle, &lxmode, &ctime) : 0;
    }
    if (lxstate)
      *lxstate = lx;
    // never before mtime, which a SetFileTime() moves without it
    if (lx && ctime > 0 &&
        timespec_cmp(WindowsTimeToTimeSpec(ctime), st.st_mtim) > 0)
      st.st_ctim = WindowsTimeToTimeSpec(ctime);
    else if (lx)
      st.st_ctim = st.st_mtim;
    if (lx == 3 && !S_ISLNK(st.st_mode))
      st.st_mode = (st.st_mode & S_IFMT) | (lxmode & 07777);

    st.st_blocks = ROUNDUP(st.st_size, st.st_blksize) / 512;
  } else if (ft == kNtFileTypeDisk &&
             GetVolumeInformationByHandle(
                 handle, 0, 0, &wst.dwVolumeSerialNumber, 0, 0, 0, 0)) {
    st.st_dev = MAKEDEV(0, wst.dwVolumeSerialNumber);
    st.st_mode = S_IFDIR | 0555;
  } else if (ft == kNtFileTypeChar) {
    st.st_blksize = 512;
    st.st_mode = S_IFCHR | 0666;
    st.st_dev = 0x66666666;
    st.st_ino = handle;
  } else if (ft == kNtFileTypePipe) {
    st.st_blksize = 512;
    st.st_mode = S_IFIFO | 0666;
    st.st_dev = 0x55555555;
    st.st_ino = handle;
  } else {
    return __winerr();
  }

  memcpy(out_st, &st, sizeof(st));
  return 0;
}
