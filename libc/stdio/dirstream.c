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
#include "libc/nt/enum/io.h"
#include "libc/assert.h"
#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/pty.internal.h"
#include "libc/fmt/itoa.h"
#include "libc/calls/sig.internal.h"
#include "libc/calls/struct/dirent.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/ctype.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/bsf.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/weaken.h"
#include "libc/limits.h"
#include "libc/macros.h"
#include "libc/nt/enum/memflags.h"
#include "libc/nt/enum/pageflags.h"
#include "libc/nt/memory.h"
#include "libc/nt/struct/memorybasicinformation.h"
#include "libc/mem/alloca.h"
#include "libc/mem/critbit0.h"
#include "libc/mem/mem.h"
#include "libc/nt/createfile.h"
#include "libc/nt/enum/accessmask.h"
#include "libc/nt/enum/creationdisposition.h"
#include "libc/nt/enum/fileflagandattributes.h"
#include "libc/nt/enum/filesharemode.h"
#include "libc/nt/enum/filetype.h"
#include "libc/nt/enum/fileinformationclass.h"
#include "libc/nt/enum/status.h"
#include "libc/nt/errors.h"
#include "libc/nt/files.h"
#include "libc/nt/nt/file.h"
#include "libc/nt/ntdll.h"
#include "libc/nt/runtime.h"
#include "libc/nt/struct/byhandlefileinformation.h"
#include "libc/nt/struct/fileidbothdirectoryinformation.h"
#include "libc/nt/struct/iostatusblock.h"
#include "libc/nt/synchronization.h"
#include "libc/runtime/runtime.h"
#include "libc/runtime/zipos.internal.h"
#include "libc/str/str.h"
#include "libc/str/tab.h"
#include "libc/sysv/consts/at.h"
#include "libc/sysv/consts/dt.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/s.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/errno.h"
#include "libc/sysv/pib.h"
#include "libc/thread/posixthread.internal.h"
#include "libc/thread/thread.h"
#include "libc/thread/tls.h"
#include "libc/zip.h"
#include "libc/procfs/procfs.internal.h"
#include "libc/nt/struct/filestandardinformation.h"
#include "libc/sysv/consts/in.h"

textwindows static uint32_t GetVirtualRoots(void);

/**
 * @fileoverview Directory Streams for Linux+Mac+Windows+FreeBSD+OpenBSD.
 *
 * System interfaces for listing the contents of file system directories
 * are famously incompatible across platforms. Most native projects that
 * have been around a long time implement wrappers for this. Normally it
 * will only be for DOS or Windows support. So this is the first time it
 * has been done for five platforms, having a remarkably tiny footprint.
 */

int sys_getdents(unsigned, void *, unsigned, long *) libcesque;
ssize_t __xnu_getdirentries64(int, void *, size_t, int64_t *);

/**
 * Directory stream object.
 */
struct dirstream {
  int fd;
  bool iszip;
  bool isvirtual;
  bool mergedone;
  bool zipcheck;
  bool failed;  // the entry reader stopped on an error, not the end
  bool ziproot;  // a unix root listing, which gets a "zip" entry
  char isdev;    // windows: 1 /dev, 2 /dev/pts, 3 /dev/fd, made up here
  bool gotzip;
  size_t zipdir, zipchild;
  struct critbit0 merged;
  // a /zip directory's side of the overlay directory, see zipos-overlay.c
  DIR *ovl;
  bool ovldone;
  struct critbit0 ovlseen;
  bool isproc;
  long index;
  long offset;
  int64_t hand;
  pthread_mutex_t lock;
  struct dirent ent;
  union {
    struct {
      struct Zipos *zipos;
      uint64_t inode;
      uint64_t records;
      uint64_t offset;
      struct ZiposUri prefix;
      struct critbit0 found;
    } zip;
    struct {
      unsigned buf_pos;
      unsigned buf_end;
      union {
        char buf[2904];
        long alignit;
      };
    };
    struct {
      bool isdone;
      bool isroot;
      bool gotdot;
      bool gotdotdot;
      bool restart;
      uint32_t drives;
      uint32_t virts;
      uint32_t attrs;    // current entry
      uint32_t tag;      // its reparse tag when attrs says it has one
      uint64_t fileid;   // current entry
      uint64_t selfid;   // the directory itself
      char *ntbuf;       // one NtQueryDirectoryFile batch
      uint32_t ntbuf_next;
      char16_t entname[260];
      char16_t name16[PATH_MAX];
      uint32_t name16len;
    };
  };
};

/**
 * FreeBSD getdents() and XNU getdirentries() ABI.
 */
struct dirent_bsd {
  uint32_t d_fileno;
  uint16_t d_reclen;
  uint8_t d_type;
  uint8_t d_namlen;
  char d_name[256];
};

/**
 * OpenBSD getdents() ABI.
 */
struct dirent_openbsd {
  uint64_t d_fileno;
  int64_t d_off;
  uint16_t d_reclen;
  uint8_t d_type;
  uint8_t d_namlen;
  uint8_t __zomg[4];
  char d_name[256];
};

/**
 * NetBSD getdents().
 */
struct dirent_netbsd {
  uint64_t d_fileno;
  uint16_t d_reclen;
  uint16_t d_namlen;
  uint8_t d_type;
  char d_name[512];
};

static void lockdir(DIR *dir) {
  if (__isthreaded >= 2)
    pthread_mutex_lock(&dir->lock);
}

static void unlockdir(DIR *dir) {
  if (__isthreaded >= 2)
    pthread_mutex_unlock(&dir->lock);
}

// bytes per NtQueryDirectoryFile() call: a few hundred entries
#define DIRSTREAM_NTBUF 32768

// a directory that was removed keeps its handle, which would still
// list the dot entries; linux lists nothing
textwindows static bool readdir_nt_gone(DIR *dir) {
  struct NtIoStatusBlock iosb;
  struct NtFileStandardInformation fsi;
  return !dir->isroot &&
         !NtQueryInformationFile(__get_pib()->fds.p[dir->fd].handle, &iosb,
                                 &fsi, sizeof(fsi),
                                 kNtFileStandardInformation) &&
         fsi.DeletePending;
}

// fetches the next batch of entries from the directory handle.
// returns 1 with entries, 0 at the end, -1 w/ errno
textwindows static int readdir_nt_fill(DIR *dir) {
  struct NtIoStatusBlock iosb;
  if (readdir_nt_gone(dir))
    return 0;
  NtStatus st = NtQueryDirectoryFile(
      __get_pib()->fds.p[dir->fd].handle, 0, 0, 0, &iosb,
      dir->ntbuf,
      DIRSTREAM_NTBUF, kNtFileIdBothDirectoryInformation, false, 0,
      dir->restart);
  if (st == kNtStatusPending) {
    // an overlapped handle completes on itself when no event is given
    WaitForSingleObject(__get_pib()->fds.p[dir->fd].handle, -1u);
    st = iosb.Status;
  }
  dir->restart = false;
  if (st == 0x80000006u ||  // STATUS_NO_MORE_FILES
      st == 0xC000000Fu)    // STATUS_NO_SUCH_FILE (empty on some fs)
    return 0;
  if (st & 0x80000000u) {
    if (st == 0xC0000103u ||  // STATUS_NOT_A_DIRECTORY
        st == 0xC000000Du)    // STATUS_INVALID_PARAMETER
      return enotdir();
    errno = __winerrno(RtlNtStatusToDosError(st));
    return -1;
  }
  dir->ntbuf_next = 0;
  if (__inotify_watching && _weaken(__ino_fd))
    _weaken(__ino_fd)(dir->fd, IN_ACCESS);
  return 1;
}

// loads the next raw entry into attrs, fileid and entname
textwindows static int readdir_nt_next(DIR *dir) {
  int rc;
  if (dir->ntbuf_next == -1u)
    if ((rc = readdir_nt_fill(dir)) <= 0)
      return rc;
  struct NtFileIdBothDirectoryInformation *e =
      (struct NtFileIdBothDirectoryInformation *)(dir->ntbuf + dir->ntbuf_next);
  dir->ntbuf_next = e->NextEntryOffset ? dir->ntbuf_next + e->NextEntryOffset
                                       : -1u;
  dir->attrs = e->FileAttributes;
  dir->tag = e->EaSize;
  dir->fileid = e->FileId;
  size_t n = e->FileNameLength / sizeof(char16_t);
  if (n >= ARRAYLEN(dir->entname))
    n = ARRAYLEN(dir->entname) - 1;
  memcpy(dir->entname, e->FileName, n * sizeof(char16_t));
  dir->entname[n] = 0;
  return 1;
}

// asks for the directory's path, which costs about as much as the open
// did, so it's only done for a directory whose file id says it may be a
// volume root: ntfs keeps the root in mft record 5, fat reports 0
textwindows static int fdopendir_nt_root(DIR *res, int fd) {
  res->name16len = GetFinalPathNameByHandle(
      __get_pib()->fds.p[fd].handle, res->name16, ARRAYLEN(res->name16),
      kNtFileNameNormalized | kNtVolumeNameDos);
  if (!res->name16len)
    return __winerr();
  if (res->name16len + 2 + 1 > ARRAYLEN(res->name16))
    return enametoolong();
  char unixpath[PATH_MAX];
  if (__mkunixpath(res->name16, unixpath) == -1)
    return -1;
  if ((res->isroot = (unixpath[0] == '/' && !unixpath[1]))) {
    res->drives = GetLogicalDrives();
    res->virts = GetVirtualRoots();
  }
  return 0;
}

textwindows dontinline static int fdopendir_nt(DIR *res, int fd) {
  if (!__isfdkind(fd, kFdFile) || (__get_pib()->fds.p[fd].flags & _O_PATH))
    return ebadf();
  struct NtByHandleFileInformation wst;
  if (!GetFileInformationByHandle(__get_pib()->fds.p[fd].handle, &wst))
    return __winerr();
  if (!(wst.dwFileAttributes & kNtFileAttributeDirectory))
    return enotdir();
  res->selfid = (uint64_t)wst.nFileIndexHigh << 32 | wst.nFileIndexLow;
  uint64_t index = res->selfid & 0xffffffffffff;
  if (!__get_pib()->fds.p[fd].used_explicit_drive_letter &&
      (index == 5 || index == 0))
    if (fdopendir_nt_root(res, fd))
      return -1;
  res->hand = -1;
  if (!(res->ntbuf = malloc(DIRSTREAM_NTBUF)))
    return -1;
  res->ntbuf_next = -1u;
  res->restart = true;
  // the first batch now, so a handle that isn't a directory fails here
  int rc = readdir_nt_fill(res);
  if (rc < 0) {
    free(res->ntbuf);
    return -1;
  }
  res->isdone = !rc;
  return 0;
}

textwindows static uint8_t GetNtDirentType(uint32_t attrs, uint32_t tag) {
  if (attrs & kNtFileAttributeReparsePoint) {
    if (tag == kNtIoReparseTagLxFifo)
      return DT_FIFO;
    if (tag == kNtIoReparseTagAfUnix)
      return DT_SOCK;
    return DT_LNK;
  }
  if (attrs & kNtFileAttributeDirectory)
    return DT_DIR;
  return DT_REG;
}

// the directories cosmo serves itself, which opendir("/") lists on
// windows next to the drive letters, so a program that walks the tree
// from the root finds them: /proc and /sys when the procfs emulation is
// linked, /zip when the executable carries a zip store. a bit per name
static const char kVirtualRoots[3][5] = {"proc", "sys", "zip"};

textwindows static uint32_t GetVirtualRoots(void) {
  uint32_t virts = 0;
  if (_weaken(__procfs_open))
    virts |= 1 | 2;
  if (_weaken(__zipos_get) && _weaken(__zipos_get)())
    virts |= 4;
  return virts;
}

textwindows dontinline static struct dirent *readdir_nt(DIR *dir) {
  struct NtByHandleFileInformation wst;

TryAgain:
  while (!dir->isdone) {
    int rc = readdir_nt_next(dir);
    if (rc < 0) {
      dir->failed = true;
      return NULL;
    }
    if (!rc) {
      dir->isdone = true;
    } else if (!(dir->attrs & kNtFileAttributeSystem)) {
      break;
    }
  }
  if (dir->isdone) {
    for (;;) {
      if (dir->drives) {
        // synthesize drive letters for opendir("/")
        int index = bsf(dir->drives);
        dir->drives &= ~(1u << index);
        int c = 'A' + index;
        char16_t dp[4] = {c, ':', '\\'};
        int64_t fh = CreateFile(
            dp, kNtFileReadAttributes,
            kNtFileShareRead | kNtFileShareWrite | kNtFileShareDelete, 0,
            kNtOpenExisting,
            kNtFileAttributeNormal | kNtFileFlagBackupSemantics, 0);
        if (fh == -1)
          continue;
        bool32 ok = GetFileInformationByHandle(fh, &wst);
        CloseHandle(fh);
        if (!ok)
          continue;
        dir->ent.d_off = dir->index;
        dir->ent.d_name[0] = c;
        dir->ent.d_name[1] = 0;
        dir->ent.d_type = DT_DIR;
        dir->ent.d_ino = (uint64_t)wst.nFileIndexHigh << 32 | wst.nFileIndexLow;
        return &dir->ent;
      }
      if (dir->virts) {
        // synthesize the directories cosmo serves itself
        int index = bsf(dir->virts);
        dir->virts &= ~(1u << index);
        dir->ent.d_off = dir->index;
        strcpy(dir->ent.d_name, kVirtualRoots[index]);
        dir->ent.d_type = DT_DIR;
        dir->ent.d_ino = 0x76697274 + index;
        return &dir->ent;
      }
      // UNIX always yields "." and ".."
      if (!dir->gotdot) {
        // Windows won't yield "." for drive directory
        dir->entname[0] = '.';
        dir->entname[1] = 0;
        dir->attrs = kNtFileAttributeDirectory;
        dir->fileid = 0;
        goto LetsGo;
      }
      if (!dir->gotdotdot) {
        // Windows won't yield ".." for drive directory
        // Windows won't yield ".." for drive direct subdirectories
        dir->entname[0] = '.';
        dir->entname[1] = '.';
        dir->entname[2] = 0;
        dir->attrs = kNtFileAttributeDirectory;
        dir->fileid = 0;
        goto LetsGo;
      }
      return NULL;
    }
  }

LetsGo:;
  // the listing carries each entry's file id, which is what stat()
  // reports as the inode, for "." and ".." too (the parent's record).
  // a synthesized "." or ".." on a root has none: "." is the directory
  // itself, ".." on the cosmos root stays the root, as on unix
  uint64_t ino = dir->fileid;
  bool pretend_this_file_doesnt_exist = false;
  char16_t *p = dir->entname;
  if (p[0] == u'.' && p[1] == u'\0') {
    dir->gotdot = true;
    if (!ino)
      ino = dir->selfid;
  } else if (p[0] == u'.' && p[1] == u'.' && p[2] == u'\0') {
    dir->gotdotdot = true;
    if (!ino)
      ino = dir->selfid;
  }

  // create result object
  dir->ent.d_ino = ino;
  dir->ent.d_off = dir->index;
  axdx_t tpr = tprecode16to8(dir->ent.d_name, sizeof(dir->ent.d_name),
                             dir->entname);
  if (tpr.ax >= sizeof(dir->ent.d_name) - 1)
    pretend_this_file_doesnt_exist = true;
  else
    tpr.ax = __ntname_unmap(dir->ent.d_name, tpr.ax);
  if (dir->isroot && tpr.ax == 1 && isalpha(dir->ent.d_name[0]))
    pretend_this_file_doesnt_exist = true;
  // a real C:\proc is unreachable as /proc, which names the emulation;
  // the synthesized entry stands for it
  if (dir->isroot)
    for (int i = 0; i < ARRAYLEN(kVirtualRoots); ++i)
      if ((dir->virts & (1u << i)) &&
          !strcasecmp(dir->ent.d_name, kVirtualRoots[i]))
        pretend_this_file_doesnt_exist = true;
  dir->ent.d_type = GetNtDirentType(dir->attrs, dir->tag);
  if (pretend_this_file_doesnt_exist)
    goto TryAgain;
  return &dir->ent;
}

/**
 * Creates directory object for file descriptor.
 *
 * @param fd gets owned by this function, if it succeeds
 * @return new directory object, which must be freed by closedir(),
 *     or NULL w/ errno
 * @errors ENOMEM and fd is closed
 */
DIR *fdopendir(int fd) {

  // sanity check file descriptor
  struct stat st;
  if (fstat(fd, &st))
    return 0;
  if (!S_ISDIR(st.st_mode)) {
    enotdir();
    return 0;
  }
  if (IsLinux() && (__sys_fcntl(fd, F_GETFL) & _O_PATH)) {
    ebadf();
    return 0;
  }

  // allocate directory iterator object
  DIR *dir;
  if (!(dir = calloc(1, sizeof(*dir))))
    return 0;
  dir->lock = (pthread_mutex_t)PTHREAD_MUTEX_INITIALIZER;

  // on unix, file descriptor isn't required to be tracked
  dir->fd = fd;
  if (_weaken(__zipos_fdnode)) {
    dir->zipdir = _weaken(__zipos_fdnode)(fd);
    dir->zipcheck = _weaken(__zipos_present)(dir->zipdir);
  }
  if (__isfdkind(fd, kFdProc)) {
    dir->isproc = true;
    return dir;
  }
  if (!__isfdkind(fd, kFdZip)) {
    if (IsWindows() && __isfdkind(fd, kFdDevRandom) &&
        __get_pib()->fds.p[fd].devdir) {
      dir->isdev = __get_pib()->fds.p[fd].devdir;
      return dir;
    }
    if (IsWindows()) {
      if (!fdopendir_nt(dir, fd)) {
        return dir;
      } else {
        free(dir);
        return 0;
      }
    }
    return dir;
  }
  dir->iszip = true;

  // ensure open /zip/... file is a directory
  struct ZiposHandle *h =
      (struct ZiposHandle *)(intptr_t)__get_pib()->fds.p[fd].handle;
  if (h->isvirtual) {
    dir->isvirtual = true;
    return dir;
  }
  if (h->cfile != ZIPOS_SYNTHETIC_DIRECTORY &&
      !S_ISDIR(GetZipCfileMode(h->zipos->map + h->cfile))) {
    free(dir);
    enotdir();
    return 0;
  }

  // get path of this file descriptor and ensure trailing slash
  size_t len;
  const char *name;
  if (h->cfile != ZIPOS_SYNTHETIC_DIRECTORY) {
    len = ZIP_CFILE_NAMESIZE(h->zipos->map + h->cfile);
    name = ZIP_CFILE_NAME(h->zipos->map + h->cfile);
  } else {
    len = h->size;
    name = (const char *)h->data;
  }
  if (len + 2 > ZIPOS_PATH_MAX) {
    free(dir);
    enametoolong();
    return 0;
  }
  if (len)
    memcpy(dir->zip.prefix.path, name, len);
  if (len && dir->zip.prefix.path[len - 1] != '/')
    dir->zip.prefix.path[len++] = '/';
  dir->zip.prefix.path[len] = 0;
  dir->zip.prefix.len = len;

  // setup state values for directory iterator
  dir->zip.zipos = h->zipos;
  dir->zip.offset = GetZipCdirOffset(h->zipos->cdir);
  dir->zip.records = GetZipCdirRecords(h->zipos->cdir);
  dir->zip.inode = __zipos_inode(h->zipos, h->cfile, dir->zip.prefix.path,
                                 dir->zip.prefix.len);

  return dir;
}

/**
 * Opens directory, e.g.
 *
 *     DIR *d;
 *     struct dirent *e;
 *     d = opendir(path);
 *     while ((e = readdir(d))) {
 *       printf("%s/%s\n", path, e->d_name);
 *     }
 *     closedir(d);
 *
 * The ordering of readdir() entries is undefined; consider scandir().
 *
 * Cosmopolitan simulates directory listings under `/zip/...` based on
 * the read-only zip names in GetProgramExecutableName().
 *
 * On Windows, opening the UNIX root folder (i.e. `opendir("/")`) will
 * have synthetic entries for drive letters based on GetLogicalDrives().
 *
 * @returns newly allocated DIR object, or NULL w/ errno
 * @errors ENOENT, ENOTDIR, EACCES, EMFILE, ENFILE, ENOMEM
 * @raise ECANCELED if thread was cancelled in masked mode
 * @raise EINTR if we needed to block and a signal was delivered instead
 * @cancelationpoint
 * @see glob()
 */
DIR *opendir(const char *name) {
#if 0  // TODO: does it help?
  if (IsWindows() && !kisdangerous(name))
    cosmo_warmup_directory(name, false);
#endif
  return __opendirat(AT_FDCWD, name);
}

// whether `name` spells the root: slashes and dot components only
static bool IsRootPath(const char *name) {
  if (name[0] != '/')
    return false;
  for (const char *p = name; *p;) {
    while (*p == '/')
      ++p;
    if (*p == '.' && (!p[1] || p[1] == '/')) {
      ++p;
    } else if (*p) {
      return false;
    }
  }
  return true;
}

DIR *__opendirat(int dirfd, const char *name) {
  int fd;
  DIR *res;
  fd = openat(dirfd, name, O_RDONLY | O_DIRECTORY | O_NOCTTY | O_CLOEXEC);
  if (fd == -1)
    return 0;
  if (_weaken(__zipos_setfdnode))
    _weaken(__zipos_setfdnode)(fd, dirfd, name);
  res = fdopendir(fd);
  if (!res) {
    close(fd);
    return 0;
  }
  // the zip store hangs off the root, as readdir_nt shows it; on unix
  // the kernel's listing of / doesn't know, so it gets the entry here
  if (!IsWindows() && _weaken(__zipos_get) && _weaken(__zipos_get)() &&
      IsRootPath(name))
    res->ziproot = true;
  return res;
}

static struct dirent *readdir_zipos(DIR *dir) {
  struct dirent *ent = 0;
  while (!ent && dir->offset < dir->zip.records + 2) {
    if (!dir->offset) {
      ent = &dir->ent;
      ent->d_type = DT_DIR;
      ent->d_name[0] = '.';
      ent->d_name[1] = 0;
      ent->d_ino = dir->zip.inode;
    } else if (dir->offset == 1) {
      ent = &dir->ent;
      ent->d_type = DT_DIR;
      ent->d_name[0] = '.';
      ent->d_name[1] = '.';
      ent->d_name[2] = 0;
      struct ZiposUri p;
      if ((p.len = dir->zip.prefix.len)) {
        memcpy(p.path, dir->zip.prefix.path, p.len);
        while (p.len && p.path[p.len - 1] == '/')
          --p.len;
        while (p.len && p.path[p.len - 1] != '/')
          --p.len;
        while (p.len && p.path[p.len - 1] == '/')
          --p.len;
        p.path[p.len] = 0;
        ent->d_ino = __zipos_inode(
            dir->zip.zipos, __zipos_scan(dir->zip.zipos, &p), p.path, p.len);
      } else {
        struct stat st;
        stat("/", &st);
        ent->d_ino = st.st_ino;
      }
    } else {
      const char *s = ZIP_CFILE_NAME(dir->zip.zipos->map + dir->zip.offset);
      size_t n = ZIP_CFILE_NAMESIZE(dir->zip.zipos->map + dir->zip.offset);
      if (n > dir->zip.prefix.len &&
          !memcmp(dir->zip.prefix.path, s, dir->zip.prefix.len)) {
        s += dir->zip.prefix.len;
        n -= dir->zip.prefix.len;
        const char *p = memchr(s, '/', n);
        int d_type;
        if (p) {
          n = p - s;
          d_type = DT_DIR;
        } else if (S_ISDIR(GetZipCfileMode(dir->zip.zipos->map +
                                           dir->zip.offset))) {
          d_type = DT_DIR;
        } else {
          d_type = DT_REG;
        }
        if ((n = MIN(n, sizeof(ent->d_name) - 1)) &&
            critbit0_emplace(&dir->zip.found, s, n) == 1) {
          ent = &dir->ent;
          ent->d_ino = dir->zip.offset;
          ent->d_type = d_type;
          memcpy(ent->d_name, s, n);
          ent->d_name[n] = 0;
        }
      }
      dir->zip.offset +=
          ZIP_CFILE_HDRSIZE(dir->zip.zipos->map + dir->zip.offset);
    }
    dir->offset++;
  }
  if (ent)
    ent->d_off = dir->index;
  return ent;
}

static struct dirent *readdir_unix(DIR *dir) {
  if (dir->buf_pos >= dir->buf_end) {
    long basep = dir->offset;
    if (IsNetbsd() || IsFreebsd()) {
      unsigned long seeky = lseek(dir->fd, 0, SEEK_CUR);
      unassert(seeky <= INT_MAX);
      dir->offset = seeky << 32;
    }
    int e = errno;
    int rc = sys_getdents(dir->fd, dir->buf, sizeof(dir->buf), &basep);
    STRACE("sys_getdents(%d) → %d% m", dir->fd, rc);
    if (rc > 0 && __inotify_watching && _weaken(__ino_fd))
      _weaken(__ino_fd)(dir->fd, IN_ACCESS);
    // a directory that was removed is at its end, as glibc has it
    if (rc == -1 && errno == ENOENT) {
      errno = e;
      rc = 0;
    }
    if (rc == -1)
      dir->failed = true;
    if (!rc || rc == -1)
      return NULL;
    dir->buf_pos = 0;
    dir->buf_end = rc;
  }
  struct dirent *ent;
  if (IsLinux()) {
    ent = (struct dirent *)(dir->buf + dir->buf_pos);
    dir->buf_pos += ent->d_reclen;
    dir->offset = ent->d_off;
  } else if (IsOpenbsd()) {
    struct dirent_openbsd *obsd =
        (struct dirent_openbsd *)(dir->buf + dir->buf_pos);
    dir->buf_pos += obsd->d_reclen;
    dir->offset = obsd->d_off;
    ent = &dir->ent;
    ent->d_ino = obsd->d_fileno;
    ent->d_off = obsd->d_off;
    ent->d_type = obsd->d_type;
    memcpy(ent->d_name, obsd->d_name, obsd->d_namlen + 1);
  } else if (IsNetbsd()) {
    struct dirent_netbsd *nbsd =
        (struct dirent_netbsd *)(dir->buf + dir->buf_pos);
    dir->buf_pos += nbsd->d_reclen;
    ent = &dir->ent;
    ent->d_ino = nbsd->d_fileno;
    ent->d_off = (dir->offset += nbsd->d_reclen);
    ent->d_type = nbsd->d_type;
    size_t n =
        MIN(nbsd->d_namlen, MIN(sizeof(ent->d_name) - 1, sizeof(nbsd->d_name)));
    memcpy(ent->d_name, nbsd->d_name, n);
    ent->d_name[n] = 0;
  } else {
    struct dirent_bsd *bsd = (struct dirent_bsd *)(dir->buf + dir->buf_pos);
    dir->buf_pos += bsd->d_reclen;
    ent = &dir->ent;
    ent->d_ino = bsd->d_fileno;
    // seekdir() counts entries here, and linux's d_off names the one
    // after the entry
    ent->d_off = IsXnu() ? ++dir->offset : dir->offset++;
    ent->d_type = bsd->d_type;
    memcpy(ent->d_name, bsd->d_name, bsd->d_namlen + 1);
  }
  return ent;
}

static struct dirent *readdir_proc(DIR *dir) {
  struct ProcfsHandle *h =
      (struct ProcfsHandle *)(intptr_t)__get_pib()->fds.p[dir->fd].handle;
  if (!_weaken(__procfs_readdir)(h, dir->index, &dir->ent))
    return 0;
  return &dir->ent;
}

// what open-nt.c makes up under /dev, in the order linux happens to
// list the common ones; the links are what /dev/stdin and friends are
static const char kDevNames[][8] = {"full", "null",   "zero",   "random",
                                    "urandom", "tty", "ptmx",   "stdin",
                                    "stdout",  "stderr", "fd",  "pts"};

// the /dev, /dev/pts and /dev/fd listings on windows
static struct dirent *readdir_dev(DIR *dir) {
  struct dirent *ent = &dir->ent;
  long i = dir->index;  // readdir() counts it up
  ent->d_off = i + 1;
  if (i < 2) {
    strcpy(ent->d_name, i ? ".." : ".");
    ent->d_type = DT_DIR;
    ent->d_ino = 0x646576 + (i ? 0 : dir->isdev);
    return ent;
  }
  i -= 2;
  if (dir->isdev == 1) {
    if (i >= ARRAYLEN(kDevNames))
      return 0;
    strcpy(ent->d_name, kDevNames[i]);
    ent->d_type = i >= 10 ? DT_DIR : i >= 7 ? DT_LNK : DT_CHR;
    ent->d_ino = 0x64657600 + i;
    return ent;
  }
  if (dir->isdev == 2) {
    int nums[64];
    int n = _weaken(__pty_list_nt) ? _weaken(__pty_list_nt)(nums, 64) : 0;
    if (i >= n || i >= 64)
      return 0;
    FormatInt32(ent->d_name, nums[i]);
    ent->d_type = DT_CHR;
    ent->d_ino = 0x70747300 + nums[i];
    return ent;
  }
  // /dev/fd: the open descriptors, with dir->offset as the cursor
  for (; dir->offset < __get_pib()->fds.n; ++dir->offset) {
    if (!__isfdopen(dir->offset))
      continue;
    FormatInt32(ent->d_name, dir->offset);
    ent->d_type = DT_LNK;
    ent->d_ino = 0x66640000 + dir->offset;
    ++dir->offset;
    return ent;
  }
  return 0;
}

// a /zip listing with the overlay directory's entries in front, and
// without the store's names it replaced or removed
static struct dirent *readdir_overlay(DIR *dir) {
  struct dirent *e;
  if (!dir->ovldone) {
    if (!dir->ovl)
      dir->ovl = _weaken(__zipos_ovl_opendir)(dir->zip.prefix.path,
                                              dir->zip.prefix.len);
    while (dir->ovl && (e = readdir(dir->ovl))) {
      if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..") ||
          _weaken(__zipos_ovl_internal)(dir->zip.prefix.path,
                                        dir->zip.prefix.len, e->d_name))
        continue;
      if (critbit0_insert(&dir->ovlseen, e->d_name) == -1)
        return 0;
      dir->ent = *e;
      dir->ent.d_off = dir->index;
      return &dir->ent;
    }
    dir->ovldone = true;
    if (dir->ovl) {
      closedir(dir->ovl);
      dir->ovl = 0;
    }
  }
  while ((e = readdir_zipos(dir))) {
    if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
      break;
    if (!critbit0_contains(&dir->ovlseen, e->d_name) &&
        !_weaken(__zipos_ovl_hidden)(dir->zip.prefix.path, dir->zip.prefix.len,
                                     e->d_name))
      break;
  }
  return e;
}

static struct dirent *readdir_impl(DIR *dir) {
  struct dirent *res;
  if (dir->isdev) {
    res = readdir_dev(dir);
  } else if (dir->isvirtual) {
    if (dir->index < 2) {
      strcpy(dir->ent.d_name, dir->index ? ".." : ".");
      dir->ent.d_type = DT_DIR;
      struct stat st;
      if (fstatat(dir->fd, dir->ent.d_name, &st, 0)) return 0;
      dir->ent.d_ino = st.st_ino;
      res = &dir->ent;
    } else res = 0;
  } else if (dir->isproc) {
    res = readdir_proc(dir);
  } else if (dir->iszip) {
    res = _weaken(__zipos_ovl_opendir) ? readdir_overlay(dir)
                                       : readdir_zipos(dir);
  } else if (IsWindows()) {
    res = readdir_nt(dir);
  } else {
    res = readdir_unix(dir);
  }
  if (dir->ziproot) {
    if (res) {
      if (!strcmp(res->d_name, "zip"))
        dir->gotzip = true;
    } else if (!dir->gotzip && !dir->failed) {
      struct stat st;
      dir->gotzip = true;
      if (!stat("/zip", &st)) {
        strcpy(dir->ent.d_name, "zip");
        dir->ent.d_ino = st.st_ino;
        dir->ent.d_type = DT_DIR;
        res = &dir->ent;
      }
    }
  }
  if (dir->zipdir) {
    if (!res && dir->failed) return 0;
    if (res) {
      if (dir->zipcheck && _weaken(__zipos_ischild)(dir->zipdir, res->d_name) &&
          critbit0_insert(&dir->merged, res->d_name) == -1) return 0;
    } else if (!dir->mergedone) {
      while ((dir->zipchild = _weaken(__zipos_child)(dir->zipdir, dir->zipchild, &dir->ent))) {
        if (!dir->zipcheck || !critbit0_contains(&dir->merged, dir->ent.d_name)) {
          res = &dir->ent;
          break;
        }
      }
      if (!dir->zipchild) dir->mergedone = true;
    }
  }
  if (res) {
    ++dir->index;
    res->d_reclen = 8 + 8 + 2 + 1 + strlen(res->d_name) + 1;
    res->d_reclen += 7;
    res->d_reclen &= -8;
  }
  return res;
}

/**
 * Reads next entry from directory stream.
 *
 * This API doesn't define any particular ordering. It will absolutely
 * vary across OSes. This is an *important* thing to consider when you
 * build programs that need to have deterministic output. One way you
 * can bring order to directory entries is by using scandir().
 *
 * @param dir is the object opendir() or fdopendir() returned
 * @return next entry or NULL on end or error, which can be
 *     differentiated by setting errno to 0 beforehand
 * @threadunsafe
 */
struct dirent *readdir(DIR *dir) {
  struct dirent *e;
  if (dir) {
    lockdir(dir);
    e = readdir_impl(dir);
    unlockdir(dir);
  } else {
    efault();
    e = 0;
  }
  return e;
}

/**
 * Reads directory entry reentrantly.
 *
 * @param dir is the object opendir() or fdopendir() returned
 * @param output is where directory entry is copied if not eof
 * @param result will receive `output` pointer, or null on eof
 * @return 0 on success, or errno on error
 * @returnserrno
 */
errno_t readdir_r(DIR *dir, struct dirent *output, struct dirent **result) {
  int err, olderr;
  struct dirent *entry;
  lockdir(dir);
  olderr = errno;
  errno = 0;
  entry = readdir_impl(dir);
  err = errno;
  errno = olderr;
  if (err) {
    unlockdir(dir);
    return err;
  }
  if (entry) {
    memcpy(output, entry, entry->d_reclen);
  } else {
    output = 0;
  }
  unlockdir(dir);
  *result = output;
  return 0;
}

/**
 * Closes directory object returned by opendir().
 * @return 0 on success or -1 w/ errno
 */
int closedir(DIR *dir) {
  int rc = 0;
  if (dir) {
    critbit0_clear(&dir->merged);
    critbit0_clear(&dir->ovlseen);
    if (dir->ovl)
      closedir(dir->ovl);
    if (dir->iszip && !dir->isvirtual)
      critbit0_clear(&dir->zip.found);
    if (dir->fd != -1)
      rc |= close(dir->fd);
    if (IsWindows() && !dir->iszip && !dir->isproc && !dir->isdev)
      free(dir->ntbuf);
    free(dir);
  }
  return rc;
}

/**
 * Returns offset into directory data.
 */
// linux hands out the kernel's d_off, and glibc's telldir() is the one
// of the last entry, which seekdir() gives back to lseek(). listings
// with entries of our own (zip overlays, /proc, windows) count instead
static bool dirstream_seeks(DIR *dir) {
  return IsLinux() && !dir->iszip && !dir->isproc && !dir->isvirtual &&
         !dir->ziproot && !dir->zipdir;
}

long telldir(DIR *dir) {
  long rc;
  lockdir(dir);
  rc = dirstream_seeks(dir) ? dir->offset : dir->index;
  unlockdir(dir);
  return rc;
}

/**
 * Returns file descriptor associated with DIR object.
 */
int dirfd(DIR *dir) {
  return dir->fd;
}

static void rewinddir_impl(DIR *dir) {
  critbit0_clear(&dir->merged);
  critbit0_clear(&dir->ovlseen);
  if (dir->ovl)
    closedir(dir->ovl);
  dir->ovl = 0;
  dir->ovldone = false;
  dir->zipchild = 0;
  dir->mergedone = false;
  dir->failed = false;
  dir->gotzip = false;
  if (dir->isvirtual) { dir->index = 0; return; }
  if (dir->isdev) {
    dir->index = 0;
    dir->offset = 0;
    return;
  }
  if (dir->isproc) {
    dir->index = 0;
  } else if (dir->iszip) {
    critbit0_clear(&dir->zip.found);
    dir->index = 0;
    dir->offset = 0;
    dir->zip.offset = GetZipCdirOffset(dir->zip.zipos->cdir);
  } else if (!IsWindows()) {
    if (!lseek(dir->fd, 0, SEEK_SET)) {
      dir->buf_pos = dir->buf_end = 0;
      dir->offset = 0;
      dir->index = 0;
    }
  } else {
    dir->gotdot = false;
    dir->gotdotdot = false;
    if (dir->isroot) {
      dir->drives = GetLogicalDrives();
      dir->virts = GetVirtualRoots();
    }
    dir->isdone = false;
    dir->restart = true;
    dir->ntbuf_next = -1u;
    dir->index = 0;
  }
}

/**
 * Seeks to beginning of directory stream.
 */
void rewinddir(DIR *dir) {
  lockdir(dir);
  rewinddir_impl(dir);
  unlockdir(dir);
}

/**
 * Seeks in directory stream.
 */
void seekdir(DIR *dir, long tell) {
  lockdir(dir);
  if (dirstream_seeks(dir)) {
    if (lseek(dir->fd, tell, SEEK_SET) != -1) {
      dir->buf_pos = dir->buf_end = 0;
      dir->offset = tell;
      dir->failed = false;
    }
  } else {
    rewinddir_impl(dir);
    for (long i = 0; i < tell; ++i)
      readdir_impl(dir);
  }
  unlockdir(dir);
}

__weak_reference(readdir, readdir64);
__weak_reference(readdir_r, readdir_r64);

/**
 * Stores entry in Linux's getdents64() layout at `off`, if it fits.
 *
 * @return offset after the entry, or 0 if it didn't fit
 */
size_t __dirent_pack(void *buf, size_t len, size_t off,
                     const struct dirent *ent) {
  size_t namelen = strlen(ent->d_name);
  size_t head = __builtin_offsetof(struct dirent, d_name);
  size_t reclen = (head + namelen + 1 + 7) & -8;
  if (off + reclen > len)
    return 0;
  struct dirent d;
  d.d_ino = ent->d_ino;
  d.d_off = ent->d_off;
  d.d_reclen = reclen;
  d.d_type = ent->d_type;
  memcpy((char *)buf + off, &d, head);
  memcpy((char *)buf + off + head, ent->d_name, namelen + 1);
  bzero((char *)buf + off + head + namelen + 1, reclen - head - namelen - 1);
  return off + reclen;
}

// whether a page of ours takes a write, which the map table doesn't
// say: a PROT_NONE page is mapped all the same
static bool getdents_writable(const char *page) {
  if (IsWindows()) {
    struct NtMemoryBasicInformation mbi;
    if (!VirtualQuery(page, &mbi, sizeof(mbi)) || mbi.State != kNtMemCommit ||
        (mbi.Protect & kNtPageGuard))
      return false;
    return !!(mbi.Protect & (kNtPageReadwrite | kNtPageWritecopy |
                             kNtPageExecuteReadwrite |
                             kNtPageExecuteWritecopy));
  }
  return !kisdangerous(page);
}

// how far into buf can be written: whole pages up to the first one
// that can't be, as linux stores entries until the copy faults
size_t __getdents_usable(const char *buf, size_t len) {
  size_t n = 0;
  while (n < len) {
    if (!getdents_writable(buf + n))
      break;
    size_t next = (((uintptr_t)buf + n) | (__pagesize - 1)) + 1 - (uintptr_t)buf;
    n = MIN(len, next);
  }
  return n;
}

// whether an nt entry is one the listing shows: not a system file,
// and a name that fits a dirent once it's utf-8
textwindows static bool getdents_nt_listed(
    const struct NtFileIdBothDirectoryInformation *e, struct dirent *ent) {
  if (e->FileAttributes & kNtFileAttributeSystem)
    return false;
  char16_t name16[260];
  size_t n = e->FileNameLength / sizeof(char16_t);
  if (n >= ARRAYLEN(name16))
    n = ARRAYLEN(name16) - 1;
  memcpy(name16, e->FileName, n * sizeof(char16_t));
  name16[n] = 0;
  axdx_t tpr = tprecode16to8(ent->d_name, sizeof(ent->d_name), name16);
  if (tpr.ax >= sizeof(ent->d_name) - 1)
    return false;
  __ntname_unmap(ent->d_name, tpr.ax);
  return true;
}

// puts the handle's listing back to right after its first `pos` entries,
// for an entry that was read but didn't fit the caller's buffer
textwindows static void getdents_nt_rewind(int64_t handle, char *nt,
                                           size_t ntlen, long pos) {
  struct NtIoStatusBlock iosb;
  struct dirent ent;
  bool restart = true;
  while (pos > 0) {
    NtStatus st =
        NtQueryDirectoryFile(handle, 0, 0, 0, &iosb, nt, ntlen,
                             kNtFileIdBothDirectoryInformation, true, 0, restart);
    restart = false;
    if (st == kNtStatusPending) {
      WaitForSingleObject(handle, -1u);
      st = iosb.Status;
    }
    if (st & 0x80000000u)
      break;
    if (getdents_nt_listed((struct NtFileIdBothDirectoryInformation *)nt, &ent))
      --pos;
  }
}

// a batch straight from the directory handle; the shared cursor counts
// the entries handed out, and zero (a fresh open, or lseek(fd, 0))
// starts the listing over. a buffer too small for a batch is filled an
// entry at a time, since what the handle gives out can't go back
textwindows static ssize_t getdents_nt(int fd, char *buf, size_t len) {
  struct Fd *f = __get_pib()->fds.p + fd;
  if (f->flags & _O_PATH)
    return ebadf();
  struct NtByHandleFileInformation wst;
  if (!GetFileInformationByHandle(f->handle, &wst))
    return __winerr();
  if (!(wst.dwFileAttributes & kNtFileAttributeDirectory))
    return enotdir();
  uint64_t selfid = (uint64_t)wst.nFileIndexHigh << 32 | wst.nFileIndexLow;
  // the dot entry is the smallest there is
  if (len < 24)
    return einval();
  size_t usable = __getdents_usable(buf, len);
  if (!usable)
    return efault();
  // an entry grows at most 1.3x going from utf-16 to utf-8 (a 255 unit
  // name: 614 bytes there, 792 here), so this many bytes of NT entries
  // always fit; below that one entry is taken at a time
  size_t ntlen = usable / 13 * 10;
  bool single = ntlen < 616;
  if (single)
    ntlen = 616;
  if (ntlen > DIRSTREAM_NTBUF)
    ntlen = DIRSTREAM_NTBUF;
  char *nt;
  if (!(nt = malloc(ntlen)))
    return -1;
  ssize_t rc = 0;
  size_t off = 0;
  long pos = 0;
  if (f->cursor) {
    __cursor_lock(f->cursor);
    pos = f->cursor->shared->pointer;
  }
  struct NtIoStatusBlock iosb;
  struct NtFileStandardInformation fsi;
  // a removed directory still lists its dot entries; linux lists nothing
  if (!NtQueryInformationFile(f->handle, &iosb, &fsi, sizeof(fsi),
                              kNtFileStandardInformation) &&
      fsi.DeletePending)
    goto Done;
  for (bool more = true; more && (!off || single);) {
    NtStatus st = NtQueryDirectoryFile(f->handle, 0, 0, 0, &iosb, nt, ntlen,
                                       kNtFileIdBothDirectoryInformation,
                                       single, 0, !pos);
    if (st == kNtStatusPending) {
      WaitForSingleObject(f->handle, -1u);
      st = iosb.Status;
    }
    if (st == 0x80000006u ||  // STATUS_NO_MORE_FILES
        st == 0xC000000Fu)    // STATUS_NO_SUCH_FILE (empty on some fs)
      break;
    if (st & 0x80000000u) {
      if (st == 0xC0000103u ||  // STATUS_NOT_A_DIRECTORY
          st == 0xC000000Du)    // STATUS_INVALID_PARAMETER
        rc = enotdir();
      else
        errno = __winerrno(RtlNtStatusToDosError(st)), rc = -1;
      break;
    }
    for (uint32_t next = 0;;) {
      struct NtFileIdBothDirectoryInformation *e =
          (struct NtFileIdBothDirectoryInformation *)(nt + next);
      struct dirent ent;
      if (getdents_nt_listed(e, &ent)) {
        ent.d_ino = e->FileId ? e->FileId : selfid;
        ent.d_type = GetNtDirentType(e->FileAttributes, e->EaSize);
        ent.d_off = pos + 1;
        size_t next_off = __dirent_pack(buf, usable, off, &ent);
        if (next_off) {
          off = next_off;
          ++pos;
        } else if (!off) {
          // the first entry has no room: the buffer is too small for
          // it, or the memory behind it ran out
          size_t head = __builtin_offsetof(struct dirent, d_name);
          size_t reclen = (head + strlen(ent.d_name) + 1 + 7) & -8;
          rc = reclen > len ? einval() : efault();
          getdents_nt_rewind(f->handle, nt, ntlen, pos);
          more = false;
          break;
        } else {
          getdents_nt_rewind(f->handle, nt, ntlen, pos);
          more = false;
          break;
        }
      }
      if (!e->NextEntryOffset)
        break;
      next += e->NextEntryOffset;
    }
    if (rc != -1)
      rc = off;
  }
Done:
  if (f->cursor) {
    f->cursor->shared->pointer = pos;
    __cursor_unlock(f->cursor);
  }
  free(nt);
  return rc;
}

// xnu and freebsd: getdirentries() entries, which take at most half the
// room of linux's; the kernel keeps the position
static ssize_t getdents_bsd(int fd, char *buf, size_t len) {
  if (len < 24)
    return einval();
  size_t want = len;
  if (!(len = __getdents_usable(buf, len)))
    return efault();
  size_t n = len / 2;
  if (n < 268)
    return want / 2 < 268 ? einval() : efault();
  if (n > 32768)
    n = 32768;
  char *tmp;
  if (!(tmp = malloc(n)))
    return -1;
  long basep = 0;
  int e = errno;
  ssize_t rc = sys_getdents(fd, tmp, n, &basep);
  // a directory that was removed is at its end, as glibc has it
  if (rc == -1 && errno == ENOENT) {
    errno = e;
    rc = 0;
  }
  size_t off = 0;
  long idx = 0;
  for (size_t p = 0; rc > 0 && p + 8 <= (size_t)rc;) {
    struct dirent_bsd *bsd = (struct dirent_bsd *)(tmp + p);
    if (!bsd->d_reclen)
      break;
    p += bsd->d_reclen;
    struct dirent ent;
    ent.d_ino = bsd->d_fileno;
    ent.d_off = ++idx;
    ent.d_type = bsd->d_type;
    size_t nl = MIN(bsd->d_namlen, sizeof(ent.d_name) - 1);
    memcpy(ent.d_name, bsd->d_name, nl);
    ent.d_name[nl] = 0;
    size_t next = __dirent_pack(buf, len, off, &ent);
    if (next)
      off = next;
  }
  free(tmp);
  return rc > 0 ? (ssize_t)off : rc;
}

// xnu's getdirentries64 record: the seek offset of each entry lets a
// listing resume right after it
struct dirent64_xnu {
  uint64_t d_ino;
  uint64_t d_seekoff;
  uint16_t d_reclen;
  uint16_t d_namlen;
  uint8_t d_type;
  char d_name[1024];
};

// apfs gives no seek offset per entry (d_seekoff is zero and the
// position jumps to the end once a listing is read), so the entries the
// caller's buffer couldn't hold are kept here by descriptor and handed
// out by the next call, the way linux fills a small buffer from where
// the last one stopped. a seek or close drops what's kept
#define DENT_CACHE 32
struct DentCache {
  int fd;
  char *buf;
  size_t len, off;
};
static struct DentCache g_dents[DENT_CACHE];
static pthread_mutex_t g_dents_lock = PTHREAD_MUTEX_INITIALIZER;

static struct DentCache *DentFind(int fd) {
  for (int i = 0; i < DENT_CACHE; ++i)
    if (g_dents[i].buf && g_dents[i].fd == fd)
      return g_dents + i;
  return 0;
}

static void DentDrop(struct DentCache *c) {
  free(c->buf);
  c->buf = 0;
}

void __getdents_forget_xnu(int fd) {
  struct DentCache *c;
  pthread_mutex_lock(&g_dents_lock);
  if ((c = DentFind(fd)))
    DentDrop(c);
  pthread_mutex_unlock(&g_dents_lock);
}

// packs the xnu records at buf[off..len) into the caller's buffer,
// returning what was packed and leaving off at the first that didn't fit
static size_t DentPack(const char *src, size_t len, size_t *off, char *dst,
                       size_t cap, long *idx) {
  size_t out = 0;
  while (*off + 21 <= len) {
    const struct dirent64_xnu *bsd = (const struct dirent64_xnu *)(src + *off);
    if (bsd->d_reclen < 21)
      break;
    struct dirent ent;
    ent.d_ino = bsd->d_ino;
    ent.d_off = ++*idx;
    ent.d_type = bsd->d_type;
    size_t nl = MIN(bsd->d_namlen, sizeof(ent.d_name) - 1);
    memcpy(ent.d_name, bsd->d_name, nl);
    ent.d_name[nl] = 0;
    size_t next = __dirent_pack(dst, cap, out, &ent);
    if (!next) {
      --*idx;
      break;
    }
    out = next;
    *off += bsd->d_reclen;
  }
  return out;
}

static ssize_t getdents_xnu(int fd, char *buf, size_t len) {
  if (len < 24)
    return einval();
  // a count that's fine for an entry over a buffer that isn't is EFAULT
  size_t want = len;
  if (!(len = __getdents_usable(buf, len)))
    return efault();
  long idx = 0;
  pthread_mutex_lock(&g_dents_lock);
  struct DentCache *c = DentFind(fd);
  if (c) {
    size_t out = DentPack(c->buf, c->len, &c->off, buf, len, &idx);
    if (c->off >= c->len)
      DentDrop(c);
    pthread_mutex_unlock(&g_dents_lock);
    return out ? (ssize_t)out : want > len ? efault() : einval();
  }
  pthread_mutex_unlock(&g_dents_lock);
  size_t n = 65536;
  char *tmp;
  if (!(tmp = malloc(n)))
    return -1;
  int64_t basep = 0;
  int e = errno;
  ssize_t rc = __xnu_getdirentries64(fd, tmp, n, &basep);
  // a directory that was removed is at its end, as glibc has it
  if (rc == -1 && errno == ENOENT) {
    errno = e;
    rc = 0;
  }
  // a file isn't a directory: xnu says EINVAL where linux says ENOTDIR
  if (rc == -1 && errno == EINVAL) {
    struct stat st;
    if (!fstat(fd, &st) && !S_ISDIR(st.st_mode))
      errno = ENOTDIR;
  }
  if (rc <= 0) {
    free(tmp);
    return rc;
  }
  size_t off = 0;
  size_t out = DentPack(tmp, rc, &off, buf, len, &idx);
  if (off < (size_t)rc) {
    pthread_mutex_lock(&g_dents_lock);
    struct DentCache *slot = 0;
    for (int i = 0; i < DENT_CACHE && !slot; ++i)
      if (!g_dents[i].buf)
        slot = g_dents + i;
    if (slot) {
      slot->fd = fd;
      slot->buf = tmp;
      slot->len = rc;
      slot->off = off;
      tmp = 0;
    }
    pthread_mutex_unlock(&g_dents_lock);
  }
  free(tmp);
  return out ? (ssize_t)out : want > len ? efault() : einval();
}

/**
 * Reads directory entries in Linux's getdents64() layout.
 *
 * This is the system call behind readdir(), for programs that read
 * directories through it themselves. On Linux it's the kernel's. On the
 * other hosts it lists directories of the host file system and of the
 * /proc emulation, with d_ino and d_type filled in; d_off counts
 * entries and isn't a position to seek to, but lseek(fd, 0, SEEK_SET)
 * starts the listing over. What opendir("/") makes up on Windows (drive
 * letters, /proc, /zip) isn't listed here, and /zip and the made-up
 * /dev directories aren't served.
 *
 * @return bytes stored in `buf`, 0 at the end, or -1 w/ errno
 * @raise EINVAL if `buf` can't hold the first entry
 * @raise EFAULT if `buf` can't be written, with what fit before that
 *     point returned instead when there was anything
 * @raise ENOTDIR if `fd` isn't a directory
 * @raise ENOSYS for the directories not served off Linux
 */
ssize_t getdents64(int fd, void *buf, size_t len) {
  ssize_t rc;
  long basep;
  if (IsLinux()) {
    rc = sys_getdents(fd, buf, len, &basep);
  } else if (IsWindows() && !__isfdopen(fd)) {
    rc = ebadf();
  } else if (len > 0x7fffffff) {
    rc = einval();
  } else if (kisdangerous(buf)) {
    rc = len < 24 ? einval() : efault();
  } else if (__isfdkind(fd, kFdProc)) {
    rc = _weaken(__procfs_getdents)
             ? _weaken(__procfs_getdents)(
                   (struct ProcfsHandle *)(intptr_t)__get_pib()->fds.p[fd].handle,
                   buf, len)
             : enosys();
  } else if (__isfdkind(fd, kFdZip) ||
             (IsWindows() && __isfdkind(fd, kFdDevRandom))) {
    rc = enosys();
  } else if (IsWindows()) {
    rc = __isfdkind(fd, kFdFile) ? getdents_nt(fd, buf, len) : enotdir();
  } else if (IsXnu() && __opath_xnu(fd)) {
    rc = ebadf();
  } else if (IsXnu()) {
    rc = getdents_xnu(fd, buf, len);
  } else if (IsFreebsd()) {
    rc = getdents_bsd(fd, buf, len);
  } else {
    rc = enosys();
  }
  if (rc > 0 && __inotify_watching && _weaken(__ino_fd))
    _weaken(__ino_fd)(fd, IN_ACCESS);
  STRACE("getdents64(%d, %p, %'zu) → %'zd% m", fd, buf, len, rc);
  return rc;
}
