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
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/errno.h"
#include "libc/intrin/weaken.h"
#include "libc/nt/enum/accessmask.h"
#include "libc/nt/enum/creationdisposition.h"
#include "libc/nt/enum/filesharemode.h"
#include "libc/nt/struct/byhandlefileinformation.h"
#include "libc/nt/struct/fileattributetaginformation.h"
#include "libc/nt/enum/fileinfobyhandleclass.h"
#include "libc/limits.h"
#include "libc/nt/enum/fileflagandattributes.h"
#include "libc/nt/createfile.h"
#include "libc/nt/errors.h"
#include "libc/nt/files.h"
#include "libc/nt/runtime.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/at.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/errno.h"

void __inotify_unlinked(uint64_t);
extern bool __inotify_watching;

textwindows int sys_unlinkat_nt(int dirfd, const char *path, int flags) {

  // validate flags
  if (flags & ~AT_REMOVEDIR)
    return einval();

  // translate unix to windows path
  int n;
  char16_t path16[PATH_MAX];
  if ((n = __mkntpathat(dirfd, path, path16)) == -1)
    return -1;

  // a plain file goes through one handle, which says what it is and
  // then deletes it, as DeleteFile() would after a look by name
  uint32_t dwFileAttrs = -1u;
  int64_t dh = -1;
  if (!(flags & AT_REMOVEDIR)) {
    dh = CreateFile(path16, kNtDelete | kNtFileReadAttributes,
                    kNtFileShareRead | kNtFileShareWrite | kNtFileShareDelete,
                    0, kNtOpenExisting,
                    kNtFileFlagBackupSemantics | kNtFileFlagOpenReparsePoint,
                    0);
    if (dh == -1 && (GetLastError() == kNtErrorFileNotFound ||
                     GetLastError() == kNtErrorPathNotFound))
      return __fix_enotdir(__winerr(), path16);
    struct NtFileAttributeTagInformation tag;
    if (dh != -1 &&
        GetFileInformationByHandleEx(dh, kNtFileAttributeTagInfo, &tag,
                                     sizeof(tag)) &&
        !(tag.FileAttributes & kNtFileAttributeDirectory)) {
      dwFileAttrs = tag.FileAttributes;
    } else if (dh != -1) {
      CloseHandle(dh);
      dh = -1;
    }
  }

  // get info about file (not following symlinks)
  if (dh == -1 && (dwFileAttrs = GetFileAttributes(path16)) == -1u)
    return __fix_enotdir(__winerr(), path16);
  bool bIsActuallyDirectory = (dwFileAttrs & kNtFileAttributeDirectory) &&
                              !(dwFileAttrs & kNtFileAttributeReparsePoint);

  // check for mismatch between intention and file status
  if (flags & AT_REMOVEDIR) {
    if (!bIsActuallyDirectory)
      return enotdir();
  } else {
    if (bIsActuallyDirectory)
      return eisdir();
  }

  // check if containing directory is read only
  while (n && path16[n - 1] != '\\')
    --n;
  while (n && path16[n - 1] == '\\')
    --n;
  char16_t save = path16[n];
  path16[n] = 0;
  if (__dir_readonly_nt(path16)) {
    if (dh != -1)
      CloseHandle(dh);
    return eacces();
  }
  path16[n] = save;

  // the index the inotify scanner wants, off the handle when there's one
  uint64_t ino = 0;
  bool watched = !(dwFileAttrs & kNtFileAttributeDirectory) &&
                 _weaken(__inotify_unlinked) && _weaken(__inotify_watching) &&
                 *_weaken(__inotify_watching);
  if (dh != -1) {
    if (watched) {
      struct NtByHandleFileInformation fi;
      if (GetFileInformationByHandle(dh, &fi))
        ino = (uint64_t)fi.nFileIndexHigh << 32 | fi.nFileIndexLow;
    }
    // delete, with posix semantics, a read-only file included
    uint32_t how = 1 | 2 | 0x10;
    bool32 gone =
        SetFileInformationByHandle(dh, kNtFileDispositionInfoEx, &how, 4);
    CloseHandle(dh);
    dh = -1;
    if (gone) {
      if (ino)
        _weaken(__inotify_unlinked)(ino);
      return 0;
    }
    // a file system without that goes the old way
  }

  // unix unlink() is designed to delete read-only files
  // we need to explicitly clear the read-only status on win32
  if (dwFileAttrs & kNtFileAttributeReadonly)
    if (!SetFileAttributes(path16, dwFileAttrs & ~kNtFileAttributeReadonly))
      return eacces();

  // the inotify scanner wants to know which file we deleted, see
  // __inotify_unlinked(); the index is only worth a handle when a
  // watch exists
  if (watched && !ino) {
    int64_t h = CreateFile(
        path16, kNtFileReadAttributes,
        kNtFileShareRead | kNtFileShareWrite | kNtFileShareDelete, 0,
        kNtOpenExisting,
        kNtFileFlagBackupSemantics | kNtFileFlagOpenReparsePoint, 0);
    if (h != -1) {
      struct NtByHandleFileInformation fi;
      if (GetFileInformationByHandle(h, &fi))
        ino = (uint64_t)fi.nFileIndexHigh << 32 | fi.nFileIndexLow;
      CloseHandle(h);
    }
  }

  // now delete the file
  bool32 ok;
  if (dwFileAttrs & kNtFileAttributeDirectory) {
    ok = RemoveDirectory(path16);
  } else {
    ok = DeleteFile(path16);
  }
  if (ok && ino)
    _weaken(__inotify_unlinked)(ino);
  if (!ok) {
    uint32_t dwErrorCode = GetLastError();
    if (dwFileAttrs & kNtFileAttributeReadonly)
      SetFileAttributes(path16, dwFileAttrs);
    errno = __winerrno(dwErrorCode);
    return __fix_enotdir(-1, path16);
  }
  return 0;
}
