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
#include "libc/calls/syscall-nt.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/limits.h"
#include "libc/nt/createfile.h"
#include "libc/nt/enum/accessmask.h"
#include "libc/nt/enum/creationdisposition.h"
#include "libc/nt/enum/fileflagandattributes.h"
#include "libc/nt/enum/fileinfobyhandleclass.h"
#include "libc/nt/enum/filesharemode.h"
#include "libc/nt/enum/movefileexflags.h"
#include "libc/nt/errors.h"
#include "libc/nt/files.h"
#include "libc/nt/process.h"
#include "libc/nt/runtime.h"
#include "libc/runtime/stack.h"
#include "libc/stdio/rand.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/rename.h"
#include "libc/sysv/errfuns.h"

textwindows static bool IsDirectory(uint32_t dwFileAttrs) {
  return (dwFileAttrs & kNtFileAttributeDirectory) &&
         !(dwFileAttrs & kNtFileAttributeReparsePoint);
}

// similar to unlinkat() we need to explicitly check if we have
// permission to add or remove an entry from a directory
textwindows static bool IsParentReadonly(char16_t *path) {
  int n = strlen16(path);
  if (!n || path[n - 1] == '\\')
    return false;
  while (n && path[n - 1] != '\\')
    --n;
  while (n && path[n - 1] == '\\')
    --n;
  char16_t save = path[n];
  path[n] = 0;
  uint32_t attr = GetFileAttributes(path);
  path[n] = save;
  return attr != -1u && (attr & kNtFileAttributeReadonly);
}

#define kNtFileRenameFlagReplaceIfExists        0x01
#define kNtFileRenameFlagPosixSemantics         0x02
#define kNtFileRenameFlagIgnoreReadonlyAttribute 0x40

struct NtFileRenameInfoEx {
  uint32_t Flags;
  int64_t RootDirectory;
  uint32_t FileNameLength;
  char16_t FileName[PATH_MAX];
};

// renames file with posix semantics, which unlike MoveFileEx() is able
// to replace a file that other processes have open, so long as they've
// opened it with kNtFileShareDelete (as cosmo does). they'll still see
// the old file contents. this requires windows 10 and ntfs. if it's not
// supported then this returns false and sets kNtErrorInvalidParameter.
textwindows static bool RenamePosix(const char16_t *oldpath16,
                                    const char16_t *newpath16,
                                    struct NtFileRenameInfoEx *info) {
  uint32_t n;
  if (!(n = GetFullPathName(newpath16, PATH_MAX, info->FileName, 0)) ||
      n >= PATH_MAX) {
    SetLastError(kNtErrorInvalidParameter);
    return false;
  }
  info->Flags = kNtFileRenameFlagReplaceIfExists |
                kNtFileRenameFlagPosixSemantics |
                kNtFileRenameFlagIgnoreReadonlyAttribute;
  info->RootDirectory = 0;
  info->FileNameLength = n * sizeof(char16_t);
  int64_t h;
  if ((h = CreateFile(
           oldpath16, kNtDelete | kNtSynchronize,
           kNtFileShareRead | kNtFileShareWrite | kNtFileShareDelete, 0,
           kNtOpenExisting,
           kNtFileFlagBackupSemantics | kNtFileFlagOpenReparsePoint, 0)) == -1)
    return false;
  bool ok = SetFileInformationByHandle(h, kNtFileRenameInfoEx, info,
                                       sizeof(*info));
  uint32_t err = GetLastError();
  CloseHandle(h);
  SetLastError(err);
  return ok;
}

// Swaps two names through "<newpath>.<random>~". MoveFileEx() has no
// exchange, so this is three renames, undone as far as possible when
// one of the later ones fails.
textwindows static int ExchangeNt(char16_t *oldpath16, char16_t *newpath16,
                                  char16_t *tmp16) {
  uint32_t e;
  size_t n = strlen16(newpath16);
  if (n + 18 >= PATH_MAX)
    return enametoolong();
  memcpy(tmp16, newpath16, n * sizeof(char16_t));
  tmp16[n++] = '.';
  uint64_t r = _rand64();
  for (int i = 0; i < 16; ++i, r >>= 4)
    tmp16[n++] = "0123456789abcdef"[r & 15];
  tmp16[n++] = '~';
  tmp16[n] = 0;
  if (!MoveFileEx(newpath16, tmp16, 0))
    return __winerr();
  if (!MoveFileEx(oldpath16, newpath16, 0)) {
    e = GetLastError();
    MoveFileEx(tmp16, newpath16, 0);
    SetLastError(e);
    return __winerr();
  }
  if (!MoveFileEx(tmp16, oldpath16, 0)) {
    e = GetLastError();
    if (MoveFileEx(newpath16, oldpath16, 0))
      MoveFileEx(tmp16, newpath16, 0);
    SetLastError(e);
    return __winerr();
  }
  return 0;
}

textwindows int sys_renameat2_nt(int olddirfd, const char *oldpath,
                                 int newdirfd, const char *newpath,
                                 unsigned flags) {
  // allocate memory
#pragma GCC push_options
#pragma GCC diagnostic ignored "-Wframe-larger-than="
  struct {
    char16_t oldpath16[PATH_MAX];
    char16_t newpath16[PATH_MAX];
    struct NtFileRenameInfoEx info;
    char16_t tmp16[PATH_MAX];
  } M;
  CheckLargeStackAllocation(&M, sizeof(M));
#pragma GCC pop_options

  // translate unix to windows paths
  if (__mkntpathat(olddirfd, oldpath, M.oldpath16) == -1 ||
      __mkntpathat(newdirfd, newpath, M.newpath16) == -1)
    return -1;

  // check directory write permission
  if (IsParentReadonly(M.oldpath16) || IsParentReadonly(M.newpath16))
    return eacces();

  uint32_t oldattr = GetFileAttributes(M.oldpath16);
  uint32_t newattr = GetFileAttributes(M.newpath16);

  if (flags & RENAME_EXCHANGE) {
    if (oldattr == -1u || newattr == -1u)
      return enoent();
    return ExchangeNt(M.oldpath16, M.newpath16, M.tmp16);
  }

  if (flags & RENAME_NOREPLACE) {
    if (newattr != -1u)
      return eexist();
    if (!MoveFileEx(M.oldpath16, M.newpath16, 0))
      return __fix_enotdir2(-1, M.oldpath16, M.newpath16);
    return 0;
  }

  // simulate unix directory status errors
  if (oldattr != -1u && newattr != -1u) {
    if (!IsDirectory(oldattr) && IsDirectory(newattr))
      return eisdir();
    if (IsDirectory(oldattr) && !IsDirectory(newattr))
      return enotdir();
    if (IsDirectory(oldattr) && IsDirectory(newattr))
      if (!RemoveDirectory(M.newpath16) &&
          GetLastError() == kNtErrorDirNotEmpty)
        return enotempty();
  }

  // rename the file
  if (!RenamePosix(M.oldpath16, M.newpath16, &M.info)) {
    switch (GetLastError()) {
      case kNtErrorInvalidParameter:
      case kNtErrorInvalidFunction:
      case kNtErrorNotSupported:
        // filesystem (e.g. fat32) or windows version doesn't support it
        if (MoveFileEx(M.oldpath16, M.newpath16, kNtMovefileReplaceExisting))
          break;
        // fallthrough
      default:
        return __fix_enotdir2(__winerr(), M.oldpath16, M.newpath16);
    }
  }

  // we're done
  return 0;
}

textwindows int sys_renameat_nt(int olddirfd, const char *oldpath, int newdirfd,
                                const char *newpath) {
  return sys_renameat2_nt(olddirfd, oldpath, newdirfd, newpath, 0);
}
