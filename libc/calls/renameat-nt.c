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
#include "libc/nt/struct/filerenameinformation.h"
#include "libc/runtime/stack.h"
#include "libc/stdio/rand.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/rename.h"
#include "libc/sysv/errfuns.h"

textwindows static bool IsDirectory(uint32_t dwFileAttrs) {
  return (dwFileAttrs & kNtFileAttributeDirectory) &&
         !(dwFileAttrs & kNtFileAttributeReparsePoint);
}

// FileRenameInfoEx flags; they overlay the Replace field
#define kNtFileRenameFlagReplaceIfExists 0x00000001u
#define kNtFileRenameFlagPosixSemantics  0x00000002u

// Renames with POSIX semantics, which unlinks a destination that other
// handles still have open, the way MoveFileEx() can't. Windows 10 1607+.
textwindows static bool PosixRename(const char16_t *oldpath16,
                                    const char16_t *newpath16) {
  struct {
    struct NtFileRenameInformation info;
    char16_t tail[PATH_MAX];
  } M;
  int64_t fh = CreateFile(
      oldpath16, kNtDelete | kNtSynchronize,
      kNtFileShareRead | kNtFileShareWrite | kNtFileShareDelete, 0,
      kNtOpenExisting, kNtFileFlagBackupSemantics, 0);
  if (fh == -1)
    return false;
  size_t n = strlen16(newpath16);
  M.info.Replace =
      kNtFileRenameFlagReplaceIfExists | kNtFileRenameFlagPosixSemantics;
  M.info.RootDir = 0;
  M.info.FileNameLength = n * sizeof(char16_t);
  memcpy(M.info.FileName, newpath16, (n + 1) * sizeof(char16_t));
  bool ok = SetFileInformationByHandle(fh, kNtFileRenameInfoEx, &M.info,
                                       sizeof(M.info) + M.info.FileNameLength);
  CloseHandle(fh);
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

// "C:\" and "\\?\C:\", a volume's root
textwindows static bool IsRoot(const char16_t *p) {
  if (p[0] == '\\' && p[1] == '\\' && p[2] == '?' && p[3] == '\\')
    p += 4;
  return p[0] && p[1] == ':' && p[2] == '\\' && !p[3];
}

// whether `a` is a directory above `b`, case aside
textwindows static bool IsAncestor(const char16_t *a, const char16_t *b) {
  size_t i;
  for (i = 0; a[i]; ++i) {
    char16_t x = a[i], y = b[i];
    if (x >= 'A' && x <= 'Z')
      x += 'a' - 'A';
    if (y >= 'A' && y <= 'Z')
      y += 'a' - 'A';
    if (x != y)
      return false;
  }
  return i && (b[i] == '\\' || a[i - 1] == '\\') && b[i];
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
    char16_t tmp16[PATH_MAX];
  } M;
  CheckLargeStackAllocation(&M, sizeof(M));
#pragma GCC pop_options

  // translate unix to windows paths
  int n;
  if (((n = __mkntpathat(olddirfd, oldpath, M.oldpath16)) == -1) ||
      __mkntpathat(newdirfd, newpath, M.newpath16) == -1)
    return -1;

  // linux won't move a mount point's root, nor a directory under itself
  if (IsRoot(M.oldpath16) || IsRoot(M.newpath16))
    return ebusy();
  if (IsAncestor(M.oldpath16, M.newpath16) ||
      ((flags & RENAME_EXCHANGE) && IsAncestor(M.newpath16, M.oldpath16)))
    return einval();

  // similar to unlinkat() we need to explicitly check if we have
  // permission to delete an entry from a directory
  if (n && M.oldpath16[n - 1] != '\\') {
    while (n && M.oldpath16[n - 1] != '\\')
      --n;
    while (n && M.oldpath16[n - 1] == '\\')
      --n;
    char16_t save = M.oldpath16[n];
    M.oldpath16[n] = 0;
    if (__dir_readonly_nt(M.oldpath16))
      return eacces();
    M.oldpath16[n] = save;
  }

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

  // the same name for both is a no-op on unix; NT's rename of a
  // directory onto itself says it's not empty
  if (oldattr != -1u && newattr != -1u) {
    bool same = true;
    for (int i = 0; same; ++i) {
      char16_t a = M.oldpath16[i], b = M.newpath16[i];
      if (a >= 'A' && a <= 'Z')
        a += 'a' - 'A';
      if (b >= 'A' && b <= 'Z')
        b += 'a' - 'A';
      if (a != b)
        same = false;
      else if (!a)
        break;
    }
    if (same)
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
  if (!MoveFileEx(M.oldpath16, M.newpath16, kNtMovefileReplaceExisting)) {
    if (GetLastError() != kNtErrorAccessDenied ||
        !PosixRename(M.oldpath16, M.newpath16))
      return __fix_enotdir2(-1, M.oldpath16, M.newpath16);
  }

  // we're done
  return 0;
}

textwindows int sys_renameat_nt(int olddirfd, const char *oldpath, int newdirfd,
                                const char *newpath) {
  return sys_renameat2_nt(olddirfd, oldpath, newdirfd, newpath, 0);
}
