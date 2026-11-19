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
#include "libc/calls/internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/strace.h"
#include "libc/limits.h"
#include "libc/nt/createfile.h"
#include "libc/nt/enum/accessmask.h"
#include "libc/nt/enum/creationdisposition.h"
#include "libc/nt/enum/fileflagandattributes.h"
#include "libc/nt/enum/filesharemode.h"
#include "libc/nt/files.h"
#include "libc/nt/runtime.h"
#include "libc/runtime/stack.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/at.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"

// the path of what `h` is open on, or of what `path16` names after
// its links are followed when `h` is -1
static textwindows int FinalPath(int64_t h, char16_t *path16) {
  bool mine = h == -1;
  if (mine &&
      (h = CreateFile(path16, kNtFileReadAttributes,
                      kNtFileShareRead | kNtFileShareWrite | kNtFileShareDelete,
                      0, kNtOpenExisting, kNtFileFlagBackupSemantics, 0)) == -1)
    return __winerr();
  uint32_t n = GetFinalPathNameByHandle(h, path16, PATH_MAX, 0);
  if (mine)
    CloseHandle(h);
  if (!n || n >= PATH_MAX)
    return n ? enametoolong() : __winerr();
  return 0;
}

textwindows int sys_linkat_nt(int olddirfd, const char *oldpath,  //
                              int newdirfd, const char *newpath, int flags) {
#pragma GCC push_options
#pragma GCC diagnostic ignored "-Wframe-larger-than="
  struct {
    char16_t newpath16[PATH_MAX];
    char16_t oldpath16[PATH_MAX];
  } M;
  CheckLargeStackAllocation(&M, sizeof(M));
#pragma GCC pop_options
  if ((flags & AT_EMPTY_PATH) && !*oldpath) {
    // the file the descriptor is open on
    if (!__isfdkind(olddirfd, kFdFile))
      return ebadf();
    if (FinalPath(__get_pib()->fds.p[olddirfd].handle, M.oldpath16) == -1)
      return -1;
  } else if (__mkntpathat(olddirfd, oldpath, M.oldpath16) == -1) {
    return -1;
  } else if ((flags & AT_SYMLINK_FOLLOW) && __nt_issymlink(M.oldpath16) &&
             FinalPath(-1, M.oldpath16) == -1) {
    return -1;
  }
  if (__mkntpathat(newdirfd, newpath, M.newpath16) == -1)
    return -1;
  // linux won't link a directory, nor to a name ending in a slash
  uint32_t attrs = GetFileAttributes(M.oldpath16);
  if (attrs != -1u && (attrs & kNtFileAttributeDirectory) &&
      !(attrs & kNtFileAttributeReparsePoint))
    return eperm();
  size_t n = strlen(newpath);
  if (attrs != -1u && n && newpath[n - 1] == '/')
    return enoent();
  bool32 ok = CreateHardLink(M.newpath16, M.oldpath16, NULL);
  NTTRACE("CreateHardLink(%#hs, %#hs, NULL) → {%hhhd, %d}", M.newpath16,
          M.oldpath16, ok, GetLastError());
  if (ok)
    return 0;
  return __fix_enotdir2(__winerr(), M.newpath16, M.oldpath16);
}
