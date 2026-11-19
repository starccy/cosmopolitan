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
#include "libc/calls/struct/sigset.internal.h"
#include "libc/calls/syscall-nt.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/dce.h"
#include "libc/nt/createfile.h"
#include "libc/nt/enum/accessmask.h"
#include "libc/calls/fifo.internal.h"
#include "libc/nt/enum/creationdisposition.h"
#include "libc/nt/enum/fileflagandattributes.h"
#include "libc/nt/enum/filesharemode.h"
#include "libc/nt/errors.h"
#include "libc/nt/runtime.h"
#include "libc/nt/process.h"
#include "libc/str/str.h"
#include "libc/sysv/errfuns.h"
#if SupportsWindows()

textwindows int sys_truncate_nt(const char *path, uint64_t length) {
  int rc;
  int64_t fh;
  uint16_t path16[PATH_MAX];
  if (__mkntpath(path, path16) == -1)
    return -1;
  if (__fifo_path_nt(path16))
    return einval();
  if (!strcmp(path, "/dev/ptmx") || startswith(path, "/dev/pts/"))
    return einval();
  BLOCK_SIGNALS;
  if ((fh = CreateFile(
           path16, kNtGenericWrite,
           kNtFileShareRead | kNtFileShareWrite | kNtFileShareDelete, NULL,
           kNtOpenExisting, kNtFileAttributeNormal, 0)) != -1) {
    rc = sys_ftruncate_nt(fh, length);
    CloseHandle(fh);
  } else {
    uint32_t err = GetLastError();
    if (err == kNtErrorSharingViolation && __nt_image_busy(path16)) {
      rc = etxtbsy();
    } else {
      SetLastError(err);
      rc = __winerr();
    }
  }
  ALLOW_SIGNALS;
  return __fix_enotdir(rc, path16);
}

#endif
