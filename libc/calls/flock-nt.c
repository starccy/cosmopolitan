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
#include "libc/calls/fasync.internal.h"
#include "libc/calls/flocks.h"
#include "libc/calls/internal.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/calls/syscall-nt.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/intrin/fds.h"
#include "libc/nt/enum/filelockflags.h"
#include "libc/nt/enum/fileflagandattributes.h"
#include "libc/nt/enum/filetype.h"
#include "libc/nt/struct/byhandlefileinformation.h"
#include "libc/nt/files.h"
#include "libc/nt/errors.h"
#include "libc/nt/events.h"
#include "libc/nt/runtime.h"
#include "libc/nt/struct/overlapped.h"
#include "libc/sysv/consts/lock.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"

// flock() is advisory, so the bytes it locks have to be ones nobody reads
// or writes. win32 locks are mandatory. flocks.c keeps posix record locks
// below this offset, so the range from here to the end of the address
// space is flock()'s alone and a locked file stays readable
#define _LOCK_OFF 0x7fffffff00000000ull
#define _LOCK_LEN (0 - _LOCK_OFF)

textwindows static bool32 sys_flock_nt_wait(int64_t h, bool32 ok,
                                            struct NtOverlapped *ov) {
  uint32_t exchanged;
  if (!ok && GetLastError() == kNtErrorIoPending)
    ok = true;
  if (ok)
    ok = GetOverlappedResult(h, ov, &exchanged, true);
  return ok;
}

textwindows int sys_flock_nt(int fd, int op) {
  int64_t h;
  bool32 ok;
  if (!__isfdopen(fd))
    return ebadf();
  struct Fd *f = __get_pib()->fds.p + fd;
  if (f->flags & _O_PATH)
    return ebadf();
  h = f->handle;

  uint32_t flags = 0;
  if (op & LOCK_UN) {
    if (op & ~LOCK_UN)
      return einval();
  } else {
    if (op & ~(LOCK_SH | LOCK_EX | LOCK_NB))
      return einval();
    if (!(op & LOCK_SH) == !(op & LOCK_EX))
      return einval();
    if (op & LOCK_EX)
      flags |= kNtLockfileExclusiveLock;
    if (op & LOCK_NB)
      flags |= kNtLockfileFailImmediately;
  }

  // pipes, sockets and the synthetic files have no byte ranges for
  // LockFileEx; linux locks them all the same, see flockpipe-nt.c. a
  // directory has none either, and goes in by its file id, so every
  // descriptor of it in this process meets the same lock
  if (f->kind != kFdFile || GetFileType(h) != kNtFileTypeDisk)
    return __flockpipe_nt(f, op);
  struct NtByHandleFileInformation wst;
  if (GetFileInformationByHandle(h, &wst) &&
      (wst.dwFileAttributes & kNtFileAttributeDirectory)) {
    uint64_t ino = (wst.nFileIndexHigh + 0ull) << 32 | wst.nFileIndexLow;
    if (!f->pipeid)
      f->pipeid = 0x40000000 | ((ino ^ ino >> 32 ^ wst.dwVolumeSerialNumber) &
                                0x3fffffff);
    return __flockpipe_nt(f, op);
  }

  // a lock request replaces whatever lock this handle holds, which is
  // how a shared lock gets converted to an exclusive one and back
  intptr_t event = CreateEventTls();
  struct NtOverlapped ov = {.Pointer = _LOCK_OFF, .hEvent = event};
  ok = sys_flock_nt_wait(
      h, UnlockFileEx(h, 0, (uint32_t)_LOCK_LEN, _LOCK_LEN >> 32, &ov), &ov);
  if (!ok && GetLastError() == kNtErrorNotLocked)
    ok = true;
  CloseEventTls(event);
  if (!ok)
    return __winerr();
  if (op & LOCK_UN)
    return 0;
  // the wait for the lock can be interrupted by a signal, like fcntl's
  int rc;
  BLOCK_SIGNALS;
  rc = __flocks_lockfile(h, flags, _LOCK_OFF, _LOCK_LEN, _SigMask);
  ALLOW_SIGNALS;
  return rc;
}
