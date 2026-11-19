/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2022 Justine Alexandra Roberts Tunney                              │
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
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/intrin/strace.h"
#include "libc/dce.h"
#include "libc/nt/enum/memflags.h"
#include "libc/nt/memory.h"
#include "libc/nt/struct/memorybasicinformation.h"
#include "libc/runtime/runtime.h"
#include "libc/sysv/errfuns.h"

/**
 * Tells you which pages are resident in memory.
 */
// windows: a page is resident while it's committed, which cosmo does
// when it's first touched; one reserved and never touched isn't
textwindows static int MincoreNt(void *addr, size_t length,
                                 unsigned char *vec) {
  size_t pg = getpagesize();
  size_t n = length / pg + !!(length % pg);
  for (size_t i = 0; i < n;) {
    char *p = (char *)addr + i * pg;
    struct NtMemoryBasicInformation mbi;
    if (!VirtualQuery(p, &mbi, sizeof(mbi)) || mbi.State == kNtMemFree)
      return enomem();
    char *end = (char *)mbi.BaseAddress + mbi.RegionSize;
    for (; i < n && p < end; ++i, p += pg)
      vec[i] = mbi.State == kNtMemCommit;
  }
  return 0;
}

int mincore(void *addr, size_t length, unsigned char *vec) {
  int rc;
  if ((IsXnu() || IsWindows()) && ((uintptr_t)addr & (getpagesize() - 1))) {
    rc = einval();
  } else if ((IsXnu() || IsWindows()) &&
             length > 0x0000800000000000ull - (uintptr_t)addr) {
    rc = enomem();
  } else if (IsWindows()) {
    rc = MincoreNt(addr, length, vec);
  } else {
    rc = sys_mincore(addr, length, vec);
  }
  POLLTRACE("mincore(%p, %'zu, %p) → %d% m", addr, length, vec, rc);
  return rc;
}
