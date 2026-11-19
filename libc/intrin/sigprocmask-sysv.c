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
#include "libc/atomic.h"
#include "libc/calls/sig.internal.h"
#include "libc/calls/struct/sigset.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/dce.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/weaken.h"
#include "libc/runtime/runtime.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/consts/sig.h"
#include "libc/thread/tls.h"

#define RT  0xffffffff00000000ull  // linux's 33..64, which xnu hasn't got
#define PWR ((1ull << (30 - 1)) | (1ull << (16 - 1)))  // SIGPWR and SIGSTKFLT, which it hasn't got either

// xnu: the realtime half of the mask is the thread's own word, and the
// kernel gets the rest, with its SIGIO standing for all of the realtime
// ones blocked, see rtsig-xnu.c
static int sys_sigprocmask_xnu(int how, const sigset_t *opt_set,
                               sigset_t *opt_out_oldset) {
  struct CosmoTib *tib = __get_tls();
  sigset_t rt0 = atomic_load_explicit(&tib->tib_sigmask, memory_order_relaxed) &
                 (RT | PWR), rt = rt0;
  uint32_t host = 0, carrier = 1u << (23 - 1);
  if (opt_set) {
    sigset_t want = *opt_set & (RT | PWR);
    if (how == SIG_BLOCK)
      rt |= want;
    else if (how == SIG_UNBLOCK)
      rt &= ~want;
    else if (how == SIG_SETMASK)
      rt = want;
    else
      return einval();
    host = __linux2mask(*opt_set & ~RT);
    if (how == SIG_UNBLOCK ? (rt & RT) != RT : (rt & RT) == RT)
      host |= carrier;
  }
  uint64_t old[2] = {0};
  int hhow = __sighow2host(how);
  if (hhow == -1)
    return einval();
  if (__sys_sigprocmask(hhow, opt_set ? (uint64_t[2]){host} : 0, old, 8) ==
      -1)
    return -1;
  if (opt_set)
    atomic_store_explicit(&tib->tib_sigmask, rt, memory_order_relaxed);
  if (opt_out_oldset)
    *opt_out_oldset = __mask2linux(old[0] & ~carrier) | rt0;
  // what was queued for a signal just let through goes now
  if ((rt0 & ~rt & RT) && _weaken(__rtsig_unblocked_xnu))
    _weaken(__rtsig_unblocked_xnu)();
  return 0;
}

int sys_sigprocmask(int how, const sigset_t *opt_set,
                    sigset_t *opt_out_oldset) {
  int rc;
  uint64_t old[2] = {0};
  if (IsXnuSilicon() && __tls_enabled)
    return sys_sigprocmask_xnu(how, opt_set, opt_out_oldset);
  if ((how = __sighow2host(how)) == -1)
    return einval();
  if (!IsOpenbsd()) {
    rc = __sys_sigprocmask(
        how, opt_set ? (uint64_t[2]){__linux2mask(*opt_set)} : 0, old, 8);
  } else {
    old[0] = (uint32_t)(uintptr_t)__sys_sigprocmask(
        how,
        opt_set ? (sigset_t *)(intptr_t)(uint32_t)__linux2mask(*opt_set) : 0, 0,
        0);
    rc = 0;
  }
  if (rc != -1 && opt_out_oldset)
    *opt_out_oldset = __mask2linux(old[0]);
  return rc;
}
