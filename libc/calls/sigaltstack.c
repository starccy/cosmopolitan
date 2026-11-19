/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2021 Justine Alexandra Roberts Tunney                              │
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
#include "libc/calls/struct/sigaltstack.h"
#include "libc/calls/struct/metasigaltstack.h"
#include "libc/calls/struct/sigaltstack.internal.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/intrin/describeflags.h"
#include "libc/intrin/strace.h"
#include "libc/macros.h"
#include "libc/runtime/runtime.h"
#include "libc/runtime/syslib.internal.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/ss.h"
#include "libc/sysv/errfuns.h"
#include "libc/thread/tls.h"

__HOSTCONST(int, SS_DISABLE);

static void sigaltstack2bsd(struct sigaltstack_bsd *bsd,
                            const struct sigaltstack *linux) {
  void *sp;
  int flags;
  size_t size;
  sp = linux->ss_sp;
  flags = linux->ss_flags;
  size = linux->ss_size;
  bsd->ss_sp = sp;
  bsd->ss_flags = flags & SS_ONSTACK;
  if (flags & SS_DISABLE)
    bsd->ss_flags |= __host_SS_DISABLE;
  bsd->ss_size = size;
  // the sigaltstack() of xnu's libc says ENOMEM for a small size even
  // when disabling, where its kernel doesn't look
  if (IsXnuSilicon() && (flags & SS_DISABLE) && size < 32768)
    bsd->ss_size = 32768;
}

static void sigaltstack2linux(struct sigaltstack *linux,
                              const struct sigaltstack_bsd *bsd) {
  void *sp;
  int flags;
  size_t size;
  sp = bsd->ss_sp;
  flags = bsd->ss_flags;
  size = bsd->ss_size;
  linux->ss_sp = sp;
  linux->ss_flags = flags & SS_ONSTACK;
  if (flags & __host_SS_DISABLE)
    linux->ss_flags |= SS_DISABLE;
  linux->ss_size = size;
}

static void sigaltstack_setnew(const struct sigaltstack *neu) {
  if (neu) {
    struct CosmoTib *tib = __get_tls();
    tib->tib_sigstack_addr = (char *)ROUNDUP((uintptr_t)neu->ss_sp, 16);
    tib->tib_sigstack_size = ROUNDDOWN(neu->ss_size, 16);
    tib->tib_sigstack_flags = neu->ss_flags & SS_DISABLE;
  }
}

static textwindows int sigaltstack_cosmo(const struct sigaltstack *neu,
                                         struct sigaltstack *old) {
  struct CosmoTib *tib = __get_tls();
  char *bp = __builtin_frame_address(0);
  // the old stack is reported before the new one goes in: a thread
  // that never had one reads back as disabled, which it can hand back
  // to restore that state
  bool onstack = tib->tib_sigstack_size &&
                 tib->tib_sigstack_addr <= bp &&
                 bp <= tib->tib_sigstack_addr + tib->tib_sigstack_size;
  if (old) {
    old->ss_sp = tib->tib_sigstack_addr;
    old->ss_size = tib->tib_sigstack_size;
    old->ss_flags = tib->tib_sigstack_flags & ~SS_ONSTACK;
    if (!tib->tib_sigstack_size)
      old->ss_flags = SS_DISABLE;
    if (onstack)
      old->ss_flags |= SS_ONSTACK;
  }
  sigaltstack_setnew(neu);
  if (onstack) {
    tib->tib_sigstack_flags = SS_ONSTACK;  // can't disable if on it
  } else if (!tib->tib_sigstack_size) {
    tib->tib_sigstack_flags = SS_DISABLE;
  }
  return 0;
}

static int sigaltstack_bsd(const struct sigaltstack *neu,
                           struct sigaltstack *old) {
  int rc;
  struct sigaltstack_bsd neubsd;
  struct sigaltstack_bsd *neup = 0;
  struct sigaltstack_bsd oldbsd;
  struct sigaltstack_bsd *oldp = 0;
  if (neu) {
    neup = &neubsd;
    sigaltstack2bsd(neup, neu);
  }
  if (old)
    oldp = &oldbsd;
  if (IsXnuSilicon()) {
    rc = _sysret(__syslib->__sigaltstack(neup, oldp));
  } else {
    rc = sys_sigaltstack(neup, oldp);
  }
  if (rc == -1)
    return -1;
  if (old) {
    sigaltstack2linux(old, oldp);
    if (IsXnu()) {
      // xnu says SS_ONSTACK only inside a handler it put there, linux
      // goes by where the stack pointer is
      char *bp = __builtin_frame_address(0);
      if (!(old->ss_flags & SS_DISABLE) && (char *)old->ss_sp < bp &&
          bp <= (char *)old->ss_sp + old->ss_size)
        old->ss_flags |= SS_ONSTACK;
    }
  }
  return 0;
}

static int sigaltstack_impl(const struct sigaltstack *neu,
                            struct sigaltstack *old) {
  if (neu && ((neu->ss_size >> 32) ||  //
              (neu->ss_flags & ~(SS_ONSTACK | SS_DISABLE))))
    return einval();
  if (neu && !(neu->ss_flags & SS_DISABLE) &&
      neu->ss_size < __get_minsigstksz())
    return enomem();
  if (neu && (SupportsWindows() || SupportsNetbsd() || IsXnu())) {
    struct CosmoTib *tib = __get_tls();
    char *bp = __builtin_frame_address(0);
    if (tib->tib_sigstack_addr <= bp &&
        bp <= tib->tib_sigstack_addr + tib->tib_sigstack_size)
      return eperm();
  }
  if (IsLinux()) {
    int rc = sys_sigaltstack(neu, old);
    if (!rc)
      sigaltstack_setnew(neu);
    return rc;
  } else if (IsBsd()) {
    int rc = sigaltstack_bsd(neu, old);
    if (!rc)
      sigaltstack_setnew(neu);
    return rc;
  } else {
    return sigaltstack_cosmo(neu, old);
  }
}

/**
 * Sets and/or gets alternate signal stack, e.g.
 *
 *     struct sigaction sa;
 *     struct sigaltstack ss;
 *     ss.ss_flags = 0;
 *     ss.ss_size = sysconf(_SC_SIGSTKSZ);
 *     ss.ss_sp = malloc(ss.ss_size);
 *     sigaltstack(&ss, 0);
 *     sigemptyset(&sa.ss_mask);
 *     sa.sa_flags = SA_ONSTACK;
 *     sa.sa_handler = OnStackOverflow;
 *     sigaction(SIGSEGV, &sa, 0);
 *
 * Your stack size should be `sysconf(_SC_SIGSTKSZ)` which should be
 * somewhere in the ballpark of 32kb to 64kb. You should go no lower
 * than `sysconf(_SC_MINSIGSTKSZ) + 2048` which could be 4kb - 34kb.
 * Cosmo also defines `SIGSTKSZ` as 32kb, which should also be safe.
 *
 * @param neu if non-null will install new signal alt stack
 * @param old if non-null will receive current signal alt stack
 * @return 0 on success, or -1 w/ errno
 * @raise EFAULT if bad memory was supplied
 * @raise ENOMEM if `neu->ss_size` is beneath `sysconf(_SC_MINSIGSTKSZ)`
 * @raise EPERM if attempting to change alt stack while it's being used
 */
int sigaltstack(const struct sigaltstack *neu, struct sigaltstack *old) {
  int rc = sigaltstack_impl(neu, old);
  STRACE("sigaltstack(%s, [%s]) → %d% m", DescribeSigaltstack(0, neu),
         DescribeSigaltstack(0, old), rc);
  return rc;
}
