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
#include "libc/calls/sig.internal.h"
#include "libc/calls/struct/sigval.h"
#include "libc/sysv/consts/sicode.h"
#include "libc/calls/syscall-nt.internal.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/calls/syscall_support-sysv.internal.h"
#include "libc/dce.h"
#include "libc/calls/struct/sigaction.h"
#include "libc/sysv/pib.h"
#include "libc/intrin/strace.h"
#include "libc/str/str.h"
#include "libc/intrin/dll.h"
#include "libc/thread/posixthread.internal.h"
#include "libc/errno.h"

static bool IsOurThread(int tid) {
  bool r = false;
  _pthread_lock();
  for (struct Dll *e = dll_first(_pthread_list); e;
       e = dll_next(_pthread_list, e))
    if (_pthread_tid(POSIXTHREAD_CONTAINER(e)) == tid) {
      r = true;
      break;
    }
  _pthread_unlock();
  return r;
}

/**
 * Sends signal to process.
 *
 * The impact of this action can be terminating the process, or
 * interrupting it to request something happen.
 *
 * On Windows, signals are delivered between processes using shared
 * memory files stored in C:\ProgramData\cosmo\sig\x\y.pid which hold
 * the process signal mask. Any process that can access these files can
 * signal a cosmo process. The targeting process will then notice that a
 * signal has been added and delivers to any thread as soon as possible.
 *
 * On Windows, the only signal that's guaranteed to work on non-cosmocc
 * processes is SIGKILL.
 *
 * On Windows, a process group is what setpgid() recorded, so `kill(0,
 * sig)` and `kill(-pgid, sig)` reach the direct children in that group
 * and the caller itself when the group is its own.
 *
 * @param pid can be:
 *      >0 signals one process by id
 *      =0 signals all processes in current process group
 *      -1 signals all processes possible (except init)
 *     <-1 signals all processes in -pid process group
 * @param sig can be:
 *      >0 can be SIGINT, SIGTERM, SIGKILL, SIGUSR1, etc.
 *      =0 checks both if pid exists and we can signal it
 * @return 0 if something was accomplished, or -1 w/ errno
 * @raise ESRCH if `pid` couldn't be found
 * @raise EPERM if lacked permission to signal process
 * @raise EPERM if pledge() is in play without `proc` promised
 * @raise EINVAL if the provided `sig` is invalid or unsupported
 * @asyncsignalsafe
 */
int kill(int pid, int sig) {
  int rc;
  if (IsXnuSilicon() && sig >= 33 && sig <= 64) {
    rc = __rtsig_send_xnu(pid, 0, sig, SI_USER, getpid(), getuid(),
                          (union sigval){0});
  } else if (!IsWindows()) {
    // xnu's siginfo says nothing of who sent a signal to its own
    // process, nor can sigtimedwait() see it; a value goes along, see
    // sigvalue.c, unless the signal is ignored and would go nowhere
    if (IsXnu() && pid == getpid() && sig > 0 && sig < 32 &&
        __get_pib()->sighandrvas[sig - 1] != (int32_t)(intptr_t)SIG_IGN)
      __sig_queue_value(sig, (union sigval){0}, SI_USER, pid, getuid());
    rc = sys_kill(pid, __linux2sig(sig), 1);
    // linux takes any thread's id for its process
    if (rc == -1 && errno == ESRCH && IsXnu() && pid > 0 && IsOurThread(pid))
      rc = sys_kill(getpid(), __linux2sig(sig), 1);
  } else {
    rc = sys_kill_nt(pid, sig);
  }
  STRACE("kill(%d, %G) → %d% m", pid, sig, rc);
  return rc;
}
