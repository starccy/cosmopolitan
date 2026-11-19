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
#include "libc/calls/prctl.internal.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/str/str.h"
#include "libc/intrin/describeflags.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/weaken.h"
#include "libc/sysv/consts/pr.h"
#include "libc/sysv/errfuns.h"
#include "libc/thread/thread.h"
#include "libc/thread/tls.h"
#include "libc/thread/posixthread.internal.h"
#include "libc/calls/internal.h"

// the settings linux keeps per process, kept here off linux, where
// they change nothing: the parent death signal isn't delivered, and
// the privilege ones have no privileges to act on
bool __nnp_inherited;  // set by __strip_cosmo_env() from $_NNP

static struct {
  int pdeathsig;
  int pdeathpid;  // the process that set it: a child of fork() has none
  int dumpable;
  int keepcaps;
  int child_subreaper;
  int thp_disable;
  int tagged;
  unsigned long timerslack;
} g_prctl = {.dumpable = 1, .timerslack = 50000};

// the thread's name, kept like linux keeps comm: 15 bytes
static char *Name(void) {
  struct PosixThread *pt = (struct PosixThread *)__get_tls()->tib_pthread;
  return pt ? pt->pt_name : 0;
}

static int prctl_other(int op, intptr_t a, intptr_t b) {
  switch (op) {
    case PR_SET_PDEATHSIG:
      if (a < 0 || a > 64)
        return einval();
      g_prctl.pdeathsig = a;
      g_prctl.pdeathpid = getpid();
      if (IsXnu())
        __pdeath_xnu(a);
      return 0;
    case PR_GET_PDEATHSIG:
      if (kisdangerous((void *)a))
        return efault();
      *(int *)a = g_prctl.pdeathpid == getpid() ? g_prctl.pdeathsig : 0;
      return 0;
    case PR_SET_DUMPABLE:
      if (a != 0 && a != 1)
        return einval();
      g_prctl.dumpable = a;
      return 0;
    case PR_GET_DUMPABLE:
      return g_prctl.dumpable;
    case PR_SET_KEEPCAPS:
      if (a != 0 && a != 1)
        return einval();
      g_prctl.keepcaps = a;
      return 0;
    case PR_GET_KEEPCAPS:
      return g_prctl.keepcaps;
    case PR_SET_NO_NEW_PRIVS: {
      // linux keeps the bit per thread, where clone() copies it; a
      // process execve() made has it in every thread
      if (a != 1 || b)
        return einval();
      struct PosixThread *pt = (struct PosixThread *)__get_tls()->tib_pthread;
      if (pt)
        pt->pt_nnp = true;
      else
        __nnp_inherited = true;
      return 0;
    }
    case PR_GET_NO_NEW_PRIVS: {
      if (a || b)
        return einval();
      struct PosixThread *pt = (struct PosixThread *)__get_tls()->tib_pthread;
      return __nnp_inherited || (pt && pt->pt_nnp);
    }
    case PR_SET_MM:
      return eperm();
    case PR_SET_TAGGED_ADDR_CTRL:
#ifdef __aarch64__
      // apple silicon ignores the top byte of a user address already
      if (a & ~1L)
        return einval();
      g_prctl.tagged = a;
      return 0;
#else
      return einval();
#endif
    case PR_GET_TAGGED_ADDR_CTRL:
#ifdef __aarch64__
      return g_prctl.tagged;
#else
      return einval();
#endif
    case PR_SET_CHILD_SUBREAPER:
      g_prctl.child_subreaper = !!a;
      return 0;
    case PR_GET_CHILD_SUBREAPER:
      if (kisdangerous((void *)a))
        return efault();
      *(int *)a = g_prctl.child_subreaper;
      return 0;
    case PR_SET_THP_DISABLE:
      g_prctl.thp_disable = !!a;
      return 0;
    case PR_GET_THP_DISABLE:
      return g_prctl.thp_disable;
    case PR_SET_TIMERSLACK:
      g_prctl.timerslack = a ? a : 50000;
      return 0;
    case PR_GET_TIMERSLACK:
      return g_prctl.timerslack;
    case PR_GET_SECCOMP:
      return 0;
    case PR_CAPBSET_READ:
      if (a < 0 || a > 40)
        return einval();
      return 1;
    case PR_SET_NAME: {
      if (kisdangerous((void *)a))
        return efault();
      if (_weaken(pthread_setname_np))
        _weaken(pthread_setname_np)((pthread_t)__get_tls()->tib_pthread,
                                    (const char *)a);
      char *name = Name();
      if (name) {
        strncpy(name, (const char *)a, 15);
        name[15] = 0;
      }
      return 0;
    }
    case PR_GET_NAME: {
      if (kisdangerous((void *)a))
        return efault();
      char *name = (char *)a;
      const char *mine = Name();
      *name = 0;
      if (mine && *mine) {
        strncpy(name, mine, 15);
        name[15] = 0;
      } else if (_weaken(pthread_getname_np) &&
                 _weaken(pthread_getname_np)(
                     (pthread_t)__get_tls()->tib_pthread, name, 16)) {
        return -1;
      }
      // a thread nobody named carries the program's name, cut the way
      // linux cuts comm
      if (!*name && program_invocation_short_name) {
        size_t n = strlen(program_invocation_short_name);
        if (n > 15)
          n = 15;
        memcpy(name, program_invocation_short_name, n);
        name[n] = 0;
      }
      return 0;
    }
    default:
      return einval();
  }
}

/**
 * Tunes process on Linux.
 *
 * Off Linux the per-process settings are kept so a program can set and
 * read them back, without any effect: a parent death signal is never
 * sent, and the capability ones have nothing to act on. PR_SET_NAME
 * and PR_GET_NAME name the calling thread.
 *
 * @raise EINVAL for an operation the host has no stand-in for
 */
int prctl(int operation, ...) {
  int rc;
  va_list va;
  intptr_t a, b, c, d;

  va_start(va, operation);
  a = va_arg(va, intptr_t);
  b = va_arg(va, intptr_t);
  c = va_arg(va, intptr_t);
  d = va_arg(va, intptr_t);
  va_end(va);

  if (IsLinux()) {
    rc = sys_prctl(operation, a, b, c, d);
    if (rc < 0) {
      errno = -rc;
      rc = -1;
    }
  } else {
    rc = prctl_other(operation, a, b);
  }

  return rc;
}
