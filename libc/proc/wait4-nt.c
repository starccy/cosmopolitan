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
#include "libc/macros.h"
#include "libc/calls/sig.internal.h"
#include "libc/nt/enum/creationdisposition.h"
#include "libc/nt/memory.h"
#include "libc/calls/struct/rusage.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/dce.h"
#include "libc/intrin/dll.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/pgrp.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/weaken.h"
#include "libc/nt/enum/status.h"
#include "libc/nt/enum/wait.h"
#include "libc/nt/events.h"
#include "libc/nt/synchronization.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/proc/proc.h"
#include "libc/sysv/consts/sa.h"
#include "libc/sysv/consts/sicode.h"
#include "libc/sysv/consts/sig.h"
#include "libc/sysv/consts/w.h"
#include "libc/sysv/consts/waitid.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#if SupportsWindows()

__msabi extern typeof(WaitForMultipleObjects)
    *const __imp_WaitForMultipleObjects;

// turns some win32 wait statuses into unix style ones
textwindows static int __proc_wstatus(uint32_t dwExitCode) {
  switch (dwExitCode) {
    case kNtStatusControlCExit:
      return SIGINT;
    case kNtStatusStackOverflow:
    case kNtStatusAccessViolation:
    case kNtStatusGuardPageViolation:
      return SIGSEGV;
    case kNtStatusInPageError:
      return SIGBUS;
    case kNtStatusIllegalInstruction:
    case kNtStatusPrivilegedInstruction:
      return SIGILL;
    case kNtStatusBreakpoint:
      return SIGTRAP;
    case kNtStatusIntegerOverflow:
    case kNtStatusFloatDivideByZero:
    case kNtStatusFloatOverflow:
    case kNtStatusFloatUnderflow:
    case kNtStatusFloatInexactResult:
    case kNtStatusFloatDenormalOperand:
    case kNtStatusFloatInvalidOperation:
    case kNtStatusFloatStackCheck:
    case kNtStatusIntegerDivideBYZero:
      return SIGFPE;
    case kNtStatusDllNotFound:
    case kNtStatusDllInitFailed:
    case kNtStatusOrdinalNotFound:
    case kNtStatusEntrypointNotFound:
      return SIGSYS;
    case kNtStatusAssertionFailure:
      return SIGABRT;
    default:
      return dwExitCode;
  }
}

// with peek the status is reported but the process is left where it is,
// which is what WNOWAIT asks for
textwindows static int __proc_unstop(struct Proc *pr, int *wstatus,
                                     struct rusage *opt_out_rusage,
                                     bool peek) {
  // a stop nobody collected before the continue came is forgotten, the
  // way linux forgets it: kill() put the continue in the child's pending
  // set, which is the first thing the child takes down once it's running
  // again, after its stop event. the pending set is read first and the
  // event second, the order the child clears them in turned round, so
  // the child finishing between the two looks is still seen as over
  atomic_ulong *sigs;
  bool over = false;
  if ((sigs = __sig_map_process(pr->pid, kNtOpenExisting))) {
    over = !!(atomic_load(sigs) & (1ull << (SIGCONT - 1)));
    UnmapViewOfFile(sigs);
  }
  if (!over)
    over = WaitForSingleObject(pr->hStopEvent, 0) != 0;
  if (over) {
    __proc_resumed(pr);
    return 0;
  }
  if (wstatus)
    *wstatus = __proc_wstatus(pr->dwExitCode);
  if (opt_out_rusage)
    *opt_out_rusage = (struct rusage){0};
  if (peek)
    return pr->pid;
  dll_remove(&__proc.stopped, &pr->stopelem);
  if (dll_is_empty(__proc.stopped))
    ResetEvent(__proc.hasstopped);
  ResetEvent(pr->hStopEvent);
  pr->status = PROC_ALIVE;
  return pr->pid;
}

textwindows static int __proc_reap_zombie(struct Proc *pr, int *wstatus,
                                          struct rusage *opt_out_rusage,
                                          bool peek) {
  if (wstatus)
    *wstatus = __proc_wstatus(pr->dwExitCode);
  if (opt_out_rusage)
    *opt_out_rusage = pr->ru;
  if (peek)
    return pr->pid;
  dll_remove(&__proc.zombies, &pr->elem);
  pr->status = PROC_UNDEAD;
  dll_make_first(&__proc.undead, &pr->elem);
  SetEvent(__proc.hLifeChurn);
  return pr->pid;
}

// whether a child is one of those a wait is for: -1 is any, 0 is the
// caller's process group, a negative number is that group
// __WNOTHREAD wants the calling thread's own children; without __WALL,
// __WCLONE picks the clone() children whose exit doesn't send SIGCHLD
// and its absence the others
textwindows static bool __proc_match(const struct Proc *pr, int pid,
                                     int options) {
  if ((options & __WNOTHREAD) && pr->tid != gettid())
    return false;
  if (!(options & __WALL) &&
      (pr->exitsig != SIGCHLD) != !!(options & __WCLONE))
    return false;
  if (pid == -1)
    return true;
  if (pid > 0)
    return pr->pid == pid;
  // a child that called setpgid() on itself publishes its group, which
  // the entry we keep for it shows; our own copy is what we last set
  int pgid = pr->pgid;
  if (pr->pgrp) {
    int published = atomic_load_explicit(&pr->pgrp->pgid, memory_order_acquire);
    if (published)
      pgid = published;
  }
  return pgid == (pid ? -pid : __pgrp_self());
}

// options are waitid's: WUNTRACED (WSTOPPED), WCONTINUED and WEXITED pick
// the events, WNOWAIT leaves the process in place
textwindows static int __proc_check(int pid, int *wstatus, int options,
                                    struct rusage *opt_out_rusage) {
  struct Dll *e;
  bool peek = !!(options & WNOWAIT);
  if (options & WCONTINUED) {
    for (e = dll_first(__proc.list); e; e = dll_next(__proc.list, e)) {
      struct Proc *pr = PROC_CONTAINER(e);
      if (pr->continued && __proc_match(pr, pid, options)) {
        if (wstatus)
          *wstatus = 0xffff;
        if (opt_out_rusage)
          *opt_out_rusage = (struct rusage){0};
        if (!peek)
          pr->continued = false;
        return pr->pid;
      }
    }
  }
  if (options & WUNTRACED) {
    for (e = dll_first(__proc.stopped); e; e = dll_next(__proc.stopped, e)) {
      struct Proc *pr = STOP_PROC_CONTAINER(e);
      if (__proc_match(pr, pid, options))
        return __proc_unstop(pr, wstatus, opt_out_rusage, peek);
    }
  }
  if (!(options & WEXITED))
    return 0;
  for (e = dll_first(__proc.zombies); e; e = dll_next(__proc.zombies, e)) {
    struct Proc *pr = PROC_CONTAINER(e);
    if (__proc_match(pr, pid, options)) {
      int rc = __proc_reap_zombie(pr, wstatus, opt_out_rusage, peek);
      if (peek ||
          !(__get_pib()->sighandrvas[SIGCHLD - 1] == (uintptr_t)SIG_IGN ||
            (__get_pib()->sighandflags[SIGCHLD - 1] & SA_NOCLDWAIT)))
        return rc;
    }
  }
  return 0;
}

// an exit the waiting thread harvests still owes the process a SIGCHLD,
// which goes out once the process table lock is down, as the worker
// thread does it
static void __wait4_sigchld(int *sic) {
  if (*sic) {
    __sig_generate(SIGCHLD, *sic);
    *sic = 0;
  }
}

textwindows static int __proc_wait(int pid, int *wstatus, int options,
                                   struct rusage *rusage, sigset_t waitmask) {
  int sic = 0;
  for (;;) {

    // check for signals and cancelation
    int sig, handler_was_called;
    if (_check_cancel() == -1)
      return -1;
    if (_weaken(__sig_get) && (sig = _weaken(__sig_get)(waitmask))) {
      handler_was_called = _weaken(__sig_relay)(sig, SI_KERNEL, waitmask);
      if (_check_cancel() == -1)
        return -1;  // ECANCELED because SIGTHR was just handled
      if (handler_was_called & SIG_HANDLED_NO_RESTART)
        return eintr();  // a non-SA_RESTART handler was called
    }

    // check for zombie to harvest
    __proc_lock();
  CheckForZombies:
    int rc = __proc_check(pid, wstatus, options, rusage);

    // if there's no zombies left
    // check if there's any living processes the wait could be for
    if (!rc) {
      bool any = false;
      for (struct Dll *e = dll_first(__proc.list); e && !any;
           e = dll_next(__proc.list, e))
        any = __proc_match(PROC_CONTAINER(e), pid, options);
      if (!any) {
        __proc_unlock();
        __wait4_sigchld(&sic);
        return echild();
      }
    }

    // otherwise return zombie or zero
    if (rc || (options & WNOHANG)) {
      __proc_unlock();
      __wait4_sigchld(&sic);
      return rc;
    }

    // get appropriate wait object
    // register ourself as waiting
    int handcount = 2;
    intptr_t hands[64];
    struct Proc *pr = 0;
    if (pid < 1) {
      // wait for any status change, and look for the group's afterwards
      if (options & WEXITED) {
        hands[0] = __proc.haszombies;
        ++__proc.waiters;
        if (options & WUNTRACED) {
          ++__proc.stopwaiters;
          hands[handcount++] = __proc.hasstopped;
        }
      } else {
        // a stop is what's wanted, but an exit has to end the wait too
        // once no child is left that could stop, so the candidates'
        // processes are waited on as well
        hands[0] = __proc.hasstopped;
        ++__proc.stopwaiters;
        for (struct Dll *e = dll_first(__proc.list);
             e && handcount < ARRAYLEN(hands); e = dll_next(__proc.list, e)) {
          struct Proc *p = PROC_CONTAINER(e);
          if (__proc_match(p, pid, options))
            hands[handcount++] = p->hProcess;
        }
      }
    } else {
      // wait on specific child
      for (struct Dll *e = dll_first(__proc.list); e;
           e = dll_next(__proc.list, e)) {
        struct Proc *p = PROC_CONTAINER(e);
        if (pid == p->pid && __proc_match(p, pid, options)) {
          pr = p;
          break;
        }
      }
      if (pr) {
        // by making the waiter count non-zero, the proc daemon stops
        // being obligated to monitor this process. this means we may
        // need to assume responsibility later on for zombifying this
        if (options & WEXITED)
          ++pr->waiters;
        hands[0] = pr->hProcess;
        if (options & WUNTRACED) {
          ++pr->stopwaiters;
          hands[handcount++] = pr->hStopEvent;
        }
      } else {
        __proc_unlock();
        __wait4_sigchld(&sic);
        return echild();
      }
    }
    __proc_unlock();
    __wait4_sigchld(&sic);

    // perform blocking operation
    uint32_t wi;
    if ((hands[1] = __interruptible_start(waitmask))) {
      wi = __imp_WaitForMultipleObjects(handcount, hands, 0, -1u);
      __interruptible_end();
    } else {
      wi = -1u;
    }

    // log warning if handle unexpectedly closed
    if (wi & kNtWaitAbandoned) {
      wi &= ~kNtWaitAbandoned;
      STRACE("wait4 abandoned %u", wi);
    }

    // lock again
    __proc_lock();

    // clear our waiter status
    if (pr) {
      if (options & WEXITED)
        --pr->waiters;
      if (options & WUNTRACED)
        --pr->stopwaiters;
    } else if (options & WEXITED) {
      --__proc.waiters;
      if (options & WUNTRACED)
        --__proc.stopwaiters;
    } else {
      --__proc.stopwaiters;
    }

    // handle weird case that can happen with auto zombie reaping
    if (wi == 0) {
      if (dll_is_empty(__proc.zombies))
        ResetEvent(__proc.haszombies);
      if (pr && pr->status == PROC_UNDEAD) {
        __proc_unlock();
        return echild();
      }
    }

    // a child's exit woke a wait for stops: file it, so the check sees
    // whether anything is left to wait for
    if (!pr && !(options & WEXITED) && wi >= 2 && wi < 64) {
      for (struct Dll *e = dll_first(__proc.list); e;
           e = dll_next(__proc.list, e)) {
        struct Proc *p = PROC_CONTAINER(e);
        if (p->hProcess == hands[wi] &&
            (p->status == PROC_ALIVE || p->status == PROC_STOPPED)) {
          sic = __proc_harvest(p, true);
          break;
        }
      }
      goto CheckForZombies;
    }

    // check for wait() style wakeup
    if (!pr && (wi == 0 || wi == 2))
      goto CheckForZombies;

    // check if killed or win32 error
    if (wi == 1 || wi == -1u) {
      __proc_unlock();
      if (wi == 1) {
        // __sig_wake() woke our semaphore
        continue;
      } else {
        // neither posix or win32 define i/o error conditions for
        // generic wait. failure should only be due to api misuse
        return einval();
      }
    }

    // handle process exit notification
    if (pr->status == PROC_ALIVE || pr->status == PROC_STOPPED)
      sic = __proc_harvest(pr, true);
    switch (pr->status) {
      case PROC_ALIVE:
        // exit caused by execve() reparenting
        __proc_unlock();
        __wait4_sigchld(&sic);
        break;
      case PROC_ZOMBIE:
        // exit happened and we're the first to know
        if (!(options & WEXITED)) {
          // it was stops we wanted, and there won't be any more
          __proc_unlock();
          __wait4_sigchld(&sic);
          return echild();
        }
        rc = __proc_reap_zombie(pr, wstatus, rusage, options & WNOWAIT);
        __proc_unlock();
        __wait4_sigchld(&sic);
        return rc;
      case PROC_UNDEAD:
        // this could happen because (1) exit happened but another
        // thread waited first, or (2) SIG_IGN SIGCHLD or SA_NOCLDSTOP
        // is in play and __proc_harvest() refiled the process as undead
        __proc_unlock();
        __wait4_sigchld(&sic);
        return echild();
      case PROC_STOPPED:
        rc = __proc_unstop(pr, wstatus, rusage, options & WNOWAIT);
        __proc_unlock();
        __wait4_sigchld(&sic);
        if ((options & WUNTRACED) && rc)
          return rc;
        break;
      default:
        __builtin_unreachable();
    }
  }
}

// the tracker only generates SIGCHLD when no one's waiting, so a
// child reaped by a wait call never produced one. raise it now
// if a handler is installed; it may then see a child twice, which
// handlers put up with on linux too
textwindows static void __proc_raise_sigchld(int ws) {
  if (WIFEXITED(ws) || WIFSIGNALED(ws)) {
    uintptr_t h = __get_pib()->sighandrvas[SIGCHLD - 1];
    if (h && h != (uintptr_t)SIG_IGN)
      raise(SIGCHLD);
  }
}

textwindows int sys_wait4_nt(int pid, int *opt_out_wstatus, int options,
                             struct rusage *opt_out_rusage) {
  // a continue is reported when one is pending, but it wakes no blocked
  // wait; the SIGCHLD that comes with it is what callers act on
  if (options & ~(WNOHANG | WUNTRACED | WCONTINUED | __WNOTHREAD | __WALL |
                  __WCLONE))
    return einval();
  // 0 and negative numbers name process groups, which the tracker
  // keeps for its children, see __proc_setpgid()
  sigset_t m = __sig_block();
  int rc = __proc_wait(pid, opt_out_wstatus, options | WEXITED,
                       opt_out_rusage, m | 1ull << (SIGCHLD - 1));
  __sig_unblock(m);
  if (rc > 0 && opt_out_wstatus)
    __proc_raise_sigchld(*opt_out_wstatus);
  return rc;
}

// returns the pid whose status was reported, 0 for WNOHANG with nothing
// to report, or -1 with errno
textwindows int sys_waitid_nt(int idtype, int id, int *wstatus,
                              int options) {
  int pid;
  switch (idtype) {
    case P_ALL:
      pid = -1;
      break;
    case P_PID:
      pid = id;
      break;
    case P_PGID:
      pid = id ? -id : 0;
      break;
    default:
      return einval();
  }
  // a pending continue is reported, but a continue wakes no blocked wait,
  // so a wait for continues alone also returns on an exit, the way wait4
  // does it
  if (!(options & (WEXITED | WSTOPPED)))
    options |= WEXITED;
  sigset_t m = __sig_block();
  int rc = __proc_wait(pid, wstatus, options, 0, m | 1ull << (SIGCHLD - 1));
  __sig_unblock(m);
  if (rc > 0 && !(options & WNOWAIT))
    __proc_raise_sigchld(*wstatus);
  return rc;
}

#endif /* __x86_64__ */
