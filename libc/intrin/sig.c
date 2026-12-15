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
#include "libc/sysv/consts/sig.h"
#include "ape/sections.internal.h"
#include "libc/assert.h"
#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/sig.internal.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/struct/sigaction.h"
#include "libc/calls/struct/siginfo.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/calls/struct/ucontext.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/calls/ucontext.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/fmt/conv.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/bsf.h"
#include "libc/intrin/describebacktrace.h"
#include "libc/intrin/dll.h"
#include "libc/intrin/getenv.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/maps.h"
#include "libc/intrin/nomultics.h"
#include "libc/intrin/pgrp.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/weaken.h"
#include "libc/log/libfatal.internal.h"
#include "libc/mem/alloca.h"
#include "libc/nt/console.h"
#include "libc/nt/enum/context.h"
#include "libc/nt/enum/exceptionhandleractions.h"
#include "libc/nt/enum/memflags.h"
#include "libc/nt/enum/pageflags.h"
#include "libc/nt/enum/processcreationflags.h"
#include "libc/nt/enum/signal.h"
#include "libc/nt/enum/status.h"
#include "libc/nt/enum/threadinfoclass.h"
#include "libc/nt/enum/threadpriority.h"
#include "libc/nt/events.h"
#include "libc/nt/iocp.h"
#include "libc/nt/memory.h"
#include "libc/nt/nt/thread.h"
#include "libc/nt/process.h"
#include "libc/nt/runtime.h"
#include "libc/nt/signals.h"
#include "libc/nt/struct/context.h"
#include "libc/nt/struct/ntexceptionpointers.h"
#include "libc/nt/struct/threadbasicinformation.h"
#include "libc/nt/synchronization.h"
#include "libc/nt/thread.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/proc/proc.h"
#include "libc/runtime/internal.h"
#include "libc/runtime/runtime.h"
#include "libc/runtime/symbols.internal.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/map.h"
#include "libc/sysv/consts/prot.h"
#include "libc/sysv/consts/sa.h"
#include "libc/sysv/consts/sicode.h"
#include "libc/sysv/consts/ss.h"
#include "libc/sysv/consts/termios.h"
#include "libc/sysv/pib.h"
#include "libc/thread/itimer.h"
#include "libc/thread/posixthread.internal.h"
#include "libc/thread/thread.h"
#include "libc/thread/tls.h"
#ifdef __x86_64__

/**
 * @fileoverview Cosmopolitan Signals for Windows.
 */

#define STKSZ 65536
#define HAIRY textwindows dontinstrument dontinline

__msabi extern typeof(SleepEx) *const __imp_SleepEx;

struct SignalFrame {
  unsigned rva;
  unsigned flags;
  uint64_t access;  // nt: ExceptionInformation[0], 0 read 1 write 8 execute
  siginfo_t si;
  ucontext_t ctx;
};

__msabi extern typeof(GetStdHandle) *const __imp_GetStdHandle;
__msabi extern typeof(VirtualProtectEx) *const __imp_VirtualProtectEx;
__msabi extern typeof(VirtualQuery) *const __imp_VirtualQuery;
__msabi extern typeof(WriteFile) *const __imp_WriteFile;

alignas(64) static pthread_mutex_t __sig_worker_lock_obj =
    PTHREAD_MUTEX_INITIALIZER;

void __sig_worker_lock(void) {
  pthread_mutex_lock(&__sig_worker_lock_obj);
}

void __sig_worker_unlock(void) {
  pthread_mutex_unlock(&__sig_worker_lock_obj);
}

void __sig_worker_wipe(void) {
  pthread_mutex_wipe_np(&__sig_worker_lock_obj);
}

alignas(64) static pthread_mutex_t __sig_generate_lock_obj =
    PTHREAD_MUTEX_INITIALIZER;

void __sig_generate_lock(void) {
  pthread_mutex_lock(&__sig_generate_lock_obj);
}

void __sig_generate_unlock(void) {
  pthread_mutex_unlock(&__sig_generate_lock_obj);
}

void __sig_generate_wipe(void) {
  pthread_mutex_wipe_np(&__sig_generate_lock_obj);
}

textwindows static bool __sig_ignored_by_default(int sig) {
  return sig == SIGURG ||   //
         sig == SIGCONT ||  //
         sig == SIGCHLD ||  //
         sig == SIGWINCH;
}

textwindows static bool __sig_is_stop_signal(int sig) {
  return sig == SIGSTOP ||  //
         sig == SIGTSTP ||  //
         sig == SIGTTIN ||  //
         sig == SIGTTOU;
}

textwindows bool __sig_ignored(int sig) {
  struct CosmoPib *pib = __get_pib();
  return pib->sighandrvas[sig - 1] == (intptr_t)SIG_IGN ||
         (pib->sighandrvas[sig - 1] == (intptr_t)SIG_DFL &&
          __sig_ignored_by_default(sig));
}

#define SIG_STOPS                                   \
  (1ull << (SIGSTOP - 1) | 1ull << (SIGTSTP - 1) |  \
   1ull << (SIGTTIN - 1) | 1ull << (SIGTTOU - 1))

textwindows static void __sig_delete_mask(sigset_t);

// the stop signals some thread took off a pending set and hasn't acted
// on yet, and those of them a continue has since called off
static atomic_ulong g_stops_inhand;
static atomic_ulong g_stops_cancelled;

// notes what was just taken off a pending set, with __sig_lock() held.
// a continue calls off the stops still pending for the process and the
// ones already in a thread's hands
textwindows static void __sig_taken(sigset_t bits) {
  if (bits & (1ull << (SIGCONT - 1))) {
    atomic_fetch_and(__get_pib()->sigpending, ~SIG_STOPS);
    atomic_fetch_or(&g_stops_cancelled, atomic_exchange(&g_stops_inhand, 0));
    bits &= ~SIG_STOPS;
  }
  if ((bits &= SIG_STOPS)) {
    atomic_fetch_and(&g_stops_cancelled, ~bits);
    atomic_fetch_or(&g_stops_inhand, bits);
  }
}

textwindows static void __sig_continued(void) {
  __sig_delete_mask(SIG_STOPS);
  __sig_lock();
  __sig_taken(1ull << (SIGCONT - 1));
  __sig_unlock();
}

textwindows static void __sig_stop_unlock(void) {
  atomic_store(&__sig.stopped, false);
  __sig_unlock();
  _pthread_unlock();
  if (_weaken(__itimer_unlock))
    _weaken(__itimer_unlock)();
  if (_weaken(__proc_unlock))
    _weaken(__proc_unlock)();
  __sig_worker_unlock();
}

textwindows static void __sig_delete_mask(sigset_t mask) {
  struct Dll *e;
  __sig_lock();
  atomic_fetch_and(__get_pib()->sigpending, ~mask);
  __sig_unlock();
  _pthread_lock();
  for (e = dll_last(_pthread_list); e; e = dll_prev(_pthread_list, e)) {
    struct PosixThread *pt = POSIXTHREAD_CONTAINER(e);
    if (pt->tib->tib_flags & TIB_FLAG_VFORKED)
      continue;
    atomic_fetch_and(&pt->tib->tib_sigpending, ~mask);
  }
  _pthread_unlock();
}

textwindows void __sig_delete(int sig) {
  __sig_delete_mask(1ull << (sig - 1));
}

textwindows int __sig_stop(int sig) {

  // punt if this is a vfork()'d process
  if (__vforked) {
    atomic_fetch_or(__get_pib()->sigpending, 1ull << (sig - 1));
    return 0;
  }

  // check if another thread is already stopping the process
  if (atomic_exchange(&__sig.stopped, true))
    for (;;)
      if (!atomic_load(&__sig.stopped))
        return 0;

  STRACE("stopping process");

  __sig_worker_lock();
  if (_weaken(__proc_lock))
    _weaken(__proc_lock)();
  if (_weaken(__itimer_lock))
    _weaken(__itimer_lock)();
  _pthread_lock();
  __sig_lock();

  // a continue another thread took while this stop was on its way here
  // has called it off
  sigset_t stops = SIG_STOPS;
  atomic_fetch_and(&g_stops_inhand, ~(1ull << (sig - 1)));
  if (atomic_fetch_and(&g_stops_cancelled, ~(1ull << (sig - 1))) &
      (1ull << (sig - 1))) {
    __sig_stop_unlock();
    return 0;
  }

  // make sure stop signal is in process signal mask to reflect stoppage
  sigset_t sigpending =
      atomic_fetch_or(__get_pib()->sigpending, 1ull << (sig - 1));
  if (sigpending & (1ull << (SIGCONT - 1))) {
    // a continue that's already here cancels the stop
    atomic_fetch_and(__get_pib()->sigpending, ~(1ull << (SIGCONT - 1) | stops));
    for (struct Dll *e = dll_first(_pthread_list); e;
         e = dll_next(_pthread_list, e)) {
      struct PosixThread *pt = POSIXTHREAD_CONTAINER(e);
      if (pt->tib->tib_flags & TIB_FLAG_VFORKED)
        continue;
      atomic_fetch_and(&pt->tib->tib_sigpending, ~stops);
    }
    __sig_taken(1ull << (SIGCONT - 1));
    __sig_stop_unlock();
    return SIGCONT;
  }

  // suspend all threads other than this one
  // the win32 workers are suspended by the locks
  for (struct Dll *e = dll_first(_pthread_list); e;
       e = dll_next(_pthread_list, e)) {
    struct PosixThread *pt = POSIXTHREAD_CONTAINER(e);
    if (pt->tib->tib_flags & TIB_FLAG_VFORKED)
      continue;
    // compare tib address since if this function is running in a
    // non-posix thread it'll actually have a tib
    if (pt->tib != __get_tls_win32())
      unassert(SuspendThread(_pthread_syshand(pt)) != -1u);
  }

  // all our SuspendThread() calls are happening asynchronously
  // requesting their cpu state will ensure suspend is complete
  for (struct Dll *e = dll_first(_pthread_list); e;
       e = dll_next(_pthread_list, e)) {
    struct PosixThread *pt = POSIXTHREAD_CONTAINER(e);
    if (pt->tib->tib_flags & TIB_FLAG_VFORKED)
      continue;
    if (pt != _pthread_self()) {
      struct NtContext ctx;
      ctx.ContextFlags = kNtContextControl;
      unassert(GetThreadContext(_pthread_syshand(pt), &ctx));
    }
  }

  // if parent is a cosmo process then churn its proc.c work loop which
  // will check and notice the stop signal in our __get_pib()->sigpending
  // pending
  if (__get_pib()->hStopEvent)
    SetEvent(__get_pib()->hStopEvent);

  if (__get_pib()->hStopChurn)
    SetEvent(__get_pib()->hStopChurn);

  // busy loop until a SIGCONT signal arrives. the stop event goes down
  // before the continue is taken off the pending set, so that a parent
  // looking at both never sees a stop that's over, see wait4-nt.c
  while (!(atomic_load(__get_pib()->sigpending) & (1ull << (SIGCONT - 1)))) {
    // a stopped process still dies of SIGKILL, see sys_kill_nt_ask()
    if (atomic_load(__get_pib()->sigpending) & (1ull << (SIGKILL - 1)))
      TerminateThisProcess(SIGKILL);
    __sig_pause();
  }

  STRACE("continuing process");

  if (__get_pib()->hStopEvent)
    ResetEvent(__get_pib()->hStopEvent);
  atomic_fetch_and(__get_pib()->sigpending, ~(1ull << (SIGCONT - 1)));

  // bring other threads back to life
  for (struct Dll *e = dll_first(_pthread_list); e;
       e = dll_next(_pthread_list, e)) {
    struct PosixThread *pt = POSIXTHREAD_CONTAINER(e);
    if (pt->tib->tib_flags & TIB_FLAG_VFORKED)
      continue;
    if (pt != _pthread_self())
      unassert(ResumeThread(_pthread_syshand(pt)) != -1u);
  }

  // we've come back to life, and a stop signal that was still pending
  // somewhere is discarded by the continue, as posix says
  atomic_fetch_and(__get_pib()->sigpending, ~stops);
  for (struct Dll *e = dll_first(_pthread_list); e;
       e = dll_next(_pthread_list, e)) {
    struct PosixThread *pt = POSIXTHREAD_CONTAINER(e);
    if (pt->tib->tib_flags & TIB_FLAG_VFORKED)
      continue;
    atomic_fetch_and(&pt->tib->tib_sigpending, ~stops);
  }
  __sig_taken(1ull << (SIGCONT - 1));
  __sig_stop_unlock();

  // this SIGCONT now may need to be handled
  return SIGCONT;
}

// a signalfd that reads `sig` hears it became pending
textwindows static void __sig_pended(int sig) {
  if (_weaken(__signalfd_pended))
    _weaken(__signalfd_pended)(sig);
}

textwindows static int __sig_getter(atomic_ulong *sigs, sigset_t masked) {
  int sig;
  sigset_t bit, pending, deliverable;
  for (;;) {
    pending = atomic_load(sigs);
    if ((deliverable = pending & ~masked)) {
      sig = bsfl(deliverable) + 1;
      bit = 1ull << (sig - 1);
      if (atomic_fetch_and(sigs, ~bit) & bit)
        return sig;
    } else {
      return 0;
    }
  }
}

textwindows int __sig_get(sigset_t masked) {
  int sig;
  __sig_lock();
  if (!(sig = __sig_getter(&__get_tls_win32()->tib_sigpending, masked)))
    sig = __sig_getter(__get_pib()->sigpending, masked);
  if (sig)
    __sig_taken(1ull << (sig - 1));
  __sig_unlock();
  return sig;
}

HAIRY static bool __sig_should_use_altstack(unsigned flags,
                                            struct CosmoTib *tib) {
  if (!(flags & SA_ONSTACK))
    return false;  // signal handler didn't enable it
  if (!tib->tib_sigstack_size)
    return false;  // sigaltstack() wasn't installed on this thread
  if (tib->tib_sigstack_flags & SS_DISABLE)
    return false;  // sigaltstack() on this thread was disabled by user
  char *bp = __builtin_frame_address(0);
  if (tib->tib_sigstack_addr <= bp &&
      bp <= tib->tib_sigstack_addr + tib->tib_sigstack_size)
    return false;  // we're already on the alternate stack
  return true;
}

textwindows wontreturn static void __sig_terminate(int sig) {
  STRACE("terminating on %G", sig);
  TerminateThisProcess(sig);
}

// stack our own code needs under a signal frame before the program's
// handler is running
#define kSigEntryStack 512

// whether a signal frame at `frame` would run off the bottom of the
// alternate stack that sp, the interrupted stack pointer, is on. linux's
// on_sig_stack() counts the top address as on the stack and the bottom
// one as off. the frame isn't right under sp, since windows has pushed
// its own exception records in between
textwindows static bool __sig_altstack_overflows(struct CosmoTib *tib,
                                                 uintptr_t sp,
                                                 uintptr_t frame) {
  uintptr_t lo = (uintptr_t)tib->tib_sigstack_addr;
  uintptr_t hi = lo + tib->tib_sigstack_size;
  if (!tib->tib_sigstack_size || !(lo < sp && sp <= hi))
    return false;
  return frame < lo + kSigEntryStack;
}

textwindows static void __sig_wake(struct PosixThread *pt) {
  atomic_int *blocker;
  if ((blocker = atomic_exchange(&pt->pt_blocker, 0))) {
    if (atomic_load(&pt->tib->tib_sigpending) & ~pt->pt_blkmask) {
      if (blocker == PT_BLOCKER_EVENT || blocker == PT_BLOCKER_POLL) {
        SetEvent(pt->pt_event);
      } else if (blocker == PT_BLOCKER_IOCP) {
        // key 1 is what epoll_wait() takes as a plain wakeup
        PostQueuedCompletionStatus(pt->pt_event, 0, 1, 0);
      } else {
        WakeByAddressSingle(blocker);
      }
    }
    atomic_store(&pt->pt_blocker, blocker);
  }
}

// wakes every thread of this process that's asleep in poll(), so it
// looks at its descriptors again. shutdown() calls it, since afd has
// no event for a socket's own shutdown and WSAPoll() reports the
// hangup only when asked
textwindows void __sig_wake_pollers(void) {
  _pthread_lock();
  for (struct Dll *e = dll_first(_pthread_list); e;
       e = dll_next(_pthread_list, e)) {
    struct PosixThread *pt = POSIXTHREAD_CONTAINER(e);
    atomic_int *blocker;
    if ((blocker = atomic_exchange(&pt->pt_blocker, 0))) {
      if (blocker == PT_BLOCKER_POLL)
        SetEvent(pt->pt_event);
      atomic_store(&pt->pt_blocker, blocker);
    }
  }
  _pthread_unlock();
}

textwindows static int __sig_start(int sig, unsigned *rva, unsigned *flags) {
  for (;;) {
    if (sig == SIGKILL)
      __sig_terminate(sig);
    // a continue throws away the stop signals that are still pending
    if (sig == SIGCONT)
      __sig_continued();
    // only SIGSTOP stops regardless; the tty stop signals can be ignored
    // or caught, and stop below when they're left at their default
    if (sig == SIGSTOP)
      if (!(sig = __sig_stop(sig)))
        return 0;
    *rva = __get_pib()->sighandrvas[sig - 1];
    *flags = __get_pib()->sighandflags[sig - 1];
    struct PosixThread *pt = _pthread_self();
    if (atomic_load(&pt->tib->tib_sigmask) & (1ull << (sig - 1))) {
      STRACE("enqueing %G on %d", sig, _pthread_tid(pt));
      atomic_fetch_or(&pt->tib->tib_sigpending, 1ull << (sig - 1));
      __sig_pended(sig);
      return 0;
    }
    if (__sig_ignored(sig)) {
      STRACE("ignoring %G", sig);
      return 0;
    }
    if (*rva == (intptr_t)SIG_DFL) {
      if (!__sig_is_stop_signal(sig))
        __sig_terminate(sig);
      sig = __sig_stop(sig);
    } else {
      return sig;
    }
  }
}

textwindows static sigaction_f __sig_handler(unsigned rva) {
  atomic_fetch_add(&__sig.count, 1);
  return (sigaction_f)(__executable_start + rva);
}

long __stack_call(long, void *, void *, long, void *, uintptr_t);

textwindows int __sig_raise(volatile int sig, int sic) {

  // bitset of kinds of handlers called
  volatile int handler_was_called = 0;

  // loop over pending signals
  ucontext_t ctx;
  getcontext(&ctx);
  if (!sig) {
    if ((sig = __sig_get(ctx.uc_sigmask))) {
      sic = SI_KERNEL;
    } else {
      return handler_was_called;
    }
  }

  // process signal(s)
  unsigned rva, flags;
  if ((sig = __sig_start(sig, &rva, &flags))) {

    if (flags & SA_RESETHAND) {
      STRACE("resetting %G handler", sig);
      __get_pib()->sighandrvas[sig - 1] = (int32_t)(intptr_t)SIG_DFL;
    }

    // update the signal mask in preparation for signal handller
    sigset_t blocksigs = __get_pib()->sighandmask[sig - 1];
    if (!(flags & SA_NODEFER))
      blocksigs |= 1ull << (sig - 1);
    ctx.uc_sigmask =
        atomic_fetch_or(&__get_tls_win32()->tib_sigmask, blocksigs);

    // call the user's signal handler
    char ssbuf[128];
    siginfo_t si = {.si_signo = sig, .si_code = sic};
    if (sic == SI_USER || sic == SI_TKILL) {
      si.si_pid = getpid();
      si.si_uid = _weaken(getuid) ? _weaken(getuid)() : 0;
    }
    __sig_take_value(sig, &si);
    STRACE(
        "__sig_raise(%G, %t) mask %s", sig, __sig_handler(rva),
        _DescribeSigset(ssbuf, 0, (sigset_t *)&__get_tls_win32()->tib_sigmask));
    // SA_ONSTACK holds for a signal the thread sends itself as well
    struct CosmoTib *tib = __get_tls_win32();
    if (__sig_should_use_altstack(flags, tib)) {
      uintptr_t sp = (uintptr_t)tib->tib_sigstack_addr + tib->tib_sigstack_size;
      __stack_call(sig, &si, &ctx, 0, __sig_handler(rva), sp & -16);
    } else {
      __sig_handler(rva)(sig, &si, &ctx);
    }

    // record this handler
    if (flags & SA_RESTART) {
      handler_was_called |= SIG_HANDLED_SA_RESTART;
    } else {
      handler_was_called |= SIG_HANDLED_NO_RESTART;
    }
  }

  // restore sigmask
  // loop back to top
  // jump where handler says
  sig = 0;
  setcontext(&ctx);
  __builtin_unreachable();
}

textwindows int __sig_relay(int sig, int sic, sigset_t waitmask) {
  sigset_t m;
  int handler_was_called;
  struct CosmoTib *tib = __get_tls_win32();
  m = atomic_exchange(&tib->tib_sigmask, waitmask);
  handler_was_called = __sig_raise(sig, SI_KERNEL);
  atomic_store(&tib->tib_sigmask, m);
  return handler_was_called;
}

// the user's signal handler callback is wrapped with this trampoline
textwindows wontreturn static void __sig_tramp(struct SignalFrame *sf) {
  int sig = sf->si.si_signo;
  struct CosmoTib *tib = __get_tls_win32();
  for (;;) {

    // update the signal mask in preparation for signal handler
    sigset_t blocksigs = __get_pib()->sighandmask[sig - 1];
    if (!(sf->flags & SA_NODEFER))
      blocksigs |= 1ull << (sig - 1);
    sf->ctx.uc_sigmask = atomic_fetch_or(&tib->tib_sigmask, blocksigs);

    // comes after masking signal to avoid killer overflowing us
    atomic_store(&_pthread_self()->pt_intoff, 0);

    // reset oneshot now that we know it's going to be delivered
    if (sf->flags & SA_RESETHAND) {
      STRACE("resetting %G handler", sig);
      __get_pib()->sighandrvas[sig - 1] = (int32_t)(intptr_t)SIG_DFL;
    }

    // call the user's signal handler
    char ssbuf[2][128];
    STRACE("__sig_tramp(%G, %t) mask %s → %s", sig, __sig_handler(sf->rva),
           _DescribeSigset(ssbuf[0], 0, &sf->ctx.uc_sigmask),
           _DescribeSigset(ssbuf[1], 0, (sigset_t *)&tib->tib_sigmask));
    __sig_handler(sf->rva)(sig, &sf->si, &sf->ctx);

    // restore the signal mask that was used by the interrupted code
    // this may have been modified by the signal handler in the callback
    atomic_store(&tib->tib_sigmask, sf->ctx.uc_sigmask);

    // jump back into original code if there aren't any pending signals
    do {
      if (!(sig = __sig_get(sf->ctx.uc_sigmask)))
        __sig_restore(&sf->ctx);
    } while (!(sig = __sig_start(sig, &sf->rva, &sf->flags)));

    // tail recurse into another signal handler
    sf->si.si_signo = sig;
    sf->si.si_code = SI_KERNEL;
  }
}

HAIRY optimizespeed void __sig_translate(ucontext_t *ctx,
                                         const struct NtContext *cr) {
  ctx->uc_mcontext.eflags = cr->EFlags;
  ctx->uc_mcontext.rax = cr->Rax;
  ctx->uc_mcontext.rbx = cr->Rbx;
  ctx->uc_mcontext.rcx = cr->Rcx;
  ctx->uc_mcontext.rdx = cr->Rdx;
  ctx->uc_mcontext.rdi = cr->Rdi;
  ctx->uc_mcontext.rsi = cr->Rsi;
  ctx->uc_mcontext.rbp = cr->Rbp;
  ctx->uc_mcontext.rsp = cr->Rsp;
  ctx->uc_mcontext.rip = cr->Rip;
  ctx->uc_mcontext.r8 = cr->R8;
  ctx->uc_mcontext.r9 = cr->R9;
  ctx->uc_mcontext.r10 = cr->R10;
  ctx->uc_mcontext.r11 = cr->R11;
  ctx->uc_mcontext.r12 = cr->R12;
  ctx->uc_mcontext.r13 = cr->R13;
  ctx->uc_mcontext.r14 = cr->R14;
  ctx->uc_mcontext.r15 = cr->R15;
  ctx->uc_mcontext.cs = cr->SegCs;
  ctx->uc_mcontext.gs = cr->SegGs;
  ctx->uc_mcontext.fs = cr->SegFs;
  ctx->uc_mcontext.fpregs = &ctx->__fpustate;
  __repmovsb(&ctx->__fpustate, &cr->FltSave, sizeof(ctx->__fpustate));
  ctx->__fpustate.mxcsr = cr->MxCsr;
}

// sends signal to another specific thread which is ref'd
// the frame for a signal goes under the thread's stack pointer, which
// may be right above the guard page the kernel moves down as the stack
// grows. the kernel does that only for the thread that owns the stack,
// so the sender commits what the frame needs, puts the guard page under
// it and tells the thread's teb where the committed part ends now
textwindows static bool __sig_grow_stack(intptr_t th, uintptr_t sp) {
  struct NtThreadBasicInformation tbi;
  if (NtQueryInformationThread(th, kNtThreadBasicInformation, &tbi,
                               sizeof(tbi), 0))
    return false;
  char *teb = tbi.TebBaseAddress;
  uintptr_t *limitp = (uintptr_t *)(teb + 0x10);
  uintptr_t limit = *limitp;
  uintptr_t dealloc = *(uintptr_t *)(teb + 0x1478);
  uintptr_t need = (sp - __pagesize) & -__pagesize;
  if (need >= limit)
    return true;
  if (need - __pagesize < dealloc)
    return false;
  uint32_t old;
  if (!VirtualAlloc((void *)need, limit - need, kNtMemCommit,
                    kNtPageReadwrite))
    return false;
  if (!VirtualProtect((void *)need, limit + __pagesize - need,
                      kNtPageReadwrite, &old))
    return false;
  if (!VirtualAlloc((void *)(need - __pagesize), __pagesize, kNtMemCommit,
                    kNtPageReadwrite))
    return false;
  if (!VirtualProtect((void *)(need - __pagesize), __pagesize,
                      kNtPageReadwrite | kNtPageGuard, &old))
    return false;
  *limitp = need;
  return true;
}

textwindows static int __sig_killer(struct PosixThread *pt, int sig, int sic) {
  struct CosmoPib *pib = __get_pib();
  unsigned rva = pib->sighandrvas[sig - 1];
  unsigned flags = pib->sighandflags[sig - 1];

  // if you kill -9 any thread you kill the process
  if (sig == SIGKILL)
    __sig_terminate(sig);

  // stop signals can't be blocked or ignored
  if (sig == SIGSTOP) {
    if ((sig = __sig_stop(sig)))
      __sig_raise(sig, SI_KERNEL);
    return 0;
  }

  // we can't preempt threads that masked sigs or are blocked on i/o.
  // a masked signal is kept whatever its disposition, the way linux
  // does, for a sigwait() to collect
  while ((atomic_load(&pt->tib->tib_sigmask) & (1ull << (sig - 1)))) {
    atomic_fetch_or(&pt->tib->tib_sigpending, 1ull << (sig - 1));
    __sig_wake(pt);
    __sig_pended(sig);
    return 0;
  }

  // do nothing if signal is ignored
  if (__sig_ignored(sig)) {
    STRACE("ignoring %G", sig);
    return 0;
  }

  // handle the situation with no handler and not ignored
  if (rva == (intptr_t)SIG_DFL) {
    if (!__sig_is_stop_signal(sig))
      __sig_terminate(sig);
    if ((sig = __sig_stop(sig)))
      __sig_raise(sig, SI_KERNEL);
    return 0;
  }

  // avoid race conditions and deadlocks with thread suspend process
  if (atomic_exchange(&pt->pt_intoff, 1)) {
    atomic_fetch_or(&pt->tib->tib_sigpending, 1ull << (sig - 1));
    __sig_pended(sig);
    return 0;
  }

  // take control of thread
  // suspending the thread happens asynchronously
  // however getting the context blocks until it's frozen
  uintptr_t th = _pthread_syshand(pt);
  if (SuspendThread(th) == -1u) {
    STRACE("SuspendThread failed w/ %d", GetLastError());
    atomic_store(&pt->pt_intoff, 0);
    return ESRCH;
  }
  struct NtContext nc;
  nc.ContextFlags = kNtContextFull;
  if (!GetThreadContext(th, &nc)) {
    STRACE("GetThreadContext failed w/ %d", GetLastError());
    ResumeThread(th);
    atomic_store(&pt->pt_intoff, 0);
    return ESRCH;
  }

  // we can't preempt threads that masked sig or are blocked
  // we can't preempt threads that are running in win32 code
  // so we shall unblock the thread and let it signal itself
  if (!((uintptr_t)__executable_start <= nc.Rip &&
        nc.Rip < (uintptr_t)__privileged_start)) {
    atomic_fetch_or(&pt->tib->tib_sigpending, 1ull << (sig - 1));
    ResumeThread(th);
    atomic_store(&pt->pt_intoff, 0);
    __sig_wake(pt);
    __sig_pended(sig);
    return 0;
  }

  // inject call to trampoline function into thread
  uintptr_t sp;
  if (__sig_altstack_overflows(pt->tib, nc.Rsp,
                               nc.Rsp - sizeof(struct SignalFrame) - 32))
    __sig_terminate(SIGSEGV);
  bool altstack = __sig_should_use_altstack(flags, pt->tib);
  if (altstack) {
    sp = (uintptr_t)pt->tib->tib_sigstack_addr + pt->tib->tib_sigstack_size;
  } else {
    sp = nc.Rsp;
  }
  sp -= sizeof(struct SignalFrame);
  sp &= -16;

  // a thread out of stack gets the signal once it's back in a system
  // call, like one that's in win32 code
  if (!altstack && !__sig_grow_stack(th, sp)) {
    atomic_fetch_or(&pt->tib->tib_sigpending, 1ull << (sig - 1));
    ResumeThread(th);
    atomic_store(&pt->pt_intoff, 0);
    __sig_wake(pt);
    __sig_pended(sig);
    return 0;
  }

  // preferring to live dangerously
  // the thread will be signaled asynchronously
  if (flags & SA_RESETHAND) {
    STRACE("resetting %G handler", sig);
    pib->sighandrvas[sig - 1] = (int32_t)(intptr_t)SIG_DFL;
  }
  struct SignalFrame *sf = (struct SignalFrame *)sp;
  __repstosb(sf, 0, sizeof(*sf));
  __sig_translate(&sf->ctx, &nc);
  sf->rva = rva;
  sf->flags = flags;
  sf->si.si_code = sic;
  sf->si.si_signo = sig;
  if (sic == SI_USER || sic == SI_TKILL) {
    sf->si.si_pid = getpid();
    sf->si.si_uid = _weaken(getuid) ? _weaken(getuid)() : 0;
  }
  __sig_take_value(sig, &sf->si);
  *(uintptr_t *)(sp -= sizeof(uintptr_t)) = nc.Rip;
  nc.Rip = (intptr_t)__sig_tramp;
  nc.Rdi = (intptr_t)sf;
  nc.Rsp = sp;
  if (!SetThreadContext(th, &nc)) {
    STRACE("SetThreadContext failed w/ %d", GetLastError());
    atomic_store(&pt->pt_intoff, 0);
    return ESRCH;
  }
  ResumeThread(th);
  __sig_wake(pt);
  return 0;
}

// sends signal to another specific thread
textwindows int __sig_kill(struct PosixThread *pt, int sig, int sic) {
  int rc;
  BLOCK_SIGNALS;
  rc = __sig_killer(pt, sig, sic);
  ALLOW_SIGNALS;
  return rc;
}

textwindows static void __sig_generate_impl(int sig, int sic) {
  struct Dll *e;
  struct PosixThread *pt, *mark = 0;
  if (sig == SIGKILL)
    __sig_terminate(sig);
  if (sig == SIGCONT)
    __sig_continued();
  if (sig == SIGSTOP)
    if (!(sig = __sig_stop(sig)))
      return;
  // an ignored signal is dropped once a thread that could take it is
  // found; while every thread blocks it, it stays pending the way linux
  // keeps it, for a sigwait() or signalfd() to collect
  bool ignored = __sig_ignored(sig);
  bool wanted = false;
  __sig_lock();
  sigset_t pending = atomic_load(__get_pib()->sigpending);
  __sig_unlock();
  if (pending & (1ull << (sig - 1)))
    return;
  _pthread_lock();
  for (e = dll_first(_pthread_list); e; e = dll_next(_pthread_list, e)) {
    pt = POSIXTHREAD_CONTAINER(e);
    // we don't want to signal ourself
    if (pt == _pthread_self())
      continue;
    // we don't want to signal a thread that isn't running
    if (atomic_load(&pt->pt_status) >= kPosixThreadTerminated)
      continue;
    // we don't want to signal a thread in a different process
    if (pt->tib->tib_flags & TIB_FLAG_VFORKED)
      continue;
    // choose this thread if it isn't masking sig
    if (!(atomic_load(&pt->tib->tib_sigmask) & (1ull << (sig - 1)))) {
      _pthread_ref(pt);
      mark = pt;
      break;
    }
    // if a thread is blocking then we check to see if it's planning
    // to unblock our sig once the wait operation is completed; when
    // that's the case we can cancel the thread's i/o to deliver sig
    if (atomic_load(&pt->pt_blocker) &&
        !(pt->pt_blkmask & (1ull << (sig - 1)))) {
      _pthread_ref(pt);
      mark = pt;
      // a sigtimedwait() for it gets it whatever its disposition
      wanted = true;
      break;
    }
  }
  _pthread_unlock();
  if (mark) {
    if (ignored && !wanted) {
      STRACE("ignoring %G", sig);
    } else if (ignored && mark->pt_sigwait) {
      // handed to the sigtimedwait() the way a masked signal would be
      atomic_fetch_or(&mark->tib->tib_sigpending, 1ull << (sig - 1));
      __sig_wake(mark);
      __sig_pended(sig);
    } else {
      // no lock needed since current thread is nameless and formless
      __sig_killer(mark, sig, sic);
    }
    _pthread_unref(mark);
  } else {
    __sig_lock();
    atomic_fetch_or(__get_pib()->sigpending, 1ull << (sig - 1));
    __sig_unlock();
    __sig_pended(sig);
  }
}

// sends signal to any other thread
// this should only be called by non-posix threads
textwindows void __sig_generate(int sig, int sic) {
  // we lock here because we do not want ctrl-c to terminate the process
  // while fork() is busy copying memory into a suspended child process.
  __sig_generate_lock();
  __sig_generate_impl(sig, sic);
  __sig_generate_unlock();
}

textwindows static char *__sig_stpcpy(char *d, const char *s) {
  size_t i;
  for (i = 0;; ++i)
    if (!(d[i] = s[i]))
      return d + i;
}

textwindows wontreturn static void __sig_death(int sig, const char *thing) {
#ifndef TINY
  char s[128], *p;
  intptr_t hStderr;
  hStderr = __imp_GetStdHandle(kNtStdErrorHandle);
  p = __sig_stpcpy(s, "Terminating on ");
  p = __sig_stpcpy(p, thing);
  p = __sig_stpcpy(p, __strsignal_name(sig));
  p = __sig_stpcpy(p,
                   ". Pass --strace and/or ShowCrashReports() for details.\n");
  __imp_WriteFile(hStderr, s, p - s, 0, 0);
#endif
  __sig_terminate(sig);
}

//
//   "If a program attempts to access an address within a guard page,
//    the system raises a kNtStatusGuardPageViolation (0x80000001)
//    exception. The system also clears the kNtPageGuard modifier,
//    removing the memory page's guard page status. The system will not
//    stop the next attempt to access the memory page with a
//    kNtStatusGuardPageViolation exception."
//
//                              —Quoth MSDN § Creating Guard Pages
//
forceinline void __sig_reguard(void *page) {
  uint32_t old_protect;
  __imp_VirtualProtectEx(GetCurrentProcess(),
                         (void *)((uintptr_t)page & -__pagesize), __pagesize,
                         kNtPageReadwrite | kNtPageGuard, &old_protect);
}

// trampoline for calling signal handler when system reports crash
textwindows static void __sig_unmaskable(struct SignalFrame *sf) {

  // log vital crash information reliably for --strace before doing much
  // we don't print this without the flag since raw numbers scare people
  // this needs at least one page of stack memory in order to get logged
  // otherwise it'll print a warning message about the lack of stack mem
  STRACE("win32 vectored exception 0x%08Xu raising %G addr %p access %ld "
         "sp %lx cosmoaddr2line %s %lx %s",
         sf->si.si_errno, sf->si.si_signo, sf->si.si_addr, sf->access,
         sf->ctx.uc_mcontext.gregs[REG_RSP],
         _weaken(FindDebugBinary) ? _weaken(FindDebugBinary)()
                                  : program_invocation_name,
         sf->ctx.uc_mcontext.gregs[REG_RIP],
         DescribeBacktrace(
             (struct StackFrame *)sf->ctx.uc_mcontext.gregs[REG_RBP]));

  // kills process if the user did not specify a handler for this signal
  // we also don't allow unmaskable signals to be ignored by the program
  if (sf->rva == (intptr_t)SIG_DFL ||  //
      sf->rva == (intptr_t)SIG_IGN)
    __sig_death(sf->si.si_signo, "uncaught ");

  // we kill the process if this thread's signal mask blocks this signal
  // then we block some extra signals while executing the signal handler
  struct CosmoPib *pib = __get_pib();
  struct CosmoTib *tib = __get_tls_win32();
  sigset_t blocksigs = pib->sighandmask[sf->si.si_signo - 1];
  if (!(sf->flags & SA_NODEFER))
    blocksigs |= 1ull << (sf->si.si_signo - 1);
  sf->ctx.uc_sigmask = atomic_fetch_or(&tib->tib_sigmask, blocksigs);
  if (sf->ctx.uc_sigmask & (1ull << (sf->si.si_signo - 1))) {
    // where it happened, since there's no handler to say
    kprintf("error: %G pc %lx addr %p access %ld sp %lx mask %lx tid %d\n",
            sf->si.si_signo, sf->ctx.uc_mcontext.gregs[REG_RIP],
            sf->si.si_addr, sf->access, sf->ctx.uc_mcontext.gregs[REG_RSP],
            sf->ctx.uc_sigmask, tib->tib_ptid);
    __sig_death(sf->si.si_signo, "masked ");
  }

  // this will restore the guard page if the user is using a sigaltstack
  if (sf->si.si_errno == kNtStatusGuardPageViolation)
    __sig_reguard(sf->si.si_addr);

  // call the user signal handler
  // and a modifiable view of the faulting code's cpu state
  // then finally restore signal mask and return control to program
  __sig_handler(sf->rva)(sf->si.si_signo, &sf->si, &sf->ctx);

  // a handler that left a stack overflow to the default action and
  // returned: on unix the touch faults again and the process dies, on
  // windows the guard page it hit is gone, so the process dies here
  if ((sf->si.si_errno == kNtStatusStackOverflow ||
       sf->si.si_errno == kNtStatusGuardPageViolation) &&
      pib->sighandrvas[sf->si.si_signo - 1] == (intptr_t)SIG_DFL)
    __sig_death(sf->si.si_signo, "uncaught ");
  setcontext(&sf->ctx);
  __builtin_unreachable();
}

//                         abashed the devil stood
//                      and felt how awful goodness is
__msabi HAIRY static unsigned __sig_crash(struct NtExceptionPointers *ep) {

  // a touch of memory that's reserved for us but not committed yet is
  // no crash: commit it and carry on (see __nt_commit_on_fault)
  if (ep->ExceptionRecord->ExceptionCode == kNtStatusAccessViolation &&
      (__nt_commit_on_fault(
           (void *)ep->ExceptionRecord->ExceptionInformation[1],
           ep->ExceptionRecord->ExceptionInformation[0]) ||
       __nt_grow_view((void *)ep->ExceptionRecord->ExceptionInformation[1])))
    return kNtExceptionContinueExecution;

  // translate the win32 exception code into unix's si_signo and si_code
  int sic, sig = __sig_crash_sig(ep->ExceptionRecord->ExceptionCode, &sic);
  if (!sig)
    return kNtExceptionContinueSearch;

  // a file mapping touched past the file's end
  if (sig == SIGSEGV &&
      __nt_tail_fault((void *)ep->ExceptionRecord->ExceptionInformation[1])) {
    sig = SIGBUS;
    sic = BUS_ADRERR;
  }

  // advances the instruction pointer, to skip over debugger breakpoints
  // this makes windows consistent with how unix kernels are implemented
  if (sig == SIGTRAP)
    ep->ContextRecord->Rip++;

  // clears signal handler if user asked sigaction for one-shot behavior
  struct CosmoPib *pib = __get_pib();
  unsigned rva = pib->sighandrvas[sig - 1];
  unsigned flags = pib->sighandflags[sig - 1];
  if (flags & SA_RESETHAND)
    pib->sighandrvas[sig - 1] = (int32_t)(intptr_t)SIG_DFL;

  // we don't know if it is safe for signal handlers to longjmp() out of
  // win32 vectored exception handlers so let's copy the machine context
  // and tell win32 to restore control to __sig_unmaskable() which shall
  // call the user signal handler safely. please note that if this crash
  // was caused by stack overflow, then we're literally executing inside
  // the guard page so this code can't use more than 4096 bytes of stack
  uintptr_t sp;
  struct CosmoTib *tib = __get_tls_win32();
  // a frame that doesn't fit on the alternate stack the thread is
  // already on is a forced SIGSEGV on linux, never a frame below the
  // stack's bottom
  if (__sig_should_use_altstack(flags, tib)) {
    sp = (uintptr_t)tib->tib_sigstack_addr + tib->tib_sigstack_size;
  } else {
    size_t n = sizeof(struct SignalFrame) + 32;
    sp = (uintptr_t)alloca(n) + n;
    if (__sig_altstack_overflows(tib, ep->ContextRecord->Rsp, sp - n))
      __sig_terminate(SIGSEGV);
  }
  sp -= sizeof(struct SignalFrame);
  sp &= -16;
  struct SignalFrame *sf = (struct SignalFrame *)sp;
  __repstosb(sf, 0, sizeof(*sf));
  __sig_translate(&sf->ctx, ep->ContextRecord);
  sf->rva = rva;
  sf->flags = flags;
  sf->access = ep->ExceptionRecord->ExceptionInformation[0];
  sf->si.si_code = sic;
  sf->si.si_signo = sig;
  sf->si.si_errno = ep->ExceptionRecord->ExceptionCode;
  switch (ep->ExceptionRecord->ExceptionCode) {
    case kNtStatusAccessViolation:
    case kNtStatusGuardPageViolation:
      sf->si.si_addr = (void *)ep->ExceptionRecord->ExceptionInformation[1];
      break;
    case kNtStatusStackOverflow: {
      // the kernel ran out of stack to grow a page above cosmo's guard
      // page
      struct PosixThread *pt = (struct PosixThread *)tib->tib_pthread;
      sf->si.si_addr = (void *)ep->ExceptionRecord->ExceptionInformation[1];
      if (pt && pt->pt_attr.__stackaddr)
        sf->si.si_addr = (char *)pt->pt_attr.__stackaddr - 1;
      break;
    }
    default:
      sf->si.si_addr = ep->ExceptionRecord->ExceptionAddress;
      break;
  }
  *(uintptr_t *)(sp -= sizeof(uintptr_t)) = ep->ContextRecord->Rip;
  ep->ContextRecord->Rip = (intptr_t)__sig_unmaskable;
  ep->ContextRecord->Rdi = (intptr_t)sf;
  ep->ContextRecord->Rsp = sp;
  return kNtExceptionContinueExecution;
}

textwindows static int __sig_console_sig(uint32_t dwCtrlType) {
  switch (dwCtrlType) {
    case kNtCtrlCEvent:
      return SIGINT;
    case kNtCtrlBreakEvent:
      return SIGQUIT;
    case kNtCtrlCloseEvent:
    case kNtCtrlLogoffEvent:    // only received by services
    case kNtCtrlShutdownEvent:  // only received by services
      return SIGHUP;
    default:
      return SIGURG;
  }
}

textwindows static int __sig_console_char(uint32_t dwCtrlType) {
  switch (dwCtrlType) {
    case kNtCtrlCEvent:
      return __ttyconf.vintr;
    case kNtCtrlBreakEvent:
      return __ttyconf.vquit;
    default:
      return _POSIX_VDISABLE;
  }
}

__msabi HAIRY bool32 __sig_console(uint32_t dwCtrlType) {
  // win32 launches a thread to deliver ctrl-c and ctrl-break when typed
  // it only happens when kNtEnableProcessedInput is in play on console.
  // otherwise we need to wait until read-nt.c discovers that keystroke.
  struct CosmoTib tls;
  __bootstrap_tls(&tls, __builtin_frame_address(0));

  // the keyboard only signals the foreground group
  if ((dwCtrlType == kNtCtrlCEvent || dwCtrlType == kNtCtrlBreakEvent) &&
      __pgrp_background())
    return true;

  // ensure that ^C or ^\ gets printed to console appropriately
  if (_weaken(EchoConsoleNt)) {
    char c;
    if ((c = __sig_console_char(dwCtrlType)) != _POSIX_VDISABLE)
      _weaken(EchoConsoleNt)(&c, sizeof(c), false);
  }

  // take control of random thread and inject call to signal handler
  __sig_generate(__sig_console_sig(dwCtrlType), SI_KERNEL);
  return true;
}

// returns 0 if no signal handlers were called, otherwise a bitmask
// consisting of `1` which means a signal handler was invoked which
// didn't have the SA_RESTART flag, and `2`, which means SA_RESTART
// handlers were called (or `3` if both were the case).
textwindows int __sig_check(void) {
  int sig, res = 0;
  while ((sig = __sig_get(atomic_load(&__get_tls_win32()->tib_sigmask))))
    res |= __sig_raise(sig, SI_KERNEL);
  return res;
}

// the signals a thread could take now: the ones some thread leaves
// unblocked, or will once the wait it's in is over
textwindows static sigset_t __sig_open(void) {
  sigset_t open = 0;
  _pthread_lock();
  for (struct Dll *e = dll_first(_pthread_list); e;
       e = dll_next(_pthread_list, e)) {
    struct PosixThread *pt = POSIXTHREAD_CONTAINER(e);
    if (atomic_load(&pt->pt_status) >= kPosixThreadTerminated)
      continue;
    if (pt->tib->tib_flags & TIB_FLAG_VFORKED)
      continue;
    open |= ~atomic_load(&pt->tib->tib_sigmask);
    if (atomic_load(&pt->pt_blocker))
      open |= ~pt->pt_blkmask;
  }
  _pthread_unlock();
  return open;
}

// background thread for delivering inter-process signals asynchronously
// this checks for undelivered process-wide signals, once per scheduling
// quantum, which on windows should be every ~15ms or so, unless somehow
// the process was tuned to have more fine-grained event timing. we want
// signals to happen faster when possible; that happens when cancelation
// points, e.g. read need to wait on i/o; they too check for new signals
HAIRY static uint32_t __sig_worker(void *arg) {
  struct CosmoTib tls;
  __bootstrap_tls(&tls, __builtin_frame_address(0));
  STRACE("__sig_worker() started");
  char *sp = __builtin_frame_address(0);
  __maps_lock();
  __maps_track((char *)(((uintptr_t)sp + __pagesize - 1) & -__pagesize) - STKSZ,
               STKSZ, PROT_READ | PROT_WRITE,
               MAP_PRIVATE | MAP_ANONYMOUS | MAP_NOFORK);
  __maps_unlock();
  for (;;) {
    __sig_worker_lock();

    // dequeue the pending signals some thread can take and fire them
    // off. a signal every thread blocks stays where it is, so it's
    // pending the whole time for sigpending(), sigtimedwait() and a
    // signalfd. if no thread takes one after all then __sig_generate
    // will requeue it back to __get_pib()->sigpending
    sigset_t open = __sig_open() | 1ull << (SIGKILL - 1) |
                    1ull << (SIGCONT - 1) | 1ull << (SIGSTOP - 1);
    __sig_lock();
    unsigned long held = atomic_load(__get_pib()->sigpending);
    unsigned long sigs = held & open;
    atomic_fetch_and(__get_pib()->sigpending, ~sigs);
    __sig_taken(sigs);
    __sig_unlock();
    for (held &= ~sigs; held; held &= held - 1)
      __sig_pended(bsfl(held) + 1);
    // a bitmap can't tell which of a stop and a continue was sent
    // first: when both are pending the continue wins and the stops are
    // dropped
    if (sigs & (1ull << (SIGCONT - 1)))
      sigs &= ~SIG_STOPS;
    if (sigs) {
      __sig_worker_unlock();
      while (sigs) {
        int sig = bsfl(sigs) + 1;
        sigs &= ~(1ull << (sig - 1));
        __sig_generate(sig, SI_KERNEL);
      }
      
      __sig_pause();
      continue;
    }

    // unblock stalled i/o signals in threads
    _pthread_lock();
    for (struct Dll *e = dll_first(_pthread_list); e;
         e = dll_next(_pthread_list, e)) {
      struct PosixThread *pt = POSIXTHREAD_CONTAINER(e);
      if (atomic_load(&pt->pt_status) >= kPosixThreadTerminated)
        break;
      __sig_wake(pt);
    }
    _pthread_unlock();

    // unblock stalled asynchronous signals in threads
    for (;;) {
      sigset_t deliverable;
      struct PosixThread *mark = 0;
      _pthread_lock();
      for (struct Dll *e = dll_first(_pthread_list); e;
           e = dll_next(_pthread_list, e)) {
        struct PosixThread *pt = POSIXTHREAD_CONTAINER(e);
        if (atomic_load(&pt->pt_status) >= kPosixThreadTerminated)
          break;
        for (;;) {
          sigset_t mask = atomic_load(&pt->tib->tib_sigmask);
          sigset_t pending = atomic_load(&pt->tib->tib_sigpending);
          if (!(deliverable = pending & ~mask))
            break;
          if (atomic_compare_exchange_weak(&pt->tib->tib_sigpending, &pending,
                                           pending & ~deliverable)) {
            __sig_lock();
            __sig_taken(deliverable);
            __sig_unlock();
            _pthread_ref(pt);
            mark = pt;
            break;
          }
        }
        if (mark)
          break;
      }
      _pthread_unlock();
      if (!mark)
        break;
      while (deliverable) {
        int sig = bsfl(deliverable) + 1;
        deliverable &= ~(1ull << (sig - 1));
        __sig_killer(mark, sig, SI_KERNEL);
      }
      _pthread_unref(mark);
    }

    __sig_worker_unlock();

    // wait until next scheduler quantum
    __sig_pause();
  }
  __builtin_unreachable();
}

static unsigned long ParseUint64(const char *str) {
  int c;
  unsigned long x = 0;
  if (str) {
    while ((c = *str++)) {
      x *= 10;
      x += c - '0';
    }
  }
  return x;
}

// fork() calls this too
textstartup void __sig_init(void) {
  if (!IsWindows())
    return;
  AddVectoredExceptionHandler(true, (void *)__sig_crash);
  SetConsoleCtrlHandler((void *)__sig_console, true);
  CreateThread(0, STKSZ, __sig_worker, 0, kNtStackSizeParamIsAReservation, 0);
}

// the priority lives here because gcc drops it from a function that
// was declared first (sig.internal.h), and __sig_init() then ran after
// every unprioritized constructor, jemalloc's among them
__attribute__((__constructor__(10))) textstartup static void __sig_init_ctor(
    void) {
  __sig_init();
}

// not called by forked child
__attribute__((__constructor__(10))) textstartup static void __sig_init2(void) {
  if (!IsWindows())
    return;
  if (environ) {
    const char *s;
    if ((s = __getenv(environ, "_COSMO_STOP_CHURN").s))
      __get_pib()->hStopChurn = ParseUint64(s);
    if ((s = __getenv(environ, "_COSMO_STOP_EVENT").s))
      __get_pib()->hStopEvent = ParseUint64(s);
  }
}

#endif /* __x86_64__ */
