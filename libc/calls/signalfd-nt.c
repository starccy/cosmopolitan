#include "libc/atomic.h"
#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/sig.internal.h"
#include "libc/calls/signalfd.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/struct/siginfo.h"
#include "libc/calls/struct/sigset.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/weaken.h"
#include "libc/nt/events.h"
#include "libc/nt/runtime.h"
#include "libc/nt/struct/securityattributes.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/sicode.h"
#include "libc/sysv/consts/sig.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/thread/tls.h"

// a signalfd on windows is an eventfd whose counter says whether a
// signal in `evsigs` is pending for this thread or the process. the
// event handle is set along with the counter, so poll() and epoll see
// it the way they see any eventfd

static atomic_int g_signalfd_any;

static sigset_t signalfd_pending(void) {
  return atomic_load(&__get_tls()->tib_sigpending) |
         atomic_load(__get_pib()->sigpending);
}

static void signalfd_mark(struct Fd *f, bool ready) {
  __atomic_store_n(&f->evcount, ready, __ATOMIC_RELAXED);
  if (ready) {
    SetEvent(f->handle);
  } else {
    ResetEvent(f->handle);
  }
}

// a signal in `sig` just became pending: every signalfd that wants it
// lights up
textwindows void __signalfd_pended(int sig) {
  if (!atomic_load_explicit(&g_signalfd_any, memory_order_relaxed))
    return;
  struct Fd *p = __get_pib()->fds.p;
  int n = __get_pib()->fds.n;
  for (int fd = 0; fd < n; ++fd) {
    struct Fd *f = p + fd;
    if (f->kind != kFdEvent || !(f->evflags & __EFD_SIGNALFD) ||
        !(f->evsigs & (1ull << (sig - 1))))
      continue;
    if (!__atomic_load_n(&f->evcount, __ATOMIC_RELAXED)) {
      signalfd_mark(f, true);
      if (_weaken(__epoll_rearm_in))
        _weaken(__epoll_rearm_in)(fd, 0);
    }
  }
}

// whether a read on this thread would get a signal. an event left set
// with nothing behind it is reset
textwindows bool __signalfd_ready(struct Fd *f) {
  if (signalfd_pending() & f->evsigs)
    return true;
  if (__atomic_load_n(&f->evcount, __ATOMIC_RELAXED)) {
    signalfd_mark(f, false);
    // a signal that landed between the look and the reset
    if (signalfd_pending() & f->evsigs) {
      signalfd_mark(f, true);
      return true;
    }
  }
  return false;
}

textwindows int sys_signalfd_nt(int fd, const sigset_t *mask, int flags) {
  sigset_t sigs = *mask & ~(1ull << (SIGKILL - 1)) & ~(1ull << (SIGSTOP - 1)) &
                  ~(1ull << (SIGTHR - 1));
  struct Fd *f;
  if (fd != -1) {
    if (!__isfdkind(fd, kFdEvent) ||
        !(__get_pib()->fds.p[fd].evflags & __EFD_SIGNALFD))
      return einval();
    f = __get_pib()->fds.p + fd;
    f->evsigs = sigs;
    signalfd_mark(f, !!(signalfd_pending() & sigs));
    return fd;
  }
  if ((fd = __reservefd(-1)) == -1)
    return -1;
  int64_t h = CreateEvent(&kNtIsInheritable, true, false, 0);
  if (!h) {
    __releasefd(fd);
    return __winerr();
  }
  f = __get_pib()->fds.p + fd;
  f->handle = h;
  f->flags = O_RDONLY;
  if (flags & SFD_CLOEXEC)
    f->flags |= O_CLOEXEC;
  if (flags & SFD_NONBLOCK)
    f->flags |= O_NONBLOCK;
  f->mode = 0600;
  f->evcount = 0;
  f->evflags = __EFD_SIGNALFD;
  f->evpeer = -1;
  f->evsigs = sigs;
  f->was_created_during_vfork = __vforked;
  f->kind = kFdEvent;
  atomic_store_explicit(&g_signalfd_any, 1, memory_order_relaxed);
  signalfd_mark(f, !!(signalfd_pending() & sigs));
  return fd;
}

static void signalfd_fill(struct signalfd_siginfo *ssi, int sig) {
  siginfo_t si;
  memset(&si, 0, sizeof(si));
  si.si_signo = sig;
  si.si_code = SI_USER;
  si.si_pid = getpid();
  si.si_uid = sys_getuid_nt();
  if (_weaken(__sig_take_value))
    _weaken(__sig_take_value)(sig, &si);
  memset(ssi, 0, sizeof(*ssi));
  ssi->ssi_signo = sig;
  ssi->ssi_code = si.si_code;
  if (si.si_code == SI_TIMER) {
    ssi->ssi_tid = si.si_timerid;
    ssi->ssi_overrun = si.si_overrun;
    ssi->ssi_int = si.si_value.sival_int;
    ssi->ssi_ptr = (uintptr_t)si.si_value.sival_ptr;
  } else if (si.si_code == POLL_IN || si.si_code == POLL_OUT ||
             si.si_code == POLL_MSG || si.si_code == POLL_ERR ||
             si.si_code == POLL_PRI || si.si_code == POLL_HUP) {
    ssi->ssi_fd = si.si_fd;
    ssi->ssi_band = si.si_band;
  } else {
    ssi->ssi_pid = si.si_pid;
    ssi->ssi_uid = si.si_uid;
    ssi->ssi_int = si.si_value.sival_int;
    ssi->ssi_ptr = (uintptr_t)si.si_value.sival_ptr;
  }
}

// one record per signal taken, as many as the buffer holds
textwindows ssize_t __signalfd_read(int fd, struct Fd *f, void *buf,
                                    size_t size) {
  ssize_t rc = 0;
  if (size < sizeof(struct signalfd_siginfo))
    return einval();
  sigset_t m = __sig_block();
  for (;;) {
    int sig;
    while ((size_t)rc + sizeof(struct signalfd_siginfo) <= size &&
           _weaken(__sig_get) && (sig = _weaken(__sig_get)(~f->evsigs))) {
      signalfd_fill((struct signalfd_siginfo *)((char *)buf + rc), sig);
      rc += sizeof(struct signalfd_siginfo);
      // a realtime signal queued again stays pending for the next one
      if (sig >= 32 && __sig_value_queued(sig))
        atomic_fetch_or(__get_pib()->sigpending, 1ull << (sig - 1));
    }
    if (rc) {
      if (!(signalfd_pending() & f->evsigs)) {
        signalfd_mark(f, false);
        // a signal that landed between the look and the reset
        if (signalfd_pending() & f->evsigs)
          signalfd_mark(f, true);
      }
      break;
    }
    if (__signalfd_ready(f))
      continue;
    if (f->flags & O_NONBLOCK) {
      rc = eagain();
      break;
    }
    if (__eventfd_wait_nt(f->handle, m) == -1) {
      rc = -1;
      break;
    }
  }
  __sig_unblock(m);
  return rc;
}
