#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/sigtimedwait.h"
#include "libc/calls/signalfd.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/struct/siginfo.h"
#include "libc/calls/struct/sigset.h"
#include "libc/calls/struct/timespec.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/calls/syscall_support-sysv.internal.h"
#include "libc/sock/struct/pollfd.h"
#include "libc/sysv/consts/poll.h"
#include "libc/errno.h"
#include "libc/intrin/fds.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/sicode.h"
#include "libc/sysv/consts/sig.h"
#include "libc/sysv/errfuns.h"

// signalfd on xnu: a kqueue with an EVFILT_SIGNAL for each signal of
// the mask, which fires for a blocked signal as well, and a user event
// lit while one of them is pending. poll and epoll see the kqueue
// readable; read() takes the signals with sigtimedwait()

#define XEVFILT_SIGNAL (-6)
#define XEVFILT_USER   (-10)
#define XEV_ADD        0x0001
#define XEV_DELETE     0x0002
#define XEV_CLEAR      0x0020
#define XNOTE_TRIGGER  0x01000000u

struct KeventXnu {
  uint64_t ident;
  int16_t filter;
  uint16_t flags;
  uint32_t fflags;
  int64_t data;
  uint64_t udata;
};

static const struct timespec kZero;
static bool g_used;

// the signals a signalfd can read: xnu's 31 and the realtime ones of
// rtsig-xnu.c
static sigset_t Readable(sigset_t s) {
  return s & 0xffffffff7fffffffull & ~(1ull << (SIGKILL - 1)) &
         ~(1ull << (SIGSTOP - 1));
}

static void Arm(int kq, sigset_t had, sigset_t want) {
  for (int sig = 1; sig <= 31; ++sig) {
    sigset_t bit = 1ull << (sig - 1);
    if ((had ^ want) & bit) {
      struct KeventXnu ev = {__linux2sig(sig), XEVFILT_SIGNAL,
                             (want & bit) ? XEV_ADD | XEV_CLEAR : XEV_DELETE};
      sys_kevent(kq, &ev, 1, 0, 0, &kZero);
    }
  }
}

static struct Fd *Slot(int fd) {
  struct Fds *fds = &__get_pib()->fds;
  if (fd < 0 || fd >= fds->n || !fds->p[fd].xnusigfd)
    return 0;
  return fds->p + fd;
}

// takes the kqueue's events, and the signals they say were sent
static sigset_t Drain(int kq) {
  struct KeventXnu out[8];
  sigset_t sent = 0;
  int n;
  while ((n = sys_kevent(kq, 0, 0, out, 8, &kZero)) > 0)
    for (int i = 0; i < n; ++i)
      if (out[i].filter == XEVFILT_SIGNAL)
        sent |= 1ull << (__sig2linux(out[i].ident) - 1);
  return sent;
}

// readable exactly while a signal of the mask is pending
static void Refresh(int kq, sigset_t sigs) {
  struct Fd *f = Slot(kq);
  sigset_t sent = Drain(kq);
  if (f)
    f->evcount |= sent & sigs;
  sigset_t pending;
  if (!sigpending(&pending) && (pending & sigs)) {
    struct KeventXnu ev = {1, XEVFILT_USER, 0, XNOTE_TRIGGER};
    sys_kevent(kq, &ev, 1, 0, 0, &kZero);
  }
}

int __signalfd_xnu(int fd, const sigset_t *mask, int flags) {
  sigset_t sigs = Readable(*mask);
  struct Fd *f;
  if (flags & ~(SFD_CLOEXEC | SFD_NONBLOCK))
    return einval();
  if (fd != -1) {
    if (!(f = Slot(fd)))
      return einval();
    Arm(fd, f->evsigs, sigs);
    f->evsigs = sigs;
    Refresh(fd, sigs);
    return fd;
  }
  int kq = sys_kqueue();
  if (kq == -1)
    return -1;
  struct KeventXnu ev = {1, XEVFILT_USER, XEV_ADD | XEV_CLEAR};
  sys_kevent(kq, &ev, 1, 0, 0, &kZero);
  Arm(kq, 0, sigs);
  if (flags & SFD_CLOEXEC)
    __sys_fcntl(kq, F_SETFD, FD_CLOEXEC);
  __fds_lock();
  if (__ensurefds_unlocked(kq) == -1) {
    __fds_unlock();
    sys_close(kq);
    return -1;
  }
  f = __get_pib()->fds.p + kq;
  f->xnusigfd = true;
  g_used = true;
  f->evcount = 0;
  f->evsigs = sigs;
  f->flags = O_RDONLY | ((flags & SFD_NONBLOCK) ? O_NONBLOCK : 0);
  __fds_unlock();
  Refresh(kq, sigs);
  return kq;
}

// lights the signalfds waiting for sig, sent to a thread: their
// EVFILT_SIGNAL fires only for the ones sent to the process
void __signalfd_kick_xnu(int sig) {
  if (!g_used || sig < 1 || sig > 64)
    return;
  struct Fds *fds = &__get_pib()->fds;
  for (int i = 0; i < fds->n; ++i) {
    if (fds->p[i].xnusigfd && (fds->p[i].evsigs & (1ull << (sig - 1)))) {
      struct KeventXnu ev = {1, XEVFILT_USER, 0, XNOTE_TRIGGER};
      sys_kevent(i, &ev, 1, 0, 0, &kZero);
    }
  }
}

static void Fill(struct signalfd_siginfo *ssi, const siginfo_t *si) {
  memset(ssi, 0, sizeof(*ssi));
  ssi->ssi_signo = si->si_signo;
  ssi->ssi_errno = si->si_errno;
  ssi->ssi_code = si->si_code;
  ssi->ssi_pid = si->si_pid;
  ssi->ssi_uid = si->si_uid;
  ssi->ssi_status = si->si_status;
  ssi->ssi_int = si->si_value.sival_int;
  ssi->ssi_ptr = (uintptr_t)si->si_value.sival_ptr;
  ssi->ssi_addr = (uintptr_t)si->si_addr;
  if (si->si_code == POLL_IN || si->si_code == POLL_OUT ||
      si->si_code == POLL_MSG || si->si_code == POLL_ERR ||
      si->si_code == POLL_PRI || si->si_code == POLL_HUP) {
    ssi->ssi_fd = si->si_fd;
    ssi->ssi_band = si->si_band;
  }
}

// whether fd is a signalfd, and if so its read
bool __signalfd_read_xnu(int fd, void *buf, size_t size, ssize_t *rc) {
  struct Fd *f = Slot(fd);
  if (!f)
    return false;
  sigset_t sigs = f->evsigs;
  if (size < sizeof(struct signalfd_siginfo)) {
    *rc = einval();
    return true;
  }
  bool nonblock = (f->flags & O_NONBLOCK) != 0;
  ssize_t n = 0;
  int e = errno;
  for (;;) {
    while (n + sizeof(struct signalfd_siginfo) <= size) {
      siginfo_t si;
      if (sigtimedwait(&sigs, &si, &kZero) == -1)
        break;
      Fill((struct signalfd_siginfo *)((char *)buf + n), &si);
      n += sizeof(struct signalfd_siginfo);
    }
    if (n || nonblock)
      break;
    // xnu's sigpending() shows the calling thread's signals only. one
    // sent to the process that waits on another thread was still seen
    // by the kqueue, and sigwait() looks at every thread for it
    sigset_t sent = (f->evcount | Drain(fd)) & sigs;
    f->evcount = 0;
    if (sent) {
      siginfo_t si;
      if (sigtimedwait(&sent, &si, 0) != -1) {
        Fill((struct signalfd_siginfo *)buf, &si);
        n = sizeof(struct signalfd_siginfo);
      }
      break;
    }
    // xnu's sigwait() can't be interrupted, the kqueue can: it wakes
    // when one of the signals is sent to the process. one sent to the
    // thread alone doesn't fire it, hence the slices
    struct pollfd p = {fd, POLLIN};
    if (poll(&p, 1, 50) == -1)
      break;
  }
  if (n) {
    errno = e;
    *rc = n;
  } else {
    *rc = nonblock ? eagain() : -1;  // EINTR from the poll
  }
  Refresh(fd, sigs);
  return true;
}
