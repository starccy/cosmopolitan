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
#include "libc/calls/cp.internal.h"
#include "libc/calls/internal.h"
#include "libc/calls/struct/rlimit.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/calls/struct/sigset.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/calls/struct/timespec.h"
#include "libc/calls/struct/timespec.internal.h"
#include "libc/cosmotime.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/weaken.h"
#include "libc/limits.h"
#include "libc/runtime/stack.h"
#include "libc/intrin/peer.internal.h"
#include "libc/sock/internal.h"
#include "libc/sock/struct/pollfd.h"
#include "libc/sysv/consts/af.h"
#include "libc/sock/struct/pollfd.internal.h"
#include "libc/stdckdint.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/consts/fio.h"
#include "libc/sysv/consts/s.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/poll.h"
#include "libc/sysv/consts/sig.h"
#include "libc/intrin/kprintf.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"

// what shutdown() made a windows socket report, in linux's bits: a
// shut read side is readable at end of file with a read hangup, both
// sides shut is a hangup too
static int __poll_shut_nt(int fd) {
  if (!__isfdkind(fd, kFdSocket) && !__sockpair_nt(__get_pib()->fds.p + fd))
    return 0;
  char shut = __get_pib()->fds.p[fd].shut;
  int r = 0;
  if (shut & 1)
    r |= POLLIN | POLLRDNORM | POLLRDHUP;
  if (shut == 3)
    r |= POLLHUP;
  return r;
}

// whether a hangup reported for a unix socket is only the peer's shut
// write side, which the page both ends share can say, and linux calls
// a read hangup and nothing more
static bool __poll_rdhup_only_nt(int fd) {
  struct Fd *f = __get_pib()->fds.p + fd;
  if (!((f->kind == kFdSocket && f->family == AF_UNIX) || __sockpair_nt(f)))
    return false;
  if (!_weaken(__peer_shut_other_nt) || !_weaken(__peer_gone_nt))
    return false;
  return f->shut != 3 && _weaken(__peer_shut_other_nt)(f) == 2 &&
         !_weaken(__peer_gone_nt)(f);
}

// xnu's answers for a pipe and a directory, made linux's: a read end
// with no writers left is readable only with data in it, a write end
// with no readers left is an error and writable, and a directory is
// ready for everything instead of POLLNVAL
static int __poll_fix_xnu(int fd, int events, int revents) {
  if (!(revents & (POLLHUP | POLLNVAL)))
    return revents;
  struct stat st;
  int e = errno;
  if (fstat(fd, &st)) {
    errno = e;
    return revents;
  }
  if (S_ISDIR(st.st_mode) && revents == POLLNVAL)
    return events & (POLLIN | POLLOUT | POLLRDNORM | POLLWRNORM);
  // a pty master whose replicas are gone: linux's n_tty_poll() says
  // readable only with input left, and writable, as writes are dropped
  if (S_ISCHR(st.st_mode) && (revents & POLLHUP) && fd < __get_pib()->fds.n &&
      __get_pib()->fds.p[fd].ptymaster) {
    int n;
    if ((revents & POLLIN) && !ioctl(fd, FIONREAD, &n) && !n)
      revents &= ~(POLLIN | POLLRDNORM);
    revents &= ~POLLRDHUP;
    revents |= events & (POLLOUT | POLLWRNORM);
    errno = e;
    return revents;
  }
  if (!S_ISFIFO(st.st_mode) || !(revents & POLLHUP))
    return revents;
  if ((__sys_fcntl(fd, F_GETFL) & 3) == 1)
    return POLLERR | (events & (POLLOUT | POLLWRNORM));
  int n;
  if ((revents & POLLIN) && !ioctl(fd, FIONREAD, &n) && !n)
    revents &= ~(POLLIN | POLLRDNORM);
  errno = e;
  return revents;
}

// xnu keeps one registration per fd, so of the entries an fd has in the
// array, one gets its revents. each fd goes to the host once, asking for
// what all its entries want, and first[i] is the entry that answers for
// entry i. table holds cap slots, cap a power of two above nfds
static void __poll_dedup_xnu(struct pollfd *host, size_t nfds, int *first,
                             int *table, size_t cap) {
  for (size_t i = 0; i < cap; ++i)
    table[i] = -1;
  for (size_t i = 0; i < nfds; ++i) {
    first[i] = i;
    if (host[i].fd < 0)
      continue;
    size_t h = ((unsigned)host[i].fd * 2654435761u) & (cap - 1);
    while (table[h] != -1 && host[table[h]].fd != host[i].fd)
      h = (h + 1) & (cap - 1);
    if (table[h] == -1) {
      table[h] = i;
    } else {
      first[i] = table[h];
      host[table[h]].events |= host[i].events;
      host[i].fd = -1;
    }
  }
}

static int ppoll_impl(struct pollfd *fds, size_t nfds,
                      const struct timespec *timeout, const sigset_t *sigmask) {
  int e, fdcount;
  struct timespec ts, *tsp;

  // validate args
  if (nfds > ~__get_pib()->rlimit[RLIMIT_NOFILE].rlim_cur)
    return einval();
  if (timeout && (timeout->tv_sec < 0 || timeout->tv_nsec < 0 ||
                  timeout->tv_nsec >= 1000000000))
    return einval();
  // linux writes the time left back into the timeout, the way the
  // kernel's ppoll does and the wrapper's prototype doesn't say
  struct timespec until;
  if (timeout && !IsLinux())
    until = timespec_add(timespec_mono(), *timeout);

  // Off Linux the host wants its own event bits, so the call runs on a
  // translated copy. The OpenBSD poll() man pages claims it'll ignore
  // POLLERR, POLLHUP, and POLLNVAL in pollfd::events except it doesn't
  // actually do this.
  size_t bytes = 0;
  struct pollfd *fds2 = 0;
  int *first = 0;
  uint8_t *udpadd = 0;
  if (!IsLinux()) {
    if (ckd_mul(&bytes, nfds, sizeof(struct pollfd)))
      return einval();
    if (nfds && (kisdangerous(fds) || kisdangerous((char *)fds + bytes - 1)))
      return efault();
#pragma GCC push_options
#pragma GCC diagnostic ignored "-Walloca-larger-than="
#pragma GCC diagnostic ignored "-Wanalyzer-out-of-bounds"
    fds2 = alloca(bytes);
#pragma GCC pop_options
    CheckLargeStackAllocation(fds2, bytes);
    for (size_t i = 0; i < nfds; ++i) {
      int events = fds[i].events;
      if (IsOpenbsd())
        events &= ~(POLLERR | POLLHUP | POLLNVAL);
      fds2[i].fd = fds[i].fd;
      fds2[i].events = __poll2host(events);
      fds2[i].revents = 0;
    }
    if (IsXnu() && nfds > 1) {
      size_t cap = 16;
      while (cap < nfds * 2)
        cap *= 2;
      first = alloca(nfds * sizeof(*first));
      int *table = alloca(cap * sizeof(*table));
      __poll_dedup_xnu(fds2, nfds, first, table, cap);
    }
    // an inet datagram socket's error wakes a poll for it, see udp-xnu.c
    if (IsXnu() && _weaken(__xnu_udp_poll_prep)) {
      udpadd = alloca(nfds ? nfds : 1);
      if (!_weaken(__xnu_udp_poll_prep)(fds2, nfds, udpadd))
        udpadd = 0;
    }
    struct pollfd *swap = fds;
    fds = fds2;
    fds2 = swap;
  }

  if (!IsWindows()) {
    sigset_t oldmask;
    sigset_t sigmask2;
    sigset_t *sigmask2p;
    if (sigmask) {
      sigmask2 = __linux2mask(*sigmask);
      sigmask2p = &sigmask2;
    } else {
      sigmask2p = 0;
    }
    e = errno;
    if (timeout) {
      ts = *timeout;
      tsp = &ts;
    } else {
      tsp = 0;
    }
    // xnu wakes nobody when the peer of a socketpair(SOCK_SEQPACKET) end
    // goes away, so a set with one waits in slices that look for that
    bool sliced = IsXnu() && _weaken(__xnu_unix_poll_sliced) &&
                  _weaken(__xnu_unix_poll_sliced)(fds2, nfds);
    struct timespec deadline;
    if ((sliced || udpadd) && tsp)
      deadline = timespec_add(timespec_mono(), *tsp);
    for (;;) {
      struct timespec slice, *sp = tsp;
      if (sliced) {
        if (_weaken(__xnu_unix_poll)(fds2, nfds, false)) {
          slice = (struct timespec){0};
        } else {
          slice = timespec_frommillis(50);
          if (tsp && timespec_cmp(timespec_subz(deadline, timespec_mono()),
                                  slice) < 0)
            slice = timespec_subz(deadline, timespec_mono());
        }
        sp = &slice;
      }
      fdcount = sys_ppoll(fds, nfds, sp, sigmask2p, 8);
      if (fdcount == -1 && errno == ENOSYS) {
        int64_t ms;
        errno = e;
        if (sp) {
          ms = timespec_tomillis(*sp);
          if (ms > INT_MAX)
            ms = -1;
        } else {
          ms = -1;
        }
        if (sigmask2p)
          sys_sigprocmask(SIG_SETMASK, sigmask2p, &oldmask);
        fdcount = sys_poll(fds, nfds, ms);
        if (sigmask2p)
          sys_sigprocmask(SIG_SETMASK, &oldmask, 0);
      }
      // the POLLOUT xnu reports on a unix socket whose peer has more
      // unread than linux lets it, see unixpair-xnu.c
      if (sliced && fdcount > 0 && _weaken(__xnu_unix_poll_strip))
        fdcount = _weaken(__xnu_unix_poll_strip)(fds, nfds);
      if (udpadd && fdcount > 0 &&
          _weaken(__xnu_udp_poll_fix)(fds, nfds, udpadd)) {
        fdcount = 0;
        for (size_t i = 0; i < nfds; ++i)
          fdcount += !!fds[i].revents;
        // a datagram nobody asked about keeps its socket readable, so
        // the rest of the wait goes in slices
        if (!fdcount && (!sp || sp->tv_sec || sp->tv_nsec) &&
            !(tsp && timespec_cmp(timespec_mono(), deadline) >= 0)) {
          struct timespec nap = timespec_frommillis(50);
          if (tsp &&
              timespec_cmp(timespec_subz(deadline, timespec_mono()), nap) < 0)
            nap = timespec_subz(deadline, timespec_mono());
          if (sigmask2p)
            sys_sigprocmask(SIG_SETMASK, sigmask2p, &oldmask);
          int r = sys_poll(0, 0, timespec_tomillis(nap));
          if (sigmask2p)
            sys_sigprocmask(SIG_SETMASK, &oldmask, 0);
          if (r == -1) {
            fdcount = -1;
            break;
          }
          continue;
        }
      }
      if (!sliced || fdcount || (!sp->tv_sec && !sp->tv_nsec) ||
          _weaken(__xnu_unix_poll)(fds2, nfds, false) ||
          (tsp && timespec_cmp(timespec_mono(), deadline) >= 0))
        break;
    }
  } else {
    fdcount = sys_poll_nt(fds, nfds, timeout, sigmask);
  }

  if (!IsLinux()) {
    struct pollfd *swap = fds;
    fds = fds2;
    fds2 = swap;
    if (fdcount != -1)
      for (size_t i = 0; i < nfds; ++i) {
        fds[i].revents = __poll2linux(fds2[first ? first[i] : i].revents) &
                         (fds[i].events | POLLERR | POLLHUP | POLLNVAL);
        // xnu's POLLHUP on a unix socket isn't always linux's, see
        // unixpair-xnu.c
        if (IsXnu() && (fds[i].revents & POLLHUP) && _weaken(__xnu_unix_hup))
          fds[i].revents =
              _weaken(__xnu_unix_hup)(fds[i].fd, fds[i].events, fds[i].revents);
        if (IsXnu() && fds[i].fd >= 0)
          fds[i].revents =
              __poll_fix_xnu(fds[i].fd, fds[i].events, fds[i].revents);
        // a pidfd's process that's been reaped
        if ((IsXnu() || IsWindows()) && (fds[i].revents & POLLIN) &&
            _weaken(__pidfd_reaped_xnu) &&
            _weaken(__pidfd_reaped_xnu)(fds[i].fd))
          fds[i].revents |= POLLHUP;
        // a hung up socket is writable on linux, in that a write won't
        // block; xnu leaves POLLOUT off
        if (IsXnu() && (fds[i].revents & POLLHUP) &&
            (fds[i].events & POLLOUT) && !(fds[i].revents & POLLOUT) &&
            _weaken(__xnu_sock_type) &&
            _weaken(__xnu_sock_type)(fds[i].fd) != -1)
          fds[i].revents |= POLLOUT;
        // POLLHUP and POLLRDHUP are one bit on windows, and only a
        // socket has the read hangup linux reports beside the other
        if (IsWindows() && fds[i].fd >= 0 &&
            !__isfdkind(fds[i].fd, kFdSocket) &&
            !__sockpair_nt(__get_pib()->fds.p + fds[i].fd))
          fds[i].revents &= ~POLLRDHUP;
        // winsock's hangup of a tcp socket as linux says it
        if (IsWindows() && fds[i].fd >= 0 && __isfdkind(fds[i].fd, kFdSocket) &&
            _weaken(__tcp_poll_nt))
          fds[i].revents = _weaken(__tcp_poll_nt)(fds[i].fd, fds[i].events,
                                                  fds[i].revents);
        // what a local shutdown() makes a windows socket report
        if (IsWindows() && fds[i].fd >= 0 && !(fds[i].revents & POLLNVAL)) {
          int shut = __poll_shut_nt(fds[i].fd) & (fds[i].events | POLLHUP);
          fds[i].revents |= shut;
        }
        // the one bit is the read hangup alone on linux when the peer
        // of a unix socket only shut its write side
        if (IsWindows() && fds[i].fd >= 0 && (fds[i].revents & POLLHUP) &&
            __poll_rdhup_only_nt(fds[i].fd))
          fds[i].revents &= ~POLLHUP;
      }
    // what the mask took away isn't counted, which the host did
    if (fdcount != -1) {
      fdcount = 0;
      for (size_t i = 0; i < nfds; ++i)
        fdcount += !!fds[i].revents;
    }
  }

  // One of the use cases for poll() is checking if a large number of
  // file descriptors exist. However on XNU if none of the meaningful
  // event flags are specified (e.g. POLLIN, POLLOUT) then it doesn't
  // perform the POLLNVAL check that's implied on all other platforms
  if (IsXnu() && fdcount != -1 && _weaken(__xnu_unix_poll) &&
      _weaken(__xnu_unix_poll)(fds, nfds, true)) {
    fdcount = 0;
    for (size_t i = 0; i < nfds; ++i)
      fdcount += !!fds[i].revents;
  }

  if (IsXnu() && fdcount != -1) {
    for (size_t i = 0; i < nfds; ++i) {
      if (fds[i].fd >= 0 &&   //
          !fds[i].revents &&  //
          !(fds[i].events & (POLLIN | POLLOUT | POLLPRI))) {
        int err = errno;
        if (fcntl(fds[i].fd, F_GETFL) == -1) {
          errno = err;
          fds[i].revents = POLLNVAL;
          ++fdcount;
        }
      }
    }
  }

  if (timeout && !IsLinux() && fdcount != -1) {
    struct timespec now = timespec_mono();
    *(struct timespec *)timeout = timespec_cmp(now, until) >= 0
                                      ? (struct timespec){0}
                                      : timespec_sub(until, now);
  }

  return fdcount;
}

/**
 * Checks status on multiple file descriptors at once.
 *
 * This function is the same as saying:
 *
 *     sigset_t old;
 *     sigprocmask(SIG_SETMASK, sigmask, &old);
 *     poll(fds, nfds, timeout);
 *     sigprocmask(SIG_SETMASK, old, 0);
 *
 * Except it happens atomically when the kernel supports doing that. On
 * kernels such as XNU and NetBSD which don't, this wrapper will fall
 * back to using the example above. If you need ironclad assurances of
 * signal mask atomicity, then consider using pselect() which Cosmo Libc
 * guarantees to be atomic on all supported platforms.
 *
 * Servers that need to handle an unbounded number of client connections
 * should just create a separate thread for each client. poll(), ppoll()
 * and select() aren't scalable i/o solutions on any platform.
 *
 * On Windows it's only possible to poll 64 file descriptors at a time;
 * it's a limitation imposed by WSAPoll(). Cosmopolitan Libc's ppoll()
 * polyfill can go higher in some cases; for example, It's possible to
 * poll 64 sockets and 64 pipes/terminals at the same time. Furthermore,
 * elements whose fd field is set to a negative number are ignored and
 * will not count against this limit.
 *
 * One of the use cases for poll() is to quickly check if a number of
 * file descriptors are valid. The canonical way to do this is to set
 * events to 0 which prevents blocking and causes only the invalid,
 * hangup, and error statuses to be checked.
 *
 * On XNU, the POLLHUP and POLLERR statuses aren't checked unless either
 * POLLIN, POLLOUT, or POLLPRI are specified in the events field. Cosmo
 * will however polyfill the checking of POLLNVAL on XNU with the events
 * doesn't specify any of the above i/o events.
 *
 * When XNU and BSD OSes report POLLHUP, they will always set POLLIN too
 * when POLLIN is requested, even in cases when there isn't unread data.
 *
 * @param fds[𝑖].fd should be a socket, input pipe, or conosle input
 *     and if it's a negative number then the entry is ignored, plus
 *     revents will be set to zero
 * @param fds[𝑖].events flags can have POLLIN, POLLOUT, POLLPRI,
 *     POLLRDNORM, POLLWRNORM, POLLRDBAND, POLLWRBAND as well as
 *     POLLERR, POLLHUP, and POLLNVAL although the latter are
 *     always implied (assuming fd≥0) so they're ignored here
 * @param timeout_ms if 0 means don't wait and negative waits forever
 * @return number of `fds` whose revents field has been set to a nonzero
 *     number, 0 if the timeout elapsed without events, or -1 w/ errno
 * @return fds[𝑖].revents is always zero initializaed and then will
 *     be populated with POLL{IN,OUT,PRI,HUP,ERR,NVAL} if something
 *     was determined about the file descriptor
 * @param timeout if null will block indefinitely
 * @param sigmask may be null in which case no mask change happens
 * @raise ECANCELED if thread was cancelled in masked mode
 * @raise EINVAL if `nfds` exceeded `RLIMIT_NOFILE`
 * @raise ENOMEM on failure to allocate memory
 * @raise EINVAL if `*timeout` is invalid
 * @raise EINTR if signal was delivered
 * @cancelationpoint
 * @asyncsignalsafe
 * @norestart
 */
int ppoll(struct pollfd *fds, size_t nfds, const struct timespec *timeout,
          const sigset_t *sigmask) {
  int fdcount;
  BEGIN_CANCELATION_POINT;
  fdcount = ppoll_impl(fds, nfds, timeout, sigmask);
  END_CANCELATION_POINT;
  STRACE("ppoll(%s, %'zu, %s, %s) → %d% lm",
         DescribePollFds(fdcount, fds, nfds), nfds,
         DescribeTimespec(0, timeout), DescribeSigset(0, sigmask), fdcount);
  return fdcount;
}
