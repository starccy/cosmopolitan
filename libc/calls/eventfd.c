#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/struct/iovec.h"
#include "libc/nt/events.h"
#include "libc/sock/struct/pollfd.h"
#include "libc/sysv/consts/poll.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/weaken.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/efd.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"

/**
 * @fileoverview eventfd for every host.
 *
 * Linux has it. Elsewhere the counter lives in the fd table entry and
 * only the wakeup needs the kernel: on Windows that's an event object
 * (eventfd-nt.c), which poll() waits on directly; on XNU and the BSDs
 * it's a unix socket pair, one end handed out and the other kept, with
 * a byte in flight whenever the counter is nonzero, so the kernel's
 * own poll() and read() do the waiting and the end the caller holds
 * polls writable like an eventfd does. Every write puts a byte on the
 * wire, so a kqueue watching the caller's end in edge mode sees each
 * one the way epoll does on Linux; the queue is emptied once the
 * counter reads back to zero. What differs from Linux there: a dup()
 * shares the wakeup but not the counter.
 */

#define EFD_MAX 0xfffffffffffffffeull

// what a read takes: the whole counter, or 1 in semaphore mode; 0 when
// there's nothing
uint64_t __eventfd_take(struct Fd *f) {
  uint64_t old = __atomic_load_n(&f->evcount, __ATOMIC_RELAXED);
  for (;;) {
    if (!old)
      return 0;
    uint64_t take = (f->evflags & EFD_SEMAPHORE) ? 1 : old;
    if (__atomic_compare_exchange_n(&f->evcount, &old, old - take, true,
                                    __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
      return take;
  }
}

// adds to the counter; false when that would overflow it
bool __eventfd_add(struct Fd *f, uint64_t v, bool *was_zero) {
  uint64_t old = __atomic_load_n(&f->evcount, __ATOMIC_RELAXED);
  for (;;) {
    if (v > EFD_MAX - old)
      return false;
    if (__atomic_compare_exchange_n(&f->evcount, &old, old + v, true,
                                    __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
      *was_zero = !old;
      return true;
    }
  }
}

ssize_t sys_sendto(int, const void *, size_t, int, const void *, uint32_t);
int sys_getsockopt(int, int, int, void *, uint32_t *);

// AF_UNIX and SOCK_STREAM are 1 on every host, so the raw call will do
static int sys_eventfd_pipe(unsigned initval, int flags) {
  int p[2];
  if (__sys_socketpair(1, 1, 0, p) == -1)
    return -1;
  fcntl(p[1], F_SETFD, FD_CLOEXEC);
  fcntl(p[1], F_SETFL, O_NONBLOCK);
  if (flags & EFD_CLOEXEC)
    fcntl(p[0], F_SETFD, FD_CLOEXEC);
  if (flags & EFD_NONBLOCK)
    fcntl(p[0], F_SETFL, O_NONBLOCK);
  __fds_lock();
  if (__ensurefds_unlocked(p[0]) == -1) {
    __fds_unlock();
    sys_close(p[0]);
    sys_close(p[1]);
    return -1;
  }
  struct Fd *f = __get_pib()->fds.p + p[0];
  f->handle = -1;
  f->flags = O_RDWR;
  if (flags & EFD_CLOEXEC)
    f->flags |= O_CLOEXEC;
  if (flags & EFD_NONBLOCK)
    f->flags |= O_NONBLOCK;
  f->evcount = initval;
  f->evflags = flags;
  f->evpeer = p[1];
  f->kind = kFdEvent;
  __fds_unlock();
  if (initval)
    sys_write(p[1], "", 1);
  return p[0];
}

// what's queued on the caller's end, once the counter is zero
static void eventfd_drain_bytes(int fd) {
  char buf[64];
  struct pollfd p = {fd, POLLIN, 0};
  while (poll(&p, 1, 0) == 1 && (p.revents & POLLIN))
    if (sys_read(fd, buf, sizeof(buf)) <= 0)
      break;
}

// a full socket means thousands of unread wakeups; emptying it and
// queueing one fresh byte keeps the next edge from being lost
static void eventfd_kick(int fd, struct Fd *f) {
  if (sys_write(f->evpeer, "", 1) == -1 && errno == EAGAIN) {
    eventfd_drain_bytes(fd);
    sys_write(f->evpeer, "", 1);
  }
}

static void eventfd_room(int, struct Fd *);

// a byte is in flight while the counter is nonzero, so reading one is
// the wait, and the kernel honors O_NONBLOCK and signals on it
static ssize_t eventfd_read_pipe(int fd, struct Fd *f, void *buf) {
  for (;;) {
    char c;
    ssize_t r = sys_read(fd, &c, 1);
    if (r == -1)
      return -1;
    if (!r)
      return eio();
    uint64_t v = __eventfd_take(f);
    if (!v)
      continue;
    if (__atomic_load_n(&f->evcount, __ATOMIC_RELAXED) < EFD_MAX)
      eventfd_room(fd, f);
    if (__atomic_load_n(&f->evcount, __ATOMIC_RELAXED)) {
      // semaphore mode with count left: keep a byte on the wire
      sys_write(f->evpeer, &c, 1);
    } else {
      eventfd_drain_bytes(fd);
      // a write that landed between the take and the drain
      if (__atomic_load_n(&f->evcount, __ATOMIC_RELAXED))
        sys_write(f->evpeer, &c, 1);
    }
    memcpy(buf, &v, sizeof(v));
    return sizeof(v);
  }
}

// linux reports an eventfd writable while its counter is below the
// maximum. the caller's end is writable as long as the hidden end has
// room, so a counter at the maximum fills that room with bytes nobody
// reads, and a read that brings the counter down empties it again
#define MSG_DONTWAIT_BSD 0x80

// xnu blocks a MSG_DONTWAIT send on a unix stream that doesn't fit
// whole, so only what the hidden end has room for is sent each time
#define SO_RCVBUF_BSD 0x1002
#define SO_NREAD_BSD  0x1020

static void eventfd_fill(int fd, struct Fd *f) {
  static const char junk[1024];
  if (f->evflags & __EFD_FULL)
    return;
  f->evflags |= __EFD_FULL;
  int e = errno;
  for (;;) {
    int rcvbuf = 0, nread = 0;
    uint32_t len = sizeof(rcvbuf);
    if (sys_getsockopt(f->evpeer, 0xffff, SO_RCVBUF_BSD, &rcvbuf, &len) == -1)
      break;
    len = sizeof(nread);
    if (sys_getsockopt(f->evpeer, 0xffff, SO_NREAD_BSD, &nread, &len) == -1)
      break;
    int space = rcvbuf - nread;
    if (space <= 0)
      break;
    size_t n = space < (int)sizeof(junk) ? space : sizeof(junk);
    if (sys_sendto(fd, junk, n, MSG_DONTWAIT_BSD, 0, 0) <= 0)
      break;
  }
  errno = e;
}

static void eventfd_room(int fd, struct Fd *f) {
  char buf[1024];
  if (!(f->evflags & __EFD_FULL))
    return;
  f->evflags &= ~__EFD_FULL;
  int e = errno;
  while (sys_read(f->evpeer, buf, sizeof(buf)) > 0) {
  }
  errno = e;
}

static ssize_t eventfd_write_pipe(int fd, struct Fd *f, uint64_t v) {
  bool was_zero;
  while (!__eventfd_add(f, v, &was_zero)) {
    // full: a reader has to make room first
    if (fcntl(fd, F_GETFL) & O_NONBLOCK)
      return eagain();
    usleep(1000);
  }
  eventfd_kick(fd, f);
  if (__atomic_load_n(&f->evcount, __ATOMIC_RELAXED) == EFD_MAX)
    eventfd_fill(fd, f);
  return sizeof(v);
}

ssize_t __eventfd_read(int fd, void *buf, size_t size) {
  struct Fd *f = __get_pib()->fds.p + fd;
  if ((f->evflags & __EFD_INOTIFY) && _weaken(__inotify_read))
    return _weaken(__inotify_read)(fd, f, buf, size);
  if ((f->evflags & __EFD_SIGNALFD) && _weaken(__signalfd_read))
    return _weaken(__signalfd_read)(fd, f, buf, size);
  if ((f->evflags & __EFD_MQUEUE) && _weaken(__mq_read_xnu))
    return _weaken(__mq_read_xnu)(fd, f, buf, size);
  if (f->evflags & __EFD_PIDFD)
    return einval();
  if (size < 8)
    return einval();
  if (IsWindows())
    return sys_read_eventfd_nt(f, buf);
  return eventfd_read_pipe(fd, f, buf);
}

// adds to the counter and wakes the waiters; what write() does, minus
// the checks, for the code that feeds a timerfd
int __eventfd_post(int fd, uint64_t v) {
  if (!__isfdkind(fd, kFdEvent))
    return ebadf();
  struct Fd *f = __get_pib()->fds.p + fd;
  if (IsWindows())
    return sys_write_eventfd_nt(f, v) == -1 ? -1 : 0;
  return eventfd_write_pipe(fd, f, v) == -1 ? -1 : 0;
}

// forgets whatever hasn't been read yet
int __eventfd_drain(int fd) {
  if (!__isfdkind(fd, kFdEvent))
    return ebadf();
  struct Fd *f = __get_pib()->fds.p + fd;
  while (__eventfd_take(f)) {
  }
  if (IsWindows()) {
    ResetEvent(f->handle);
    if (__atomic_load_n(&f->evcount, __ATOMIC_RELAXED))
      SetEvent(f->handle);
  } else {
    eventfd_drain_bytes(fd);
    if (__atomic_load_n(&f->evcount, __ATOMIC_RELAXED))
      sys_write(f->evpeer, "", 1);
  }
  return 0;
}

ssize_t __eventfd_write(int fd, const void *buf, size_t size) {
  uint64_t v;
  struct Fd *f = __get_pib()->fds.p + fd;
  if (f->evflags & __EFD_INOTIFY)
    return ebadf();
  if (f->evflags & (__EFD_SIGNALFD | __EFD_MQUEUE | __EFD_PIDFD))
    return einval();
  if (size != 8)
    return einval();
  memcpy(&v, buf, sizeof(v));
  if (v == 0xffffffffffffffffull)
    return einval();
  if (f->evflags & __EFD_TIMERFD)
    return einval();
  if (IsWindows())
    return sys_write_eventfd_nt(f, v);
  return eventfd_write_pipe(fd, f, v);
}

// called by dup() and friends off windows, where the table only mirrors
// the kernel: an eventfd's entry has to follow the new number, with a
// peer of its own so closing one copy leaves the other's wakeup alone.
// the counter is copied, not shared, and a timer stays with the entry
// it was made for. an eventfd that dup2() landed on is let go of first
int __eventfd_postdup(int oldfd, int newfd) {
  if (IsWindows() || __vforked || newfd < 0 || oldfd == newfd)
    return newfd;
  bool over = __isfdkind(newfd, kFdEvent);
  bool from = __isfdkind(oldfd, kFdEvent);
  if (!over && !from)
    return newfd;
  if (over) {
    struct Fd *g = __get_pib()->fds.p + newfd;
    if ((g->evflags & __EFD_TIMERFD) && _weaken(__timerfd_close))
      _weaken(__timerfd_close)(g);
    if ((g->evflags & __EFD_INOTIFY) && _weaken(__inotify_close))
      _weaken(__inotify_close)(g);
    if ((g->evflags & __EFD_MQUEUE) && _weaken(__mq_close_xnu))
      _weaken(__mq_close_xnu)(g);
    if (g->evpeer >= 0)
      sys_close(g->evpeer);
    __releasefd(newfd);
  }
  if (from) {
    __fds_lock();
    if (__ensurefds_unlocked(newfd) != -1) {
      struct Fd *f = __get_pib()->fds.p + oldfd;
      struct Fd *g = __get_pib()->fds.p + newfd;
      *g = *f;
      g->tftimer = 0;
      g->evpeer = -1;
      if (f->evpeer >= 0 && (g->evpeer = sys_dup(f->evpeer)) != -1)
        __sys_fcntl(g->evpeer, F_SETFD, FD_CLOEXEC);
      if ((g->evflags & __EFD_INOTIFY) && _weaken(__inotify_ref))
        _weaken(__inotify_ref)(g);
      if ((g->evflags & __EFD_MQUEUE) && _weaken(__mq_ref_xnu))
        _weaken(__mq_ref_xnu)(g);
    }
    __fds_unlock();
  }
  return newfd;
}

// the counter in the fd table on every host, for what rides on it
int __eventfd_emu(unsigned initval, int flags) {
  if (IsWindows())
    return sys_eventfd_nt(initval, flags);
  return sys_eventfd_pipe(initval, flags);
}

/**
 * Creates file descriptor for event notification.
 *
 * @param flags can have EFD_{CLOEXEC,NONBLOCK,SEMAPHORE}
 * @return file descriptor, or -1 w/ errno
 */
int eventfd(unsigned initval, int flags) {
  int rc;
  if (flags & ~(EFD_CLOEXEC | EFD_NONBLOCK | EFD_SEMAPHORE)) {
    rc = einval();
  } else if (IsLinux()) {
    rc = sys_eventfd2(initval, flags);
  } else if (IsWindows()) {
    rc = sys_eventfd_nt(initval, flags);
  } else {
    rc = sys_eventfd_pipe(initval, flags);
  }
  STRACE("eventfd(%u, %#x) → %d% m", initval, flags, rc);
  return rc;
}

int eventfd_read(int fd, uint64_t *value) {
  return read(fd, value, sizeof(*value)) == sizeof(*value) ? 0 : -1;
}

int eventfd_write(int fd, uint64_t value) {
  return write(fd, &value, sizeof(value)) == sizeof(value) ? 0 : -1;
}
