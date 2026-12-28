#include "libc/atomic.h"
#include "libc/calls/calls.h"
#include "libc/calls/cp.internal.h"
#include "libc/calls/internal.h"
#include "libc/calls/pipesz.internal.h"
#include "libc/calls/pty.internal.h"
#include "libc/calls/sig.internal.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/struct/sigset.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/struct/timespec.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/cosmotime.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/dll.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/weaken.h"
#include "libc/limits.h"
#include "libc/macros.h"
#include "libc/mem/mem.h"
#include "libc/nt/enum/accessmask.h"
#include "libc/nt/enum/afd.h"
#include "libc/nt/enum/fileinformationclass.h"
#include "libc/nt/enum/filesharemode.h"
#include "libc/nt/enum/filetype.h"
#include "libc/nt/enum/ioctl.h"
#include "libc/nt/enum/sio.h"
#include "libc/nt/enum/status.h"
#include "libc/nt/enum/wait.h"
#include "libc/nt/errors.h"
#include "libc/nt/synchronization.h"
#include "libc/nt/events.h"
#include "libc/nt/files.h"
#include "libc/nt/iocp.h"
#include "libc/nt/ipc.h"
#include "libc/nt/nt/file.h"
#include "libc/nt/process.h"
#include "libc/nt/runtime.h"
#include "libc/nt/struct/afd.h"
#include "libc/nt/struct/filepipelocalinformation.h"
#include "libc/nt/struct/iostatusblock.h"
#include "libc/nt/struct/objectattributes.h"
#include "libc/nt/struct/overlapped.h"
#include "libc/nt/struct/overlappedentry.h"
#include "libc/nt/struct/pollfd.h"
#include "libc/nt/struct/unicodestring.h"
#include "libc/nt/thread.h"
#include "libc/nt/winsock.h"
#include "libc/sock/epoll.h"
#include "libc/sock/internal.h"
#include "libc/sock/struct/pollfd.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/epoll.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/consts/fio.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/poll.h"
#include "libc/sysv/consts/s.h"
#include "libc/sysv/consts/sicode.h"
#include "libc/sysv/consts/sig.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/thread/posixthread.internal.h"
#include "libc/thread/thread.h"

/**
 * @fileoverview epoll, three ways.
 *
 * Linux gets the system calls. XNU and the BSDs get a kqueue, which is
 * what the epoll fd is there: EPOLLET is EV_CLEAR, EPOLLONESHOT is
 * EV_DISPATCH, and the kernel tracks edges itself. The one visible
 * difference is that kqueue keeps a read filter and a write filter per
 * fd, so a socket that's ready both ways may come back as two events
 * rather than one, and an EPOLLONESHOT registration may fire once per
 * direction. Windows keeps the interest list in userspace and waits
 * on an i/o completion port fed by the AFD driver for sockets and by
 * zero byte reads for pipes: an edge-triggered registration is armed
 * per direction, reported once, and armed again when the read or
 * write paths see EAGAIN, data, or a short write, or when epoll_ctl()
 * modifies it. A stream socket's input edge is what linux calls one,
 * data that arrived since the last report: the report notes how much
 * was there, a read takes what it consumed off that, and a completion
 * that finds no more than the remainder is old news, watched for
 * growth on the slow tick instead.
 */

////////////////////////////////////////////////////////////////////////////////
// xnu and bsd

// <sync with the host headers>
#define EV_ADD     0x0001
#define EV_DELETE  0x0002
#define EV_ENABLE  0x0004
#define EV_ONESHOT 0x0010
#define EV_CLEAR   0x0020
#define EV_RECEIPT 0x0040
#define EV_DISABLE  0x0008
#define EV_DISPATCH 0x0080
#define EV_ERROR   0x4000
#define EV_EOF     0x8000
#define EV_OOBAND  0x2000  // xnu
#define NOTE_OOB   0x0002  // xnu
#define NOTE_LOWAT 0x0001
// </sync with the host headers>

struct KeventXnu {  // also openbsd
  uint64_t ident;
  int16_t filter;
  uint16_t flags;
  uint32_t fflags;
  int64_t data;
  uint64_t udata;
};

struct KeventFreebsd {
  uint64_t ident;
  int16_t filter;
  uint16_t flags;
  uint32_t fflags;
  int64_t data;
  uint64_t udata;
  uint64_t ext[4];
};

struct KeventNetbsd {
  uint64_t ident;
  uint32_t filter;
  uint32_t flags;
  uint32_t fflags;
  int64_t data;
  uint64_t udata;
};

#define KEVENT_MAX_SIZE sizeof(struct KeventFreebsd)

static size_t KeventSize(void) {
  if (IsFreebsd())
    return sizeof(struct KeventFreebsd);
  if (IsNetbsd())
    return sizeof(struct KeventNetbsd);
  return sizeof(struct KeventXnu);
}

static int KqRead(void) {
  return IsNetbsd() ? 0 : -1;
}

static int KqWrite(void) {
  return IsNetbsd() ? 1 : -2;
}

dontinline static void KeventSet(void *buf, int i, uint64_t ident, int filter,
                      uint32_t flags, uint32_t fflags, uint64_t udata) {
  if (IsFreebsd()) {
    struct KeventFreebsd *k = (struct KeventFreebsd *)buf + i;
    bzero(k, sizeof(*k));
    k->ident = ident;
    k->filter = filter;
    k->flags = flags;
    k->fflags = fflags;
    k->udata = udata;
  } else if (IsNetbsd()) {
    struct KeventNetbsd *k = (struct KeventNetbsd *)buf + i;
    bzero(k, sizeof(*k));
    k->ident = ident;
    k->filter = filter;
    k->flags = flags;
    k->fflags = fflags;
    k->udata = udata;
  } else {
    struct KeventXnu *k = (struct KeventXnu *)buf + i;
    bzero(k, sizeof(*k));
    k->ident = ident;
    k->filter = filter;
    k->flags = flags;
    k->fflags = fflags;
    k->udata = udata;
  }
}

static void KeventOr(void *buf, int i, uint32_t flags) {
  if (IsFreebsd()) {
    ((struct KeventFreebsd *)buf)[i].flags |= flags;
  } else if (IsNetbsd()) {
    ((struct KeventNetbsd *)buf)[i].flags |= flags;
  } else {
    ((struct KeventXnu *)buf)[i].flags |= flags;
  }
}

// asks a read or write filter for a low water mark of n bytes
static void KeventLowat(void *buf, int i, int64_t n) {
  if (IsFreebsd()) {
    struct KeventFreebsd *k = (struct KeventFreebsd *)buf + i;
    k->fflags |= NOTE_LOWAT;
    k->data = n;
  } else if (IsNetbsd()) {
    struct KeventNetbsd *k = (struct KeventNetbsd *)buf + i;
    k->fflags |= NOTE_LOWAT;
    k->data = n;
  } else {
    struct KeventXnu *k = (struct KeventXnu *)buf + i;
    k->fflags |= NOTE_LOWAT;
    k->data = n;
  }
}

dontinline static void KeventGet(const void *buf, int i, uint64_t *ident,
                      int *filter, uint32_t *flags, uint32_t *fflags,
                      int64_t *data, uint64_t *udata) {
  if (IsFreebsd()) {
    const struct KeventFreebsd *k = (const struct KeventFreebsd *)buf + i;
    *ident = k->ident;
    *filter = k->filter;
    *flags = k->flags;
    *fflags = k->fflags;
    *data = k->data;
    *udata = k->udata;
  } else if (IsNetbsd()) {
    const struct KeventNetbsd *k = (const struct KeventNetbsd *)buf + i;
    *ident = k->ident;
    *filter = (int32_t)k->filter;
    *flags = k->flags;
    *fflags = k->fflags;
    *data = k->data;
    *udata = k->udata;
  } else {
    const struct KeventXnu *k = (const struct KeventXnu *)buf + i;
    *ident = k->ident;
    *filter = k->filter;
    *flags = k->flags;
    *fflags = k->fflags;
    *data = k->data;
    *udata = k->udata;
  }
}

static int sys_epoll_create_kq(int flags) {
  int fd = sys_kqueue();
  if (fd != -1 && (flags & EPOLL_CLOEXEC))
    __sys_fcntl(fd, F_SETFD, FD_CLOEXEC);
  return fd;
}

// kqueue takes an add of a filter that's there as an update, where
// linux's ADD of an fd already in the set is EEXIST, and its MOD or DEL
// of one that isn't is ENOENT: so each kqueue's members are kept here.
// an fd's bit goes when it's closed or dup'd over. a child gets the
// list from fork() but not the kqueues, so an entry made by another
// process is dropped
struct KqStashed {
  uint64_t ident;
  struct epoll_event ev;
};

struct KqSet {
  struct KqSet *next;
  int kq;
  int pid;
  int nbits;
  uint64_t *bits;
  uint32_t *events;  // what each member was added with, nbits * 64
  uint64_t *udata;   // and the data to hand back, for the members below
  uint64_t *pkt;     // xnu: members that are socketpair(SOCK_SEQPACKET) ends
  uint64_t *said;    // and whose hangup an edge triggered wait has reported
  int nstash;
  struct KqStashed *stash;  // edge triggered events a wait had no room for
};

static struct KqSet *g_kqsets;
static pthread_mutex_t g_kqlock = PTHREAD_MUTEX_INITIALIZER;

// fork() takes g_kqlock while the other threads still run, so the
// child's copy isn't held by a thread it doesn't have (the posix_spawn
// child closes fds before it execs, and close() comes here). it nests
// above the allocator's locks, so fork takes it before those
void __epoll_kq_fork_prepare(void) {
  pthread_mutex_lock(&g_kqlock);
}

void __epoll_kq_fork_parent(void) {
  pthread_mutex_unlock(&g_kqlock);
}

void __epoll_kq_fork_child(void) {
  pthread_mutex_wipe_np(&g_kqlock);
}

// under g_kqlock
static struct KqSet *KqSetOf(int kq, bool make) {
  int pid = getpid();
  struct KqSet **pp = &g_kqsets, *s;
  while ((s = *pp)) {
    if (s->pid != pid) {
      *pp = s->next;
      free(s->bits);
      free(s->events);
      free(s->udata);
      free(s->pkt);
      free(s->said);
      free(s->stash);
      free(s);
      continue;
    }
    if (s->kq == kq)
      return s;
    pp = &s->next;
  }
  if (!make || !(s = calloc(1, sizeof(*s))))
    return 0;
  s->kq = kq;
  s->pid = pid;
  s->next = g_kqsets;
  g_kqsets = s;
  return s;
}

// under g_kqlock
static void KqUnstashFd(struct KqSet *s, int fd) {
  int j = 0;
  for (int i = 0; i < s->nstash; ++i)
    if (s->stash[i].ident != fd)
      s->stash[j++] = s->stash[i];
  s->nstash = j;
}

static bool KqHas(const struct KqSet *s, int fd) {
  return s && fd / 64 < s->nbits && (s->bits[fd / 64] >> (fd % 64)) & 1;
}

static void KqMark(struct KqSet *s, int fd, bool on) {
  if (fd / 64 >= s->nbits) {
    if (!on)
      return;
    int n = fd / 64 + 1;
    uint64_t *b = realloc(s->bits, n * sizeof(*b));
    if (!b)
      return;
    s->bits = b;
    uint32_t *e = realloc(s->events, n * 64 * sizeof(*e));
    if (!e)
      return;
    s->events = e;
    uint64_t *u = realloc(s->udata, n * 64 * sizeof(*u));
    if (!u)
      return;
    s->udata = u;
    uint64_t *p = realloc(s->pkt, n * sizeof(*p));
    if (!p)
      return;
    s->pkt = p;
    uint64_t *q = realloc(s->said, n * sizeof(*q));
    if (!q)
      return;
    s->said = q;
    bzero(b + s->nbits, (n - s->nbits) * sizeof(*b));
    bzero(p + s->nbits, (n - s->nbits) * sizeof(*p));
    bzero(q + s->nbits, (n - s->nbits) * sizeof(*q));
    s->nbits = n;
  }
  if (on) {
    s->bits[fd / 64] |= 1ull << (fd % 64);
  } else {
    s->bits[fd / 64] &= ~(1ull << (fd % 64));
  }
  s->pkt[fd / 64] &= ~(1ull << (fd % 64));
  s->said[fd / 64] &= ~(1ull << (fd % 64));
}

// xnu wakes nobody when the peer of a socketpair(SOCK_SEQPACKET) end goes
// away, and a kqueue filter on the end says nothing either, so a wait on
// a set with such a member goes in slices that look for it, as poll()
// does. with `out` the hangups found are added to the k events it holds,
// and an edge triggered member's is remembered as told; without, they're
// only counted
static int KqPktGone(int kq, struct epoll_event *out, int k, int maxevents) {
  int found = 0;
  pthread_mutex_lock(&g_kqlock);
  struct KqSet *s = KqSetOf(kq, false);
  for (int w = 0; s && w < s->nbits; ++w) {
    for (uint64_t bits = s->pkt[w] & ~s->said[w]; bits; bits &= bits - 1) {
      int fd = w * 64 + __builtin_ctzll(bits);
      uint32_t want = s->events[fd];
      // asked with POLLIN whatever the member wants, since a hangup is
      // reported to one that wants nothing
      struct pollfd p = {fd, POLLIN | (want & EPOLLRDHUP ? POLLRDHUP : 0)};
      if (!_weaken(__xnu_unix_poll)(&p, 1, true))
        continue;
      uint32_t ev = (p.revents & POLLHUP ? EPOLLHUP : 0) |
                    (p.revents & POLLIN ? want & EPOLLIN : 0) |
                    (p.revents & POLLRDHUP ? EPOLLRDHUP : 0);
      // a peer that's gone has stopped writing too
      if (ev & EPOLLHUP)
        ev |= want & EPOLLRDHUP;
      if (!ev)
        continue;
      ++found;
      if (!out)
        continue;
      int j;
      for (j = 0; j < k; ++j)
        if (out[j].data.u64 == s->udata[fd])
          break;
      if (j < k) {
        out[j].events |= ev;
      } else if (k < maxevents) {
        out[k].events = ev;
        out[k].data.u64 = s->udata[fd];
        ++k;
      } else {
        continue;
      }
      if (want & (EPOLLET | EPOLLONESHOT))
        s->said[w] |= 1ull << (fd % 64);
    }
  }
  pthread_mutex_unlock(&g_kqlock);
  return out ? k : found;
}

static bool KqPkt(int kq) {
  bool r = false;
  pthread_mutex_lock(&g_kqlock);
  struct KqSet *s = KqSetOf(kq, false);
  for (int w = 0; s && w < s->nbits && !r; ++w)
    r = !!s->pkt[w];
  pthread_mutex_unlock(&g_kqlock);
  return r;
}

/**
 * Forgets fd on xnu and the bsds: as a member of every kqueue, and as a
 * kqueue of its own. Called when it's closed or dup'd over.
 */
void __epoll_forget_kq(int fd) {
  pthread_mutex_lock(&g_kqlock);
  struct KqSet **pp = &g_kqsets, *s;
  while ((s = *pp)) {
    if (s->kq == fd) {
      *pp = s->next;
      free(s->bits);
      free(s->events);
      free(s->udata);
      free(s->pkt);
      free(s->said);
      free(s->stash);
      free(s);
      continue;
    }
    KqMark(s, fd, false);
    KqUnstashFd(s, fd);
    pp = &s->next;
  }
  pthread_mutex_unlock(&g_kqlock);
}

// a wanted filter is deleted and added back rather than re-added in
// place: xnu keeps the EV_CLEAR and EV_DISPATCH bits a knote was
// created with, so that's the only way a MOD can change them. each
// change carries a receipt, so a delete of a filter that was never
// added is told apart from a real failure. EPOLLPRI on xnu asks the
// read filter about out of band data too
static int sys_epoll_ctl_kq_locked(struct KqSet *s, int kq, int op, int fd,
                                   struct epoll_event *ev) {
  uint32_t events = op == EPOLL_CTL_DEL ? 0 : ev->events;
  uint64_t data = op == EPOLL_CTL_DEL ? 0 : ev->data.u64;
  uint32_t add = EV_ADD | EV_ENABLE | EV_RECEIPT;
  uint32_t rdflags = 0, rdfflags = 0;
  if (events & EPOLLET)
    add |= EV_CLEAR;
  if (events & EPOLLONESHOT)
    add |= EV_DISPATCH;
  if (IsXnu() && (events & EPOLLPRI)) {
    rdflags = EV_OOBAND;
    rdfflags = NOTE_OOB;
  }
  bool want[2] = {!!(events & (EPOLLIN | EPOLLPRI | EPOLLRDHUP)),
                  !!(events & EPOLLOUT)};
  int filter[2] = {KqRead(), KqWrite()};
  // linux reports a hangup and an error to a member added with no events
  // of interest. it gets a read filter with a low water mark nothing
  // reaches, which still fires at end of file, on a pipe's write end as
  // well. xnu caps the mark at a pipe's size, so a full one fires too,
  // once: the filter is edge triggered
  bool eofonly = op != EPOLL_CTL_DEL && !want[0] && !want[1];
  if (eofonly)
    want[0] = true;
  char changes[4 * KEVENT_MAX_SIZE];
  char receipts[4 * KEVENT_MAX_SIZE];
  bool isdel[4];
  int n = 0;
  for (int i = 0; i < 2; ++i) {
    isdel[n] = true;
    KeventSet(changes, n++, fd, filter[i], EV_DELETE | EV_RECEIPT, 0, 0);
    if (want[i]) {
      isdel[n] = false;
      KeventSet(changes, n, fd, filter[i], add | (i ? 0 : rdflags),
                i ? 0 : rdfflags, data);
      if (eofonly) {
        KeventLowat(changes, n, INT_MAX);
        KeventOr(changes, n, EV_CLEAR);
      }
      ++n;
    }
  }
  if (sys_kevent(kq, changes, n, receipts, n, 0) == -1)
    return -1;
  int missing = 0;
  for (int i = 0; i < n; ++i) {
    int f;
    uint32_t flags, fflags;
    int64_t err;
    uint64_t ident, udata;
    KeventGet(receipts, i, &ident, &f, &flags, &fflags, &err, &udata);
    if (!(flags & EV_ERROR) || !err)
      continue;
    if (isdel[i] && err == ENOENT) {
      ++missing;
      continue;
    }
    // xnu refuses a kqueue in a loop of them with EINVAL
    if (err == EINVAL && fd != kq && KqSetOf(fd, false))
      err = ELOOP;
    errno = err;
    return -1;
  }
  // an fd that was added with no events of interest has no filter here
  // while linux keeps it in the set, so the member list has the say and
  // only a kqueue without one answers from the receipts
  if (op == EPOLL_CTL_DEL && missing == 2 && !s) {
    STRACE("kqueue %d has no filter for fd %d", kq, fd);
    return enoent();
  }
  if (s) {
    KqUnstashFd(s, fd);
    KqMark(s, fd, op != EPOLL_CTL_DEL);
    if (KqHas(s, fd)) {
      s->events[fd] = events;
      s->udata[fd] = data;
      if (IsXnu() && _weaken(__xnu_seqpacket) && _weaken(__xnu_unix_poll) &&
          _weaken(__xnu_seqpacket)(fd))
        s->pkt[fd / 64] |= 1ull << (fd % 64);
    }
  }
  return 0;
}

static int sys_epoll_ctl_kq(int kq, int op, int fd, struct epoll_event *ev) {
  int rc;
  pthread_mutex_lock(&g_kqlock);
  struct KqSet *s = KqSetOf(kq, op == EPOLL_CTL_ADD);
  bool has = KqHas(s, fd);
  if (op == EPOLL_CTL_ADD ? has : !has) {
    STRACE("kqueue %d member list %s fd %d (set %p)", kq,
           has ? "already has" : "hasn't", fd, s);
    rc = op == EPOLL_CTL_ADD ? eexist() : enoent();
  } else {
    rc = sys_epoll_ctl_kq_locked(s, kq, op, fd, ev);
  }
  pthread_mutex_unlock(&g_kqlock);
  return rc;
}

// what fd was added to kq with, or -1u
static uint32_t KqInterest(int kq, int fd) {
  uint32_t ev = -1u;
  pthread_mutex_lock(&g_kqlock);
  struct KqSet *s = KqSetOf(kq, false);
  if (KqHas(s, fd) && s->events)
    ev = s->events[fd];
  pthread_mutex_unlock(&g_kqlock);
  return ev;
}

// hands out what an earlier wait stashed, see KqStash()
static int KqUnstash(int kq, struct epoll_event *out, int maxevents) {
  int k = 0;
  pthread_mutex_lock(&g_kqlock);
  struct KqSet *s = KqSetOf(kq, false);
  if (s && s->nstash) {
    k = MIN(maxevents, s->nstash);
    for (int i = 0; i < k; ++i)
      out[i] = s->stash[i].ev;
    memmove(s->stash, s->stash + k, (s->nstash - k) * sizeof(*s->stash));
    s->nstash -= k;
  }
  pthread_mutex_unlock(&g_kqlock);
  return k;
}

// keeps an event of an edge triggered or oneshot filter that didn't fit
// in the caller's array, which a level triggered one would just report
// again, for the next wait
static void KqStash(int kq, uint64_t ident, uint32_t events, uint64_t udata) {
  pthread_mutex_lock(&g_kqlock);
  struct KqSet *s = KqSetOf(kq, false);
  if (s) {
    int i;
    for (i = 0; i < s->nstash; ++i)
      if (s->stash[i].ident == ident && s->stash[i].ev.data.u64 == udata)
        break;
    if (i < s->nstash) {
      s->stash[i].ev.events |= events;
    } else {
      struct KqStashed *p =
          realloc(s->stash, (s->nstash + 1) * sizeof(*s->stash));
      if (p) {
        s->stash = p;
        p[s->nstash].ident = ident;
        p[s->nstash].ev.events = events;
        p[s->nstash].ev.data.u64 = udata;
        ++s->nstash;
      }
    }
  }
  pthread_mutex_unlock(&g_kqlock);
}

// one kevent() call. a member only watched for its end of file can see
// a wakeup with nothing to report, which leaves *got at zero
static int sys_epoll_wait_kq_once(int kq, struct epoll_event *out,
                                  int maxevents, void *buf, int n,
                                  const struct timespec *tsp,
                                  const sigset_t *sigmask, int *got) {
  if ((*got = KqUnstash(kq, out, maxevents)))
    return *got;
  sigset_t oldmask, hostmask;
  if (sigmask) {
    hostmask = __linux2mask(*sigmask);
    sys_sigprocmask(SIG_SETMASK, &hostmask, &oldmask);
  }
  int rc = sys_kevent(kq, 0, 0, buf, n, tsp);
  if (sigmask) {
    int e = errno;
    sys_sigprocmask(SIG_SETMASK, &oldmask, 0);
    errno = e;
  }
  // kqueue keeps a read and a write filter per fd, so one fd that's
  // ready both ways comes back twice; the two are handed out as one
  // event, the way epoll reports them. entry k is written after kevent
  // i has been read, and k <= i, so the translation stays in place
  uint64_t few[128];
  uint64_t *ids = rc <= 128 ? few : rc > 0 ? malloc(rc * sizeof(*ids)) : 0;
  char offs[32 * KEVENT_MAX_SIZE];
  char *off = offs;
  int noff = 0;
  int k = 0;
  for (int i = 0; i < rc; ++i) {
    int filter;
    uint32_t flags, fflags, events;
    int64_t data;
    uint64_t ident, udata;
    KeventGet(buf, i, &ident, &filter, &flags, &fflags, &data, &udata);
    if (flags & EV_ERROR) {
      events = EPOLLERR;
    } else if (filter == KqWrite()) {
      events = EPOLLOUT;
      // a pipe with no readers left is an error on linux, not a hangup
      struct stat st;
      if ((flags & EV_EOF) && !fstat(ident, &st) && S_ISFIFO(st.st_mode))
        events |= EPOLLERR;
      else if (flags & EV_EOF)
        events |= EPOLLHUP | (fflags ? EPOLLERR : 0);
    } else {
      bool oob = IsXnu() && (fflags & NOTE_OOB);
      events = oob ? EPOLLPRI : 0;
      if (!oob || data > 0 || (flags & EV_EOF))
        events |= EPOLLIN;
      if (flags & EV_EOF) {
        // a socket's peer that stopped writing is a read hangup, but a
        // pipe with no writers left is a hangup, as on linux, and a write
        // end (seen by a member with no events of interest) with no
        // readers an error. a pty master whose slaves are gone is a plain
        // hangup there
        struct stat st;
        if (__pty_ismaster((int)ident)) {
          events = EPOLLHUP | (data > 0 ? EPOLLIN : 0);
        } else if (!fstat(ident, &st) && S_ISFIFO(st.st_mode)) {
          if ((__sys_fcntl(ident, F_GETFL) & 3) == 1)
            events = EPOLLERR;
          else
            events = EPOLLHUP | (data > 0 ? EPOLLIN : 0);
        } else {
          events |= EPOLLRDHUP | (fflags ? EPOLLERR : 0);
        }
      }
    }
    if ((events & EPOLLIN) && _weaken(__pidfd_reaped_xnu) &&
        _weaken(__pidfd_reaped_xnu)((int)ident))
      events |= EPOLLHUP;
    // EPOLLONESHOT is EV_DISPATCH on each filter, so the direction that
    // didn't fire is disabled too, until epoll_ctl() arms the fd again
    if ((flags & EV_DISPATCH) && !(flags & EV_ERROR) && noff < 32)
      KeventSet(off, noff++, ident, filter == KqWrite() ? KqRead() : KqWrite(),
                EV_DISABLE | EV_RECEIPT, 0, 0);
    // linux hands out what was asked for, and a hangup or an error. an
    // event that leaves nothing of an fd's interest stays as it is,
    // unless the fd asked for nothing: its filter is edge triggered
    uint32_t want = KqInterest(kq, ident);
    if (want != -1u) {
      uint32_t mask = events & (want | EPOLLHUP | EPOLLERR);
      if (mask || !(want & (EPOLLIN | EPOLLOUT | EPOLLPRI | EPOLLRDHUP)))
        events = mask;
      if (!events)
        continue;
    }
    int j = 0;
    if (ids)
      for (j = 0; j < k; ++j)
        if (ids[j] == ident && out[j].data.u64 == udata)
          break;
    if (ids && j < k) {
      out[j].events |= events;
    } else if (k == maxevents) {
      if (flags & (EV_CLEAR | EV_DISPATCH))
        KqStash(kq, ident, events, udata);
    } else {
      if (ids)
        ids[k] = ident;
      out[k].events = events;
      out[k].data.u64 = udata;
      ++k;
    }
  }
  if (noff) {
    char receipts[32 * KEVENT_MAX_SIZE];
    int e = errno;
    sys_kevent(kq, off, noff, receipts, noff, 0);
    errno = e;
  }
  if (ids != few)
    free(ids);
  *got = k;
  return rc;
}

// a large array of the caller's doubles as the kevent array: a kevent
// is bigger than an epoll_event, so translating entry i in place never
// touches an entry that hasn't been read yet. it holds fewer kevents
// than it has entries, so a small one gets a buffer here, of twice as
// many kevents, as an fd ready both ways takes two
#define KQ_WAIT_STACK 128

static int sys_epoll_wait_kq(int kq, struct epoll_event *out, int maxevents,
                             int timeout, const sigset_t *sigmask) {
  size_t ksz = KeventSize();
  int n = (size_t)maxevents * sizeof(*out) / ksz;
  char small[KQ_WAIT_STACK * KEVENT_MAX_SIZE];
  void *buf = out;
  if (n < KQ_WAIT_STACK) {
    n = MIN(2 * (int64_t)maxevents, KQ_WAIT_STACK);
    buf = small;
  }
  struct timespec ts, *tsp = 0, deadline;
  if (timeout >= 0) {
    ts = timespec_frommillis(timeout);
    tsp = &ts;
    deadline = timespec_add(timespec_mono(), ts);
  }
  int rc = 0, k;
  if (IsXnu() && KqPkt(kq)) {
    for (;;) {
      struct timespec slice = {0};
      if (!KqPktGone(kq, 0, 0, 0)) {
        slice = timespec_frommillis(50);
        if (tsp &&
            timespec_cmp(timespec_subz(deadline, timespec_mono()), slice) < 0)
          slice = timespec_subz(deadline, timespec_mono());
      }
      rc = sys_epoll_wait_kq_once(kq, out, maxevents, buf, n, &slice, sigmask,
                                  &k);
      if (rc < 0)
        return rc;
      if ((k = KqPktGone(kq, out, k, maxevents)))
        return k;
      if (tsp && timespec_cmp(timespec_mono(), deadline) >= 0)
        return 0;
    }
  }
  do {
    if (tsp && rc > 0)
      ts = timespec_subz(deadline, timespec_mono());
    rc = sys_epoll_wait_kq_once(kq, out, maxevents, buf, n, tsp, sigmask, &k);
  } while (rc > 0 && !k && (!tsp || ts.tv_sec || ts.tv_nsec));
  return rc > 0 ? k : rc;
}

////////////////////////////////////////////////////////////////////////////////
// windows
//
// The interest list lives in userspace and readiness arrives through an
// i/o completion port. A socket gets an AFD poll request, which the
// driver completes once the socket is in a state the request asked
// about. A pipe that cosmo made gets a zero byte overlapped read of its
// own, which completes when a byte or a hangup arrives; the read signals
// an event of the entry's, and a wait completion packet ties that event
// to the port, so the pipe itself is never bound to a port and can sit
// in any number of sets. An eventfd is looked at on every pass, and its
// writes post a wakeup. Whatever's left goes through poll() on every
// pass. For a console that's what swallows the records that aren't
// keystrokes, and a wait packet on the console input handle wakes the
// port when more arrive. Inherited pipes, disk files and other epoll
// fds have nothing to wait on, so they make the port wait in 10ms
// slices. A signal for a parked waiter is posted to the port by
// __sig_wake().
//
// Edge triggering is per direction: a registration is armed for input
// and output, a report disarms what it reported, and the read and write
// paths arm a direction again when they see EAGAIN, data, or a short
// write. A socket's AFD request only asks about armed directions. Data
// arriving on a socket that wasn't drained is an edge on Linux, and
// the request that a read puts back in flight is how it's seen here,
// at the price of a report for what was already there.
//
// Requests are put back in flight lazily: an entry that needs one goes
// on the set's update list, which is flushed right before a waiter
// parks, or at once when another thread is parked already. A level
// triggered request that goes out after the caller has read what was
// reported then only completes for what's really there, so what it
// brings back within the same epoll_wait() is handed out as is.

__msabi extern typeof(__sys_ioctlsocket_nt) *const __imp_ioctlsocket;

#define EPOLL_ARM_IN  1u
#define EPOLL_ARM_OUT 2u
#define EPOLL_ARM_HUP 4u

#define EPOLL_KEY_WAKE    1  // set changed, or a signal wants the waiter
#define EPOLL_KEY_AFD     2  // overlapped is the entry
#define EPOLL_KEY_PIPE    3  // overlapped is the entry
#define EPOLL_KEY_CONSOLE 4  // console input arrived
#define EPOLL_KEY_ROOM    5  // a pipe here was read, see pipesz-nt.c

#define EPOLL_GROUP_SIZE 32
#define EPOLL_POLL_MS    10
#define EPOLL_COARSE_MS  32

#define EPOLL_IN_BITS \
  (EPOLLIN | EPOLLRDNORM | EPOLLPRI | EPOLLRDBAND | EPOLLRDHUP)
#define EPOLL_OUT_BITS (EPOLLOUT | EPOLLWRNORM | EPOLLWRBAND)

// <sync libc/sysv/consts.sh>
#define POLLERR_    0x0001
#define POLLHUP_    0x0002
#define POLLRDNORM_ 0x0100
#define POLLRDBAND_ 0x0200
#define POLLWRNORM_ 0x0010
// </sync libc/sysv/consts.sh>

#define kNtObjInherit             0x00000002u
#define kNtFileOpen               1
#define kNtFileSynchronousIo      0x00000030u
#define kNtStatusEndOfFile        0xC0000011u
#define kNtStatusBufferOverflow   0x80000005u
#define kNtStatusPipeDisconnected 0xC00000B0u
#define kNtStatusPipeClosing      0xC00000B1u
#define kNtStatusPipeBroken       0xC000014Bu

enum EpollKind {
  kEpollSock,
  kEpollPipe,
  kEpollEvent,
  kEpollPoll,
};

struct EpollGroup {
  struct EpollGroup *next;
  int64_t afd;
  int n;
};

struct EpollEntry {
  struct Dll elem;            // the set's socks, misc, or dead list
  struct Dll ready;           // the set's ready list, while got is set
  struct Dll upd;             // the set's update list, while queued is set
  struct Dll share;           // g_epoll_twice, while shared is set
  struct EpollEntry *fdnext;  // same fd, another set
  struct EpollSet *set;
  struct EpollSet *inner;     // the set behind fd, when fd is an epoll fd
  struct EpollGroup *group;
  int fd;
  int kind;
  bool pending;    // an afd poll or zero byte read is in flight
  bool cancelled;  // and it's been told to stop
  bool dead;       // out of the set; freed once nothing's in flight
  bool queued;     // waiting for the update list to be flushed
  bool console;    // poll entry for a console
  bool stream;     // a stream socket, whose input edges are counted
  bool watch;      // waiting for the socket's input to grow past level
  atomic_bool shared;  // another registration may poll the same socket
  bool suspect;    // the request went out behind another of its thread's
  bool rehomed;    // and was already cancelled once to change threads
  atomic_int tid;  // the thread that issued the request in flight
  uint64_t sock;   // names the socket across its fds, see EpollSock
  uint32_t level;  // bytes in the socket's input not yet an edge
  int64_t handle;
  int64_t evt;   // pipe: signaled by the zero byte read
  int64_t pkt;   // pipe: posts to the port when evt is
  int64_t base;  // socket: what the afd driver knows it as
  uint32_t events;
  uint32_t armed;
  uint32_t polled;  // afd mask of the request in flight
  uint32_t got;     // events waiting to be handed out
  uint32_t epoch;   // bumped by epoll_ctl(), so an older completion is
  uint32_t issued;  // checked against the fd rather than trusted
  uint32_t pass;    // the epoll_wait() that flushed the request
  uint64_t data;
  struct NtIoStatusBlock iosb;
  struct NtAfdPollInfo info;
  struct NtOverlapped ov;
};

struct EpollSet {
  struct EpollSet *next;
  int refs;     // fd table names plus waiters, under g_epoll_lock
  int names;    // the fd table names alone
  bool closed;  // no fd names it anymore
  int pid;
  int64_t port;
  struct EpollGroup *groups;
  struct Dll *socks;
  struct Dll *misc;
  struct Dll *dead;
  struct Dll *ready;
  struct Dll *updates;
  int npoll;   // misc entries that go through poll()
  int nslice;  // of those, the ones with nothing to wait on
  int nwatch;  // stream sockets watched for input growth
  int nsuspect;  // requests in flight that may never be answered
  bool outwait;  // a pipe's write end was full on the last pass
  bool outaway;  // and one of those has its read end in another process
  int64_t roomev;   // a room slot, which reads of pipes here set
  int64_t roompkt;  // posts to the port when roomev is set
  bool roomarmed;   // roompkt is associated
  uint32_t pass;     // counts the epoll_wait() calls
  int64_t cin;       // console input handle, once a console is added
  int64_t conpkt;    // posts to the port when cin is signaled
  bool conarmed;     // conpkt is associated
  atomic_int waiters;  // threads parked on the port, or about to be
  int nested;          // sets this one is registered with, see EpollUpdate
  pthread_mutex_t lock;
};

static struct EpollSet *g_epoll_sets;
static atomic_int g_epoll_count;
static struct Dll *g_epoll_twice;
static pthread_mutex_t g_epoll_twice_lock = PTHREAD_MUTEX_INITIALIZER;
static struct EpollEntry **g_epoll_byfd;
static int g_epoll_byfd_n;
static char g_epoll_dummy;
static pthread_mutex_t g_epoll_lock = PTHREAD_MUTEX_INITIALIZER;

// same for g_epoll_lock, which dup-nt.c takes under the fd table's
// lock, so fork takes it after that one
void __epoll_nt_fork_prepare(void) {
  pthread_mutex_lock(&g_epoll_lock);
}

void __epoll_nt_fork_parent(void) {
  pthread_mutex_unlock(&g_epoll_lock);
}

void __epoll_nt_fork_child(void) {
  pthread_mutex_wipe_np(&g_epoll_lock);
  pthread_mutex_wipe_np(&g_epoll_twice_lock);
}

static uint32_t EpollDirs(const struct EpollEntry *e) {
  if (!(e->events & (EPOLLET | EPOLLONESHOT)))
    return EPOLL_ARM_IN | EPOLL_ARM_OUT | EPOLL_ARM_HUP;
  return e->watch ? e->armed & ~EPOLL_ARM_IN : e->armed;
}

// a peer that went away is an input event on linux, whichever
// directions were still armed
static uint32_t EpollWithHup(uint32_t ev) {
  if (ev & EPOLLRDHUP)
    ev |= EPOLLIN | EPOLLRDNORM;
  return ev;
}

// the events the registration may report right now
static uint32_t EpollMask(const struct EpollEntry *e) {
  uint32_t dirs = EpollDirs(e);
  if (!dirs)
    return 0;
  uint32_t m = EPOLLERR | EPOLLHUP;
  if (dirs & EPOLL_ARM_IN)
    m |= EPOLL_IN_BITS;
  if (dirs & EPOLL_ARM_OUT)
    m |= EPOLL_OUT_BITS;
  if (dirs & EPOLL_ARM_HUP)
    m |= EPOLLRDHUP;
  return (e->events | EPOLLERR | EPOLLHUP) & m;
}

static uint32_t EpollToAfd(uint32_t m) {
  uint32_t a = kNtAfdPollLocalClose;
  if (m & (EPOLLIN | EPOLLRDNORM))
    a |= kNtAfdPollReceive | kNtAfdPollAccept | kNtAfdPollDisconnect;
  if (m & (EPOLLPRI | EPOLLRDBAND))
    a |= kNtAfdPollReceiveExpedited;
  if (m & EPOLL_OUT_BITS)
    a |= kNtAfdPollSend;
  if (m & EPOLLRDHUP)
    a |= kNtAfdPollDisconnect;
  if (m & EPOLLHUP)
    a |= kNtAfdPollAbort;
  if (m & EPOLLERR)
    a |= kNtAfdPollConnectFail;
  return a;
}

static uint32_t EpollFromAfd(uint32_t a) {
  uint32_t e = 0;
  if (a & (kNtAfdPollReceive | kNtAfdPollAccept))
    e |= EPOLLIN | EPOLLRDNORM;
  if (a & kNtAfdPollReceiveExpedited)
    e |= EPOLLPRI | EPOLLRDBAND;
  if (a & kNtAfdPollSend)
    e |= EPOLLOUT | EPOLLWRNORM | EPOLLWRBAND;
  if (a & kNtAfdPollDisconnect)
    e |= EPOLLIN | EPOLLRDNORM | EPOLLRDHUP;
  if (a & kNtAfdPollAbort)
    e |= EPOLLIN | EPOLLRDNORM | EPOLLERR | EPOLLHUP | EPOLLRDHUP;
  if (a & (kNtAfdPollConnectFail | kNtAfdPollLocalClose))
    e |= EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP | EPOLLRDNORM | EPOLLWRNORM |
         EPOLLRDHUP;
  return e;
}

// what shutdown() made the socket report, as on linux: a shut read side
// is readable at end of file with a read hangup, both sides shut is a
// hangup too
textwindows static uint32_t EpollShut(int fd) {
  char shut = fd < __get_pib()->fds.n ? __get_pib()->fds.p[fd].shut : 0;
  uint32_t e = 0;
  if (shut & 1)
    e |= EPOLLIN | EPOLLRDNORM | EPOLLRDHUP;
  if (shut == 3)
    e |= EPOLLHUP;
  return e;
}

// bytes waiting in a socket's input, or -1 when it can't say
textwindows static uint32_t EpollAvail(const struct EpollEntry *e) {
  uint32_t n = 0;
  if (e->kind == kEpollPipe)
    return PeekNamedPipe(e->handle, 0, 0, 0, &n, 0) ? n : -1u;
  if (__imp_ioctlsocket(e->handle, __ioctl2host(FIONREAD), &n) == -1)
    return -1u;
  return n;
}

textwindows static bool EpollCounted(const struct EpollEntry *e) {
  return e->stream && (e->events & EPOLLET) && !(e->events & EPOLLONESHOT);
}

textwindows static void EpollWatch(struct EpollSet *s, struct EpollEntry *e,
                                   bool on) {
  if (e->watch == on)
    return;
  e->watch = on;
  s->nwatch += on ? 1 : -1;
}

// a pipe whose other end is closed
textwindows static bool EpollPipeGone(int64_t h) {
  struct NtFilePipeLocalInformation pi;
  struct NtIoStatusBlock io;
  return !NtQueryInformationFile(h, &io, &pi, sizeof(pi),
                                 kNtFilePipeLocalInformation) &&
         pi.NamedPipeState == 4;  // FILE_PIPE_CLOSING_STATE
}

static short EpollToPoll(uint32_t m) {
  short p = 0;
  if (m & (EPOLLIN | EPOLLRDNORM))
    p |= POLLIN;
  if (m & EPOLLPRI)
    p |= POLLPRI;
  if (m & EPOLLRDHUP)
    p |= POLLRDHUP;
  if (m & EPOLL_OUT_BITS)
    p |= POLLOUT;
  return p;
}

static uint32_t PollToEpoll(short revents) {
  uint32_t e = 0;
  if (revents & POLLIN)
    e |= EPOLLIN | EPOLLRDNORM;
  if (revents & POLLOUT)
    e |= EPOLLOUT | EPOLLWRNORM;
  if (revents & POLLPRI)
    e |= EPOLLPRI;
  if (revents & POLLERR)
    e |= EPOLLERR;
  if (revents & POLLHUP)
    e |= EPOLLHUP;
  if (revents & POLLRDHUP)
    e |= EPOLLRDHUP;
  return e;
}

static void EpollDisarm(struct EpollEntry *e, uint32_t ev) {
  if (e->events & EPOLLONESHOT) {
    e->armed = 0;
  } else if (e->events & EPOLLET) {
    if (ev & (EPOLLERR | EPOLLHUP)) {
      e->armed = 0;
    } else {
      if (ev & EPOLL_IN_BITS)
        e->armed &= ~EPOLL_ARM_IN;
      if (ev & EPOLL_OUT_BITS)
        e->armed &= ~EPOLL_ARM_OUT;
      if (ev & EPOLLRDHUP)
        e->armed &= ~EPOLL_ARM_HUP;
    }
  }
}

////////////////////////////////////////////////////////////////////////////////
// the fd index, under g_epoll_lock

static struct EpollEntry *EpollFind(struct EpollSet *s, int fd) {
  if (fd < g_epoll_byfd_n)
    for (struct EpollEntry *e = g_epoll_byfd[fd]; e; e = e->fdnext)
      if (e->set == s)
        return e;
  return 0;
}

static int EpollIndex(struct EpollEntry *e) {
  if (e->fd >= g_epoll_byfd_n) {
    int n = MAX(64, g_epoll_byfd_n);
    while (n <= e->fd)
      n *= 2;
    struct EpollEntry **p = realloc(g_epoll_byfd, n * sizeof(*p));
    if (!p)
      return enomem();
    bzero(p + g_epoll_byfd_n, (n - g_epoll_byfd_n) * sizeof(*p));
    g_epoll_byfd = p;
    g_epoll_byfd_n = n;
  }
  e->fdnext = g_epoll_byfd[e->fd];
  g_epoll_byfd[e->fd] = e;
  return 0;
}

static void EpollUnindex(struct EpollEntry *e) {
  for (struct EpollEntry **pp = &g_epoll_byfd[e->fd]; *pp; pp = &(*pp)->fdnext) {
    if (*pp == e) {
      *pp = e->fdnext;
      break;
    }
  }
}

// when one thread has two requests in flight on a socket, afd answers
// the one that went out first and leaves the other waiting forever.
// requests of different threads are all answered. a socket registered
// twice, by its fd in two sets or by a dup() of it, is kept on a list
// so a request can tell whether it went out second.
static void EpollShare(struct EpollEntry *e) {
  if (e->kind == kEpollSock && !atomic_exchange(&e->shared, true)) {
    pthread_mutex_lock(&g_epoll_twice_lock);
    dll_init(&e->share);
    dll_make_last(&g_epoll_twice, &e->share);
    pthread_mutex_unlock(&g_epoll_twice_lock);
  }
}

static void EpollSuspect(struct EpollEntry *e, bool suspect) {
  if (e->suspect != suspect) {
    e->suspect = suspect;
    e->set->nsuspect += suspect ? 1 : -1;
  }
}

static void EpollUnshare(struct EpollEntry *e) {
  if (atomic_exchange(&e->shared, false)) {
    pthread_mutex_lock(&g_epoll_twice_lock);
    dll_remove(&g_epoll_twice, &e->share);
    pthread_mutex_unlock(&g_epoll_twice_lock);
  }
  EpollSuspect(e, false);
}

// the fds of one socket share a name once dup() gave it one
static uint64_t EpollSock(int fd) {
  unsigned id = __get_pib()->fds.p[fd].twinid;
  return id ? 1ull << 32 | id : fd;
}

// this thread has another request in flight on e's socket
static bool EpollBehind(struct EpollEntry *e, int tid) {
  bool behind = false;
  pthread_mutex_lock(&g_epoll_twice_lock);
  for (struct Dll *d = dll_first(g_epoll_twice); d;
       d = dll_next(g_epoll_twice, d)) {
    struct EpollEntry *o = DLL_CONTAINER(struct EpollEntry, share, d);
    if (o != e && o->sock == e->sock && o->pending &&
        atomic_load_explicit(&o->tid, memory_order_relaxed) == tid) {
      behind = true;
      break;
    }
  }
  pthread_mutex_unlock(&g_epoll_twice_lock);
  return behind;
}

////////////////////////////////////////////////////////////////////////////////
// the requests, under the set's lock

// a change that a parked waiter has to look at. a waiter counts
// itself in before it lets go of the lock, so a change it didn't see
// finds the count set and posts; one nobody is waiting for is picked
// up by the next epoll_wait() on its own.
textwindows static void EpollWake(struct EpollSet *s) {
  if (atomic_load_explicit(&s->waiters, memory_order_relaxed) > 0)
    PostQueuedCompletionStatus(s->port, 0, EPOLL_KEY_WAKE, 0);
}

textwindows static void EpollGot(struct EpollSet *s, struct EpollEntry *e,
                                 uint32_t ev) {
  if (!e->got)
    dll_make_last(&s->ready, &e->ready);
  e->got |= ev;
}

textwindows static struct EpollGroup *EpollGroupAcquire(struct EpollSet *s) {
  struct EpollGroup *g;
  for (g = s->groups; g; g = g->next)
    if (g->n < EPOLL_GROUP_SIZE)
      break;
  if (!g) {
    static const char16_t name[] = u"\\Device\\Afd\\Cosmo";
    struct NtUnicodeString us = {sizeof(name) - sizeof(name[0]), sizeof(name),
                                 (char16_t *)name};
    struct NtObjectAttributes oa = {sizeof(oa), 0, &us, kNtObjInherit, 0, 0};
    struct NtIoStatusBlock iosb;
    int64_t afd;
    NtStatus st = NtCreateFile(&afd, kNtSynchronize, &oa, &iosb, 0, 0,
                               kNtFileShareRead | kNtFileShareWrite,
                               kNtFileOpen, 0, 0, 0);
    if (!NtSuccess(st)) {
      SetLastError(RtlNtStatusToDosError(st));
      __winerr();
      return 0;
    }
    if (!CreateIoCompletionPort(afd, s->port, EPOLL_KEY_AFD, 0)) {
      __winerr();
      CloseHandle(afd);
      return 0;
    }
    SetFileCompletionNotificationModes(afd, kNtFileSkipSetEventOnHandle);
    if (!(g = calloc(1, sizeof(*g)))) {
      CloseHandle(afd);
      enomem();
      return 0;
    }
    g->afd = afd;
    g->next = s->groups;
    s->groups = g;
  }
  ++g->n;
  return g;
}

// a failure that got as far as the driver leaves nothing in flight
// and posts nothing, so it's reported from here
textwindows static void EpollIssueSock(struct EpollEntry *e, uint32_t mask) {
  e->info.Timeout = INT64_MAX;
  e->info.NumberOfHandles = 1;
  e->info.Exclusive = 0;
  e->info.Handles[0].Handle = e->base;
  e->info.Handles[0].Events = mask;
  e->info.Handles[0].Status = 0;
  e->iosb.Status = kNtStatusPending;
  NtStatus st = NtDeviceIoControlFile(e->group->afd, 0, 0, e, &e->iosb,
                                      kNtIoctlAfdPoll, &e->info,
                                      sizeof(e->info), &e->info,
                                      sizeof(e->info));
  STRACE("afd poll fd %d mask %#x → %#x", e->fd, mask, st);
  if (st == kNtStatusSuccess || st == kNtStatusPending) {
    int tid = gettid();
    e->pending = true;
    e->polled = mask;
    e->issued = e->epoch;
    e->pass = e->set->pass;
    atomic_store_explicit(&e->tid, tid, memory_order_relaxed);
    if (atomic_load_explicit(&e->shared, memory_order_relaxed))
      EpollSuspect(e, EpollBehind(e, tid));
  } else {
    STRACE("afd poll on fd %d failed %#x", e->fd, st);
    EpollGot(e->set, e, EPOLLERR);
  }
}

textwindows static void EpollIssuePipe(struct EpollEntry *e) {
  bzero(&e->ov, sizeof(e->ov));
  e->ov.hEvent = e->evt | 1;  // signal evt, post nothing to a port
  if (ReadFile(e->handle, &g_epoll_dummy, 0, 0, &e->ov) ||
      GetLastError() == kNtErrorIoPending) {
    if (NtSuccess(NtAssociateWaitCompletionPacket(
            e->pkt, e->set->port, e->evt, (void *)EPOLL_KEY_PIPE, e, 0, 0,
            0))) {
      e->pending = true;
      e->issued = e->epoch;
      e->pass = e->set->pass;
      return;
    }
    uint32_t got;
    CancelIoEx(e->handle, &e->ov);
    GetOverlappedResult(e->handle, &e->ov, &got, true);
    EpollGot(e->set, e, EPOLLERR);
    return;
  }
  uint32_t err = GetLastError();
  if (err == kNtErrorMoreData) {
    // a message mode pipe answers a zero byte read this way when a
    // message is waiting
    EpollGot(e->set, e, EPOLLIN | EPOLLRDNORM);
    return;
  }
  if (err == kNtErrorBrokenPipe || err == kNtErrorHandleEof ||
      err == kNtErrorPipeNotConnected || err == kNtErrorNoData) {
    // a socketpair end whose peer went is readable at end of file
    uint32_t ev = EPOLLHUP;
    if (e->fd < __get_pib()->fds.n &&
        (__get_pib()->fds.p[e->fd].mode & 0170000) == 0140000)
      ev |= EPOLLIN | EPOLLRDNORM | EPOLLRDHUP;
    EpollGot(e->set, e, ev);
  } else {
    EpollGot(e->set, e, EPOLLERR);
  }
}

textwindows static void EpollCancel(struct EpollEntry *e) {
  if (!e->pending || e->cancelled)
    return;
  STRACE("epoll cancel fd %d", e->fd);
  e->cancelled = true;
  if (e->kind == kEpollSock) {
    struct NtIoStatusBlock iosb;
    NtCancelIoFileEx(e->group->afd, &e->iosb, &iosb);
  } else {
    CancelIoEx(e->handle, &e->ov);
  }
}

// brings what's in flight in line with what the registration wants.
// a request that asks about less than it should is cancelled, and
// its cancellation completion is what issues the replacement.
textwindows static void EpollSubmit(struct EpollEntry *e) {
  uint32_t m = EpollMask(e);
  if (e->kind == kEpollSock) {
    uint32_t want = m ? EpollToAfd(m) : 0;
    // the peer's close is an input edge even after the input was reported
    if (want && (e->events & (EPOLLIN | EPOLLRDNORM)) &&
        (EpollDirs(e) & EPOLL_ARM_HUP))
      want |= kNtAfdPollDisconnect;
    if (want && (m & EPOLLERR) && e->fd < __get_pib()->fds.n) {
      struct Fd *f = __get_pib()->fds.p + e->fd;
      if (f->kind == kFdSocket && f->type == SOCK_DGRAM) {
        if (!e->pending && _weaken(__udp_pending_error_nt) &&
            _weaken(__udp_pending_error_nt)(f)) {
          EpollGot(e->set, e, EPOLLERR);
          return;
        }
        if (!(want & kNtAfdPollReceive) &&
            (f->connecting == kSockConnected ||
             (_weaken(__udp_recverr_nt) && _weaken(__udp_recverr_nt)(f))) &&
            EpollAvail(e) == 0)
          want |= kNtAfdPollReceive;
      }
    }
    if (e->pending) {
      if (want & ~e->polled)
        EpollCancel(e);
    } else if (want) {
      EpollIssueSock(e, want);
    }
  } else if (e->kind == kEpollPipe) {
    if (e->evt && !e->pending && !e->got && (m & EPOLL_IN_BITS))
      EpollIssuePipe(e);
  }
}

textwindows static void EpollFlush(struct EpollSet *s) {
  struct Dll *d;
  while ((d = dll_first(s->updates))) {
    struct EpollEntry *e = DLL_CONTAINER(struct EpollEntry, upd, d);
    dll_remove(&s->updates, d);
    e->queued = false;
    EpollSubmit(e);
  }
}

// an entry whose request may have to change. it goes out before the
// next waiter parks, or now if one is parked already.
textwindows static void EpollUpdate(struct EpollEntry *e) {
  struct EpollSet *s = e->set;
  if (e->kind != kEpollSock && e->kind != kEpollPipe)
    return;
  if (!e->queued) {
    e->queued = true;
    dll_make_last(&s->updates, &e->upd);
  }
  // a set another set watches keeps its requests in flight without a
  // waiter of its own
  if (atomic_load_explicit(&s->waiters, memory_order_relaxed) > 0 ||
      s->nested > 0)
    EpollFlush(s);
}

textwindows static void EpollFree(struct EpollEntry *e) {
  if (e->pkt)
    CloseHandle(e->pkt);
  if (e->evt)
    CloseHandle(e->evt);
  free(e);
}

// the completion of a socket's afd poll or a pipe's zero byte read
textwindows static void EpollComplete(struct EpollSet *s,
                                      struct EpollEntry *e) {
  e->pending = false;
  e->cancelled = false;
  EpollSuspect(e, false);
  if (e->kind == kEpollSock && e->iosb.Status != kNtStatusCancelled)
    e->rehomed = false;
  if (e->dead) {
    dll_remove(&s->dead, &e->elem);
    EpollFree(e);
    return;
  }
  uint32_t ev = 0;
  if (e->kind == kEpollSock) {
    NtStatus st = e->iosb.Status;
    if (st == kNtStatusCancelled) {
    } else if (!NtSuccess(st)) {
      ev = EPOLLERR;
    } else if (e->info.NumberOfHandles) {
      ev = EpollFromAfd(e->info.Handles[0].Events);
    }
    if (ev)
      ev |= EpollShut(e->fd);
    uint32_t afd = e->info.NumberOfHandles ? e->info.Handles[0].Events : 0;
    // winsock reports queued ICMP errors on a UDP socket as readable
    if ((afd & kNtAfdPollReceive) && e->fd < __get_pib()->fds.n) {
      struct Fd *f = __get_pib()->fds.p + e->fd;
      if (f->kind == kFdSocket && f->type == SOCK_DGRAM &&
          _weaken(__udp_pending_error_nt) &&
          _weaken(__udp_pending_error_nt)(f)) {
        ev = (ev & ~EPOLL_IN_BITS) | EPOLLERR;
      }
    }
    // the peer closed: input once more, and no second time
    if (ev && (afd & kNtAfdPollDisconnect) &&
        (e->events & (EPOLLET | EPOLLONESHOT)) && !(e->events & EPOLLRDHUP) &&
        (e->events & (EPOLLIN | EPOLLRDNORM)) && (e->armed & EPOLL_ARM_HUP)) {
      e->armed = (e->armed | EPOLL_ARM_IN) & ~EPOLL_ARM_HUP;
      EpollWatch(s, e, false);
    }
    // input no larger than what the last report already counted is
    // no edge; the entry waits for it to grow. a listener's input is
    // connections, which the count can't see
    if ((ev & EPOLLIN) && !(ev & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) &&
        (afd & kNtAfdPollReceive) && !(afd & kNtAfdPollAccept) &&
        EpollCounted(e)) {
      uint32_t avail = EpollAvail(e);
      if (e->level) {
        if (avail <= e->level) {
          ev &= ~EPOLL_IN_BITS;
          EpollWatch(s, e, true);
        }
      } else if (!avail) {
        // winsock FIONREAD can return 0 even while data is readable;
        // verify with WSAPoll before dropping the edge so we never
        // livelock against EpollWatch() when e->level is 0
        struct sys_pollfd_nt p = {e->handle, POLLRDNORM_ | POLLRDBAND_, 0};
        if (WSAPoll(&p, 1, 0) <= 0 ||
            !(p.revents & (POLLRDNORM_ | POLLRDBAND_ | POLLHUP_ | POLLERR_)))
          ev &= ~EPOLL_IN_BITS;
      }
    }
  } else {
    NtStatus st = e->ov.Internal;
    if (st == kNtStatusCancelled) {
    } else if (NtSuccess(st) || st == kNtStatusBufferOverflow) {
      ev = EPOLLIN | EPOLLRDNORM;
      if (EpollPipeGone(e->handle))
        ev |= EPOLLHUP;
    } else if (st == kNtStatusPipeBroken || st == kNtStatusEndOfFile ||
               st == kNtStatusPipeDisconnected || st == kNtStatusPipeClosing) {
      ev = EPOLLHUP;
      // a socketpair(SOCK_DGRAM/SEQPACKET) end is a message pipe, and a
      // socket whose peer went is readable at end of file on linux
      if (e->fd < __get_pib()->fds.n &&
          (__get_pib()->fds.p[e->fd].mode & 0170000) == 0140000)
        ev |= EPOLLIN | EPOLLRDNORM | EPOLLRDHUP;
    } else {
      ev = EPOLLERR;
    }
  }
  ev &= EpollMask(e);
  ev = EpollWithHup(ev);
  STRACE("epoll completion fd %d status %#x afd %#x → %#x", e->fd,
         e->kind == kEpollSock ? e->iosb.Status : e->ov.Internal,
         e->kind == kEpollSock && e->info.NumberOfHandles
             ? e->info.Handles[0].Events
             : 0,
         ev);
  if (ev) {
    EpollGot(s, e, ev);
  } else {
    EpollUpdate(e);
  }
}

textwindows static void EpollTake(struct EpollSet *s,
                                  struct NtOverlappedEntry *ents, uint32_t n) {
  for (uint32_t i = 0; i < n; ++i) {
    switch (ents[i].lpCompletionKey) {
      case EPOLL_KEY_AFD:
      case EPOLL_KEY_PIPE:
        EpollComplete(s, (struct EpollEntry *)ents[i].lpOverlapped);
        break;
      case EPOLL_KEY_CONSOLE:
        s->conarmed = false;
        break;
      case EPOLL_KEY_ROOM:
        // reset before the pass looks at the pipes again
        s->roomarmed = false;
        if (s->roomev)
          ResetEvent(s->roomev);
        break;
      default:
        break;
    }
  }
}

////////////////////////////////////////////////////////////////////////////////
// the registrations, under both locks

// a layered service provider may answer SIO_BASE_HANDLE with its own
// handle or refuse it. SIO_BSP_HANDLE_POLL then names the handle one
// layer down, which is asked again.
textwindows static int64_t EpollBaseSocket(int64_t h) {
  for (int i = 0; i < 8; ++i) {
    int64_t base;
    uint32_t bytes;
    if (WSAIoctl(h, kNtSioBaseHandle, 0, 0, &base, sizeof(base), &bytes, 0,
                 0) != -1)
      return base;
    if (WSAGetLastError() == WSAENOTSOCK)
      break;
    if (WSAIoctl(h, kNtSioBspHandlePoll, 0, 0, &base, sizeof(base), &bytes, 0,
                 0) == -1 ||
        base == h)
      break;
    h = base;
  }
  return h;
}

textwindows static bool EpollPipeWatch(struct EpollEntry *e) {
  struct NtObjectAttributes oa = {sizeof(oa), 0, 0, kNtObjInherit, 0, 0};
  struct NtSecurityAttributes sa = {sizeof(sa), 0, true};
  if (!(e->evt = CreateEvent(&sa, true, false, 0)))
    return false;
  if (!NtSuccess(NtCreateWaitCompletionPacket(&e->pkt, kNtGenericAll, &oa))) {
    e->pkt = 0;
    CloseHandle(e->evt);
    e->evt = 0;
    return false;
  }
  return true;
}

textwindows static bool EpollConsoleWatch(struct EpollSet *s) {
  if (s->conpkt)
    return true;
  struct NtObjectAttributes oa = {sizeof(oa), 0, 0, kNtObjInherit, 0, 0};
  if (!_weaken(GetConsoleInputHandle))
    return false;
  int64_t cin = _weaken(GetConsoleInputHandle)();
  if (!cin || cin == -1)
    return false;
  if (!NtSuccess(NtCreateWaitCompletionPacket(&s->conpkt, kNtGenericAll, &oa))) {
    s->conpkt = 0;
    return false;
  }
  s->cin = cin;
  return true;
}

textwindows static bool EpollPipeIsAsync(int64_t h) {
  struct NtIoStatusBlock iosb;
  uint32_t mode = 0;
  if (!NtSuccess(NtQueryInformationFile(h, &iosb, &mode, sizeof(mode),
                                        kNtFileModeInformation)))
    return false;
  return !(mode & kNtFileSynchronousIo);
}

textwindows static struct EpollSet *EpollSetOf(int);

textwindows static int EpollAdd(struct EpollSet *s, int fd,
                                const struct epoll_event *ev) {
  struct Fd *f = __get_pib()->fds.p + fd;
  struct EpollEntry *e;
  if (!(e = calloc(1, sizeof(*e))))
    return enomem();
  e->set = s;
  e->fd = fd;
  e->handle = f->handle;
  e->events = ev->events;
  e->data = ev->data.u64;
  e->armed = EPOLL_ARM_IN | EPOLL_ARM_OUT | EPOLL_ARM_HUP;
  e->kind = kEpollPoll;
  dll_init(&e->elem);
  dll_init(&e->ready);
  dll_init(&e->upd);
  if (f->kind == kFdSocket && f->family != AF_PACKET) {
    if (!(e->group = EpollGroupAcquire(s))) {
      free(e);
      return -1;
    }
    e->kind = kEpollSock;
    // input that grows is an edge, on a datagram or seqpacket socket as
    // much as a stream: FIONREAD counts what's queued on any of them
    e->stream = true;
    e->base = EpollBaseSocket(f->handle);
  } else if (f->kind == kFdFile && GetFileType(f->handle) == kNtFileTypePipe) {
    // a pty master is left to poll(), the one that knows how its two
    // pipes and the slaves' comings and goings add up
    if (f->ptymaster) {
    } else if ((f->flags & O_ACCMODE) == O_WRONLY) {
      e->kind = kEpollPipe;
    } else if (EpollPipeIsAsync(f->handle) && EpollPipeWatch(e)) {
      e->kind = kEpollPipe;
      // a socketpair() message end: every message that arrives is an
      // edge, as on a socket
      e->stream = (f->mode & 0170000) == 0140000;
    }
  } else if (f->kind == kFdEvent && !(f->evflags & __EFD_PIDFD)) {
    // a pidfd is left to poll(), which waits on its process
    e->kind = kEpollEvent;
  } else if (f->kind == kFdConsole) {
    e->console = EpollConsoleWatch(s);
  } else if (f->kind == kFdEpoll && (e->inner = EpollSetOf(fd))) {
    ++e->inner->nested;
  }
  if (EpollIndex(e) == -1) {
    if (e->inner)
      --e->inner->nested;
    if (e->group)
      --e->group->n;
    EpollFree(e);
    return -1;
  }
  if (e->kind == kEpollSock) {
    dll_make_last(&s->socks, &e->elem);
    e->sock = EpollSock(fd);
    if (f->twin)
      EpollShare(e);
    if (e->fdnext)
      for (struct EpollEntry *o = e; o; o = o->fdnext)
        EpollShare(o);
  } else {
    dll_make_last(&s->misc, &e->elem);
    s->npoll += e->kind == kEpollPoll;
    s->nslice += e->kind == kEpollPoll && !e->console;
  }
  EpollUpdate(e);
  return 0;
}

// takes a registration out of the set. a request in flight is told to
// stop, and the entry waits on the dead list until that's been seen.
textwindows static void EpollDrop(struct EpollSet *s, struct EpollEntry *e) {
  EpollUnindex(e);
  EpollUnshare(e);
  if (e->inner) {
    --e->inner->nested;
    e->inner = 0;
  }
  if (e->got) {
    dll_remove(&s->ready, &e->ready);
    e->got = 0;
  }
  if (e->queued) {
    dll_remove(&s->updates, &e->upd);
    e->queued = false;
  }
  if (e->kind == kEpollSock) {
    EpollWatch(s, e, false);
    dll_remove(&s->socks, &e->elem);
    --e->group->n;
  } else {
    dll_remove(&s->misc, &e->elem);
    s->npoll -= e->kind == kEpollPoll;
    s->nslice -= e->kind == kEpollPoll && !e->console;
  }
  e->dead = true;
  if (e->pending) {
    if (s->pid == getpid())
      EpollCancel(e);
    dll_make_last(&s->dead, &e->elem);
  } else {
    EpollFree(e);
  }
}

////////////////////////////////////////////////////////////////////////////////
// the sets

textwindows static struct EpollSet *EpollSetOf(int epfd) {
  if (!__isfdkind(epfd, kFdEpoll))
    return 0;
  return __get_pib()->fds.p[epfd].epset;
}

// whether `s` holds `epfd`, directly or through the sets it watches
textwindows static bool EpollReaches(struct EpollSet *s, int epfd, int depth) {
  if (!s || depth > 5)
    return false;
  for (struct Dll *d = dll_first(s->misc); d; d = dll_next(s->misc, d)) {
    struct EpollEntry *e = DLL_CONTAINER(struct EpollEntry, elem, d);
    if (!__isfdkind(e->fd, kFdEpoll))
      continue;
    if (e->fd == epfd || EpollReaches(EpollSetOf(e->fd), epfd, depth + 1))
      return true;
  }
  return false;
}

textwindows static void EpollFreeList(struct Dll **list, int *left) {
  struct Dll *d;
  while ((d = dll_first(*list))) {
    struct EpollEntry *e = DLL_CONTAINER(struct EpollEntry, elem, d);
    dll_remove(list, d);
    if (e->pending) {
      ++*left;
    } else {
      EpollFree(e);
    }
  }
}

// the last name is gone. in the process that made the set, whatever's
// in flight is stopped and its completions are collected, since the
// kernel writes into the entries when they land. a set inherited by a
// child shares its port with the parent, whose completions mustn't be
// taken, so the child only closes its handles and drops the memory.
textwindows static void EpollDestroy(struct EpollSet *s) {
  bool mine = s->pid == getpid();
  struct NtOverlappedEntry ents[64];
  if (mine) {
    for (struct Dll *d = dll_first(s->socks); d; d = dll_next(s->socks, d))
      EpollCancel(DLL_CONTAINER(struct EpollEntry, elem, d));
    for (struct Dll *d = dll_first(s->misc); d; d = dll_next(s->misc, d))
      EpollCancel(DLL_CONTAINER(struct EpollEntry, elem, d));
    for (int tries = 0; tries < 100; ++tries) {
      uint32_t n = 0;
      bool busy = false;
      if (!GetQueuedCompletionStatusEx(s->port, ents, ARRAYLEN(ents), &n,
                                       tries ? 1 : 0, false))
        n = 0;
      for (uint32_t i = 0; i < n; ++i)
        if (ents[i].lpCompletionKey == EPOLL_KEY_AFD ||
            ents[i].lpCompletionKey == EPOLL_KEY_PIPE)
          ((struct EpollEntry *)ents[i].lpOverlapped)->pending = false;
      for (struct Dll *d = dll_first(s->socks); d; d = dll_next(s->socks, d))
        busy |= DLL_CONTAINER(struct EpollEntry, elem, d)->pending;
      for (struct Dll *d = dll_first(s->misc); d; d = dll_next(s->misc, d))
        busy |= DLL_CONTAINER(struct EpollEntry, elem, d)->pending;
      for (struct Dll *d = dll_first(s->dead); d; d = dll_next(s->dead, d))
        busy |= DLL_CONTAINER(struct EpollEntry, elem, d)->pending;
      if (!busy)
        break;
    }
  } else {
    for (struct Dll *d = dll_first(s->socks); d; d = dll_next(s->socks, d))
      DLL_CONTAINER(struct EpollEntry, elem, d)->pending = false;
    for (struct Dll *d = dll_first(s->misc); d; d = dll_next(s->misc, d))
      DLL_CONTAINER(struct EpollEntry, elem, d)->pending = false;
    for (struct Dll *d = dll_first(s->dead); d; d = dll_next(s->dead, d))
      DLL_CONTAINER(struct EpollEntry, elem, d)->pending = false;
  }
  int left = 0;
  EpollFreeList(&s->socks, &left);
  EpollFreeList(&s->misc, &left);
  EpollFreeList(&s->dead, &left);
  if (left)
    STRACE("epoll set closed with %d requests still in flight", left);
  while (s->groups) {
    struct EpollGroup *g = s->groups;
    s->groups = g->next;
    CloseHandle(g->afd);
    free(g);
  }
  if (s->conpkt) {
    if (mine)
      NtCancelWaitCompletionPacket(s->conpkt, true);
    CloseHandle(s->conpkt);
  }
  if (s->roompkt) {
    if (mine)
      NtCancelWaitCompletionPacket(s->roompkt, true);
    CloseHandle(s->roompkt);
  }
  if (s->roomev)
    __pipe_room_unwatch_nt(s->roomev);
  CloseHandle(s->port);
  free(s);
}

// drops a name or a waiter, and unlinks the set once it has neither
textwindows static void EpollRelease(struct EpollSet *s) {
  bool last;
  pthread_mutex_lock(&g_epoll_lock);
  last = --s->refs == 0;
  if (last) {
    for (struct EpollSet **pp = &g_epoll_sets; *pp; pp = &(*pp)->next) {
      if (*pp == s) {
        *pp = s->next;
        break;
      }
    }
    for (struct Dll *d = dll_first(s->socks); d; d = dll_next(s->socks, d)) {
      EpollUnindex(DLL_CONTAINER(struct EpollEntry, elem, d));
      EpollUnshare(DLL_CONTAINER(struct EpollEntry, elem, d));
    }
    for (struct Dll *d = dll_first(s->misc); d; d = dll_next(s->misc, d))
      EpollUnindex(DLL_CONTAINER(struct EpollEntry, elem, d));
    atomic_fetch_sub(&g_epoll_count, 1);
  }
  pthread_mutex_unlock(&g_epoll_lock);
  if (last)
    EpollDestroy(s);
}

textwindows static int sys_epoll_create_nt(int flags) {
  int fd;
  int64_t port, h;
  struct EpollSet *s;
  if ((fd = __reservefd(-1)) == -1)
    return -1;
  if (!(s = calloc(1, sizeof(*s)))) {
    __releasefd(fd);
    return -1;
  }
  // the concurrency limit of a port holds back a dequeue while that
  // many threads that took a packet earlier are still running, so with
  // more busy epoll_wait() callers than cores nothing comes out at all
  if (!(port = CreateIoCompletionPort(-1, 0, 0, INT32_MAX))) {
    free(s);
    __releasefd(fd);
    return __winerr();
  }
  SetHandleInformation(port, kNtHandleFlagInherit, kNtHandleFlagInherit);
  if (!DuplicateHandle(GetCurrentProcess(), port, GetCurrentProcess(), &h, 0,
                       true, kNtDuplicateSameAccess)) {
    CloseHandle(port);
    free(s);
    __releasefd(fd);
    return __winerr();
  }
  s->refs = 1;
  s->names = 1;
  s->pid = getpid();
  s->port = port;
  pthread_mutex_init(&s->lock, 0);
  pthread_mutex_lock(&g_epoll_lock);
  s->next = g_epoll_sets;
  g_epoll_sets = s;
  atomic_fetch_add(&g_epoll_count, 1);
  pthread_mutex_unlock(&g_epoll_lock);
  struct Fd *f = __get_pib()->fds.p + fd;
  f->handle = h;
  f->flags = O_RDWR;
  if (flags & EPOLL_CLOEXEC)
    f->flags |= O_CLOEXEC;
  f->mode = 0600;
  f->epset = s;
  f->was_created_during_vfork = __vforked;
  f->kind = kFdEpoll;
  return fd;
}

// a duplicate of the fd names the same set
void __epoll_ref(struct Fd *f) {
  struct EpollSet *s = f->epset;
  if (s) {
    pthread_mutex_lock(&g_epoll_lock);
    ++s->refs;
    ++s->names;
    pthread_mutex_unlock(&g_epoll_lock);
  }
}

// closes an epoll fd. the set goes when its last name and waiter do,
// and a waiter parked on it is told to leave.
int __epoll_close(struct Fd *f) {
  int rc = 0;
  if (!CloseHandle(f->handle))
    rc = __winerr();
  struct EpollSet *s = f->epset;
  if (s) {
    pthread_mutex_lock(&g_epoll_lock);
    if (!--s->names) {
      s->closed = true;
      if (s->refs > 1)
        PostQueuedCompletionStatus(s->port, 0, EPOLL_KEY_WAKE, 0);
    }
    pthread_mutex_unlock(&g_epoll_lock);
    EpollRelease(s);
  }
  return rc;
}

// dup() made another descriptor of the socket behind fd
void __epoll_twin(int fd) {
  if (!atomic_load_explicit(&g_epoll_count, memory_order_relaxed))
    return;
  pthread_mutex_lock(&g_epoll_lock);
  for (struct EpollEntry *e = fd < g_epoll_byfd_n ? g_epoll_byfd[fd] : 0; e;
       e = e->fdnext) {
    e->sock = EpollSock(fd);
    EpollShare(e);
  }
  pthread_mutex_unlock(&g_epoll_lock);
}

// a closed fd leaves every set it was registered with, like on linux
void __epoll_forget(int fd) {
  if (!atomic_load_explicit(&g_epoll_count, memory_order_relaxed))
    return;
  sigset_t m = __sig_block();
  pthread_mutex_lock(&g_epoll_lock);
  struct EpollEntry *e, *next;
  for (e = fd < g_epoll_byfd_n ? g_epoll_byfd[fd] : 0; e; e = next) {
    next = e->fdnext;
    struct EpollSet *s = e->set;
    pthread_mutex_lock(&s->lock);
    EpollDrop(s, e);
    pthread_mutex_unlock(&s->lock);
  }
  pthread_mutex_unlock(&g_epoll_lock);
  __sig_unblock(m);
}

// the i/o paths report that a direction of fd wants watching again.
// EPOLLONESHOT registrations only come back through epoll_ctl(). a
// waiter is woken for anything the pass looks at rather than gets a
// completion for, so a level triggered eventfd is seen right away.
// `got` is what a read took, or -1 when it found the input empty
static void EpollRearm(int fd, uint32_t bits, ssize_t got) {
  if (!atomic_load_explicit(&g_epoll_count, memory_order_relaxed))
    return;
  sigset_t m = __sig_block();
  pthread_mutex_lock(&g_epoll_lock);
  for (struct EpollEntry *e = fd < g_epoll_byfd_n ? g_epoll_byfd[fd] : 0; e;
       e = e->fdnext) {
    struct EpollSet *s = e->set;
    pthread_mutex_lock(&s->lock);
    if ((bits & EPOLL_ARM_IN) && EpollCounted(e)) {
      if (got < 0 || (size_t)got >= e->level)
        e->level = 0;
      else
        e->level -= got;
      if (e->watch) {
        EpollWatch(s, e, false);
        EpollUpdate(e);
      }
    }
    if ((e->events & EPOLLET) && !(e->events & EPOLLONESHOT) &&
        (e->armed | bits) != e->armed) {
      e->armed |= bits;
      EpollUpdate(e);
    }
    if (e->kind != kEpollSock)
      EpollWake(s);
    pthread_mutex_unlock(&s->lock);
  }
  pthread_mutex_unlock(&g_epoll_lock);
  __sig_unblock(m);
}

// shutdown() on a socket: no completion will say so, so every set it is
// registered with hears it here
void __epoll_shutdown(int fd) {
  if (!atomic_load_explicit(&g_epoll_count, memory_order_relaxed))
    return;
  uint32_t ev = EpollShut(fd);
  if (!ev)
    return;
  sigset_t m = __sig_block();
  pthread_mutex_lock(&g_epoll_lock);
  for (struct EpollEntry *e = fd < g_epoll_byfd_n ? g_epoll_byfd[fd] : 0; e;
       e = e->fdnext) {
    struct EpollSet *s = e->set;
    pthread_mutex_lock(&s->lock);
    // a new edge for an edge triggered registration, whatever it
    // already reported
    e->armed |= EPOLL_ARM_HUP | ((ev & EPOLLIN) ? EPOLL_ARM_IN : 0);
    EpollGot(s, e, ev);
    EpollWake(s);
    pthread_mutex_unlock(&s->lock);
  }
  pthread_mutex_unlock(&g_epoll_lock);
  __sig_unblock(m);
}

void __epoll_rearm_in(int fd, ssize_t got) {
  EpollRearm(fd, EPOLL_ARM_IN, got);
}

void __epoll_rearm_out(int fd) {
  EpollRearm(fd, EPOLL_ARM_OUT, 0);
}

textwindows static int sys_epoll_ctl_nt(int epfd, int op, int fd,
                                       struct epoll_event *ev) {
  struct EpollSet *s;
  if (!__isfdopen(epfd))
    return ebadf();
  if (!__isfdopen(fd))
    return ebadf();
  if (fd == epfd)
    return einval();
  int rc = 0;
  sigset_t m = __sig_block();
  pthread_mutex_lock(&g_epoll_lock);
  if (!(s = EpollSetOf(epfd))) {
    pthread_mutex_unlock(&g_epoll_lock);
    __sig_unblock(m);
    return einval();
  }
  pthread_mutex_lock(&s->lock);
  struct EpollEntry *e = EpollFind(s, fd);
  switch (op) {
    case EPOLL_CTL_ADD:
      if (e) {
        rc = eexist();
      } else if (__isfdkind(fd, kFdEpoll) && EpollReaches(EpollSetOf(fd), epfd, 0)) {
        rc = eloop();
      } else {
        rc = EpollAdd(s, fd, ev);
      }
      break;
    case EPOLL_CTL_MOD:
      if (!e) {
        rc = enoent();
      } else {
        e->events = ev->events;
        e->data = ev->data.u64;
        e->armed = EPOLL_ARM_IN | EPOLL_ARM_OUT | EPOLL_ARM_HUP;
        e->level = 0;
        EpollWatch(s, e, false);
        ++e->epoch;
        EpollUpdate(e);
      }
      break;
    case EPOLL_CTL_DEL:
      if (!e) {
        rc = enoent();
      } else {
        EpollDrop(s, e);
      }
      break;
    default:
      rc = einval();
      break;
  }
  if (!rc)
    EpollWake(s);
  pthread_mutex_unlock(&s->lock);
  pthread_mutex_unlock(&g_epoll_lock);
  __sig_unblock(m);
  return rc;
}

////////////////////////////////////////////////////////////////////////////////
// the wait

// what the pass found on the misc list without a completion: eventfds
// by their counter, pipes' output, and poll() results for the rest
textwindows static int EpollScanMisc(struct EpollSet *s, struct epoll_event *out,
                                     int got, int maxevents,
                                     struct pollfd *pfds, int np) {
  s->outwait = false;
  s->outaway = false;
  for (struct Dll *d = dll_first(s->misc); d && got < maxevents;
       d = dll_next(s->misc, d)) {
    struct EpollEntry *e = DLL_CONTAINER(struct EpollEntry, elem, d);
    uint32_t m = EpollMask(e);
    uint32_t ev = 0;
    if (!m || e->got)
      continue;
    if (e->kind == kEpollEvent) {
      struct Fd *ef = __get_pib()->fds.p + e->fd;
      uint64_t count = __atomic_load_n(&ef->evcount, __ATOMIC_RELAXED);
      bool full = count >= 0xfffffffffffffffe;
      // a message queue is readable while its event is signaled and
      // writable while it has room, see mqueue-xnu.c
      if (ef->evflags & __EFD_MQUEUE) {
        count = !WaitForSingleObject(ef->handle, 0);
        full = _weaken(__mq_full) && _weaken(__mq_full)(ef);
      }
      // a signalfd is readable while a signal is there for this thread
      if (count && (ef->evflags & __EFD_SIGNALFD) && _weaken(__signalfd_ready))
        count = _weaken(__signalfd_ready)(ef);
      if ((m & (EPOLLIN | EPOLLRDNORM)) && count)
        ev |= EPOLLIN | EPOLLRDNORM;
      // a counter at its maximum takes no write
      if ((m & EPOLL_OUT_BITS) && !full)
        ev |= m & EPOLL_OUT_BITS;
    } else if (e->kind == kEpollPipe) {
      bool rd = (__get_pib()->fds.p[e->fd].flags & O_ACCMODE) == O_RDONLY;
      // a socketpair(SOCK_DGRAM/SEQPACKET) end: a message pipe open both
      // ways, and a socket whose peer went is readable at end of file
      bool sock = (__get_pib()->fds.p[e->fd].mode & 0170000) == 0140000;
      // a write end is writable while a page of its capacity is free,
      // and has nothing to wait on until then, so the port is looked at
      // in slices
      if ((m & EPOLL_OUT_BITS) && !rd) {
        if (sock || __pipe_writable_nt(__get_pib()->fds.p + e->fd, e->handle)) {
          ev |= m & EPOLL_OUT_BITS;
        } else {
          s->outwait = true;
          if (!__pipe_reader_here_nt(__get_pib()->fds.p + e->fd, e->handle))
            s->outaway = true;
        }
      }
      // linux hangs up a reader with no writers left, readable too
      // while data is left, and errors a writer with no readers
      if (EpollPipeGone(e->handle)) {
        uint32_t avail;
        if (sock)
          ev |= (m & EPOLL_IN_BITS) | EPOLLHUP | EPOLLRDHUP;
        else
          ev |= rd ? EPOLLHUP : EPOLLERR;
        if (rd && PeekNamedPipe(e->handle, 0, 0, 0, &avail, 0) && avail)
          ev |= m & EPOLL_IN_BITS;
      }
    } else {
      for (int i = 0; i < np; ++i) {
        if (pfds[i].fd == e->fd) {
          if (pfds[i].revents & POLLNVAL) {
            ev = 0;
          } else {
            ev = PollToEpoll(pfds[i].revents) & m;
            // poll() lights the read hangup along with any hangup,
            // which linux only does for sockets
            if (__get_pib()->fds.p[e->fd].kind != kFdSocket &&
                (__get_pib()->fds.p[e->fd].mode & 0170000) != 0140000)
              ev &= ~EPOLLRDHUP;
            ev = EpollWithHup(ev);
          }
          break;
        }
      }
    }
    if (!ev)
      continue;
    STRACE("epoll_wait fd %d → %#x (misc)", e->fd, ev);
    out[got].events = ev & (e->events | EPOLLERR | EPOLLHUP);
    out[got].data.u64 = e->data;
    ++got;
    EpollDisarm(e, ev);
  }
  return got;
}

// a completion says what held when it landed. an edge triggered
// registration reports that as is, since the request was only in
// flight while the direction was armed, unless epoll_ctl() changed
// the registration after the request went out. so does a level
// triggered one whose request went out during this epoll_wait(). one
// that was in flight from an earlier call is asked again, because the
// reader may have drained the fd in between.
textwindows static uint32_t EpollFresh(struct EpollEntry *e, uint32_t ev,
                                       uint32_t pass) {
  if (e->issued == e->epoch &&
      ((e->events & (EPOLLET | EPOLLONESHOT)) || e->pass == pass))
    return ev;
  if (e->kind == kEpollSock) {
    struct sys_pollfd_nt p = {e->handle, 0, 0};
    if (ev & EPOLL_IN_BITS)
      p.events |= POLLRDNORM_ | POLLRDBAND_;
    if (ev & EPOLL_OUT_BITS)
      p.events |= POLLWRNORM_;
    int rc = WSAPoll(&p, 1, 0);
    if (rc == -1)
      return ev;
    uint32_t fresh = EPOLLERR | EPOLLHUP | EpollShut(e->fd);
    if (p.revents & (POLLRDNORM_ | POLLRDBAND_ | POLLHUP_ | POLLERR_))
      fresh |= EPOLL_IN_BITS;
    if (p.revents & POLLWRNORM_)
      fresh |= EPOLL_OUT_BITS;
    if (p.revents & POLLHUP_)
      fresh |= EPOLLRDHUP;
    return ev & fresh;
  }
  if (e->kind == kEpollPipe && !(ev & (EPOLLERR | EPOLLHUP))) {
    uint32_t avail;
    if (PeekNamedPipe(e->handle, 0, 0, 0, &avail, 0) && !avail)
      return 0;
  }
  return ev;
}

// hands out what the completions brought. the list is taken as a
// whole first, so an entry that comes back during the pass, like a
// hung up pipe whose next read fails on the spot, waits for the next.
textwindows static int EpollScanReady(struct EpollSet *s,
                                      struct epoll_event *out, int got,
                                      int maxevents, uint32_t pass) {
  struct Dll *d;
  struct Dll *batch = s->ready;
  s->ready = 0;
  while (got < maxevents && (d = dll_first(batch))) {
    struct EpollEntry *e = DLL_CONTAINER(struct EpollEntry, ready, d);
    uint32_t ev = e->got & EpollMask(e);
    ev = EpollWithHup(ev);
    dll_remove(&batch, d);
    e->got = 0;
    if (ev)
      ev = EpollFresh(e, ev, pass);
    if (ev) {
      STRACE("epoll_wait fd %d → %#x", e->fd, ev);
      out[got].events = ev & (e->events | EPOLLERR | EPOLLHUP);
      out[got].data.u64 = e->data;
      ++got;
      if ((ev & EPOLLIN) && EpollCounted(e)) {
        uint32_t avail = EpollAvail(e);
        e->level = avail == -1u ? 0 : avail;
        // what arrives on top of this is the next edge, which only a
        // look at the count can see once the request is disarmed
        if (!(ev & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) && avail &&
            avail != -1u)
          EpollWatch(s, e, true);
      }
      EpollDisarm(e, ev);
    }
    EpollUpdate(e);
  }
  while ((d = dll_last(batch))) {
    dll_remove(&batch, d);
    dll_make_first(&s->ready, d);
  }
  return got;
}

// a request still in flight on a socket that winsock calls ready
textwindows static bool EpollStarved(struct EpollEntry *e) {
  uint32_t m = EpollMask(e);
  struct sys_pollfd_nt p = {e->handle, 0, 0};
  if (m & (EPOLLIN | EPOLLRDNORM | EPOLLPRI | EPOLLRDBAND))
    p.events |= POLLRDNORM_ | POLLRDBAND_;
  if (m & EPOLL_OUT_BITS)
    p.events |= POLLWRNORM_;
  short hit = p.events | POLLERR_;
  // a peer's close is asked about while its edge is still to come
  if (m && (e->events & (EPOLLIN | EPOLLRDNORM)) &&
      (EpollDirs(e) & EPOLL_ARM_HUP)) {
    p.events |= POLLRDNORM_;
    hit |= POLLHUP_;
  }
  if (!p.events || WSAPoll(&p, 1, 0) <= 0)
    return false;
  return (p.revents & hit) != 0;
}

// sockets whose request is between a cancellation and its replacement
// (2) or was issued by this wait and hasn't answered yet (1)
textwindows static int EpollSettling(struct EpollSet *s, uint32_t pass) {
  int r = 0;
  pthread_mutex_lock(&s->lock);
  for (struct Dll *d = dll_first(s->socks); d; d = dll_next(s->socks, d)) {
    struct EpollEntry *e = DLL_CONTAINER(struct EpollEntry, elem, d);
    if (!e->pending || !EpollMask(e))
      continue;
    if (e->cancelled) {
      r = 2;
      break;
    }
    if (e->pass == pass)
      r = 1;
  }
  pthread_mutex_unlock(&s->lock);
  return r;
}

textwindows static int sys_epoll_wait_nt_impl(struct EpollSet *s,
                                             struct epoll_event *out,
                                             int maxevents, int timeout,
                                             sigset_t waitmask) {
  struct pollfd small[32];
  struct pollfd *pfds = small;
  int pcap = ARRAYLEN(small);
  struct NtOverlappedEntry few[64];
  struct NtOverlappedEntry *ents = few;
  uint32_t ecap = ARRAYLEN(few);
  if (maxevents > ecap) {
    uint32_t want = MIN(maxevents, 256);
    struct NtOverlappedEntry *p;
    if ((p = malloc(want * sizeof(*p)))) {
      ents = p;
      ecap = want;
    }
  }
  uint32_t n = 0;
  int rc = 0;
  pthread_mutex_lock(&s->lock);
  uint32_t pass = ++s->pass;
  pthread_mutex_unlock(&s->lock);
  struct timespec deadline = timespec_max;
  if (timeout >= 0)
    deadline = timespec_add(timespec_mono(), timespec_frommillis(timeout));
  struct PosixThread *pt = _pthread_self();
  bool parked = false;
  int settle = 0;
  for (;;) {
    // the leftovers are asked about outside the lock, since poll()
    // takes the fd table lock and close() comes the other way round
    int np = 0;
    int conwant = 0;
    pthread_mutex_lock(&s->lock);
    if (s->npoll) {
      if (s->npoll > pcap) {
        struct pollfd *p = malloc(s->npoll * sizeof(*p));
        if (!p) {
          pthread_mutex_unlock(&s->lock);
          rc = enomem();
          break;
        }
        if (pfds != small)
          free(pfds);
        pfds = p;
        pcap = s->npoll;
      }
      for (struct Dll *d = dll_first(s->misc); d; d = dll_next(s->misc, d)) {
        struct EpollEntry *e = DLL_CONTAINER(struct EpollEntry, elem, d);
        if (e->kind != kEpollPoll)
          continue;
        short events = EpollToPoll(EpollMask(e));
        if (!events)
          continue;
        conwant += e->console && (events & POLLIN);
        pfds[np].fd = e->fd;
        pfds[np].events = events;
        pfds[np].revents = 0;
        ++np;
      }
    }
    if (s->nwatch) {
      struct Dll *lists[2] = {s->socks, s->misc};
      for (int li = 0; li < 2; ++li) {
        for (struct Dll *d = dll_first(lists[li]); d;
             d = dll_next(lists[li], d)) {
          struct EpollEntry *e = DLL_CONTAINER(struct EpollEntry, elem, d);
          if (!e->watch)
            continue;
          uint32_t avail = EpollAvail(e);
          if (avail > e->level || !avail) {
            // grown, or gone: the request finds out which, so it asks
            // about input again
            EpollWatch(s, e, false);
            e->armed |= EPOLL_ARM_IN;
            EpollUpdate(e);
          }
        }
      }
    }
    bool shared = false;
    if (s->nsuspect > 0) {
      // a request another thread sent out second is sent again by this
      // one, which may have nothing else on the socket. one of this
      // thread's own is asked about in slices, and its cancellation's
      // packet is what issues it again, which the driver then answers
      // on the spot
      int tid = gettid();
      for (struct Dll *d = dll_first(s->socks); d; d = dll_next(s->socks, d)) {
        struct EpollEntry *e = DLL_CONTAINER(struct EpollEntry, elem, d);
        if (!e->suspect || !e->pending || e->cancelled || e->got)
          continue;
        if (!e->rehomed &&
            atomic_load_explicit(&e->tid, memory_order_relaxed) != tid) {
          e->rehomed = true;
          EpollCancel(e);
        } else if (EpollStarved(e)) {
          EpollCancel(e);
        } else {
          shared = true;
        }
      }
    }
    pthread_mutex_unlock(&s->lock);
    if (np) {
      struct timespec zero = {0};
      if (ppoll(pfds, np, &zero, 0) == -1)
        np = 0;
    }

    int got = 0;
    pthread_mutex_lock(&s->lock);
    EpollTake(s, ents, n);
    n = 0;
    got = EpollScanReady(s, out, got, maxevents, pass);
    got = EpollScanMisc(s, out, got, maxevents, pfds, np);
    bool closed = s->closed;
    if (!got && !closed) {
      // a request that failed on the way out is ready right away
      EpollFlush(s);
      if (s->ready) {
        pthread_mutex_unlock(&s->lock);
        continue;
      }
      // a console's input handle stays signaled while it holds records,
      // and the poll() above took them all, so it's armed only when an
      // entry would report what arrives
      if (conwant && !s->conarmed &&
          NtSuccess(NtAssociateWaitCompletionPacket(
              s->conpkt, s->port, s->cin, (void *)EPOLL_KEY_CONSOLE, 0, 0, 0,
              0)))
        s->conarmed = true;
    }
    // a write end waiting for room whose reader is here is woken by
    // the reads; the slot is taken once, and the pass done again then.
    // it's let go once nothing waits for room and its packet was taken
    if (s->roomev && !s->roomarmed && (got || closed || !s->outwait)) {
      __pipe_room_unwatch_nt(s->roomev);
      s->roomev = 0;
    }
    if (!got && !closed && s->outwait && !s->outaway) {
      if (!s->roomev) {
        if ((s->roomev = __pipe_room_watch_nt())) {
          pthread_mutex_unlock(&s->lock);
          continue;
        }
      } else if (!s->roomarmed) {
        struct NtObjectAttributes oa = {sizeof(oa), 0, 0, kNtObjInherit, 0, 0};
        if (!s->roompkt &&
            !NtSuccess(NtCreateWaitCompletionPacket(&s->roompkt, kNtGenericAll,
                                                    &oa)))
          s->roompkt = 0;
        if (s->roompkt &&
            NtSuccess(NtAssociateWaitCompletionPacket(
                s->roompkt, s->port, s->roomev, (void *)EPOLL_KEY_ROOM, 0, 0,
                0, 0)))
          s->roomarmed = true;
      }
    }
    bool sliced = s->nslice > 0 || s->nwatch > 0 || shared ||
                  (s->outwait && (s->outaway || !s->roomarmed)) ||
                  (conwant && !s->conarmed);
    bool parking = !got && !closed;
    if (parking)
      atomic_fetch_add_explicit(&s->waiters, 1, memory_order_relaxed);
    pthread_mutex_unlock(&s->lock);
    if (got) {
      rc = got;
      break;
    }
    if (closed) {
      // one wakeup can be taken by a waiter along with others, so each
      // waiter that leaves passes it on to the next
      if (atomic_load_explicit(&s->waiters, memory_order_relaxed) > 0)
        PostQueuedCompletionStatus(s->port, 0, EPOLL_KEY_WAKE, 0);
      rc = ebadf();
      break;
    }
    // what's queued on the port is looked at once even when there's
    // no time left, so a zero timeout still hands out what's ready
    uint32_t ms = -1u;
    if (timeout >= 0) {
      struct timespec now = timespec_mono();
      if (timespec_cmp(now, deadline) >= 0) {
        if (parked) {
          // a changed registration cancels the request in flight, the
          // cancellation's packet is what issues the replacement, and a
          // socket that's ready answers that with one more packet. linux
          // reports a changed registration at once, so the port gets
          // another look or two while such a change is under way
          int settling = settle < 3 ? EpollSettling(s, pass) : 0;
          if (!settling) {
            atomic_fetch_sub_explicit(&s->waiters, 1, memory_order_relaxed);
            break;
          }
          settle++;
          ms = settling > 1 ? 1 : 0;
        } else {
          ms = 0;
        }
      } else {
        int64_t left = timespec_tomillis(timespec_subz(deadline, now));
        ms = left < 0xfffffffe ? left : 0xfffffffe;
      }
    }
    // only a wait that ends on the caller's deadline needs the fine tick,
    // so a long one first runs on the coarse tick until the last stretch
    bool timed = ms && ms != -1u;
    if (timed && ms > EPOLL_COARSE_MS) {
      ms -= EPOLL_COARSE_MS;
      timed = false;
    }
    if (sliced && ms > EPOLL_POLL_MS) {
      ms = EPOLL_POLL_MS;
      timed = false;
    }

    // parks on the port. a signal for this thread is posted there by
    // __sig_wake(), and one that's already queued is taken up front.
    int sig = 0;
    bool32 ok = true;
    pt->pt_event = s->port;
    pt->pt_blkmask = waitmask;
    atomic_store_explicit(&pt->pt_blocker, PT_BLOCKER_IOCP,
                          memory_order_release);
    if (_is_canceled()) {
    } else if (_weaken(__sig_get) && (sig = _weaken(__sig_get)(waitmask))) {
    } else {
      // a timed wait is a timer for the caller, so it gets the fine
      // scheduler tick that nanosleep() asks for, not the 15ms one,
      // unless the port already holds something
      if (timed && _weaken(__nt_fast_tick)) {
        ok = GetQueuedCompletionStatusEx(s->port, ents, ecap, &n, 0, false);
        if (!ok && GetLastError() == kNtWaitTimeout) {
          // in 100ns units from the deadline, since a millisecond count
          // would be rounded up after a coarse wait
          struct timespec left = timespec_subz(deadline, timespec_mono());
          int64_t due = -(int64_t)((timespec_tonanos(left) + 99) / 100);
          _weaken(__nt_fast_tick)(true);
          NtStatus st = NtRemoveIoCompletionEx(s->port, ents, ecap, &n, &due,
                                               false);
          _weaken(__nt_fast_tick)(false);
          if (st == kNtStatusSuccess) {
            ok = true;
          } else {
            ok = false;
            n = 0;
            SetLastError(st == kNtStatusTimeout ? kNtWaitTimeout
                                                : RtlNtStatusToDosError(st));
          }
        }
      } else {
        ok = GetQueuedCompletionStatusEx(s->port, ents, ecap, &n, ms, false);
      }
    }
    for (;;)
      if (atomic_exchange(&pt->pt_blocker, 0))
        break;
    atomic_fetch_sub_explicit(&s->waiters, 1, memory_order_relaxed);
    parked = true;
    if (!ok) {
      n = 0;
      if (GetLastError() != kNtWaitTimeout) {
        rc = __winerr();
        break;
      }
    }
    int handled = 0;
    if (sig)
      handled = _weaken(__sig_relay)(sig, SI_KERNEL, waitmask);
    if (_check_cancel() == -1) {
      // what the port handed over is written into the entries already
      pthread_mutex_lock(&s->lock);
      EpollTake(s, ents, n);
      pthread_mutex_unlock(&s->lock);
      rc = -1;
      break;
    }
    if (handled) {
      rc = eintr();
      break;
    }
  }
  if (pfds != small)
    free(pfds);
  if (ents != few)
    free(ents);
  return rc;
}

textwindows static int sys_epoll_wait_nt(int epfd, struct epoll_event *out,
                                        int maxevents, int timeout,
                                        const sigset_t *sigmask) {
  int rc;
  struct EpollSet *s;
  if (!__isfdopen(epfd))
    return ebadf();
  BLOCK_SIGNALS;
  pthread_mutex_lock(&g_epoll_lock);
  if ((s = EpollSetOf(epfd)))
    ++s->refs;
  pthread_mutex_unlock(&g_epoll_lock);
  if (s) {
    rc = sys_epoll_wait_nt_impl(s, out, maxevents, timeout,
                                sigmask ? *sigmask : _SigMask);
    EpollRelease(s);
  } else {
    rc = einval();
  }
  ALLOW_SIGNALS;
  return rc;
}

////////////////////////////////////////////////////////////////////////////////
// the api

/**
 * Creates epoll instance.
 *
 * @param flags may have EPOLL_CLOEXEC
 * @return epoll file descriptor, or -1 w/ errno
 * @raise EINVAL if `flags` has unknown bits
 * @raise EMFILE if too many file descriptors are open
 * @raise ENOSYS on Metal
 */
int epoll_create1(int flags) {
  int rc;
  if (flags & ~EPOLL_CLOEXEC) {
    rc = einval();
  } else if (IsLinux()) {
    rc = sys_epoll_create1(flags);
  } else if (IsWindows()) {
    rc = sys_epoll_create_nt(flags);
  } else if (IsXnu() || IsBsd()) {
    rc = sys_epoll_create_kq(flags);
  } else {
    rc = enosys();
  }
  STRACE("epoll_create1(%#x) → %d% m", flags, rc);
  return rc;
}

/**
 * Creates epoll instance.
 *
 * @param size is ignored, but must be positive
 * @return epoll file descriptor, or -1 w/ errno
 * @raise EINVAL if `size` isn't positive
 */
int epoll_create(int size) {
  if (size <= 0)
    return einval();
  return epoll_create1(0);
}

/**
 * Changes epoll interest list.
 *
 * On XNU and BSD the list is the kernel's, so adding an fd that's
 * already registered updates it rather than failing with EEXIST.
 *
 * @param epfd is the epoll file descriptor
 * @param op is EPOLL_CTL_ADD, EPOLL_CTL_MOD, or EPOLL_CTL_DEL
 * @param fd is the file descriptor to watch
 * @param ev has the events and data, ignored by EPOLL_CTL_DEL
 * @return 0 on success, or -1 w/ errno
 * @raise EBADF if `epfd` or `fd` isn't open
 * @raise EINVAL if `epfd` isn't an epoll fd, or `fd` is `epfd`
 * @raise EEXIST if `fd` was already added (Linux and Windows)
 * @raise ENOENT if `fd` wasn't added
 * @raise EFAULT if `ev` is null and `op` needs it
 */
// a regular file or a directory, which linux won't put in an epoll set.
// windows goes by the kind of fd, since fstat() says regular for some
// that cosmo makes itself, like an eventfd
static bool EpollIsFile(int fd) {
  if (IsWindows()) {
    if (!__isfdopen(fd))
      return false;
    struct Fd *f = __get_pib()->fds.p + fd;
    return f->kind == kFdZip ||
           (f->kind == kFdFile && GetFileType(f->handle) == kNtFileTypeDisk);
  }
  struct stat st;
  return !fstat(fd, &st) && (S_ISREG(st.st_mode) || S_ISDIR(st.st_mode));
}

int epoll_ctl(int epfd, int op, int fd, struct epoll_event *ev) {
  int rc;
  if (op != EPOLL_CTL_ADD && op != EPOLL_CTL_MOD && op != EPOLL_CTL_DEL) {
    rc = einval();
  } else if (op != EPOLL_CTL_DEL && !ev) {
    rc = efault();
  } else if (IsLinux()) {
    rc = sys_epoll_ctl(epfd, op, fd, ev);
  } else if (op == EPOLL_CTL_ADD && EpollIsFile(fd)) {
    rc = eperm();  // linux has no readiness for these to report
  } else if (IsWindows()) {
    rc = sys_epoll_ctl_nt(epfd, op, fd, ev);
  } else if (IsXnu() || IsBsd()) {
    rc = sys_epoll_ctl_kq(epfd, op, fd, ev);
  } else {
    rc = enosys();
  }
  STRACE("epoll_ctl(%d, %d, %d, %p) → %d% m", epfd, op, fd, ev, rc);
  return rc;
}

/**
 * Waits for events on epoll instance.
 *
 * @param epfd is the epoll file descriptor
 * @param events receives the ready registrations
 * @param maxevents is how many `events` can hold
 * @param timeout is in milliseconds; -1 waits forever
 * @param sigmask is applied for the duration of the wait, if not null
 * @return number of events, 0 on timeout, or -1 w/ errno
 * @raise EBADF if `epfd` isn't open
 * @raise EINVAL if `epfd` isn't an epoll fd, or `maxevents` isn't positive
 * @raise EINTR if a signal was delivered
 * @raise ECANCELED if thread was cancelled in masked mode
 * @cancelationpoint
 * @norestart
 */
int epoll_pwait(int epfd, struct epoll_event *events, int maxevents,
                int timeout, const sigset_t *sigmask) {
  int rc;
  BEGIN_CANCELATION_POINT;
  if (maxevents <= 0) {
    rc = einval();
  } else if (IsLinux()) {
    rc = sys_epoll_pwait(epfd, events, maxevents, timeout, sigmask, 8);
  } else if (IsWindows()) {
    rc = sys_epoll_wait_nt(epfd, events, maxevents, timeout, sigmask);
  } else if (IsXnu() || IsBsd()) {
    rc = sys_epoll_wait_kq(epfd, events, maxevents, timeout, sigmask);
  } else {
    rc = enosys();
  }
  END_CANCELATION_POINT;
  STRACE("epoll_pwait(%d, %p, %d, %d, %s) → %d% m", epfd, events, maxevents,
         timeout, DescribeSigset(0, sigmask), rc);
  return rc;
}

/**
 * Waits for events on epoll instance.
 * @see epoll_pwait()
 */
int epoll_wait(int epfd, struct epoll_event *events, int maxevents,
               int timeout) {
  return epoll_pwait(epfd, events, maxevents, timeout, 0);
}
