// POSIX message queues on xnu and windows, which have none: linux's
// semantics and limits, kept in shared files under /tmp the way
// sysvmsg.c keeps its queues. a descriptor is an eventfd (see eventfd.c)
// that's readable while the queue has messages and writable while it
// has room: on xnu a socket pair whose end in the table holds a byte or
// is filled up, on windows the eventfd's event object, signaled while
// there are messages, with poll() and epoll asking __mq_full() about
// room. a thread of the process keeps that true as other processes send
// and receive. the files are open to every user and the permission bits
// are checked here, which is no security boundary
#include "libc/atomic.h"
#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/mqueue.h"
#include "libc/calls/sig.internal.h"
#include "libc/calls/struct/sigevent.h"
#include "libc/calls/struct/sigset.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/struct/timespec.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/cosmo.h"
#include "libc/cosmotime.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/kprintf.h"
#include "libc/limits.h"
#include "libc/mem/mem.h"
#include "libc/calls/struct/sigval.internal.h"
#include "libc/nt/events.h"
#include "libc/nt/files.h"
#include "libc/nt/runtime.h"
#include "libc/nt/synchronization.h"
#include "libc/runtime/runtime.h"
#include "libc/stdio/stdio.h"
#include "libc/sock/internal.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/clock.h"
#include "libc/sysv/consts/efd.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/consts/map.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/prot.h"
#include "libc/sysv/consts/sicode.h"
#include "libc/sysv/errfuns.h"
#include "libc/thread/thread.h"
#include "libc/thread/tls.h"

// linux's defaults: /proc/sys/fs/mqueue and the hard caps above them
#define MSG_MAX         10
#define MSGSIZE_MAX     8192
#define HARD_MSGMAX     65536
#define HARD_MSGSIZEMAX (16 * 1024 * 1024)
#define MQ_PRIO_MAX     32768
#define MQ_BYTES_MAX    819200  // RLIMIT_MSGQUEUE

#define DIR   "/tmp/.ape-mqueue"
#define MAGIC 0x4d515545

#define MSG_DONTWAIT_BSD 0x80
#define SO_RCVBUF_BSD    0x1002
#define SO_NREAD_BSD     0x1020

struct Head {
  uint32_t magic;
  atomic_int lock;    // the pid holding it, 0 none
  atomic_int change;  // bumped by whatever a waiter waits for
  int uid, gid, mode;
  int rwait;          // receivers blocked
  int npid;           // mq_notify(): the pid registered, 0 none
  int nkind;          // its sigev_notify
  int nsigno;
  int64_t nvalue;
  int64_t maxmsg, msgsize, curmsgs;
  uint64_t qsize;     // bytes queued
  uint64_t nextseq;
};

// a message slot; the slots follow the head, and their texts the slots
struct Slot {
  uint32_t used, prio;
  uint64_t len, seq;
};

// an open description, shared by the entries dup() made of it
struct Desc {
  struct Desc *next;
  int refs;
  int self, peer;  // xnu: our own copies of the table's end and its peer
  int64_t event;   // windows: our own handle of the eventfd's event
  int acc;         // O_RDONLY, O_WRONLY or O_RDWR
  struct Head *h;
  size_t size;
  bool readable, full;
  long pos;        // where read() of the status line stands
};

static struct Desc *g_descs;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static atomic_int *g_any;  // bumped on every change of any queue
static int g_watcher;      // the pid whose watcher thread runs
static uint64_t g_tags;

static bool Alive(int pid) {
  int e = errno;
  bool r = (IsWindows() ? kill(pid, 0) : sys_kill(pid, 0, 1)) != -1 ||
           errno == EPERM;
  errno = e;
  return r;
}

static void Lock(atomic_int *l) {
  int me = getpid();
  for (;;) {
    int owner = 0;
    if (atomic_compare_exchange_weak_explicit(l, &owner, me,
                                              memory_order_acquire,
                                              memory_order_relaxed))
      return;
    if (owner && owner != me && !Alive(owner))
      atomic_compare_exchange_strong_explicit(l, &owner, 0,
                                              memory_order_relaxed,
                                              memory_order_relaxed);
    pthread_pause_np();
  }
}

static void Unlock(atomic_int *l) {
  atomic_store_explicit(l, 0, memory_order_release);
}

static void Dirs(void) {
  int e = errno;
  if (mkdir(DIR, 01777) != -1)
    chmod(DIR, 01777);
  if (mkdir(DIR "/q", 01777) != -1)
    chmod(DIR "/q", 01777);
  if (mkdir(DIR "/t", 01777) != -1)
    chmod(DIR "/t", 01777);
  errno = e;
}

static atomic_int *Any(void) {
  if (g_any)
    return g_any;
  int fd = open(DIR "/change", O_RDWR | O_CREAT | O_CLOEXEC, 0666);
  if (fd == -1)
    return 0;
  fchmod(fd, 0666);
  void *p = MAP_FAILED;
  if (ftruncate(fd, 4096) != -1)
    p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  close(fd);
  if (p != MAP_FAILED)
    g_any = p;
  return g_any;
}

static void Changed(struct Head *h) {
  atomic_fetch_add_explicit(&h->change, 1, memory_order_release);
  cosmo_futex_wake(&h->change, INT_MAX, PTHREAD_PROCESS_SHARED);
  if (g_any) {
    atomic_fetch_add_explicit(g_any, 1, memory_order_release);
    cosmo_futex_wake(g_any, INT_MAX, PTHREAD_PROCESS_SHARED);
  }
}

static struct Slot *Slots(struct Head *h) {
  return (struct Slot *)(h + 1);
}

static char *Text(struct Head *h, int64_t i) {
  return (char *)(Slots(h) + h->maxmsg) + i * h->msgsize;
}

static size_t SizeFor(int64_t maxmsg, int64_t msgsize) {
  return (sizeof(struct Head) + maxmsg * (sizeof(struct Slot) + msgsize) +
          4095) & -4096;
}

// the caller's end holds a byte while the queue has messages, and its
// peer is filled while the queue is full, see eventfd_fill()
static void Sync(struct Desc *d) {
  struct Head *h = d->h;
  int64_t n = h->curmsgs;
  bool readable = n > 0, full = n >= h->maxmsg;
  int e = errno;
  if (IsWindows()) {
    if (readable != d->readable) {
      if (readable)
        SetEvent(d->event);
      else
        ResetEvent(d->event);
      d->readable = readable;
    }
    d->full = full;
    errno = e;
    return;
  }
  if (readable != d->readable) {
    if (readable) {
      sys_write(d->peer, "", 1);
    } else {
      char buf[64];
      while (sys_recvfrom(d->self, buf, sizeof(buf), MSG_DONTWAIT_BSD, 0, 0) >
             0) {
      }
    }
    d->readable = readable;
  }
  if (full != d->full) {
    if (full) {
      static const char junk[1024];
      for (;;) {
        int rcvbuf = 0, nread = 0;
        uint32_t len = sizeof(rcvbuf);
        if (sys_getsockopt(d->peer, 0xffff, SO_RCVBUF_BSD, &rcvbuf, &len) ==
            -1)
          break;
        len = sizeof(nread);
        if (sys_getsockopt(d->peer, 0xffff, SO_NREAD_BSD, &nread, &len) == -1)
          break;
        int space = rcvbuf - nread;
        if (space <= 0)
          break;
        size_t k = space < (int)sizeof(junk) ? space : sizeof(junk);
        if (sys_sendto(d->self, junk, k, MSG_DONTWAIT_BSD, 0, 0) <= 0)
          break;
      }
    } else {
      char buf[1024];
      while (sys_read(d->peer, buf, sizeof(buf)) > 0) {
      }
    }
    d->full = full;
  }
  errno = e;
}

static void SyncAll(void) {
  pthread_mutex_lock(&g_lock);
  for (struct Desc *d = g_descs; d; d = d->next)
    Sync(d);
  pthread_mutex_unlock(&g_lock);
}

// keeps this process's descriptors in step with other processes' sends
// and receives; the slice is for a waker that died before waking
static void *Watch(void *arg) {
  atomic_int *any = arg;
  for (;;) {
    int seen = atomic_load_explicit(any, memory_order_acquire);
    SyncAll();
    struct timespec until =
        timespec_add(timespec_mono(), timespec_frommillis(1000));
    cosmo_futex_wait(any, seen, PTHREAD_PROCESS_SHARED, CLOCK_MONOTONIC,
                     &until);
  }
  return 0;
}

static void StartWatcher(void) {
  atomic_int *any = Any();
  int me = getpid();
  if (!any || g_watcher == me)
    return;
  g_watcher = me;
  pthread_t t;
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  pthread_attr_setstacksize(&attr, 65536);
  sigset_t all, old;
  sigfillset(&all);
  pthread_sigmask(SIG_SETMASK, &all, &old);
  if (pthread_create(&t, &attr, Watch, any))
    g_watcher = 0;
  pthread_sigmask(SIG_SETMASK, &old, 0);
  pthread_attr_destroy(&attr);
}

static void Forked(void) {
  pthread_mutex_init(&g_lock, 0);
  if (g_descs)
    StartWatcher();
}

static void Atfork(void) {
  pthread_atfork(0, 0, Forked);
}

static bool InGroup(int gid) {
  if ((int)getegid() == gid)
    return true;
  uint32_t groups[64];
  int n = getgroups(64, groups);
  for (int i = 0; i < n; ++i)
    if ((int)groups[i] == gid)
      return true;
  return false;
}

// `want` of 4 to read, 2 to write
static bool Allowed(struct Head *h, int want) {
  int uid = geteuid(), mode = h->mode;
  if (!uid)
    return true;
  if (uid == h->uid)
    mode >>= 6;
  else if (InGroup(h->gid))
    mode >>= 3;
  return (mode & want) == want;
}

static int Want(int acc) {
  return acc == O_RDONLY ? 4 : acc == O_WRONLY ? 2 : 6;
}

// the queue's file for a name past its slash, or -1 with errno
static int QueuePath(const char *kname, char *buf, size_t size) {
  size_t n = strlen(kname);
  if (!n)
    return enoent();
  if (n > NAME_MAX)
    return enametoolong();
  if (strchr(kname, '/') || !strcmp(kname, ".") || !strcmp(kname, ".."))
    return eacces();
  ksnprintf(buf, size, DIR "/q/%s", kname);
  return 0;
}

static struct Head *Map(int fd, size_t *size) {
  struct stat st;
  if (fstat(fd, &st) == -1 || st.st_size < (int64_t)sizeof(struct Head)) {
    errno = ENOENT;
    return 0;
  }
  void *p = mmap(0, st.st_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (p == MAP_FAILED)
    return 0;
  struct Head *h = p;
  if (h->magic != MAGIC || SizeFor(h->maxmsg, h->msgsize) > (size_t)st.st_size) {
    munmap(p, st.st_size);
    errno = ENOENT;
    return 0;
  }
  *size = st.st_size;
  return h;
}

// a new queue's file, made under another name and linked into place
// once filled in. returns 1 made, 0 there already, -1 with errno
static int Create(const char *path, unsigned mode, struct mq_attr *attr) {
  int64_t maxmsg = MSG_MAX, msgsize = MSGSIZE_MAX;
  if (attr) {
    maxmsg = attr->mq_maxmsg;
    msgsize = attr->mq_msgsize;
    if (maxmsg <= 0 || msgsize <= 0)
      return einval();
    if (geteuid() ? maxmsg > MSG_MAX || msgsize > MSGSIZE_MAX
                  : maxmsg > HARD_MSGMAX || msgsize > HARD_MSGSIZEMAX)
      return einval();
  }
  if (maxmsg * (msgsize + (int64_t)sizeof(void *)) > MQ_BYTES_MAX)
    return emfile();
  char tmp[64];
  ksnprintf(tmp, sizeof(tmp), DIR "/t/%d.%lu", getpid(),
            atomic_fetch_add(&g_tags, 1));
  int fd = open(tmp, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (fd == -1)
    return -1;
  size_t size = SizeFor(maxmsg, msgsize);
  void *p = MAP_FAILED;
  if (ftruncate(fd, size) != -1)
    p = mmap(0, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (p == MAP_FAILED) {
    close(fd);
    unlink(tmp);
    return enospc();
  }
  unsigned mask = umask(0);
  umask(mask);
  struct Head *h = p;
  h->uid = geteuid();
  h->gid = getegid();
  h->mode = mode & 0777 & ~mask;
  h->maxmsg = maxmsg;
  h->msgsize = msgsize;
  h->magic = MAGIC;
  munmap(p, size);
  fchmod(fd, 0666);
  close(fd);
  int rc = link(tmp, path) != -1 ? 1 : errno == EEXIST ? 0 : -1;
  unlink(tmp);
  return rc;
}

mqd_t __mq_open_xnu(const char *kname, int oflag, unsigned mode,
                    struct mq_attr *attr) {
  char path[PATH_MAX];
  int acc = oflag & O_ACCMODE;
  if (acc == O_ACCMODE)
    return einval();
  if (QueuePath(kname, path, sizeof(path)) == -1)
    return -1;
  Dirs();
  if (!Any())
    return enospc();
  bool made = false;
  int fd;
  for (;;) {
    if ((fd = open(path, O_RDWR | O_CLOEXEC)) != -1)
      break;
    if (errno != ENOENT || !(oflag & O_CREAT))
      return -1;
    int rc = Create(path, mode, attr);
    if (rc == -1)
      return -1;
    if (rc == 1)
      made = true;
    else if (oflag & O_EXCL)
      return eexist();
  }
  if (!made && (oflag & O_CREAT) && (oflag & O_EXCL)) {
    close(fd);
    return eexist();
  }
  size_t size;
  struct Head *h = Map(fd, &size);
  close(fd);
  if (!h)
    return -1;
  if (!made && !Allowed(h, Want(acc))) {
    munmap(h, size);
    return eacces();
  }
  struct Desc *d;
  if (!(d = calloc(1, sizeof(*d)))) {
    munmap(h, size);
    return -1;
  }
  int mqd = __eventfd_emu(0, EFD_CLOEXEC | (oflag & O_NONBLOCK ? EFD_NONBLOCK : 0));
  if (mqd == -1) {
    munmap(h, size);
    free(d);
    return -1;
  }
  struct Fd *f = __get_pib()->fds.p + mqd;
  d->refs = 1;
  d->acc = acc;
  d->h = h;
  d->size = size;
  if (IsWindows()) {
    d->self = d->peer = -1;
    if (!DuplicateHandle(GetCurrentProcess(), f->handle, GetCurrentProcess(),
                         &d->event, 0, false, kNtDuplicateSameAccess)) {
      close(mqd);
      munmap(h, size);
      free(d);
      return enomem();
    }
  } else {
    d->self = sys_dup(mqd);
    d->peer = sys_dup(f->evpeer);
    __sys_fcntl(d->self, F_SETFD, FD_CLOEXEC);
    __sys_fcntl(d->peer, F_SETFD, FD_CLOEXEC);
  }
  pthread_mutex_lock(&g_lock);
  d->next = g_descs;
  g_descs = d;
  Sync(d);
  pthread_mutex_unlock(&g_lock);
  f->mqueue = d;
  f->evflags |= __EFD_MQUEUE;
  static pthread_once_t once = PTHREAD_ONCE_INIT;
  pthread_once(&once, Atfork);
  StartWatcher();
  return mqd;
}

int __mq_unlink_xnu(const char *kname) {
  char path[PATH_MAX];
  if (QueuePath(kname, path, sizeof(path)) == -1)
    return -1;
  // the directory is sticky: someone else's queue is EPERM
  if (unlink(path) == -1)
    return errno == EPERM ? eacces() : -1;
  return 0;
}

void __mq_ref_xnu(struct Fd *f) {
  struct Desc *d = f->mqueue;
  pthread_mutex_lock(&g_lock);
  ++d->refs;
  pthread_mutex_unlock(&g_lock);
}

// linux's mqueue_flush_file(): any close by the process registered for
// notification takes the registration away, whichever descriptor it was
void __mq_close_xnu(struct Fd *f) {
  struct Desc *d = f->mqueue;
  f->mqueue = 0;
  f->evflags &= ~__EFD_MQUEUE;
  if (!d)
    return;
  struct Head *h = d->h;
  BLOCK_SIGNALS;
  Lock(&h->lock);
  if (h->npid == getpid())
    h->npid = 0;
  Unlock(&h->lock);
  ALLOW_SIGNALS;
  pthread_mutex_lock(&g_lock);
  if (--d->refs) {
    pthread_mutex_unlock(&g_lock);
    return;
  }
  for (struct Desc **p = &g_descs; *p; p = &(*p)->next)
    if (*p == d) {
      *p = d->next;
      break;
    }
  pthread_mutex_unlock(&g_lock);
  if (IsWindows()) {
    CloseHandle(d->event);
  } else {
    sys_close(d->self);
    sys_close(d->peer);
  }
  munmap(h, d->size);
  free(d);
}

static struct Desc *Get(int mqd) {
  struct Fd *f = __get_pib()->fds.p + mqd;
  if (!__isfdkind(mqd, kFdEvent) || !(f->evflags & __EFD_MQUEUE) ||
      !f->mqueue) {
    errno = EBADF;
    return 0;
  }
  return f->mqueue;
}

static bool NonBlocking(int mqd) {
  return __get_pib()->fds.p[mqd].flags & O_NONBLOCK;
}

static bool BadTime(const struct timespec *abs) {
  return abs && (abs->tv_nsec < 0 || abs->tv_nsec >= 1000000000);
}

// waits for a change of the queue, unlocked and with the caller's signal
// mask `m` meanwhile, until `abs` on the realtime clock if given.
// returns 0 locked to look again, or -1 with errno ETIMEDOUT or EINTR,
// unlocked
static int Wait(struct Head *h, sigset_t m, const struct timespec *abs) {
  struct timespec until =
      timespec_add(timespec_mono(), timespec_frommillis(100));
  if (abs) {
    struct timespec left = timespec_sub(*abs, timespec_real());
    if (timespec_cmp(left, timespec_zero) <= 0) {
      Unlock(&h->lock);
      return etimedout();
    }
    struct timespec end = timespec_add(timespec_mono(), left);
    if (timespec_cmp(end, until) < 0)
      until = end;
  }
  int seen = atomic_load_explicit(&h->change, memory_order_acquire);
  Unlock(&h->lock);
  // a handler that runs as the mask opens is an interruption too, see
  // rtsig-xnu.c
  struct CosmoTib *tib = __get_tls();
  unsigned long ran =
      atomic_load_explicit(&tib->tib_sigpending, memory_order_relaxed);
  __sig_unblock(m);
  int rc = atomic_load_explicit(&tib->tib_sigpending, memory_order_relaxed) !=
                   ran
               ? -EINTR
               : cosmo_futex_wait(&h->change, seen, PTHREAD_PROCESS_SHARED,
                                  CLOCK_MONOTONIC, &until);
  __sig_block();
  if (rc == -EINTR)
    return eintr();
  Lock(&h->lock);
  return 0;
}

static void Notify(int pid, int kind, int signo, int64_t value) {
  if (kind != SIGEV_SIGNAL || !signo)
    return;
  union sigval v = {.sival_ptr = (void *)(intptr_t)value};
  int e = errno;
  if (IsWindows() && pid == getpid())
    __sigqueue(pid, signo, v, SI_MESGQ);
  else if (!IsWindows() && signo >= 33)
    __rtsig_send_xnu(pid, 0, signo, SI_MESGQ, getpid(), getuid(), v);
  else
    kill(pid, signo);
  errno = e;
}

int __mq_timedsend_xnu(mqd_t mqd, const char *msg, size_t len, unsigned prio,
                       const struct timespec *abs) {
  if (prio >= MQ_PRIO_MAX || BadTime(abs))
    return einval();
  struct Desc *d;
  if (!(d = Get(mqd)))
    return -1;
  if (d->acc == O_RDONLY)
    return ebadf();
  struct Head *h = d->h;
  if (len > (size_t)h->msgsize)
    return emsgsize();
  int npid = 0, nkind = 0, nsigno = 0;
  int64_t nvalue = 0;
  sigset_t m = __sig_block();
  Lock(&h->lock);
  while (h->curmsgs >= h->maxmsg) {
    if (NonBlocking(mqd)) {
      Unlock(&h->lock);
      __sig_unblock(m);
      return eagain();
    }
    if (Wait(h, m, abs) == -1) {
      __sig_unblock(m);
      return -1;
    }
  }
  int64_t i = 0;
  while (Slots(h)[i].used)
    ++i;
  struct Slot *s = Slots(h) + i;
  memcpy(Text(h, i), msg, len);
  s->prio = prio;
  s->len = len;
  s->seq = h->nextseq++;
  s->used = 1;
  if (!h->curmsgs++ && !h->rwait && h->npid) {
    if (Alive(h->npid)) {
      npid = h->npid;
      nkind = h->nkind;
      nsigno = h->nsigno;
      nvalue = h->nvalue;
    }
    h->npid = 0;
  }
  h->qsize += len;
  Changed(h);
  Unlock(&h->lock);
  __sig_unblock(m);
  if (npid)
    Notify(npid, nkind, nsigno, nvalue);
  SyncAll();
  return 0;
}

ssize_t __mq_timedreceive_xnu(mqd_t mqd, char *buf, size_t len,
                              unsigned *prio, const struct timespec *abs) {
  if (BadTime(abs))
    return einval();
  struct Desc *d;
  if (!(d = Get(mqd)))
    return -1;
  if (d->acc == O_WRONLY)
    return ebadf();
  struct Head *h = d->h;
  if (len < (size_t)h->msgsize)
    return emsgsize();
  sigset_t m = __sig_block();
  Lock(&h->lock);
  while (!h->curmsgs) {
    if (NonBlocking(mqd)) {
      Unlock(&h->lock);
      __sig_unblock(m);
      return eagain();
    }
    ++h->rwait;
    int rc = Wait(h, m, abs);
    if (rc == -1) {
      Lock(&h->lock);
      --h->rwait;
      Unlock(&h->lock);
      __sig_unblock(m);
      return -1;
    }
    --h->rwait;
  }
  int64_t best = -1;
  for (int64_t i = 0; i < h->maxmsg; ++i) {
    struct Slot *s = Slots(h) + i;
    if (!s->used)
      continue;
    struct Slot *b = Slots(h) + best;
    if (best == -1 || s->prio > b->prio || (s->prio == b->prio && s->seq < b->seq))
      best = i;
  }
  struct Slot *s = Slots(h) + best;
  size_t n = s->len;
  memcpy(buf, Text(h, best), n);
  if (prio)
    *prio = s->prio;
  s->used = 0;
  --h->curmsgs;
  h->qsize -= n;
  Changed(h);
  Unlock(&h->lock);
  __sig_unblock(m);
  SyncAll();
  return n;
}

int __mq_getsetattr_xnu(mqd_t mqd, const struct mq_attr *set,
                        struct mq_attr *old) {
  struct Desc *d;
  if (!(d = Get(mqd)))
    return -1;
  if (set && (set->mq_flags & ~O_NONBLOCK))
    return einval();
  if (old) {
    struct Head *h = d->h;
    bzero(old, sizeof(*old));
    old->mq_flags = NonBlocking(mqd) ? O_NONBLOCK : 0;
    old->mq_maxmsg = h->maxmsg;
    old->mq_msgsize = h->msgsize;
    old->mq_curmsgs = h->curmsgs;
  }
  if (set) {
    int fl = fcntl(mqd, F_GETFL);
    if (fl == -1 ||
        fcntl(mqd, F_SETFL, (fl & ~O_NONBLOCK) | (set->mq_flags & O_NONBLOCK)) ==
            -1)
      return -1;
  }
  return 0;
}

int __mq_notify_xnu(mqd_t mqd, const struct sigevent *sev) {
  struct Desc *d;
  if (!(d = Get(mqd)))
    return -1;
  if (sev) {
    if (sev->sigev_notify != SIGEV_NONE && sev->sigev_notify != SIGEV_SIGNAL &&
        sev->sigev_notify != SIGEV_THREAD)
      return einval();
    if (sev->sigev_notify == SIGEV_THREAD)
      return enotsup();
    if (sev->sigev_notify == SIGEV_SIGNAL &&
        (sev->sigev_signo <= 0 || sev->sigev_signo > 64))
      return einval();
  }
  struct Head *h = d->h;
  int rc = 0, me = getpid();
  BLOCK_SIGNALS;
  Lock(&h->lock);
  if (h->npid && !Alive(h->npid))
    h->npid = 0;
  if (!sev) {
    if (h->npid == me)
      h->npid = 0;
  } else if (h->npid) {
    rc = ebusy();
  } else {
    h->npid = me;
    h->nkind = sev->sigev_notify;
    h->nsigno = sev->sigev_notify == SIGEV_SIGNAL ? sev->sigev_signo : 0;
    h->nvalue = (intptr_t)sev->sigev_value.sival_ptr;
  }
  Unlock(&h->lock);
  ALLOW_SIGNALS;
  return rc;
}

/**
 * Whether a message queue's descriptor has no room, which poll() and
 * epoll on windows call not writable.
 */
bool __mq_full(struct Fd *f) {
  struct Desc *d = f->mqueue;
  return d && d->h->curmsgs >= d->h->maxmsg;
}

// read() of a descriptor: the line linux's mqueue files read as
ssize_t __mq_read_xnu(int fd, struct Fd *f, void *buf, size_t size) {
  struct Desc *d = f->mqueue;
  struct Head *h = d->h;
  char line[96];
  int notify = h->npid ? h->nkind : 0;
  int signo = h->npid && h->nkind == SIGEV_SIGNAL ? h->nsigno : 0;
  int n = snprintf(line, sizeof(line),
                    "QSIZE:%-10lu NOTIFY:%-5d SIGNO:%-5d NOTIFY_PID:%-6d\n",
                    h->qsize, notify, signo, h->npid);
  pthread_mutex_lock(&g_lock);
  long pos = d->pos;
  size_t k = pos < n ? n - pos : 0;
  if (k > size)
    k = size;
  memcpy(buf, line + pos, k);
  d->pos += k;
  pthread_mutex_unlock(&g_lock);
  return k;
}
