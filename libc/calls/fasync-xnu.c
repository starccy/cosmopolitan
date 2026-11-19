// F_SETOWN, F_SETSIG and O_ASYNC on xnu. the kernel signals a pipe's
// owner as a process group and never says which fd, so owners are kept
// here and the kernel's stays 0. an entry is a file as xnu's fstat
// numbers it, which every dup of a descriptor shares; a host thread
// waits on a kqueue for the entries that have an owner and O_ASYNC on,
// and sends the signal with si_fd and si_band queued for it
#include "libc/atomic.h"
#include "libc/calls/calls.h"
#include "libc/calls/fasync.internal.h"
#include "libc/calls/internal.h"
#include "libc/calls/sig.internal.h"
#include "libc/calls/struct/metastat.internal.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/calls/syscall_support-sysv.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/dll.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/weaken.h"
#include "libc/limits.h"
#include "libc/runtime/syslib.internal.h"
#include "libc/sock/struct/pollfd.h"
#include "libc/sock/struct/pollfd.internal.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/poll.h"
#include "libc/sysv/consts/s.h"
#include "libc/sysv/consts/sicode.h"
#include "libc/sysv/consts/sig.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/thread/posixthread.internal.h"
#include "libc/thread/thread.h"
#include "libc/thread/tls.h"

#define kFasyncMax 64

#define XEVFILT_READ  (-1)
#define XEVFILT_WRITE (-2)
#define XEV_ADD       0x0001
#define XEV_DELETE    0x0002
#define XEV_CLEAR     0x0020

struct KeventXnu {
  uint64_t ident;
  int16_t filter;
  uint16_t flags;
  uint32_t fflags;
  int64_t data;
  uint64_t udata;
};

struct Fasync {
  int64_t ino;  // 0 when the slot is free
  int32_t dev;
  char owntype;  // F_OWNER_TID, F_OWNER_PID, F_OWNER_PGRP, or -1 for none
  char filter;   // what the kqueue watches: 0 nothing, else XEVFILT_*
  char skip;     // events to drop: the one the filter fires as it's added
  int owner;
  int sig;     // 0 for SIGIO
  int fafd;    // the fd O_ASYNC was set through, -1 while it's off
  int watchfd; // the fd the kqueue watches
};

static struct Fasync g_fasync[kFasyncMax];
static atomic_int g_fasync_lock;
static atomic_int g_used;
static int g_kq = -1;
static int g_kqpid;

static void lock(void) {
  while (atomic_exchange_explicit(&g_fasync_lock, 1, memory_order_acquire))
    pthread_pause_np();
}

static void unlock(void) {
  atomic_store_explicit(&g_fasync_lock, 0, memory_order_release);
}

static bool ident(int fd, int32_t *dev, int64_t *ino, int *mode) {
  union metastat ms;
  struct stat st;
  int e = errno;
  if (__sys_fstat(fd, &ms) == -1) {
    errno = e;
    return false;
  }
  __stat2cosmo(&st, &ms);
  *dev = st.st_dev;
  *ino = st.st_ino ? st.st_ino : -1;
  if (mode)
    *mode = st.st_mode;
  return true;
}

static struct Fasync *find(int32_t dev, int64_t ino, bool make) {
  struct Fasync *free = 0;
  for (int i = 0; i < kFasyncMax; ++i) {
    struct Fasync *e = g_fasync + i;
    if (e->ino == ino && e->dev == dev)
      return e;
    if (!e->ino && !free)
      free = e;
  }
  if (!make || !free)
    return 0;
  free->ino = ino;
  free->dev = dev;
  free->owntype = -1;
  free->filter = 0;
  free->skip = 0;
  free->owner = 0;
  free->sig = 0;
  free->fafd = -1;
  free->watchfd = -1;
  atomic_fetch_add(&g_used, 1);
  return free;
}

static void release(struct Fasync *e) {
  e->ino = 0;
  atomic_fetch_sub(&g_used, 1);
}

static bool is_own_thread(int tid) {
  bool found = false;
  _pthread_lock();
  for (struct Dll *d = dll_first(_pthread_list); d;
       d = dll_next(_pthread_list, d))
    if (_pthread_tid(POSIXTHREAD_CONTAINER(d)) == tid) {
      found = true;
      break;
    }
  _pthread_unlock();
  return found;
}

static void deliver(struct Fasync e, int code, int band) {
  int sig = e.sig ? e.sig : SIGIO;
  int pid = __get_pib()->pid;
  if (e.owntype == F_OWNER_TID) {
    struct PosixThread *pt = 0;
    _pthread_lock();
    for (struct Dll *d = dll_first(_pthread_list); d;
         d = dll_next(_pthread_list, d))
      if (_pthread_tid(POSIXTHREAD_CONTAINER(d)) == e.owner) {
        pt = POSIXTHREAD_CONTAINER(d);
        _pthread_ref(pt);
        break;
      }
    _pthread_unlock();
    if (pt) {
      if (e.sig)
        __sig_queue_poll(sig, code, e.fafd, band);
      if (_weaken(pthread_kill))
        _weaken(pthread_kill)((pthread_t)pt, sig);
      _pthread_unref(pt);
      return;
    }
  }
  int to = e.owntype == F_OWNER_PGRP ? -e.owner : e.owner;
  bool self = e.owntype == F_OWNER_PGRP ? e.owner == sys_getpgid(0)
                                        : e.owner == pid;
  if (self && e.sig)
    __sig_queue_poll(sig, code, e.fafd, band);
  sys_kill(to, __linux2sig(sig), 1);
}

dontinstrument static void *Watcher(void *arg) {
  struct CosmoTib tls;
  __bootstrap_tls(&tls, __builtin_frame_address(0));
  uint32_t all = -1;
  __syslib->__pthread_sigmask(3 /* SIG_SETMASK */, &all, 0);
  int kq = (intptr_t)arg;
  for (;;) {
    struct KeventXnu ev[8];
    int n = sys_kevent(kq, 0, 0, ev, 8, 0);
    if (n == -1) {
      if (errno == EINTR)
        continue;
      break;
    }
    for (int i = 0; i < n; ++i) {
      struct Fasync *e = g_fasync + ev[i].udata;
      struct Fasync copy;
      bool hit = false;
      lock();
      if (e->ino && e->watchfd == (int)ev[i].ident &&
          e->filter == ev[i].filter) {
        if (e->skip) {
          --e->skip;
        } else {
          copy = *e;
          hit = true;
        }
      }
      unlock();
      if (!hit)
        continue;
      if (ev[i].filter == XEVFILT_READ)
        deliver(copy, POLL_IN, POLLIN | POLLRDNORM);
      else
        deliver(copy, POLL_OUT, POLLOUT | POLLWRNORM | POLLWRBAND);
    }
  }
  return 0;
}

// the kqueue of this process, its thread started
static int kq(void) {
  int pid = __get_pib()->pid;
  if (g_kq != -1 && g_kqpid == pid)
    return g_kq;
  int q = sys_kqueue();
  if (q == -1)
    return -1;
  __sys_fcntl(q, F_SETFD, FD_CLOEXEC);
  uintptr_t t;
  if (!__syslib || __syslib->__pthread_create(&t, 0, Watcher,
                                               (void *)(intptr_t)q)) {
    sys_close(q);
    return -1;
  }
  g_kq = q;
  g_kqpid = pid;
  return q;
}

static void unwatch(struct Fasync *e) {
  if (!e->filter)
    return;
  if (g_kq != -1 && g_kqpid == __get_pib()->pid) {
    struct KeventXnu ev = {e->watchfd, e->filter, XEV_DELETE};
    sys_kevent(g_kq, &ev, 1, 0, 0, 0);
  }
  e->filter = 0;
  e->watchfd = -1;
}

// watches fd for e when it has an owner and O_ASYNC; a pipe's write end
// hears of room, everything else of data. a file's fasync is nothing
static void rewatch(struct Fasync *e, int fd) {
  unwatch(e);
  if (e->fafd == -1 || e->owntype == -1 || e->owner == 0)
    return;
  int32_t dev;
  int64_t ino;
  int mode;
  if (!ident(fd, &dev, &ino, &mode))
    return;
  if (!S_ISFIFO(mode) && !S_ISSOCK(mode) && !S_ISCHR(mode))
    return;
  int acc = __sys_fcntl(fd, F_GETFL, 0) & 3;
  int filter = S_ISFIFO(mode) && acc == 1 ? XEVFILT_WRITE : XEVFILT_READ;
  int q = kq();
  if (q == -1)
    return;
  struct pollfd p = {fd, filter == XEVFILT_READ ? POLLIN : POLLOUT};
  int e0 = errno;
  bool ready = __sys_poll(&p, 1, 0) == 1 && (p.revents & p.events);
  struct KeventXnu ev = {fd, filter, XEV_ADD | XEV_CLEAR, 0, 0, e - g_fasync};
  if (sys_kevent(q, &ev, 1, 0, 0, 0) == -1) {
    errno = e0;
    return;
  }
  errno = e0;
  e->filter = filter;
  e->skip = ready;
  e->watchfd = fd;
}

static int setown(int fd, int type, int id) {
  int32_t dev;
  int64_t ino;
  if (!ident(fd, &dev, &ino, 0))
    return ebadf();
  if (id && (id < 0 || id == INT_MAX ||
             (!(type != F_OWNER_PGRP &&
                (id == __get_pib()->pid || is_own_thread(id))) &&
              sys_kill(type == F_OWNER_PGRP ? -id : id, 0, 1) == -1 &&
              errno == ESRCH)))
    return esrch();
  lock();
  struct Fasync *e = find(dev, ino, !!id);
  if (!id) {
    if (e) {
      e->owntype = -1;
      e->owner = 0;
      unwatch(e);
    }
    unlock();
    return 0;
  }
  if (!e) {
    unlock();
    return enomem();
  }
  e->owntype = type;
  e->owner = id;
  if (e->fafd != -1 && !e->filter)
    rewatch(e, fd);
  unlock();
  return 0;
}

int __fasync_fcntl_xnu(int fd, int cmd, uintptr_t arg) {
  if (__sys_fcntl(fd, F_GETFD, 0) == -1)
    return -1;
  if (cmd == F_SETOWN) {
    int who = (int)arg;
    if (who == INT_MIN)
      return einval();
    if (who < 0)
      return setown(fd, F_OWNER_PGRP, -who);
    return setown(fd, F_OWNER_PID, who);
  }
  if (cmd == F_SETOWN_EX) {
    struct f_owner_ex *o = (struct f_owner_ex *)arg;
    if (kisdangerous(o))
      return efault();
    if (o->type != F_OWNER_TID && o->type != F_OWNER_PID &&
        o->type != F_OWNER_PGRP)
      return einval();
    return setown(fd, o->type, o->pid);
  }
  int32_t dev;
  int64_t ino;
  if (!ident(fd, &dev, &ino, 0))
    return ebadf();
  if (cmd == F_GETOWN_EX) {
    struct f_owner_ex *o = (struct f_owner_ex *)arg;
    if (kisdangerous(o))
      return efault();
    lock();
    struct Fasync *e = find(dev, ino, false);
    if (e && e->owntype != -1) {
      o->type = e->owntype;
      o->pid = e->owner;
    } else {
      o->type = F_OWNER_PID;
      o->pid = 0;
    }
    unlock();
    return 0;
  }
  if (cmd == F_GETOWN) {
    int who = 0;
    lock();
    struct Fasync *e = find(dev, ino, false);
    if (e && e->owntype != -1)
      who = e->owntype == F_OWNER_PGRP ? -e->owner : e->owner;
    unlock();
    return who;
  }
  if (cmd == F_SETSIG) {
    int sig = (int)arg;
    if (sig < 0 || sig > 64)
      return einval();
    lock();
    struct Fasync *e = find(dev, ino, !!sig);
    if (e)
      e->sig = sig;
    unlock();
    return e || !sig ? 0 : enomem();
  }
  if (cmd == F_GETSIG) {
    int sig = 0;
    lock();
    struct Fasync *e = find(dev, ino, false);
    if (e)
      sig = e->sig;
    unlock();
    return sig;
  }
  return einval();
}

// O_ASYNC went on or off through fd. the first fd to turn it on is the
// one a signal names, until it's turned off again
void __fasync_toggle_xnu(int fd, bool on) {
  int32_t dev;
  int64_t ino;
  if (!ident(fd, &dev, &ino, 0))
    return;
  lock();
  struct Fasync *e = find(dev, ino, on);
  if (e) {
    if (on) {
      if (e->fafd == -1)
        e->fafd = fd;
      if (!e->filter)
        rewatch(e, fd);
    } else {
      e->fafd = -1;
      unwatch(e);
    }
  }
  unlock();
}

// another descriptor of this process on the same file, or -1; called
// with the lock held, which the list is under
static int another(int fd, int32_t dev, int64_t ino) {
  static struct {
    int32_t fd;
    uint32_t type;
  } list[512];
  int n = sys_proc_info(2 /* PIDINFO */, getpid(), 1 /* PIDLISTFDS */, 0, list,
                        sizeof(list));
  for (int i = 0; i < n / (int)sizeof(*list); ++i) {
    int32_t d;
    int64_t o;
    if (list[i].fd != fd && list[i].fd != g_kq &&
        ident(list[i].fd, &d, &o, 0) && d == dev && o == ino)
      return list[i].fd;
  }
  return -1;
}

// fd is about to close: its file's entry goes with its last descriptor,
// and a watch on it moves to one that's left
void __fasync_close_xnu(int fd) {
  if (!atomic_load(&g_used))
    return;
  int32_t dev;
  int64_t ino;
  if (!ident(fd, &dev, &ino, 0))
    return;
  int e0 = errno;
  lock();
  struct Fasync *e = find(dev, ino, false);
  if (e) {
    int other = another(fd, dev, ino);
    if (other == -1) {
      unwatch(e);
      release(e);
    } else if (e->watchfd == fd) {
      e->filter = 0;  // the kernel drops the old one with the close
      rewatch(e, other);
    }
  }
  unlock();
  errno = e0;
}
