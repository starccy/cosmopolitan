// F_SETOWN, F_SETSIG and O_ASYNC on windows. an entry describes one end
// of a pipe or socket pair made in this process, which is as far as a
// write can be seen from; the owner, the signal and the fd that first
// asked for O_ASYNC are shared by every descriptor of that end, the way
// linux shares them across dup()
#include "libc/atomic.h"
#include "libc/calls/calls.h"
#include "libc/calls/fasync.internal.h"
#include "libc/calls/internal.h"
#include "libc/calls/sig.internal.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/weaken.h"
#include "libc/limits.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/consts/fio.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/poll.h"
#include "libc/sysv/consts/sicode.h"
#include "libc/sysv/consts/sig.h"
#include "libc/sysv/consts/sio.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/thread/posixthread.internal.h"
#include "libc/thread/thread.h"
#include "libc/thread/tls.h"

#define kFasyncMax 64

struct Fasync {
  int pipeid;  // 0 when the slot is free
  char end;
  char owntype;  // F_OWNER_TID, F_OWNER_PID, F_OWNER_PGRP, or -1 for none
  int owner;
  int sig;   // 0 for SIGIO
  int fafd;  // the fd O_ASYNC was set through, -1 while it's off
};

static struct Fasync g_fasync[kFasyncMax];
static atomic_int g_fasync_lock;

static void lock(void) {
  while (atomic_exchange_explicit(&g_fasync_lock, 1, memory_order_acquire))
    pthread_pause_np();
}

static void unlock(void) {
  atomic_store_explicit(&g_fasync_lock, 0, memory_order_release);
}

int __fd_newpipeid(void) {
  static atomic_int ids;
  return atomic_fetch_add(&ids, 1) + 1;
}

// the entry of f's pipe end, made if make says so
static struct Fasync *find(struct Fd *f, bool make) {
  if (!f->pipeid) {
    if (!make)
      return 0;
    f->pipeid = __fd_newpipeid();
  }
  struct Fasync *free = 0;
  for (int i = 0; i < kFasyncMax; ++i) {
    struct Fasync *e = g_fasync + i;
    if (e->pipeid == f->pipeid && e->end == f->pipeend)
      return e;
    if (!e->pipeid && !free)
      free = e;
  }
  if (!make || !free)
    return 0;
  free->pipeid = f->pipeid;
  free->end = f->pipeend;
  free->owntype = -1;
  free->owner = 0;
  free->sig = 0;
  free->fafd = -1;
  return free;
}

static bool is_own_thread(int tid) {
  bool found = false;
  _pthread_lock();
  for (struct Dll *e = dll_first(_pthread_list); e;
       e = dll_next(_pthread_list, e))
    if (_pthread_tid(POSIXTHREAD_CONTAINER(e)) == tid) {
      found = true;
      break;
    }
  _pthread_unlock();
  return found;
}

// whether a process or thread with this id can be named as an owner
static bool exists(int type, int id) {
  if (type == F_OWNER_PGRP)
    return id == getpgrp() || (_weaken(kill) && !_weaken(kill)(-id, 0));
  if (id == getpid() || is_own_thread(id))
    return true;
  return _weaken(kill) && !_weaken(kill)(id, 0);
}

static int setown(struct Fd *f, int type, int id) {
  if (!id) {
    lock();
    struct Fasync *e = find(f, false);
    if (e)
      e->owntype = -1, e->owner = 0;
    unlock();
    return 0;
  }
  if (id < 0 || !exists(type, id))
    return esrch();
  lock();
  struct Fasync *e = find(f, true);
  if (!e) {
    unlock();
    return enomem();
  }
  e->owntype = type;
  e->owner = id;
  unlock();
  return 0;
}

int __fasync_fcntl(int fd, int cmd, uintptr_t arg) {
  if (!__isfdopen(fd))
    return ebadf();
  struct Fd *f = __get_pib()->fds.p + fd;
  if (cmd == F_SETOWN) {
    int who = (int)arg;
    if (who == INT_MIN)
      return einval();
    if (who < 0)
      return setown(f, F_OWNER_PGRP, -who);
    return setown(f, F_OWNER_PID, who);
  }
  if (cmd == F_SETOWN_EX) {
    struct f_owner_ex *o = (struct f_owner_ex *)arg;
    if (kisdangerous(o))
      return efault();
    if (o->type != F_OWNER_TID && o->type != F_OWNER_PID &&
        o->type != F_OWNER_PGRP)
      return einval();
    return setown(f, o->type, o->pid);
  }
  if (cmd == F_GETOWN_EX) {
    struct f_owner_ex *o = (struct f_owner_ex *)arg;
    if (kisdangerous(o))
      return efault();
    lock();
    struct Fasync *e = find(f, false);
    if (e && e->owntype != -1) {
      o->type = e->owntype;
      o->pid = e->owner;
    } else {
      o->type = F_OWNER_TID;
      o->pid = 0;
    }
    unlock();
    return 0;
  }
  if (cmd == F_GETOWN) {
    int who = 0;
    lock();
    struct Fasync *e = find(f, false);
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
    struct Fasync *e = find(f, true);
    if (e)
      e->sig = sig;
    unlock();
    return e ? 0 : enomem();
  }
  if (cmd == F_GETSIG) {
    int sig = 0;
    lock();
    struct Fasync *e = find(f, false);
    if (e)
      sig = e->sig;
    unlock();
    return sig;
  }
  return einval();
}

int __fasync_ioctl(int fd, unsigned long request, void *arg) {
  if (!__isfdopen(fd))
    return ebadf();
  if (kisdangerous(arg))
    return efault();
  struct Fd *f = __get_pib()->fds.p + fd;
  if (request == FIOASYNC) {
    bool on = *(int *)arg;
    if (on != !!(f->flags & O_ASYNC)) {
      f->flags = on ? f->flags | O_ASYNC : f->flags & ~O_ASYNC;
      __fasync_toggle(fd, on);
    }
    return 0;
  }
  if (request == FIOSETOWN || request == SIOCSPGRP)
    return __fasync_fcntl(fd, F_SETOWN, *(int *)arg);
  if (request == FIOGETOWN || request == SIOCGPGRP) {
    *(int *)arg = __fasync_fcntl(fd, F_GETOWN, 0);
    return 0;
  }
  return einval();
}

// O_ASYNC went on or off through fd. the first fd to turn it on is the
// one a signal names, until it's turned off again
void __fasync_toggle(int fd, bool on) {
  struct Fd *f = __get_pib()->fds.p + fd;
  lock();
  struct Fasync *e = find(f, on);
  if (e) {
    if (on) {
      if (e->fafd == -1)
        e->fafd = fd;
    } else {
      e->fafd = -1;
    }
  }
  unlock();
}

// fd is closing; its entry goes when it was the end's last descriptor
void __fasync_close(int fd) {
  struct Fd *f = __get_pib()->fds.p + fd;
  if (!f->pipeid)
    return;
  lock();
  struct Fasync *e = find(f, false);
  if (e) {
    // only an end somebody set an owner on pays for the fd table walk
    struct Fds *fds = &__get_pib()->fds;
    for (int i = 0; i < fds->n; ++i)
      if (i != fd && fds->p[i].kind && fds->p[i].pipeid == f->pipeid &&
          fds->p[i].pipeend == f->pipeend) {
        e = 0;
        break;
      }
    if (e)
      e->pipeid = 0;
  }
  unlock();
}

static void deliver(struct Fasync *e) {
  int sig = e->sig ? e->sig : SIGIO;
  __sig_queue_poll(sig, POLL_IN, e->fafd, POLLIN | POLLRDNORM);
  bool self;
  if (e->owntype == F_OWNER_PGRP) {
    self = e->owner == getpgrp();
  } else if (e->owntype == F_OWNER_PID) {
    self = e->owner == getpid();
  } else if (e->owner == gettid()) {
    self = true;
  } else {
    struct PosixThread *pt = 0;
    _pthread_lock();
    for (struct Dll *d = dll_first(_pthread_list); d;
         d = dll_next(_pthread_list, d))
      if (_pthread_tid(POSIXTHREAD_CONTAINER(d)) == e->owner) {
        pt = POSIXTHREAD_CONTAINER(d);
        _pthread_ref(pt);
        break;
      }
    _pthread_unlock();
    if (pt) {
      if (_weaken(__sig_kill))
        _weaken(__sig_kill)(pt, sig, POLL_IN);
      _pthread_unref(pt);
    }
    return;
  }
  if (!self)
    return;
  // the writer takes it now when it may; another thread, or the pending
  // set, otherwise
  if (!(atomic_load(&__get_tls()->tib_sigmask) & (1ull << (sig - 1)))) {
    if (_weaken(__sig_raise))
      _weaken(__sig_raise)(sig, POLL_IN);
  } else if (_weaken(__sig_generate)) {
    _weaken(__sig_generate)(sig, POLL_IN);
  }
}

// data went into fd; the other end's owner hears about it
void __fasync_wrote(int fd) {
  struct Fd *f = __get_pib()->fds.p + fd;
  if (!f->pipeid)
    return;
  struct Fasync hits[4];
  int n = 0;
  lock();
  for (int i = 0; i < kFasyncMax && n < 4; ++i) {
    struct Fasync *e = g_fasync + i;
    if (e->pipeid == f->pipeid && e->end != f->pipeend && e->fafd != -1 &&
        e->owntype != -1)
      hits[n++] = *e;
  }
  unlock();
  for (int i = 0; i < n; ++i)
    deliver(hits + i);
}
