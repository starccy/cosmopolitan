// flock() on a pipe, a fifo or a socket on xnu, which locks vnodes of
// files only and says EOPNOTSUPP. to linux both ends of pipe() are one
// file, as fstat() shows them here too, so the locks are kept per inode
// in this process, with what each descriptor holds in its own entry
#include "libc/atomic.h"
#include "libc/calls/calls.h"
#include "libc/calls/fasync.internal.h"
#include "libc/calls/internal.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/struct/timespec.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/weaken.h"
#include "libc/sysv/consts/lock.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/thread/thread.h"

#define kPipeLocks 64

struct PipeLock {
  int64_t ino;  // 0 when free
  int64_t dev;
  int shared;
  int exclusive;
};

static struct PipeLock g_locks[kPipeLocks];
static atomic_int g_lock;

static void lock(void) {
  while (atomic_exchange_explicit(&g_lock, 1, memory_order_acquire))
    pthread_pause_np();
}

static void unlock(void) {
  atomic_store_explicit(&g_lock, 0, memory_order_release);
}

static struct PipeLock *find(int64_t dev, int64_t ino, bool make) {
  struct PipeLock *free = 0;
  for (int i = 0; i < kPipeLocks; ++i) {
    if (g_locks[i].ino == ino && g_locks[i].dev == dev)
      return g_locks + i;
    if (!g_locks[i].ino && !free)
      free = g_locks + i;
  }
  if (make && free) {
    free->ino = ino;
    free->dev = dev;
    free->shared = 0;
    free->exclusive = 0;
  }
  return make ? free : 0;
}

// drops what f holds; called with the table locked
static void release(struct Fd *f, struct PipeLock *l) {
  if (f->pipelock == 1)
    --l->shared;
  else if (f->pipelock == 2)
    --l->exclusive;
  f->pipelock = 0;
  if (!l->shared && !l->exclusive)
    l->ino = 0;
}

// op is LOCK_SH, LOCK_EX or LOCK_UN, possibly with LOCK_NB
int __flockpipe_xnu(int fd, const struct stat *st, int op) {
  __fds_lock();
  int rc = __ensurefds_unlocked(fd);
  __fds_unlock();
  if (rc == -1)
    return -1;
  struct Fd *f = __get_pib()->fds.p + fd;
  int64_t ino = st->st_ino ? st->st_ino : -1;
  for (;;) {
    lock();
    struct PipeLock *l = find(st->st_dev, ino, !(op & LOCK_UN));
    if (op & LOCK_UN) {
      if (l)
        release(f, l);
      unlock();
      return 0;
    }
    if (!l) {
      unlock();
      return enolck();
    }
    int want = (op & LOCK_EX) ? 2 : 1;
    int shared = l->shared - (f->pipelock == 1);
    int exclusive = l->exclusive - (f->pipelock == 2);
    bool fits = want == 1 ? !exclusive : !shared && !exclusive;
    if (fits) {
      release(f, l);
      if (!l->ino) {
        l->ino = ino;
        l->dev = st->st_dev;
      }
      if (want == 1)
        ++l->shared;
      else
        ++l->exclusive;
      f->pipelock = want;
      unlock();
      return 0;
    }
    unlock();
    if (op & LOCK_NB)
      return eagain();
    if (_weaken(_check_signal) && _weaken(_check_signal)(true) == -1)
      return -1;
    struct timespec ts = {0, 5000000};
    nanosleep(&ts, 0);
  }
}

// fd is about to close with a lock of its own held
void __flockpipe_close_xnu(int fd) {
  struct Fd *f = __get_pib()->fds.p + fd;
  struct stat st;
  if (!f->pipelock || fstat(fd, &st))
    return;
  lock();
  struct PipeLock *l = find(st.st_dev, st.st_ino ? st.st_ino : -1, false);
  if (l)
    release(f, l);
  else
    f->pipelock = 0;
  unlock();
}
