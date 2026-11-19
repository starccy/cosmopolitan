// flock() on a pipe or socket pair on windows. LockFileEx has no byte
// ranges there, and to linux both ends of pipe() are one file, so the
// locks are kept here per pipe identity, with what each descriptor
// holds in its own entry
#include "libc/atomic.h"
#include "libc/calls/fasync.internal.h"
#include "libc/calls/internal.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/weaken.h"
#include "libc/nt/synchronization.h"
#include "libc/sysv/consts/lock.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/thread/thread.h"

#define kPipeLocks 64

struct PipeLock {
  int pipeid;  // 0 when free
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

static struct PipeLock *find(int pipeid, bool make) {
  struct PipeLock *free = 0;
  for (int i = 0; i < kPipeLocks; ++i) {
    if (g_locks[i].pipeid == pipeid)
      return g_locks + i;
    if (!g_locks[i].pipeid && !free)
      free = g_locks + i;
  }
  if (make && free) {
    free->pipeid = pipeid;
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
    l->pipeid = 0;
}

// op is LOCK_SH, LOCK_EX or LOCK_UN, possibly with LOCK_NB
int __flockpipe_nt(struct Fd *f, int op) {
  if (!f->pipeid)
    f->pipeid = __fd_newpipeid();
  for (;;) {
    lock();
    struct PipeLock *l = find(f->pipeid, !(op & LOCK_UN));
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
      if (!l->pipeid)
        l->pipeid = f->pipeid;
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
    SleepEx(5, false);
  }
}

// fd is closing with a lock of its own held
void __flockpipe_close(struct Fd *f) {
  if (!f->pipelock)
    return;
  lock();
  struct PipeLock *l = find(f->pipeid, false);
  if (l)
    release(f, l);
  else
    f->pipelock = 0;
  unlock();
}
