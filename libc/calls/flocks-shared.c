#include "libc/atomic.h"
#include "libc/calls/flocks.h"
#include "libc/calls/struct/flock.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/dll.h"
#include "libc/nt/accounting.h"
#include "libc/nt/enum/filemapflags.h"
#include "libc/nt/enum/pageflags.h"
#include "libc/nt/enum/processaccess.h"
#include "libc/nt/enum/status.h"
#include "libc/nt/memory.h"
#include "libc/nt/process.h"
#include "libc/nt/runtime.h"
#include "libc/nt/synchronization.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/pib.h"
#include "libc/thread/thread.h"

// nt won't say which process holds a byte range, so every cosmo process
// notes its posix record locks in a table all of them map, and F_GETLK
// names the holder from there. a row whose process is gone is free

#define kRows          512
#define PROTECTED_BYTES 0x7fffffff00000000

struct SharedLock {
  atomic_uint winpid;  // 0 when free
  int pid;
  int type;
  int64_t dev;
  int64_t ino;
  int64_t off;
  int64_t len;
};

struct SharedLocks {
  atomic_uint lock;  // win32 pid of the holder
  struct SharedLock rows[kRows];
};

static struct SharedLocks *g_shared;
static uint32_t g_shared_pid;  // the view isn't part of what fork() copies

textwindows static bool Alive(uint32_t winpid) {
  uint32_t code;
  int64_t h = OpenProcess(kNtProcessQueryLimitedInformation, false, winpid);
  if (!h)
    return false;
  bool alive = GetExitCodeProcess(h, &code) && code == kNtStillActive;
  CloseHandle(h);
  return alive;
}

// called with flocks.c's lock held, which serializes the mapping
textwindows static struct SharedLocks *Table(void) {
  uint32_t me = GetCurrentProcessId();
  if (g_shared && g_shared_pid == me)
    return g_shared;
  g_shared = 0;
  int64_t h = CreateFileMapping(-1, 0, kNtPageReadwrite, 0,
                                sizeof(struct SharedLocks),
                                u"Local\\cosmo.flocks.1");
  if (!h)
    return 0;
  g_shared = MapViewOfFileEx(h, kNtFileMapRead | kNtFileMapWrite, 0, 0,
                             sizeof(struct SharedLocks), 0);
  if (!g_shared)
    CloseHandle(h);
  g_shared_pid = me;
  return g_shared;
}

textwindows static void Lock(struct SharedLocks *t) {
  uint32_t me = GetCurrentProcessId();
  for (int spins = 0;; ++spins) {
    uint32_t owner = 0;
    if (atomic_compare_exchange_weak_explicit(&t->lock, &owner, me,
                                              memory_order_acquire,
                                              memory_order_relaxed))
      return;
    if (owner == me)
      return;
    // a holder that died with it is taken over
    if (spins > 200 && !Alive(owner) &&
        atomic_compare_exchange_strong_explicit(&t->lock, &owner, me,
                                                memory_order_acquire,
                                                memory_order_relaxed))
      return;
    if (spins > 50)
      SleepEx(1, false);
    else
      pthread_pause_np();
  }
}

textwindows static void Unlock(struct SharedLocks *t) {
  atomic_store_explicit(&t->lock, 0, memory_order_release);
}

textwindows static bool Overlaps(const struct SharedLock *r, int64_t off,
                                 int64_t len) {
  return r->off < off + len && off < r->off + r->len;
}

// replaces this process's rows for the file with what `list` holds on it
textwindows void __flocks_publish(int64_t dev, int64_t ino, struct Dll *list) {
  struct SharedLocks *t = Table();
  if (!t)
    return;
  uint32_t me = GetCurrentProcessId();
  Lock(t);
  for (int i = 0; i < kRows; ++i) {
    struct SharedLock *r = t->rows + i;
    if (atomic_load_explicit(&r->winpid, memory_order_relaxed) == me &&
        r->dev == dev && r->ino == ino)
      atomic_store_explicit(&r->winpid, 0, memory_order_relaxed);
  }
  for (struct Dll *e = dll_first(list); e; e = dll_next(list, e)) {
    struct FileLock *fl = FILELOCK_CONTAINER(e);
    if (fl->ofd || fl->dev != dev || fl->ino != ino)
      continue;
    struct SharedLock *row = 0;
    for (int pass = 0; pass < 2 && !row; ++pass) {
      for (int i = 0; i < kRows && !row; ++i) {
        struct SharedLock *r = t->rows + i;
        uint32_t owner = atomic_load_explicit(&r->winpid, memory_order_relaxed);
        if (!owner || (pass && !Alive(owner)))
          row = r;
      }
    }
    if (!row)
      break;
    row->pid = __get_pib()->pid;
    row->type = fl->type;
    row->dev = dev;
    row->ino = ino;
    row->off = fl->off;
    row->len = fl->len;
    atomic_store_explicit(&row->winpid, me, memory_order_release);
  }
  Unlock(t);
}

// a live process other than this one holding a lock that keeps `type`
// off [off, off+len): its lock goes into `l`
textwindows bool __flocks_holder(int64_t dev, int64_t ino, int64_t off,
                                 int64_t len, int type, struct flock *l) {
  struct SharedLocks *t = Table();
  if (!t)
    return false;
  uint32_t me = GetCurrentProcessId();
  bool found = false;
  Lock(t);
  for (int i = 0; i < kRows && !found; ++i) {
    struct SharedLock *r = t->rows + i;
    uint32_t owner = atomic_load_explicit(&r->winpid, memory_order_acquire);
    if (!owner || owner == me || r->dev != dev || r->ino != ino ||
        !Overlaps(r, off, len))
      continue;
    if (type == F_RDLCK && r->type == F_RDLCK)
      continue;
    if (!Alive(owner)) {
      atomic_store_explicit(&r->winpid, 0, memory_order_relaxed);
      continue;
    }
    l->l_type = r->type;
    l->l_whence = SEEK_SET;
    l->l_start = r->off;
    l->l_len = r->off + r->len >= PROTECTED_BYTES ? 0 : r->len;
    l->l_pid = r->pid;
    found = true;
  }
  Unlock(t);
  return found;
}
