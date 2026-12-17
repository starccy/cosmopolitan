#include "libc/intrin/futexnt.internal.h"
#include "libc/calls/sig.internal.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/cp.internal.h"
#include "libc/calls/internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/calls/struct/timespec.h"
#include "libc/calls/struct/timespec.internal.h"
#include "libc/cosmo.h"
#include "libc/cosmotime.h"
#include "libc/errno.h"
#include "libc/dce.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/maps.h"
#include "libc/thread/thread.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/weaken.h"
#include "libc/nt/enum/accessmask.h"
#include "libc/nt/enum/creationdisposition.h"
#include "libc/nt/enum/filemapflags.h"
#include "libc/nt/enum/memflags.h"
#include "libc/nt/enum/pageflags.h"
#include "libc/nt/enum/status.h"
#include "libc/nt/errors.h"
#include "libc/nt/events.h"
#include "libc/nt/memory.h"
#include "libc/nt/ntdll.h"
#include "libc/nt/process.h"
#include "libc/nt/runtime.h"
#include "libc/nt/struct/securityattributes.h"
#include "libc/nexgen32e/rdtsc.h"
#include "libc/nt/synchronization.h"
#include "libc/nt/thread.h"
#include "libc/runtime/runtime.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/futex.h"
#include "libc/sysv/consts/map.h"
#include "libc/sysv/consts/sicode.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/thread/posixthread.internal.h"
#include "libc/thread/tls.h"

#ifdef __x86_64__

// win32 wakes whoever is waiting on an address without saying how many,
// and keeps no bitsets, so the waiters are kept here instead: a wake
// grants exactly as many as it was asked for, and only those whose
// bitset and kind match. a waiter sleeps on its own slot rather than on
// the word, so nothing else can wake it. the ones that wait on memory
// another process shares also sign a registry that lives in that kind
// of memory, which is how a wake reaches them

#define FQ_BUCKETS 128
#define FQ_INLINE  3
#define FQ_POOL    512

// a waiter looks at its slot for a while before it goes to sleep on it,
// and says so when it does: a wake that finds it still looking has
// nothing to tell win32
#define FQ_FREE     0
#define FQ_WAITING  1
#define FQ_GRANTED  2
#define FQ_SLEEPING 3

// how many cycles a waiter spends looking at its slot before it sleeps,
// about what RtlWaitOnAddress() spends on its own look, and how many
// late wakes in a row on a bucket make its waiters stop looking
#define FQ_SPIN_CYCLES 8192
#define FQ_SPIN_MISSES 4

// the kernel's figures for what one pause costs on this machine and
// for how many processors are running, which RtlWaitOnAddress() goes by
// too: with one, whoever would wake us can't run while we look
#define FQ_CYCLES_PER_YIELD (*(const uint16_t *)0x7ffe02d6)
#define FQ_PROCESSORS       (*(const uint16_t *)0x7ffe036a)

struct FqKey {
  uint64_t a;
  uint64_t b;
};

struct FqSlot {
  atomic_int state;
  int next;  // pool slots: the one after this plus one, zero for none
  const void *addr;
  struct FqKey key;
  uint32_t bitset;
  bool shared;
};

// the first few waiters on an address sit in the bucket itself, so a
// wait and its wake touch the bucket's lines and no others, and two
// threads at work on different addresses don't pass a line back and
// forth. the ones a bucket has no room for come from a pool with a lock
// of its own and hang off the bucket in a chain
struct FqBucket {
  atomic_uint lock;
  uint16_t over;
  uint16_t miss;  // waits in a row here whose wake came too late to catch
  struct FqSlot in[FQ_INLINE];
} forcealign(64);

static struct FqBucket g_fqb[FQ_BUCKETS];

static struct {
  atomic_uint lock;
  bool inited;
  int free;
  struct FqSlot slot[FQ_POOL];
} g_fqp forcealign(64);

static struct {
  atomic_int fallback;
} g_fq forcealign(64);

// the cross process half, in memory everyone can reach
#define FR_SLOTS 256

struct FrSlot {
  uint64_t keya;
  uint64_t keyb;
  uint32_t bitset;
  uint32_t pid;
  uint32_t tid;
  int32_t state;
};

struct FrReg {
  struct FrSlot slot[FR_SLOTS];
};

static struct {
  atomic_uint once;
  int64_t sect;
  int64_t mutex;
  int pid;
} g_fr;

textwindows static void fq_lock(atomic_uint *lock) {
  for (unsigned i = 0;; ++i) {
    if (!atomic_exchange_explicit(lock, 1, memory_order_acquire))
      return;
    if (i < 64)
      __builtin_ia32_pause();
    else
      pthread_yield_np();
  }
}

textwindows static void fq_unlock(atomic_uint *lock) {
  atomic_store_explicit(lock, 0, memory_order_release);
}

textwindows static struct FqBucket *fq_bucket(const void *addr) {
  uint64_t h = (uintptr_t)addr / sizeof(int) * 0x9E3779B97F4A7C15ull;
  return g_fqb + ((h >> 56) & (FQ_BUCKETS - 1));
}

textwindows static struct FqSlot *fq_pool_get(void) {
  fq_lock(&g_fqp.lock);
  if (!g_fqp.inited) {
    for (int i = 0; i < FQ_POOL; ++i)
      g_fqp.slot[i].next = i + 1 < FQ_POOL ? i + 2 : 0;
    g_fqp.free = 1;
    g_fqp.inited = true;
  }
  struct FqSlot *s = 0;
  if (g_fqp.free) {
    s = g_fqp.slot + g_fqp.free - 1;
    g_fqp.free = s->next;
  }
  fq_unlock(&g_fqp.lock);
  return s;
}

textwindows static void fq_pool_put(struct FqSlot *s) {
  fq_lock(&g_fqp.lock);
  s->next = g_fqp.free;
  g_fqp.free = s - g_fqp.slot + 1;
  fq_unlock(&g_fqp.lock);
}

textwindows static bool fq_pooled(struct FqSlot *s) {
  return s >= g_fqp.slot && s < g_fqp.slot + FQ_POOL;
}

// a slot of our own on the address's bucket, or null when there are none
textwindows static struct FqSlot *fq_enqueue(const void *addr, uint32_t bitset,
                                             bool shared,
                                             const struct FqKey *key,
                                             bool *spin) {
  struct FqBucket *b = fq_bucket(addr);
  struct FqSlot *s = 0;
  fq_lock(&b->lock);
  for (int i = 0; i < FQ_INLINE; ++i)
    if (atomic_load_explicit(&b->in[i].state, memory_order_relaxed) ==
        FQ_FREE) {
      s = b->in + i;
      break;
    }
  if (!s && (s = fq_pool_get())) {
    s->next = b->over;
    b->over = s - g_fqp.slot + 1;
  }
  if (s) {
    s->addr = addr;
    s->key = *key;
    s->bitset = bitset;
    s->shared = shared;
    atomic_store_explicit(&s->state, FQ_WAITING, memory_order_relaxed);
  }
  *spin = b->miss < FQ_SPIN_MISSES && FQ_PROCESSORS > 1;
  fq_unlock(&b->lock);
  return s;
}

// takes our slot back, saying whether a wake had already claimed it.
// `caught` is positive when the wake came soon enough to be worth
// looking out for, negative when it didn't, zero when nothing was learnt
textwindows static bool fq_dequeue(struct FqSlot *s, int caught) {
  struct FqBucket *b = fq_bucket(s->addr);
  fq_lock(&b->lock);
  if (caught > 0)
    b->miss = 0;
  else if (caught < 0 && b->miss < FQ_SPIN_MISSES)
    ++b->miss;
  bool granted =
      atomic_load_explicit(&s->state, memory_order_relaxed) == FQ_GRANTED;
  bool pooled = fq_pooled(s);
  if (pooled) {
    int me = s - g_fqp.slot + 1;
    if (b->over == me) {
      b->over = s->next;
    } else {
      for (int i = b->over; i; i = g_fqp.slot[i - 1].next)
        if (g_fqp.slot[i - 1].next == me) {
          g_fqp.slot[i - 1].next = s->next;
          break;
        }
    }
  }
  atomic_store_explicit(&s->state, FQ_FREE, memory_order_relaxed);
  fq_unlock(&b->lock);
  if (pooled)
    fq_pool_put(s);
  return granted;
}

// grants up to `count` of this process's waiters, waking each. the
// wakes go out after the lock is dropped, since a waiter's first move is
// to take that lock and give its slot back. a slot that changed hands in
// between gets a wake it didn't earn, looks at its state and sleeps again
#define FQ_BATCH 16

textwindows static int fq_wake(const void *addr, const struct FqKey *key,
                               int count, bool shared, uint32_t bitset) {
  int woke = 0;
  int late = 0;
  struct FqSlot *batch[FQ_BATCH];
  struct FqBucket *b = fq_bucket(addr);
  fq_lock(&b->lock);
  int over = b->over;
  for (int i = 0; woke < count; ++i) {
    struct FqSlot *s;
    if (i < FQ_INLINE) {
      s = b->in + i;
    } else if (over) {
      s = g_fqp.slot + over - 1;
      over = s->next;
    } else {
      break;
    }
    int st = atomic_load_explicit(&s->state, memory_order_relaxed);
    if (st != FQ_WAITING && st != FQ_SLEEPING)
      continue;
    bool mine = key->a ? (s->key.a == key->a && s->key.b == key->b)
                       : (s->addr == addr && !s->key.a);
    if (mine && s->shared == shared && (s->bitset & bitset)) {
      ++woke;
      if (atomic_exchange_explicit(&s->state, FQ_GRANTED,
                                   memory_order_acq_rel) != FQ_SLEEPING)
        continue;
      if (late < FQ_BATCH)
        batch[late++] = s;
      else
        WakeByAddressSingle(&s->state);
    }
  }
  fq_unlock(&b->lock);
  for (int i = 0; i < late; ++i)
    WakeByAddressSingle(&batch[i]->state);
  return woke;
}

textwindows static void fr_init(void) {
  char16_t *name = u"Local\\cosmo-futex-v1";
  char16_t *mname = u"Local\\cosmo-futex-v1-mu";
  g_fr.mutex = CreateMutex(0, false, mname);
  g_fr.sect = CreateFileMapping(-1, 0, kNtPageReadwrite, 0,
                                sizeof(struct FrReg), name);
  g_fr.pid = GetCurrentProcessId();
}

textwindows static struct FrReg *fr_lock(void) {
  cosmo_once(&g_fr.once, fr_init);
  // the handles a fork left behind belong to the parent, so a child
  // opens the registry by name again
  uint32_t pid = GetCurrentProcessId();
  if (g_fr.pid != pid) {
    fq_lock(&g_fqp.lock);
    if (g_fr.pid != pid)
      fr_init();
    fq_unlock(&g_fqp.lock);
  }
  if (!g_fr.sect || !g_fr.mutex)
    return 0;
  uint32_t wr = WaitForSingleObject(g_fr.mutex, -1u);
  if (wr != 0 && wr != 0x80)
    return 0;
  struct FrReg *reg;
  if (!(reg = MapViewOfFileEx(g_fr.sect, kNtFileMapWrite, 0, 0,
                              sizeof(struct FrReg), 0))) {
    ReleaseMutex(g_fr.mutex);
    return 0;
  }
  return reg;
}

textwindows static void fr_unlock(struct FrReg *reg) {
  UnmapViewOfFile(reg);
  ReleaseMutex(g_fr.mutex);
}

textwindows static bool fr_alive(uint32_t pid) {
  int64_t h = OpenProcess(kNtSynchronize, false, pid);
  if (!h)
    return false;
  bool alive = WaitForSingleObject(h, 0) != 0;
  CloseHandle(h);
  return alive;
}

textwindows static int fr_enqueue(const struct FqKey *key, uint32_t bitset) {
  struct FrReg *reg;
  if (!(reg = fr_lock()))
    return -1;
  int got = -1;
  uint32_t pid = GetCurrentProcessId();
  for (int i = 0; i < FR_SLOTS; ++i) {
    struct FrSlot *s = reg->slot + i;
    if (s->state != FQ_FREE && s->pid != pid && !fr_alive(s->pid))
      s->state = FQ_FREE;
    if (got == -1 && s->state == FQ_FREE)
      got = i;
  }
  if (got != -1) {
    struct FrSlot *s = reg->slot + got;
    s->keya = key->a;
    s->keyb = key->b;
    s->bitset = bitset;
    s->pid = pid;
    s->tid = gettid();
    s->state = FQ_WAITING;
  }
  fr_unlock(reg);
  STRACE("futex registry enqueue [%lx:%lx] → %d", key->a, key->b, got);
  return got;
}

textwindows static bool fr_state(int i, bool take) {
  struct FrReg *reg;
  if (!(reg = fr_lock()))
    return false;
  struct FrSlot *s = reg->slot + i;
  bool granted = s->state == FQ_GRANTED;
  if (take)
    s->state = FQ_FREE;
  fr_unlock(reg);
  return granted;
}

// grants up to `count` waiters that other processes left in the registry
textwindows static int fr_wake(const struct FqKey *key, int count,
                               uint32_t bitset) {
  struct FrReg *reg;
  if (!(reg = fr_lock()))
    return 0;
  int woke = 0;
  uint32_t pid = GetCurrentProcessId();
  for (int i = 0; i < FR_SLOTS && woke < count; ++i) {
    struct FrSlot *s = reg->slot + i;
    if (s->state != FQ_WAITING || s->pid == pid)
      continue;
    if (s->keya != key->a || s->keyb != key->b || !(s->bitset & bitset))
      continue;
    if (!fr_alive(s->pid)) {
      s->state = FQ_FREE;
      continue;
    }
    s->state = FQ_GRANTED;
    ++woke;
  }
  fr_unlock(reg);
  STRACE("futex registry wake [%lx:%lx] → %d", key->a, key->b, woke);
  return woke;
}

// what names this address to the other processes that share it: the
// mapping's own id and the offset in it, zeroes when the memory is this
// process's alone
textwindows static bool fq_key(const void *addr, struct FqKey *out) {
  out->a = 0;
  out->b = 0;
  if (!_weaken(__maps_floor) || !_weaken(__maps_lock_unless_mine))
    return false;
  if (!_weaken(__maps_lock_unless_mine)())
    return false;
  struct Map *map = _weaken(__maps_floor)(addr);
  bool ok = false;
  if (map && (const char *)addr >= map->addr &&
      (const char *)addr < map->addr + map->size &&
      (map->flags & MAP_TYPE) == MAP_SHARED && map->shmid) {
    out->a = map->shmid;
    out->b = (const char *)addr - map->addr + map->off;
    ok = true;
  }
  __maps_unlock();
  STRACE("futex key %p → %d [%lx:%lx] map=%p flags=%#x shmid=%lx", addr, ok,
         out->a, out->b, map, map ? map->flags : 0, map ? map->shmid : 0);
  return ok;
}

textwindows int __futex_wake_nt(atomic_int *w, int count, bool shared,
                                uint32_t bitset) {
  // linux wakes one waiter even when asked for none
  if (count <= 0)
    count = 1;
  struct FqKey key;
  bool cross = shared && fq_key(w, &key);
  if (!cross) {
    key.a = 0;
    key.b = 0;
  }
  int woke = fq_wake(w, &key, count, shared, bitset);
  if (cross && woke < count)
    woke += fr_wake(&key, count - woke, bitset);
  if (atomic_load_explicit(&g_fq.fallback, memory_order_relaxed) > 0)
    WakeByAddressAll(w);
  return woke;
}

// how long a shared waiter sleeps before looking at the registry again
#define FR_TICK_NANOS 20000000

// how much of a timed wait's tail is slept on the fine scheduler tick
#define FQ_FINE_NANOS 50000000

// win32 takes a negative count of hundreds of nanoseconds as a wait
// from now; a wait longer than this is simply taken again
textwindows static int64_t fq_hectonanos(struct timespec ts) {
  if (ts.tv_sec > 100000)
    return 100000ll * 10000000;
  return ts.tv_sec * 10000000ll + (ts.tv_nsec + 99) / 100;
}

textwindows int __futex_wait_nt(atomic_int *w, int expect, bool shared,
                                uint32_t bitset, int clock,
                                const struct timespec *abstime,
                                struct PosixThread *pt, sigset_t waitmask) {
  struct timespec deadline = abstime ? *abstime : timespec_max;
  struct FqKey key;
  bool cross = shared && fq_key(w, &key);
  if (!cross) {
    key.a = 0;
    key.b = 0;
  }

  bool spin;
  struct FqSlot *s = fq_enqueue(w, bitset, shared, &key, &spin);
  if (!s) {
    // the queue is full, so this one waits on the word itself and is
    // woken along with everyone else there
    atomic_fetch_add_explicit(&g_fq.fallback, 1, memory_order_relaxed);
    int rc = 0;
    for (;;) {
      struct timespec now;
      if (clock_gettime(clock, &now)) {
        rc = -EINVAL;
        break;
      }
      if (timespec_cmp(now, deadline) >= 0) {
        rc = -ETIMEDOUT;
        break;
      }
      if (atomic_load_explicit(w, memory_order_acquire) != expect)
        break;
      struct timespec left = timespec_sub(deadline, now);
      int64_t rel = -fq_hectonanos(left);
      RtlWaitOnAddress(w, &expect, sizeof(int), &rel);
    }
    atomic_fetch_sub_explicit(&g_fq.fallback, 1, memory_order_relaxed);
    return rc;
  }
  int reg = cross ? fr_enqueue(&key, bitset) : -1;

  // the value is looked at again now that the wake can find us, so a
  // wake that lands between the caller's look and this one isn't lost
  int rc = 0;
  if (atomic_load_explicit(w, memory_order_acquire) != expect)
    rc = -EAGAIN;

  // looks at the slot for a while before sleeping, so a wake that
  // comes meanwhile needs no call into win32. a bucket whose last few
  // waits all slept through the look skips it, and times its sleeps
  // instead to learn when the wakes are coming quickly again
  int caught = 0;
  uint64_t slept = 0;
  if (!rc) {
    if (spin) {
      caught = -1;
      unsigned per = FQ_CYCLES_PER_YIELD;
      for (int i = FQ_SPIN_CYCLES / (per ? per : 32); i > 0; --i) {
        if (atomic_load_explicit(&s->state, memory_order_acquire) ==
            FQ_GRANTED) {
          caught = 1;
          break;
        }
        __builtin_ia32_pause();
      }
    } else {
      slept = rdtsc();
    }
    int waiting = FQ_WAITING;
    atomic_compare_exchange_strong_explicit(&s->state, &waiting, FQ_SLEEPING,
                                            memory_order_acq_rel,
                                            memory_order_acquire);
  }
  while (!rc) {
    if (atomic_load_explicit(&s->state, memory_order_acquire) == FQ_GRANTED)
      break;
    if (reg != -1 && fr_state(reg, false))
      break;
    // a long wait sleeps on the coarse tick up to FQ_FINE_NANOS short
    // of its deadline and comes round again for the rest on the fine
    // scheduler tick
    bool tick = false;
    struct timespec left = {100000, 0};
    if (abstime) {
      struct timespec now;
      if (clock_gettime(clock, &now)) {
        rc = -EINVAL;
        break;
      }
      if (timespec_cmp(now, deadline) >= 0) {
        rc = -ETIMEDOUT;
        break;
      }
      left = timespec_sub(deadline, now);
      if (timespec_cmp(left, (struct timespec){0, 2 * FQ_FINE_NANOS}) > 0)
        left = timespec_sub(left, (struct timespec){0, FQ_FINE_NANOS});
      else
        tick = !!_weaken(__nt_fast_tick);
    }
    if (reg != -1 &&
        timespec_cmp(left, (struct timespec){0, FR_TICK_NANOS}) > 0)
      left = (struct timespec){0, FR_TICK_NANOS};
    if (pt) {
      int sig;
      if (_check_cancel() == -1) {
        rc = -ECANCELED;
        break;
      }
      if ((sig = __sig_get(waitmask))) {
        __sig_relay(sig, SI_KERNEL, waitmask);
        if (_check_cancel() == -1) {
          rc = -ECANCELED;
          break;
        }
        rc = -EINTR;
        break;
      }
      pt->pt_blkmask = waitmask;
      atomic_store_explicit(&pt->pt_blocker, &s->state, memory_order_release);
    }
    // a wait with no end to it goes in without a timeout
    int waiting = FQ_SLEEPING;
    int64_t rel = -fq_hectonanos(left);
    if (tick)
      _weaken(__nt_fast_tick)(true);
    RtlWaitOnAddress(&s->state, &waiting, sizeof(int),
                     abstime || reg != -1 ? &rel : 0);
    if (tick)
      _weaken(__nt_fast_tick)(false);
    if (pt) {
      for (;;)
        if (atomic_exchange(&pt->pt_blocker, 0))
          break;
      int sig;
      if (atomic_load_explicit(&s->state, memory_order_acquire) !=
              FQ_GRANTED &&
          (sig = __sig_get(waitmask))) {
        __sig_relay(sig, SI_KERNEL, waitmask);
        if (_check_cancel() == -1) {
          rc = -ECANCELED;
          break;
        }
        rc = -EINTR;
        break;
      }
    }
  }

  if (slept && !rc && rdtsc() - slept < FQ_SPIN_CYCLES)
    caught = 1;
  if (fq_dequeue(s, caught))
    rc = 0;
  if (reg != -1 && fr_state(reg, true))
    rc = 0;
  return rc;
}

// the waiters a fork copied over are the parent's threads, so the
// child starts with no one waiting and no lock held
textwindows void __futex_wipe_nt(void) {
  bzero(g_fqb, sizeof(g_fqb));
  bzero(&g_fqp, sizeof(g_fqp));
  bzero(&g_fq, sizeof(g_fq));
}

#else

void __futex_wipe_nt(void) {
}

int __futex_wait_nt(atomic_int *w, int expect, bool shared, uint32_t bitset,
                    int clock, const struct timespec *abstime,
                    struct PosixThread *pt, sigset_t waitmask) {
  return -ENOSYS;
}

int __futex_wake_nt(atomic_int *w, int count, bool shared, uint32_t bitset) {
  return 0;
}

#endif /* __x86_64__ */
