/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2023 Justine Alexandra Roberts Tunney                              │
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
#include "libc/atomic.h"
#include "libc/intrin/atomic.h"
#include "libc/calls/calls.h"
#include "libc/calls/syscall_support-sysv.internal.h"
#include "libc/thread/thread.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/dce.h"
#include "libc/sysv/consts/prot.h"
#include "libc/intrin/maps.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/nt/errors.h"
#include "libc/nt/memory.h"
#include "libc/nt/runtime.h"
#include "libc/runtime/runtime.h"
#include "libc/calls/struct/rlimit.h"
#include "libc/errno.h"
#include "libc/intrin/weaken.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/map.h"
#include "libc/sysv/consts/msync.h"
#include "libc/sysv/errfuns.h"
#include "libc/str/str.h"

// xnu and windows keep none of linux's rules around locked memory: they
// go by the range table below. RLIMIT_MEMLOCK is checked here (EPERM at zero,
// ENOMEM past it, EAGAIN for a mapping), a page xnu can't wire still
// counts as locked, msync(MS_INVALIDATE) and madvise(MADV_DONTNEED) on
// a locked range refuse, MAP_LOCKED and mlockall(MCL_FUTURE) lock what
// mmap() makes, mremap() carries the lock, and a fork child starts
// with nothing locked

static bool Overlaps(const void *, size_t, size_t *);
static int Limit(const void *, size_t, int, int);

// a page past the working set's quota still counts as locked, as one
// xnu can't wire does
static textwindows int sys_mlock_nt(const void *addr, size_t len) {
  if (VirtualLock(addr, len))
    return 0;
  uint32_t err = GetLastError();
  if (err == kNtErrorWorkingSetQuota)
    return 0;
  if (err == kNtErrorInvalidAddress || err == kNtErrorNoaccess)
    return enomem();
  return __winerr();
}

// wires or unwires pages for the table's own uses, errors ignored
static void Wire(void *addr, size_t len, bool on) {
  int saved = errno;
  if (IsWindows())
    on ? VirtualLock(addr, len) : VirtualUnlock(addr, len);
  else
    on ? sys_mlock(addr, len) : sys_munlock(addr, len);
  errno = saved;
}

/**
 * Locks virtual memory interval into RAM, preventing it from swapping.
 *
 * @return 0 on success, or -1 w/ errno
 */
// whether the mapping at addr can't be read, which xnu wires anyway
static bool Unreadable(const void *addr) {
  __maps_lock();
  struct Map *m = __maps_floor(addr);
  bool r = m && (const char *)addr < m->addr + m->size && !(m->prot & PROT_READ);
  __maps_unlock();
  return r;
}

int mlock(const void *addr, size_t len) {
  int rc;
  if ((IsXnu() || IsWindows()) && (rc = Limit(addr, len, EPERM, ENOMEM))) {
    errno = rc;
    return -1;
  }
  if ((IsXnu() || IsWindows()) && Unreadable(addr)) {
    __mlock_count(addr, len, true);
    return enomem();
  }
  if (!IsWindows()) {
    rc = sys_mlock(addr, len);
  } else {
    rc = sys_mlock_nt(addr, len);
  }
  if (!rc && !IsLinux()) {
    __mlock_count(addr, len, true);
  } else if (rc == -1 && IsXnu() && errno == ENOMEM &&
             !sys_msync((void *)addr, len, __msync2host(MS_ASYNC))) {
    // a mapped page it couldn't wire, like one of PROT_NONE
    __mlock_count(addr, len, true);
    errno = ENOMEM;
  }
  return rc;
}

// what this process has locked, for the VmLck line of its
// /proc/self/status off linux: the kernels keep no count. the ranges
// are kept, since locking pages twice locks them once
atomic_size_t __mlocked_bytes;

struct LockedRange {
  size_t beg, end;
};

// a fixed table, since this package can't allocate; a 65th range is
// not counted
static struct LockedRange g_locked[64];
static int g_nlocked;
static const int g_caplocked = 64;
static pthread_mutex_t g_lockedlock = PTHREAD_MUTEX_INITIALIZER;

static void locked_total(void) {
  size_t n = 0;
  for (int i = 0; i < g_nlocked; ++i)
    n += g_locked[i].end - g_locked[i].beg;
  atomic_store_explicit(&__mlocked_bytes, n, memory_order_relaxed);
}

// takes [beg, end) out of the ranges, splitting one it falls inside
static void locked_cut(size_t beg, size_t end) {
  for (int i = 0; i < g_nlocked;) {
    struct LockedRange *r = &g_locked[i];
    if (end <= r->beg || beg >= r->end) {
      ++i;
    } else if (beg <= r->beg && end >= r->end) {
      *r = g_locked[--g_nlocked];
    } else if (beg > r->beg && end < r->end) {
      if (g_nlocked < g_caplocked)
        g_locked[g_nlocked++] = (struct LockedRange){end, r->end};
      r->end = beg;
      ++i;
    } else if (beg <= r->beg) {
      r->beg = end;
      ++i;
    } else {
      r->end = beg;
      ++i;
    }
  }
}

void __mlock_count(const void *addr, size_t len, bool on) {
  size_t beg = (uintptr_t)addr & -__pagesize;
  size_t end = ((uintptr_t)addr + len + __pagesize - 1) & -__pagesize;
  pthread_mutex_lock(&g_lockedlock);
  locked_cut(beg, end);
  if (on && g_nlocked < g_caplocked)
    g_locked[g_nlocked++] = (struct LockedRange){beg, end};
  locked_total();
  pthread_mutex_unlock(&g_lockedlock);
}

atomic_bool __mlock_future;  // mlockall(MCL_FUTURE) is on

// whether [addr, addr+len) has a locked byte, and how many
static bool Overlaps(const void *addr, size_t len, size_t *bytes) {
  size_t beg = (uintptr_t)addr & -__pagesize;
  size_t end = ((uintptr_t)addr + len + __pagesize - 1) & -__pagesize;
  size_t n = 0;
  pthread_mutex_lock(&g_lockedlock);
  for (int i = 0; i < g_nlocked; ++i) {
    size_t lo = beg > g_locked[i].beg ? beg : g_locked[i].beg;
    size_t hi = end < g_locked[i].end ? end : g_locked[i].end;
    if (lo < hi)
      n += hi - lo;
  }
  pthread_mutex_unlock(&g_lockedlock);
  if (bytes)
    *bytes = n;
  return n > 0;
}

bool __mlock_overlaps(const void *addr, size_t len) {
  return Overlaps(addr, len, 0);
}

void __mlock_wipe(void) {
  pthread_mutex_wipe_np(&g_lockedlock);
  g_nlocked = 0;
  atomic_store_explicit(&__mlocked_bytes, 0, memory_order_relaxed);
  atomic_store_explicit(&__mlock_future, false, memory_order_relaxed);
}

// linux's RLIMIT_MEMLOCK for locking `len` more bytes at `addr`: 0 when
// it fits, `zero` for a limit of zero, `over` for one it would pass
static int Limit(const void *addr, size_t len, int zero, int over) {
  struct rlimit rl;
  if (getrlimit(RLIMIT_MEMLOCK, &rl) || rl.rlim_cur == RLIM_INFINITY ||
      !geteuid())
    return 0;
  if (!rl.rlim_cur)
    return zero;
  size_t have;
  Overlaps(addr, len, &have);
  size_t beg = (uintptr_t)addr & -__pagesize;
  size_t end = ((uintptr_t)addr + len + __pagesize - 1) & -__pagesize;
  if (atomic_load_explicit(&__mlocked_bytes, memory_order_relaxed) - have +
          (end - beg) >
      rl.rlim_cur)
    return over;
  return 0;
}

/**
 * Locks a mapping mmap() just made on xnu, for MAP_LOCKED or
 * mlockall(MCL_FUTURE).
 *
 * @return 0, or the errno the mapping fails with
 */
int __mlock_mapped_xnu(void *addr, size_t len, int flags) {
  if (!(flags & MAP_LOCKED) &&
      !atomic_load_explicit(&__mlock_future, memory_order_relaxed))
    return 0;
  int e = Limit(addr, len, EPERM, EAGAIN);
  if (e)
    return e;
  Wire(addr, len, true);
  __mlock_count(addr, len, true);
  return 0;
}

/**
 * Checks a locked mapping may grow to `newsz` under RLIMIT_MEMLOCK.
 *
 * @return 0, or the errno mremap() fails with
 */
int __mlock_grow_xnu(void *old, size_t oldsz, size_t newsz) {
  if (!Overlaps(old, oldsz, 0) || newsz <= oldsz)
    return 0;
  return Limit((char *)old + oldsz, newsz - oldsz, EAGAIN, EAGAIN);
}

/**
 * Moves the lock of a mapping mremap() moved or grew.
 */
void __mlock_moved_xnu(void *old, size_t oldsz, void *neu, size_t newsz) {
  if (!Overlaps(old, oldsz, 0))
    return;
  __mlock_count(old, oldsz, false);
  Wire(neu, newsz, true);
  __mlock_count(neu, newsz, true);
}

/**
 * Unlocks every range in the table, for a kernel without munlockall().
 */
int __munlock_ranges(void) {
  struct LockedRange v[64];
  int n;
  pthread_mutex_lock(&g_lockedlock);
  n = g_nlocked;
  memcpy(v, g_locked, n * sizeof(v[0]));
  pthread_mutex_unlock(&g_lockedlock);
  for (int i = 0; i < n; ++i)
    Wire((void *)v[i].beg, v[i].end - v[i].beg, false);
  return 0;
}

/**
 * Makes the pages of a fresh MAP_POPULATE mapping resident on xnu, by
 * wiring and unwiring them; a range mlock() holds is left as it is.
 */
void __populate_xnu(void *addr, size_t len) {
  if (__mlock_overlaps(addr, len))
    return;
  if (!sys_mlock(addr, len))
    sys_munlock(addr, len);
}
