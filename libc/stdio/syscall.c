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
#include "libc/stdio/syscall.h"
#include "libc/calls/xattr.h"
#include "libc/calls/calls.h"
#include "libc/calls/sig.internal.h"
#include "libc/calls/internal.h"
#include "libc/calls/rawsyscall.internal.h"
#include "libc/proc/proc.h"
#include "libc/sysv/consts/clone.h"
#include "libc/calls/sigtimedwait.h"
#include "libc/calls/signalfd.h"
#include "libc/calls/struct/cpuset.h"
#include "libc/calls/struct/dirent.h"
#include "libc/calls/struct/iovec.h"
#include "libc/calls/struct/itimerspec.h"
#include "libc/calls/struct/itimerval.h"
#include "libc/calls/struct/rlimit.h"
#include "libc/calls/struct/rusage.h"
#include "libc/calls/struct/sched_param.h"
#include "libc/calls/struct/sigaction.h"
#include "libc/calls/struct/sigaction.internal.h"
#include "libc/calls/struct/sigaltstack.h"
#include "libc/calls/struct/sigevent.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/dll.h"
#include "libc/thread/posixthread.internal.h"
#include "libc/thread/timer.internal.h"
#include "libc/intrin/kprintf.h"
#include "libc/mem/mem.h"
#include "libc/calls/struct/siginfo.h"
#include "libc/calls/struct/sigset.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/struct/statx.h"
#include "libc/calls/struct/sysinfo.h"
#include "libc/calls/struct/timespec.h"
#include "libc/calls/struct/timeval.h"
#include "libc/calls/struct/tms.h"
#include "libc/calls/struct/utsname.h"
#include "libc/calls/struct/winsize.h"
#include "libc/calls/mount.h"
#include "libc/isystem/sys/mman.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/sysv/consts/sicode.h"
#include "libc/sysv/consts/sig.h"
#include "libc/sysv/consts/w.h"
#include "libc/sysv/consts/waitid.h"
#include "libc/sysv/consts/f.h"
#include "libc/isystem/poll.h"
#include "libc/isystem/sys/personality.h"
#include "libc/isystem/sys/select.h"
#include "libc/runtime/runtime.h"
#include "libc/sock/epoll.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/msghdr.h"
#include "libc/str/str.h"
#include "libc/calls/struct/dirent.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/struct/statx.h"
#include "libc/calls/struct/timespec.h"
#include "libc/cosmotime.h"
#include "libc/cosmo.h"
#include "libc/limits.h"
#include "libc/sysv/consts/limits.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/weaken.h"
#include "libc/stdio/rand.h"
#include "libc/sysv/consts/clock.h"
#include "libc/sysv/errfuns.h"
#include "libc/thread/thread.h"

#define KCMP_FILE 0

int sys_futex(void *, int, int, const struct timespec *, void *, int);
int sys_kcmp(int, int, int, unsigned long, unsigned long);

int sys_pidfd_open(int, unsigned);
int sys_pidfd_send_signal(int, int, void *, unsigned);
int sys_pidfd_getfd(int, int, unsigned);

// linux's own numbers, since this emulates its abi
#define FUTEX_WAIT_linux             0
#define FUTEX_WAKE_linux             1
#define FUTEX_REQUEUE_linux          3
#define FUTEX_CMP_REQUEUE_linux      4
#define FUTEX_WAKE_OP_linux          5
#define FUTEX_LOCK_PI_linux          6
#define FUTEX_UNLOCK_PI_linux        7
#define FUTEX_TRYLOCK_PI_linux       8
#define FUTEX_WAIT_BITSET_linux      9
#define FUTEX_WAKE_BITSET_linux      10
#define FUTEX_PRIVATE_FLAG_linux     128
#define FUTEX_CLOCK_REALTIME_linux   256
#define FUTEX_LOCK_PI2_linux         13
#define FUTEX_BITSET_MATCH_ANY_linux 0xffffffffu
#define FUTEX_WAITERS_linux          0x80000000
#define FUTEX_TID_MASK_linux         0x3fffffff

// the old getdents layout: inode, offset, record length, the name, and
// the type in the last byte of the record. the entries come from
// getdents64() through a buffer of the same size, which they fit, each
// old record being as long as the new one or shorter
// the robust list head is kept for get_robust_list() to read back; the
// library's own robust mutexes don't walk it
static long sys_set_robust_list_emul(void *head, long len) {
  if (len != 24)
    return einval();
  _pthread_self()->pt_robust_user = head;
  return 0;
}

static long sys_get_robust_list_emul(int tid, void **headp, size_t *lenp) {
  if (kisdangerous(headp) || kisdangerous(lenp))
    return efault();
  struct PosixThread *pt = 0;
  if (!tid || tid == _pthread_tid(_pthread_self())) {
    pt = _pthread_self();
  } else {
    _pthread_lock();
    for (struct Dll *e = dll_first(_pthread_list); e;
         e = dll_next(_pthread_list, e)) {
      struct PosixThread *p = POSIXTHREAD_CONTAINER(e);
      if (_pthread_tid(p) == tid) {
        pt = p;
        break;
      }
    }
    _pthread_unlock();
  }
  if (!pt)
    return esrch();
  *headp = pt->pt_robust_user;
  *lenp = 24;
  return 0;
}

static long sys_getdents_emul(int fd, char *buf, size_t len) {
  if (!_weaken(getdents64))
    return enosys();
  if (len > 0x7fffffff)
    return einval();
  if (len < 24)
    return einval();
  // only what can be written is asked for, see getdents_nt()
  size_t usable = _weaken(__getdents_usable)(buf, len);
  if (!usable)
    return efault();
  char *tmp = malloc(usable);
  if (!tmp)
    return -1;
  ssize_t got = _weaken(getdents64)(fd, tmp, usable);
  size_t off = 0;
  for (size_t p = 0; got > 0 && p < (size_t)got;) {
    struct dirent *d = (struct dirent *)(tmp + p);
    size_t namelen = strlen(d->d_name);
    size_t reclen = (8 + 8 + 2 + namelen + 1 + 1 + 7) & -8;
    if (off + reclen > usable)
      break;
    char *o = buf + off;
    memcpy(o, &d->d_ino, 8);
    memcpy(o + 8, &d->d_off, 8);
    uint16_t rl = reclen;
    memcpy(o + 16, &rl, 2);
    memcpy(o + 18, d->d_name, namelen + 1);
    memset(o + 18 + namelen + 1, 0, reclen - 18 - namelen - 1);
    o[reclen - 1] = d->d_type;
    off += reclen;
    p += d->d_reclen;
  }
  free(tmp);
  return got < 0 ? got : (long)off;
}

// the kernel's timer ids are small ints where the library's timer_t is a
// pointer, so a program issuing the raw calls gets a table of them. an
// id that isn't in the table is passed as a null timer, which the
// library answers EINVAL
#define SYS_TIMER_EMUL_MAX 64
static _Atomic(timer_t) g_systimers[SYS_TIMER_EMUL_MAX];

static timer_t sys_timer_emul(long id) {
  if (id < 0 || id >= SYS_TIMER_EMUL_MAX)
    return 0;
  return atomic_load_explicit(&g_systimers[id], memory_order_acquire);
}

static long sys_timer_create_emul(int clock, struct sigevent *sev,
                                  int *idp) {
  if (kisdangerous(idp))
    return efault();
  timer_t t;
  if (timer_create(clock, sev, &t) == -1)
    return -1;
  for (int i = 0; i < SYS_TIMER_EMUL_MAX; ++i) {
    timer_t want = 0;
    if (atomic_compare_exchange_strong_explicit(&g_systimers[i], &want, t,
                                                memory_order_acq_rel,
                                                memory_order_relaxed)) {
      if (_weaken(__timer_setsysid))
        _weaken(__timer_setsysid)(t, i);
      *idp = i;
      return 0;
    }
  }
  timer_delete(t);
  return eagain();
}

static long sys_timer_delete_emul(long id) {
  timer_t t = sys_timer_emul(id);
  if (!t)
    return einval();
  if (timer_delete(t) == -1)
    return -1;
  atomic_store_explicit(&g_systimers[id], 0, memory_order_release);
  return 0;
}

// FUTEX_WAIT takes a relative timeout and FUTEX_WAIT_BITSET an absolute
// one on the clock the flags name; cosmo_futex_wait() wants absolute.
// A bitset other than the whole one is taken as the whole one, since the
// host waits can't pick waiters by mask: a wake may then wake a waiter
// whose mask it doesn't meet, which is a spurious wakeup to it.
// FUTEX_WAKE_OP's encoded operation on the second word, which decides
// whether its waiters are woken too
static bool sys_futex_wake_op_cond(int *uaddr2, unsigned enc) {
  int op = (enc >> 28) & 15;
  int cmp = (enc >> 24) & 15;
  int oparg = (int)(enc << 8) >> 20;
  int cmparg = (int)(enc << 20) >> 20;
  if (op & 8)
    oparg = 1 << (oparg & 31), op &= 7;
  int old;
  switch (op) {
    case 0:
      old = __atomic_exchange_n(uaddr2, oparg, __ATOMIC_SEQ_CST);
      break;
    case 1:
      old = __atomic_fetch_add(uaddr2, oparg, __ATOMIC_SEQ_CST);
      break;
    case 2:
      old = __atomic_fetch_or(uaddr2, oparg, __ATOMIC_SEQ_CST);
      break;
    case 3:
      old = __atomic_fetch_and(uaddr2, ~oparg, __ATOMIC_SEQ_CST);
      break;
    default:
      old = __atomic_fetch_xor(uaddr2, oparg, __ATOMIC_SEQ_CST);
      break;
  }
  switch (cmp) {
    case 0:
      return old == cmparg;
    case 1:
      return old != cmparg;
    case 2:
      return old < cmparg;
    case 3:
      return old <= cmparg;
    case 4:
      return old > cmparg;
    default:
      return old >= cmparg;
  }
}

// the priority inheritance locks, without the inheritance: the word holds
// the owner's tid, with the waiters bit on while someone sleeps on it
static long sys_futex_lock_pi_emul(cosmo_futex_t *addr, bool trylock,
                                   char pshare, int clock,
                                   const struct timespec *deadline) {
  int tid = gettid();
  for (;;) {
    int v = atomic_load_explicit(addr, memory_order_acquire);
    if ((v & FUTEX_TID_MASK_linux) == tid)
      return edeadlk();
    if (!(v & FUTEX_TID_MASK_linux)) {
      int want = tid | (v & FUTEX_WAITERS_linux);
      if (atomic_compare_exchange_weak_explicit(addr, &v, want,
                                                memory_order_acq_rel,
                                                memory_order_relaxed))
        return 0;
      continue;
    }
    if (trylock)
      return eagain();
    int marked = v | FUTEX_WAITERS_linux;
    if (v != marked && !atomic_compare_exchange_weak_explicit(
                           addr, &v, marked, memory_order_acq_rel,
                           memory_order_relaxed))
      continue;
    int rc = cosmo_futex_wait(addr, marked, pshare, clock, deadline);
    if (rc == -ETIMEDOUT)
      return etimedout();
    if (rc == -EINTR)
      return eintr();
  }
}

static long sys_futex_unlock_pi_emul(cosmo_futex_t *addr, char pshare) {
  int tid = gettid();
  for (;;) {
    int v = atomic_load_explicit(addr, memory_order_acquire);
    if ((v & FUTEX_TID_MASK_linux) != tid)
      return eperm();
    if (atomic_compare_exchange_weak_explicit(addr, &v, 0,
                                              memory_order_acq_rel,
                                              memory_order_relaxed)) {
      // the waiters bit went away with the owner, and a sleeper only
      // hears a wake, so every one of them is woken to set it again
      if (v & FUTEX_WAITERS_linux)
        cosmo_futex_wake(addr, INT_MAX, pshare);
      return 0;
    }
  }
}

// xnu's ulock keys a wait by its word alone: a private wake reaches a
// shared waiter and a bitset isn't kept, where linux wakes only the
// waiters of the same kind whose bitset overlaps. the waiters of the
// futex() emulation are listed here. a wake that finds only waiters it
// means is done the plain way; one that would reach others marks the
// ones it means, notes the rest as touched, and wakes everybody: the
// marked go on, the touched go back to sleep. a waiter woken with
// neither note (a plain wake, another process's wake of a shared word,
// a spurious wakeup) goes on
#define FUTEX_WAITERS_XNU 256
static struct {
  pthread_mutex_t lock;
  int n;
  struct {
    cosmo_futex_t *addr;
    unsigned bitset;
    uint64_t token;
    bool shared, marked, touched;
  } v[FUTEX_WAITERS_XNU];
} g_fw = {PTHREAD_MUTEX_INITIALIZER};

static _Atomic(uint64_t) g_fwtoken;

static int FutexWaitXnu(cosmo_futex_t *addr, int expect, bool shared,
                        unsigned bitset, int clock,
                        const struct timespec *deadline) {
  uint64_t token =
      atomic_fetch_add_explicit(&g_fwtoken, 1, memory_order_relaxed) + 1;
  pthread_mutex_lock(&g_fw.lock);
  if (g_fw.n >= FUTEX_WAITERS_XNU) {
    pthread_mutex_unlock(&g_fw.lock);
    return cosmo_futex_wait_bitset(addr, expect, shared, clock, deadline,
                                   bitset);
  }
  int me = g_fw.n++;
  g_fw.v[me].addr = addr;
  g_fw.v[me].bitset = bitset;
  g_fw.v[me].token = token;
  g_fw.v[me].shared = shared;
  g_fw.v[me].marked = false;
  g_fw.v[me].touched = false;
  pthread_mutex_unlock(&g_fw.lock);
  int rc;
  bool again = false;
  for (;;) {
    rc = cosmo_futex_wait_bitset(addr, expect, shared, clock, deadline,
                                 bitset);
    // a wait resumed after a wake meant for others sleeps on whatever
    // the word says now, as linux's waiter would have slept through
    if (again && rc == -1 && errno == EAGAIN) {
      expect = atomic_load_explicit(addr, memory_order_relaxed);
      continue;
    }
    pthread_mutex_lock(&g_fw.lock);
    int i = -1;
    for (int j = 0; j < g_fw.n; j++)
      if (g_fw.v[j].token == token)
        i = j;
    if (rc != 0 || i < 0 || g_fw.v[i].marked || !g_fw.v[i].touched) {
      if (i >= 0)
        g_fw.v[i] = g_fw.v[--g_fw.n];
      pthread_mutex_unlock(&g_fw.lock);
      break;
    }
    g_fw.v[i].touched = false;
    pthread_mutex_unlock(&g_fw.lock);
    again = true;
    expect = atomic_load_explicit(addr, memory_order_relaxed);
  }
  return rc;
}

static int FutexWakeXnu(cosmo_futex_t *addr, int count, bool shared,
                        unsigned bitset) {
  int others = 0, match = 0;
  pthread_mutex_lock(&g_fw.lock);
  for (int j = 0; j < g_fw.n; j++)
    if (g_fw.v[j].addr == addr &&
        !(g_fw.v[j].shared == shared && (g_fw.v[j].bitset & bitset)))
      others++;
  if (!others) {
    pthread_mutex_unlock(&g_fw.lock);
    return cosmo_futex_wake_bitset(addr, count, shared, bitset);
  }
  for (int j = 0; j < g_fw.n; j++)
    if (g_fw.v[j].addr == addr && g_fw.v[j].shared == shared &&
        (g_fw.v[j].bitset & bitset) && match < count) {
      g_fw.v[j].marked = true;
      match++;
    }
  if (match)
    for (int j = 0; j < g_fw.n; j++)
      if (g_fw.v[j].addr == addr && !g_fw.v[j].marked)
        g_fw.v[j].touched = true;
  pthread_mutex_unlock(&g_fw.lock);
  if (!match)
    return 0;
  cosmo_futex_wake(addr, INT_MAX, shared);
  cosmo_futex_wake(addr, INT_MAX, !shared);
  return match;
}

static long sys_futex_emul(va_list va) {
  int rc;
  cosmo_futex_t *addr = va_arg(va, void *);
  int op = va_arg(va, int);
  int val = va_arg(va, int);
  const struct timespec *ts = va_arg(va, const struct timespec *);
  cosmo_futex_t *addr2 = va_arg(va, void *);
  unsigned bitset = va_arg(va, unsigned);
  int cmd = op & ~(FUTEX_PRIVATE_FLAG_linux | FUTEX_CLOCK_REALTIME_linux);
  char pshare = !(op & FUTEX_PRIVATE_FLAG_linux);
  int clock =
      (op & FUTEX_CLOCK_REALTIME_linux) ? CLOCK_REALTIME : CLOCK_MONOTONIC;
  switch (cmd) {
    case FUTEX_WAIT_linux: {
      struct timespec abs, *deadline = 0;
      if (ts) {
        clock_gettime(clock, &abs);
        abs = timespec_add(abs, *ts);
        deadline = &abs;
      }
      rc = IsXnu() ? FutexWaitXnu(addr, val, pshare, -1u, clock, deadline)
                   : cosmo_futex_wait(addr, val, pshare, clock, deadline);
      break;
    }
    case FUTEX_WAIT_BITSET_linux:
      if (!bitset)
        return einval();
      rc = IsXnu() ? FutexWaitXnu(addr, val, pshare, bitset, clock, ts)
                   : cosmo_futex_wait_bitset(addr, val, pshare, clock, ts,
                                             bitset);
      break;
    case FUTEX_WAKE_BITSET_linux:
      if (!bitset)
        return einval();
      rc = IsXnu() ? FutexWakeXnu(addr, val, pshare, bitset)
                   : cosmo_futex_wake_bitset(addr, val, pshare, bitset);
      break;
    case FUTEX_WAKE_linux:
      rc = IsXnu() ? FutexWakeXnu(addr, val, pshare, -1u)
                   : cosmo_futex_wake(addr, val, pshare);
      break;
    case FUTEX_WAKE_OP_linux:
      if (kisdangerous(addr2))
        return efault();
      rc = cosmo_futex_wake(addr, val, pshare);
      if (rc >= 0 && sys_futex_wake_op_cond((int *)addr2, bitset)) {
        int rc2 = cosmo_futex_wake(addr2, (int)(intptr_t)ts, pshare);
        if (rc2 > 0)
          rc += rc2;
      }
      break;
    case FUTEX_LOCK_PI_linux:
      // the timeout here is absolute real time, whatever the clock flag
      return sys_futex_lock_pi_emul(addr, false, pshare, CLOCK_REALTIME, ts);
    case FUTEX_LOCK_PI2_linux:
      return sys_futex_lock_pi_emul(addr, false, pshare, clock, ts);
    case FUTEX_TRYLOCK_PI_linux:
      return sys_futex_lock_pi_emul(addr, true, pshare, clock, 0);
    case FUTEX_UNLOCK_PI_linux:
      return sys_futex_unlock_pi_emul(addr, pshare);
    case FUTEX_CMP_REQUEUE_linux:
      if (atomic_load_explicit(addr, memory_order_relaxed) != (int)bitset)
        return eagain();
      // fallthrough
    case FUTEX_REQUEUE_linux:
      // the host waits can't be moved to another word, so the waiters
      // that would be requeued are woken, a spurious wakeup to them
      rc = cosmo_futex_wake(addr, val, pshare);
      if (rc >= 0 && (int)(intptr_t)ts > 0) {
        int rc2 = cosmo_futex_wake(addr, (int)(intptr_t)ts, pshare);
        if (rc2 > 0)
          rc += rc2;
      }
      break;
    default:
      return enosys();
  }
  if (rc < 0) {
    errno = -rc;
    return -1;
  }
  return rc;
}

/**
 * Translation layer for some Linux system calls:
 *
 * - `SYS_gettid`
 * - `SYS_getrandom`
 * - `SYS_getcpu`
 * - `SYS_futex` (wait, wake and their whole-bitset forms)
 * - `SYS_fchmod`, `SYS_fchown`, `SYS_fchmodat`, `SYS_copy_file_range`
 * - `SYS_renameat2`, `SYS_syncfs`, `SYS_statx`, `SYS_getdents64`
 * - `SYS_pidfd_open`, `SYS_pidfd_send_signal`, `SYS_pidfd_getfd` (Linux
 *   XNU and Windows, ENOSYS elsewhere), `SYS_clone3` as fork() with
 *   CLONE_PIDFD
 * - `SYS_kcmp` for `KCMP_FILE` on this process's own descriptors
 * - `SYS_openat2`, its resolve flags walked a component at a time
 *
 * Any other number goes to the kernel as is on Linux, with up to six
 * arguments, like glibc's syscall(). The other hosts have no such
 * numbers, so it's ENOSYS there.
 *
 * @return system call result, or -1 w/ errno
 */

void *mremap(void *, size_t, size_t, int, ...);
int umount2(const char *, int);

#define A0 ((void *)a[0])
#define A1 ((void *)a[1])
#define A2 ((void *)a[2])
#define A3 ((void *)a[3])
#define A4 ((void *)a[4])
#define A5 ((void *)a[5])

// a posix function's errno number as the raw call's failure
static long posix_rc(int err) {
  if (err) {
    errno = err;
    return -1;
  }
  return 0;
}

// the calls the other systems answer through the library's own
// functions. the stat family stays out: the kernel's struct stat isn't
// ours. so do the calls whose kernel ABI isn't the library's (pselect6,
// rt_sigaction, clone)
// the kernel's sigset is 8 bytes; a program that sizes it as _NSIG / 8
// gets the host's _NSIG, which is 32 on xnu
// rt_sigaction takes the kernel's struct, which isn't struct sigaction
static int sys_rt_sigaction_emul(int sig, const struct sigaction_linux *act,
                                 struct sigaction_linux *old) {
  struct sigaction sa, prev;
  if (act) {
    bzero(&sa, sizeof(sa));
    sa.sa_handler = act->sa_handler;
    sa.sa_flags = act->sa_flags;
    sa.sa_restorer = act->sa_restorer;
    sa.sa_mask = act->sa_mask[0] | (uint64_t)act->sa_mask[1] << 32;
  }
  int rc = sigaction(sig, act ? &sa : 0, old ? &prev : 0);
  if (!rc && old) {
    old->sa_handler = prev.sa_handler;
    old->sa_flags = prev.sa_flags;
    old->sa_restorer = prev.sa_restorer;
    old->sa_mask[0] = prev.sa_mask;
    old->sa_mask[1] = prev.sa_mask >> 32;
  }
  return rc;
}

static bool IsSigsetSize(long n) {
  return n == sizeof(sigset_t) || n == _NSIG / 8;
}

// pselect6 writes the time left back into the timeout and takes the
// mask as a {mask, size} pair, where the size matters only for a mask
static long syscall_pselect6(long *a) {
  struct timespec *ts = (struct timespec *)a[4];
  const struct {
    const sigset_t *s;
    size_t n;
  } *ss = (void *)a[5];
  const sigset_t *mask = 0;
  struct timespec deadline;
  long rc;
  if (ss && ss->s) {
    if (!IsSigsetSize(ss->n))
      return einval();
    mask = ss->s;
  }
  if (ts) {
    if (ts->tv_sec < 0 || ts->tv_nsec < 0 || ts->tv_nsec >= 1000000000)
      return einval();
    deadline = timespec_add(timespec_mono(), *ts);
  }
  rc = pselect(a[0], (fd_set *)a[1], (fd_set *)a[2], (fd_set *)a[3], ts, mask);
  if (ts && (rc != -1 || errno == EINTR)) {
    struct timespec now = timespec_mono();
    *ts = timespec_cmp(now, deadline) >= 0 ? timespec_zero
                                            : timespec_sub(deadline, now);
  }
  return rc;
}

static long syscall_more(long number, long *a) {
  switch (number) {
    // process
    case SYS_getpid: return getpid();
    case SYS_getppid: return getppid();
    case SYS_getuid: return getuid();
    case SYS_geteuid: return geteuid();
    case SYS_getgid: return getgid();
    case SYS_getegid: return getegid();
    case SYS_setuid: return setuid(a[0]);
    case SYS_setgid: return setgid(a[0]);
    case SYS_setreuid: return setreuid(a[0], a[1]);
    case SYS_setregid: return setregid(a[0], a[1]);
    case SYS_setresuid: return setresuid(a[0], a[1], a[2]);
    case SYS_setresgid: return setresgid(a[0], a[1], a[2]);
    case SYS_getresuid: return getresuid(A0, A1, A2);
    case SYS_getresgid: return getresgid(A0, A1, A2);
    case SYS_getgroups: return getgroups(a[0], A1);
    case SYS_setgroups: return setgroups(a[0], A1);
    case SYS_getpgid: return getpgid(a[0]);
    case SYS_setpgid: return setpgid(a[0], a[1]);
    case SYS_getsid: return getsid(a[0]);
    case SYS_setsid: return setsid();
#ifdef SYS_getpgrp
    case SYS_getpgrp: return getpgrp();
#endif
    case SYS_kill: return kill(a[0], a[1]);
#ifdef SYS_rt_sigqueueinfo
    case SYS_rt_sigqueueinfo:
      if (IsWindows())
        return __rt_sigqueueinfo_nt(a[0], a[1], A2);
      return IsXnuSilicon() ? __rt_sigqueueinfo_xnu(a[0], a[1], A2) : enosys();
#endif
    case SYS_tgkill: return tgkill(a[0], a[1], a[2]);
    case SYS_execveat: return execveat(a[0], A1, A2, A3, a[4]);
    case SYS_set_robust_list: return sys_set_robust_list_emul(A0, a[1]);
    case SYS_get_robust_list:
      return sys_get_robust_list_emul(a[0], A1, A2);
    case SYS_tkill: return tkill(a[0], a[1]);
    case SYS_exit_group: _Exit(a[0]);
    case SYS_exit:
      if (atomic_load(&_pthread_count) > 1)
        pthread_exit((void *)a[0]);
      _Exit(a[0]);
    case SYS_wait4: return wait4(a[0], A1, a[2], A3);
    case SYS_waitid:
      if (A4 && !(a[3] & WNOWAIT)) {
        // the raw system call fills a struct rusage the way wait4() does
        int pid = a[0] == P_PID ? a[1] : a[0] == P_PGID ? (a[1] ? -a[1] : 0) : -1;
        int wopts = (a[3] & (WNOHANG | WCONTINUED)) |
                    ((a[3] & WSTOPPED) ? WUNTRACED : 0);
        int ws = 0;
        int rc = wait4(pid, &ws, wopts, A4);
        if (rc == -1)
          return -1;
        if (A2) {
          siginfo_t *si = A2;
          memset(si, 0, sizeof(*si));
          si->si_signo = SIGCHLD;
          si->si_pid = rc;
          if (WIFEXITED(ws)) {
            si->si_code = CLD_EXITED;
            si->si_status = WEXITSTATUS(ws);
          } else if (WIFSTOPPED(ws)) {
            si->si_code = CLD_STOPPED;
            si->si_status = WSTOPSIG(ws);
          } else if (WIFCONTINUED(ws)) {
            si->si_code = CLD_CONTINUED;
            si->si_status = SIGCONT;
          } else {
            si->si_code = WCOREDUMP(ws) ? CLD_DUMPED : CLD_KILLED;
            si->si_status = WTERMSIG(ws);
          }
        }
        return 0;
      }
      return waitid(a[0], a[1], A2, a[3]);
#ifdef SYS_fork
    case SYS_fork: return fork();
#endif
    case SYS_clone: {
      // without a function the child goes on from here, as fork() does;
      // a thread has nowhere to start
      if (a[0] & CLONE_THREAD)
        return enosys();
      if (a[0] & (CLONE_NEWCGROUP | CLONE_NEWIPC | CLONE_NEWNET | CLONE_NEWNS |
                  CLONE_NEWPID | CLONE_NEWUSER | CLONE_NEWUTS))
        return eperm();
      int pid = fork();
      if (pid > 0 && IsWindows() && (a[0] & 0xff) != SIGCHLD)
        __proc_set_exitsig(pid, a[0] & 0xff);
      return pid;
    }
    case SYS_openat2: return __openat2(a[0], A1, A2, a[3]);
    case SYS_clone3:
      return IsXnuSilicon() || IsWindows() ? __clone3_xnu(A0, a[1])
                                           : enosys();
    case SYS_execve: return execve(A0, A1, A2);
    case SYS_sched_yield: return sched_yield();
    case SYS_sched_getaffinity: {
      // the kernel answers with the size it wrote
      if (sched_getaffinity(a[0], a[1], A2) == -1)
        return -1;
      return a[1] < 128 ? a[1] : 128;
    }
    case SYS_sched_setaffinity: return sched_setaffinity(a[0], a[1], A2);
    case SYS_sched_getscheduler: return sched_getscheduler(a[0]);
    case SYS_sched_setscheduler: return sched_setscheduler(a[0], a[1], A2);
    case SYS_sched_getparam: return sched_getparam(a[0], A1);
    case SYS_sched_setparam: return sched_setparam(a[0], A1);
    case SYS_sched_setattr:
      return IsXnu() || IsWindows() ? __sched_setattr_xnu(a[0], A1, a[2])
                                    : enosys();
    case SYS_sched_getattr:
      return IsXnu() || IsWindows()
                 ? __sched_getattr_xnu(a[0], A1, a[2], a[3])
                 : enosys();
    case SYS_ioprio_get:
      return IsXnu() || IsWindows() ? __ioprio_get_xnu(a[0], a[1])
                                    : enosys();
    case SYS_ioprio_set:
      return IsXnu() || IsWindows() ? __ioprio_set_xnu(a[0], a[1], a[2])
                                    : enosys();
    case SYS_sched_get_priority_max: return sched_get_priority_max(a[0]);
    case SYS_sched_get_priority_min: return sched_get_priority_min(a[0]);
    case SYS_getpriority: {
      // the kernel hands back 20 minus the nice value
      int e = errno;
      errno = 0;
      int n = getpriority(a[0], a[1]);
      if (n == -1 && errno)
        return -1;
      errno = e;
      return 20 - n;
    }
    case SYS_setpriority: return setpriority(a[0], a[1], a[2]);
    case SYS_getrlimit: return getrlimit(a[0], A1);
    case SYS_setrlimit: return setrlimit(a[0], A1);
    case SYS_prlimit64: return prlimit(a[0], a[1], A2, A3);
    case SYS_getrusage: return getrusage(a[0], A1);
    case SYS_times: return times(A0);
    case SYS_uname: return uname(A0);
    case SYS_sysinfo: return sysinfo(A0);
    case SYS_umask: return umask(a[0]);
    case SYS_personality: return personality(a[0]);
    case SYS_unshare: return unshare(a[0]);
    case SYS_setns: return setns(a[0], a[1]);
    case SYS_capget: return capget(A0, A1);
    case SYS_capset: return capset(A0, A1);
    case SYS_prctl: return prctl(a[0], a[1], a[2], a[3], a[4]);
    // files
    case SYS_read: return read(a[0], A1, a[2]);
    case SYS_write: return write(a[0], A1, a[2]);
    case SYS_pread64: return pread(a[0], A1, a[2], a[3]);
    case SYS_pwrite64: return pwrite(a[0], A1, a[2], a[3]);
    case SYS_readv: return readv(a[0], A1, a[2]);
    case SYS_writev: return writev(a[0], A1, a[2]);
    case SYS_preadv: return preadv(a[0], A1, a[2], a[3] | (a[4] << 32));
    case SYS_pwritev: return pwritev(a[0], A1, a[2], a[3] | (a[4] << 32));
#ifdef SYS_preadv2
    case SYS_preadv2: return preadv2(a[0], A1, a[2], a[3] | (a[4] << 32), a[5]);
    case SYS_pwritev2: return pwritev2(a[0], A1, a[2], a[3] | (a[4] << 32), a[5]);
#endif
    case SYS_openat: return openat(a[0], A1, a[2], a[3]);
#ifdef SYS_setxattr
    case SYS_setxattr: return setxattr(A0, A1, A2, a[3], a[4]);
    case SYS_lsetxattr: return lsetxattr(A0, A1, A2, a[3], a[4]);
    case SYS_fsetxattr: return fsetxattr(a[0], A1, A2, a[3], a[4]);
    case SYS_getxattr: return getxattr(A0, A1, A2, a[3]);
    case SYS_lgetxattr: return lgetxattr(A0, A1, A2, a[3]);
    case SYS_fgetxattr: return fgetxattr(a[0], A1, A2, a[3]);
    case SYS_listxattr: return listxattr(A0, A1, a[2]);
    case SYS_llistxattr: return llistxattr(A0, A1, a[2]);
    case SYS_flistxattr: return flistxattr(a[0], A1, a[2]);
    case SYS_removexattr: return removexattr(A0, A1);
    case SYS_lremovexattr: return lremovexattr(A0, A1);
    case SYS_fremovexattr: return fremovexattr(a[0], A1);
#endif
#ifdef SYS_open
    case SYS_open: return open(A0, a[1], a[2]);
    case SYS_creat: return creat(A0, a[1]);
    case SYS_dup2: return dup2(a[0], a[1]);
    case SYS_pipe: return pipe(A0);
    case SYS_poll: return poll(A0, a[1], a[2]);
    case SYS_select: return select(a[0], A1, A2, A3, A4);
    case SYS_epoll_create: return _weaken(epoll_create) ? _weaken(epoll_create)(a[0]) : enosys();
    case SYS_epoll_wait: return _weaken(epoll_wait) ? _weaken(epoll_wait)(a[0], A1, a[2], a[3]) : enosys();
    case SYS_alarm: return alarm(a[0]);
    case SYS_pause: return pause();
    case SYS_access: return access(A0, a[1]);
    case SYS_chmod: return chmod(A0, a[1]);
    case SYS_chown: return chown(A0, a[1], a[2]);
    case SYS_lchown: return lchown(A0, a[1], a[2]);
    case SYS_mkdir: return mkdir(A0, a[1]);
    case SYS_rmdir: return rmdir(A0);
    case SYS_unlink: return unlink(A0);
    case SYS_rename: return rename(A0, A1);
    case SYS_link: return link(A0, A1);
    case SYS_symlink: return symlink(A0, A1);
    case SYS_readlink: return readlink(A0, A1, a[2]);
    case SYS_mknod: return mknod(A0, a[1], a[2]);
    case SYS_getdents: return sys_getdents_emul(a[0], (char *)a[1], a[2]);
#endif
    case SYS_close: return close(a[0]);
    case SYS_close_range: return close_range(a[0], a[1], a[2]);
    case SYS_dup: return dup(a[0]);
    case SYS_dup3: return dup3(a[0], a[1], a[2]);
    case SYS_pipe2: return pipe2(A0, a[1]);
    case SYS_lseek: return lseek(a[0], a[1], a[2]);
    case SYS_fcntl: return fcntl(a[0], a[1], a[2]);
    case SYS_ioctl: return ioctl(a[0], a[1], A2);
    case SYS_fsync: return fsync(a[0]);
    case SYS_fdatasync: return fdatasync(a[0]);
    case SYS_sync:
      sync();
      return 0;
    case SYS_ftruncate: return ftruncate(a[0], a[1]);
    case SYS_truncate: return truncate(A0, a[1]);
    case SYS_fallocate: return fallocate(a[0], a[1], a[2], a[3]);
    case SYS_fadvise64: return posix_rc(posix_fadvise(a[0], a[1], a[2], a[3]));
    case SYS_readahead: return readahead(a[0], a[1], a[2]);
    case SYS_mkdirat: return mkdirat(a[0], A1, a[2]);
    case SYS_mknodat: return mknodat(a[0], A1, a[2], a[3]);
    case SYS_unlinkat: return unlinkat(a[0], A1, a[2]);
    case SYS_renameat: return renameat(a[0], A1, a[2], A3);
    case SYS_linkat: return linkat(a[0], A1, a[2], A3, a[4]);
    case SYS_symlinkat: return symlinkat(A0, a[1], A2);
    case SYS_readlinkat: return readlinkat(a[0], A1, A2, a[3]);
    case SYS_fchownat: return fchownat(a[0], A1, a[2], a[3], a[4]);
    case SYS_faccessat: return faccessat(a[0], A1, a[2], 0);
    case SYS_faccessat2: return faccessat(a[0], A1, a[2], a[3]);
    case SYS_utimensat: return utimensat(a[0], A1, A2, a[3]);
    case SYS_chdir: return chdir(A0);
    case SYS_fchdir: return fchdir(a[0]);
    case SYS_getcwd: {
      // the kernel answers with the length it wrote, nul included
      if (!getcwd(A0, a[1]))
        return -1;
      return strlen(A0) + 1;
    }
    case SYS_flock: return flock(a[0], a[1]);
    case SYS_chroot: return chroot(A0);
    case SYS_mount: return mount(A0, A1, A2, a[3], A4);
    case SYS_umount2: return umount2(A0, a[1]);
    // memory
    case SYS_mmap: return (long)mmap(A0, a[1], a[2], a[3], a[4], a[5]);
    case SYS_munmap: return munmap(A0, a[1]);
    case SYS_mprotect: return mprotect(A0, a[1], a[2]);
    case SYS_mremap: return (long)mremap(A0, a[1], a[2], a[3], A4);
    case SYS_madvise: return madvise(A0, a[1], a[2]);
    case SYS_msync: return msync(A0, a[1], a[2]);
    case SYS_mincore: return mincore(A0, a[1], A2);
    case SYS_mlock: return mlock(A0, a[1]);
    case SYS_mlock2:
      if (a[2] & ~1)
        return einval();
      return mlock(A0, a[1]);
    case SYS_munlock: return munlock(A0, a[1]);
    case SYS_mlockall: return mlockall(a[0]);
    case SYS_munlockall: return munlockall();
    case SYS_brk: {
      // the kernel answers with the break it ended up with
      brk(A0);
      return (long)sbrk(0);
    }
    // descriptors with a kernel object behind them
    case SYS_inotify_init1: return inotify_init1(a[0]);
    case SYS_inotify_add_watch: return inotify_add_watch(a[0], A1, a[2]);
    case SYS_inotify_rm_watch: return inotify_rm_watch(a[0], a[1]);
    case SYS_timerfd_create: return timerfd_create(a[0], a[1]);
    case SYS_timerfd_settime: return timerfd_settime(a[0], a[1], A2, A3);
    case SYS_timerfd_gettime: return timerfd_gettime(a[0], A1);
    case SYS_signalfd4:
      if (a[2] != sizeof(sigset_t))
        return einval();
      return signalfd(a[0], A1, a[3]);
    case SYS_epoll_create1: return _weaken(epoll_create1) ? _weaken(epoll_create1)(a[0]) : enosys();
    case SYS_epoll_ctl: return _weaken(epoll_ctl) ? _weaken(epoll_ctl)(a[0], a[1], a[2], A3) : enosys();
    case SYS_epoll_pwait:
      if (a[4] && a[5] != sizeof(sigset_t))
        return einval();
      return _weaken(epoll_pwait) ? _weaken(epoll_pwait)(a[0], A1, a[2], a[3], A4) : enosys();
    case SYS_pselect6: return syscall_pselect6(a);
    case SYS_ppoll:
      if (a[3] && a[4] != sizeof(sigset_t))
        return einval();
      return ppoll(A0, a[1], A2, A3);
    // sockets and epoll, which a program has only if it uses them
    // through the library too
    case SYS_socket: return _weaken(socket) ? _weaken(socket)(a[0], a[1], a[2]) : enosys();
    case SYS_socketpair: return _weaken(socketpair) ? _weaken(socketpair)(a[0], a[1], a[2], A3) : enosys();
    case SYS_bind: return _weaken(bind) ? _weaken(bind)(a[0], A1, a[2]) : enosys();
    case SYS_listen: return _weaken(listen) ? _weaken(listen)(a[0], a[1]) : enosys();
    case SYS_accept: return _weaken(accept) ? _weaken(accept)(a[0], A1, A2) : enosys();
    case SYS_accept4: return _weaken(accept4) ? _weaken(accept4)(a[0], A1, A2, a[3]) : enosys();
    case SYS_connect: return _weaken(connect) ? _weaken(connect)(a[0], A1, a[2]) : enosys();
    case SYS_shutdown: return _weaken(shutdown) ? _weaken(shutdown)(a[0], a[1]) : enosys();
    case SYS_sendto: return _weaken(sendto) ? _weaken(sendto)(a[0], A1, a[2], a[3], A4, a[5]) : enosys();
    case SYS_recvfrom: return _weaken(recvfrom) ? _weaken(recvfrom)(a[0], A1, a[2], a[3], A4, A5) : enosys();
    case SYS_sendmsg: return _weaken(sendmsg) ? _weaken(sendmsg)(a[0], A1, a[2]) : enosys();
    case SYS_recvmsg: return _weaken(recvmsg) ? _weaken(recvmsg)(a[0], A1, a[2]) : enosys();
    case SYS_sendmmsg: return _weaken(sendmmsg) ? _weaken(sendmmsg)(a[0], A1, a[2], a[3]) : enosys();
    case SYS_recvmmsg: return _weaken(recvmmsg) ? _weaken(recvmmsg)(a[0], A1, a[2], a[3], A4) : enosys();
    case SYS_getsockname: return _weaken(getsockname) ? _weaken(getsockname)(a[0], A1, A2) : enosys();
    case SYS_getpeername: return _weaken(getpeername) ? _weaken(getpeername)(a[0], A1, A2) : enosys();
    case SYS_getsockopt: return _weaken(getsockopt) ? _weaken(getsockopt)(a[0], a[1], a[2], A3, A4) : enosys();
    case SYS_setsockopt: return _weaken(setsockopt) ? _weaken(setsockopt)(a[0], a[1], a[2], A3, a[4]) : enosys();
    // time
    case SYS_clock_gettime: return clock_gettime(a[0], A1);
    case SYS_clock_getres: return clock_getres(a[0], A1);
    case SYS_clock_settime: return clock_settime(a[0], A1);
    case SYS_clock_nanosleep:
      return posix_rc(clock_nanosleep(a[0], a[1], A2, A3));
    case SYS_nanosleep: return nanosleep(A0, A1);
    case SYS_gettimeofday: return gettimeofday(A0, A1);
    case SYS_settimeofday: return settimeofday(A0, A1);
    case SYS_getitimer: return getitimer(a[0], A1);
    case SYS_setitimer: return setitimer(a[0], A1, A2);
    case SYS_timer_create: return sys_timer_create_emul(a[0], A1, A2);
    case SYS_timer_settime:
      return timer_settime(sys_timer_emul(a[0]), a[1], A2, A3);
    case SYS_timer_gettime: return timer_gettime(sys_timer_emul(a[0]), A1);
    case SYS_timer_delete: return sys_timer_delete_emul(a[0]);
    case SYS_timer_getoverrun: return timer_getoverrun(sys_timer_emul(a[0]));
    // signals
    case SYS_rt_sigaction:
      if (!IsSigsetSize(a[3]))
        return einval();
      return sys_rt_sigaction_emul(a[0], A1, A2);
    case SYS_rt_sigprocmask:
      if (!IsSigsetSize(a[3]))
        return einval();
      return sigprocmask(a[0], A1, A2);
    case SYS_rt_sigpending:
      if (!IsSigsetSize(a[1]))
        return einval();
      return sigpending(A0);
    case SYS_rt_sigsuspend:
      if (!IsSigsetSize(a[1]))
        return einval();
      return sigsuspend(A0);
    case SYS_rt_sigtimedwait:
      if (!IsSigsetSize(a[3]))
        return einval();
      return sigtimedwait(A0, A1, A2);
    case SYS_sigaltstack: return sigaltstack(A0, A1);
    default: return enosys();
  }
}

long syscall(long number, ...) {
  switch (number) {
    default: {
      long a[6];
      va_list va;
      va_start(va, number);
      for (int i = 0; i < 6; ++i)
        a[i] = va_arg(va, long);
      va_end(va);
      if (!IsLinux())
        return syscall_more(number, a);
      // a clone3() that's a fork goes through fork(), which tells the
      // child's runtime it's a new process
      if (number == SYS_clone3 && __clone3_forklike(A0, a[1]))
        return __clone3_xnu(A0, a[1]);
      return __raw_syscall_linux(number, a[0], a[1], a[2], a[3], a[4], a[5]);
    }
    case SYS_futex: {
      va_list va;
      va_start(va, number);
      if (IsLinux()) {
        // the call goes to the kernel as is, like glibc's syscall()
        void *addr = va_arg(va, void *);
        int op = va_arg(va, int);
        int val = va_arg(va, int);
        const struct timespec *ts = va_arg(va, const struct timespec *);
        void *addr2 = va_arg(va, void *);
        int val3 = va_arg(va, int);
        va_end(va);
        return sys_futex(addr, op, val, ts, addr2, val3);
      }
      long rc = sys_futex_emul(va);
      va_end(va);
      return rc;
    }
    case SYS_execveat: {
      // the kernel doesn't know an ape binary, which execveat() then
      // runs through the loader
      va_list va;
      va_start(va, number);
      int dirfd = va_arg(va, int);
      const char *path = va_arg(va, const char *);
      char *const *argv = va_arg(va, char *const *);
      char *const *envp = va_arg(va, char *const *);
      int flags = va_arg(va, int);
      va_end(va);
      return execveat(dirfd, path, argv, envp, flags);
    }
    case SYS_fchmod: {
      va_list va;
      va_start(va, number);
      int fd = va_arg(va, int);
      unsigned mode = va_arg(va, unsigned);
      va_end(va);
      return fchmod(fd, mode);
    }
    case SYS_fchown: {
      va_list va;
      va_start(va, number);
      int fd = va_arg(va, int);
      unsigned uid = va_arg(va, unsigned);
      unsigned gid = va_arg(va, unsigned);
      va_end(va);
      return fchown(fd, uid, gid);
    }
    case SYS_fchmodat: {
      // the three argument form, since the kernel has no flags word here
      va_list va;
      va_start(va, number);
      int dirfd = va_arg(va, int);
      const char *path = va_arg(va, const char *);
      unsigned mode = va_arg(va, unsigned);
      va_end(va);
      return fchmodat(dirfd, path, mode, 0);
    }
    case SYS_copy_file_range: {
      va_list va;
      va_start(va, number);
      int in = va_arg(va, int);
      long *inoff = va_arg(va, long *);
      int out = va_arg(va, int);
      long *outoff = va_arg(va, long *);
      size_t len = va_arg(va, size_t);
      unsigned flags = va_arg(va, unsigned);
      va_end(va);
      return copy_file_range(in, inoff, out, outoff, len, flags);
    }
    case SYS_eventfd2: {
      va_list va;
      va_start(va, number);
      unsigned initval = va_arg(va, unsigned);
      int flags = va_arg(va, int);
      va_end(va);
      return eventfd(initval, flags);
    }
#ifdef SYS_eventfd
    case SYS_eventfd: {
      va_list va;
      va_start(va, number);
      unsigned initval = va_arg(va, unsigned);
      va_end(va);
      return eventfd(initval, 0);
    }
#endif
    case SYS_memfd_create: {
      va_list va;
      va_start(va, number);
      const char *name = va_arg(va, const char *);
      unsigned flags = va_arg(va, unsigned);
      va_end(va);
      return memfd_create(name, flags);
    }
    case SYS_renameat2: {
      va_list va;
      va_start(va, number);
      int olddirfd = va_arg(va, int);
      const char *oldpath = va_arg(va, const char *);
      int newdirfd = va_arg(va, int);
      const char *newpath = va_arg(va, const char *);
      unsigned flags = va_arg(va, unsigned);
      va_end(va);
      return renameat2(olddirfd, oldpath, newdirfd, newpath, flags);
    }
    case SYS_syncfs: {
      va_list va;
      va_start(va, number);
      int fd = va_arg(va, int);
      va_end(va);
      return syncfs(fd);
    }
    case SYS_getdents64: {
      va_list va;
      va_start(va, number);
      int fd = va_arg(va, int);
      void *buf = va_arg(va, void *);
      size_t len = va_arg(va, size_t);
      va_end(va);
      // dirstream.c lives in libc/stdio, which may not be linked
      if (!_weaken(getdents64))
        return enosys();
      return _weaken(getdents64)(fd, buf, len);
    }
    case SYS_statx: {
      va_list va;
      va_start(va, number);
      int dirfd = va_arg(va, int);
      const char *path = va_arg(va, const char *);
      int flags = va_arg(va, int);
      unsigned mask = va_arg(va, unsigned);
      struct statx *out = va_arg(va, struct statx *);
      va_end(va);
      return statx(dirfd, path, flags, mask, out);
    }
    case SYS_kcmp: {
      va_list va;
      va_start(va, number);
      int pid1 = va_arg(va, int);
      int pid2 = va_arg(va, int);
      int type = va_arg(va, int);
      unsigned long idx1 = va_arg(va, unsigned long);
      unsigned long idx2 = va_arg(va, unsigned long);
      va_end(va);
      if (IsLinux())
        return sys_kcmp(pid1, pid2, type, idx1, idx2);
      // off linux, two of this process's descriptors are told apart by
      // the object behind them, which is what KCMP_FILE asks about. the
      // other kinds, and another process's descriptors, have no answer
      if (type != KCMP_FILE || pid1 != pid2 || pid1 != getpid())
        return enosys();
      struct stat a, b;
      if (fstat((int)idx1, &a) == -1 || fstat((int)idx2, &b) == -1)
        return -1;
      return a.st_dev == b.st_dev && a.st_ino == b.st_ino ? 0 : 1;
    }
    case SYS_pidfd_open: {
      va_list va;
      va_start(va, number);
      int pid = va_arg(va, int);
      unsigned flags = va_arg(va, unsigned);
      va_end(va);
      if (IsXnuSilicon())
        return __pidfd_open_xnu(pid, flags);
      if (IsWindows())
        return __pidfd_open_nt(pid, flags);
      return IsLinux() ? sys_pidfd_open(pid, flags) : enosys();
    }
    case SYS_pidfd_send_signal: {
      va_list va;
      va_start(va, number);
      int pidfd = va_arg(va, int);
      int sig = va_arg(va, int);
      void *info = va_arg(va, void *);
      unsigned flags = va_arg(va, unsigned);
      va_end(va);
      if (IsXnuSilicon() || IsWindows())
        return __pidfd_send_signal_xnu(pidfd, sig, info, flags);
      return IsLinux() ? sys_pidfd_send_signal(pidfd, sig, info, flags)
                       : enosys();
    }
    case SYS_pidfd_getfd: {
      va_list va;
      va_start(va, number);
      int pidfd = va_arg(va, int);
      int targetfd = va_arg(va, int);
      unsigned flags = va_arg(va, unsigned);
      va_end(va);
      if (IsXnuSilicon() || IsWindows())
        return __pidfd_getfd_xnu(pidfd, targetfd, flags);
      return IsLinux() ? sys_pidfd_getfd(pidfd, targetfd, flags) : enosys();
    }
    case SYS_gettid:
      return gettid();
    case SYS_getrandom: {
      va_list va;
      va_start(va, number);
      void *buf = va_arg(va, void *);
      size_t buflen = va_arg(va, size_t);
      unsigned flags = va_arg(va, unsigned);
      va_end(va);
      return getrandom(buf, buflen, flags);
    }
    case SYS_getcpu: {
      va_list va;
      va_start(va, number);
      unsigned *cpu = va_arg(va, unsigned *);
      unsigned *node = va_arg(va, unsigned *);
      va_end(va);
      return getcpu(cpu, node);
    }
  }
}
