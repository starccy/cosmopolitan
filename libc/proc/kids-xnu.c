#include "libc/calls/calls.h"
#include "libc/calls/struct/rusage.h"
#include "libc/calls/struct/rusage.internal.h"
#include "libc/calls/syscall_support-sysv.internal.h"
#include "libc/calls/struct/timespec.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/atomic.h"
#include "libc/proc/proc.h"
#include "libc/sysv/consts/sig.h"
#include "libc/sysv/consts/w.h"
#include "libc/sysv/errfuns.h"
#include "libc/thread/thread.h"
#include "libc/thread/posixthread.internal.h"

// the children of this process on xnu, for the wait flags its kernel
// hasn't got. __WNOTHREAD wants the calling thread's own children, and
// a clone() child whose exit sends a signal other than SIGCHLD is one
// that only __WCLONE or __WALL finds, while a wait without them skips
// it. fork() records each child with the thread that made it; the
// record goes when the child is reaped. a wait that filters by these
// rules asks the kernel about each candidate with WNOHANG and sleeps
// on a kqueue of their exits in between

#define KIDS 512

#define XEVFILT_PROC (-5)
#define XEV_ADD      0x0001
#define XEV_ENABLE   0x0004
#define XNOTE_EXIT   0x80000000u

struct KeventXnu {
  uint64_t ident;
  int16_t filter;
  uint16_t flags;
  uint32_t fflags;
  int64_t data;
  uint64_t udata;
};

struct Kid {
  int pid, tid, exitsig;
};

static struct {
  atomic_int lock;
  int n;
  int clones;  // children whose exit signal isn't SIGCHLD
  struct Kid v[KIDS];
} g_kids;

static void Lock(void) {
  int want = 0;
  while (!atomic_compare_exchange_weak_explicit(&g_kids.lock, &want, 1,
                                                memory_order_acquire,
                                                memory_order_relaxed)) {
    want = 0;
    pthread_pause_np();
  }
}

static void Unlock(void) {
  atomic_store_explicit(&g_kids.lock, 0, memory_order_release);
}

static struct Kid *Find(int pid) {
  for (int i = 0; i < g_kids.n; ++i)
    if (g_kids.v[i].pid == pid)
      return g_kids.v + i;
  return 0;
}

void __kids_born_xnu(int pid) {
  Lock();
  struct Kid *k = Find(pid);
  if (!k && g_kids.n < KIDS)
    k = g_kids.v + g_kids.n++;
  if (k)
    *k = (struct Kid){pid, gettid(), SIGCHLD};
  Unlock();
}

void __kids_exitsig_xnu(int pid, int sig) {
  Lock();
  struct Kid *k = Find(pid);
  if (k) {
    if (k->exitsig == SIGCHLD && sig != SIGCHLD)
      ++g_kids.clones;
    else if (k->exitsig != SIGCHLD && sig == SIGCHLD)
      --g_kids.clones;
    k->exitsig = sig;
  }
  Unlock();
}

void __kids_reaped_xnu(int pid) {
  Lock();
  struct Kid *k = Find(pid);
  if (k) {
    if (k->exitsig != SIGCHLD)
      --g_kids.clones;
    *k = g_kids.v[--g_kids.n];
  }
  Unlock();
}

/**
 * Lists the children the thread `tid` forked, 0 for the main thread.
 *
 * @return how many were written, at most `max`
 */
int __kids_list_xnu(int tid, int *out, int max) {
  int n = 0;
  if (!tid)
    tid = atomic_load_explicit(&_pthread_static.tib->tib_ptid,
                               memory_order_relaxed);
  Lock();
  for (int i = 0; i < g_kids.n && n < max; ++i)
    if (g_kids.v[i].tid == tid)
      out[n++] = g_kids.v[i].pid;
  Unlock();
  return n;
}

void __kids_wipe_xnu(void) {
  g_kids.n = 0;
  g_kids.clones = 0;
  atomic_store_explicit(&g_kids.lock, 0, memory_order_relaxed);
}

/**
 * Whether a wait with `options` must go through the table.
 */
bool __kids_filter_xnu(int options) {
  if (options & (__WNOTHREAD | __WCLONE))
    return true;
  return !(options & __WALL) &&
         atomic_load_explicit((atomic_int *)&g_kids.clones,
                              memory_order_relaxed) > 0;
}

static bool Matches(const struct Kid *k, int pid, int options, int pgrp) {
  if ((options & __WNOTHREAD) && k->tid != gettid())
    return false;
  if (!(options & __WALL) &&
      (k->exitsig != SIGCHLD) != !!(options & __WCLONE))
    return false;
  if (pid == -1)
    return true;
  if (pid > 0)
    return k->pid == pid;
  int e = errno;
  int g = getpgid(k->pid);
  errno = e;
  return g == (pid ? -pid : pgrp);
}

/**
 * Picks the children a wait for `pid` with `options` may take.
 *
 * @return how many, with their pids in `out`; -1 for a known child
 *     `pid` names that the options rule out, 0 for none
 */
int __kids_pick_xnu(int pid, int options, int *out, int max) {
  int n = 0;
  int pgrp = pid ? 0 : getpgrp();
  Lock();
  if (pid > 0) {
    struct Kid *k = Find(pid);
    if (k) {
      if (Matches(k, pid, options, pgrp))
        out[n++] = pid;
      else
        n = -1;
    }
  } else {
    for (int i = 0; i < g_kids.n && n < max; ++i)
      if (Matches(g_kids.v + i, pid, options, pgrp))
        out[n++] = g_kids.v[i].pid;
  }
  Unlock();
  return n;
}

/**
 * Sleeps until one of the children exits, or `ms` pass if not -1.
 *
 * @return 0 when woken, 1 when one is gone already, -1 w/ errno
 */
int __kids_block_xnu(const int *pids, int n, int ms) {
  struct KeventXnu ev[64];
  struct timespec zero = {0};
  int kq = sys_kqueue();
  if (kq == -1)
    return -1;
  int m = 0;
  for (int i = 0; i < n && m < 64; ++i)
    ev[m++] = (struct KeventXnu){pids[i], XEVFILT_PROC, XEV_ADD | XEV_ENABLE,
                                 XNOTE_EXIT};
  int rc = sys_kevent(kq, ev, m, 0, 0, &zero);
  if (rc != -1) {
    struct KeventXnu out;
    struct timespec to = {ms / 1000, (ms % 1000) * 1000000L};
    rc = sys_kevent(kq, 0, 0, &out, 1, ms < 0 ? 0 : &to);
    if (rc != -1)
      rc = 0;
  } else {
    rc = 1;
  }
  int e = errno;
  sys_close(kq);
  errno = e;
  return rc;
}

static bool Reaps(int ws) {
  return (ws & 0xff) != 0x7f && ws != 0xffff;
}

/**
 * wait4() through the table, see __kids_filter_xnu().
 */
int __wait4_kids_xnu(int pid, int *ws, int options, struct rusage *ru) {
  int pids[64], rc;
  int hostopts = options & ~(__WALL | __WCLONE | __WNOTHREAD);
  if (pid > 0) {
    int n = __kids_pick_xnu(pid, options, pids, 1);
    if (n < 0)
      return echild();
    rc = sys_wait4(pid, ws, hostopts, ru);
    if (rc > 0 && Reaps(*ws))
      __kids_reaped_xnu(rc);
    return rc;
  }
  for (;;) {
    int n = __kids_pick_xnu(pid, options, pids, 64);
    if (n <= 0)
      return echild();
    for (int i = 0; i < n; ++i) {
      rc = sys_wait4(pids[i], ws, hostopts | WNOHANG, ru);
      if (rc > 0) {
        if (Reaps(*ws))
          __kids_reaped_xnu(rc);
        return rc;
      }
      if (rc == -1) {
        if (errno != ECHILD)
          return -1;
        __kids_reaped_xnu(pids[i]);
      }
    }
    if (options & WNOHANG)
      return 0;
    rc = __kids_block_xnu(pids, n, (options & (WUNTRACED | WCONTINUED)) ? 50
                                                                        : -1);
    if (rc == -1)
      return -1;
  }
}
