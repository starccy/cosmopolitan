#include "libc/calls/sched-sysv.internal.h"
#include "libc/calls/calls.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/errno.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/dll.h"
#include "libc/thread/tls.h"
#include "libc/runtime/syslib.internal.h"
#include "libc/sysv/consts/sched.h"
#include "libc/sysv/errfuns.h"
#include "libc/thread/posixthread.internal.h"
#include "libc/calls/struct/cpuset.h"

// xnu has no scheduler system calls. libpthread sets a thread's policy
// through mach, and a thread made on apple silicon is a host pthread, so
// the host's functions are looked up by name and handed its handle. the
// caller sees linux's ranges, 0 for SCHED_OTHER and 1 to 99 for the
// realtime policies: a realtime priority is spread over the host's range
// for that policy, SCHED_OTHER gets the middle of its range, which is
// the host's default, and SCHED_BATCH and SCHED_IDLE count as SCHED_OTHER

struct XnuSchedParam {
  int sched_priority;
  char opaque[4];
};

static void *xnu_sym(const char *name) {
  return __syslib->__dlsym((void *)-2, name);
}

static int xnu_policy(int policy) {
  switch (policy) {
    case SCHED_OTHER:
    case SCHED_BATCH:
    case SCHED_IDLE:
      return 1;
    case SCHED_FIFO:
      return 4;
    case SCHED_RR:
      return 2;
    default:
      return -1;
  }
}

int __pthread_reschedule_xnu(struct PosixThread *pt) {
  int (*setparam)(intptr_t, int, const struct XnuSchedParam *);
  int (*prio_min)(int);
  int (*prio_max)(int);
  int policy = pt->pt_attr.__schedpolicy & ~SCHED_RESET_ON_FORK;
  int prio = pt->pt_attr.__schedparam;
  int host, lo, hi, err;
  struct XnuSchedParam p = {0};
  bool realtime = policy == SCHED_FIFO || policy == SCHED_RR;
  if ((host = xnu_policy(policy)) == -1)
    return einval();
  if (realtime ? (prio < 1 || prio > 99) : prio != 0)
    return einval();
  if (!(setparam = xnu_sym("pthread_setschedparam")) ||
      !(prio_min = xnu_sym("sched_get_priority_min")) ||
      !(prio_max = xnu_sym("sched_get_priority_max")))
    return enosys();
  lo = prio_min(host);
  hi = prio_max(host);
  if (lo < 0 || hi < lo)
    return enosys();
  p.sched_priority = realtime ? lo + (prio - 1) * (hi - lo) / 98 : (lo + hi) / 2;
  if ((err = setparam(_pthread_syshand(pt), host, &p))) {
    errno = err;
    return -1;
  }
  return 0;
}

// linux names a thread by its tid, 0 being the caller and the process
// id its main thread. a thread of this process keeps its policy in its
// attributes; another process has no scheduler the kernel will show,
// so what was set on it is kept in a small table, SCHED_OTHER until
// then, and its existence is checked with a null signal

#define OTHERS 64

// the cpu mask linux keeps per thread, kept here for the process,
// see sched_setaffinity.c
cpu_set_t __affinity_xnu;
bool __affinity_set_xnu;

/**
 * The cpu sched_getcpu() reports: the real one, unless the mask this
 * process set excludes it, when it's the mask's first.
 */
int __affinity_cpu_xnu(int cpu) {
  if (!__affinity_set_xnu || cpu < 0 || cpu >= CPU_SETSIZE ||
      CPU_ISSET(cpu, &__affinity_xnu))
    return cpu;
  for (int i = 0; i < CPU_SETSIZE; ++i)
    if (CPU_ISSET(i, &__affinity_xnu))
      return i;
  return cpu;
}

static struct {
  int pid, policy, ioprio;
} g_others[OTHERS];

static struct PosixThread *find(int tid) {
  if (!tid || tid == gettid())
    return (struct PosixThread *)__get_tls()->tib_pthread;
  if (tid == getpid())
    return &_pthread_static;
  for (struct Dll *e = dll_first(_pthread_list); e;
       e = dll_next(_pthread_list, e)) {
    struct PosixThread *pt = POSIXTHREAD_CONTAINER(e);
    if (atomic_load_explicit(&pt->tib->tib_ptid, memory_order_relaxed) == tid)
      return pt;
  }
  return 0;
}

static bool param_ok(int policy, int prio) {
  switch (policy) {
    case SCHED_OTHER:
    case SCHED_BATCH:
    case SCHED_IDLE:
      return !prio;
    case SCHED_FIFO:
    case SCHED_RR:
      return prio >= 1 && prio <= 99;
    default:
      return false;
  }
}

// a process that isn't this one: -1 w/ ESRCH when there's none
static int other(int pid) {
  if (sys_kill(pid, 0, 1) == -1 && errno == ESRCH)
    return esrch();
  errno = 0;
  for (int i = 0; i < OTHERS; ++i)
    if (g_others[i].pid == pid)
      return i;
  for (int i = 0; i < OTHERS; ++i)
    if (!g_others[i].pid || (sys_kill(g_others[i].pid, 0, 1) == -1 &&
                             errno == ESRCH)) {
      errno = 0;
      g_others[i] = (typeof(g_others[0])){pid, SCHED_OTHER, 0};
      return i;
    }
  return enomem();
}

/**
 * Policy of a thread or process, like sched_getscheduler() on linux.
 */
int sys_sched_getscheduler_xnu(int tid) {
  if (tid < 0)
    return einval();
  _pthread_lock();
  struct PosixThread *pt = find(tid);
  int rc = pt ? pt->pt_attr.__schedpolicy & ~SCHED_RESET_ON_FORK : -2;
  _pthread_unlock();
  if (rc != -2)
    return rc;
  int i = other(tid);
  return i < 0 ? -1 : g_others[i].policy;
}

/**
 * Sets a thread's policy, like sched_setscheduler() on linux: a thread
 * of this process is rescheduled through the host, another process
 * only remembered.
 *
 * @return the former policy, or -1 w/ errno
 */
int sys_sched_setscheduler_xnu(int tid, int policy, const struct sched_param *param) {
  if (tid < 0)
    return einval();
  if (!param)
    return einval();
  int reset = policy & SCHED_RESET_ON_FORK;
  policy &= ~SCHED_RESET_ON_FORK;
  if (!param_ok(policy, param->sched_priority))
    return einval();
  _pthread_lock();
  struct PosixThread *pt = find(tid);
  int rc = -2;
  if (pt) {
    int oldpolicy = pt->pt_attr.__schedpolicy;
    int oldparam = pt->pt_attr.__schedparam;
    pt->pt_attr.__schedpolicy = policy | reset;
    pt->pt_attr.__schedparam = param->sched_priority;
    rc = oldpolicy & ~SCHED_RESET_ON_FORK;
    if (__pthread_reschedule_xnu(pt) == -1 &&
        (policy == SCHED_FIFO || policy == SCHED_RR)) {
      pt->pt_attr.__schedpolicy = oldpolicy;
      pt->pt_attr.__schedparam = oldparam;
      rc = -1;
    }
  }
  _pthread_unlock();
  if (rc != -2)
    return rc;
  int i = other(tid);
  if (i < 0)
    return -1;
  rc = g_others[i].policy;
  g_others[i].policy = policy;
  return rc;
}

/**
 * Priority of a thread, like sched_getparam() on linux.
 */
int sys_sched_getparam_xnu(int tid, struct sched_param *param) {
  if (tid < 0)
    return einval();
  if (!param)
    return einval();
  _pthread_lock();
  struct PosixThread *pt = find(tid);
  if (pt)
    param->sched_priority = pt->pt_attr.__schedparam;
  _pthread_unlock();
  if (pt)
    return 0;
  if (other(tid) < 0)
    return -1;
  param->sched_priority = 0;
  return 0;
}

/**
 * Sets a thread's priority under its policy, like sched_setparam().
 */
int sys_sched_setparam_xnu(int tid, const struct sched_param *param) {
  if (tid < 0)
    return einval();
  if (!param)
    return einval();
  _pthread_lock();
  struct PosixThread *pt = find(tid);
  int rc = -2;
  if (pt) {
    int policy = pt->pt_attr.__schedpolicy & ~SCHED_RESET_ON_FORK;
    if (!param_ok(policy, param->sched_priority)) {
      rc = einval();
    } else {
      int old = pt->pt_attr.__schedparam;
      pt->pt_attr.__schedparam = param->sched_priority;
      rc = 0;
      if (__pthread_reschedule_xnu(pt) == -1 &&
          (policy == SCHED_FIFO || policy == SCHED_RR)) {
        pt->pt_attr.__schedparam = old;
        rc = -1;
      }
    }
  }
  _pthread_unlock();
  if (rc != -2)
    return rc;
  if (other(tid) < 0)
    return -1;
  return param->sched_priority ? einval() : 0;
}

/**
 * The io priority linux keeps per thread, which xnu has nothing for:
 * a value set is read back. `set` is -1 to read.
 *
 * @return the value, or -1 w/ errno
 */
int __ioprio_xnu(int tid, int set) {
  static int own;  // this process, every thread alike
  if (tid < 0)
    return einval();
  _pthread_lock();
  bool mine = !!find(tid);
  _pthread_unlock();
  if (mine) {
    if (set >= 0)
      own = set;
    return own;
  }
  int i = other(tid);
  if (i < 0)
    return -1;
  if (set >= 0)
    g_others[i].ioprio = set;
  return g_others[i].ioprio;
}
