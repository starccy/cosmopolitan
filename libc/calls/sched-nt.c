#include "libc/calls/calls.h"
#include "libc/calls/struct/sched_param.h"
#include "libc/calls/syscall-nt.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/errno.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/dll.h"
#include "libc/nt/enum/threadpriority.h"
#include "libc/nt/enum/processaccess.h"
#include "libc/nt/errors.h"
#include "libc/nt/process.h"
#include "libc/nt/runtime.h"
#include "libc/nt/thread.h"
#include "libc/sysv/consts/sched.h"
#include "libc/sysv/errfuns.h"
#include "libc/thread/posixthread.internal.h"
#include "libc/thread/tls.h"

// linux schedules threads and names them by tid here, 0 being the caller
// and the process id its main thread. win32 has a priority level per
// thread: SCHED_OTHER's nice values spread over idle to highest,
// SCHED_IDLE is idle, and the realtime policies are time critical
// another process's policy is only kept

#define kNtThreadPriorityErrorReturn 0x7fffffff

#define OTHERS 16

// another process's policy and io priority, only kept
static struct {
  int pid, policy, ioprio;
} g_others[OTHERS];

// the thread the id names, with the thread list locked by the caller
static textwindows struct PosixThread *find(int tid) {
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

static textwindows int64_t handle(struct PosixThread *pt) {
  if (pt == (struct PosixThread *)__get_tls()->tib_pthread)
    return GetCurrentThread();
  return _pthread_syshand(pt);
}

textwindows int __nice2nt(int nice) {
  if (nice <= -9)
    return kNtThreadPriorityHighest;
  if (nice <= -3)
    return kNtThreadPriorityAboveNormal;
  if (nice <= 3)
    return kNtThreadPriorityNormal;
  if (nice <= 9)
    return kNtThreadPriorityBelowNormal;
  if (nice <= 15)
    return kNtThreadPriorityLowest;
  return kNtThreadPriorityIdle;
}

textwindows int __nt2nice(int level) {
  switch (level) {
    case kNtThreadPriorityTimeCritical:
      return -20;
    case kNtThreadPriorityHighest:
      return -12;
    case kNtThreadPriorityAboveNormal:
      return -6;
    case kNtThreadPriorityBelowNormal:
      return 6;
    case kNtThreadPriorityLowest:
      return 12;
    case kNtThreadPriorityIdle:
      return 19;
    default:
      return 0;
  }
}

// the level a thread's policy asks for. SCHED_OTHER keeps the level its
// nice value set, unless the thread is coming off a policy that owns one
static textwindows int level_of(struct PosixThread *pt, int64_t h) {
  int policy = pt->pt_attr.__schedpolicy;
  if (policy == SCHED_FIFO || policy == SCHED_RR)
    return kNtThreadPriorityTimeCritical;
  if (policy == SCHED_IDLE)
    return kNtThreadPriorityIdle;
  int cur = GetThreadPriority(h);
  if (cur == kNtThreadPriorityTimeCritical || cur == kNtThreadPriorityIdle ||
      cur == kNtThreadPriorityErrorReturn)
    return kNtThreadPriorityNormal;
  return cur;
}

textwindows int __pthread_reschedule_nt(struct PosixThread *pt) {
  int64_t h = handle(pt);
  if (!SetThreadPriority(h, level_of(pt, h)))
    return __winerr();
  return 0;
}

static textwindows bool param_ok(int policy, int prio) {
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

// whether a process exists, a zombie included
static textwindows bool alive(int pid) {
  int64_t h = OpenProcess(kNtProcessQueryLimitedInformation, false, pid);
  if (!h)
    return GetLastError() == kNtErrorAccessDenied;
  CloseHandle(h);
  return true;
}

// a process that isn't this one: -1 w/ ESRCH when there's none
static textwindows int other(int pid) {
  if (pid <= 0 || !alive(pid))
    return esrch();
  for (int i = 0; i < OTHERS; ++i)
    if (g_others[i].pid == pid)
      return i;
  for (int i = 0; i < OTHERS; ++i)
    if (!g_others[i].pid || !alive(g_others[i].pid)) {
      g_others[i].pid = pid;
      g_others[i].policy = SCHED_OTHER;
      g_others[i].ioprio = 0;
      return i;
    }
  return enomem();
}

textwindows int sys_sched_setscheduler_nt(int tid, int policy,
                                          const struct sched_param *param) {
  int rc;
  if (!param)
    return einval();
  if (tid < 0)
    return einval();
  policy &= ~SCHED_RESET_ON_FORK;
  if (!param_ok(policy, param->sched_priority))
    return einval();
  _pthread_lock();
  struct PosixThread *pt = find(tid);
  if (!pt) {
    rc = -2;
  } else {
    int old = pt->pt_attr.__schedpolicy;
    pt->pt_attr.__schedpolicy = policy;
    pt->pt_attr.__schedparam = param->sched_priority;
    rc = __pthread_reschedule_nt(pt) ? -1 : old;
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

textwindows int sys_sched_getscheduler_nt(int tid) {
  int rc;
  if (tid < 0)
    return einval();
  _pthread_lock();
  struct PosixThread *pt = find(tid);
  rc = pt ? pt->pt_attr.__schedpolicy : -2;
  _pthread_unlock();
  if (rc != -2)
    return rc;
  int i = other(tid);
  return i < 0 ? -1 : g_others[i].policy;
}

textwindows int sys_sched_setparam_nt(int tid, const struct sched_param *param) {
  int rc;
  if (tid < 0 || !param)
    return einval();
  _pthread_lock();
  struct PosixThread *pt = find(tid);
  if (!pt) {
    rc = -2;
  } else if (!param_ok(pt->pt_attr.__schedpolicy, param->sched_priority)) {
    rc = einval();
  } else {
    pt->pt_attr.__schedparam = param->sched_priority;
    rc = __pthread_reschedule_nt(pt);
  }
  _pthread_unlock();
  if (rc != -2)
    return rc;
  int i = other(tid);
  if (i < 0)
    return -1;
  return param_ok(g_others[i].policy, param->sched_priority) ? 0 : einval();
}

textwindows int sys_sched_getparam_nt(int tid, struct sched_param *param) {
  int rc;
  if (tid < 0 || !param)
    return einval();
  _pthread_lock();
  struct PosixThread *pt = find(tid);
  if (!pt) {
    rc = -2;
  } else {
    param->sched_priority = pt->pt_attr.__schedparam;
    rc = 0;
  }
  _pthread_unlock();
  if (rc != -2)
    return rc;
  if (other(tid) < 0)
    return -1;
  param->sched_priority = 0;
  return 0;
}

/**
 * The io priority linux keeps per thread, which is only kept here: a
 * value set is read back. `set` is -1 to read.
 *
 * @return the value, or -1 w/ errno
 */
textwindows int __ioprio_nt(int tid, int set) {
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

// setpriority() and getpriority() on a tid of this process; -2 when the
// id isn't one of our threads
textwindows int __sched_setnice_nt(int tid, int nice) {
  int rc;
  _pthread_lock();
  struct PosixThread *pt = find(tid);
  if (!pt)
    rc = -2;
  else
    rc = SetThreadPriority(handle(pt), __nice2nt(nice)) ? 0 : __winerr();
  _pthread_unlock();
  return rc;
}

textwindows int __sched_getnice_nt(int tid, int *out) {
  int rc;
  _pthread_lock();
  struct PosixThread *pt = find(tid);
  if (!pt) {
    rc = -2;
  } else {
    int level = GetThreadPriority(handle(pt));
    if (level == kNtThreadPriorityErrorReturn) {
      rc = __winerr();
    } else {
      *out = __nt2nice(level);
      rc = 0;
    }
  }
  _pthread_unlock();
  return rc;
}
