#include "libc/calls/calls.h"
#include "libc/calls/sched-sysv.internal.h"
#include "libc/calls/struct/sched_param.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/kprintf.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/prio.h"
#include "libc/sysv/consts/sched.h"
#include "libc/sysv/errfuns.h"

// linux's sched_setattr() and sched_getattr() on xnu and windows, over
// the policy the thread keeps (see sched-xnu.c and sched-nt.c) and the
// nice value, which is the process's here; and ioprio_get() and
// ioprio_set(), whose value is only kept. the checks are the kernel's:
// the struct's size comes back in it when it's refused as E2BIG

struct SchedAttr {
  uint32_t size;
  uint32_t sched_policy;
  uint64_t sched_flags;
  int32_t sched_nice;
  uint32_t sched_priority;
  uint64_t sched_runtime;
  uint64_t sched_deadline;
  uint64_t sched_period;
  uint32_t sched_util_min;
  uint32_t sched_util_max;
};

#define SCHED_ATTR_SIZE_VER0 48
#define SCHED_FLAG_RESET_ON_FORK 0x01
#define SCHED_FLAG_RECLAIM       0x02
#define SCHED_FLAG_DL_OVERRUN    0x04
#define SCHED_FLAG_KEEP_POLICY   0x08
#define SCHED_FLAG_KEEP_PARAMS   0x10
#define SCHED_FLAG_UTIL_CLAMP    0x60
#define SCHED_FLAG_ALL           0x7f

static int Nice(int pid) {
  int e = errno;
  errno = 0;
  int n = getpriority(PRIO_PROCESS, pid);
  if (n == -1 && errno)
    return -1;
  errno = e;
  return n;
}

int __sched_setattr_xnu(int pid, void *uattr, unsigned flags) {
  struct SchedAttr a;
  if (!uattr || kisdangerous(uattr))
    return uattr ? efault() : einval();
  if (pid < 0)
    return einval();
  uint32_t size = ((struct SchedAttr *)uattr)->size;
  if (!size)
    size = SCHED_ATTR_SIZE_VER0;
  if (size < SCHED_ATTR_SIZE_VER0 || size > 4096)
    goto TooBig;
  bzero(&a, sizeof(a));
  memcpy(&a, uattr, size < sizeof(a) ? size : sizeof(a));
  for (uint32_t i = sizeof(a); i < size; ++i)
    if (((const char *)uattr)[i])
      goto TooBig;
  a.size = sizeof(a);
  if (flags)
    return einval();
  if (a.sched_flags & ~SCHED_FLAG_ALL)
    return einval();
  int policy = a.sched_policy;
  if (a.sched_flags & SCHED_FLAG_KEEP_POLICY)
    policy = -1;
  if (policy == SCHED_DEADLINE)
    return einval();
  if (policy != -1 && !(policy == SCHED_OTHER || policy == SCHED_FIFO ||
                        policy == SCHED_RR || policy == SCHED_BATCH ||
                        policy == SCHED_IDLE))
    return einval();
  if (a.sched_flags & (SCHED_FLAG_RECLAIM | SCHED_FLAG_DL_OVERRUN))
    return einval();
  if (a.sched_nice < -20 || a.sched_nice > 19)
    return einval();
  if (policy == -1) {
    if ((policy = sched_getscheduler(pid)) == -1)
      return -1;
  }
  if (a.sched_flags & SCHED_FLAG_KEEP_PARAMS) {
    struct sched_param p;
    if (sched_getparam(pid, &p) == -1)
      return -1;
    a.sched_priority = p.sched_priority;
  }
  struct sched_param p = {a.sched_priority};
  if (sched_setscheduler(
          pid, policy | (a.sched_flags & SCHED_FLAG_RESET_ON_FORK
                             ? SCHED_RESET_ON_FORK
                             : 0),
          &p) == -1)
    return -1;
  if (!(a.sched_flags & SCHED_FLAG_KEEP_PARAMS) &&
      (policy == SCHED_OTHER || policy == SCHED_BATCH) &&
      a.sched_nice != Nice(pid))
    setpriority(PRIO_PROCESS, pid, a.sched_nice);
  return 0;
TooBig:
  ((struct SchedAttr *)uattr)->size = sizeof(a);
  return e2big();
}

int __sched_getattr_xnu(int pid, void *uattr, unsigned usize, unsigned flags) {
  struct SchedAttr a;
  struct sched_param p;
  if (!uattr || kisdangerous(uattr))
    return uattr ? efault() : einval();
  if (usize < SCHED_ATTR_SIZE_VER0 || usize > 4096 || flags)
    return einval();
  if (pid < 0)
    return einval();
  int policy = sched_getscheduler(pid);
  if (policy == -1)
    return -1;
  if (sched_getparam(pid, &p) == -1)
    return -1;
  int nice = Nice(pid);
  if (nice == -1 && errno)
    return -1;
  bzero(&a, sizeof(a));
  a.sched_policy = policy;
  a.sched_priority = p.sched_priority;
  a.sched_nice = nice;
  a.sched_util_max = 1024;
  a.size = usize < sizeof(a) ? usize : sizeof(a);
  memcpy(uattr, &a, a.size);
  return 0;
}

#define IOPRIO_WHO_PROCESS 1
#define IOPRIO_WHO_PGRP    2
#define IOPRIO_WHO_USER    3
#define IOPRIO_CLASS_RT    1
#define IOPRIO_CLASS_BE    2
#define IOPRIO_CLASS_IDLE  3

static int Who(int which, int who) {
  if (which == IOPRIO_WHO_PROCESS)
    return who ? who : 0;
  if (which == IOPRIO_WHO_PGRP || which == IOPRIO_WHO_USER)
    return 0;  // this process stands for the group it's in
  return -1;
}

int __ioprio_get_xnu(int which, int who) {
  int tid = Who(which, who);
  if (tid == -1)
    return einval();
  return IsWindows() ? __ioprio_nt(tid, -1) : __ioprio_xnu(tid, -1);
}

int __ioprio_set_xnu(int which, int who, int ioprio) {
  int tid = Who(which, who);
  if (tid == -1)
    return einval();
  int class = ioprio >> 13, level = ioprio & 0x1fff;
  switch (class) {
    case IOPRIO_CLASS_RT:
      if (getuid())
        return eperm();
      __attribute__((__fallthrough__));
    case IOPRIO_CLASS_BE:
      if (level >= 8)
        return einval();
      break;
    case IOPRIO_CLASS_IDLE:
      break;
    case 0:
      if (level)
        return einval();
      break;
    default:
      return einval();
  }
  return (IsWindows() ? __ioprio_nt(tid, ioprio) : __ioprio_xnu(tid, ioprio)) ==
                 -1
             ? -1
             : 0;
}
