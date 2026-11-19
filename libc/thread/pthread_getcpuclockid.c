#include "libc/atomic.h"
#include "libc/calls/calls.h"
#include "libc/calls/struct/timespec.h"
#include "libc/calls/struct/timespec.internal.h"
#include "libc/cosmotime.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/fmt/wintime.internal.h"
#include "libc/intrin/dll.h"
#include "libc/intrin/strace.h"
#include "libc/nt/accounting.h"
#include "libc/nt/struct/filetime.h"
#include "libc/runtime/syslib.internal.h"
#include "libc/sysv/consts/clock.h"
#include "libc/thread/posixthread.internal.h"
#include "libc/thread/thread.h"
#include "libc/thread/thread2.h"

// Linux's CPU clock of a thread: tid in the upper bits, PERTHREAD and
// SCHED below. The same ids are handed out on the other hosts, where
// clock_gettime() routes them here.
#define CPUCLOCK_SCHED     2
#define CPUCLOCK_PERTHREAD 4
#define THREAD_CPUCLOCK(tid) \
  ((~(tid) << 3) | CPUCLOCK_PERTHREAD | CPUCLOCK_SCHED)
#define CPUCLOCK_TID(clock) (~((clock) >> 3))

#define XNU_RTLD_NOW          2
#define XNU_THREAD_BASIC_INFO 3
#define XNU_THREAD_BASIC_INFO_COUNT 10

struct XnuTimeValue {
  int32_t seconds;
  int32_t microseconds;
};

struct XnuThreadBasicInfo {
  struct XnuTimeValue user_time;
  struct XnuTimeValue system_time;
  int32_t cpu_usage;
  int32_t policy;
  int32_t run_state;
  int32_t flags;
  int32_t suspend_count;
  int32_t sleep_time;
};

static struct {
  atomic_int state;  // 0 untouched, 1 loading, 2 done
  unsigned (*machthread)(void *);
  int (*info)(unsigned, int, void *, unsigned *);
} g_xnu;

static void XnuInit(void) {
  int want = 0;
  if (!atomic_compare_exchange_strong(&g_xnu.state, &want, 1)) {
    while (atomic_load_explicit(&g_xnu.state, memory_order_acquire) != 2)
      ;
    return;
  }
  if (IsXnuSilicon() && __syslib && __syslib->__version >= 6) {
    void *h = __syslib->__dlopen("/usr/lib/libSystem.B.dylib", XNU_RTLD_NOW);
    if (h) {
      g_xnu.machthread = __syslib->__dlsym(h, "pthread_mach_thread_np");
      g_xnu.info = __syslib->__dlsym(h, "thread_info");
    }
  }
  atomic_store_explicit(&g_xnu.state, 2, memory_order_release);
}

static struct PosixThread *FindThread(int tid) {
  struct PosixThread *pt = 0;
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
  return pt;
}

// -errno, with the time in ts unless it's null
static int HostThreadTime(struct PosixThread *pt, struct timespec *ts) {
  if (IsWindows()) {
    struct NtFileTime ftExit, ftUser, ftKernel, ftCreation;
    if (!GetThreadTimes(_pthread_syshand(pt), &ftCreation, &ftExit,
                        &ftKernel, &ftUser))
      return -ESRCH;
    if (ts)
      *ts = WindowsDurationToTimeSpec(ReadFileTime(ftUser) +
                                      ReadFileTime(ftKernel));
    return 0;
  }
  if (IsXnu()) {
    struct XnuThreadBasicInfo bi;
    unsigned count = XNU_THREAD_BASIC_INFO_COUNT;
    XnuInit();
    if (!g_xnu.machthread || !g_xnu.info)
      return -ENOSYS;
    unsigned port = g_xnu.machthread((void *)_pthread_syshand(pt));
    if (!port || g_xnu.info(port, XNU_THREAD_BASIC_INFO, &bi, &count))
      return -ESRCH;
    if (ts) {
      int64_t micros = (bi.user_time.seconds + bi.system_time.seconds) *
                           1000000ll +
                       bi.user_time.microseconds + bi.system_time.microseconds;
      *ts = timespec_fromnanos(micros * 1000);
    }
    return 0;
  }
  return -ENOSYS;
}

/**
 * Reads the CPU clock of a thread on Windows and XNU.
 *
 * @return 0 on success, or -errno
 */
int __clock_gettime_tid(int clock, struct timespec *ts) {
  int tid = CPUCLOCK_TID(clock);
  if (tid == gettid())
    return clock_gettime(CLOCK_THREAD_CPUTIME_ID, ts) ? -errno : 0;
  struct PosixThread *pt = FindThread(tid);
  if (!pt)
    return -EINVAL;
  return HostThreadTime(pt, ts);
}

/**
 * Returns clock id for the CPU time of a thread.
 *
 * @return 0 on success, or an errno number
 * @raise ENOENT if the thread's clock can't be read on this system
 */
errno_t pthread_getcpuclockid(pthread_t thread, clockid_t *clock) {
  int rc = 0;
  struct PosixThread *pt = (struct PosixThread *)thread;
  if (IsLinux() || thread == pthread_self()) {
    *clock = THREAD_CPUCLOCK(_pthread_tid(pt));
  } else if ((rc = -HostThreadTime(pt, 0))) {
    rc = ENOENT;
  } else {
    *clock = THREAD_CPUCLOCK(_pthread_tid(pt));
  }
  STRACE("pthread_getcpuclockid(%p, [%d]) → %d", thread, rc ? 0 : *clock, rc);
  return rc;
}
