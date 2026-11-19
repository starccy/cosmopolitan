#include "libc/calls/struct/rlimit.h"
#include "libc/calls/struct/rusage.h"
#include "libc/calls/struct/rusage.internal.h"
#include "libc/calls/struct/timespec.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/rlimit.h"
#include "libc/runtime/syslib.internal.h"
#include "libc/sysv/consts/sig.h"
#include "libc/sysv/pib.h"
#include "libc/thread/tls.h"

// linux sends SIGXCPU when a process's cpu time reaches RLIMIT_CPU's
// soft limit and once a second from then on, and SIGKILL at the hard
// one. xnu sends one SIGXCPU and nothing more, so the
// kernel is told nothing and a thread of ours keeps the limit, as on
// windows. the thread is a host thread with a stack-bound tib, like
// the windows worker's, and per process: a fork child starts its own

static atomic_int owner;   // pid whose thread is running
static int64_t next_us;    // cpu time at which the next SIGXCPU is due

static int64_t CpuMicros(void) {
  struct rusage ru;
  if (__sys_getrusage(0, &ru) == -1)
    return -1;
  // xnu's timeval has a 32-bit tv_usec, with the seconds where linux
  // keeps them
  return (ru.ru_utime.tv_sec + ru.ru_stime.tv_sec) * 1000000ll +
         (uint32_t)ru.ru_utime.tv_usec + (uint32_t)ru.ru_stime.tv_usec;
}

dontinstrument static void *Worker(void *arg) {
  struct CosmoTib tls;
  __bootstrap_tls(&tls, __builtin_frame_address(0));
  int pid = __get_pib()->pid;
  for (;;) {
    struct timespec ts = {0, 100000000};
    __syslib->__nanosleep(&ts, 0);
    int64_t cpu = CpuMicros();
    if (cpu < 0)
      continue;
    uint64_t cur = ~__get_pib()->rlimit[RLIMIT_CPU].rlim_cur;
    uint64_t max = ~__get_pib()->rlimit[RLIMIT_CPU].rlim_max;
    if (max != RLIM_INFINITY && (uint64_t)(cpu / 1000000) >= max)
      sys_kill(pid, SIGKILL, 1);
    if (cur != RLIM_INFINITY && (uint64_t)(cpu / 1000000) >= cur &&
        cpu >= next_us) {
      next_us = cpu + 1000000;
      sys_kill(pid, SIGXCPU, 1);
    }
  }
  return 0;
}

/**
 * Starts the thread that keeps RLIMIT_CPU on xnu, if a limit is set.
 */
void __rlimit_cpu_launch_xnu(void) {
  if (!IsXnuSilicon())
    return;
  if (~__get_pib()->rlimit[RLIMIT_CPU].rlim_cur == RLIM_INFINITY &&
      ~__get_pib()->rlimit[RLIMIT_CPU].rlim_max == RLIM_INFINITY)
    return;
  int pid = __get_pib()->pid;
  if (atomic_load(&owner) == pid)
    return;
  next_us = 0;
  uintptr_t t;
  if (!__syslib->__pthread_create(&t, 0, Worker, 0))
    atomic_store(&owner, pid);
}
