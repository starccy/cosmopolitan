#include "libc/calls/struct/timespec.h"
#include "libc/calls/struct/timespec.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/runtime/syslib.internal.h"
#include "libc/sysv/consts/clock.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/intrin/weaken.h"

// linux's per-process cpu clocks, clockid_t values below zero that
// clock_getcpuclockid() makes: ~pid << 3, with the kind in the low
// bits (0 profiling, 1 virtual, 2 scheduling) and 4 for a thread. xnu
// has proc_pid_rusage() for other processes, in mach time units

struct RusageInfoV0 {
  uint8_t uuid[16];
  uint64_t user_time;
  uint64_t system_time;
  uint8_t rest[512];
};

int sys_clock_gettime_pid_xnu(int clock, struct timespec *ts) {
  static int (*rusage)(int, int, void *);
  static int (*timebase)(uint32_t[2]);
  static uint32_t tb[2];
  int kind = clock & 3;
  int pid = ~(clock >> 3);
  // a thread's clock, as pthread_getcpuclockid() hands out
  if (clock & 4)
    return _weaken(__clock_gettime_tid) ? _weaken(__clock_gettime_tid)(clock, ts)
                                        : -EINVAL;
  if (kind == 3 || pid < 0)
    return -EINVAL;
  if (!pid)
    return __syslib->__clock_gettime(
        __clock2host(CLOCK_PROCESS_CPUTIME_ID), ts);
  if (!rusage) {
    timebase = __syslib->__dlsym((void *)-2, "mach_timebase_info");
    if (timebase)
      timebase(tb);
    rusage = __syslib->__dlsym((void *)-2, "proc_pid_rusage");
    if (!rusage || !tb[1])
      return -ENOSYS;
  }
  struct RusageInfoV0 ri;
  if (rusage(pid, 0, &ri))
    return -ESRCH;
  uint64_t raw = ri.user_time + (kind == 1 ? 0 : ri.system_time);
  uint64_t ns = (unsigned __int128)raw * tb[0] / tb[1];
  ts->tv_sec = ns / 1000000000;
  ts->tv_nsec = ns % 1000000000;
  return 0;
}
