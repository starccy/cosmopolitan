#include "libc/calls/internal.h"
#include "libc/calls/sysvipc.h"
#include "libc/calls/rawsyscall.internal.h"
#include "libc/calls/struct/timespec.internal.h"
#include "libc/mem/alloca.h"
#include "libc/dce.h"
#include "libc/intrin/strace.h"
#include "libc/sysv/errfuns.h"

#ifdef __x86_64__
#define NR_SEMTIMEDOP 220
#else
#define NR_SEMTIMEDOP 192
#endif

int semtimedop(int id, struct sembuf *ops, size_t nops,
               const struct timespec *timeout) {
  int rc;
  if (IsLinux()) {
    rc = __raw_syscall_linux(NR_SEMTIMEDOP, id, (long)ops, nops,
                             (long)timeout, 0, 0);
  } else if (IsXnu()) {
    rc = __semtimedop_xnu(id, ops, nops, timeout);
  } else if (IsWindows()) {
    rc = __semtimedop_emu(id, ops, nops, timeout);
  } else {
    rc = enosys();
  }
  STRACE("semtimedop(%d, %p, %'zu, %s) → %d% m", id, ops, nops,
         DescribeTimespec(0, timeout), rc);
  return rc;
}
