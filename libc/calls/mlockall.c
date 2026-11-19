#include "libc/atomic.h"
#include "libc/calls/calls.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/errno.h"
#include "libc/intrin/atomic.h"
#include "libc/dce.h"
#include "libc/intrin/strace.h"
#include "libc/sysv/consts/mlock.h"
#include "libc/sysv/errfuns.h"

/**
 * Locks all of the process's memory into RAM.
 *
 * @param flags is MCL_CURRENT and/or MCL_FUTURE, plus MCL_ONFAULT on Linux
 * @return 0 on success, or -1 w/ errno
 */
extern atomic_bool __mlock_future;

int mlockall(int flags) {
  int rc;
  if (flags & ~(MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT)) {
    rc = einval();
  } else if (!IsLinux() && (flags & MCL_ONFAULT)) {
    rc = einval();
  } else if (IsXnu() || IsWindows()) {
    // MCL_FUTURE is kept by mmap(), see mlock.c; the kernel may have
    // no mlockall() at all
    if (flags & MCL_FUTURE)
      atomic_store_explicit(&__mlock_future, true, memory_order_relaxed);
    rc = 0;
    if (!IsWindows() && (flags & MCL_CURRENT) &&
        (rc = sys_mlockall(MCL_CURRENT)) == -1 && errno == ENOSYS)
      rc = 0;
  } else {
    rc = sys_mlockall(flags);
  }
  STRACE("mlockall(%#x) → %d% m", flags, rc);
  return rc;
}
