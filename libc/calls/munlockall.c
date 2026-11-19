#include "libc/calls/calls.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/calls/syscall_support-sysv.internal.h"
#include "libc/errno.h"
#include "libc/dce.h"
#include "libc/intrin/strace.h"
#include "libc/sysv/errfuns.h"

/**
 * Unlocks all of the process's memory.
 *
 * @return 0 on success, or -1 w/ errno
 */
int munlockall(void) {
  int rc;
  if (IsXnu() || IsWindows()) {
    // the kernel may have no munlockall(); the table knows the ranges
    rc = IsWindows() ? enosys() : sys_munlockall();
    if (rc == -1 && errno == ENOSYS)
      rc = __munlock_ranges();
    __mlock_wipe();
  } else {
    rc = sys_munlockall();
  }
  STRACE("munlockall() → %d% m", rc);
  return rc;
}
