#include "libc/calls/internal.h"
#include "libc/calls/sysvipc.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/intrin/strace.h"
#include "libc/sysv/errfuns.h"

int semget(key_t key, int nsems, int flags) {
  int rc;
  if (IsLinux()) {
    rc = sys_semget(key, nsems, flags);
  } else if (IsXnu()) {
    rc = __semget_xnu(key, nsems, flags);
  } else if (IsWindows()) {
    rc = __semget_emu(key, nsems, flags);
  } else {
    rc = enosys();
  }
  STRACE("semget(%d, %d, %#o) → %d% m", key, nsems, flags, rc);
  return rc;
}
