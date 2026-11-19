#include "libc/calls/internal.h"
#include "libc/calls/sysvipc.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/intrin/strace.h"
#include "libc/sysv/errfuns.h"

int semctl(int id, int num, int cmd, ...) {
  int rc;
  va_list va;
  unsigned long arg;
  va_start(va, cmd);
  // the fourth argument is union semun, a register's worth either way
  arg = va_arg(va, unsigned long);
  va_end(va);
  if (IsLinux()) {
    rc = sys_semctl(id, num, cmd, arg);
  } else if (IsXnu()) {
    rc = __semctl_xnu(id, num, cmd, arg);
  } else if (IsWindows()) {
    rc = __semctl_emu(id, num, cmd, arg);
  } else {
    rc = enosys();
  }
  STRACE("semctl(%d, %d, %d, %#lx) → %d% m", id, num, cmd, arg, rc);
  return rc;
}
