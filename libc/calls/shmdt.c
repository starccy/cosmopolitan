#include "libc/calls/sysvipc.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/intrin/strace.h"
#include "libc/sysv/errfuns.h"

int shmdt(const void *addr) {
  int rc;
  if (IsLinux()) {
    rc = sys_shmdt(addr);
  } else if (IsXnu() || IsWindows()) {
    rc = __shmdt_emu(addr);
  } else {
    rc = enosys();
  }
  STRACE("shmdt(%p) → %d% m", addr, rc);
  return rc;
}
