#include "libc/calls/internal.h"
#include "libc/calls/sysvipc.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/intrin/strace.h"
#include "libc/sysv/errfuns.h"

int semop(int id, struct sembuf *ops, size_t nops) {
  int rc;
  if (IsLinux()) {
    rc = sys_semop(id, ops, nops);
  } else if (IsXnu()) {
    rc = __semop_xnu(id, ops, nops);
  } else if (IsWindows()) {
    rc = __semtimedop_emu(id, ops, nops, 0);
  } else {
    rc = enosys();
  }
  STRACE("semop(%d, %p, %'zu) → %d% m", id, ops, nops, rc);
  return rc;
}
