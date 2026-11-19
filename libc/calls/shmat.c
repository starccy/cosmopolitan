#include "libc/calls/sysvipc.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/intrin/strace.h"
#include "libc/sysv/errfuns.h"

void *shmat(int id, const void *addr, int flags) {
  void *rc;
  if (IsLinux()) {
    rc = (void *)sys_shmat(id, addr, flags);
  } else if (IsXnu() || IsWindows()) {
    rc = __shmat_emu(id, addr, flags);
  } else {
    enosys();
    rc = (void *)-1;
  }
  STRACE("shmat(%d, %p, %#x) → %p% m", id, addr, flags, rc);
  return rc;
}
