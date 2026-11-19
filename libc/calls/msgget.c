#include "libc/calls/sysvipc.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/intrin/strace.h"
#include "libc/sysv/errfuns.h"

int msgget(key_t key, int flags) {
  int rc;
  if (IsLinux()) {
    rc = sys_msgget(key, flags);
  } else if (IsXnu() || IsWindows()) {
    rc = __msgget_emu(key, flags);
  } else {
    rc = enosys();
  }
  STRACE("msgget(%d, %#o) → %d% m", key, flags, rc);
  return rc;
}
