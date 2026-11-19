#include "libc/calls/sysvipc.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/intrin/strace.h"
#include "libc/sysv/errfuns.h"

int msgsnd(int id, const void *msg, size_t size, int flags) {
  int rc;
  if (IsLinux()) {
    rc = sys_msgsnd(id, msg, size, flags);
  } else if (IsXnu() || IsWindows()) {
    rc = __msgsnd_emu(id, msg, size, flags);
  } else {
    rc = enosys();
  }
  STRACE("msgsnd(%d, %p, %'zu, %#x) → %d% m", id, msg, size, flags, rc);
  return rc;
}
