#include "libc/calls/sysvipc.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/intrin/strace.h"
#include "libc/sysv/errfuns.h"

int msgctl(int id, int cmd, struct msqid_ds *buf) {
  int rc;
  if (IsLinux()) {
    rc = sys_msgctl(id, cmd, buf);
  } else if (IsXnu() || IsWindows()) {
    rc = __msgctl_emu(id, cmd, buf);
  } else {
    rc = enosys();
  }
  STRACE("msgctl(%d, %d, %p) → %d% m", id, cmd, buf, rc);
  return rc;
}
