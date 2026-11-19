#include "libc/calls/internal.h"
#include "libc/calls/sysvipc.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/intrin/strace.h"
#include "libc/sysv/errfuns.h"

int shmctl(int id, int cmd, struct shmid_ds *buf) {
  int rc;
  if (IsLinux()) {
    rc = sys_shmctl(id, cmd, buf);
  } else if (IsXnu() || IsWindows()) {
    rc = __shmctl_emu(id, cmd, buf);
  } else {
    rc = enosys();
  }
  STRACE("shmctl(%d, %d, %p) → %d% m", id, cmd, buf, rc);
  return rc;
}
