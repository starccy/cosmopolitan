#include "libc/calls/sysvipc.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/intrin/strace.h"
#include "libc/sysv/errfuns.h"

int klogctl(int type, char *buf, int len) {
  int rc;
  if (IsLinux()) {
    rc = sys_syslog(type, buf, len);
  } else {
    rc = enosys();
  }
  STRACE("klogctl(%d, %p, %d) → %d% m", type, buf, len, rc);
  return rc;
}
