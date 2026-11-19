#include "libc/calls/sysvipc.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/intrin/strace.h"
#include "libc/sysv/errfuns.h"

ssize_t msgrcv(int id, void *msg, size_t size, long type, int flags) {
  ssize_t rc;
  if (IsLinux()) {
    rc = sys_msgrcv(id, msg, size, type, flags);
  } else if (IsXnu() || IsWindows()) {
    rc = __msgrcv_emu(id, msg, size, type, flags);
  } else {
    rc = enosys();
  }
  STRACE("msgrcv(%d, %p, %'zu, %ld, %#x) → %'ld% m", id, msg, size, type, flags, rc);
  return rc;
}
