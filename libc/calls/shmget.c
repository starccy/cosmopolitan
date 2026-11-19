#include "libc/calls/sysvipc.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/intrin/strace.h"
#include "libc/sysv/errfuns.h"

int shmget(key_t key, size_t size, int flags) {
  int rc;
  if (IsLinux()) {
    rc = sys_shmget(key, size, flags);
  } else if (IsXnu() || IsWindows()) {
    rc = __shmget_emu(key, size, flags);
  } else {
    rc = enosys();
  }
  STRACE("shmget(%d, %'zu, %#o) → %d% m", key, size, flags, rc);
  return rc;
}
