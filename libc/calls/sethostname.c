#include "libc/calls/calls.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/intrin/strace.h"
#include "libc/runtime/runtime.h"
#include "libc/sysv/errfuns.h"

/**
 * Changes the machine's host name.
 *
 * @return 0 on success, or -1 w/ errno
 * @raise ENOSYS on Windows, MacOS, OpenBSD and NetBSD
 * @raise EPERM if not root
 */
int sethostname(const char *name, size_t len) {
  int rc;
  if (IsWindows()) {
    rc = enosys();
  } else if (IsXnu()) {
    // no system call of its own; the sysctl wants root like linux does
    int mib[2] = {1 /* CTL_KERN */, 10 /* KERN_HOSTNAME */};
    rc = getuid() ? eperm() : sysctl(mib, 2, 0, 0, (void *)name, len);
  } else {
    rc = sys_sethostname(name, len);
  }
  STRACE("sethostname(%#.*s, %'zu) → %d% m", (int)len, name, len, rc);
  return rc;
}
