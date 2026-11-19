#include "libc/calls/calls.h"
#include "libc/dce.h"
#include "libc/intrin/strace.h"
#include "libc/sysv/errfuns.h"

/**
 * Sets the NIS domain name of the system.
 *
 * @return 0 on success, or -1 w/ errno
 * @raise EPERM if not root
 * @raise ENOSYS on Windows
 */
int setdomainname(const char *name, size_t len) {
  int rc;
  if (IsLinux() || IsXnu()) {
    // xnu has no call for it; linux wants root
    rc = IsXnu() ? eperm() : sys_setdomainname(name, len);
  } else {
    rc = enosys();
  }
  STRACE("setdomainname(%#.*s, %zu) → %d% m", (int)len, name, len, rc);
  return rc;
}
