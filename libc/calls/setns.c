#include "libc/calls/calls.h"
#include "libc/dce.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/weaken.h"
#include "libc/procfs/procfs.internal.h"
#include "libc/sysv/consts/clone.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/errfuns.h"

// there's one set of namespaces off linux, which the /proc/<pid>/ns
// files all name. entering one's own user namespace is EINVAL there;
// the others take CAP_SYS_ADMIN, which root stands for here
static int setns_other(int fd, int nstype) {
  if (fcntl(fd, F_GETFD) == -1)
    return -1;
  int type = _weaken(__procfs_nstype) ? _weaken(__procfs_nstype)(fd) : 0;
  if (!type || type == CLONE_NEWUSER)
    return einval();
  if (geteuid())
    return eperm();
  if (nstype && nstype != type)
    return einval();
  return 0;
}

/**
 * Enters the namespace a file descriptor refers to.
 *
 * @param fd is a namespace file from /proc/<pid>/ns or a pidfd
 * @param nstype is the CLONE_NEW* the namespace must be, or 0 for any
 * @return 0 on success, or -1 w/ errno
 * @raise EINVAL for a file that's no namespace, or names another type,
 *     or the caller's own user namespace
 * @raise EPERM for the others, unless root, off Linux, which has one
 *     set of namespaces
 */
int setns(int fd, int nstype) {
  int rc;
  if (IsLinux()) {
    rc = sys_setns(fd, nstype);
  } else {
    rc = setns_other(fd, nstype);
  }
  STRACE("setns(%d, %#x) → %d% m", fd, nstype, rc);
  return rc;
}
