#include "libc/atomic.h"
#include "libc/calls/calls.h"
#include "libc/dce.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/weaken.h"
#include "libc/sysv/consts/clone.h"
#include "libc/sysv/errfuns.h"
#include "libc/thread/posixthread.internal.h"

#define CLONE_NEWTIME_ 0x00000080

#define UNSHARE_NAMESPACES                                              \
  (CLONE_NEWCGROUP | CLONE_NEWIPC | CLONE_NEWNET | CLONE_NEWNS |        \
   CLONE_NEWPID | CLONE_NEWTIME_ | CLONE_NEWUSER | CLONE_NEWUTS)

#define UNSHARE_FLAGS                                                   \
  (UNSHARE_NAMESPACES | CLONE_FILES | CLONE_FS | CLONE_SYSVSEM |        \
   CLONE_THREAD | CLONE_SIGHAND | CLONE_VM)

// nothing is shared with another process off linux, so the flags that
// ask to stop sharing succeed, the thread ones only while there's one
// thread, and namespaces don't exist
static int unshare_other(int flags) {
  if (flags & ~UNSHARE_FLAGS)
    return einval();
  if ((flags & (CLONE_THREAD | CLONE_SIGHAND | CLONE_VM)) &&
      _weaken(_pthread_count) &&
      atomic_load_explicit(_weaken(_pthread_count), memory_order_relaxed) > 1)
    return einval();
  if (flags & UNSHARE_NAMESPACES)
    return eperm();
  return 0;
}

/**
 * Moves the calling thread out of some of the namespaces it shares.
 *
 * @param flags is a bitmask of CLONE_NEW* and CLONE_FS/FILES/SYSVSEM
 * @return 0 on success, or -1 w/ errno
 * @raise EPERM for the CLONE_NEW* flags off Linux, where namespaces
 *     don't exist; the other flags succeed there since nothing is
 *     shared, the thread ones only in a single threaded process
 */
int unshare(int flags) {
  int rc;
  if (IsLinux()) {
    rc = sys_unshare(flags);
  } else {
    rc = unshare_other(flags);
  }
  STRACE("unshare(%#x) → %d% m", flags, rc);
  return rc;
}
