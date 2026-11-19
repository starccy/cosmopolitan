#include "libc/calls/calls.h"
#include "libc/calls/rawsyscall.internal.h"
#include "libc/dce.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/weaken.h"
#include "libc/isystem/sys/syscall.h"
#include "libc/str/str.h"
#include "libc/sysv/errfuns.h"
#include "libc/intrin/kprintf.h"

#define CAP_V1 0x19980330
#define CAP_V2 0x20071026
#define CAP_V3 0x20080522

struct CapHeader {
  uint32_t version;
  int pid;
};

struct CapData {
  uint32_t effective;
  uint32_t permitted;
  uint32_t inheritable;
};

/**
 * Reads a process's capability sets.
 *
 * Linux answers from the kernel. The other systems have no such thing,
 * so every set reads as empty, which is what a program checking for a
 * privilege should hear.
 *
 * @return 0 on success, or -1 w/ errno
 */
int capget(void *hdrp, void *datap) {
  int rc;
  struct CapHeader *h = hdrp;
  struct CapData *d = datap;
  if (IsLinux()) {
    rc = __raw_syscall_linux(SYS_capget, (long)hdrp, (long)datap, 0, 0, 0, 0);
  } else if (!h) {
    rc = efault();
  } else if (h->version != CAP_V1 && h->version != CAP_V2 &&
             h->version != CAP_V3) {
    h->version = CAP_V3;
    rc = einval();
  } else if (h->pid < 0) {
    rc = einval();
  } else if (h->pid && h->pid != getpid() &&
             (!_weaken(kill) || _weaken(kill)(h->pid, 0) == -1)) {
    rc = esrch();
  } else {
    if (d)
      bzero(d, sizeof(*d) * (h->version == CAP_V1 ? 1 : 2));
    rc = 0;
  }
  STRACE("capget(%p, %p) → %d% m", hdrp, datap, rc);
  return rc;
}

/**
 * Sets the calling thread's capability sets.
 *
 * @return 0 on success, or -1 w/ errno
 * @raise EPERM on systems other than Linux, where nothing may be raised
 */
int capset(void *hdrp, const void *datap) {
  int rc;
  if (IsLinux()) {
    rc = __raw_syscall_linux(SYS_capset, (long)hdrp, (long)datap, 0, 0, 0, 0);
  } else if (!hdrp || !datap || kisdangerous(hdrp) || kisdangerous(datap)) {
    rc = efault();
  } else {
    // nothing is held, so only a drop to nothing is a change that can
    // be made
    const struct CapHeader *h = hdrp;
    const struct CapData *d = datap;
    int n = h->version == CAP_V1 ? 1 : 2;
    rc = 0;
    for (int i = 0; i < n; ++i)
      if (d[i].effective || d[i].permitted || d[i].inheritable)
        rc = eperm();
  }
  STRACE("capset(%p, %p) → %d% m", hdrp, datap, rc);
  return rc;
}
