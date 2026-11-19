#include "libc/calls/internal.h"
#include "libc/thread/posixthread.internal.h"
#include "libc/thread/tls.h"

/**
 * Counts a read or write call of this thread for /proc/<pid>/io, which
 * linux keeps per task: the calls, and the bytes they moved.
 */
void __ioacct(bool write, ssize_t rc) {
  struct PosixThread *pt = (struct PosixThread *)__get_tls()->tib_pthread;
  if (!pt)
    return;
  pt->pt_io[2 + write]++;
  if (rc > 0)
    pt->pt_io[write] += rc;
}
