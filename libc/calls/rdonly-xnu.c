#include "libc/calls/internal.h"
#include "libc/calls/state.internal.h"
#include "libc/dce.h"
#include "libc/intrin/fds.h"
#include "libc/sysv/pib.h"

/**
 * Carries the read-only mark of a /proc/self/fd reopening to its dup.
 */
void __rdonly_dup_xnu(int oldfd, int newfd) {
  struct Fds *fds = &__get_pib()->fds;
  if (!IsXnu() || oldfd < 0 || oldfd >= fds->n || !fds->p[oldfd].xnurdonly ||
      newfd < 0)
    return;
  __fds_lock();
  if (__ensurefds_unlocked(newfd) != -1)
    fds->p[newfd].xnurdonly = true;
  __fds_unlock();
}

/**
 * Whether `fd` is such a read-only reopening, which can't be written.
 */
bool __rdonly_xnu(int fd) {
  struct Fds *fds = &__get_pib()->fds;
  return IsXnu() && fd >= 0 && fd < fds->n &&
         (fds->p[fd].xnurdonly || (fds->p[fd].xnuopath & 8));
}
