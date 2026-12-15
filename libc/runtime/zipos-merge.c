#include "libc/intrin/weaken.h"
#include "libc/runtime/zipos.internal.h"
#include "libc/sysv/errfuns.h"

/**
 * Writes what the overlay directory holds into the executable.
 *
 * @return 0 on success, or -1 w/ errno
 * @raise ENOSYS if the program wasn't linked with the overlay
 * @raise EBUSY if another instance of the program is running
 */
int __zipos_merge(void) {
  if (!_weaken(__zipos_ovl_merge))
    return enosys();
  return _weaken(__zipos_ovl_merge)();
}
