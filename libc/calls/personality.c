#include "libc/calls/calls.h"
#include "libc/dce.h"
#include "libc/intrin/strace.h"
#include "libc/sysv/errfuns.h"

/**
 * Gets or sets the execution domain of the process.
 *
 * @param persona is the new domain, or 0xffffffff to only read it
 * @return the previous persona, or -1 w/ errno
 * @note off Linux the persona is kept in the process and changes nothing
 */
int personality(unsigned long persona) {
  int rc;
  static unsigned persona_;
  if (IsLinux()) {
    rc = sys_personality(persona);
  } else if (persona == 0xffffffff) {
    rc = persona_;
  } else {
    rc = persona_;
    persona_ = persona;
  }
  STRACE("personality(%#lx) → %d% m", persona, rc);
  return rc;
}
