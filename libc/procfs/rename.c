#include "libc/calls/calls.h"
#include "libc/procfs/internal.h"
#include "libc/procfs/procfs.internal.h"
#include "libc/sysv/errfuns.h"

// rename() touching the tree. Nothing in it can be renamed; what matters
// is the error, which is linux's: renaming "../." onto "." is EXDEV at
// a root that's a mount point, EBUSY in any other directory. -2: neither
// path is in the tree, the host decides.
int __procfs_rename(int olddirfd, const char *oldpath, int newdirfd,
                    const char *newpath) {
  char a[PC_PATH_MAX], b[PC_PATH_MAX];
  int ra = pc_resolve(olddirfd, oldpath, a, sizeof a);
  int rb = pc_resolve(newdirfd, newpath, b, sizeof b);
  if (ra < 0 || rb < 0)
    return -1;
  if (ra != 1 && rb != 1)
    return -2;
  if (ra == 1 && rb == 1)
    return ebusy();
  return exdev();
}
