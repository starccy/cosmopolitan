#include "libc/calls/calls.h"
#include "libc/dce.h"
#include "libc/calls/rawsyscall.internal.h"
#include "libc/isystem/sys/syscall.h"
#include "libc/sysv/consts/posix.h"
#include "libc/calls/struct/stat.h"
#include "libc/sysv/consts/s.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/f.h"
#include "libc/errno.h"
#include "libc/sysv/errfuns.h"

/**
 * Asks for a range of a file to be read into the page cache.
 *
 * On linux the call goes to the kernel. Elsewhere it's the advice
 * posix_fadvise() gives with POSIX_FADV_WILLNEED.
 *
 * @return 0 on success, or -1 w/ errno
 */
int readahead(int fd, int64_t off, size_t count) {
  if (IsLinux())
    return __raw_syscall_linux(SYS_readahead, fd, off, count, 0, 0, 0);
  // linux wants a regular file open for reading
  struct stat st;
  if (fstat(fd, &st) == -1)
    return -1;
  int fl = fcntl(fd, F_GETFL);
  if (fl == -1)
    return -1;
  if ((fl & O_ACCMODE) == O_WRONLY)
    return ebadf();
  if (!S_ISREG(st.st_mode))
    return einval();
  int rc = posix_fadvise(fd, off, count, POSIX_FADV_WILLNEED);
  if (rc) {
    errno = rc;
    return -1;
  }
  return 0;
}
