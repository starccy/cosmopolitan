#include "libc/calls/calls.h"
#include "libc/calls/struct/iovec.h"
#include "libc/calls/struct/stat.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/strace.h"
#include "libc/sock/struct/pollfd.h"
#include "libc/sock/sock.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/poll.h"
#include "libc/sysv/consts/s.h"
#include "libc/sysv/errfuns.h"

ssize_t sys_preadv2(int, const struct iovec *, int, int64_t, int64_t, int);
ssize_t sys_pwritev2(int, const struct iovec *, int, int64_t, int64_t, int);

// the RWF_* flags linux takes, through 6.14
#define RWF_HIPRI_     0x01
#define RWF_DSYNC_     0x02
#define RWF_SYNC_      0x04
#define RWF_NOWAIT_    0x08
#define RWF_APPEND_    0x10
#define RWF_NOAPPEND_  0x20
#define RWF_ATOMIC_    0x40
#define RWF_DONTCACHE_ 0x80
#define RWF_SUPPORTED_ 0xff

// what linux says before it looks at the flags: EBADF for an fd that
// can't do it, then EOPNOTSUPP for a flag it doesn't know
static int Check(int fd, int flags, bool writing) {
  int fl;
  if ((fl = fcntl(fd, F_GETFL)) == -1)
    return -1;
  if ((fl & O_PATH) == O_PATH)
    return ebadf();
  if ((fl & O_ACCMODE) == (writing ? O_RDONLY : O_WRONLY))
    return ebadf();
  if (flags & ~RWF_SUPPORTED_)
    return eopnotsupp();
  return 0;
}

// RWF_NOWAIT on what isn't a regular file: EAGAIN where it would block
static int NoWait(int fd, int flags, bool writing) {
  struct stat st;
  if (!(flags & RWF_NOWAIT_) || fstat(fd, &st) || S_ISREG(st.st_mode))
    return 0;
  struct pollfd p = {fd, writing ? POLLOUT : POLLIN};
  if (poll(&p, 1, 0) == 0)
    return eagain();
  return 0;
}

/**
 * Reads at `off`, or at the file position when `off` is -1, with flags.
 *
 * @param flags may have RWF_HIPRI, RWF_NOWAIT and the others linux
 *     takes; off linux only RWF_NOWAIT changes anything, on what isn't
 *     a regular file
 * @raise EINVAL if `off` is below -1
 * @raise EOPNOTSUPP if `flags` has a bit linux doesn't know
 */
ssize_t preadv2(int fd, const struct iovec *iov, int iovlen, int64_t off,
                int flags) {
  ssize_t rc;
  if (IsLinux()) {
    rc = sys_preadv2(fd, iov, iovlen, off, 0, flags);
  } else if (off < -1) {
    rc = einval();
  } else if (Check(fd, flags, false) || NoWait(fd, flags, false)) {
    rc = -1;
  } else if (off == -1) {
    rc = readv(fd, iov, iovlen);
  } else {
    rc = preadv(fd, (struct iovec *)iov, iovlen, off);
  }
  STRACE("preadv2(%d, %p, %d, %'ld, %#x) → %'ld% m", fd, iov, iovlen, off,
         flags, rc);
  return rc;
}

/**
 * Writes at `off`, or at the file position when `off` is -1, with flags.
 *
 * @param flags may have RWF_DSYNC and RWF_SYNC (the data is synced
 *     after the write), RWF_APPEND (written at the end of the file),
 *     RWF_NOWAIT and the others linux takes
 * @raise EINVAL if `off` is below -1
 * @raise EOPNOTSUPP if `flags` has a bit linux doesn't know
 */
ssize_t pwritev2(int fd, const struct iovec *iov, int iovlen, int64_t off,
                 int flags) {
  ssize_t rc;
  if (IsLinux()) {
    rc = sys_pwritev2(fd, iov, iovlen, off, 0, flags);
  } else if (off < -1) {
    rc = einval();
  } else if (Check(fd, flags, true) || NoWait(fd, flags, true)) {
    rc = -1;
  } else {
    struct stat st;
    int fl = fcntl(fd, F_GETFL);
    if ((flags & RWF_APPEND_) && !(fl & O_APPEND) && !fstat(fd, &st) &&
        S_ISREG(st.st_mode))
      off = st.st_size;
    if (off == -1 || ((fl & O_APPEND) && !(flags & RWF_NOAPPEND_)))
      rc = writev(fd, iov, iovlen);
    else
      rc = pwritev(fd, iov, iovlen, off);
    if (rc > 0 && (flags & RWF_SYNC_))
      fsync(fd);
    else if (rc > 0 && (flags & RWF_DSYNC_))
      fdatasync(fd);
  }
  STRACE("pwritev2(%d, %p, %d, %'ld, %#x) → %'ld% m", fd, iov, iovlen, off,
         flags, rc);
  return rc;
}
