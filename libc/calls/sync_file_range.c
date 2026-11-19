#include "libc/calls/calls.h"
#include "libc/dce.h"
#include "libc/sysv/errfuns.h"
#include "libc/calls/rawsyscall.internal.h"
#include "libc/errno.h"
#include "libc/isystem/sys/syscall.h"
#include "libc/limits.h"

/**
 * Flushes a range of a file to disk, the linux way.
 *
 * On linux the call goes to the kernel. Elsewhere a request that writes
 * out dirty pages or waits for them becomes fdatasync(), and a request
 * that only waits for writeback already under way does nothing.
 *
 * @return 0 on success, or -1 w/ errno
 */
int sync_file_range(int fd, int64_t off, int64_t nbytes, unsigned flags) {
  if (flags & ~(SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE |
                SYNC_FILE_RANGE_WAIT_AFTER))
    return einval();
  if (off < 0 || nbytes < 0 || off > INT64_MAX - nbytes)
    return einval();
  if (IsLinux())
    return __raw_syscall_linux(SYS_sync_file_range, fd, off, nbytes, flags, 0,
                               0);
  if (flags & (SYNC_FILE_RANGE_WRITE | SYNC_FILE_RANGE_WAIT_AFTER))
    return fdatasync(fd);
  return 0;
}
