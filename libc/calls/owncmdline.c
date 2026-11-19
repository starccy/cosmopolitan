#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/sysv/consts/at.h"
#include "libc/limits.h"
#include "libc/runtime/runtime.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/consts/mfd.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/errfuns.h"

// an ape started through the loader has the loader's path in front of
// its own in the kernel's /proc/self/cmdline, so a reader counting
// arguments there sees one more than main() got

static bool RunByLoader(void) {
  char exe[PATH_MAX];
  ssize_t n = sys_readlinkat(AT_FDCWD, "/proc/self/exe", exe, sizeof(exe) - 1);
  if (n <= 0)
    return false;
  exe[n] = 0;
  return strcmp(exe, GetProgramExecutableName()) != 0;
}

/**
 * Opens this program's own command line as main() saw it.
 *
 * @return file descriptor, -1 w/ errno, or -2 if the path isn't our
 *     /proc/<pid>/cmdline or the kernel's copy is already right
 */
int __open_own_cmdline(const char *path, int flags) {
  if (!__is_own_proc_file(path, "cmdline") || !RunByLoader())
    return -2;
  if ((flags & O_ACCMODE) != O_RDONLY)
    return eacces();
  int fd = memfd_create("cmdline", MFD_CLOEXEC);
  if (fd == -1)
    return -1;
  for (int i = 0; i < __argc; ++i) {
    size_t n = strlen(__argv[i]) + 1;
    if (write(fd, __argv[i], n) != n) {
      int e = errno;
      close(fd);
      errno = e;
      return -1;
    }
  }
  lseek(fd, 0, SEEK_SET);
  if (!(flags & O_CLOEXEC))
    fcntl(fd, F_SETFD, 0);
  return fd;
}
