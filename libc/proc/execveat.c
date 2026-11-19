#include "libc/calls/calls.h"
#include "libc/calls/struct/stat.h"
#include "libc/sysv/consts/s.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/proc/execve.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/fmt/itoa.h"
#include "libc/intrin/describeflags.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/strace.h"
#include "libc/limits.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/at.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/errfuns.h"

// the directory a descriptor names, through its /proc/self/fd link
static int execveat_dir(int dirfd, char *buf, size_t size) {
  struct stat st;
  if (fstat(dirfd, &st) == -1)
    return -1;
  if (!S_ISDIR(st.st_mode))
    return enotdir();
  char link[32];
  FormatInt32(stpcpy(link, "/proc/self/fd/"), dirfd);
  ssize_t n = readlink(link, buf, size - 1);
  if (n == -1)
    return -1;
  buf[n] = 0;
  return 0;
}

// whether `prog` is a "#!" script open on a descriptor that closes on
// exec
static bool execveat_cloexec_script(int dirfd, const char *prog) {
  int fd, fl;
  ssize_t n;
  char magic[2];
  if ((fl = fcntl(dirfd, F_GETFD)) == -1 || !(fl & FD_CLOEXEC))
    return false;
  if ((fd = open(prog, O_RDONLY | O_CLOEXEC)) == -1)
    return false;
  n = read(fd, magic, 2);
  close(fd);
  return n == 2 && magic[0] == '#' && magic[1] == '!';
}

/**
 * Executes program relative to directory descriptor.
 *
 * Linux has the system call. The other systems resolve `dirfd` and
 * `path` to a path here and hand it to execve(); an `AT_EMPTY_PATH`
 * descriptor is run through the path it was opened by.
 *
 * @param flags can have `AT_EMPTY_PATH` and `AT_SYMLINK_NOFOLLOW`
 * @return -1 w/ errno, since a success doesn't return
 */
int execveat(int dirfd, const char *path, char *const argv[],
             char *const envp[], int flags) {
  int rc;
  bool script = false;
  char buf[PATH_MAX];
  // linux's kernel doesn't know an ape binary, which execve() then
  // runs through the loader: the path it's at is found for that
  if (IsLinux() &&
      ((rc = sys_execveat(dirfd, path, argv, envp, flags)) != -1 ||
       (errno != ENOEXEC && errno != 80 /* ELIBBAD */))) {
  } else if (flags & ~(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW)) {
    rc = einval();
  } else if (kisdangerous(path)) {
    rc = efault();
  } else if (!*path) {
    if (!(flags & AT_EMPTY_PATH)) {
      rc = enoent();
    } else {
      char link[32];
      FormatInt32(stpcpy(link, "/proc/self/fd/"), dirfd);
      ssize_t n = readlink(link, buf, sizeof(buf) - 1);
      if (n == -1) {
        rc = -1;
      } else {
        buf[n] = 0;
        rc = 0;
      }
      // a script's interpreter is handed /dev/fd/N for it, as on linux,
      // which a descriptor that closes on exec can't give
      char magic[2];
      if (!rc && IsXnu() && sys_pread(dirfd, magic, 2, 0, 0) == 2 &&
          magic[0] == '#' && magic[1] == '!') {
        int fl = fcntl(dirfd, F_GETFD);
        if (fl != -1 && (fl & FD_CLOEXEC)) {
          rc = enoent();
        } else {
          FormatInt32(stpcpy(buf, "/dev/fd/"), dirfd);
          script = true;
        }
      }
    }
  } else if (path[0] == '/' || dirfd == AT_FDCWD) {
    strlcpy(buf, path, sizeof(buf));
    rc = 0;
  } else if (!(rc = execveat_dir(dirfd, buf, sizeof(buf)))) {
    if (strlcat(buf, "/", sizeof(buf)) >= sizeof(buf) ||
        strlcat(buf, path, sizeof(buf)) >= sizeof(buf))
      rc = enametoolong();
  }
  if (!rc && IsLinux()) {
    rc = execve(buf, argv, envp);
  } else if (!rc) {
    struct stat st;
    if ((flags & AT_SYMLINK_NOFOLLOW) &&
        !fstatat(AT_FDCWD, buf, &st, AT_SYMLINK_NOFOLLOW) &&
        S_ISLNK(st.st_mode)) {
      rc = eloop();
    } else if (dirfd != AT_FDCWD && path[0] != '/' &&
               execveat_cloexec_script(dirfd, buf)) {
      rc = enoent();
    } else if (script) {
      rc = __execve_script(buf, argv, envp);
    } else {
      rc = execve(buf, argv, envp);
    }
  }
  STRACE("execveat(%d, %#s, %s, %s, %#x) → %d% m", dirfd, path,
         DescribeStringList(argv), DescribeStringList(envp), flags, rc);
  return rc;
}
