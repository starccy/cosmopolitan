#include "libc/procfs/internal.h"
#include "libc/runtime/zipos.internal.h"

// Entering a directory of the tree. The host has no such directory, so
// the working directory is recorded virtually, the way the zip store
// does it, and getcwd() and relative paths answer from that.

static int enter(const char *vpath) {
  struct stat st;
  if (pc_is_proc(vpath)) {
    // a link is followed the way open() follows it: /proc/self to the pid
    // directory, cwd/root/exe and descriptor links to the host's path
    struct node n;
    pc_parse(vpath + 5, &n);
    char real[PATH_MAX];
    int r = pc_through_link(&n, vpath, real, sizeof real);
    if (r < 0)
      return -1;
    if (r)
      return chdir(real);
    if (pc_link_mode(vpath)) {
      char target[PATH_MAX];
      ssize_t k = __procfs_readlink(AT_FDCWD, vpath, target, sizeof target - 1);
      if (k < 0)
        return -1;
      target[k] = 0;
      if (target[0] == '/')
        return chdir(target);
      if (target[0] >= '0' && target[0] <= '9') {
        snprintf(real, sizeof real, "/proc/%.20s", target);
        return enter(real);
      }
      return enotdir();
    }
  }
  if (__procfs_stat(AT_FDCWD, vpath, &st, 0) == -1)
    return -1;
  if (!S_ISDIR(st.st_mode))
    return enotdir();
  if (!_weaken(__zipos_setcwd))
    return enotsup();
  return _weaken(__zipos_setcwd)(vpath);
}

int __procfs_chdir(const char *path) {
  char vpath[PC_PATH_MAX];
  int r = pc_resolve(AT_FDCWD, path, vpath, sizeof vpath);
  if (r == -1)
    return -1;
  if (r != 1)
    return -2;
  return enter(vpath);
}

int __procfs_fchdir(int fd) {
  char vpath[PC_PATH_MAX];
  if (!pc_fd_vpath(fd, vpath, sizeof vpath))
    return -2;
  return enter(vpath);
}
