#include "libc/calls/calls.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/atomic.h"
#include "libc/str/str.h"

// linux keeps a tmpfs at /dev/shm, which xnu hasn't: paths under it go
// to a directory of ours under /tmp, open to everyone like the real one

#define DIR "/tmp/.ape-devshm"

static atomic_int g_made;

/**
 * Returns the path xnu takes for `path`, in `buf` when it's under
 * /dev/shm, `path` itself otherwise.
 */
const char *__xnu_devshm(const char *path, char *buf, size_t n) {
  if (!IsXnu() || !path || strncmp(path, "/dev/shm", 8) ||
      (path[8] && path[8] != '/'))
    return path;
  if (strlen(path) - 8 + sizeof(DIR) > n)
    return path;
  if (!atomic_load_explicit(&g_made, memory_order_relaxed)) {
    int e = errno;
    if (mkdir(DIR, 01777) != -1)
      chmod(DIR, 01777);
    errno = e;
    atomic_store_explicit(&g_made, 1, memory_order_relaxed);
  }
  strcpy(buf, DIR);
  strcat(buf, path + 8);
  return buf;
}
