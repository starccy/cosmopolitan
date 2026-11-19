#include "libc/calls/syscall_support-sysv.internal.h"
#include "libc/str/str.h"

// says whether a path's last component, trailing slashes aside, is "."
// or "..": linux refuses to rename those or onto them
bool __path_ends_in_dot(const char *path) {
  size_t n = strlen(path);
  while (n && path[n - 1] == '/')
    --n;
  size_t end = n;
  while (n && path[n - 1] != '/')
    --n;
  size_t len = end - n;
  return (len == 1 && path[n] == '.') ||
         (len == 2 && path[n] == '.' && path[n + 1] == '.');
}
