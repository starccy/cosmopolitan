#include "libc/errno.h"
#include "libc/fmt/conv.h"
#include "libc/procfs/internal.h"
#include "libc/str/str.h"

// the two per-process knobs linux lets a process write under /proc/
// self: a value each, kept for reading back, inherited by fork() and
// given up by exec()
int __oom_score_adj;
unsigned __coredump_filter = 0x33;

// a write to oom_score_adj (decimal, -1000..1000) or coredump_filter
// (a number in any base, as kstrtouint reads it); 0 or -errno
int pfs_pidval_write(const char *name, const char *text, size_t n) {
  char buf[32], *end;
  if (!n)
    return -EINVAL;
  if (n >= sizeof buf)
    n = sizeof buf - 1;
  memcpy(buf, text, n);
  buf[n] = 0;
  bool oom = !strcmp(name, "oom_score_adj");
  if (!oom && strcmp(name, "coredump_filter"))
    return -EINVAL;
  long v = oom ? strtol(buf, &end, 10) : (long)strtoul(buf, &end, 0);
  if (end == buf)
    return -EINVAL;
  while (*end == ' ' || *end == '\n' || *end == '\t')
    ++end;
  if (*end)
    return -EINVAL;
  if (oom) {
    if (v < -1000 || v > 1000)
      return -EINVAL;
    __oom_score_adj = (int)v;
  } else {
    __coredump_filter = (unsigned)v;
  }
  return 0;
}
