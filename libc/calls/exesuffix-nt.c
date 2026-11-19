#include "libc/calls/exesuffix.internal.h"
#include "libc/calls/calls.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/syscall-nt.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/limits.h"
#include "libc/nt/errors.h"
#include "libc/nt/runtime.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/s.h"

// The executable suffix retry on Windows. A bare name that misses is
// tried again with ".exe" and then ".com", through symbolic links
// too. Only fstatat(), faccessat() and execve() do it, so `prog`
// resolves where only prog.exe exists. Everything else reports what
// is there.

// whether the last component of name has no extension
static bool IsBare(const char *name) {
  const char *base = strrchr(name, '/');
  base = base ? base + 1 : name;
  return *base && !strchr(base, '.');
}

// puts name with the suffix that names a regular file in buf
static bool ProbeSuffixes(int dirfd, const char *name, char *buf) {
  static const char kSuffixes[2][5] = {".exe", ".com"};
  size_t len = strlen(name);
  if (len + 5 > PATH_MAX || !IsBare(name))
    return false;
  for (int i = 0; i < 2; ++i) {
    struct stat st;
    memcpy(buf, name, len);
    memcpy(buf + len, kSuffixes[i], 5);
    if (!__fstatat_plain(dirfd, buf, &st, 0) && S_ISREG(st.st_mode))
      return true;
  }
  return false;
}

static bool ParentIsDir(int dirfd, const char *name) {
  struct stat st;
  char dir[PATH_MAX];
  const char *slash = strrchr(name, '/');
  if (!slash || slash == name)
    return true;
  size_t n = slash - name;
  memcpy(dir, name, n);
  dir[n] = 0;
  return !__fstatat_plain(dirfd, dir, &st, 0) && S_ISDIR(st.st_mode);
}

/**
 * Tells what the lookup that just failed with ENOENT found.
 *
 * This reads the last error, so it has to be called right after the
 * failed call. The directory is there and the name isn't, not even as
 * a link, when it's kNtErrorFileNotFound.
 */
textwindows int __exe_miss_dir_nt(void) {
  switch (GetLastError()) {
    case kNtErrorFileNotFound:
      return kExeDirThere;
    case kNtErrorPathNotFound:
      return kExeDirMissing;
    default:
      return kExeDirUnknown;
  }
}

/**
 * Finds the suffixed name a missing path stands for.
 *
 * A link may point at a name that only exists with a suffix, so each
 * name in the chain gets the same probe. Nothing is looked up when the
 * directory is known to be missing. A name known to be absent is no
 * link either, so only a bare one costs its two probes.
 *
 * @param buf gets the winner and needs PATH_MAX bytes
 * @param dir is __exe_miss_dir_nt() for path or kExeDirUnknown
 * @return 1 if found, or 0 with errno preserved
 */
textwindows int __exe_suffix_nt(int dirfd, const char *path, char *buf,
                                int dir) {
  int saved = errno;
  char cur[PATH_MAX], target[PATH_MAX];
  size_t len = strlen(path);
  if (!len || len >= PATH_MAX)
    return 0;
  memcpy(cur, path, len + 1);
  for (int depth = 0; depth < 16; ++depth, dir = kExeDirUnknown) {
    if (dir == kExeDirMissing)
      break;
    if (dir == kExeDirUnknown && IsBare(cur) && !ParentIsDir(dirfd, cur))
      break;
    if (ProbeSuffixes(dirfd, cur, buf)) {
      errno = saved;
      return 1;
    }
    if (dir == kExeDirThere)
      break;
    ssize_t n = sys_readlinkat_nt(dirfd, cur, target, PATH_MAX - 1);
    if (n <= 0)
      break;
    target[n] = 0;
    if (target[0] == '/') {
      memcpy(cur, target, n + 1);
    } else {
      char *slash = strrchr(cur, '/');
      size_t dirlen = slash ? (size_t)(slash - cur) + 1 : 0;
      if (dirlen + n >= PATH_MAX)
        break;
      memcpy(cur + dirlen, target, n + 1);
    }
  }
  errno = saved;
  return 0;
}
