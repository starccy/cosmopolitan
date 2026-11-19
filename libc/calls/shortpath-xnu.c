#include "libc/calls/calls.h"
#include "libc/calls/struct/stat.h"
#include "libc/errno.h"
#include "libc/runtime/runtime.h"
#include "libc/sysv/consts/map.h"
#include "libc/sysv/consts/prot.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/at.h"
#include "libc/sysv/consts/s.h"
#include "libc/sysv/errfuns.h"

// xnu's PATH_MAX is 1024 where linux's is 4096. a path between the two
// that xnu refused is walked here a component at a time, its symbolic
// links read and put in place the way the kernel would, 40 of them
// being ELOOP, so that what reaches the kernel is the short path the
// components come to

#define SHORT 1024
#define LONG  4096

static void Pop(char *cur, size_t *n) {
  while (*n > 1 && cur[*n - 1] != '/')
    --*n;
  if (*n > 1)
    --*n;
  cur[*n] = 0;
}

struct Bufs {
  char cur[SHORT];
  char tgt[SHORT];
  char work[2][LONG];
};

static int Walk(struct Bufs *b, int dirfd, const char *path, bool nofollow,
                char *out) {
  char *cur = b->cur;
  char *tgt = b->tgt;
  char(*work)[LONG] = b->work;
  int which = 0, links = 0;
  size_t n = 0;
  strcpy(work[0], path);
  const char *p = work[0];
  cur[0] = 0;
  if (*p == '/') {
    cur[0] = '/';
    cur[1] = 0;
    n = 1;
  }
  while (*p == '/')
    ++p;
  while (*p) {
    const char *q = p;
    while (*q && *q != '/')
      ++q;
    size_t k = q - p;
    const char *r = q;
    while (*r == '/')
      ++r;
    bool last = !*r;
    if (k == 1 && p[0] == '.') {
      // stays
    } else if (k == 2 && p[0] == '.' && p[1] == '.') {
      Pop(cur, &n);
    } else {
      bool slash = n && cur[n - 1] != '/';
      if (n + slash + k >= SHORT)
        return enametoolong();
      if (slash)
        cur[n++] = '/';
      memcpy(cur + n, p, k);
      n += k;
      cur[n] = 0;
      if (!(last && nofollow)) {
        struct stat st;
        if (fstatat(dirfd, cur, &st, AT_SYMLINK_NOFOLLOW) == -1)
          return -1;
        if (S_ISLNK(st.st_mode)) {
          if (++links > 40)
            return eloop();
          ssize_t tn = readlinkat(dirfd, cur, tgt, SHORT - 1);
          if (tn == -1)
            return -1;
          tgt[tn] = 0;
          Pop(cur, &n);
          char *next = work[which ^ 1];
          if (strlen(tgt) + 1 + strlen(r) + 1 >= LONG)
            return enametoolong();
          strcpy(next, tgt);
          if (*r) {
            strcat(next, "/");
            strcat(next, r);
          }
          which ^= 1;
          p = next;
          if (*p == '/') {
            cur[0] = '/';
            cur[1] = 0;
            n = 1;
            while (*p == '/')
              ++p;
          }
          continue;
        }
      }
    }
    p = r;
  }
  strcpy(out, n ? cur : ".");
  return 0;
}

/**
 * Resolves `path` into a path xnu takes, in `out` of 1024 bytes.
 *
 * @param nofollow leaves a final symbolic link in place
 * @return 0 on success, or -1 w/ errno
 */
int __xnu_shorten_path(int dirfd, const char *path, bool nofollow,
                       char *out) {
  if (strlen(path) >= LONG)
    return enametoolong();
  struct Bufs *b = mmap(0, sizeof(*b), PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (b == MAP_FAILED)
    return -1;
  int rc = Walk(b, dirfd, path, nofollow, out);
  int e = errno;
  munmap(b, sizeof(*b));
  errno = e;
  return rc;
}
