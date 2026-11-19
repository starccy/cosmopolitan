#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/struct/stat.h"
#include "libc/errno.h"
#include "libc/intrin/fds.h"
#include "libc/limits.h"
#include "libc/runtime/runtime.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/at.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/s.h"
#include "libc/sysv/errfuns.h"

// openat2() off linux: the resolve flags are linux's path walk done a
// component at a time from descriptors, with the symlinks read and
// spliced in here, so a scoped walk can tell where it is

#define RESOLVE_NO_XDEV       0x01
#define RESOLVE_NO_MAGICLINKS 0x02
#define RESOLVE_NO_SYMLINKS   0x04
#define RESOLVE_BENEATH       0x08
#define RESOLVE_IN_ROOT       0x10
#define RESOLVE_CACHED        0x20

#define VALID_OPEN_FLAGS                                                    \
  (O_ACCMODE | O_CREAT | O_EXCL | O_NOCTTY | O_TRUNC | O_APPEND |           \
   O_NONBLOCK | O_SYNC | O_DSYNC | O_ASYNC | O_DIRECT | O_LARGEFILE |       \
   O_DIRECTORY | O_NOFOLLOW | O_NOATIME | O_CLOEXEC | O_PATH | O_TMPFILE)

struct OpenHow {
  uint64_t flags, mode, resolve;
};

struct Walk {
  int root, cur;
  int depth;  // directories below the root, while scoped
  uint64_t dev;
  uint64_t resolve;
};

static void Move(struct Walk *w, int fd) {
  if (w->cur != w->root)
    close(w->cur);
  w->cur = fd;
}

static int CheckDev(struct Walk *w, int fd) {
  struct stat st;
  if ((w->resolve & RESOLVE_NO_XDEV) && !fstat(fd, &st) && st.st_dev != w->dev) {
    close(fd);
    return exdev();
  }
  return fd;
}

// a link of procfs that names an open file rather than a path: linux
// jumps to the file, which only a scoped walk refuses
static bool Magic(int dir, const char *target) {
  return __isfdkind(dir, kFdProc) &&
         (target[0] == '/' || strchr(target, ':'));
}

// path is a PATH_MAX buffer the walk rewrites as links are spliced in
static int Walk(struct Walk *w, char *path, int flags, int mode) {
  bool scoped = w->resolve & (RESOLVE_BENEATH | RESOLVE_IN_ROOT);
  int links = 0;
  char *p = path;
  int rc = -1;
  for (;;) {
    if (*p == '/') {
      if (w->resolve & RESOLVE_BENEATH) {
        rc = exdev();
        break;
      }
      int fd;
      if (w->resolve & RESOLVE_IN_ROOT) {
        fd = w->root;
        w->depth = 0;
      } else if ((fd = openat(AT_FDCWD, "/", O_RDONLY | O_DIRECTORY | O_CLOEXEC)) ==
                     -1 ||
                 (fd = CheckDev(w, fd)) == -1) {
        break;
      }
      Move(w, fd);
      while (*p == '/')
        ++p;
    }
    char *name = p;
    while (*p && *p != '/')
      ++p;
    char *end = p;
    while (*p == '/')
      ++p;
    bool last = !*p;
    bool slash = end != p;
    *end = 0;
    if (!*name || !strcmp(name, ".")) {
      if (last) {
        rc = CheckDev(w, openat(w->cur, ".", flags, mode));
        break;
      }
      continue;
    }
    if (!strcmp(name, "..")) {
      if (scoped && !w->depth) {
        if (w->resolve & RESOLVE_BENEATH) {
          rc = exdev();
          break;
        }
      } else {
        int fd = openat(w->cur, "..", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (fd == -1 || (fd = CheckDev(w, fd)) == -1)
          break;
        Move(w, fd);
        --w->depth;
      }
      if (last) {
        rc = CheckDev(w, openat(w->cur, ".", flags, mode));
        break;
      }
      continue;
    }
    struct stat st;
    bool exists = !fstatat(w->cur, name, &st, AT_SYMLINK_NOFOLLOW);
    if (exists && S_ISLNK(st.st_mode) &&
        !(last && !slash && (flags & O_NOFOLLOW))) {
      char target[PATH_MAX];
      ssize_t n = readlinkat(w->cur, name, target, sizeof(target) - 1);
      if (n == -1)
        break;
      target[n] = 0;
      if (w->resolve & RESOLVE_NO_SYMLINKS) {
        rc = eloop();
        break;
      }
      if (Magic(w->cur, target)) {
        if (w->resolve & RESOLVE_NO_MAGICLINKS) {
          rc = eloop();
          break;
        }
        if (scoped) {
          rc = exdev();
          break;
        }
        if (last) {
          rc = CheckDev(w, openat(w->cur, name, flags, mode));
          break;
        }
        int fd = openat(w->cur, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (fd == -1 || (fd = CheckDev(w, fd)) == -1)
          break;
        Move(w, fd);
        continue;
      }
      if (++links > 40) {
        rc = eloop();
        break;
      }
      // the link's text, then what was left of the path
      size_t rest = strlen(p);
      if (n + 1 + rest + 1 > PATH_MAX) {
        rc = enametoolong();
        break;
      }
      memmove(path + n + 1, p, rest + 1);
      memcpy(path, target, n);
      path[n] = '/';
      if (!rest && !slash)
        path[n] = 0;
      p = path;
      continue;
    }
    if (last && !slash) {
      // a link put there since the look isn't followed
      rc = CheckDev(w, openat(w->cur, name, flags | O_NOFOLLOW, mode));
      break;
    }
    if (!exists)
      break;
    if (!S_ISDIR(st.st_mode)) {
      rc = enotdir();
      break;
    }
    int fd = openat(w->cur, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd == -1 || (fd = CheckDev(w, fd)) == -1)
      break;
    Move(w, fd);
    ++w->depth;
    if (last) {
      rc = CheckDev(w, openat(w->cur, ".", flags, mode));
      break;
    }
  }
  return rc;
}

int __openat2(int dirfd, const char *path, const void *how, size_t size) {
  struct OpenHow h = {0};
  if (size < sizeof(h))
    return einval();
  if (size > (size_t)getpagesize())
    return e2big();
  if (!how || !path)
    return efault();
  memcpy(&h, how, sizeof(h));
  for (size_t i = sizeof(h); i < size; ++i)
    if (((const char *)how)[i])
      return e2big();
  if (h.flags & ~(uint64_t)VALID_OPEN_FLAGS)
    return einval();
  if (h.mode & ~07777ull)
    return einval();
  if (h.mode && !(h.flags & (O_CREAT | O_TMPFILE)))
    return einval();
  if ((h.flags & O_PATH) &&
      (h.flags & ~(uint64_t)(O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)))
    return einval();
  if ((h.flags & O_CREAT) && (h.flags & O_DIRECTORY) &&
      (h.flags & O_TMPFILE) != O_TMPFILE)
    return einval();
  if (h.resolve & ~(uint64_t)0x3f)
    return einval();
  if ((h.resolve & RESOLVE_BENEATH) && (h.resolve & RESOLVE_IN_ROOT))
    return einval();
  if ((h.resolve & RESOLVE_CACHED) && (h.flags & (O_TRUNC | O_CREAT)))
    return einval();
  if (!(h.resolve & ~(uint64_t)RESOLVE_CACHED))
    return openat(dirfd, path, h.flags, h.mode);
  if (!*path)
    return enoent();
  struct Walk w = {.resolve = h.resolve};
  w.root = dirfd == AT_FDCWD
               ? openat(AT_FDCWD, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
               : fcntl(dirfd, F_DUPFD_CLOEXEC, 0);
  if (w.root == -1)
    return -1;
  struct stat st;
  if (fstat(w.root, &st)) {
    close(w.root);
    return -1;
  }
  w.dev = st.st_dev;
  w.cur = w.root;
  char copy[PATH_MAX];
  int rc;
  if (strlen(path) >= sizeof(copy)) {
    rc = enametoolong();
  } else {
    strcpy(copy, path);
    rc = Walk(&w, copy, h.flags, h.mode);
  }
  if (w.cur != w.root)
    close(w.cur);
  close(w.root);
  return rc;
}
