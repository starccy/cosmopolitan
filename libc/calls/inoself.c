#include "libc/calls/calls.h"
#include "libc/fmt/itoa.h"
#include "libc/calls/internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/limits.h"
#include "libc/nt/files.h"
#include "libc/sysv/pib.h"
#include "libc/calls/struct/stat.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/weaken.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/at.h"
#include "libc/sysv/consts/in.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/s.h"
#include "libc/calls/state.internal.h"
#include "libc/intrin/atomic.h"
#include "libc/calls/struct/timespec.h"
#include "libc/sysv/consts/utime.h"

// the inotify events a scan of the file system never sees, told by
// this process about its own calls: IN_OPEN, IN_ACCESS, the IN_CLOSE
// pair, and IN_MODIFY, IN_ATTRIB, IN_CREATE and IN_DELETE as they happen
// rather than when the scanner next looks. an open descriptor keeps the
// file's and its directory's identity for the calls on it. nothing
// here costs a program that isn't watching more than a flag check
// (xnu and windows; linux has the real thing)

bool __inotify_watching;
_Thread_local bool __inotify_busy;  // the inotify machinery's own calls
atomic_int __ino_going;  // calls that changed a file and haven't reported it
static atomic_uint g_desc;          // numbers the open file descriptions

// a mask bit for __inotify_self(): the inode's watch alone, not the
// directory's, as linux reports a link count change
#define INODE_ONLY 0x80000000u
// and IN_DELETE_SELF sent whatever descriptors are open: the last one
// is closing
#define FORCE 0x08000000u

/**
 * Hashes a name, for telling hard links in one directory apart.
 */
uint64_t __ino_hash(const char *s) {
  uint64_t h = 0xcbf29ce484222325ull;
  for (; *s; ++s)
    h = (h ^ (unsigned char)*s) * 0x100000001b3ull;
  return h;
}

static bool On(void) {
  return (IsXnu() || IsWindows()) && __inotify_watching && !__inotify_busy &&
         _weaken(__inotify_self);
}

// the directory part of a path and the name in it
static bool Parent(int dirfd, const char *path, struct stat *pst,
                   const char **name) {
  const char *slash = strrchr(path, '/');
  char buf[1024];
  const char *dir;
  if (!slash) {
    dir = ".";
    *name = path;
  } else {
    size_t n = slash - path;
    while (n > 1 && path[n - 1] == '/')
      --n;
    if (!n)
      n = 1;
    if (n >= sizeof(buf))
      return false;
    memcpy(buf, path, n);
    buf[n] = 0;
    dir = buf;
    *name = slash + 1;
  }
  if (!**name)
    return false;
  int e = errno;
  bool ok = !fstatat(dirfd, dir, pst, 0);
  errno = e;
  return ok;
}

// the identity of the file on fd and the directory it's in, kept on
// the descriptor; false when it can't be had
static bool Note(int fd, int dirfd, const char *path, int flags,
                 struct stat *st, struct stat *pst, const char **name,
                 bool *parent) {
  int e = errno;
  if (fstat(fd, st) == -1) {
    errno = e;
    return false;
  }
  *parent = Parent(dirfd, path, pst, name);
  errno = e;
  __fds_lock();
  if (__ensurefds_unlocked(fd) != -1) {
    struct Fd *f = __get_pib()->fds.p + fd;
    f->inowatch = true;
    f->inowrite = (flags & O_ACCMODE) != O_RDONLY;
    f->inomade = false;
    f->inodesc = atomic_fetch_add(&g_desc, 1) + 1;
    f->inoisdir = S_ISDIR(st->st_mode);
    f->inoname = *parent ? __ino_hash(*name) : 0;
    f->inodev = st->st_dev;
    f->inoino = st->st_ino;
    f->inopdev = *parent ? pst->st_dev : 0;
    f->inopino = *parent ? pst->st_ino : 0;
  }
  __fds_unlock();
  return true;
}

/**
 * Notes a file this process opened, for the events on the descriptor.
 */
void __ino_open(int fd, int dirfd, const char *path, int flags, bool existed) {
  struct stat st, pst;
  const char *name;
  bool parent;
  if (!On() || (flags & _O_PATH))
    return;
  if (!Note(fd, dirfd, path, flags, &st, &pst, &name, &parent))
    return;
  int64_t pdev = parent ? pst.st_dev : 0, pino = parent ? pst.st_ino : 0;
  if ((flags & O_CREAT) && !existed) {
    __fds_lock();
    __get_pib()->fds.p[fd].inomade = true;
    __fds_unlock();
    _weaken(__inotify_self)(&st, pdev, pino, name, 0, IN_CREATE);
  }
  _weaken(__inotify_self)(&st, pdev, pino, name, 0, IN_OPEN);
  if ((flags & O_TRUNC) && existed && (flags & O_ACCMODE) != O_RDONLY)
    _weaken(__inotify_self)(&st, pdev, pino, name, 0, IN_MODIFY);
}

/**
 * Whether a descriptor of this process other than `except` is open on
 * the file, which is when linux holds back IN_DELETE_SELF.
 */
bool __ino_held(int64_t dev, int64_t ino, int except) {
  struct Fds *fds = &__get_pib()->fds;
  bool r = false;
  __fds_lock();
  for (int i = 0; i < fds->n && !r; ++i)
    r = i != except && fds->p[i].inowatch && fds->p[i].inodev == dev &&
        fds->p[i].inoino == ino;
  __fds_unlock();
  return r;
}

// another descriptor on the same open file description
static bool SharedDesc(int fd, unsigned desc) {
  struct Fds *fds = &__get_pib()->fds;
  bool r = false;
  __fds_lock();
  for (int i = 0; i < fds->n && !r; ++i)
    r = i != fd && fds->p[i].inowatch && fds->p[i].inodesc == desc;
  __fds_unlock();
  return r;
}

/**
 * Copies what __ino_open() noted to a duplicate descriptor.
 */
void __ino_dup(int oldfd, int newfd) {
  struct Fds *fds = &__get_pib()->fds;
  if (!__inotify_watching || oldfd < 0 || oldfd >= fds->n ||
      !fds->p[oldfd].inowatch || newfd < 0)
    return;
  __fds_lock();
  if (__ensurefds_unlocked(newfd) != -1) {
    struct Fd *o = fds->p + oldfd, *n = fds->p + newfd;
    n->inowatch = o->inowatch;
    n->inowrite = o->inowrite;
    n->inomade = o->inomade;
    n->inodesc = o->inodesc;
    n->inoname = o->inoname;
    n->inoisdir = o->inoisdir;
    n->inodev = o->inodev;
    n->inoino = o->inoino;
    n->inopdev = o->inopdev;
    n->inopino = o->inopino;
  }
  __fds_unlock();
}

// the descriptor's path as /proc/self/fd has it, for Note()
static bool Adopt(int fd) {
  char path[PATH_MAX];
  char16_t path16[PATH_MAX];
  struct stat st, pst;
  const char *name;
  bool parent;
  int e = errno;
  // the path the handle is open on, which /proc/self/fd would give only
  // to a program that links procfs
  uint32_t n = GetFinalPathNameByHandle(__get_pib()->fds.p[fd].handle, path16,
                                        PATH_MAX, 0);
  bool ok = n && n < PATH_MAX && __mkunixpath(path16, path) != -1;
  errno = e;
  if (!ok || path[0] != '/')
    return false;
  return Note(fd, AT_FDCWD, path, __get_pib()->fds.p[fd].flags, &st, &pst,
              &name, &parent);
}

/**
 * Reports an event on a descriptor __ino_open() noted.
 */
void __ino_fd(int fd, uint32_t mask) {
  if (!__inotify_watching || __inotify_busy || fd < 0 ||
      fd >= __get_pib()->fds.n)
    return;
  struct Fd *f = __get_pib()->fds.p + fd;
  if (!_weaken(__inotify_self))
    return;
  // windows: a file opened before the first watch was added gets noted
  // the first time something is done through it
  if (!f->inowatch && IsWindows() && f->kind == kFdFile &&
      !(f->flags & _O_PATH) && Adopt(fd))
    f = __get_pib()->fds.p + fd;
  if (!f->inowatch)
    return;
  struct stat st = {0};
  st.st_dev = f->inodev;
  st.st_ino = f->inoino;
  st.st_mode = f->inoisdir ? S_IFDIR : S_IFREG;
  if (mask == IN_CLOSE) {
    // the last descriptor on the description closes it
    if (SharedDesc(fd, f->inodesc))
      return;
    mask = f->inowrite ? IN_CLOSE_WRITE : IN_CLOSE_NOWRITE;
    if (IsWindows() && (f->inowrite || f->inomade) &&
        _weaken(__inotify_closed))
      _weaken(__inotify_closed)(f->inoino);
    _weaken(__inotify_self)(&st, f->inopdev, f->inopino, 0, f->inoname, mask);
    if (!__ino_held(f->inodev, f->inoino, fd))
      _weaken(__inotify_self)(&st, 0, 0, 0, 0, IN_DELETE_SELF | FORCE);
    return;
  }
  _weaken(__inotify_self)(&st, f->inopdev, f->inopino, 0, f->inoname, mask);
}

/**
 * Reports an event on a path: IN_ATTRIB, IN_MODIFY, or IN_CREATE for
 * something just made there.
 */
void __ino_path(int dirfd, const char *path, uint32_t mask, bool nofollow) {
  struct stat st, pst;
  const char *name;
  if (!On())
    return;
  int e = errno;
  if (fstatat(dirfd, path, &st, nofollow ? AT_SYMLINK_NOFOLLOW : 0) == -1) {
    errno = e;
    return;
  }
  bool parent = Parent(dirfd, path, &pst, &name);
  errno = e;
  // windows: the change journal has a close for what was just made
  if (IsWindows() && (mask & IN_CREATE) && !S_ISDIR(st.st_mode) &&
      _weaken(__inotify_closed))
    _weaken(__inotify_closed)(st.st_ino);
  _weaken(__inotify_self)(&st, parent ? pst.st_dev : 0,
                          parent ? pst.st_ino : 0, name, 0, mask);
}

/**
 * What a path is, taken before this process removes it.
 */
bool __ino_before(int dirfd, const char *path, struct stat *st) {
  if (!On())
    return false;
  int e = errno;
  bool ok = !fstatat(dirfd, path, st, AT_SYMLINK_NOFOLLOW);
  errno = e;
  return ok;
}

/**
 * Reports a removal the way linux orders it: a directory says
 * IN_DELETE_SELF before its parent's IN_DELETE, a file its link count
 * first and IN_DELETE_SELF last, held back while a descriptor of ours
 * is open on it.
 */
void __ino_gone(int dirfd, const char *path, const struct stat *st) {
  struct stat pst;
  const char *name;
  if (!On())
    return;
  int e = errno;
  bool parent = Parent(dirfd, path, &pst, &name);
  errno = e;
  int64_t pdev = parent ? pst.st_dev : 0, pino = parent ? pst.st_ino : 0;
  if (S_ISDIR(st->st_mode)) {
    _weaken(__inotify_self)(st, 0, 0, 0, 0, IN_DELETE_SELF);
    _weaken(__inotify_self)(st, pdev, pino, name, 0, IN_DELETE);
  } else {
    _weaken(__inotify_self)(st, 0, 0, 0, 0, IN_ATTRIB | INODE_ONLY);
    _weaken(__inotify_self)(st, pdev, pino, name, 0, IN_DELETE);
    // the inode lives on under its other names
    if (st->st_nlink <= 1)
      _weaken(__inotify_self)(st, 0, 0, 0, 0, IN_DELETE_SELF);
  }
}

/**
 * Reports a new link: its link count, and the name in the directory.
 */
void __ino_linked(int olddirfd, const char *oldpath, int newdirfd,
                  const char *newpath) {
  __ino_path(olddirfd, oldpath, IN_ATTRIB | INODE_ONLY, true);
  __ino_path(newdirfd, newpath, IN_CREATE, true);
}

/**
 * Reports what utimensat() did, as linux reads the times it was given:
 * both IN_ATTRIB, the access time alone IN_ACCESS, the modification
 * time alone IN_MODIFY.
 */
void __ino_utimes(int fd, const char *path, const struct timespec *ts,
                  bool nofollow) {
  uint32_t mask;
  bool a = !ts || ts[0].tv_nsec != UTIME_OMIT;
  bool m = !ts || ts[1].tv_nsec != UTIME_OMIT;
  if (a && m)
    mask = IN_ATTRIB;
  else if (a)
    mask = IN_ACCESS;
  else if (m)
    mask = IN_MODIFY;
  else
    return;
  if (path)
    __ino_path(fd, path, mask, nofollow);
  else
    __ino_fd(fd, mask | __INO_INODE_LEVEL);
}
