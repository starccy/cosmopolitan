#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/struct/dirent.h"
#include "libc/calls/struct/stat.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/strace.h"
#include "libc/limits.h"
#include "libc/runtime/runtime.h"
#include "libc/runtime/zipos.internal.h"
#include "libc/stdio/stdio.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/at.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/consts/lock.h"
#include "libc/sysv/consts/map.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/prot.h"
#include "libc/sysv/consts/s.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/zip.h"

/**
 * @fileoverview Writes to /zip that land in a directory beside the
 * executable.
 *
 * With this file linked the executable is never rewritten by a write.
 * `<executable>.data/` holds every file that was created or changed
 * under /zip, laid out the way /zip is, and lookups try it before the
 * store. `.ape-whiteouts` in that directory lists the store's names
 * that were removed, one per line; a listed directory hides all the
 * store has below it. Names that start with `.ape-` are kept for this
 * bookkeeping.
 *
 * __zipos_merge(), or running the program with `--zip-merge`, writes the
 * directory's content into the executable and removes the directory.
 * Every running instance holds a shared lock on the executable, and a
 * merge wants it exclusively.
 *
 * A program asks for this with:
 *
 *     __static_yoink("__zipos_ovl_wopen");
 */

enum { kAbsent, kHidden, kFile, kDir };

#define MARK       ".ape-"
#define WHITEOUTS  ".ape-whiteouts"
#define MERGE_FLAG "--zip-merge"

static atomic_int g_lock, g_lockpid, g_locktid;
static int g_ready;  // 1 once g_dir is known, 2 if it can't be
static char g_dir[PATH_MAX];
static size_t g_dirlen;
static int g_shared = -1;  // the executable, locked shared

// the whiteout list as last read, and what the file looked like then
static char *g_wh;
static size_t g_whsize, g_whcap;
static int64_t g_whino, g_whmtim, g_whnsec;
static bool g_whhave;

static void Lock(void) {
  int pid = getpid();
  for (;;) {
    int z = 0;
    if (atomic_compare_exchange_strong(&g_lock, &z, 1)) {
      atomic_store(&g_lockpid, pid);
      atomic_store(&g_locktid, gettid());
      return;
    }
    // a lock the parent held when it forked
    int owner = atomic_load(&g_lockpid);
    if (owner && owner != pid) {
      atomic_store(&g_lockpid, pid);
      atomic_store(&g_locktid, gettid());
      return;
    }
    sched_yield();
  }
}

static void Unlock(void) {
  atomic_store(&g_locktid, 0);
  atomic_store(&g_lock, 0);
}

// whether this thread holds the lock. a path lookup made under it can
// come back here: the first one reads /zip/.bundle-info
static bool Locked(void) {
  return atomic_load(&g_locktid) == gettid();
}

static bool Dir(void) {
  if (g_ready)
    return g_ready == 1;
  if (Locked())
    return false;
  Lock();
  if (!g_ready) {
    char exe[PATH_MAX];
    int ready = 2;
    if (__zipos_exe(exe)) {
      size_t n = strlen(exe);
      if (n + 5 + 2 < sizeof(g_dir)) {
        memcpy(g_dir, exe, n);
        memcpy(g_dir + n, ".data", 6);
        g_dirlen = n + 5;
        ready = 1;
      }
    }
    g_ready = ready;
  }
  Unlock();
  return g_ready == 1;
}

static bool IsMarked(const char *name, size_t len) {
  const char *slash = memrchr(name, '/', len);
  const char *base = slash ? slash + 1 : name;
  return (size_t)(name + len - base) >= sizeof(MARK) - 1 &&
         !memcmp(base, MARK, sizeof(MARK) - 1);
}

// `out` gets the directory's path for the /zip name
static bool Join(const char *name, size_t len, char out[PATH_MAX]) {
  if (g_dirlen + 1 + len + 1 > PATH_MAX)
    return false;
  memcpy(out, g_dir, g_dirlen);
  if (len) {
    out[g_dirlen] = '/';
    memcpy(out + g_dirlen + 1, name, len);
    out[g_dirlen + 1 + len] = 0;
  } else {
    out[g_dirlen] = 0;
  }
  return true;
}

static size_t Trim(const char *s, size_t n) {
  while (n && s[n - 1] == '/')
    --n;
  return n;
}

static size_t ParentLen(const char *name, size_t len) {
  const char *slash = memrchr(name, '/', len);
  return slash ? slash - name : 0;
}

// reads the whiteout list again if the file changed; the lock is held
static dontinline void Refresh(void) {
  char path[PATH_MAX];
  struct stat st;
  int e = errno;
  if (!Join(WHITEOUTS, sizeof(WHITEOUTS) - 1, path) || stat(path, &st)) {
    g_whsize = 0;
    g_whhave = false;
    errno = e;
    return;
  }
  if (g_whhave && st.st_ino == g_whino && st.st_size == g_whsize &&
      st.st_mtim.tv_sec == g_whmtim && st.st_mtim.tv_nsec == g_whnsec)
    return;
  g_whsize = 0;
  g_whhave = false;
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd != -1) {
    if ((size_t)st.st_size > g_whcap) {
      size_t cap = ROUNDUP(st.st_size + 4096, 65536);
      char *p = _mapanon(cap);
      if (p) {
        if (g_wh)
          munmap(g_wh, g_whcap);
        g_wh = p;
        g_whcap = cap;
      }
    }
    if ((size_t)st.st_size <= g_whcap) {
      size_t i = 0;
      while (i < (size_t)st.st_size) {
        ssize_t rc = read(fd, g_wh + i, st.st_size - i);
        if (rc == -1 && errno == EINTR)
          continue;
        if (rc <= 0)
          break;
        i += rc;
      }
      g_whsize = i;
      g_whino = st.st_ino;
      g_whmtim = st.st_mtim.tv_sec;
      g_whnsec = st.st_mtim.tv_nsec;
      g_whhave = i == (size_t)st.st_size;
    }
    close(fd);
  }
  errno = e;
}

// whether the name, or a directory above it, was removed from the store
static bool Hidden(const char *name, size_t len) {
  bool hidden = false;
  if (Locked())
    return false;
  Lock();
  Refresh();
  for (size_t i = 0; i < g_whsize;) {
    const char *line = g_wh + i;
    const char *nl = memchr(line, '\n', g_whsize - i);
    size_t n = nl ? (size_t)(nl - line) : g_whsize - i;
    if (n && n <= len && !memcmp(name, line, n) &&
        (n == len || name[n] == '/')) {
      hidden = true;
      break;
    }
    i += n + 1;
  }
  Unlock();
  return hidden;
}

// what the directory says about a /zip name
static int Look(const char *name, size_t len, char host[PATH_MAX],
                struct stat *st) {
  host[0] = 0;
  if (!Dir() || !Join(name, len, host)) {
    host[0] = 0;
    return kAbsent;
  }
  if (IsMarked(name, len))
    return kAbsent;
  int e = errno;
  if (!stat(host, st))
    return S_ISDIR(st->st_mode) ? kDir : kFile;
  errno = e;
  return Hidden(name, len) ? kHidden : kAbsent;
}

// what the store has by the first `len` bytes of the name and whiteouts
// leave visible: 0 nothing, 1 a file, 2 a directory
static int ZipKind(struct ZiposUri *u, size_t len, int *mode) {
  int kind = 0;
  size_t keep = u->len;
  struct Zipos *z;
  if (!len)
    return 2;
  if (Hidden(u->path, len))
    return 0;
  u->len = len;
  if ((z = __zipos_enter())) {
    ssize_t cf = __zipos_scan(z, u);
    if (cf == ZIPOS_SYNTHETIC_DIRECTORY) {
      kind = 2;
    } else if (cf != -1) {
      int m = GetZipCfileMode(z->map + cf);
      kind = S_ISDIR(m) ? 2 : 1;
      if (mode)
        *mode = m;
    }
  }
  __zipos_leave();
  u->len = keep;
  return kind;
}

// the same for the directory and the store together
static dontinline int Kind(struct ZiposUri *u, size_t len) {
  char host[PATH_MAX];
  struct stat st;
  switch (Look(u->path, len, host, &st)) {
    case kFile:
      return 1;
    case kDir:
      return 2;
    case kHidden:
      return 0;
    default:
      return ZipKind(u, len, 0);
  }
}

static int CheckParent(struct ZiposUri *u) {
  size_t n = ParentLen(u->path, u->len);
  if (!n)
    return 0;
  switch (Kind(u, n)) {
    case 2:
      return 0;
    case 1:
      return enotdir();
    default:
      return enoent();
  }
}

// whether the store has something below the directory that still shows
static bool ZipHasChildren(struct ZiposUri *u) {
  bool found = false;
  struct Zipos *z;
  if ((z = __zipos_enter())) {
    for (size_t i = 0; i < z->records && !found; ++i) {
      const char *s = ZIP_CFILE_NAME(z->map + z->index[i]);
      size_t n = Trim(s, ZIP_CFILE_NAMESIZE(z->map + z->index[i]));
      if (n > u->len + 1 && s[u->len] == '/' && !memcmp(s, u->path, u->len))
        found = !Hidden(s, n);
    }
  }
  __zipos_leave();
  return found;
}

// makes the directories above a path in the overlay directory
static dontinline int MakeParents(const char *host) {
  char dir[PATH_MAX];
  const char *slash = strrchr(host, '/');
  if (!slash || slash == host)
    return 0;
  size_t n = slash - host;
  memcpy(dir, host, n);
  dir[n] = 0;
  if (makedirs(dir, 0755)) {
    if (errno == EACCES || errno == EPERM)
      erofs();
    return -1;
  }
  return 0;
}

static dontinline int White(const char *name, size_t len) {
  char path[PATH_MAX];
  if (memchr(name, '\n', len))
    return einval();
  if (!Dir())
    return erofs();
  if (Hidden(name, len))
    return 0;
  if (!Join(WHITEOUTS, sizeof(WHITEOUTS) - 1, path))
    return enametoolong();
  if (MakeParents(path))
    return -1;
  int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
  if (fd == -1)
    return -1;
  // one write, so lines from other processes don't mix
  char line[ZIPOS_PATH_MAX + 1];
  memcpy(line, name, len);
  line[len] = '\n';
  ssize_t rc = write(fd, line, len + 1);
  close(fd);
  return rc == (ssize_t)(len + 1) ? 0 : eio();
}

// copies a member of the store to a path in the overlay directory
static dontinline int CopyUp(struct ZiposUri *u, const char *host, int mode) {
  char tmp[PATH_MAX];
  const char *slash = strrchr(host, '/');
  size_t dir = slash + 1 - host;
  if (ksnprintf(tmp, sizeof(tmp), "%.*s" MARK "tmp.%d", (int)dir, host,
                getpid()) >= sizeof(tmp))
    return enametoolong();
  int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
                (mode & 0777) | 0600);
  if (fd == -1)
    return -1;
  int src = __zipos_open_store(u, O_RDONLY);
  if (src == -1)
    goto Fail;
  struct ZiposHandle *h =
      (struct ZiposHandle *)(intptr_t)__get_pib()->fds.p[src].handle;
  size_t i = 0;
  while (i < h->size) {
    ssize_t rc = write(fd, h->mem + i, h->size - i);
    if (rc == -1 && errno == EINTR)
      continue;
    if (rc <= 0) {
      close(src);
      goto Fail;
    }
    i += rc;
  }
  close(src);
  close(fd);
  if (!rename(tmp, host))
    return 0;
  fd = -1;
Fail:;
  int e = errno;
  if (fd != -1)
    close(fd);
  unlink(tmp);
  errno = e;
  return -1;
}

int __zipos_ovl_open(struct ZiposUri *name, int flags) {
  char host[PATH_MAX];
  struct stat st;
  if (name->isvirtual)
    return -2;
  size_t len = Trim(name->path, name->len);
  if (!len)
    return -2;
  switch (Look(name->path, len, host, &st)) {
    case kHidden:
      return enoent();
    case kFile:
      if (len != name->len)
        return enotdir();
      return open(host, flags);
    case kDir:
      name->len = len;
      return __zipos_opendir(name, flags);
    default:
      return -2;
  }
}

int __zipos_ovl_stat(struct ZiposUri *name, struct stat *st) {
  char host[PATH_MAX];
  struct stat hs;
  if (name->isvirtual)
    return -2;
  size_t len = Trim(name->path, name->len);
  if (!len)
    return -2;
  switch (Look(name->path, len, host, &hs)) {
    case kHidden:
      return enoent();
    case kFile:
      if (len != name->len)
        return enotdir();
      // fallthrough
    case kDir:
      *st = hs;
      return 0;
    default:
      return -2;
  }
}

int __zipos_ovl_access(struct ZiposUri *name, int amode) {
  char host[PATH_MAX];
  struct stat st;
  if (name->isvirtual)
    return -2;
  size_t len = Trim(name->path, name->len);
  if (!len)
    return -2;
  switch (Look(name->path, len, host, &st)) {
    case kHidden:
      return enoent();
    case kFile:
    case kDir:
      return faccessat(AT_FDCWD, host, amode, 0);
    default:
      return -2;
  }
}

/**
 * Opens a /zip member for writing, as a file in the overlay directory.
 */
int __zipos_ovl_wopen(struct ZiposUri *name, int flags, int mode) {
  char host[PATH_MAX];
  struct stat st;
  int zmode = 0, zk = 0;
  bool excl = (flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL);
  int r = Look(name->path, name->len, host, &st);
  if (r == kDir)
    return eisdir();
  if (r == kFile)
    return excl ? eexist() : open(host, flags, mode);
  if (!host[0])
    return Dir() ? enametoolong() : erofs();
  if (IsMarked(name->path, name->len))
    return eacces();
  if (r != kHidden)
    zk = ZipKind(name, name->len, &zmode);
  if (zk == 2)
    return eisdir();
  if (zk == 1) {
    if (excl)
      return eexist();
    if (!(zmode & 0222))
      return eacces();
  } else {
    if (CheckParent(name))
      return -1;
    if (!(flags & O_CREAT))
      return enoent();
  }
  if (MakeParents(host))
    return -1;
  if (zk == 1) {
    if (!(flags & O_TRUNC) && CopyUp(name, host, zmode))
      return -1;
    return open(host, (flags & ~O_EXCL) | O_CREAT, zmode & 0777);
  }
  return open(host, flags, mode);
}

int __zipos_ovl_unlink(struct ZiposUri *u, bool dir) {
  char host[PATH_MAX];
  struct stat st;
  int r = Look(u->path, u->len, host, &st);
  if (r == kHidden)
    return enoent();
  int zk = ZipKind(u, u->len, 0);
  if (!dir) {
    if (r == kDir || (r == kAbsent && zk == 2))
      return eisdir();
    if (r == kAbsent && !zk)
      return CheckParent(u) ? -1 : enoent();
    if (r == kFile && unlink(host))
      return -1;
    return zk ? White(u->path, u->len) : 0;
  }
  if (r == kFile || (r == kAbsent && zk == 1))
    return enotdir();
  if (r == kAbsent && !zk)
    return CheckParent(u) ? -1 : enoent();
  if (zk == 2 && ZipHasChildren(u))
    return enotempty();
  if (r == kDir && rmdir(host))
    return -1;
  return zk ? White(u->path, u->len) : 0;
}

int __zipos_ovl_mkdir(struct ZiposUri *u, unsigned mode) {
  char host[PATH_MAX];
  struct stat st;
  int r = Look(u->path, u->len, host, &st);
  if (r == kFile || r == kDir)
    return eexist();
  if (!host[0])
    return Dir() ? enametoolong() : erofs();
  if (IsMarked(u->path, u->len))
    return eacces();
  if (r != kHidden && ZipKind(u, u->len, 0))
    return eexist();
  if (CheckParent(u) || MakeParents(host))
    return -1;
  return mkdir(host, mode);
}

static dontinline int RenameTo(struct ZiposUri *from, struct ZiposUri *to,
                               const char *hostf, int rf, int zf, int zmode) {
  char hostt[PATH_MAX];
  struct stat st;
  int rt = Look(to->path, to->len, hostt, &st);
  if (!hostt[0])
    return enametoolong();
  if (IsMarked(to->path, to->len))
    return eacces();
  int zt = rt == kHidden ? 0 : ZipKind(to, to->len, 0);
  bool isdir = rf == kDir;
  if (isdir) {
    if (rt == kFile || (rt == kAbsent && zt == 1))
      return enotdir();
    if (zt == 2 && ZipHasChildren(to))
      return enotempty();
  } else if (rt == kDir || (rt != kFile && zt == 2)) {
    return eisdir();
  }
  if (CheckParent(to) || MakeParents(hostt))
    return -1;
  if (rf == kAbsent) {
    if (CopyUp(from, hostt, zmode))
      return -1;
  } else if (rename(hostf, hostt)) {
    return -1;
  }
  return zf ? White(from->path, from->len) : 0;
}

int __zipos_ovl_rename(struct ZiposUri *from, struct ZiposUri *to) {
  char hostf[PATH_MAX];
  struct stat st;
  int zmode = 0;
  int rf = Look(from->path, from->len, hostf, &st);
  if (rf == kHidden)
    return enoent();
  int zf = ZipKind(from, from->len, &zmode);
  if (rf == kAbsent && !zf)
    return CheckParent(from) ? -1 : enoent();
  if (from->len == to->len && !memcmp(from->path, to->path, to->len))
    return 0;
  // what the store has below a directory can't be moved from here
  if (zf == 2)
    return exdev();
  return RenameTo(from, to, hostf, rf, zf, zmode);
}

/**
 * Returns the overlay directory's stream for a /zip directory, or null.
 *
 * @param prefix is the /zip name with a trailing slash, or empty
 */
void *__zipos_ovl_opendir(const char *prefix, size_t len) {
  char host[PATH_MAX];
  if (!Dir() || !Join(prefix, Trim(prefix, len), host))
    return 0;
  int e = errno;
  DIR *d = opendir(host);
  errno = e;
  return d;
}

// whether a whiteout covers the store's `name` below `prefix`
bool __zipos_ovl_hidden(const char *prefix, size_t len, const char *name) {
  char full[ZIPOS_PATH_MAX];
  size_t n = strlen(name);
  if (len + n >= sizeof(full))
    return false;
  memcpy(full, prefix, len);
  memcpy(full + len, name, n);
  return Hidden(full, len + n);
}

// whether a name in the overlay directory is bookkeeping, not content
bool __zipos_ovl_internal(const char *prefix, size_t len, const char *name) {
  return IsMarked(name, strlen(name));
}

struct Merge {
  struct ZiposEdit *edits;
  size_t n, cap;
  char *names;
  size_t namesize, namecap;
  char path[PATH_MAX];
};

static bool Reserve(struct Merge *m, size_t namelen) {
  return !m->edits || (m->n < m->cap && m->namesize + namelen <= m->namecap);
}

static const char *Keep(struct Merge *m, const char *name, size_t len) {
  char *p = m->names + m->namesize;
  memcpy(p, name, len);
  m->namesize += len;
  return p;
}

// adds the edits for what's below `m->path`. without `m->edits` it only
// counts them
static int Walk(struct Merge *m, size_t pathlen) {
  int rc = 0;
  DIR *d = opendir(m->path);
  if (!d)
    return -1;
  struct dirent *e;
  while (!rc && (e = readdir(d))) {
    struct stat st;
    size_t n = strlen(e->d_name);
    if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..") ||
        IsMarked(e->d_name, n))
      continue;
    if (pathlen + 1 + n + 1 > sizeof(m->path)) {
      rc = enametoolong();
      break;
    }
    m->path[pathlen] = '/';
    memcpy(m->path + pathlen + 1, e->d_name, n + 1);
    const char *name = m->path + g_dirlen + 1;
    size_t len = pathlen + 1 + n - (g_dirlen + 1);
    if (stat(m->path, &st)) {
      rc = -1;
    } else if (S_ISDIR(st.st_mode) || S_ISREG(st.st_mode)) {
      bool dir = S_ISDIR(st.st_mode);
      if (!Reserve(m, len)) {
        rc = eagain();
      } else if (!m->edits) {
        ++m->n;
        m->namesize += len;
      } else {
        struct ZiposEdit *x = m->edits + m->n;
        *x = (struct ZiposEdit){.op = dir ? kZiposEnsureDir : kZiposPut,
                                .name = Keep(m, name, len),
                                .len = len,
                                .mode = st.st_mode};
        if (!dir && st.st_size) {
          int fd = open(m->path, O_RDONLY | O_CLOEXEC);
          void *p = MAP_FAILED;
          if ((uint64_t)st.st_size > 0xfffffffeu) {
            efbig();
          } else if (fd != -1) {
            p = mmap(0, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
          }
          if (fd != -1)
            close(fd);
          if (p == MAP_FAILED) {
            rc = -1;
          } else {
            x->data = p;
            x->size = st.st_size;
          }
        }
        if (!rc)
          ++m->n;
      }
      if (!rc && dir)
        rc = Walk(m, pathlen + 1 + n);
    }
  }
  int err = errno;
  closedir(d);
  errno = err;
  m->path[pathlen] = 0;
  return rc;
}

// removes the directory at `path` and all below it
static void Remove(char path[PATH_MAX], size_t pathlen) {
  DIR *d = opendir(path);
  if (d) {
    struct dirent *e;
    while ((e = readdir(d))) {
      struct stat st;
      size_t n = strlen(e->d_name);
      if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..") ||
          pathlen + 1 + n + 1 > PATH_MAX)
        continue;
      path[pathlen] = '/';
      memcpy(path + pathlen + 1, e->d_name, n + 1);
      if (!lstat(path, &st) && S_ISDIR(st.st_mode)) {
        Remove(path, pathlen + 1 + n);
      } else {
        unlink(path);
      }
    }
    closedir(d);
    path[pathlen] = 0;
  }
  rmdir(path);
}

// opens the executable and takes the lock every instance holds
static void Share(void) {
  char exe[PATH_MAX];
  if (!__zipos_exe(exe))
    return;
  for (int i = 0; i < 100; ++i) {
    struct stat st, now;
    int fd = open(exe, O_RDONLY | O_CLOEXEC);
    if (fd == -1) {
      // windows: a merge is between its two renames
      if (IsWindows() && errno == ENOENT) {
        usleep(2000);
        continue;
      }
      return;
    }
    if (flock(fd, LOCK_SH) || fstat(fd, &st)) {
      close(fd);
      return;
    }
    if (!stat(exe, &now) && now.st_ino == st.st_ino && now.st_dev == st.st_dev) {
      // out of the way of programs that expect the low numbers
      int high = fcntl(fd, F_DUPFD_CLOEXEC, 200);
      if (high != -1) {
        close(fd);
        fd = high;
      }
      g_shared = fd;
      return;
    }
    // a merge replaced the executable while we waited
    close(fd);
  }
}

/**
 * Writes the overlay directory's content into the executable and
 * removes the directory.
 */
int __zipos_ovl_merge(void) {
  struct Merge m = {0};
  struct stat st;
  int rc = -1;
  size_t mapsize = 0;
  if (!Dir())
    return erofs();
  if (stat(g_dir, &st))
    return errno == ENOENT ? 0 : -1;
  if (g_shared == -1)
    Share();
  if (g_shared == -1)
    return -1;
  if (flock(g_shared, LOCK_EX | LOCK_NB)) {
    flock(g_shared, LOCK_SH);
    return ebusy();
  }

  // whiteouts first, then what the directory holds, parents before
  // children
  size_t lines = 0;
  Lock();
  Refresh();
  for (size_t i = 0; i < g_whsize; ++i)
    lines += g_wh[i] == '\n';
  size_t whsize = g_whsize;
  Unlock();
  memcpy(m.path, g_dir, g_dirlen + 1);
  if (Walk(&m, g_dirlen))
    goto Done;
  m.cap = m.n + lines + 1;
  m.namecap = m.namesize + whsize + 1;
  mapsize = m.cap * sizeof(struct ZiposEdit) + m.namecap;
  if (!(m.edits = _mapanon(mapsize))) {
    mapsize = 0;
    goto Done;
  }
  m.names = (char *)(m.edits + m.cap);
  m.n = 0;
  m.namesize = 0;
  Lock();
  for (size_t i = 0; i < g_whsize && m.n < lines;) {
    const char *line = g_wh + i;
    const char *nl = memchr(line, '\n', g_whsize - i);
    size_t n = nl ? (size_t)(nl - line) : g_whsize - i;
    if (n && m.namesize + n <= m.namecap)
      m.edits[m.n++] = (struct ZiposEdit){
          .op = kZiposDelTree, .name = Keep(&m, line, n), .len = n};
    i += n + 1;
  }
  Unlock();
  if (Walk(&m, g_dirlen))
    goto Done;
  rc = m.n ? __zipos_commit(m.edits, m.n, g_shared) : 0;

Done:;
  int e = errno;
  for (size_t i = 0; m.edits && i < m.n; ++i)
    if (m.edits[i].data)
      munmap((void *)m.edits[i].data, m.edits[i].size);
  if (mapsize)
    munmap(m.edits, mapsize);
  if (!rc) {
    memcpy(m.path, g_dir, g_dirlen + 1);
    Remove(m.path, g_dirlen);
    // the lock moves to the file that took the executable's place
    close(g_shared);
    g_shared = -1;
    Share();
  } else {
    flock(g_shared, LOCK_SH);
  }
  errno = e;
  STRACE("zipos merge(%#s) → %d% m", g_dir, rc);
  return rc;
}

__attribute__((__constructor__)) static void Init(void) {
  int e = errno;
  Share();
  // a store mapped before a merge that finished while we waited
  struct stat st;
  struct Zipos *z = __zipos_get();
  if (z && g_shared != -1 && !fstat(g_shared, &st) && z->dev != st.st_ino)
    __zipos_reload();
  errno = e;
  for (int i = 1; i < __argc; ++i) {
    if (!strcmp(__argv[i], "--"))
      break;
    if (!strcmp(__argv[i], MERGE_FLAG)) {
      if (__zipos_ovl_merge()) {
        tinyprint(2, __argv[0], ": merge failed: ", strerror(errno), "\n", NULL);
        _Exit(1);
      }
      _Exit(0);
    }
  }
}
