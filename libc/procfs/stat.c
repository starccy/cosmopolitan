#include "libc/procfs/internal.h"
#include "libc/sysv/consts/pr.h"
#include "libc/sysv/consts/ok.h"
#include "libc/calls/struct/statfs.h"
#include "libc/str/str.h"

// stat() and access() of a path in the tree, the answer a kernel /proc
// would have given. -2 sends the caller to the host.

// whether vpath is /proc/<pid>, /proc/self or a thread's directory
static bool is_pid_dir(const char *vpath) {
  const char *p = vpath;
  if (strncmp(p, "/proc/", 6))
    return false;
  p += 6;
  if (!strncmp(p, "self", 4)) {
    p += 4;
  } else {
    if (!(*p >= '0' && *p <= '9'))
      return false;
    while (*p >= '0' && *p <= '9')
      p++;
  }
  if (!*p)
    return true;
  if (strncmp(p, "/task/", 6))
    return false;
  for (p += 6; *p >= '0' && *p <= '9'; p++) {
  }
  return !*p;
}

static void fill(struct stat *st, const char *vpath, unsigned mode) {
  memset(st, 0, sizeof *st);
  st->st_mode = mode;
  st->st_nlink = S_ISDIR(mode) ? 2 : 1;
  st->st_blksize = 4096;
  // the shape linux's procfs has: a device with major 0, inode 1 at the
  // root, more than two links on the root and the pid directories, fd
  // directories 0500 with two links
  st->st_dev = 0x15;
  st->st_ino = pc_inode(vpath);
  if (!strcmp(vpath, "/proc")) {
    st->st_ino = 1;
    st->st_nlink = 3;
  } else if (S_ISDIR(mode) && is_pid_dir(vpath)) {
    st->st_nlink = 3;
  } else if (S_ISDIR(mode)) {
    size_t n = strlen(vpath);
    if ((n >= 3 && !strcmp(vpath + n - 3, "/fd")) ||
        (n >= 7 && !strcmp(vpath + n - 7, "/fdinfo")))
      st->st_mode = (mode & ~0777) | 0500;
  }
  // the process's directory and files belong to its user; a task/
  // directory has a link per thread besides its own two
  uint32_t pid = pc_vpath_pid(vpath);
  if (pid == pfs_self_pid()) {
    st->st_uid = geteuid();
    st->st_gid = getegid();
  }
  size_t vl = strlen(vpath);
  if (S_ISDIR(mode) && vl > 5 && !strcmp(vpath + vl - 5, "/task") && pid) {
    const struct pfs_proc *p = pfs_proc_find(pid);
    uint32_t threads = p && p->threads ? p->threads : 1;
    if (pid == pfs_self_pid()) {
      uint32_t *tids;
      int n = pfs_self_tids(&tids);
      free(tids);
      if (n > 0)
        threads = n;
    }
    st->st_nlink = 2 + threads;
  }
  struct timespec now;
  clock_gettime(CLOCK_REALTIME, &now);
  st->st_atim = st->st_mtim = st->st_ctim = now;
}

// The target of one of the tree's links, followed.
static int stat_link_target(const char *vpath, struct stat *st) {
  char target[PATH_MAX];
  ssize_t r = __procfs_readlink(AT_FDCWD, vpath, target, sizeof target - 1);
  if (r <= 0)
    return enoent();
  target[r] = 0;
  if (target[0] == '/' && target[1])
    return fstatat(AT_FDCWD, target, st, 0);
  // self/mounts, <pid>/task/<tid>, /proc/self's "<pid>": back into the tree
  if (!strncmp(target, "self/", 5) || (target[0] >= '0' && target[0] <= '9')) {
    char again[PATH_MAX + 8];
    snprintf(again, sizeof again, "/proc/%s", target);
    return fstatat(AT_FDCWD, again, st, 0);
  }
  // a namespace link stands for a file of nsfs
  if (strchr(target, ':') && !strncmp(strchr(target, ':'), ":[", 2) &&
      strncmp(target, "socket:", 7) && strncmp(target, "pipe:", 5) &&
      strncmp(target, "anon_inode:", 11)) {
    fill(st, vpath, S_IFREG | 0444);
    return 0;
  }
  // fd targets that are not paths stat as what they stand for; a
  // descriptor of our own is the descriptor
  const char *fdpart = strstr(vpath, "/fd/");
  if (fdpart && !strncmp(vpath, "/proc/self/", 11)) {
    int fd = atoi(fdpart + 4);
    if (fd >= 0 && !fstat(fd, st))
      return 0;
  }
  if (!strncmp(target, "socket:", 7)) {
    fill(st, vpath, S_IFSOCK | 0777);
    return 0;
  }
  if (!strncmp(target, "pipe:", 5)) {
    fill(st, vpath, S_IFIFO | 0600);
    return 0;
  }
  if (!strncmp(target, "anon_inode:", 11)) {
    fill(st, vpath, S_IFREG | 0600);
    return 0;
  }
  // "/" is a directory
  fill(st, vpath, S_IFDIR | 0555);
  return 0;
}

static int stat_proc(const char *vpath, struct stat *st, bool nofollow) {
  struct node n;
  pc_parse(vpath + 5, &n);
  char real[PATH_MAX];
  int r = pc_through_link(&n, vpath, real, sizeof real);
  if (r < 0)
    return -1;
  if (r)
    return fstatat(AT_FDCWD, real, st, nofollow ? AT_SYMLINK_NOFOLLOW : 0);
  unsigned lmode = pc_link_mode(vpath);
  if (lmode) {
    if (nofollow) {
      fill(st, vpath, S_IFLNK | lmode);
      return 0;
    }
    return stat_link_target(vpath, st);
  }
  pc_enter();
  bool live = !n.pid || pfs_proc_find(n.pid);
  bool dir = pc_is_dir_node(&n);
  bool mem = !dir && pc_is_mem_node(&n);
  bool file = !dir && (mem || pc_content_exists(&n));
  pc_leave();
  if (!live || (!dir && !file))
    return enoent();
  unsigned fmode = 0444;
  // the sysctls root can write are 0644, the rest 0444
  if (n.kind == K_SYS && strcmp(n.rest, "kernel/ostype") &&
      strcmp(n.rest, "kernel/osrelease") && strcmp(n.rest, "kernel/version") &&
      strcmp(n.rest, "kernel/random/uuid") &&
      strcmp(n.rest, "kernel/random/boot_id") &&
      strcmp(n.rest, "kernel/cap_last_cap") && strcmp(n.rest, "fs/file-nr"))
    fmode = 0644;
  // comm takes a write from the thread's own process
  if (n.kind == K_PID_SUB && !strcmp(n.name, "comm") && !n.rest[0])
    fmode = 0644;
  fill(st, vpath, dir ? S_IFDIR | 0555 : mem ? S_IFREG | 0600 : S_IFREG | fmode);
  // with dumping off, the files are root's; the directory stays the user's
  if (!dir && n.pid == pfs_self_pid() && !prctl(PR_GET_DUMPABLE, 0, 0, 0, 0))
    st->st_uid = st->st_gid = 0;
  return 0;
}

static int stat_sys(const char *vpath, struct stat *st) {
  pc_enter();
  int k = pc_sysfs_kind(vpath);
  pc_leave();
  if (k < 0)
    return enoent();
  fill(st, vpath, k == 1 ? S_IFDIR | 0555 : S_IFREG | 0444);
  return 0;
}

/**
 * Says whose a path of /proc is when its attributes are being changed.
 *
 * @return 1 for a process or thread directory, 2 for what is below this
 *     process's own directory, 0 for the rest of the tree
 */
// whether path is a link of the tree to something outside it, which
// is what a call that follows links gets to change
bool __procfs_target(const char *path, char *out, size_t size) {
  int e = errno;
  ssize_t n = __procfs_readlink(AT_FDCWD, path, out, size - 1);
  errno = e;
  if (n <= 0)
    return false;
  out[n] = 0;
  return out[0] == '/' && !pc_is_proc(out);
}

int __procfs_owner(const char *path) {
  if (!pc_is_proc(path))
    return 0;
  struct node n;
  pc_parse(path + 5, &n);
  if (n.kind == K_PID_DIR)
    return 1;
  if (n.kind != K_PID_SUB)
    return 0;
  if (!strcmp(n.name, "task") && n.rest[0] && !strchr(n.rest, '/'))
    return 1;
  return n.pid == pfs_self_pid() ? 2 : 0;
}

int __procfs_stat(int dirfd, const char *path, struct stat *st, int flags) {
  int rc;
  if ((rc = pc_userdirs_stat(dirfd, path, st)) != -2)
    return rc;
  if ((rc = pc_etc_stat(dirfd, path, st, flags)) != -2)
    return rc;
  char vpath[PATH_MAX];
  int r = pc_resolve(dirfd, path, vpath, sizeof vpath);
  if (r == 0)
    return -2;
  if (r < 0)
    return -1;
  if (r == 2)
    return fstatat(AT_FDCWD, vpath, st, flags);
  if (pc_is_sys(vpath))
    return stat_sys(vpath, st);
  return stat_proc(vpath, st, !!(flags & AT_SYMLINK_NOFOLLOW));
}

// Everything readable, directories searchable, nothing writable, absent
// things absent.
int __procfs_access(int dirfd, const char *path, int amode) {
  int rc;
  if ((rc = pc_userdirs_access(dirfd, path, amode)) != -2)
    return rc;
  if ((rc = pc_etc_access(dirfd, path, amode)) != -2)
    return rc;
  char vpath[PATH_MAX];
  int r = pc_resolve(dirfd, path, vpath, sizeof vpath);
  if (r == 0)
    return -2;
  if (r < 0)
    return -1;
  if (r == 2)
    return faccessat(AT_FDCWD, vpath, amode, 0);
  struct stat st;
  if (__procfs_stat(AT_FDCWD, vpath, &st, 0))
    return -1;
  if (amode & W_OK) {
    // a /proc/sys file a write changes
    if (!strncmp(vpath, "/proc/sys/", 10) && !pfs_sys_write(vpath + 10, 0, 0))
      return 0;
    return eacces();
  }
  if ((amode & X_OK) && !S_ISDIR(st.st_mode))
    return eacces();
  return 0;
}

// what statfs() says about the virtual tree: linux's magic numbers for
// proc and sys, and the block size everything else here uses
void __procfs_statfs(const char *path, struct statfs *sf) {
  bzero(sf, sizeof(*sf));
  sf->f_type = !strncmp(path, "/sys", 4) ? 0x62656572 : 0x9fa0;
  sf->f_bsize = getpagesize();
  sf->f_frsize = sf->f_bsize;
  sf->f_namelen = 255;
}
