#include "libc/calls/calls.h"
#include "libc/nt/enum/accessmask.h"
#include "libc/nt/enum/processaccess.h"
#include "libc/nt/process.h"
#include "libc/nt/runtime.h"
#include "libc/sysv/consts/s.h"
#include "libc/intrin/strace.h"
#include "libc/sysv/consts/f.h"
#include "libc/procfs/internal.h"
#include "libc/calls/internal.h"
#include "libc/calls/state.internal.h"
#include "libc/dce.h"

// open() of a path in the tree. -2 sends the caller to the host.

static bool wants_write(int flags) {
  return (flags & O_ACCMODE) != O_RDONLY || (flags & O_TRUNC);
}

// A link opened as a file means "open the target"; with O_NOFOLLOW the
// link itself, which only _O_PATH may name.
static int open_link(const char *vpath, int flags) {
  if (flags & O_NOFOLLOW) {
    if (!(flags & _O_PATH))
      return eloop();
    char target[PATH_MAX];
    ssize_t r = __procfs_readlink(AT_FDCWD, vpath, target, sizeof target - 1);
    if (r < 0)
      return -1;
    target[r] = 0;
    struct ProcfsHandle *h = pc_handle_new(vpath);
    if (!h)
      return enomem();
    h->link = true;
    strlcpy(h->vpath, vpath, sizeof h->vpath);  // the link as spelled
    h->p = strdup(target);
    h->n = (size_t)r;
    return pc_handle_fd(h, flags, S_IFLNK | pc_link_mode(vpath));
  }
  char target[PATH_MAX];
  ssize_t r = __procfs_readlink(AT_FDCWD, vpath, target, sizeof target - 1);
  if (r < 0)
    return -1;
  target[r] = 0;
  if (target[0] == '/' && strncmp(target, "/memfd:", 7))
    return openat(AT_FDCWD, target, flags, 0);
  if ((target[0] >= '0' && target[0] <= '9') || !strncmp(target, "self/", 5)) {
    // /proc/self and /proc/thread-self: a directory of the tree;
    // /proc/mounts: a file of it
    char dir[PATH_MAX + 8];
    snprintf(dir, sizeof dir, "/proc/%s", target);
    return openat(AT_FDCWD, dir, flags, 0);
  }
  // a namespace file, which setns() takes, see __procfs_nstype()
  const char *slash = strrchr(vpath, '/');
  if (slash && slash - vpath >= 3 && !memcmp(slash - 3, "/ns", 3) &&
      !strchr(target, '/')) {
    struct ProcfsHandle *h = pc_handle_new(vpath);
    if (!h)
      return enomem();
    h->p = strdup("");
    h->fixed = true;
    return pc_handle_fd(h, flags, S_IFREG | 0444);
  }
  // a descriptor link that is not a path (a socket, a pipe): our own
  // descriptor is duplicated, which is the same object; linux would
  // let a read end be opened for writing, which this can't
  struct node n;
  pc_parse(vpath + 5, &n);
  int fd;
  if (n.pid == pfs_self_pid() && !strcmp(n.name, "fd") &&
      (fd = pc_fd_number(n.rest)) >= 0) {
    if (flags & O_DIRECTORY)
      return enotdir();
    int acc = fcntl(fd, F_GETFL);
    if (acc == -1)
      return enxio();
    // a socket can't be opened by its link on linux either
    struct stat st;
    if (!fstat(fd, &st) && S_ISSOCK(st.st_mode))
      return enxio();
    int want = flags & O_ACCMODE;
    acc &= O_ACCMODE;
    if (acc != O_RDWR && want != acc)
      return eacces();
    int nfd = fcntl(fd, (flags & O_CLOEXEC) ? F_DUPFD_CLOEXEC : F_DUPFD, 0);
    if (nfd != -1 && (flags & O_NONBLOCK))
      fcntl(nfd, F_SETFL, O_NONBLOCK);
    // the narrower access mode asked for, which the dup can't carry:
    // the table marks it for F_GETFL
    if (nfd != -1 && IsXnu() && acc == O_RDWR && want == O_RDONLY) {
      __fds_lock();
      if (__ensurefds_unlocked(nfd) != -1)
        __get_pib()->fds.p[nfd].xnurdonly = true;
      __fds_unlock();
    }
    return nfd;
  }
  return enxio();
}

// /proc/<pid>/mem on windows is a process handle, read and written at
// the offset. a child of fork() inherits it, so once the parent execs,
// the memory it named is gone, as on linux
static int open_mem(uint32_t pid, const char *vpath, int flags) {
  int64_t h;
  if (!pfs_proc_find(pid))
    return enoent();
  if (!(h = OpenProcess(kNtProcessVmRead | kNtProcessVmWrite |
                            kNtProcessVmOperation |
                            kNtProcessQueryLimitedInformation | kNtSynchronize,
                        true, pid)))
    return eacces();
  struct ProcfsHandle *ph = pc_handle_new(vpath);
  if (!ph) {
    CloseHandle(h);
    return enomem();
  }
  ph->process = h;
  ph->mempid = pid;
  ph->fixed = true;
  return pc_handle_fd(ph, flags, S_IFREG | 0600);
}

// /proc/<pid>/mem on xnu: this process's own memory through the mach
// calls; another process's would need task_for_pid, which only an
// entitled binary gets
static int open_mem_xnu(uint32_t pid, const char *vpath, int flags) {
  if (!pfs_proc_find(pid))
    return enoent();
  if (pid != pfs_self_pid())
    return eacces();
  struct ProcfsHandle *ph = pc_handle_new(vpath);
  if (!ph)
    return enomem();
  ph->selfmem = true;
  ph->mempid = pid;
  ph->fixed = true;
  return pc_handle_fd(ph, flags, S_IFREG | 0600);
}

// comm opened for writing: the handle keeps whose it is, and the write
// names the thread, see pfs_comm_write
static int open_comm(const struct node *n, const char *vpath, int flags) {
  struct pfs_buf b = {0};
  if (!pc_gen_vpath(vpath, &b))
    return enoent();
  struct ProcfsHandle *h = pc_handle_new(vpath);
  if (!h) {
    pfs_buf_free(&b);
    return enomem();
  }
  h->p = b.p;
  h->n = b.n;
  h->fixed = true;
  h->comm = true;
  h->commpid = n->pid;
  h->commtid = n->tid;
  return pc_handle_fd(h, flags, S_IFREG | 0644);
}

static int open_proc(const char *vpath, int flags) {
  struct node n;
  pc_parse(vpath + 5, &n);
  char real[PATH_MAX];
  int r = pc_through_link(&n, vpath, real, sizeof real);
  if (r < 0)
    return -1;
  if (r)
    return openat(AT_FDCWD, real, flags, 0);
  if (pc_link_mode(vpath))
    return open_link(vpath, flags);
  if (pc_is_mem_node(&n))
    return IsWindows() ? open_mem(n.pid, vpath, flags)
                       : open_mem_xnu(n.pid, vpath, flags);
  pc_enter();
  bool live = !n.pid || pfs_proc_find(n.pid);
  bool dir = pc_is_dir_node(&n);
  bool file = !dir && pc_content_exists(&n);
  pc_leave();
  if (!live || (!dir && !file))
    return enoent();
  if (dir) {
    if (wants_write(flags))
      return eisdir();
    return pc_open_dir(vpath, flags);
  }
  if (flags & O_DIRECTORY)
    return enotdir();
  if (wants_write(flags)) {
    if (n.kind == K_PID_SUB && !strcmp(n.name, "comm") && !n.rest[0])
      return open_comm(&n, vpath, flags);
    // this process's own oom_score_adj and coredump_filter
    if (n.kind == K_PID_SUB && !n.rest[0] && n.pid == pfs_self_pid() &&
        (!strcmp(n.name, "oom_score_adj") ||
         !strcmp(n.name, "coredump_filter"))) {
      int fd = open_comm(&n, vpath, flags);
      if (fd != -1) {
        struct ProcfsHandle *h =
            (struct ProcfsHandle *)(intptr_t)__get_pib()->fds.p[fd].handle;
        h->comm = false;
        h->pidval = true;
      }
      return fd;
    }
    // the few sysctls a write is kept for
    if (n.kind == K_SYS && !pfs_sys_write(n.rest, 0, 0)) {
      int fd = open_comm(&n, vpath, flags);
      if (fd != -1) {
        struct ProcfsHandle *h =
            (struct ProcfsHandle *)(intptr_t)__get_pib()->fds.p[fd].handle;
        h->comm = false;
        h->sysw = true;
      }
      return fd;
    }
    return eacces();
  }
  return pc_open_content(vpath, flags);
}

static int open_sys(const char *vpath, int flags) {
  pc_enter();
  int k = pc_sysfs_kind(vpath);
  pc_leave();
  if (k < 0)
    return enoent();
  if (k == 1) {
    if (wants_write(flags))
      return eisdir();
    return pc_open_dir(vpath, flags);
  }
  if (flags & O_DIRECTORY)
    return enotdir();
  if (wants_write(flags))
    return eacces();
  return pc_open_content(vpath, flags);
}

int __procfs_open(int dirfd, const char *path, int flags, unsigned mode) {
  int rc;
  if ((rc = pc_userdirs_open(dirfd, path, flags)) != -2)
    return rc;
  if ((rc = pc_etc_open(dirfd, path, flags)) != -2)
    return rc;
  char vpath[PATH_MAX];
  int r = pc_resolve(dirfd, path, vpath, sizeof vpath);
  if (r == 0)
    return -2;
  if (r < 0)
    return -1;
  if (r == 2)
    return openat(AT_FDCWD, vpath, flags, mode);
  rc = pc_is_sys(vpath) ? open_sys(vpath, flags) : open_proc(vpath, flags);
  STRACE("procfs open(%#s) → %d% m", vpath, rc);
  return rc;
}
