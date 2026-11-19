#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/struct/sigaction.h"
#include "libc/calls/struct/siginfo.h"
#include "libc/calls/struct/timespec.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/maps.h"
#include "libc/intrin/weaken.h"
#include "libc/proc/proc.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/sicode.h"
#include "libc/sysv/consts/sig.h"
#include "libc/sysv/consts/w.h"
#include "libc/sysv/consts/waitid.h"
#include "libc/str/str.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"

// pidfds on xnu: a kqueue watching the process for NOTE_EXIT, so poll
// and epoll find it readable once the process is gone (a zombie
// included, where the kqueue has a user event fired up front instead).
// the table marks the descriptor with the pid. windows makes its own
// in pidfd-nt.c, and shares what follows the opening

#define XEVFILT_PROC (-5)
#define XEVFILT_USER (-10)
#define XEV_ADD      0x0001
#define XEV_ENABLE   0x0004
#define XNOTE_EXIT   0x80000000u
#define XNOTE_TRIGGER 0x01000000u

struct KeventXnu {
  uint64_t ident;
  int16_t filter;
  uint16_t flags;
  uint32_t fflags;
  int64_t data;
  uint64_t udata;
};

// whether pid is a child of ours that has exited and not been reaped
static bool Zombie(int pid) {
  siginfo_t si = {0};
  int e = errno;
  bool z = !waitid(P_PID, pid, &si, WEXITED | WNOHANG | WNOWAIT) &&
           si.si_pid == pid;
  errno = e;
  return z;
}

int __pidfd_open_xnu(int pid, unsigned flags) {
  if (pid <= 0 || (flags & ~O_NONBLOCK))
    return einval();
  if (kill(pid, 0) == -1 && errno == ESRCH && !Zombie(pid))
    return -1;
  int kq = __pidfd_kqueue_xnu(pid);
  if (kq == -1)
    return -1;
  __sys_fcntl(kq, F_SETFD, FD_CLOEXEC);
  __fds_lock();
  if (__ensurefds_unlocked(kq) == -1) {
    __fds_unlock();
    sys_close(kq);
    return -1;
  }
  __get_pib()->fds.p[kq].xnupidfd = pid;
  __get_pib()->fds.p[kq].flags = O_RDWR | (flags & O_NONBLOCK);
  __fds_unlock();
  return kq;
}

// the pid of a pidfd, or -1 with EBADF
int __pidfd_pid_xnu(int fd) {
  struct Fds *fds = &__get_pib()->fds;
  if (fd < 0 || fd >= fds->n || !fds->p[fd].xnupidfd)
    return ebadf();
  return fds->p[fd].xnupidfd;
}

int __pidfd_send_signal_xnu(int fd, int sig, const void *infop,
                            unsigned flags) {
  const siginfo_t *info = infop;
  int pid;
  if ((pid = __pidfd_pid_xnu(fd)) == -1)
    return -1;
  // PIDFD_SIGNAL_THREAD, PIDFD_SIGNAL_THREAD_GROUP, at most one of them
  if (flags & ~3u || flags == 3)
    return einval();
  bool thread = flags == 1 || (!flags && (__get_pib()->fds.p[fd].evflags &
                                          __EFD_PIDTHREAD));
  if (info) {
    if (info->si_signo != sig)
      return einval();
    // only the kernel's own codes, unless it's to ourselves
    if (pid != getpid() && (info->si_code >= 0 || info->si_code == SI_TKILL))
      return eperm();
  }
  if (thread && _weaken(tgkill))
    return _weaken(tgkill)(getpid(), pid, sig);
  if (kill(pid, sig) != -1)
    return 0;
  // xnu doesn't find a zombie, which linux still signals
  if (errno == ESRCH && Zombie(pid))
    return 0;
  return -1;
}

// whether another process has a descriptor numbered fd
static bool HasFd(int pid, int fd) {
  struct {
    int32_t fd;
    uint32_t type;
  } v[256];
  int n = sys_proc_info(2 /* PIDINFO */, pid, 1 /* PIDLISTFDS */, 0, v,
                        sizeof(v));
  for (int i = 0; i < n / (int)sizeof(*v); ++i)
    if (v[i].fd == fd)
      return true;
  return n <= 0;
}

int __pidfd_getfd_xnu(int fd, int targetfd, unsigned flags) {
  int pid;
  if ((pid = __pidfd_pid_xnu(fd)) == -1)
    return -1;
  if (flags)
    return einval();
  if (pid == getpid())
    return fcntl(targetfd, F_DUPFD_CLOEXEC, 0);
  // another process's descriptors are out of reach
  if (targetfd < 0 || (IsXnu() && !HasFd(pid, targetfd)))
    return ebadf();
  return eperm();
}

// a pidfd whose process is gone and reaped, which linux reports as a
// hangup
bool __pidfd_reaped_xnu(int fd) {
  struct Fds *fds = &__get_pib()->fds;
  if (fd < 0 || fd >= fds->n || !fds->p[fd].xnupidfd)
    return false;
  if (fds->p[fd].evflags & __EFD_PIDTHREAD)
    return false;
  int pid = fds->p[fd].xnupidfd, e = errno;
  bool gone = kill(pid, 0) == -1 && errno == ESRCH && !Zombie(pid);
  errno = e;
  return gone;
}

// whether the kernel can write an int at p, tried by copying it
// through a pipe and back in place
static bool Writable(int *p) {
  if (IsWindows())
    return __nt_accessible_range(p, sizeof(*p), true) == sizeof(*p);
  int fds[2];
  if (sys_pipe2(fds, 0) == -1)
    return false;
  bool ok = sys_write(fds[1], p, sizeof(*p)) == sizeof(*p) &&
            sys_read(fds[0], p, sizeof(*p)) == sizeof(*p);
  sys_close(fds[0]);
  sys_close(fds[1]);
  return ok;
}

struct CloneArgs {
  uint64_t flags, pidfd, child_tid, parent_tid, exit_signal;
  uint64_t stack, stack_size, tls;
};

#define CLONE_PIDFD_         0x1000
#define CLONE_SIGHAND_       0x800
#define CLONE_PARENT_SETTID_ 0x00100000
#define CLONE_CHILD_SETTID_  0x01000000
#define CLONE_DETACHED_      0x00400000
#define CLONE_CLEAR_SIGHAND_ 0x100000000ull
#define CLONE_INTO_CGROUP_   0x200000000ull
#define CLONE_NAMESPACES_    0x7e020000

int sys_pidfd_open(int, unsigned);

/**
 * Whether a clone3() on linux is a fork that __clone3_xnu() can do:
 * the kernel's would leave the child's runtime thinking it's still its
 * parent, its pid and threads among other things.
 */
bool __clone3_forklike(const void *args, size_t size) {
  struct CloneArgs ca = {0};
  if (size < 64 || size > 4096 || !args)
    return false;
  // what the kernel would answer EFAULT stays the kernel's
  int fds[2];
  if (sys_pipe2(fds, 0) == -1)
    return false;
  bool readable = sys_write(fds[1], args, size) == size;
  sys_close(fds[0]);
  sys_close(fds[1]);
  if (!readable)
    return false;
  memcpy(&ca, args, sizeof(ca));
  for (size_t i = sizeof(ca); i < size; ++i)
    if (((const char *)args)[i])
      return false;
  uint64_t known = CLONE_PIDFD_ | CLONE_PARENT_SETTID_ | CLONE_CHILD_SETTID_ |
                   CLONE_CLEAR_SIGHAND_;
  return !(ca.flags & ~known) && !ca.stack && !ca.stack_size &&
         ca.exit_signal == SIGCHLD;
}

// clone3() as fork(), with CLONE_PIDFD, the tid stores and
// CLONE_CLEAR_SIGHAND
int __clone3_xnu(const void *args, size_t size) {
  struct CloneArgs ca = {0};
  if (size < 64)
    return einval();
  if (size > 4096)
    return e2big();
  if (!args)
    return efault();
  memcpy(&ca, args, size < sizeof(ca) ? size : sizeof(ca));
  for (size_t i = sizeof(ca); i < size; ++i)
    if (((const char *)args)[i])
      return e2big();
  if (ca.flags & ~(0xffffffffull | CLONE_CLEAR_SIGHAND_ | CLONE_INTO_CGROUP_))
    return einval();
  if (ca.flags & (0x7f | CLONE_DETACHED_))
    return einval();
  if (ca.exit_signal & ~0xffull)
    return einval();
  if ((ca.flags & CLONE_CLEAR_SIGHAND_) && (ca.flags & CLONE_SIGHAND_))
    return einval();
  if (!ca.stack != !ca.stack_size)
    return einval();
  uint64_t known = CLONE_PIDFD_ | CLONE_PARENT_SETTID_ | CLONE_CHILD_SETTID_ |
                   CLONE_CLEAR_SIGHAND_;
  if (ca.flags & CLONE_NAMESPACES_)
    return eperm();
  if ((ca.flags & ~known) || ca.stack || ca.exit_signal != SIGCHLD)
    return enosys();
  int *slot = (int *)(uintptr_t)ca.pidfd;
  if ((ca.flags & CLONE_PIDFD_) && (!slot || !Writable(slot)))
    return efault();
  int *ptid = (int *)(uintptr_t)ca.parent_tid;
  if ((ca.flags & CLONE_PARENT_SETTID_) && (!ptid || !Writable(ptid)))
    return efault();
  int pid = fork();
  if (!pid) {
    if ((ca.flags & CLONE_CHILD_SETTID_) && ca.child_tid)
      *(int *)(uintptr_t)ca.child_tid = getpid();
    if (ca.flags & CLONE_CLEAR_SIGHAND_) {
      for (int sig = 1; sig <= 64; ++sig) {
        struct sigaction sa;
        if (sig == SIGKILL || sig == SIGSTOP || sigaction(sig, 0, &sa) ||
            sa.sa_handler == SIG_DFL || sa.sa_handler == SIG_IGN)
          continue;
        sa.sa_handler = SIG_DFL;
        sigaction(sig, &sa, 0);
      }
    }
  } else if (pid > 0) {
    if (ca.flags & CLONE_PARENT_SETTID_)
      *ptid = pid;
    if (ca.flags & CLONE_PIDFD_)
      *slot = IsLinux()     ? sys_pidfd_open(pid, 0)
              : IsWindows() ? __pidfd_open_nt(pid, 0)
                            : __pidfd_open_xnu(pid, 0);
  }
  return pid;
}
