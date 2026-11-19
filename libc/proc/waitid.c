#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/cp.internal.h"
#include "libc/calls/struct/rusage.h"
#include "libc/calls/struct/siginfo-meta.internal.h"
#include "libc/calls/struct/siginfo.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/calls/sig.internal.h"
#include "libc/dce.h"
#include "libc/intrin/weaken.h"
#include "libc/errno.h"
#include "libc/intrin/strace.h"
#include "libc/proc/proc.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/sicode.h"
#include "libc/sysv/consts/sig.h"
#include "libc/sysv/consts/w.h"
#include "libc/sysv/consts/waitid.h"
#include "libc/sysv/errfuns.h"

__HOSTCONST(int, WCONTINUED);
__HOSTCONST(int, WEXITED);
__HOSTCONST(int, WNOWAIT);
__HOSTCONST(int, WSTOPPED);

// the siginfo waitid hands back, built from a wait status
static void __wstatus2siginfo(int pid, int ws, siginfo_t *si) {
  *si = (siginfo_t){0};
  if (!pid)
    return;
  si->si_signo = SIGCHLD;
  si->si_pid = pid;
  si->si_uid = getuid();
  if (WIFSTOPPED(ws)) {
    si->si_code = CLD_STOPPED;
    si->si_status = WSTOPSIG(ws);
  } else if (WIFCONTINUED(ws)) {
    si->si_code = CLD_CONTINUED;
    si->si_status = SIGCONT;
  } else if (WIFEXITED(ws)) {
    si->si_code = CLD_EXITED;
    si->si_status = WEXITSTATUS(ws);
  } else {
    si->si_code = WCOREDUMP(ws) ? CLD_DUMPED : CLD_KILLED;
    si->si_status = WTERMSIG(ws);
  }
}

// for hosts without a waitid of their own (OpenBSD before 7.1). a status
// can't be looked at without reaping it there, so WNOWAIT is refused
static int __waitid_wait4(int idtype, int id, siginfo_t *infop, int options) {
  int pid;
  if (options & WNOWAIT)
    return einval();
  switch (idtype) {
    case P_ALL:
      pid = -1;
      break;
    case P_PID:
      pid = id;
      break;
    case P_PGID:
      pid = id ? -id : 0;
      break;
    default:
      return einval();
  }
  int wopts = options & WNOHANG;
  if (options & WSTOPPED)
    wopts |= WUNTRACED;
  if (options & WCONTINUED)
    wopts |= WCONTINUED;
  int ws = 0;
  int rc = wait4(pid, &ws, wopts, 0);
  if (rc == -1)
    return -1;
  if (infop)
    __wstatus2siginfo(rc, ws, infop);
  return 0;
}

static int __waitid_options2host(int options) {
  int res = options & WNOHANG;
  if (options & WEXITED)
    res |= __host_WEXITED;
  if (options & WSTOPPED) {
    res |= __host_WSTOPPED;
    // linux reports ptrace stops under WSTOPPED; the bsds want WTRAPPED
    if (IsFreebsd())
      res |= 32;
    else if (IsNetbsd())
      res |= 0x40;
    else if (IsOpenbsd())
      res |= 0x20;
  }
  if (options & WCONTINUED)
    res |= __host_WCONTINUED;
  if (options & WNOWAIT)
    res |= __host_WNOWAIT;
  return res;
}

static int __waitid_idtype2host(int idtype) {
  if (IsFreebsd()) {
    switch (idtype) {
      case P_PID:
        return 0;
      case P_PGID:
        return 2;
      default:
        return 7;
    }
  } else if (IsNetbsd()) {
    return idtype == P_PGID ? 4 : idtype;
  } else if (IsOpenbsd()) {
    switch (idtype) {
      case P_PID:
        return 2;
      case P_PGID:
        return 1;
      default:
        return 0;
    }
  }
  return idtype;
}

// XNU and OpenBSD have waitid, FreeBSD and NetBSD have wait6. all of them
// fill a siginfo in the host's layout
static int __waitid_host(int idtype, int id, siginfo_t *infop, int options) {
  union siginfo_meta m;
  int rc;
  int hostopts = __waitid_options2host(options);
  int hostid = __waitid_idtype2host(idtype);
  if (idtype == P_PGID && !id)
    id = getpgrp();
  memset(&m, 0, sizeof(m));
  if (IsXnu() || IsOpenbsd()) {
    // a wait for stops or continues alone sleeps on xnu while the child
    // sits there as a zombie, where linux answers ECHILD once nothing
    // could stop any more. exits are asked for as well, left in place,
    // and an exit that wasn't wanted ends the wait the linux way
    bool exits = !!(options & WEXITED);
    if (!exits)
      hostopts |= __host_WEXITED | __host_WNOWAIT;
    rc = sys_waitid(hostid, id, &m, hostopts, 0);
    // the pending SIGCHLD xnu cleared as it reaped
    if (rc != -1 && m.linux.si_signo && !(hostopts & __host_WNOWAIT))
      __sigchld_restore_xnu();
    if (rc == -1 && errno == ENOSYS && IsOpenbsd())
      return __waitid_wait4(idtype, id, infop, options);
    if (rc != -1 && !exits && m.linux.si_signo) {
      siginfo_t si;
      __siginfo2cosmo(&si, &m);
      if (si.si_code == CLD_EXITED || si.si_code == CLD_KILLED ||
          si.si_code == CLD_DUMPED)
        return echild();
    }
  } else {
    int ws;
    rc = sys_wait6(hostid, id, &ws, hostopts, 0, &m);
    if (rc == 0)
      memset(&m, 0, sizeof(m));
  }
  if (rc == -1)
    return -1;
  if (infop) {
    if (m.linux.si_signo) {
      __siginfo2cosmo(infop, &m);
      // xnu's waitid leaves si_uid zero; the child had our uid unless it
      // changed it, which is also what linux reports after a setuid
      if (IsXnu() && !infop->si_uid)
        infop->si_uid = getuid();
      // xnu has a death by a realtime signal of ours as SIGKILL
      int r;
      if (IsXnuSilicon() && infop->si_code == CLD_KILLED &&
          infop->si_status == SIGKILL && _weaken(__rtsig_deathsig_xnu) &&
          (r = _weaken(__rtsig_deathsig_xnu)(infop->si_pid,
                                             !!(options & WNOWAIT))))
        infop->si_status = r;
    } else {
      // WNOHANG with nothing to report
      *infop = (siginfo_t){0};
    }
  }
  return 0;
}

// xnu: the wait flags its kernel hasn't got, see proc/kids-xnu.c
static int WaitidKidsXnu(int idtype, int id, siginfo_t *infop, int options) {
  siginfo_t si;
  int pids[64], rc;
  int pid = idtype == P_PID ? id : idtype == P_PGID ? -id : -1;
  int hostopts = options & ~(__WALL | __WCLONE | __WNOTHREAD);
  if (!infop)
    infop = &si;
  if (idtype == P_PID) {
    if (__kids_pick_xnu(pid, options, pids, 1) < 0)
      return echild();
    rc = __waitid_host(idtype, id, infop, hostopts);
    if (!rc && infop->si_pid && !(options & WNOWAIT) &&
        (infop->si_code == CLD_EXITED || infop->si_code == CLD_KILLED ||
         infop->si_code == CLD_DUMPED))
      __kids_reaped_xnu(infop->si_pid);
    return rc;
  }
  for (;;) {
    int n = __kids_pick_xnu(pid, options, pids, 64);
    if (n <= 0)
      return echild();
    for (int i = 0; i < n; ++i) {
      memset(infop, 0, sizeof(*infop));
      rc = __waitid_host(P_PID, pids[i], infop, hostopts | WNOHANG);
      if (!rc && infop->si_pid) {
        if (!(options & WNOWAIT) &&
            (infop->si_code == CLD_EXITED || infop->si_code == CLD_KILLED ||
             infop->si_code == CLD_DUMPED))
          __kids_reaped_xnu(infop->si_pid);
        return 0;
      }
      if (rc == -1) {
        if (errno != ECHILD)
          return -1;
        __kids_reaped_xnu(pids[i]);
      }
    }
    if (options & WNOHANG) {
      memset(infop, 0, sizeof(*infop));
      return 0;
    }
    rc = __kids_block_xnu(pids, n, (options & (WSTOPPED | WCONTINUED)) ? 50
                                                                       : -1);
    if (rc == -1)
      return -1;
  }
}

/**
 * Waits for a child's state to change, POSIX style.
 *
 * @param idtype is P_ALL, P_PID or P_PGID (P_PIDFD on Linux and XNU)
 * @param id is the pid or pgid `idtype` names, ignored for P_ALL
 * @param infop optionally receives who and what; with WNOHANG and nothing
 *     to report its `si_pid` and `si_signo` are zeroed
 * @param options picks the events with WEXITED, WSTOPPED and WCONTINUED
 *     (at least one), plus WNOHANG and WNOWAIT
 * @return 0 on success, or -1 w/ errno
 * @raise ECHILD if there's no child `idtype` and `id` could name
 * @raise EINVAL if `options` or `idtype` are bad
 * @cancelationpoint
 */
int waitid(int idtype, int id, siginfo_t *infop, int options) {
  int rc;
  siginfo_t si;
  bool nonblock = false;
  BEGIN_CANCELATION_POINT;
  // xnu, windows: a pidfd names its process; a nonblocking one fails
  // with EAGAIN where the wait would block
  if ((IsXnuSilicon() || IsWindows()) && idtype == P_PIDFD) {
    int fd = id;
    if ((id = __pidfd_pid_xnu(fd)) == -1) {
      rc = -1;
      goto done;
    }
    idtype = P_PID;
    if (!(options & WNOHANG) && (fcntl(fd, F_GETFL) & O_NONBLOCK)) {
      nonblock = true;
      options |= WNOHANG;
      if (!infop)
        infop = &si;
      memset(infop, 0, sizeof(*infop));
    }
  }
  if (IsLinux()) {
    rc = sys_waitid(idtype, id, infop, options, 0);
  } else if ((options & ~(WNOHANG | WNOWAIT | WEXITED | WSTOPPED | WCONTINUED |
                          __WNOTHREAD | __WALL | __WCLONE)) ||
             !(options & (WEXITED | WSTOPPED | WCONTINUED)) ||
             (idtype == P_PID && id <= 0) || (idtype == P_PGID && id < 0)) {
    rc = einval();
  } else if (IsBsd() && !IsXnu() && (options & __WCLONE) &&
             !(options & __WALL)) {
    // see wait4(): no child is of the clone kind alone
    rc = echild();
  } else if (IsXnu() && __kids_filter_xnu(options)) {
    rc = WaitidKidsXnu(idtype, id, infop, options);
    if (!rc && nonblock && !infop->si_pid)
      rc = eagain();
  } else if (IsWindows()) {
    // sys_waitid_nt() picks children by these flags itself
    int ws = 0;
    rc = sys_waitid_nt(idtype, id, &ws, options);
    if (rc != -1) {
      if (infop)
        __wstatus2siginfo(rc, ws, infop);
      if (nonblock && !rc)
        rc = eagain();
      else
        rc = 0;
    }
  } else {
    options &= ~(__WALL | __WCLONE | __WNOTHREAD);
    rc = __waitid_host(idtype, id, infop, options);
    if (!rc && nonblock && !infop->si_pid)
      rc = eagain();
    if (!rc && IsXnu() && !(options & WNOWAIT)) {
      int p = infop ? infop->si_pid : idtype == P_PID ? id : 0;
      if (p && (!infop || infop->si_code == CLD_EXITED ||
                infop->si_code == CLD_KILLED || infop->si_code == CLD_DUMPED))
        __kids_reaped_xnu(p);
    }
  }
done:
  END_CANCELATION_POINT;
  STRACE("waitid(%d, %d, %p, %#x) → %d% m", idtype, id, infop, options, rc);
  return rc;
}
