#include "libc/calls/calls.h"
#include "libc/calls/rawsyscall.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/dll.h"
#include "libc/intrin/strace.h"
#include "libc/isystem/sys/syscall.h"
#include "libc/sysv/errfuns.h"
#include "libc/calls/struct/sigaction.h"
#include "libc/sysv/consts/sicode.h"
#include "libc/sysv/pib.h"
#include "libc/calls/sig.internal.h"
#include "libc/thread/posixthread.internal.h"
#include "libc/thread/thread.h"
#include "libc/thread/tls.h"

// a thread of this process by its id; the other systems have no way to
// signal one thread of another process
static struct PosixThread *FindThread(int tid) {
  struct PosixThread *pt = 0;
  _pthread_lock();
  for (struct Dll *e = dll_first(_pthread_list); e;
       e = dll_next(_pthread_list, e)) {
    struct PosixThread *p = POSIXTHREAD_CONTAINER(e);
    if (_pthread_tid(p) == tid) {
      pt = p;
      break;
    }
  }
  _pthread_unlock();
  return pt;
}

static int OwnThreadKill(int tid, int sig, bool other_processes) {
  struct PosixThread *pt;
  if (tid <= 0)
    return einval();
  // see kill(): the value sigtimedwait() reads on xnu
  if (IsXnu() && sig > 0 && sig < 32 &&
      __get_pib()->sighandrvas[sig - 1] != (int32_t)(intptr_t)SIG_IGN)
    __sig_queue_value(sig, (union sigval){0}, SI_TKILL, getpid(), getuid());
  // what the thread's /proc/<tid>/status shows as pending for it alone
  if (IsXnu() && sig > 0 && sig < 64) {
    struct PosixThread *t = tid == gettid()
                                ? (struct PosixThread *)__get_tls()->tib_pthread
                                : FindThread(tid);
    if (t)
      t->pt_selfpnd |= 1ull << (sig - 1);
  }
  if (tid == gettid())
    return pthread_kill(pthread_self(), sig) ? -1 : 0;
  // a main thread's id is its process id, which kill() can reach
  if (!(pt = FindThread(tid)))
    return other_processes ? kill(tid, sig) : esrch();
  errno_t err = pthread_kill((pthread_t)pt, sig);
  if (err) {
    errno = err;
    return -1;
  }
  return 0;
}

/**
 * Sends signal to a thread of this process.
 *
 * @param tgid is the process id the thread belongs to
 * @param tid is the thread id
 * @return 0 on success, or -1 w/ errno
 * @raise ESRCH if the thread isn't ours, which off Linux is the only
 *     kind that can be reached, besides another process's main thread
 */
int tgkill(int tgid, int tid, int sig) {
  int rc;
  if (IsLinux()) {
    rc = __raw_syscall_linux(SYS_tgkill, tgid, tid, sig, 0, 0, 0);
  } else if (tgid <= 0 || tid <= 0) {
    rc = einval();
  } else if (tgid != getpid()) {
    rc = tid == tgid ? kill(tgid, sig) : esrch();
  } else {
    rc = OwnThreadKill(tid, sig, false);
  }
  STRACE("tgkill(%d, %d, %G) → %d% m", tgid, tid, sig, rc);
  return rc;
}

/**
 * Sends signal to a thread, the old way.
 *
 * @return 0 on success, or -1 w/ errno
 */
int tkill(int tid, int sig) {
  int rc;
  if (IsLinux()) {
    rc = __raw_syscall_linux(SYS_tkill, tid, sig, 0, 0, 0, 0);
  } else {
    rc = OwnThreadKill(tid, sig, true);
  }
  STRACE("tkill(%d, %G) → %d% m", tid, sig, rc);
  return rc;
}
