#include "libc/atomic.h"
#include "libc/calls/calls.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/weaken.h"
#include "libc/mem/mem.h"
#include "libc/proc/proc.h"
#include "libc/runtime/runtime.h"
#include "libc/sysv/consts/clone.h"
#include "libc/sysv/consts/sig.h"
#include "libc/sysv/errfuns.h"
#include "libc/thread/posixthread.internal.h"
#include "libc/thread/thread.h"
#include "libc/thread/tls.h"
#include <stdarg.h>

int sys_clone_linux(int flags, long sp, void *ptid, void *ctid, void *tls,
                    void *func, void *arg);
int __stack_call(void *, int, long, long, int (*)(void *), long);

struct CloneThread {
  int (*fn)(void *);
  void *arg;
};

static void *clone_thread_start(void *p) {
  struct CloneThread ct = *(struct CloneThread *)p;
  free(p);
  return (void *)(intptr_t)ct.fn(ct.arg);
}

// a CLONE_THREAD child off linux is a pthread. it runs on a stack
// pthread_create() lays out, not the caller's, and keeps the thread
// block of a cosmo thread whatever CLONE_SETTLS handed in
static int clone_thread(int (*fn)(void *), int flags, void *arg, int *ptid,
                        int *ctid) {
  struct CloneThread *ct;
  pthread_attr_t attr;
  pthread_t th;
  errno_t err;
  int tid;
  if ((flags & (CLONE_VM | CLONE_SIGHAND)) != (CLONE_VM | CLONE_SIGHAND))
    return einval();
  if (!(ct = malloc(sizeof(*ct))))
    return eagain();
  ct->fn = fn;
  ct->arg = arg;
  pthread_attr_init(&attr);
  err = pthread_create(&th, &attr, clone_thread_start, ct);
  pthread_attr_destroy(&attr);
  if (err) {
    free(ct);
    errno = err;
    return -1;
  }
  tid = _pthread_tid((struct PosixThread *)th);
  // CLONE_VFORK holds the caller until the child is gone, which an
  // execve() in it makes true of the whole process
  if (flags & CLONE_VFORK) {
    pthread_join(th, 0);
  } else {
    pthread_detach(th);
  }
  if (flags & CLONE_PARENT_SETTID)
    *ptid = tid;
  if (flags & CLONE_CHILD_SETTID)
    *ctid = tid;
  return tid;
}

// anything else is a process made by fork(), which runs `fn` on the
// stack it was given and exits with what it returns. CLONE_VM without
// CLONE_THREAD gets a copy of the address space, not the parent's; the
// low byte of `flags` picks the signal the exit sends, which only
// windows can honor
static int clone_process(int (*fn)(void *), void *stack, int flags,
                         void *arg, int *ptid, int *ctid) {
  int pid, sig;
  if ((pid = fork()) == -1)
    return -1;
  if (!pid) {
    if (flags & CLONE_CHILD_SETTID)
      *ctid = getpid();
    _Exit(__stack_call(arg, 0, 0, 0, fn, (intptr_t)stack & -16));
  }
  if (flags & CLONE_PARENT_SETTID)
    *ptid = pid;
  sig = flags & CSIGNAL;
  if (IsWindows() && sig != SIGCHLD)
    __proc_set_exitsig(pid, sig);
  if (IsXnu() && sig != SIGCHLD && _weaken(__kids_exitsig_xnu))
    _weaken(__kids_exitsig_xnu)(pid, sig);
  return pid;
}

/**
 * Creates a child process or thread the way glibc's clone() does.
 *
 * @param fn runs in the child on `stack`, whose return value is the
 *     child's exit status
 * @param stack is the highest address of the child's stack
 * @param flags are CLONE_* bits plus the signal sent at exit
 * @param arg is passed to `fn`
 * @return child's thread id in the parent, or -1 w/ errno
 * @raise EPERM for the CLONE_NEW* flags off Linux, as unshare() does
 */
int clone(int (*fn)(void *), void *stack, int flags, void *arg, ...) {
  int rc;
  va_list va;
  void *ptid = 0, *tls = 0, *ctid = 0;
  va_start(va, arg);
  if (flags & (CLONE_PARENT_SETTID | CLONE_SETTLS | CLONE_CHILD_SETTID |
               CLONE_CHILD_CLEARTID)) {
    ptid = va_arg(va, void *);
    tls = va_arg(va, void *);
    ctid = va_arg(va, void *);
  }
  va_end(va);
  if (!fn || !stack) {
    rc = einval();
  } else if (!IsLinux()) {
    if (flags & (CLONE_NEWCGROUP | CLONE_NEWIPC | CLONE_NEWNET | CLONE_NEWNS |
                 CLONE_NEWPID | CLONE_NEWUSER | CLONE_NEWUTS)) {
      rc = eperm();
    } else if (flags & CLONE_THREAD) {
      rc = clone_thread(fn, flags, arg, ptid, ctid);
    } else {
      rc = clone_process(fn, stack, flags, arg, ptid, ctid);
    }
  } else {
    // the child keeps the caller's thread block unless told otherwise;
    // the aarch64 stub installs whatever it's handed, and there the
    // thread register isn't our tib
#ifdef __aarch64__
    if (!(flags & CLONE_SETTLS))
      tls = __get_tls_raw();
#else
    if (!(flags & CLONE_SETTLS))
      tls = __get_tls();
#endif
    long sp = ((intptr_t)stack) & -16;
    rc = sys_clone_linux(flags, sp, ptid, ctid, tls, (void *)fn, arg);
    if (rc < 0) {
      errno = -rc;
      rc = -1;
    }
  }
  STRACE("clone(%p, %p, %#x, %p) → %d% m", fn, stack, flags, arg, rc);
  return rc;
}
