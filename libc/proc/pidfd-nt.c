#include "libc/calls/internal.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/dll.h"
#include "libc/intrin/fds.h"
#include "libc/nt/enum/processaccess.h"
#include "libc/nt/errors.h"
#include "libc/nt/files.h"
#include "libc/nt/process.h"
#include "libc/nt/runtime.h"
#include "libc/proc/proc.h"
#include "libc/runtime/runtime.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/thread/posixthread.internal.h"
#include "libc/thread/tls.h"
#if SupportsWindows()

// pidfds on windows: an eventfd entry whose handle is the process's, or
// with PIDFD_THREAD a thread's of ours, which is signaled once it's
// gone, so poll() and epoll find the descriptor readable then. the
// entry keeps the pid as pidfd-xnu.c's do

#define PIDFD_THREAD O_EXCL

// a thread of ours by its tid, its handle duplicated; 0 if there's none
static textwindows int64_t thread_handle(int tid) {
  int64_t h = 0;
  _pthread_lock();
  for (struct Dll *e = dll_first(_pthread_list); e;
       e = dll_next(_pthread_list, e)) {
    struct PosixThread *pt = POSIXTHREAD_CONTAINER(e);
    if (atomic_load_explicit(&pt->tib->tib_ptid, memory_order_relaxed) != tid)
      continue;
    if (!DuplicateHandle(GetCurrentProcess(), _pthread_syshand(pt),
                         GetCurrentProcess(), &h, kNtSynchronize, true, 0))
      h = 0;
    break;
  }
  _pthread_unlock();
  return h;
}

textwindows int __pidfd_open_nt(int pid, unsigned flags) {
  if (pid <= 0 || (flags & ~(O_NONBLOCK | PIDFD_THREAD)))
    return einval();
  int64_t h = 0;
  bool thread = false;
  if (pid != getpid() && (h = thread_handle(pid))) {
    // linux names a thread other than the leader only with PIDFD_THREAD
    if (!(flags & PIDFD_THREAD)) {
      CloseHandle(h);
      return enoent();
    }
    thread = true;
  }
  if (!h) {
    if (__proc_reaped(pid))
      return esrch();
    h = OpenProcess(kNtSynchronize | kNtProcessQueryLimitedInformation, true,
                    pid);
    if (!h)
      return GetLastError() == kNtErrorInvalidParameter ? esrch() : __winerr();
  }
  int fd = __reservefd(-1);
  if (fd == -1) {
    CloseHandle(h);
    return -1;
  }
  struct Fd *f = __get_pib()->fds.p + fd;
  f->handle = h;
  f->flags = O_RDWR | O_CLOEXEC | (flags & O_NONBLOCK);
  f->mode = 0600;
  f->evflags = __EFD_PIDFD | (thread ? __EFD_PIDTHREAD : 0);
  f->evpeer = -1;
  f->xnupidfd = pid;
  f->was_created_during_vfork = __vforked;
  f->kind = kFdEvent;
  return fd;
}

#endif /* SupportsWindows() */
