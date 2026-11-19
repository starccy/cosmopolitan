#include "libc/calls/calls.h"
#include "libc/calls/struct/iovec.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/dll.h"
#include "libc/intrin/maps.h"
#include "libc/intrin/strace.h"
#include "libc/limits.h"
#include "libc/macros.h"
#include "libc/nt/accounting.h"
#include "libc/nt/enum/processaccess.h"
#include "libc/nt/enum/status.h"
#include "libc/nt/errors.h"
#include "libc/nt/memory.h"
#include "libc/nt/process.h"
#include "libc/nt/runtime.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/runtime/runtime.h"
#include "libc/runtime/syslib.internal.h"
#include "libc/stdckdint.h"
#include "libc/calls/struct/siginfo.h"
#include "libc/sysv/consts/w.h"
#include "libc/sysv/consts/waitid.h"
#include "libc/sysv/consts/iov.h"
#include "libc/sysv/errfuns.h"
#include "libc/thread/posixthread.internal.h"

// xnu: our own memory, through the mach calls that check both sides
// the way the kernel's copy does. another process's would need
// task_for_pid, which only an entitled binary gets
//
// windows: ReadProcessMemory() and WriteProcessMemory(), on this
// process or another one opened by its pid

static struct {
  int (*read)(uint32_t, uint64_t, uint64_t, uint64_t, uint64_t *);
  int (*write)(uint32_t, uint64_t, uintptr_t, uint32_t);
  uint32_t *task;
} g_mach;

static bool LoadMach(void) {
  if (g_mach.task)
    return true;
  void *h;
  if (!__syslib || !(h = __syslib->__dlopen("/usr/lib/libSystem.B.dylib", 2)))
    return false;
  g_mach.read = __syslib->__dlsym(h, "mach_vm_read_overwrite");
  g_mach.write = __syslib->__dlsym(h, "mach_vm_write");
  if (!g_mach.read || !g_mach.write)
    return false;
  g_mach.task = __syslib->__dlsym(h, "mach_task_self_");
  return !!g_mach.task;
}

static bool OurThread(int tid) {
  if (tid == getpid())
    return true;
  bool found = false;
  _pthread_lock();
  for (struct Dll *e = dll_first(_pthread_list); e && !found;
       e = dll_next(_pthread_list, e))
    found = _pthread_tid(POSIXTHREAD_CONTAINER(e)) == tid;
  _pthread_unlock();
  return found;
}

__msabi extern typeof(ReadProcessMemory) *const __imp_ReadProcessMemory;

static bool CopyOnce(int64_t h, bool write, char *l, char *r, size_t n) {
  uint64_t got;
  if (IsWindows()) {
    if (write)
      return WriteProcessMemory(h, r, l, n, &got) && got == n;
    return __imp_ReadProcessMemory(h, r, l, n, &got) && got == n;
  }
  if (write)
    return !g_mach.write(*g_mach.task, (uintptr_t)r, (uintptr_t)l, n);
  return !g_mach.read(*g_mach.task, (uintptr_t)r, n, (uintptr_t)l, &got);
}

// bytes copied before a fault, a page at a time once a fault is hit
static size_t Copy(int64_t h, bool write, char *l, char *r, size_t n) {
  if (CopyOnce(h, write, l, r, n))
    return n;
  size_t pg = getpagesize(), done = 0;
  while (done < n) {
    size_t k = MIN(n - done, pg - ((uintptr_t)(r + done) & (pg - 1)));
    k = MIN(k, pg - ((uintptr_t)(l + done) & (pg - 1)));
    if (!CopyOnce(h, write, l + done, r + done, k))
      break;
    done += k;
  }
  return done;
}

// the process `pid` for the copy on windows, or 0 with errno set
static int64_t OpenNt(int pid, bool write) {
  if (OurThread(pid))
    return GetCurrentProcess();
  uint32_t access = kNtProcessQueryLimitedInformation |
                    (write ? kNtProcessVmWrite | kNtProcessVmOperation
                           : kNtProcessVmRead);
  int64_t h = OpenProcess(access, false, pid);
  if (!h) {
    if (GetLastError() == kNtErrorAccessDenied)
      eperm();
    else
      esrch();
    return 0;
  }
  // a zombie has no memory left
  uint32_t code;
  if (GetExitCodeProcess(h, &code) && code != kNtStillActive) {
    CloseHandle(h);
    esrch();
    return 0;
  }
  return h;
}

static ssize_t ProcessVm(bool write, int pid, const struct iovec *local,
                            unsigned long liovcnt, const struct iovec *remote,
                            unsigned long riovcnt, unsigned long flags) {
  if (flags)
    return einval();
  if (liovcnt > IOV_MAX || riovcnt > IOV_MAX)
    return einval();
  if ((liovcnt && !local) || (riovcnt && !remote))
    return efault();
  size_t sum = 0;
  for (unsigned long i = 0; i < liovcnt; ++i)
    if (ckd_add(&sum, sum, local[i].iov_len) || sum > SSIZE_MAX)
      return einval();
  sum = 0;
  for (unsigned long i = 0; i < riovcnt; ++i)
    if (ckd_add(&sum, sum, remote[i].iov_len) || sum > SSIZE_MAX)
      return einval();
  if (pid <= 0)
    return esrch();
  int64_t h = 0;
  if (IsWindows()) {
    if (!(h = OpenNt(pid, write)))
      return -1;
    // our own pages may be reserved and not yet committed, which the
    // copy would take for a fault
    if (h == GetCurrentProcess()) {
      for (unsigned long i = 0; i < liovcnt; ++i)
        if (local[i].iov_len)
          __nt_commit_range(local[i].iov_base, local[i].iov_len);
      for (unsigned long i = 0; i < riovcnt; ++i)
        if (remote[i].iov_len)
          __nt_commit_range(remote[i].iov_base, remote[i].iov_len);
    }
  } else if (!OurThread(pid)) {
    if (kill(pid, 0) == -1 && errno == ESRCH)
      return -1;
    // a zombie child has no memory left
    siginfo_t si = {0};
    int e = errno;
    if (!waitid(P_PID, pid, &si, WEXITED | WNOHANG | WNOWAIT) &&
        si.si_pid == pid)
      return esrch();
    errno = e;
    return eperm();
  }
  if (!IsWindows() && !LoadMach())
    return enosys();
  size_t li = 0, lo = 0, ri = 0, ro = 0, done = 0;
  while (li < liovcnt && ri < riovcnt) {
    if (lo == local[li].iov_len) {
      ++li, lo = 0;
      continue;
    }
    if (ro == remote[ri].iov_len) {
      ++ri, ro = 0;
      continue;
    }
    size_t n = MIN(local[li].iov_len - lo, remote[ri].iov_len - ro);
    size_t k = Copy(h, write, (char *)local[li].iov_base + lo,
                    (char *)remote[ri].iov_base + ro, n);
    done += k;
    if (k < n)
      break;
    lo += n;
    ro += n;
  }
  if (IsWindows() && h != GetCurrentProcess())
    CloseHandle(h);
  if (li < liovcnt && ri < riovcnt && !done)
    return efault();
  return done;
}

/**
 * Reads memory of another process.
 *
 * @return bytes transferred on success, or -1 w/ errno
 * @raise EPERM on xnu for anything but this process
 * @raise ENOSYS if not Linux, XNU or Windows
 */
ssize_t process_vm_readv(int pid, const struct iovec *local,
                         unsigned long liovcnt, const struct iovec *remote,
                         unsigned long riovcnt, unsigned long flags) {
  ssize_t rc;
  if (IsLinux()) {
    rc = sys_process_vm_readv(pid, local, liovcnt, remote, riovcnt, flags);
  } else if (IsXnuSilicon() || IsWindows()) {
    rc = ProcessVm(false, pid, local, liovcnt, remote, riovcnt, flags);
  } else {
    rc = enosys();
  }
  STRACE("process_vm_readv(%d, %p, %lu, %p, %lu, %#lx) → %ld% m", pid, local,
         liovcnt, remote, riovcnt, flags, rc);
  return rc;
}

/**
 * Writes memory of another process.
 *
 * @return bytes transferred on success, or -1 w/ errno
 * @raise EPERM on xnu for anything but this process
 * @raise ENOSYS if not Linux, XNU or Windows
 */
ssize_t process_vm_writev(int pid, const struct iovec *local,
                          unsigned long liovcnt, const struct iovec *remote,
                          unsigned long riovcnt, unsigned long flags) {
  ssize_t rc;
  if (IsLinux()) {
    rc = sys_process_vm_writev(pid, local, liovcnt, remote, riovcnt, flags);
  } else if (IsXnuSilicon() || IsWindows()) {
    rc = ProcessVm(true, pid, local, liovcnt, remote, riovcnt, flags);
  } else {
    rc = enosys();
  }
  STRACE("process_vm_writev(%d, %p, %lu, %p, %lu, %#lx) → %ld% m", pid, local,
         liovcnt, remote, riovcnt, flags, rc);
  return rc;
}
