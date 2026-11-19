#include "libc/calls/calls.h"
#include "libc/calls/struct/rlimit.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/dce.h"
#include "libc/intrin/describeflags.h"
#include "libc/intrin/strace.h"
#include "libc/macros.h"
#include "libc/nt/enum/joblimitflags.h"
#include "libc/nt/enum/jobobjectinfoclass.h"
#include "libc/nt/enum/processaccess.h"
#include "libc/nt/errors.h"
#include "libc/nt/process.h"
#include "libc/nt/runtime.h"
#include "libc/nt/struct/joblimits.h"
#include "libc/runtime/runtime.h"
#include "libc/sysv/errfuns.h"

// win32 caps the memory of another process with a job object, whose
// limits outlive the handle that put the process in it. the address
// space is the only resource with an equivalent, and a job that's been
// assigned can neither be read back nor loosened, so a process keeps
// the tightest limit it was ever given
textwindows static int sys_prlimit_nt(int pid, int resource,
                                      const struct rlimit *newlim,
                                      struct rlimit *oldlim) {
  if (resource != RLIMIT_AS || !newlim || oldlim)
    return enosys();
  int64_t hProcess, hJob;
  if (!(hProcess = OpenProcess(kNtProcessSetQuota | kNtProcessTerminate, false,
                               pid)))
    return GetLastError() == kNtErrorAccessDenied ? eperm() : esrch();
  struct NtJobObjectExtendedLimitInformation lim = {
      .BasicLimitInformation.LimitFlags = kNtJobObjectLimitProcessMemory,
      // win32 takes no limit below a page, so that's what an address
      // space smaller than one gets
      .ProcessMemoryLimit = MAX(newlim->rlim_cur, __pagesize),
  };
  if (newlim->rlim_cur == RLIM_INFINITY)
    lim.BasicLimitInformation.LimitFlags = 0;
  int rc = -1;
  if ((hJob = CreateJobObject(0, 0))) {
    if (SetInformationJobObject(hJob, kNtJobObjectExtendedLimitInformation,
                                &lim, sizeof(lim)) &&
        AssignProcessToJobObject(hJob, hProcess))
      rc = 0;
    else
      __winerr();
    CloseHandle(hJob);
  } else {
    __winerr();
  }
  CloseHandle(hProcess);
  return rc;
}

/**
 * Gets and sets resource limits of a process.
 *
 * For the calling process this is getrlimit() and setrlimit(), on every
 * host. Another process can be reached on Linux, and on Windows only to
 * cap its address space, which a job object does.
 *
 * @param pid is the process, or 0 for the calling one
 * @param newlim is installed after oldlim is read, if not null
 * @param oldlim receives the previous limit, if not null
 * @return 0 on success, or -1 w/ errno
 * @raise ENOSYS if another process can't be reached this way
 * @raise ESRCH if another process is gone, on windows
 * @raise EPERM if another process isn't ours to limit, on windows
 */
int prlimit(int pid, int resource, const struct rlimit *newlim,
            struct rlimit *oldlim) {
  int rc;
  if (!pid || pid == getpid() || pid == gettid()) {
    rc = 0;
    if (oldlim)
      rc = getrlimit(resource, oldlim);
    if (!rc && newlim)
      rc = setrlimit(resource, newlim);
  } else if (IsLinux()) {
    rc = sys_prlimit(pid, resource, newlim, oldlim);
  } else if (IsWindows()) {
    rc = sys_prlimit_nt(pid, resource, newlim, oldlim);
  } else {
    rc = enosys();
  }
  STRACE("prlimit(%d, %s, %p, %p) → %d% m", pid, DescribeRlimitName(resource),
         newlim, oldlim, rc);
  return rc;
}
