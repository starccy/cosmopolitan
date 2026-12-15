/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2020 Justine Alexandra Roberts Tunney                              │
│                                                                              │
│ Permission to use, copy, modify, and/or distribute this software for         │
│ any purpose with or without fee is hereby granted, provided that the         │
│ above copyright notice and this permission notice appear in all copies.      │
│                                                                              │
│ THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL                │
│ WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED                │
│ WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE             │
│ AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL         │
│ DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR        │
│ PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER               │
│ TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR             │
│ PERFORMANCE OF THIS SOFTWARE.                                                │
╚─────────────────────────────────────────────────────────────────────────────*/
#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/pledge.h"
#include "libc/calls/pledge.internal.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/syscall-nt.internal.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/intrin/describeflags.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/likely.h"
#include "libc/intrin/promises.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/weaken.h"
#include "libc/log/libfatal.internal.h"
#include "libc/runtime/runtime.h"
#include "libc/runtime/zipos.internal.h"
#include "libc/sysv/consts/at.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/errfuns.h"
#include "libc/limits.h"
#include "libc/errno.h"
#include "libc/calls/exesuffix.internal.h"
#include "libc/limits.h"
#include "libc/str/str.h"
#include "libc/proc/posix_spawn.internal.h"
#include "libc/sysv/consts/pr.h"
#include "libc/sysv/consts/map.h"
#include "libc/sysv/consts/prot.h"

static size_t EnvCount(char *const envp[]) {
  size_t n = 0;
  while (envp[n])
    ++n;
  return n;
}

/**
 * Replaces current process with program.
 *
 * Your `prog` may be an actually portable executable or a platform
 * native binary (e.g. ELF, Mach-O, PE). On UNIX systems, your execve
 * implementation will try to find where the `ape` interpreter program
 * is installed on your system. The preferred location is `/usr/bin/ape`
 * except on Apple Silicon where it's `/usr/local/bin/ape`. The $TMPDIR
 * and $HOME locations that the APE shell script extracts the versioned
 * ape binaries to will also be checked as a fallback path. Finally, if
 * `prog` isn't an executable in any recognizable format, cosmo assumes
 * it's a bourne shell script and launches it under /bin/sh.
 *
 * The signal mask and pending signals are inherited by the new process.
 * Note the NetBSD kernel has a bug where pending signals are cleared.
 *
 * File descriptors that haven't been marked `O_CLOEXEC` through various
 * devices such as open() and fcntl() will be inherited by the executed
 * subprocess. The current file position of the duplicated descriptors
 * is shared across processes. On Windows, `prog` needs to be built by
 * cosmocc in order to properly inherit file descriptors. If a program
 * compiled by MSVC or Cygwin is launched instead, then only the stdio
 * file descriptors can be passed along.
 *
 * You may launch non-cosmo console programs on Windows using this
 * function. However that program will only be able to use your first
 * three standard i/o file descriptors. This is generally safe with
 * console handles and pipes. However if you use open() and dup() to try
 * to redirect the input or output of your normal win32 program to
 * files, then this is generally unsafe and can result in corruption.
 * Cosmo opens file handles in overlapped mode, so your program needs to
 * be written in such a way that it passes an OVERLAPPED structure to
 * WriteFile() and ReadFile(). Otherwise weird things can happen. When
 * used correctly, OVERLAPPED requires a file position pointer. Cosmo
 * manages its own file positions using shared memory mapping so that
 * different processes can collectively write to the same file. But your
 * WIN32 program would have to maintain its own pointer which might
 * disagree. One way to make this safe is to open the file in append
 * mode, in which case Windows doesn't care about the pointer. Another
 * example of a time this can be safe, is if the child is only doing
 * pread()-like operations for specific file content. In addition to
 * non-cosmo win32 programs, cosmo uses the STARTUP_INFO stderr for
 * kprintf() unless a $KPRINT_LOG filename is passed. Generally that's
 * safest if you use kprintf(), `--strace`, or `--ftrace` while
 * expecting to open() non-append files to the first three fds.
 *
 * On Windows, `argv` and `envp` can't contain binary strings. They need
 * to be valid UTF-8 in order to round-trip the WIN32 API. This function
 * will raise EILSEQ if they can't be encoded properly to ensure safety.
 *
 * On Windows, cosmo execve uses parent spoofing to implement the UNIX
 * behavior of replacing the current process. Since POSIX.1 also needs
 * us to maintain the same PID number too, the _COSMO_PID environemnt
 * variable is passed to the child process which specifies a spoofed
 * PID. Whatever is in that variable will be reported by getpid() and
 * other cosmo processes will be able to send signals to the process
 * using that pid, via kill(). These synthetic PIDs which are only
 * created by execve could potentially overlap with OS assignments if
 * Windows recycles them. Cosmo avoids that by tracking handles of
 * subprocesses. Each process has its own process manager thread, to
 * associate pids with win32 handles, and execve will tell the parent
 * process its new handle when it changes. However it's not perfect.
 * There's still situations where processes created by execve() can
 * cause surprising things to happen. For an alternative, consider
 * posix_spawn() which is fastest and awesomest across all OSes.
 *
 * On Windows, support is currently not implemented for inheriting
 * setitimer() and alarm() into an executed process.
 *
 * On Windows, support is currently not implemented for inheriting
 * getrusage() statistics into an executed process.
 *
 * The executed process will share the same terminal and current
 * directory.
 *
 * @param program will not be PATH searched, see commandv()
 * @param argv[0] is the name of the program to run
 * @param argv[1,n-2] optionally specify program arguments
 * @param argv[n-1] is NULL
 * @param envp[0,n-2] specifies "foo=bar" environment variables
 * @param envp[n-1] is NULL
 * @return doesn't return, or -1 w/ errno
 * @raise EILSEQ if `prog`, `argv` or `envp` had bad utf-8 sequences
 * @raise EFAULT if `prog`, `argv`, or `envp` pointed to bad memory
 * @raise ETXTBSY if another process has `prog` open in write mode
 * @raise ENOEXEC if file is executable but not a valid format
 * @raise ENOMEM if remaining stack memory is insufficient
 * @raise EACCES if execute permission was denied
 * @raise ENOTSUP if zipos file and built with MODE=tiny or vforked
 * @asyncsignalsafe
 * @vforksafe
 */
int execve(const char *prog, char *const argv[], char *const envp[]) {
  int rc;
  struct ZiposUri uri;
  STRACE("execve(%#s, %s, %s)", prog, DescribeStringList(argv),
         DescribeStringList(envp));
  rc = 0;
  // the kernel takes a null argv or envp as an empty list
  static char *const empty[] = {0};
  if (!argv)
    argv = empty;
  if (!envp)
    envp = empty;
  // the kernel's /proc/self/exe is the ape loader, and the other systems
  // have no such file
  if (prog && prog[0] == '/' && prog[1] == 'p' && __is_own_exe_link(prog))
    prog = GetProgramExecutableName();
  if (IsLinux() && __execpromises && _weaken(sys_pledge_linux))
    rc = _weaken(sys_pledge_linux)(__execpromises, __pledge_mode);
  if (!rc) {
    // a program in the zip store runs from a host copy, see __host_execmap()
    // posix_spawn() has already done this for a child it vforked
    char mapped[PATH_MAX];
    if (!__vforked && _weaken(__host_execmap) && prog && prog[0] == '/' &&
        _weaken(__host_execmap)(prog, mapped, sizeof(mapped)))
      prog = mapped;
    // linux keeps true and false in /bin, xnu in /usr/bin alone
    if (IsXnu() && prog && !strncmp(prog, "/bin/", 5) &&
        (!strcmp(prog + 5, "true") || !strcmp(prog + 5, "false")) &&
        sys_faccessat(AT_FDCWD, prog, 0, 0) == -1) {
      strcpy(mapped, "/usr");
      strcat(mapped, prog);
      prog = mapped;
    }
    if (_weaken(__zipos_parseuri) &&
        (_weaken(__zipos_parseuri)(prog, &uri) != -1)) {
      if (IsTiny() || __vforked) {
        rc = enotsup();
      } else {
        rc = _weaken(__zipos_open)(&uri, O_RDONLY | O_CLOEXEC);
        if (rc != -1) {
          const int zipFD = rc;
          strace_enabled(-1);
          rc = fexecve(zipFD, argv, envp);
          close(zipFD);
          strace_enabled(+1);
        }
      }
    } else if (!IsWindows()) {
      // the environment with $_NNP and $_COSMO_CWD added, which
      // __strip_cosmo_env() takes out again in the child
      char **env2 = 0;
      size_t env2size = 0;
      bool nnp = IsXnu() && _weaken(prctl) &&
                 _weaken(prctl)(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) > 0;
      bool vcwd = _weaken(__zipos_exportcwd) && _weaken(__zipos_incwd) &&
                  *_weaken(__zipos_incwd);
      if (nnp || vcwd) {
        size_t n = EnvCount(envp);
        size_t ptrs = (n + 3) * sizeof(char *);
        env2size = ptrs + (vcwd ? ZIPOS_CWDVAR_MAX : 0);
        env2 = mmap(0, env2size, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (env2 != MAP_FAILED) {
          for (size_t i = 0; i < n; ++i)
            env2[i] = envp[i];
          if (nnp)
            env2[n++] = "_NNP=1";
          char *cwdvar = (char *)env2 + ptrs;
          if (vcwd && _weaken(__zipos_exportcwd)(cwdvar, ZIPOS_CWDVAR_MAX))
            env2[n++] = cwdvar;
          env2[n] = 0;
          envp = env2;
        } else {
          env2 = 0;
        }
      }
      rc = sys_execve(prog, argv, envp);
      if (env2) {
        int e = errno;
        munmap(env2, env2size);
        errno = e;
      }
    } else {
      rc = sys_execve_nt(prog, argv, envp);
      if (rc == -1 && errno == ENOENT) {
        char buf[PATH_MAX];
        if (__exe_suffix_nt(AT_FDCWD, prog, buf, kExeDirUnknown))
          rc = sys_execve_nt(buf, argv, envp);
      }
    }
  }
  STRACE("execve(%#s) failed %d% m", prog, rc);
  return rc;
}
