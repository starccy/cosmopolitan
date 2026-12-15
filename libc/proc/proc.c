/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2023 Justine Alexandra Roberts Tunney                              │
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
#include "libc/proc/proc.h"

// clock_gettime() reaches a child's cpu clock through a weak reference,
// which this links in
__static_yoink("__clock_gettime_pid");
#include "libc/calls/calls.h"
#include "libc/calls/sig.internal.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/struct/sigset.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/cosmo.h"
#include "libc/dce.h"
#include "libc/fmt/wintime.internal.h"
#include "libc/intrin/dll.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/maps.h"
#include "libc/intrin/pgrp.h"
#include "libc/intrin/strace.h"
#include "libc/nt/accounting.h"
#include "libc/nt/enum/accessmask.h"
#include "libc/nt/createfile.h"
#include "libc/nt/dll.h"
#include "libc/nt/enum/fileflagandattributes.h"
#include "libc/nt/enum/filesharemode.h"
#include "libc/nt/files.h"
#include "libc/nt/enum/creationdisposition.h"
#include "libc/nt/enum/processcreationflags.h"
#include "libc/nt/enum/status.h"
#include "libc/nt/enum/wait.h"
#include "libc/nt/events.h"
#include "libc/nt/memory.h"
#include "libc/nt/process.h"
#include "libc/fmt/itoa.h"
#include "libc/intrin/weaken.h"
#include "libc/mem/mem.h"
#include "libc/nt/runtime.h"
#include "libc/runtime/runtime.h"
#include "libc/nt/struct/filetime.h"
#include "libc/nt/struct/iocounters.h"
#include "libc/nt/struct/processmemorycounters.h"
#include "libc/nt/synchronization.h"
#include "libc/nt/thread.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/map.h"
#include "libc/sysv/consts/prot.h"
#include "libc/sysv/consts/sa.h"
#include "libc/sysv/consts/sicode.h"
#include "libc/sysv/consts/sig.h"
#include "libc/sysv/pib.h"
#include "libc/thread/thread.h"
#include "libc/thread/tls.h"
#if SupportsWindows()

/**
 * @fileoverview Windows Subprocess Management.
 */

#define STACK_SIZE 65536

__msabi extern typeof(WaitForMultipleObjects)
    *const __imp_WaitForMultipleObjects;

struct Procs __proc;

// tcsetpgrp() reaches the console watcher through a weak reference, so
// it's pulled in here, where the process table it needs lives
__static_yoink("__jobctl_foreground");
alignas(64) static pthread_mutex_t __proc_lock_obj = PTHREAD_MUTEX_INITIALIZER;

textwindows static void __proc_stats(int64_t h, struct rusage *ru) {
  bzero(ru, sizeof(*ru));
  struct NtProcessMemoryCountersEx memcount = {sizeof(memcount)};
  GetProcessMemoryInfo(h, &memcount, sizeof(memcount));
  ru->ru_maxrss = memcount.PeakWorkingSetSize / 1024;
  ru->ru_majflt = memcount.PageFaultCount;
  struct NtFileTime createtime, exittime;
  struct NtFileTime kerneltime, usertime;
  GetProcessTimes(h, &createtime, &exittime, &kerneltime, &usertime);
  ru->ru_utime = WindowsDurationToTimeVal(ReadFileTime(usertime));
  ru->ru_stime = WindowsDurationToTimeVal(ReadFileTime(kerneltime));
  struct NtIoCounters iocount;
  GetProcessIoCounters(h, &iocount);
  ru->ru_inblock = iocount.ReadOperationCount;
  ru->ru_oublock = iocount.WriteOperationCount;
}

textwindows static int __proc_checkstop(struct Proc *pr) {
  int sic = 0;
  if (pr->status == PROC_ALIVE) {
    if (!WaitForSingleObject(pr->hStopEvent, 0)) {
      atomic_ulong *pSigs;
      if ((pSigs = __sig_map_process(pr->pid, kNtOpenExisting))) {
        sigset_t sigs = atomic_load(pSigs);
        int stopsig;
        if (sigs & (1ull << (SIGSTOP - 1))) {
          stopsig = SIGSTOP;
        } else if (sigs & (1ull << (SIGTSTP - 1))) {
          stopsig = SIGTSTP;
        } else if (sigs & (1ull << (SIGTTIN - 1))) {
          stopsig = SIGTTIN;
        } else if (sigs & (1ull << (SIGTTOU - 1))) {
          stopsig = SIGTTOU;
        } else {
          stopsig = 0;
        }
        UnmapViewOfFile(pSigs);
        if (stopsig) {
          pr->stopped = true;
          pr->status = PROC_STOPPED;
          pr->dwExitCode = stopsig << 8 | 0x7f;
          dll_make_first(&__proc.stopped, &pr->stopelem);
          SetEvent(__proc.hasstopped);
          if (!pr->stopwaiters && !__proc.stopwaiters &&
              !(__get_pib()->sighandflags[SIGCHLD - 1] & SA_NOCLDSTOP))
            sic = CLD_STOPPED;
        }
      }
    }
  }
  return sic;
}

// whether the process behind this handle is a native win32 program
// rather than a cosmo one, decided by the first bytes of its image file:
// every ape starts with "MZqFpD". false on any failure, so the caller
// falls back to the usual decode.
//
// K32GetProcessImageFileNameW, not QueryFullProcessImageNameW: by the
// time __proc_harvest() runs the child is dead, and the Query call fails
// on a terminated process with ERROR_GEN_FAILURE. the K32 call answers
// from the kernel process object and keeps working after death, but
// names the image by its nt device path (\Device\HarddiskVolume3\...),
// which CreateFile only accepts behind the \\?\GLOBALROOT prefix.
textwindows static bool __proc_is_native_child(int64_t hProcess) {
  typedef uint32_t (__msabi *GetImageF)(int64_t, char16_t *, uint32_t);
  static GetImageF get_image;
  static bool sought;
  if (!sought) {
    // not in our import tables, hence the runtime lookup
    get_image = (GetImageF)GetProcAddress(GetModuleHandle("kernel32.dll"),
                                          "K32GetProcessImageFileNameW");
    sought = true;
  }
  if (!get_image)
    return false;
  char16_t path[14 + 1024] = u"\\\\?\\GLOBALROOT";
  uint32_t len = get_image(hProcess, path + 14, 1024);
  if (!len || len >= 1024)
    return false;
  int64_t h = CreateFile(
      path, kNtGenericRead,
      kNtFileShareRead | kNtFileShareWrite | kNtFileShareDelete, 0,
      kNtOpenExisting, kNtFileAttributeNormal, 0);
  if (h == -1)
    return false;
  char buf[8] = {0};
  uint32_t got = 0;
  bool32 ok = ReadFile(h, buf, 8, &got, 0);
  CloseHandle(h);
  if (!ok || got < 8)
    return false;
  return buf[0] == 'M' && buf[1] == 'Z' && memcmp(buf, "MZqFpD", 6) != 0;
}

// a native child's exit code, re-encoded as a wait status. our own
// children exit with a whole wait status in the exit code (exit(N) is
// really N<<8, a signal death is the raw signal number) but a native
// win32 program exits with a literal code, which read verbatim turns
// every nonzero exit into a death by that signal. the ntstatus crash
// codes map to the signal a unix kernel would have delivered (the same
// table wait4-nt.c uses); anything else is an ordinary exit.
textwindows static uint32_t __proc_native_wstatus(uint32_t code) {
  switch (code) {
    case kNtStatusControlCExit:
      return SIGINT;
    case kNtStatusStackOverflow:
    case kNtStatusAccessViolation:
    case kNtStatusGuardPageViolation:
      return SIGSEGV;
    case kNtStatusInPageError:
      return SIGBUS;
    case kNtStatusIllegalInstruction:
    case kNtStatusPrivilegedInstruction:
      return SIGILL;
    case kNtStatusBreakpoint:
      return SIGTRAP;
    case kNtStatusIntegerOverflow:
    case kNtStatusFloatDivideByZero:
    case kNtStatusFloatOverflow:
    case kNtStatusFloatUnderflow:
    case kNtStatusFloatInexactResult:
    case kNtStatusFloatDenormalOperand:
    case kNtStatusFloatInvalidOperation:
    case kNtStatusFloatStackCheck:
    case kNtStatusIntegerDivideBYZero:
      return SIGFPE;
    case kNtStatusDllNotFound:
    case kNtStatusDllInitFailed:
    case kNtStatusOrdinalNotFound:
    case kNtStatusEntrypointNotFound:
      return SIGSYS;
    case kNtStatusAssertionFailure:
      return SIGABRT;
    default:
      return (code & 0xFF) << 8;
  }
}

// the wait status the exit code of a child process stands for
textwindows uint32_t __proc_exit_wstatus(int64_t hProcess, uint32_t code) {
  return __proc_is_native_child(hProcess) ? __proc_native_wstatus(code) : code;
}

// performs accounting on exited process
// Drops the ownership fork() took of the child's signal file on its
// behalf. After execve() the new program owns the file itself if it is
// one of ours, and a native one never will.
textwindows static void __proc_unguard(struct Proc *pr, bool exited) {
  if (pr->hSigGuard && (exited || __proc_is_native_child(pr->hProcess))) {
    CloseHandle(pr->hSigGuard);
    pr->hSigGuard = 0;
  }
}

// Owns the signal file of a program posix_spawn() has just started,
// until it does so itself. A native program never owns one, and has to
// keep getting default actions.
textwindows void __proc_guard_spawned(struct Proc *pr, int64_t hProcess,
                                      int pid) {
  if (!pr->hSigGuard && !__proc_is_native_child(hProcess))
    pr->hSigGuard = __sig_guard_process(pid, false);
}

// the group entry of a child; a vfork()'d one has its pid at execve()
textwindows static struct PgrpEntry *__proc_pgrp(struct Proc *pr) {
  if (pr->isvfork)
    return 0;
  if (pr->pid != pr->pgrppid) {
    __pgrp_unpublish(pr->hPgrp, pr->pgrp);
    pr->pgrp = 0;
    pr->pgrppid = pr->pid;
    pr->hPgrp = __pgrp_publish(pr->pid, pr->pgid, __get_pib()->sid,
                               __get_pib()->ctty, &pr->pgrp);
  }
  return pr->pgrp;
}

textwindows static void __proc_unpgrp(struct Proc *pr) {
  __pgrp_unpublish(pr->hPgrp, pr->pgrp);
  pr->hPgrp = 0;
  pr->pgrp = 0;
  pr->pgrppid = 0;
}

// Gives a child the handle of the process it has become. The old one
// is signaled, and a wait4() that read it under the lock may not be
// waiting on it yet, so it stays open until the next change or the end
// of the child: a closed handle's number goes to the next object made.
textwindows static void __proc_rehandle(struct Proc *pr, intptr_t handle) {
  if (pr->hRetired)
    CloseHandle(pr->hRetired);
  pr->hRetired = pr->hProcess;
  pr->hProcess = handle;
}

// multiple threads can wait on a process
// it's important that only one calls this
textwindows int __proc_harvest(struct Proc *pr, bool iswait4) {
  int sic = 0;
  uint32_t dwExitCode;
  struct rusage ru;
  if (pr->isvfork) {
    if (pr->hProcess2) {
      // vfork() process called execve() and wants to replace its event
      // handle with the process handle it obtained from CreateProcess()
      __proc_rehandle(pr, pr->hProcess2);
      pr->hProcess2 = 0;
      pr->isvfork = false;
      return 0;
    } else {
      // vfork() process called _Exit() or was terminated by some signal
      dwExitCode = pr->dwExitCode;
    }
  } else {
    GetExitCodeProcess(pr->hProcess, &dwExitCode);
    // 259 (kNtStillActive) is microsoft's documented ambiguity: a program
    // can really exit with it as an ordinary exit code. taking it at face
    // value leaves the process waited on forever, so only trust it while
    // the process object is still unsignaled.
    if (dwExitCode == kNtStillActive &&
        WaitForSingleObject(pr->hProcess, 0) != kNtWaitTimeout)
      dwExitCode = __proc_native_wstatus(dwExitCode);
  }
  if (dwExitCode == kNtStillActive)
    return __proc_checkstop(pr);
  __proc_stats(pr->hProcess, &ru);
  if (!pr->isvfork)
    rusage_add(&pr->ru, &ru);
  if ((dwExitCode & 0xFF000000u) == 0x23000000u) {
    // handle child execve()
    __proc_rehandle(pr, dwExitCode & 0x00FFFFFF);
    __proc_unguard(pr, false);
  } else {
    // handle child _Exit()
    __proc_unguard(pr, true);
    atomic_fetch_add(&__proc.deaths, 1);
    if (dwExitCode == 0xc9af3d51u)
      dwExitCode = kNtStillActive;
    else if (!pr->isvfork && __proc_is_native_child(pr->hProcess))
      // an exit code kill() put there is a signal, not an exit status
      dwExitCode = pr->killsig && dwExitCode == pr->killsig
                       ? dwExitCode
                       : __proc_native_wstatus(dwExitCode);
    pr->dwExitCode = dwExitCode;
    if (pr->status == PROC_STOPPED) {
      dll_remove(&__proc.stopped, &pr->stopelem);
      if (dll_is_empty(__proc.stopped))
        ResetEvent(__proc.hasstopped);
    }
    if (__get_pib()->sighandrvas[SIGCHLD - 1] == (uintptr_t)SIG_IGN ||
        (__get_pib()->sighandflags[SIGCHLD - 1] & SA_NOCLDWAIT)) {
      // perform automatic zombie reaping
      STRACE("automatically reaping zombie");
      pr->status = PROC_UNDEAD;
      dll_remove(&__proc.list, &pr->elem);
      dll_make_first(&__proc.undead, &pr->elem);
      SetEvent(__proc.haszombies);
    } else {
      // transitions process to zombie state
      // wait4 is responsible for reaping it
      pr->status = PROC_ZOMBIE;
      dll_remove(&__proc.list, &pr->elem);
      dll_make_first(&__proc.zombies, &pr->elem);
      SetEvent(__proc.haszombies);
      // what RUSAGE_CHILDREN reports: the children waited for, which
      // an automatically reaped one never is
      if (!pr->isvfork)
        rusage_add(&__proc.ruchlds, &ru);
      if (WIFSIGNALED(dwExitCode)) {
        sic = CLD_KILLED;
      } else {
        sic = CLD_EXITED;
      }
      if (pr->exitsig != SIGCHLD) {
        if (pr->exitsig)
          __sig_generate(pr->exitsig, sic);
        sic = 0;
      }
    }
  }
  return sic;
}

textwindows dontinstrument static uint32_t __proc_worker(void *arg) {
  struct CosmoTib tls;
  char *sp = __builtin_frame_address(0);
  __bootstrap_tls(&tls, sp);
  STRACE("__proc_worker() started");
  __maps_lock();
  __maps_track(
      (char *)(((uintptr_t)sp + __pagesize - 1) & -__pagesize) - STACK_SIZE,
      STACK_SIZE, PROT_READ | PROT_WRITE,
      MAP_PRIVATE | MAP_ANONYMOUS | MAP_NOFORK);
  __maps_unlock();
  for (;;) {
    __proc_lock();

    // free undead processes
    struct Dll *e, *e2;
    for (e = dll_first(__proc.undead); e; e = e2) {
      struct Proc *pr = PROC_CONTAINER(e);
      e2 = dll_next(__proc.undead, e);
      // once a process has become live, this worker thread is the only
      // thing that can transition it from the undead to free state and
      // then close its handles, so long as wait4() isn't waiting on it
      if (!pr->waiters) {
        dll_remove(&__proc.undead, &pr->elem);
        dll_make_first(&__proc.free, &pr->elem);
        CloseHandle(pr->hProcess);
        CloseHandle(pr->hStopEvent);
        if (pr->hProcess2)
          CloseHandle(pr->hProcess2);
        if (pr->hRetired)
          CloseHandle(pr->hRetired);
        __proc_unguard(pr, true);
        __proc_unpgrp(pr);
      }
    }

    // assemble a group of processes to wait on. if more than 62
    // children exist, then we'll use a small timeout and select
    // processes with a shifting window via a double linked list
    uint32_t n = 0;
    int64_t handles[64];
    struct Dll *plucked = 0;
    struct Proc *objects[64];
    for (e = dll_first(__proc.list); e && n < 62; e = e2) {
      struct Proc *pr = PROC_CONTAINER(e);
      e2 = dll_next(__proc.list, e);
      // cycle process to end of list
      dll_remove(&__proc.list, e);
      dll_make_last(&plucked, e);
      // don't bother waiting if it's already awaited
      if (!pr->waiters) {
        handles[n] = pr->hProcess;
        objects[n] = pr;
        ++n;
      }
    }
    dll_make_last(&__proc.list, plucked);
    __proc_unlock();

    // wait for something to happen
    handles[n++] = __proc.hStopChurn;
    handles[n++] = __proc.hLifeChurn;
    uint32_t millis = n == 64 ? POLL_INTERVAL_MS : -1u;
    uint32_t i = __imp_WaitForMultipleObjects(n, handles, false, millis);
    if (i == -1u) {
      // TODO(jart): why can this flake with kNtErrorInvalidHandle? even
      //             if we defer vfork() CloseHandle above it'll happen!
      //             the good news is it seems ephemeral when it happens
      STRACE("proc worker wait failed %d", GetLastError());
      continue;
    }

    // not sure the correct thing to do here
    if (i & kNtWaitAbandoned) {
      i &= ~kNtWaitAbandoned;
      STRACE("proc %u handle %ld abandoned", i, handles[i]);
    }

    // check if we need to busy loop due to >64 processes
    if (i == kNtWaitTimeout)
      continue;

    // check if fork or vfork woke us by adding a new living process, or
    // wait4() woke us, because there is new undead processes to harvest
    if (handles[i] == __proc.hLifeChurn)
      continue;

    // lock process manager again
    int sic = 0;
    __proc_lock();

    if (handles[i] == __proc.hStopChurn) {
      // churn can also happen if a child process stopped itself because
      // this check is expensive, we only do it on process manager churn
      for (e = dll_first(__proc.list); e; e = dll_next(__proc.list, e))
        sic |= __proc_checkstop(PROC_CONTAINER(e));
    } else {
      // otherwise it must mean a process died
      switch (objects[i]->status) {
        case PROC_ALIVE:
        case PROC_STOPPED:
          sic = __proc_harvest(objects[i], false);
          break;
        case PROC_ZOMBIE:
        case PROC_UNDEAD:
          // these could happen if wait4() started waiting on a process,
          // after we did and then won the race to transition the state.
          // we can ignore this since it's no longer in the __proc.list.
          break;
        default:
          __builtin_unreachable();
      }
    }

    // unlock process manager
    __proc_unlock();

    // generate process-wide signal if no one's waiting
    if (sic)
      __sig_generate(SIGCHLD, sic);
  }
  return 0;
}

// the children stay the children of the program execve() starts, as
// on linux. their process handles ride along in the handle list the new
// process inherits, and $_COSMO_KIDS tells it what each one is. the
// handles are filled into `hands` after the first `fixed` slots, two
// per child; returns how many children, or -1 if there's no room
textwindows int __proc_export_handles(long *hands, size_t fixed, size_t room,
                                      struct ProcExport *kids, int max) {
  int n = 0;
  struct Dll *e;
  struct Dll *lists[2] = {__proc.list, __proc.zombies};
  for (int l = 0; l < 2; ++l)
    for (e = dll_first(lists[l]); e; e = dll_next(lists[l], e)) {
      struct Proc *pr = PROC_CONTAINER(e);
      if (pr->isvfork || pr->status == PROC_UNDEAD)
        continue;
      if (n == max || fixed + 2 * n + 2 > room)
        return -1;
      kids[n].pid = pr->pid;
      kids[n].pgid = pr->pgid;
      kids[n].exitsig = pr->exitsig;
      hands[fixed + 2 * n] = pr->hProcess;
      hands[fixed + 2 * n + 1] = pr->hSigGuard;
      ++n;
    }
  return n;
}

// "_COSMO_KIDS=pid:handle:pgid:exitsig:guard;..." for the new process
textwindows char *__proc_export_var(const long *hands, size_t fixed,
                                    const struct ProcExport *kids, int n) {
  char *var, *p;
  if (!_weaken(malloc) || !(var = _weaken(malloc)(12 + n * (5 * 21 + 5) + 1)))
    return 0;
  p = stpcpy(var, "_COSMO_KIDS=");
  for (int i = 0; i < n; ++i) {
    p = FormatInt64(p, kids[i].pid);
    *p++ = ':';
    p = FormatInt64(p, hands[fixed + 2 * i]);
    *p++ = ':';
    p = FormatInt64(p, kids[i].pgid);
    *p++ = ':';
    p = FormatInt64(p, kids[i].exitsig);
    *p++ = ':';
    p = FormatInt64(p, hands[fixed + 2 * i + 1]);
    *p++ = ';';
  }
  *p = 0;
  return var;
}

// takes the children the program that execve()'d us had, once: a
// fork() child of ours inherits `done` and leaves them to us. the
// variable is read from the win32 block, since startup strips the
// _COSMO_ ones out of environ
textwindows static void __proc_import(void) {
  static bool done;
  char16_t *buf, *s;
  uint32_t n;
  if (done)
    return;
  done = true;
  if (!(n = GetEnvironmentVariable(u"_COSMO_KIDS", 0, 0)))
    return;
  if (!(buf = HeapAlloc(GetProcessHeap(), 0, n * sizeof(char16_t))))
    return;
  if (GetEnvironmentVariable(u"_COSMO_KIDS", buf, n) >= n) {
    HeapFree(GetProcessHeap(), 0, buf);
    return;
  }
  s = buf;
  while (*s) {
    int64_t v[5] = {0};
    int i = 0;
    for (;;) {
      bool neg = *s == '-';
      if (neg)
        ++s;
      while ('0' <= *s && *s <= '9')
        v[i] = v[i] * 10 + (*s++ - '0');
      if (neg)
        v[i] = -v[i];
      if (*s == ':' && i < 4) {
        ++s;
        ++i;
      } else {
        break;
      }
    }
    if (*s != ';')
      break;
    ++s;
    if (i != 4 || !v[0] || !v[1])
      continue;
    struct Proc *pr;
    if (!(pr = __proc_new()))
      break;
    pr->pid = v[0];
    pr->hProcess = v[1];
    pr->pgid = v[2];
    pr->exitsig = v[3];
    pr->hSigGuard = v[4];
    __proc_add(pr);
  }
  HeapFree(GetProcessHeap(), 0, buf);
}

/**
 * Lazy initializes process tracker data structures and worker.
 */
textwindows static void __proc_setup(void) {
  __proc.hStopChurn = CreateEvent(&kNtIsInheritable, 0, 0, 0);  // auto reset
  __proc.hLifeChurn = CreateEvent(0, 0, 0, 0);                  // auto reset
  __proc.haszombies = CreateEvent(0, 1, 0, 0);                  // manual reset
  __proc.hasstopped = CreateEvent(0, 1, 0, 0);                  // manual reset
  __proc_import();
  __proc.thread = CreateThread(0, STACK_SIZE, __proc_worker, 0,
                               kNtStackSizeParamIsAReservation, 0);
}

/**
 * Locks process tracker.
 */
textwindows void __proc_lock(void) {
  cosmo_once(&__proc.once, __proc_setup);
  pthread_mutex_lock(&__proc_lock_obj);
}

/**
 * Unlocks process tracker.
 */
textwindows void __proc_unlock(void) {
  pthread_mutex_unlock(&__proc_lock_obj);
}

/**
 * Returns handle of proc worker thread.
 */
textwindows intptr_t __proc_worker_handle(void) {
  cosmo_once(&__proc.once, __proc_setup);
  return __proc.thread;
}

/**
 * Resets process tracker from forked child.
 */
textwindows void __proc_wipe_and_reset(void) {
  // TODO(jart): Should we preserve this state in forked children?
  pthread_mutex_wipe_np(&__proc_lock_obj);
  bzero(&__proc, sizeof(__proc));
}

/**
 * Allocates object for new process.
 *
 * The returned memory is not tracked by any list. It must be filled in
 * with system process information and then added back to the system by
 * calling __proc_add(). If process creation fails, then it needs to be
 * added back to the __proc.free list by caller.
 */
textwindows struct Proc *__proc_new(void) {
  struct Dll *e;
  struct Proc *proc = 0;
  if ((e = dll_first(__proc.free))) {
    proc = PROC_CONTAINER(e);
    dll_remove(&__proc.free, &proc->elem);
  }
  if (!proc && !(proc = HeapAlloc(GetProcessHeap(), 0, sizeof(struct Proc))))
    return 0;
  bzero(proc, sizeof(*proc));
  dll_init(&proc->elem);
  dll_init(&proc->stopelem);
  proc->exitsig = SIGCHLD;
  proc->tid = gettid();
  return proc;
}

/**
 * Adds process to active list.
 *
 * The handle and pid must be filled in before calling this.
 */
textwindows void __proc_add(struct Proc *proc) {
  if (!proc->pgid)
    proc->pgid = __pgrp_self();
  __proc_pgrp(proc);
  dll_make_first(&__proc.list, &proc->elem);
  SetEvent(__proc.hLifeChurn);
}

// the signal a clone() child's exit sends, 0 for none
textwindows void __proc_set_exitsig(int pid, int sig) {
  struct Dll *e;
  BLOCK_SIGNALS;
  __proc_lock();
  for (e = dll_first(__proc.list); e; e = dll_next(__proc.list, e)) {
    struct Proc *pr = PROC_CONTAINER(e);
    if (pid == pr->pid) {
      pr->exitsig = sig;
      break;
    }
  }
  __proc_unlock();
  ALLOW_SIGNALS;
}

// returns owned handle of direct child process
// this is intended for the __proc_handle() implementation
// Notes that kill() terminated a child with `sig` as its exit code.
textwindows void __proc_killed(int pid, int sig) {
  struct Dll *e;
  BLOCK_SIGNALS;
  __proc_lock();
  for (e = dll_first(__proc.list); e; e = dll_next(__proc.list, e)) {
    struct Proc *pr = PROC_CONTAINER(e);
    if (pid == pr->pid) {
      pr->killsig = sig;
      break;
    }
  }
  __proc_unlock();
  ALLOW_SIGNALS;
}

// marks a stopped child as running again and leaves the continue for
// waitpid(WCONTINUED). a stop nobody has collected yet is dropped, as
// linux does. no event is set for it: the stop events are shared with
// the child, and one left set would spin every waiter. SIGCHLD is what
// tells the parent, as it is what shells wait for
textwindows void __proc_resumed(struct Proc *pr) {
  pr->stopped = false;
  pr->continued = true;
  if (pr->status == PROC_STOPPED) {
    dll_remove(&__proc.stopped, &pr->stopelem);
    if (dll_is_empty(__proc.stopped))
      ResetEvent(__proc.hasstopped);
    ResetEvent(pr->hStopEvent);
    pr->status = PROC_ALIVE;
  }
}

// a native child takes no signals, so kill() suspends or resumes it and
// records here what a cosmo child's own stop would have shown the
// tracker. `sig` is the stop signal, or 0 to continue. returns whether
// the state changed, which is when kill() should suspend or resume, so
// repeated stops don't pile up suspend counts
textwindows bool __proc_native_stop(int pid, int sig) {
  int sic = 0;
  bool changed = false;
  struct Dll *e;
  BLOCK_SIGNALS;
  __proc_lock();
  for (e = dll_first(__proc.list); e; e = dll_next(__proc.list, e)) {
    struct Proc *pr = PROC_CONTAINER(e);
    if (pid != pr->pid)
      continue;
    if (sig && !pr->stopped && pr->status == PROC_ALIVE) {
      changed = pr->stopped = true;
      pr->continued = false;
      pr->status = PROC_STOPPED;
      pr->dwExitCode = sig << 8 | 0x7f;
      dll_make_first(&__proc.stopped, &pr->stopelem);
      SetEvent(__proc.hasstopped);
      SetEvent(pr->hStopEvent);
      if (!pr->stopwaiters && !__proc.stopwaiters &&
          !(__get_pib()->sighandflags[SIGCHLD - 1] & SA_NOCLDSTOP))
        sic = CLD_STOPPED;
    } else if (!sig && pr->stopped) {
      changed = true;
      __proc_resumed(pr);
      if (!(__get_pib()->sighandflags[SIGCHLD - 1] & SA_NOCLDSTOP))
        sic = CLD_CONTINUED;
    }
    break;
  }
  __proc_unlock();
  if (sic)
    __sig_generate(SIGCHLD, sic);
  ALLOW_SIGNALS;
  return changed;
}

// the process group of a direct child, as setpgid() told us
textwindows int __proc_setpgid(int pid, int pgid) {
  struct Dll *e;
  int rc = -1;
  BLOCK_SIGNALS;
  __proc_lock();
  for (e = dll_first(__proc.list); e; e = dll_next(__proc.list, e)) {
    struct Proc *pr = PROC_CONTAINER(e);
    if (pid == pr->pid) {
      struct PgrpEntry *pe;
      pr->pgid = pgid ? pgid : pid;
      if ((pe = __proc_pgrp(pr)))
        atomic_store_explicit(&pe->pgid, pr->pgid, memory_order_release);
      rc = 0;
      break;
    }
  }
  __proc_unlock();
  ALLOW_SIGNALS;
  return rc;
}

// -1 when `pid` isn't a direct child
textwindows int __proc_getpgid(int pid) {
  struct Dll *e;
  int rc = -1;
  BLOCK_SIGNALS;
  __proc_lock();
  for (e = dll_first(__proc.list); e; e = dll_next(__proc.list, e)) {
    struct Proc *pr = PROC_CONTAINER(e);
    if (pid == pr->pid) {
      struct PgrpEntry *pe;
      if ((pe = __proc_pgrp(pr)))
        pr->pgid = atomic_load_explicit(&pe->pgid, memory_order_acquire);
      rc = pr->pgid;
      break;
    }
  }
  __proc_unlock();
  ALLOW_SIGNALS;
  return rc;
}

// the living direct children in process group `pgid`, at most `cap`
// what group a child is in now: one that called setpgid() on itself
// publishes it, and our own copy is only what we last set
textwindows static int __proc_pgid(const struct Proc *pr) {
  if (pr->pgrp) {
    int published = atomic_load_explicit(&pr->pgrp->pgid, memory_order_acquire);
    if (published)
      return published;
  }
  return pr->pgid;
}

textwindows int __proc_group_pids(int pgid, int *pids, int cap) {
  struct Dll *e;
  int n = 0;
  BLOCK_SIGNALS;
  __proc_lock();
  for (e = dll_first(__proc.list); e && n < cap; e = dll_next(__proc.list, e)) {
    struct Proc *pr = PROC_CONTAINER(e);
    if (__proc_pgid(pr) == pgid || pr->pid == pgid)
      pids[n++] = pr->pid;
  }
  __proc_unlock();
  ALLOW_SIGNALS;
  return n;
}

// a child that exited but hasn't been reaped yet is still a pid, and
// still a member of its process group, the way linux keeps both until
// wait4() collects it. `group` looks the pid up as a process group id
textwindows bool __proc_zombie(int pid, bool group) {
  struct Dll *e;
  bool found = false;
  BLOCK_SIGNALS;
  __proc_lock();
  for (e = dll_first(__proc.zombies); e && !found;
       e = dll_next(__proc.zombies, e)) {
    struct Proc *pr = PROC_CONTAINER(e);
    found = group ? __proc_pgid(pr) == pid || pr->pid == pid : pr->pid == pid;
  }
  __proc_unlock();
  ALLOW_SIGNALS;
  return found;
}

/**
 * Whether `pid` is a child this process reaped whose handles the worker
 * thread hasn't closed yet, which keeps win32's process object around:
 * a pid that's gone on linux.
 */
textwindows bool __proc_reaped(int pid) {
  struct Dll *e;
  bool found = false;
  BLOCK_SIGNALS;
  __proc_lock();
  for (e = dll_first(__proc.undead); e && !found;
       e = dll_next(__proc.undead, e))
    found = PROC_CONTAINER(e)->pid == pid;
  __proc_unlock();
  ALLOW_SIGNALS;
  return found;
}

// kill() sent SIGCONT to a cosmo child through its signal file
// a child kill() suspended natively, which is what a stop signal does
// to a child whose signal file isn't up yet; a continue that reaches the
// file has to resume it all the same
textwindows void __proc_set_suspended(int pid, bool on) {
  struct Dll *e;
  BLOCK_SIGNALS;
  __proc_lock();
  for (e = dll_first(__proc.list); e; e = dll_next(__proc.list, e)) {
    struct Proc *pr = PROC_CONTAINER(e);
    if (pid == pr->pid) {
      pr->suspended = on;
      break;
    }
  }
  __proc_unlock();
  ALLOW_SIGNALS;
}

textwindows bool __proc_take_suspended(int pid) {
  bool was = false;
  struct Dll *e;
  BLOCK_SIGNALS;
  __proc_lock();
  for (e = dll_first(__proc.list); e; e = dll_next(__proc.list, e)) {
    struct Proc *pr = PROC_CONTAINER(e);
    if (pid == pr->pid) {
      was = pr->suspended;
      pr->suspended = false;
      break;
    }
  }
  __proc_unlock();
  ALLOW_SIGNALS;
  return was;
}

textwindows void __proc_continued(int pid) {
  bool changed = false;
  struct Dll *e;
  BLOCK_SIGNALS;
  __proc_lock();
  for (e = dll_first(__proc.list); e; e = dll_next(__proc.list, e)) {
    struct Proc *pr = PROC_CONTAINER(e);
    if (pid == pr->pid) {
      if ((changed = pr->stopped))
        __proc_resumed(pr);
      break;
    }
  }
  __proc_unlock();
  if (changed && !(__get_pib()->sighandflags[SIGCHLD - 1] & SA_NOCLDSTOP))
    __sig_generate(SIGCHLD, CLD_CONTINUED);
  ALLOW_SIGNALS;
}

textwindows int64_t __proc_search(int pid) {
  struct Dll *e;
  int64_t handle = 0;
  BLOCK_SIGNALS;
  __proc_lock();
  // TODO(jart): we should increment a reference count when returning
  for (e = dll_first(__proc.list); e; e = dll_next(__proc.list, e)) {
    struct Proc *pr = PROC_CONTAINER(e);
    if (pid == pr->pid) {
      // a vfork()ed child that already called execve() has its real
      // process handle in hProcess2 until the worker harvests the swap;
      // hProcess is still the vfork event then, which kill() can't use
      if (pr->isvfork) {
        handle = pr->hProcess2 ? pr->hProcess2 : pr->hProcess;
        break;
      }
      // a fork()ed child that already called execve() has exited with
      // the real process handle in its exit code (see execve-nt.c); the
      // worker swaps it in when it harvests, but a kill() in between
      // must not land on the dead shell, so do the swap here
      uint32_t code;
      if (GetExitCodeProcess(pr->hProcess, &code) &&
          (code & 0xFF000000u) == 0x23000000u) {
        __proc_rehandle(pr, code & 0x00FFFFFF);
        __proc_unguard(pr, false);
      }
      handle = pr->hProcess;
      break;
    }
  }
  // a child that exited but wasn't reaped is still a pid, with the
  // handle kept until the reap
  if (!handle)
    for (e = dll_first(__proc.zombies); e; e = dll_next(__proc.zombies, e)) {
      struct Proc *pr = PROC_CONTAINER(e);
      if (pid == pr->pid) {
        handle = pr->hProcess;
        break;
      }
    }
  __proc_unlock();
  ALLOW_SIGNALS;
  return handle;
}

#endif /* __x86_64__ */
