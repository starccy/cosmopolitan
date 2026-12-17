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
#include "libc/assert.h"
#include "libc/calls/flocks.h"
#include "libc/calls/internal.h"
#include "libc/calls/sig.internal.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/syscall-nt.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/pgrp.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/directmap.h"
#include "libc/intrin/dll.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/maps.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/rlimit.h"
#include "libc/intrin/weaken.h"
#include "libc/limits.h"
#include "libc/macros.h"
#include "libc/mem/alloca.h"
#include "libc/nt/enum/creationdisposition.h"
#include "libc/nt/enum/filemapflags.h"
#include "libc/nt/enum/memflags.h"
#include "libc/nt/enum/pageflags.h"
#include "libc/nt/enum/processcreationflags.h"
#include "libc/nt/enum/startf.h"
#include "libc/nt/errors.h"
#include "libc/nt/events.h"
#include "libc/nt/files.h"
#include "libc/nt/memory.h"
#include "libc/nt/process.h"
#include "libc/nt/runtime.h"
#include "libc/nt/struct/processinformation.h"
#include "libc/nt/struct/psapiworkingsetexinformation.h"
#include "libc/nt/struct/startupinfo.h"
#include "libc/nt/struct/groupaffinity.h"
#include "libc/nt/thread.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/nt/winsock.h"
#include "libc/proc/ntspawn.h"
#include "libc/proc/proc.h"
#include "libc/runtime/internal.h"
#include "libc/runtime/runtime.h"
#include "libc/runtime/symbols.internal.h"
#include "libc/sysv/consts/map.h"
#include "libc/sysv/consts/prot.h"
#include "libc/sysv/consts/sig.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/thread/tls.h"
#if SupportsWindows()

extern long __klog_handle;
extern bool __winmain_isfork;
extern intptr_t __winmain_jmpbuf[5];
extern struct CosmoTib *__winmain_tib;

__msabi extern typeof(MapViewOfFileEx) *const __imp_MapViewOfFileEx;

__msabi extern typeof(TerminateProcess) *const __imp_TerminateProcess;
__msabi extern typeof(TlsAlloc) *const __imp_TlsAlloc;
__msabi extern typeof(VirtualProtectEx) *const __imp_VirtualProtectEx;

// Pages of a VirtualAlloc() allocation the parent never touched hold
// nothing: not valid, and the working set says they are nowhere, neither
// on a list in memory nor in the pagefile. The child has them committed
// and zero already, so they are not copied. Pages trimmed out of the
// working set and pages behind PAGE_NOACCESS are not valid either but
// have a location, and are copied. When the query fails everything is.
#define FORK_WS_BATCH 1024

static textwindows bool sys_fork_nt_untouched(uint64_t attr) {
  return !(attr & 1) && !((attr >> 22) & 3);
}

// the committed runs of a region; the rest, a reservation past a short
// file's end, holds nothing and takes no writes
static textwindows bool sys_fork_nt_copy_committed(int64_t proc, char *addr,
                                                   size_t size) {
  struct NtMemoryBasicInformation mbi;
  char *p = addr, *end = addr + size;
  while (p < end) {
    if (VirtualQuery(p, &mbi, sizeof(mbi)) != sizeof(mbi))
      return false;
    char *re = (char *)mbi.BaseAddress + mbi.RegionSize;
    if (re > end)
      re = end;
    if (mbi.State == kNtMemCommit && !WriteProcessMemory(proc, p, p, re - p, 0))
      return false;
    p = re;
  }
  return true;
}

static textwindows bool sys_fork_nt_copy_pages(
    int64_t proc, char *addr, size_t size,
    struct NtPsapiWorkingSetExInformation *ws) {
  char *p = addr, *end = addr + size;
  while (p < end) {
    size_t n = (end - p + __pagesize - 1) / __pagesize;
    if (n > FORK_WS_BATCH)
      n = FORK_WS_BATCH;
    size_t len = end - p;
    if (len > n * __pagesize)
      len = n * __pagesize;
    bool queried = false;
    if (ws) {
      for (size_t i = 0; i < n; ++i)
        ws[i].VirtualAddress = p + i * __pagesize;
      queried = !!K32QueryWorkingSetEx(GetCurrentProcess(), ws, n * sizeof(*ws));
    }
    if (!queried) {
      if (!WriteProcessMemory(proc, p, p, len, 0))
        return false;
    } else {
      size_t i = 0;
      while (i < n) {
        while (i < n && sys_fork_nt_untouched(ws[i].VirtualAttributes))
          ++i;
        size_t j = i;
        while (j < n && !sys_fork_nt_untouched(ws[j].VirtualAttributes))
          ++j;
        if (j > i) {
          char *a = p + i * __pagesize;
          size_t m = (j - i) * __pagesize;
          if (m > (size_t)(end - a))
            m = end - a;
          if (!WriteProcessMemory(proc, a, a, m, 0))
            return false;
        }
        i = j;
      }
    }
    p += len;
  }
  return true;
}

// A PROT_NONE mapping (MAP_NOCOMMIT) is address space the parent commits
// piecewise through mprotect(). It's reserved whole in the child, and each
// committed run is committed, copied, and given the parent's protection,
// so the cost follows committed bytes rather than reserved ones.
static textwindows bool sys_fork_nt_copy_reservation(
    int64_t proc, char *addr, size_t size,
    struct NtPsapiWorkingSetExInformation *ws) {
  if (!VirtualAllocEx(proc, addr, size, kNtMemReserve, kNtPageNoaccess))
    return false;
  struct NtMemoryBasicInformation mbi;
  char *p = addr, *end = addr + size;
  while (p < end) {
    if (VirtualQuery(p, &mbi, sizeof(mbi)) != sizeof(mbi))
      return false;
    char *re = (char *)mbi.BaseAddress + mbi.RegionSize;
    if (re > end)
      re = end;
    if (mbi.State == kNtMemCommit) {
      size_t n = re - p;
      uint32_t old, prot = mbi.Protect;
      bool readable = prot & (kNtPageReadonly | kNtPageReadwrite |
                              kNtPageExecuteRead | kNtPageExecuteReadwrite |
                              kNtPageWritecopy | kNtPageExecuteWritecopy);
      bool reprotect = !readable;
      if (!VirtualAllocEx(proc, p, n, kNtMemCommit, kNtPageReadwrite))
        return false;
      // a guard page holds nothing: the child's gets its protection and
      // isn't copied
      if (prot & kNtPageGuard) {
        if (!VirtualProtectEx(proc, p, n, prot, &old))
          return false;
        p = re;
        continue;
      }
      if (reprotect && !VirtualProtect(p, n, kNtPageReadwrite, &old))
        return false;
      bool ok = sys_fork_nt_copy_pages(proc, p, n, ws);
      if (reprotect)
        ok = !!VirtualProtect(p, n, old, &old) && ok;
      if (!ok)
        return false;
      if (prot != kNtPageReadwrite && !VirtualProtectEx(proc, p, n, prot, &old))
        return false;
    }
    p = re;
  }
  return true;
}

static textwindows void *sys_fork_nt_malloc(size_t size) {
  return HeapAlloc(GetProcessHeap(), 0, size);
}

static textwindows void sys_fork_nt_free(void *ptr) {
  HeapFree(GetProcessHeap(), 0, ptr);
}

textwindows wontreturn static void AbortFork(const char *func, void *addr) {
#if SYSDEBUG
  kprintf("fork() %!s(%lx) failed with win32 error %u\n", func, addr,
          GetLastError());
#endif
  __imp_TerminateProcess(-1, SIGURG);
  __builtin_unreachable();
}

textwindows static void ViewOrDie(int64_t h, uint32_t access, size_t pos,
                                  size_t size, void *base) {
TryAgain:
  if (!__imp_MapViewOfFileEx(h, access, pos >> 32, pos, size, base)) {
    if ((access & kNtFileMapExecute) &&
        GetLastError() == kNtErrorAccessDenied) {
      access &= ~kNtFileMapExecute;
      goto TryAgain;
    }
    AbortFork("ViewOrDie", base);
  }
}

textwindows static void sys_fork_nt_child(void) {

  // setup runtime
  __klog_handle = 0;
  __tls_index = __imp_TlsAlloc();
  __set_tls_win32(__winmain_tib);
  __tls_enabled = true;

  // forget posix advisory locks
  if (_weaken(__flocks_wipe))
    _weaken(__flocks_wipe)();

  // the console watcher thread stayed in the parent
  if (_weaken(__jobctl_wipe))
    _weaken(__jobctl_wipe)();

  // the cpu limit watcher stayed in the parent too
  if (_weaken(__rlimit_fork))
    _weaken(__rlimit_fork)();

  // resurrect shared memory mappings
  struct Map *next;
  for (struct Map *map = __maps_first(); map; map = next) {
    next = __maps_next(map);

    // cleanup nofork mappings
    if (map->flags & MAP_NOFORK) {
      if ((map->flags & MAP_TYPE) != MAP_FILE) {
        tree_remove(&__maps.maps, &map->tree);
        __maps.pages -= (map->size + __pagesize - 1) / __pagesize;
        __maps.count -= 1;
        __maps_free(map);
      }
      continue;
    }

    // private maps already copied/protected to child by parent
    if ((map->flags & MAP_TYPE) != MAP_SHARED) {
      // it's not copy-on-write anymore
      map->iscow = false;
      // but it used VirtualAlloc() so munmap() must VirtualFree()
      if (map->hand > 0) {
        CloseHandle(map->hand);
        map->hand = MAPS_VIRTUAL;
      }
      continue;
    }

    // handle granularity aligned shared mapping
    size_t protsize = map->size;
    if (__maps_isalloc(map)) {

      // get true size of win32 allocation
      size_t allocsize = map->size;
      for (struct Map *map2 = next; map2; map2 = __maps_next(map2)) {
        if (!__maps_isalloc(map2) && map->addr + allocsize == map2->addr) {
          allocsize += map2->size;
        } else {
          break;
        }
      }

      // create allocation with most permissive access possible
      // if we don't create as rwx then we can't mprotect(rwx) later
      unsigned access;
      if (map->readonlyfile) {
        access = kNtFileMapRead | kNtFileMapExecute;
      } else {
        access = kNtFileMapWrite | kNtFileMapExecute;
      }

      // a view that stopped short of its mapping is made again from
      // the inherited file, as far as the file goes now; the pages past
      // it are a reservation, which takes no protection
      if (map->file) {
        int64_t fsize;
        size_t vsize = 0, viewsize = 0;
        if (GetFileSizeEx(map->file, &fsize) &&
            (uint64_t)fsize > (uint64_t)map->off) {
          viewsize = fsize - map->off;
          vsize = (viewsize + __pagesize - 1) & -__pagesize;
        }
        if (vsize > allocsize)
          vsize = allocsize;
        if (viewsize > vsize)
          viewsize = vsize;
        if (vsize < protsize)
          protsize = vsize;
        if (map->hand > 0)
          CloseHandle(map->hand);
        map->hand = MAPS_VIRTUAL;
        if (vsize) {
          uint32_t page =
              map->readonlyfile ? kNtPageExecuteRead : kNtPageExecuteReadwrite;
          int64_t sec = CreateFileMapping(map->file, 0, page, 0, 0, 0);
          if (!sec)
            sec = CreateFileMapping(
                map->file, 0,
                map->readonlyfile ? kNtPageReadonly : kNtPageReadwrite, 0, 0,
                0);
          if (!sec)
            AbortFork("CreateFileMapping", map->addr);
          if (!MapViewOfFileEx(sec, access, map->off >> 32, map->off,
                               viewsize, map->addr))
            if (!MapViewOfFileEx(sec, access & ~kNtFileMapExecute,
                                 map->off >> 32, map->off, viewsize,
                                 map->addr))
              AbortFork("MapViewOfFileEx", map->addr);
          map->hand = sec;
        }
        if (vsize < allocsize) {
          char *t = (char *)(((uintptr_t)map->addr + vsize + __gransize - 1) &
                             -__gransize);
          if (t < map->addr + allocsize)
            VirtualAlloc(t, map->addr + allocsize - t, kNtMemReserve,
                         kNtPageNoaccess);
        }
        if (!vsize)
          continue;
      } else {
        // resurrect copyless memory via inherited win32 handle
        ViewOrDie(map->hand, access, map->off, allocsize, map->addr);
      }
    }

    // restore memory protection status on pages
    unsigned old_protect;
    if (!__imp_VirtualProtectEx(GetCurrentProcess(), map->addr, protsize,
                                __prot2nt(map->prot, false), &old_protect))
      AbortFork("VirtualProtectEx", map->addr);
  }

  // function tracing is now safe
  ftrace_enabled(+1);

  // initialize winsock
  void WinSockFork(void);
  if (_weaken(WinSockFork))
    _weaken(WinSockFork)();

  // rewrap the stdin named pipe hack
  // since the handles closed on fork
  __get_pib()->fds.p[0].handle = GetStdHandle(kNtStdInputHandle);
  __get_pib()->fds.p[1].handle = GetStdHandle(kNtStdOutputHandle);
  __get_pib()->fds.p[2].handle = GetStdHandle(kNtStdErrorHandle);
}

textwindows static int sys_fork_nt_parent(int *child_pid_out,
                                          intptr_t hStopEvent) {

  // allocate process object
  struct Proc *proc;
  if (!(proc = __proc_new()))
    return -1;
  proc->hStopEvent = hStopEvent;

  // get path of this executable
  char16_t prog[PATH_MAX];
  unsigned got = GetModuleFileName(0, prog, ARRAYLEN(prog));
  if (!got || got >= ARRAYLEN(prog)) {
    dll_make_first(&__proc.free, &proc->elem);
    enomem();
    return -1;
  }

  // taint all cursors so they can't be cached
  for (int fd = 0; fd < __get_pib()->fds.n; ++fd)
    if (__get_pib()->fds.p[fd].kind == kFdFile)
      if (__get_pib()->fds.p[fd].cursor)
        __get_pib()->fds.p[fd].cursor->is_multiprocess = true;

  // spawn new process in suspended state
  struct NtProcessInformation procinfo;
  struct NtStartupInfo startinfo = {
      .cb = sizeof(struct NtStartupInfo),
      .dwFlags = kNtStartfUsestdhandles,
      .hStdInput = __get_pib()->fds.p[0].handle,
      .hStdOutput = __get_pib()->fds.p[1].handle,
      .hStdError = __get_pib()->fds.p[2].handle,
  };
  char16_t *cwd = sys_fork_nt_malloc(PATH_MAX * sizeof(char16_t));
  GetCurrentDirectory(PATH_MAX, cwd);
  if (!CreateProcess(prog, 0, 0, 0, true,
                     __get_pib()->dwCreationFlags | kNtCreateSuspended |
                         kNtInheritParentAffinity |
                         kNtCreateUnicodeEnvironment |
                         GetPriorityClass(GetCurrentProcess()),
                     0, cwd, &startinfo, &procinfo)) {
    sys_fork_nt_free(cwd);
    STRACE("fork() %s() failed w/ %m %d", "CreateProcess", GetLastError());
    dll_make_first(&__proc.free, &proc->elem);
    if (errno != ENOMEM)
      eagain();
    return -1;
  }
  sys_fork_nt_free(cwd);

  int child_pid = *child_pid_out = procinfo.dwProcessId;

  // linux's child runs on the cpus of the thread that forked
  struct NtGroupAffinity ga;
  uint64_t pmask, smask;
  if (GetThreadGroupAffinity(GetCurrentThread(), &ga) &&
      GetProcessAffinityMask(GetCurrentProcess(), &pmask, &smask) &&
      ga.Mask != pmask)
    SetProcessAffinityMask(procinfo.hProcess, ga.Mask);

  proc->hSigGuard = __sig_guard_process(child_pid, true);

  // let's go
  bool ok = true;
  struct NtPsapiWorkingSetExInformation *ws =
      sys_fork_nt_malloc(FORK_WS_BATCH * sizeof(*ws));

  // copy memory manager maps
  for (struct MapSlab *slab =
           atomic_load_explicit(&__maps.slabs, memory_order_acquire);
       slab->next;  // exclude __maps.slab1 which is static memory
       slab = slab->next) {
    ok = ok && !!VirtualAllocEx(procinfo.hProcess, slab, MAPS_SLAB_SIZE,
                                kNtMemReserve | kNtMemCommit, kNtPageReadwrite);
    ok = ok &&
         !!WriteProcessMemory(procinfo.hProcess, slab, slab, MAPS_SLAB_SIZE, 0);
  }

  // copy private memory maps
  int alloc_prot = -1;
  char *skip_until = 0;
  for (struct Map *map = __maps_first(); map; map = __maps_next(map)) {
    if (map->addr < skip_until)
      continue;  // fragment of a reservation copied whole
    if ((map->flags & MAP_TYPE) == MAP_SHARED)
      continue;  // shared memory doesn't need to be copied to subprocess
    if ((map->flags & MAP_NOFORK) && (map->flags & MAP_TYPE) != MAP_FILE)
      continue;  // ignore things like signal worker stack memory
    if ((map->flags & MAP_NOFORK) && map->prot == PROT_READ)
      continue;  // we don't need to copy executable .rodata
    // a private view of a file shorter than the mapping is committed up
    // to the file's end and reserved past it; protection changes and
    // the copy stop there, and the child gets the same reservation
    size_t protsize = (map->size + __pagesize - 1) & -__pagesize;
    if (map->file) {
      struct NtMemoryBasicInformation mbi;
      if (VirtualQuery(map->addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        if (mbi.State != kNtMemCommit)
          protsize = 0;
        else if (mbi.RegionSize < protsize)
          protsize = mbi.RegionSize;
      }
    }
    if (__maps_isalloc(map)) {
      size_t allocsize = map->size;
      int allocflags = map->flags;
      for (struct Map *m2 = __maps_next(map); m2; m2 = __maps_next(m2)) {
        if (!__maps_isalloc(m2) && map->addr + allocsize == m2->addr) {
          allocsize += m2->size;
          allocflags |= m2->flags;
        } else {
          break;
        }
      }
      if (allocflags & MAP_NOCOMMIT) {
        ok = ok && sys_fork_nt_copy_reservation(procinfo.hProcess, map->addr,
                                                allocsize, ws);
        skip_until = map->addr + allocsize;
        continue;
      }
      if ((map->flags & MAP_NOFORK) && (map->flags & MAP_TYPE) == MAP_FILE) {
        // portable executable segment
        if (map->prot & PROT_EXEC)
          // TODO(jart): write a __remorph_tls() function
          continue;
        if (!(map->prot & PROT_WRITE)) {
          uint32_t child_old_protect;
          ok = ok && !!VirtualProtectEx(procinfo.hProcess, map->addr, allocsize,
                                        kNtPageReadwrite, &child_old_protect);
          alloc_prot = PROT_READ | PROT_WRITE;
        } else {
          alloc_prot = map->prot;
        }
      } else {
        // private mapping
        uint32_t page_flags;
        if (!(alloc_prot & PROT_WRITE)) {
          page_flags = kNtPageReadwrite;
          alloc_prot = PROT_READ | PROT_WRITE;
        } else {
          page_flags = __prot2nt(alloc_prot, false);
        }
        if (protsize < map->size) {
          // the tail stays a reservation, see above
          ok = ok && !!VirtualAllocEx(procinfo.hProcess, map->addr, allocsize,
                                      kNtMemReserve, page_flags);
          if (protsize)
            ok = ok && !!VirtualAllocEx(procinfo.hProcess, map->addr, protsize,
                                        kNtMemCommit, page_flags);
          if (!protsize)
            continue;
        } else {
          ok = ok && !!VirtualAllocEx(procinfo.hProcess, map->addr, allocsize,
                                      kNtMemReserve | kNtMemCommit, page_flags);
        }
      }
    }
    // a hole in a file view is inaccessible in the parent and stays so
    if (map->flags & MAP_HOLE) {
      uint32_t child_old_protect;
      ok = ok && !!VirtualProtectEx(procinfo.hProcess, map->addr, map->size,
                                    kNtPageNoaccess, &child_old_protect);
      continue;
    }
    // write-only pages are made readable for the copy; a copy-on-write
    // file view's are PAGE_WRITECOPY, readable already, and won't take
    // PAGE_READWRITE
    uint32_t parent_old_protect = 0;
    bool reprotect = !(map->prot & PROT_READ) &&
                     __maps_head(map)->hand == MAPS_VIRTUAL;
    if (reprotect)
      ok = ok && !!VirtualProtect(map->addr, protsize, kNtPageReadwrite,
                                  &parent_old_protect);
    // the stack this call runs on is copied from the stack pointer up,
    // with a page of slack below it: the frames below are dead once
    // fork() returns, and the main stack is 8 MB of mostly untouched
    // pages that the child would otherwise get byte for byte
    char *copyaddr = map->addr;
    size_t copysize = (map->size + __pagesize - 1) & -__pagesize;
    char *sp = __builtin_frame_address(0);
    if (sp > map->addr && sp < map->addr + map->size) {
      char *from = (char *)(((uintptr_t)sp - 65536) & -__pagesize);
      if (from > map->addr) {
        copysize -= from - copyaddr;
        copyaddr = from;
      }
    }
    if (__maps_head(map)->hand == MAPS_VIRTUAL) {
      ok = ok && sys_fork_nt_copy_pages(procinfo.hProcess, copyaddr, copysize, ws);
    } else {
      // a copy-on-write file view: an untouched page is the file's
      ok = ok && sys_fork_nt_copy_committed(procinfo.hProcess, copyaddr,
                                            copysize);
    }
    if (map->prot != alloc_prot) {
      uint32_t child_old_protect;
      ok = ok &&
           !!VirtualProtectEx(procinfo.hProcess, map->addr, protsize,
                              __prot2nt(map->prot, false), &child_old_protect);
    }
    if (reprotect)
      ok = ok && !!VirtualProtect(map->addr, protsize, parent_old_protect,
                                  &parent_old_protect);
  }

  if (ws)
    sys_fork_nt_free(ws);

  // set process loose
  ok = ok && ResumeThread(procinfo.hThread) != -1u;
  ok &= !!CloseHandle(procinfo.hThread);

  // return pid of new process
  if (ok) {
    proc->hProcess = procinfo.hProcess;
    proc->pid = child_pid;
    __proc_add(proc);
    return child_pid;
  } else {
    if (errno != ENOMEM)
      eagain();  // posix fork() only specifies two errors
    TerminateProcess(procinfo.hProcess, SIGKILL);
    CloseHandle(procinfo.hProcess);
    if (proc->hSigGuard)
      CloseHandle(proc->hSigGuard);
    dll_make_first(&__proc.free, &proc->elem);
    return -1;
  }
}

textwindows int sys_fork_nt(void) {
  int rc;
  static int child_pid;
  static intptr_t hStopEvent;
  static uintptr_t stack[3];
  if (!(hStopEvent = CreateEvent(&kNtIsInheritable, 1, 0, 0)))  // manual reset
    return enomem();
  child_pid = 0;
  __winmain_isfork = true;
  __winmain_tib = __get_tls_win32();
  __get_stack_win32(stack);
  if (!__builtin_setjmp(__winmain_jmpbuf)) {
    rc = sys_fork_nt_parent(&child_pid, hStopEvent);
    if (rc == -1 && child_pid)
      DeleteFile(__sig_process_path(alloca(256), child_pid));
  } else {
    __get_stack_win32(__winmain_tib->tib_ntstack);
    __set_stack_win32(stack);
    sys_fork_nt_child();
    __get_pib()->pid = child_pid;
    __get_pib()->sigpending = __sig_own_process(child_pid);
    __pgrp_own();
    __get_pib()->hStopEvent = hStopEvent;
    __get_pib()->hStopChurn = __proc.hStopChurn;
    rc = 0;
  }
  __winmain_isfork = false;
  return rc;
}

#endif /* __x86_64__ */
