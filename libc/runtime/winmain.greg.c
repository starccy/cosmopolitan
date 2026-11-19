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
#include "libc/atomic.h"
#include "libc/calls/internal.h"
#include "libc/calls/sig.internal.h"
#include "libc/calls/struct/rlimit.h"
#include "libc/calls/syscall-nt.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/intrin/dll.h"
#include "libc/intrin/maps.h"
#include "libc/intrin/nomultics.h"
#include "libc/intrin/pgrp.h"
#include "libc/intrin/weaken.h"
#include "libc/limits.h"
#include "libc/macros.h"
#include "libc/nexgen32e/rdtsc.h"
#include "libc/nt/accounting.h"
#include "libc/nt/console.h"
#include "libc/nt/createfile.h"
#include "libc/nt/dll.h"
#include "libc/nt/enum/accessmask.h"
#include "libc/nt/enum/filesharemode.h"
#include "libc/nt/enum/consolemodeflags.h"
#include "libc/nt/enum/creationdisposition.h"
#include "libc/nt/enum/exceptionhandleractions.h"
#include "libc/nt/enum/filemapflags.h"
#include "libc/nt/enum/memflags.h"
#include "libc/nt/enum/pageflags.h"
#include "libc/nt/files.h"
#include "libc/nt/memory.h"
#include "libc/nt/nls.h"
#include "libc/nt/pedef.internal.h"
#include "libc/nt/process.h"
#include "libc/nt/runtime.h"
#include "libc/nt/synchronization.h"
#include "libc/nt/signals.h"
#include "libc/nt/struct/processbasicinformation.h"
#include "libc/nt/struct/systeminfo.h"
#include "libc/nt/systeminfo.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/runtime/internal.h"
#include "libc/runtime/runtime.h"
#include "libc/runtime/stack.h"
#include "libc/runtime/winargs.internal.h"
#include "ape/sections.internal.h"
#include "libc/sysv/consts/auxv.h"
#include "libc/serialize.h"
#include "libc/sock/internal.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/map.h"
#include "libc/sysv/consts/prot.h"
#include "libc/sysv/consts/sig.h"
#include "libc/intrin/fds.h"
#include "libc/sysv/pib.h"
#include "libc/thread/tls.h"
#if SupportsWindows()

__static_yoink("__rlimit_init");
__static_yoink("__strip_cosmo_env");

#define abi __msabi textwindows dontinstrument

#define kStackSlack 65536

// clang-format off
extern unsigned char ape_phdrs_end[] __attribute__((__weak__));
extern char _start[] __attribute__((__weak__));

__msabi extern typeof(AddVectoredExceptionHandler) *const __imp_AddVectoredExceptionHandler;
__msabi extern typeof(SetUnhandledExceptionFilter) *const __imp_SetUnhandledExceptionFilter;
__msabi extern typeof(AttachConsole) *const __imp_AttachConsole;
__msabi extern typeof(CreateFile) *const __imp_CreateFileW;
__msabi extern typeof(DuplicateHandle) *const __imp_DuplicateHandle;
__msabi extern typeof(FreeEnvironmentStrings) *const __imp_FreeEnvironmentStringsW;
__msabi extern typeof(GetCommandLine) *const __imp_GetCommandLineW;
__msabi extern typeof(GetConsoleMode) *const __imp_GetConsoleMode;
__msabi extern typeof(GetCurrentDirectory) *const __imp_GetCurrentDirectoryW;
__msabi extern typeof(GetCurrentDirectory) *const __imp_GetCurrentDirectoryW;
__msabi extern typeof(GetCurrentProcessId) *const __imp_GetCurrentProcessId;
__msabi extern typeof(GetEnvironmentStrings) *const __imp_GetEnvironmentStringsW;
__msabi extern typeof(GetEnvironmentVariable) *const __imp_GetEnvironmentVariableW;
__msabi extern typeof(SleepEx) *const __imp_SleepEx;
__msabi extern typeof(GetFileAttributes) *const __imp_GetFileAttributesW;
__msabi extern typeof(GetModuleHandleW) *const __imp_GetModuleHandleW;
__msabi extern typeof(GetProcAddress) *const __imp_GetProcAddress;
__msabi extern typeof(GetStdHandle) *const __imp_GetStdHandle;
__msabi extern typeof(GetSystemInfo) *const __imp_GetSystemInfo;
__msabi extern typeof(GetSystemInfo) *const __imp_GetSystemInfo;
__msabi extern typeof(GetTempPath) *const __imp_GetTempPathW;
__msabi extern typeof(GetUserName) *const __imp_GetUserNameW;
__msabi extern typeof(GetUserDefaultLocaleName) *const __imp_GetUserDefaultLocaleName;
__msabi extern typeof(SetConsoleCP) *const __imp_SetConsoleCP;
__msabi extern typeof(SetConsoleCtrlHandler) *const __imp_SetConsoleCtrlHandler;
__msabi extern typeof(SetConsoleMode) *const __imp_SetConsoleMode;
__msabi extern typeof(SetConsoleOutputCP) *const __imp_SetConsoleOutputCP;
__msabi extern typeof(SetEnvironmentVariable) *const __imp_SetEnvironmentVariableW;
__msabi extern typeof(SetStdHandle) *const __imp_SetStdHandle;
__msabi extern typeof(TerminateProcess) *const __imp_TerminateProcess;
__msabi extern typeof(VirtualAllocEx) *const __imp_VirtualAllocEx;
__msabi extern typeof(VirtualProtectEx) *const __imp_VirtualProtectEx;
__msabi extern typeof(WriteFile) *const __imp_WriteFile;
// clang-format on

void cosmo(int, char **, char **, long (*)[2]) wontreturn;
void __stack_call(int, char **, char **, long (*)[2],
                  void (*)(int, char **, char **, long (*)[2]),
                  void *) wontreturn;

bool __winmain_isfork;
intptr_t __winmain_jmpbuf[5];
uintptr_t __winmain_ntstack[3];
struct CosmoTib *__winmain_tib;
extern atomic_ulong __fake_process_signals;

__funline int IsAlpha(int c) {
  return ('A' <= c && c <= 'Z') || ('a' <= c && c <= 'z');
}

// same lookup as __getcosmosdrive(), which needs environ to exist
static abi char GetCosmosDrive(void) {
  char16_t b[3];
  if (__imp_GetEnvironmentVariableW(u"COSMOSDRIVE", b, 3) == 2 &&
      IsAlpha(b[0]) && b[1] == ':')
    return b[0];
  if (__imp_GetEnvironmentVariableW(u"SYSTEMDRIVE", b, 3) == 2 &&
      IsAlpha(b[0]) && b[1] == ':')
    return b[0];
  return 'C';
}

abi static char16_t *StrStr(const char16_t *haystack, const char16_t *needle) {
  size_t i;
  for (;;) {
    for (i = 0;; ++i) {
      if (!needle[i])
        return (/*unconst*/ char16_t *)haystack;
      if (!haystack[i])
        break;
      if (needle[i] != haystack[i])
        break;
    }
    if (!*haystack++)
      break;
  }
  return 0;
}

abi static void PrintError(const char *s, size_t n) {
#define PrintError(s) PrintError(s, sizeof(s) - 1)
  __imp_WriteFile(__imp_GetStdHandle(kNtStdErrorHandle), s, n, 0, 0);
}

// detect the unholiest of environments
abi static bool32 IsWslChimera(void) {
  char16_t path[PATH_MAX];
  return __imp_GetCurrentDirectoryW(PATH_MAX, path) &&  //
         path[0] == '\\' &&                             //
         path[1] == '\\' &&                             //
         path[2] == 'w' &&                              //
         path[3] == 's' &&                              //
         path[4] == 'l';
}

// a program built for the GUI subsystem starts without a console. one
// started from a shell joins the shell's console, so what it prints is
// seen there; one started from the desktop has no parent console and
// stays without. a standard handle that was handed to it, a redirection
// or a pipe, is kept. the subsystem is read from the image's own header,
// which may have been set after linking. returns whether a console was
// joined
abi static bool32 AttachParentConsole(void) {
  const char *base = (const char *)__imp_GetModuleHandleW(0);
  if (!base)
    return false;
  uint32_t pe = READ32LE(base + 0x3c);
  if (READ16LE(base + pe + 24 + 68) != kNtImageSubsystemWindowsGui)
    return false;
  bool32 missing = false;
  for (long i = 0; i < 3; ++i) {
    intptr_t h = __imp_GetStdHandle(kNtStdio[i]);
    if (!h || h == -1)
      missing = true;
  }
  if (!missing || !__imp_AttachConsole(kNtAttachParentProcess))
    return false;
  for (long i = 0; i < 3; ++i) {
    intptr_t h = __imp_GetStdHandle(kNtStdio[i]);
    if (h && h != -1)
      continue;
    h = __imp_CreateFileW(i ? u"CONOUT$" : u"CONIN$",
                          kNtGenericRead | kNtGenericWrite,
                          kNtFileShareRead | kNtFileShareWrite, 0,
                          kNtOpenExisting, 0, 0);
    if (h != -1)
      __imp_SetStdHandle(kNtStdio[i], h);
  }
  return true;
}

// this ensures close(1) won't accidentally close(2) for example
abi static void DeduplicateStdioHandles(void) {
  for (long i = 0; i < 3; ++i) {
    int64_t h1 = __imp_GetStdHandle(kNtStdio[i]);
    for (long j = i + 1; j < 3; ++j) {
      int64_t h2 = __imp_GetStdHandle(kNtStdio[j]);
      if (h1 == h2) {
        int64_t h3;
        __imp_DuplicateHandle(-1, h2, -1, &h3, 0, false,
                              kNtDuplicateSameAccess);
        __imp_SetStdHandle(kNtStdio[j], h3);
      }
    }
  }
}

abi static bool32 HasEnvironmentVariable(const char16_t *name) {
  char16_t buf[4];
  return __imp_GetEnvironmentVariableW(name, buf, ARRAYLEN(buf));
}

abi static void PrintHex(char *p, uint64_t x) {
  for (int i = 15; i >= 0; --i)
    p[15 - i] = "0123456789abcdef"[(x >> (i * 4)) & 15];
}

// an exception nothing handled, which no signal stands for: windows
// would end the process with the code for an exit status and not a
// word. the usual one is a C++ throw out of a host library that
// nothing caught, where the library's runtime on the other hosts says
// so and aborts
static unsigned (*__msabi g_unhandled_theirs)(struct NtExceptionPointers *);

/**
 * Says that an exception went unhandled and aborts, see
 * OnUnhandledException() and the base frame's handler in ntunwind.c.
 */
textwindows dontinstrument wontreturn void __nt_unhandled_report(
    uint32_t code, const void *addr) {
  // libunwind's and microsoft's C++ exceptions
  bool cxx = code == 0x20474343u || code == 0xE06D7363u;
  char msg[128];
  char *p = msg;
  const char *s = cxx ? "uncaught C++ exception from a host library, code "
                      : "unhandled windows exception, code ";
  while (*s)
    *p++ = *s++;
  PrintHex(p, code);
  p += 16;
  s = " at ";
  while (*s)
    *p++ = *s++;
  PrintHex(p, (uintptr_t)addr);
  p += 16;
  *p++ = '\n';
  __imp_WriteFile(__imp_GetStdHandle(kNtStdErrorHandle), msg, p - msg, 0, 0);
  TerminateThisProcess(SIGABRT);
}

abi static unsigned OnUnhandledException(struct NtExceptionPointers *ep) {
  // the filter a host library's runtime put in place of ours, which
  // may know what to do
  unsigned theirs;
  if (g_unhandled_theirs &&
      (theirs = g_unhandled_theirs(ep)) != kNtExceptionContinueSearch)
    return theirs;
  __nt_unhandled_report(ep->ExceptionRecord->ExceptionCode,
                        ep->ExceptionRecord->ExceptionAddress);
}

/**
 * Puts our filter for unhandled exceptions back on top. The C runtime
 * of a host library sets one of its own when the library loads, and
 * the last one set is the only one windows asks; theirs is kept and
 * asked first.
 */
textwindows dontinstrument void __nt_unhandled_arm(void) {
  void *prev = __imp_SetUnhandledExceptionFilter((void *)OnUnhandledException);
  if (prev && prev != (void *)OnUnhandledException)
    g_unhandled_theirs = prev;
}

// if the program links sigaction() then __sig_crash() replaces this
abi static unsigned OnEarlyWinCrash(struct NtExceptionPointers *ep) {
  int code, sig = __sig_crash_sig(ep->ExceptionRecord->ExceptionCode, &code);
  if (!sig)
    return kNtExceptionContinueSearch;
  // "early crash: code xxxxxxxx pc xxxxxxxxxxxxxxxx addr xxxxxxxxxxxxxxxx\n"
  char msg[80];
  char *p = msg;
  const char *s = "early crash: code ";
  while (*s)
    *p++ = *s++;
  PrintHex(p, ep->ExceptionRecord->ExceptionCode);
  p += 16;
  s = " pc ";
  while (*s)
    *p++ = *s++;
  PrintHex(p, (uintptr_t)ep->ExceptionRecord->ExceptionAddress);
  p += 16;
  s = " addr ";
  while (*s)
    *p++ = *s++;
  PrintHex(p, ep->ExceptionRecord->ExceptionInformation[1]);
  p += 16;
  *p++ = '\n';
  __imp_WriteFile(__imp_GetStdHandle(kNtStdErrorHandle), msg, p - msg, 0, 0);
  // the return addresses up the frame pointer chain
  uintptr_t *fp = (uintptr_t *)ep->ContextRecord->Rbp;
  for (int i = 0; i < 24 && fp; ++i) {
    char line[40];
    const char *t = "  from ";
    char *q = line;
    while (*t)
      *q++ = *t++;
    uintptr_t *next = (uintptr_t *)fp[0];
    if (next <= fp || (uintptr_t)next - (uintptr_t)fp > 0x100000)
      break;
    PrintHex(q, fp[1]);
    q += 16;
    *q++ = '\n';
    __imp_WriteFile(__imp_GetStdHandle(kNtStdErrorHandle), line, q - line, 0,
                    0);
    fp = next;
  }
  __imp_TerminateProcess(-1, sig);
  __builtin_unreachable();
}

// main function of windows init process
// i.e. first process spawned that isn't forked
abi wontreturn static void WinInit(const char16_t *cmdline) {
  __oldstack = (intptr_t)__builtin_frame_address(0);

  bool32 joined = AttachParentConsole();
  __imp_SetConsoleOutputCP(kNtCpUtf8);

  // make console into utf-8 ansi/xterm style tty
  if ((intptr_t)v_ntsubsystem == kNtImageSubsystemWindowsCui || joined) {
    __imp_SetConsoleCP(kNtCpUtf8);
    for (int i = 0; i <= 2; ++i) {
      uint32_t m;
      intptr_t h = __imp_GetStdHandle(kNtStdio[i]);
      if (__imp_GetConsoleMode(h, &m)) {
        if (!i) {
          m |= kNtEnableWindowInput | kNtEnableProcessedInput;
        } else {
          m &= ~kNtDisableNewlineAutoReturn;
          m |= kNtEnableProcessedOutput | kNtEnableVirtualTerminalProcessing;
        }
        __imp_SetConsoleMode(h, m);
      }
    }
  }

  // allocate memory for stack and argument block. the top, which holds
  // the argument block, is committed, the page under it is a guard page
  // the kernel moves down as the
  // stack grows (the teb set below says where the committed part ends);
  // the rest is reserved until then. the guard page at the bottom is
  // cosmo's own, under what the teb calls the stack
  char *stackaddr = (char *)GetStaticStackAddr(0);
  size_t stacksize = GetStaticStackSize();
  uint32_t stackprot = ((intptr_t)ape_stack_prot & PROT_EXEC)
                           ? kNtPageExecuteReadwrite
                           : kNtPageReadwrite;
  size_t commit = STACK_NT_COMMIT + ROUNDUP(sizeof(struct WinArgs), 65536);
  char *stacklim = stackaddr + stacksize - commit;
  __imp_VirtualAllocEx(GetCurrentProcess(), stackaddr, stacksize,
                       kNtMemReserve, stackprot);
  __imp_VirtualAllocEx(GetCurrentProcess(), stacklim - GetGuardSize(),
                       commit + GetGuardSize(), kNtMemCommit, stackprot);
  uint32_t oldattr;
  __imp_VirtualProtectEx(GetCurrentProcess(), stacklim - GetGuardSize(),
                         GetGuardSize(), stackprot | kNtPageGuard, &oldattr);
  __imp_VirtualAllocEx(GetCurrentProcess(), stackaddr, GetGuardSize(),
                       kNtMemCommit, kNtPageReadwrite);
  __imp_VirtualProtectEx(GetCurrentProcess(), stackaddr, GetGuardSize(),
                         kNtPageReadwrite | kNtPageGuard, &oldattr);
  if (_weaken(__maps_init))
    _weaken(__maps_init)();
  if (_weaken(__maps_stack)) {
    struct NtSystemInfo si;
    __imp_GetSystemInfo(&si);
    _weaken(__maps_stack)(stackaddr, si.dwPageSize, GetGuardSize(), stacksize,
                          (intptr_t)ape_stack_prot);
  }
  if (__imp_VirtualAllocEx(GetCurrentProcess(), stackaddr - kStackSlack,
                           kStackSlack, kNtMemReserve | kNtMemCommit,
                           kNtPageReadwrite) &&
      _weaken(__maps_track))
    _weaken(__maps_track)(stackaddr - kStackSlack, kStackSlack,
                          PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
  struct WinArgs *wa =
      (struct WinArgs *)(stackaddr + (stacksize - sizeof(struct WinArgs)));

  // a cosmo parent passed the environment its program gave, which is
  // what the program here sees; the variables below are made up only
  // for a process a native parent started
  bool exactenv = HasEnvironmentVariable(u"_COSMO_PPID");

  // define $TERM if it's not already present
  // programs like emacs will stop the world and nag if it's not set
  if (!exactenv && !HasEnvironmentVariable(u"TERM"))
    __imp_SetEnvironmentVariableW(u"TERM", u"xterm-256color");

  // define $USER as GetUserName() if not set
  // Windows doesn't define this environment variable by default
  uint32_t vsize = ARRAYLEN(wa->tmp16);
  if (!exactenv && !HasEnvironmentVariable(u"USER") &&
      __imp_GetUserNameW(&wa->tmp16, &vsize))
    __imp_SetEnvironmentVariableW(u"USER", wa->tmp16);

  // define $HOME as $HOMEDRIVE$HOMEPATH if not set
  // Windows doesn't define this environment variable by default
  uint32_t vlen;
  if (!exactenv && !HasEnvironmentVariable(u"HOME") &&
      (vlen = __imp_GetEnvironmentVariableW(u"HOMEDRIVE", wa->tmp16,
                                            ARRAYLEN(wa->tmp16))) <
          ARRAYLEN(wa->tmp16) &&
      (vlen += __imp_GetEnvironmentVariableW(u"HOMEPATH", wa->tmp16 + vlen,
                                             ARRAYLEN(wa->tmp16) - vlen)) <
          ARRAYLEN(wa->tmp16) &&
      vlen) {
    __imp_SetEnvironmentVariableW(u"HOME", wa->tmp16);
  }

  // define $TMPDIR as the temporary directory win32 names, if not set
  // /tmp is this too, but only we know that: a path under $TMPDIR is a
  // path a program that isn't a cosmo program can open as well
  if (!exactenv && !HasEnvironmentVariable(u"TMPDIR") &&
      (vlen = __imp_GetTempPathW(ARRAYLEN(wa->tmp16), wa->tmp16)) &&
      vlen < ARRAYLEN(wa->tmp16))
    __imp_SetEnvironmentVariableW(u"TMPDIR", wa->tmp16);

  // define $LANG from the user's locale if neither it nor $LC_ALL is
  // set: "zh-CN" becomes zh_CN.UTF-8, a script in the middle of the name
  // ("sr-Latn-RS") is dropped, a name with no region keeps the language
  if (!exactenv && !HasEnvironmentVariable(u"LANG") &&
      !HasEnvironmentVariable(u"LC_ALL") &&
      (vlen = __imp_GetUserDefaultLocaleName(wa->tmp16, 128)) > 1) {
    char16_t *s = wa->tmp16, *o = wa->tmp16 + 128;
    int i, last = -1;
    for (i = 0; s[i]; ++i)
      if (s[i] == '-')
        last = i;
    for (i = 0; s[i] && s[i] != '-'; ++i)
      *o++ = s[i];
    if (last >= 0 && (vlen - 2 - last == 2 || vlen - 2 - last == 3)) {
      *o++ = '_';
      for (i = last + 1; s[i]; ++i)
        *o++ = s[i];
    }
    for (const char16_t *u = u".UTF-8"; *u;)
      *o++ = *u++;
    *o = 0;
    __imp_SetEnvironmentVariableW(u"LANG", wa->tmp16 + 128);
  }

  // parse utf-16 command into utf-8 argv array in argument block
  int count = GetDosArgv(cmdline, wa->argblock, ARRAYLEN(wa->argblock),
                         wa->argv, ARRAYLEN(wa->argv));

  // unixify dos absolute paths, spelled the way __mkunixpath() does
  char drive = GetCosmosDrive();
  for (int i = 0; wa->argv[i]; ++i) {
    if (IsAlpha(wa->argv[i][0]) &&  //
        wa->argv[i][1] == ':' &&    //
        wa->argv[i][2] == '\\') {
      // turn c:/... into /c/...
      wa->argv[i][1] = wa->argv[i][0];
      wa->argv[i][0] = '/';
      // use forward slashes
      for (int j = 0; wa->argv[i][j]; ++j)
        if (wa->argv[i][j] == '\\')
          wa->argv[i][j] = '/';
      __strip_cosmos_drive(wa->argv[i], drive);
    }
  }

  // translate utf-16 win32 environment into utf-8 environment variables
  char16_t *env16 = __imp_GetEnvironmentStringsW();
  GetDosEnviron(env16, wa->envblock, ARRAYLEN(wa->envblock) - 8, wa->envp,
                ARRAYLEN(wa->envp) - 1, drive, !exactenv);
  __imp_FreeEnvironmentStringsW(env16);
  __envp = &wa->envp[0];

  // the auxiliary vector linux always gives. AT_EXECFN is the path the
  // cosmo parent's execve() was given, which it passes as
  // $_COSMO_EXECFN, or else the program's own
  static unsigned char rnd[16];
  uint64_t x = rdtsc() ^ (uintptr_t)wa;
  for (int i = 0; i < 16; i += 8) {
    x += 0x9e3779b97f4a7c15ull;
    uint64_t z = x;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    z ^= z >> 31;
    __builtin_memcpy(rnd + i, &z, 8);
  }
  intptr_t execfn = (intptr_t)wa->argv[0];
  for (char **e = wa->envp; *e; ++e) {
    static const char key[] = "_COSMO_EXECFN=";
    int k;
    for (k = 0; key[k] && (*e)[k] == key[k]; ++k) {
    }
    if (!key[k]) {
      execfn = (intptr_t)(*e + k);
      break;
    }
  }
  const intptr_t auxv[][2] = {
      {AT_PHDR, (intptr_t)ape_phdrs},
      {AT_PHENT, 56},
      {AT_PHNUM, (ape_phdrs_end - ape_phdrs) / 56},
      {AT_PAGESZ, 4096},
      {AT_BASE, 0},
      {AT_ENTRY, (intptr_t)_start},
      {AT_PLATFORM, (intptr_t)"x86_64"},
      {AT_CLKTCK, 100},
      {AT_UID, sys_getuid_nt()},
      {AT_EUID, sys_getuid_nt()},
      {AT_GID, sys_getuid_nt()},
      {AT_EGID, sys_getuid_nt()},
      {AT_SECURE, 0},
      {AT_RANDOM, (intptr_t)rnd},
      {AT_EXECFN, execfn},
      {AT_SYSINFO_EHDR, 0},
      {0, 0},
  };
  // right after the environment's null, where linux has it, if there's
  // room left in its array
  intptr_t *where = (intptr_t *)wa->auxv;
  int nenv = 0;
  while (wa->envp[nenv])
    ++nenv;
  if ((nenv + 1) * sizeof(char *) + sizeof(auxv) <= sizeof(wa->envp))
    where = (intptr_t *)&wa->envp[nenv + 1];
  __builtin_memcpy(where, auxv, sizeof(auxv));

  // handover control to cosmopolitan runtime
  __get_stack_win32(__winmain_ntstack);
  uintptr_t stack[3] = {(uintptr_t)stacklim, (uintptr_t)stackaddr + stacksize,
                        (uintptr_t)stackaddr + GetGuardSize()};
  __set_stack_win32(stack);
  __stack_call(count, wa->argv, wa->envp, (void *)where, cosmo, wa);
}

static int Atoi(const char16_t *str) {
  int c;
  unsigned x = 0;
  while ((c = *str++)) {
    if ('0' <= c && c <= '9') {
      x *= 10;
      x += c - '0';
    } else {
      return -1;
    }
  }
  return x;
}

abi static int WinGetPid(const char16_t *var) {
  uint32_t len;
  char16_t val[12];
  if ((len = __imp_GetEnvironmentVariableW(var, val, ARRAYLEN(val)))) {
    int pid = -1;
    if (len < ARRAYLEN(val))
      pid = Atoi(val);
    __imp_SetEnvironmentVariableW(var, NULL);
    if (pid > 0)
      return pid;
  }
  return 0;
}

// reads $_COSMO_PPID, "<win32 pid>:<cosmo pid>" of the cosmo process
// that started us, and takes it if that's really the process we came
// from, as a native program in between passes the variable on as is
abi static void WinGetPpid(struct CosmoPib *pib) {
  uint32_t len;
  char16_t val[24], *p;
  int win32 = 0, cosmo = 0;
  if (!(len = __imp_GetEnvironmentVariableW(u"_COSMO_PPID", val,
                                            ARRAYLEN(val))) ||
      len >= ARRAYLEN(val))
    return;
  for (p = val; '0' <= *p && *p <= '9'; ++p)
    win32 = win32 * 10 + (*p - '0');
  if (*p++ != ':')
    return;
  for (; '0' <= *p && *p <= '9'; ++p)
    cosmo = cosmo * 10 + (*p - '0');
  if (!win32 || *p)
    return;
  typedef int32_t(__msabi * QueryF)(int64_t, int, void *, uint32_t,
                                     uint32_t *);
  QueryF query = (QueryF)__imp_GetProcAddress(
      __imp_GetModuleHandleW(u"ntdll.dll"), "NtQueryInformationProcess");
  struct NtProcessBasicInformation pbi;
  uint32_t got = 0;
  if (!query || query(-1, 0, &pbi, sizeof(pbi), &got) < 0 ||
      pbi.InheritedFromUniqueProcessId != win32)
    return;
  pib->ppid_win32 = win32;
  pib->ppid_cosmo = cosmo;
}

abi dontinline static bool WinMainCwd(struct CosmoPib *pib) {
  char16_t cwd[PATH_MAX];
  uint32_t len = __imp_GetCurrentDirectoryW(PATH_MAX, cwd);
  if (!len || len + 1 >= PATH_MAX)
    return false;
  if (__mkunixpath(cwd, pib->cwd) == -1)
    return false;
  return true;
}

__msabi void sys_clock_nanosleep_nt_init(void);

abi int64_t WinMain(int64_t hInstance, int64_t hPrevInstance,
                    const char *lpCmdLine, int64_t nCmdShow) {
  const char16_t *cmdline;
  extern char os asm("__hostos");
  // a pty holder only exists to keep its console attachable
  char16_t hold[2];
  if (__imp_GetEnvironmentVariableW(u"__COSMO_PTYHOLD", hold, 2))
    for (;;)
      __imp_SleepEx(-1u, false);
  os = _HOSTWINDOWS;  // madness https://news.ycombinator.com/item?id=21019722
  __tls_enabled = false;
  __sig_wipe();
  struct NtSystemInfo si;
  __imp_GetSystemInfo(&si);
  __pagesize = si.dwPageSize;
  __gransize = si.dwAllocationGranularity;
  __imp_AddVectoredExceptionHandler(true, (void *)OnEarlyWinCrash);
  __nt_unhandled_arm();
  if (_weaken(sys_clock_nanosleep_nt_init))
    _weaken(sys_clock_nanosleep_nt_init)();
  ftrace_enabled(-1);
  if (!IsTiny() && IsWslChimera()) {
    PrintError("error: APE is running on WIN32 inside WSL. You need to run: "
               "sudo sh -c 'echo -1 > /proc/sys/fs/binfmt_misc/WSLInterop'\n");
    return 77 << 8;  // exit(77)
  }
  if (__winmain_isfork)
    __builtin_longjmp(__winmain_jmpbuf, 1);
  kStartTsc = rdtsc();
  struct CosmoPib *pib = __get_pib();

  // TODO(jart): do something better to save/restore this
  pib->rlimit[RLIMIT_NOFILE].rlim_cur = ~(long)FDS_MAX;
  pib->umask = 022;

  if (!(pib->pid = WinGetPid(u"_COSMO_PID")))
    pib->pid = __imp_GetCurrentProcessId();
  pib->hPidHold = WinGetPid(u"_COSMO_PID_HOLD");
  if (!(pib->pgid = WinGetPid(u"_COSMO_PGID")))
    pib->pgid = pib->pid;
  WinGetPpid(pib);
  if (!(pib->sigpending = __sig_own_process(pib->pid)))
    pib->sigpending = &__fake_process_signals;
  __pgrp_own();
  if (!WinMainCwd(pib))
    return 9;
  atomic_store_explicit(pib->sigpending, 0, memory_order_release);
  cmdline = __imp_GetCommandLineW();
  ftrace_enabled(+1);
  if (_weaken(WinSockInit))
    _weaken(WinSockInit)();
  DeduplicateStdioHandles();
  WinInit(cmdline);
}

#endif
