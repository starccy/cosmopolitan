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
#include "libc/calls/internal.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/dce.h"
#include "libc/nt/enum/filemovemethod.h"
#include "libc/nt/errors.h"
#include "libc/nt/events.h"
#include "libc/nt/files.h"
#include "libc/nt/runtime.h"
#include "libc/nt/struct/overlapped.h"
#include "libc/str/str.h"
#include "libc/str/tab.h"

#define Read32(s) (s[3] << 24 | s[2] << 16 | s[1] << 8 | s[0])
#define EXT(s)    Read32(s "\0\0")

static inline bool IsGraph(wint_t c) {
  return 0x21 <= c && c <= 0x7E;
}

// the extension of the last path component, lowercased into a word:
// 0 when there is none, ~0u when it is longer than four characters or
// not plain ascii (a name like .bashrc has none)
static uint32_t GetFileExtension(const char16_t *s) {
  uint32_t w;
  size_t i, n;
  n = s ? strlen16(s) : 0;
  for (i = w = 0; n--;) {
    wint_t c = s[n];
    if (c == '/' || c == '\\' || c == ':')
      return 0;
    if (c == '.')
      return !n || s[n - 1] == '/' || s[n - 1] == '\\' || s[n - 1] == ':' ? 0
                                                                          : w;
    if (!IsGraph(c) || ++i > 4)
      w = ~0u;
    else if (w != ~0u)
      w = w << 8 | kToLower[c];
  }
  return 0;
}

// whether the file name alone says if it's an executable, the way
// PATHEXT does for the native shells: 1 for .com .exe .bat .cmd, -1
// when there's no extension and the first two bytes have to be looked
// at, 0 for everything else, scripts and .dll included. a mode stored
// by chmod() overrides it, see lxmode-nt.c
textwindows int IsWindowsExecutableName(const char16_t *path) {
  uint32_t ext = GetFileExtension(path);
  if (!ext)
    return -1;
  if (ext == EXT("com") || ext == EXT("exe") || ext == EXT("bat") ||
      ext == EXT("cmd"))
    return 1;
  return 0;
}

// checks if file should be considered an executable on windows. `own`
// says the handle is the caller's alone, whose file pointer nobody else
// reads through
textwindows int IsWindowsExecutableHandle(int64_t handle, const char16_t *path,
                                          bool own) {
  int byname = IsWindowsExecutableName(path);
  if (byname != -1)
    return byname;

  // read first two bytes of file
  // access() and stat() aren't cancelation points
  char buf[2] = {0};
  BLOCK_SIGNALS;
  intptr_t hEvent;
  if ((hEvent = CreateEventTls())) {
    uint32_t got;
    int64_t pos;
    struct NtOverlapped overlap = {.hEvent = hEvent};
    // a synchronous handle's file pointer is moved by the read, and it
    // may be the one a host library or the c runtime reads through
    bool32 keep = !own && SetFilePointerEx(handle, 0, &pos, kNtFileCurrent);
    if (!ReadFile(handle, buf, 2, &got, &overlap) &&
        GetLastError() == kNtErrorIoPending) {
      GetOverlappedResult(handle, &overlap, &got, true);
    }
    if (keep)
      SetFilePointerEx(handle, pos, 0, kNtFileBegin);
    CloseEventTls(hEvent);
  }
  ALLOW_SIGNALS;

  return (buf[0] == '#' && buf[1] == '!') || (buf[0] == 'M' && buf[1] == 'Z');
}

textwindows int IsWindowsExecutable(int64_t handle, const char16_t *path) {
  return IsWindowsExecutableHandle(handle, path, false);
}
