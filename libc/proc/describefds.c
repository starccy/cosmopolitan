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
#include "libc/calls/fifo.internal.h"
#include "libc/intrin/weaken.h"
#include "libc/assert.h"
#include "libc/calls/calls.h"
#include "libc/calls/sig.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/errno.h"
#include "libc/fmt/itoa.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/peer.internal.h"
#include "libc/intrin/maps.h"
#include "libc/intrin/strace.h"
#include "libc/nt/enum/accessmask.h"
#include "libc/nt/enum/filemovemethod.h"
#include "libc/nt/enum/filesharemode.h"
#include "libc/nt/enum/fileinformationclass.h"
#include "libc/nt/enum/filetype.h"
#include "libc/nt/enum/heap.h"
#include "libc/nt/files.h"
#include "libc/nt/memory.h"
#include "libc/nt/nt/file.h"
#include "libc/nt/struct/iostatusblock.h"
#include "libc/nt/runtime.h"
#include "libc/nt/struct/startupinfo.h"
#include "libc/calls/pty.internal.h"
#include "libc/proc/describefds.internal.h"
#include "libc/runtime/internal.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/errfuns.h"

#define FDS_VAR "_COSMO_FDS_V2="

/**
 * @fileoverview fd/handle inheritance for execve() and posix_spawn()
 */

struct String {
  long n;
  long c;
  char *p;
};

struct Longs {
  long n;
  long c;
  long *p;
};

textwindows static void *Malloc(size_t size) {
  return HeapAlloc(GetProcessHeap(), 0, size);
}

textwindows static void *Calloc(size_t nmemb, size_t size) {
  return HeapAlloc(GetProcessHeap(), kNtHeapZeroMemory, nmemb * size);
}

textwindows static void *Realloc(void *addr, size_t size) {
  return HeapReAlloc(GetProcessHeap(), 0, addr, size);
}

textwindows static void Free(void *addr) {
  HeapFree(GetProcessHeap(), 0, addr);
}

textwindows static int InitString(struct String *sb) {
  if (!(sb->p = Malloc(16)))
    return enomem();
  sb->p[0] = 0;
  sb->n = 0;
  sb->c = 16;
  return 0;
}

textwindows static int InitLongs(struct Longs *hl) {
  if (!(hl->p = Malloc(sizeof(long) * 2)))
    return enomem();
  hl->p[0] = 0;
  hl->n = 0;
  hl->c = 2;
  return 0;
}

textwindows static int AppendString(struct String *sb, const char *s) {
  long n = strlen(s);
  if (sb->n + n + 1 > sb->c) {
    long c2 = sb->c;
    do {
      c2 += 1;
      c2 += c2 >> 1;
    } while (sb->n + n + 1 > c2);
    char *p2 = Realloc(sb->p, c2);
    if (!p2)
      return enomem();
    sb->p = p2;
    sb->c = c2;
  }
  memcpy(sb->p + sb->n, s, n + 1);
  sb->n += n;
  return 0;
}

textwindows static int AppendLongToString(struct String *sb, long x) {
  char buf[21];
  FormatInt64(buf, x);
  return AppendString(sb, buf);
}

textwindows static int AppendLong(struct Longs *hl, long h) {
  if (hl->n + 2 > hl->c) {
    long c2 = hl->c;
    c2 += 2;
    c2 += c2 >> 1;
    long *p2 = Realloc(hl->p, c2 * sizeof(long));
    if (!p2)
      return enomem();
    hl->p = p2;
    hl->c = c2;
  }
  hl->p[hl->n++] = h;
  hl->p[hl->n] = 0;
  return 0;
}

textwindows static int AppendHandle(struct Longs *hl, long hObject,
                                    long hProcess,
                                    long *opt_out_hDuplicateObject) {
  long hDuplicateObject;
  if (!DuplicateHandle(GetCurrentProcess(), hObject, hProcess,
                       &hDuplicateObject, 0, true, kNtDuplicateSameAccess)) {
    __winerr();
    return -2;  // handle is dead and can't be inherited
  }
  if (AppendLong(hl, hDuplicateObject) == -1) {
    CloseHandle(hDuplicateObject);
    return -1;
  }
  if (opt_out_hDuplicateObject)
    *opt_out_hDuplicateObject = hDuplicateObject;
  return 0;
}

// a child that isn't a cosmo program does synchronous i/o on the handles
// it was started with, and win32 refuses that on a handle opened
// overlapped, which is how we open files
textwindows static bool IsOverlappedHandle(int64_t handle) {
  uint32_t mode = 0;
  struct NtIoStatusBlock io;
  if (NtQueryInformationFile(handle, &io, &mode, sizeof(mode),
                             kNtFileModeInformation))
    return false;
  return !(mode & 0x30);  // neither FILE_SYNCHRONOUS_IO_ALERT nor _NONALERT
}

// the synchronous handle a standard handle of the child's is given, kept
// on the cursor so that every child this file is handed to inherits the
// one handle and they share its position, the way children of the same
// descriptor share an offset on linux. the position is the authority
// while it exists: it's read back into the cursor unless we moved that
// ourselves since
textwindows static int64_t SyncStdioHandle(const struct Fd *f) {
  if (f->kind != kFdFile)
    return 0;
  if (f->syncio == 1)
    return 0;
  if (GetFileType(f->handle) != kNtFileTypeDisk)
    return 0;
  struct Cursor *cur = f->cursor;
  int64_t h = cur ? cur->synchandle : 0;
  if (!h) {
    // a synchronous handle of our own is reopened like an overlapped
    // one, the child gets its own and ours stays where the cursor says
    if (!(cur && cur->shared->cursorio) && !IsOverlappedHandle(f->handle))
      return 0;
    uint32_t access, append;
    switch (f->flags & O_ACCMODE) {
      case O_RDONLY:
        access = kNtGenericRead;
        append = 0;
        break;
      case O_WRONLY:
        access = kNtGenericWrite | kNtFileReadAttributes;
        append = kNtFileAppendData | kNtSynchronize | kNtFileReadAttributes;
        break;
      default:
        access = kNtGenericRead | kNtGenericWrite;
        append = kNtGenericRead | kNtFileAppendData;
        break;
    }
    // win32 puts every write at the end of the file on a handle that may
    // append but not write data, which is what o_append asks for even
    // with several processes writing at once
    h = -1;
    if (append && (f->flags & O_APPEND))
      h = ReOpenFile(f->handle, append,
                     kNtFileShareRead | kNtFileShareWrite |
                         kNtFileShareDelete,
                     0);
    if (h == -1 &&
        (h = ReOpenFile(f->handle, access,
                        kNtFileShareRead | kNtFileShareWrite |
                            kNtFileShareDelete,
                        0)) == -1)
      return 0;
    // a child of a fork() of ours inherits it by its own value
    SetHandleInformation(h, kNtHandleFlagInherit, kNtHandleFlagInherit);
  }
  if (cur)
    __cursor_lock(cur);
  if (f->flags & O_APPEND) {
    SetFilePointerEx(h, 0, 0, kNtFileEnd);
  } else if (!cur) {
    SetFilePointerEx(h, 0, 0, kNtFileBegin);
  } else {
    int64_t pointer = cur->shared->pointer;
    int64_t pos;
    if (pointer != cur->syncpos ||
        !SetFilePointerEx(h, 0, &pos, kNtFileCurrent)) {
      SetFilePointerEx(h, pointer, 0, kNtFileBegin);
    } else {
      cur->shared->pointer = pointer = pos;
    }
    cur->syncpos = pointer;
  }
  if (cur) {
    cur->synchandle = h;
    __cursor_unlock(cur);
  }
  return h;
}

// returns true if fd can't be inherited by anything
textwindows bool __is_cloexec(const struct Fd *f) {
  if (f->kind == kFdEmpty)
    return true;
  if (f->kind == kFdReserved)
    return true;
  if (f->kind == kFdZip)
    return true;
  if (f->kind == kFdProc)
    return true;
  if (f->kind == kFdEpoll)
    return true;
  if (f->flags & O_CLOEXEC)
    return true;
  if (f->handle == -1)
    return true;
  if (!f->handle)
    return true;
  return false;
}

// this must be called after ntspawn() returns
// we perform critical cleanup that _exit() can't do
textwindows void __undescribe_fds(char *fdSpecEnvVariable, long hCreatorProcess,
                                  long *lpExplicitHandles,
                                  uint32_t dwExplicitHandleCount) {
  if (lpExplicitHandles) {
    for (uint32_t i = 0; i < dwExplicitHandleCount; ++i)
      DuplicateHandle(hCreatorProcess, lpExplicitHandles[i], 0, 0, 0, false,
                      kNtDuplicateCloseSource);
    Free(lpExplicitHandles);
  }
  Free(fdSpecEnvVariable);
}

// serializes file descriptors and generates child handle array
// 1. serialize file descriptor table to environment variable str
// 2. generate array that'll tell CreateProcess() what to inherit
textwindows char *__describe_fds(const struct Fd *fds, size_t fdslen,
                                 long *opt_inout_lpExtraHandles,
                                 size_t extracount,
                                 struct NtStartupInfo *lpStartupInfo,
                                 long hCreatorProcess,
                                 long **out_lpExplicitHandles,
                                 uint32_t *out_lpExplicitHandleCount) {
  long handle;
  struct Longs handles = {0};
  struct String envstr = {0};

  if (InitLongs(&handles))
    goto OnError;
  if (InitString(&envstr))
    goto OnError;
  if (AppendString(&envstr, FDS_VAR))
    goto OnError;

  // misc handles to inherit, zero entries are skipped
  for (size_t i = 0; i < extracount; ++i) {
    if (!opt_inout_lpExtraHandles[i])
      continue;
    if (AppendHandle(&handles, opt_inout_lpExtraHandles[i], hCreatorProcess,
                     &handle))
      goto OnError;
    opt_inout_lpExtraHandles[i] = handle;
  }

  // serialize file descriptors
  for (int fd = 0; fd < fdslen; ++fd) {
    const struct Fd *f = fds + fd;
    if (__is_cloexec(f))
      continue;
    // a slave a native child gets through a ConPTY, see ptybridge-nt.c
    if (f->pty && !f->ptymaster && _weaken(__pty_bridging) &&
        *_weaken(__pty_bridging))
      continue;
    if (f->cursor)
      // taint cursor so it can't be cached when freed
      f->cursor->is_multiprocess = true;

    // make inheritable version of handle exist in creator process. a
    // descriptor whose os handle was already closed can't be duplicated;
    // drop it rather than failing the spawn, the way linux never fails
    // execve() over a stale entry
    int r = AppendHandle(&handles, f->handle, hCreatorProcess, &handle);
    if (r == -2) {
      STRACE("execve() dropping fd %d with dead handle %ld", fd,
             (long)f->handle);
      continue;
    }
    if (r)
      goto OnError;
    long hSync = -1;
    for (uint32_t i = 0; i < 3; ++i)
      if (lpStartupInfo->stdiofds[i] == f->handle) {
        if (hSync == -1) {
          hSync = 0;
          int64_t h = SyncStdioHandle(f);
          if (h) {
            if (AppendHandle(&handles, h, hCreatorProcess, &hSync))
              hSync = 0;
            if (!f->cursor)
              CloseHandle(h);
          }
        }
        lpStartupInfo->stdiofds[i] = hSync ? hSync : handle;
      }

    // get shared memory handle for the file offset pointer
    intptr_t shand = 0;
    if (f->cursor) {
      struct Map *map;
      if (!(map = __maps_floor((const char *)f->cursor->shared)) ||
          map->addr != (const char *)f->cursor->shared) {
        errno = EFAULT;
        goto OnError;
      }
      if (AppendHandle(&handles, map->hand, hCreatorProcess, &shand))
        goto OnError;
    }

    // the page a unix stream shares with its other end
    long peerid = 0, peersect = 0, peerend = 0;
    struct Peer *peer;
    if ((peer = __peer_of_nt((struct Fd *)f))) {
      if (AppendHandle(&handles, peer->sect, hCreatorProcess, &peersect) ==
          0) {
        peerid = peer->id;
        peerend = f->peerend;
      } else {
        peersect = 0;
      }
    }

    // the write end of a fifo opened O_RDWR rides in the protocol field
    long protocol = f->protocol;
    if (f->kind == kFdFile && f->type == kFifoMark) {
      protocol = 0;
      if (f->fifow && AppendHandle(&handles, f->fifow, hCreatorProcess,
                                   &protocol) == -1)
        goto OnError;
    }

    // serialize file descriptors
    if (AppendLongToString(&envstr, fd))
      goto OnError;
    if (AppendString(&envstr, "_"))
      goto OnError;
    if (AppendLongToString(&envstr, handle))
      goto OnError;
    if (AppendString(&envstr, "_"))
      goto OnError;
    if (AppendLongToString(&envstr, f->kind))
      goto OnError;
    if (AppendString(&envstr, "_"))
      goto OnError;
    if (AppendLongToString(&envstr, f->flags))
      goto OnError;
    if (AppendString(&envstr, "_"))
      goto OnError;
    if (AppendLongToString(&envstr, f->mode))
      goto OnError;
    if (AppendString(&envstr, "_"))
      goto OnError;
    if (AppendLongToString(&envstr, shand))
      goto OnError;
    if (AppendString(&envstr, "_"))
      goto OnError;
    if (AppendLongToString(&envstr, f->type))
      goto OnError;
    if (AppendString(&envstr, "_"))
      goto OnError;
    if (AppendLongToString(&envstr, f->family))
      goto OnError;
    if (AppendString(&envstr, "_"))
      goto OnError;
    if (AppendLongToString(&envstr, protocol))
      goto OnError;
    if (AppendString(&envstr, "_"))
      goto OnError;
    if (AppendLongToString(&envstr, f->pipesz))
      goto OnError;
    if (AppendString(&envstr, "_"))
      goto OnError;
    if (AppendLongToString(&envstr, peerid))
      goto OnError;
    if (AppendString(&envstr, "_"))
      goto OnError;
    if (AppendLongToString(&envstr, peersect))
      goto OnError;
    if (AppendString(&envstr, "_"))
      goto OnError;
    if (AppendLongToString(&envstr, peerend))
      goto OnError;
    if (AppendString(&envstr, ";"))
      goto OnError;
  }

  // return result
  *out_lpExplicitHandles = handles.p;
  *out_lpExplicitHandleCount = handles.n;
  return envstr.p;

OnError:
  __undescribe_fds(envstr.p, hCreatorProcess, handles.p, handles.n);
  return 0;
}
