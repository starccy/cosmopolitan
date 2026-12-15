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
#include "libc/dce.h"
#include "libc/intrin/atomic.h"
#include "libc/sysv/consts/af.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/nt/winsock.h"
#include "libc/sock/internal.h"
#include "libc/sock/syscall_fd.internal.h"
#if SupportsWindows()

__msabi extern typeof(__sys_closesocket_nt) *const __imp_closesocket;

/**
 * Closes socket on Windows.
 *
 * This function should only be called by close().
 */
textwindows int sys_closesocket_nt(struct Fd *f) {
  __sockopt_forget(f->handle);
  if (f->listening && f->family == AF_UNIX)
    __peer_unlisten_nt(f);
  if (f->listening && f->family != AF_UNIX)
    __tcp_listening_forget_nt();
  f->listening = false;
  if (f->family == AF_PACKET && f->pkthandle6)
    __imp_closesocket(f->pkthandle6);
  // another thread's blocked send or receive finishes first on linux,
  // whose file the operation holds; closing now would end it. the
  // operation's thread closes the handle once it's done, see
  // __winsock_inflight_leave()
  if (atomic_load_explicit(&f->inflight, memory_order_acquire) &&
      __closesocket_defer_nt(f->handle))
    return 0;
  if (!__imp_closesocket(f->handle)) {
    return 0;
  } else {
    return __winsockerr();
  }
}

#endif /* __x86_64__ */
