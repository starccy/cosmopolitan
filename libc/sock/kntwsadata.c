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
#include "libc/cosmo.h"
#include "libc/dce.h"
#include "libc/intrin/strace.h"
#include "libc/mem/mem.h"
#include "libc/nt/runtime.h"
#include "libc/nt/winsock.h"
#include "libc/runtime/runtime.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/fds.h"
#include "libc/sock/internal.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/pib.h"

__msabi extern typeof(__sys_closesocket_nt) *const __imp_closesocket;

#define VERSION 0x0202 /* Windows Vista+ */

/**
 * Information about underlying Windows Sockets implementation.
 *
 * Cosmopolitan automatically calls __yoink() on this symbol when its
 * Berkeley Socket wrappers are linked. The latest version of Winsock
 * was introduced alongside x64, so this should never fail.
 */
struct NtWsaData kNtWsaData;

// no WSACleanup() at exit: other threads may still be in socket calls,
// and Windows reclaims the sockets when the process ends anyway
textwindows void WinSockInit(void) {
  int rc;
  NTTRACE("WSAStartup()");
  if ((rc = WSAStartup(VERSION, &kNtWsaData)) != 0 ||
      kNtWsaData.wVersion != VERSION) {
    _Exit(1);
  }
}

atomic_bool __sock_exiting;
static atomic_uint g_winsock_warm;

textwindows static void WinSockWarmupImpl(void) {
  int64_t h = WSASocket(AF_INET, SOCK_STREAM, 0, 0, 0, kNtWsaFlagOverlapped);
  if (h != -1)
    __imp_closesocket(h);
}

// serialize the first WSASocket() so mswsock finishes initializing
// before worker threads call AcceptEx(); concurrent cold startup can
// leave ioctlsocket(FIONREAD) stuck returning 0 on accepted sockets
textwindows void __winsock_warmup_nt(void) {
  cosmo_once(&g_winsock_warm, WinSockWarmupImpl);
}

/**
 * Closes the tcp and unix stream connections of a process on its way
 * out.
 *
 * Windows resets a connection whose last handle goes with a process,
 * where linux closes it: the peer reads what was sent and then the end
 * of the stream. A handle another process also holds is only let go of.
 * Threads still inside a call on one of the sockets stay there, see
 * __winsock_block().
 */
textwindows void __sock_exit_nt(void) {
  struct Fds *fds = &__get_pib()->fds;
  atomic_store_explicit(&__sock_exiting, true, memory_order_release);
  for (int fd = 0; fd < fds->n; ++fd) {
    struct Fd *f = fds->p + fd;
    if (f->kind != kFdSocket || f->listening || f->pty)
      continue;
    if (f->family == AF_UNIX ? f->type != SOCK_DGRAM
                             : f->type == SOCK_STREAM && (f->family == AF_INET ||
                                                          f->family == AF_INET6))
      __imp_closesocket(f->handle);
  }
}

/**
 * Closes every socket handle of a process that stays only to wait for
 * the image execve() started, which has handles of its own, and leaves
 * the descriptors empty. Nothing close() does besides is done.
 */
textwindows void __sock_letgo_nt(void) {
  struct Fds *fds = &__get_pib()->fds;
  for (int fd = 0; fd < fds->n; ++fd) {
    struct Fd *f = fds->p + fd;
    if (f->kind == kFdSocket && !f->pty) {
      __imp_closesocket(f->handle);
      f->kind = kFdEmpty;
    }
  }
}

textwindows dontinstrument void WinSockFork(void) {
  WSAStartup(VERSION, &kNtWsaData);
  atomic_store_explicit(&g_winsock_warm, 0, memory_order_relaxed);
}
