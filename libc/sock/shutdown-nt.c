/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2021 Justine Alexandra Roberts Tunney                              │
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
#include "libc/macros.h"
#include "libc/dce.h"
#include "libc/calls/sig.internal.h"
#include "libc/intrin/weaken.h"
#include "libc/sysv/pib.h"
#include "libc/nt/thread.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/nt/errors.h"
#include "libc/nt/winsock.h"
#include "libc/sock/internal.h"
#include "libc/str/str.h"
#include "libc/intrin/peer.internal.h"
#include "libc/sock/syscall_fd.internal.h"
#include "libc/calls/struct/iovec.h"
#include "libc/errno.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/msg.h"
#include "libc/sysv/consts/shut.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/errfuns.h"
#if SupportsWindows()

__msabi extern typeof(__sys_shutdown_nt) *const __imp_shutdown;
__msabi extern typeof(__sys_getsockname_nt) *const __imp_getsockname;
__msabi extern typeof(__sys_getpeername_nt) *const __imp_getpeername;
__msabi extern typeof(__sys_bind_nt) *const __imp_bind;

// a listener shut down stops listening: what's queued is reset, the
// port stays taken, and a connect is refused. winsock refuses the
// shutdown, so the descriptor gets a new socket bound to the address
textwindows static int shutdown_nt_unlisten(struct Fd *fd) {
  struct sockaddr_storage ss;
  uint32_t len = sizeof(ss);
  if (__imp_getsockname(fd->handle, &ss, &len) == -1)
    return __winsockerr();
  if (__winsock_reopen_nt(fd) == -1)
    return -1;
  if (__imp_bind(fd->handle, &ss, len) == -1)
    return __winsockerr();
  fd->isbound = true;
  return 0;
}

// whether a tcp connection is over on both sides, which linux calls
// not connected: our write side is shut and the peer's fin is in, with
// nothing left to read
textwindows static bool shutdown_nt_closed(struct Fd *fd) {
  if (!(fd->shut & 2) || (fd->shut & 1))
    return false;
  char c;
  int e = errno;
  ssize_t rc = __winsock_recv_nonblock(fd, &(struct iovec){&c, 1}, 1,
                                       __msg2host(MSG_PEEK), 0, 0);
  errno = e;
  return rc == 0;
}

struct ConnName {
  char local[128], peer[128];
  uint32_t nlocal, npeer;
};

static textwindows bool shutdown_nt_name(int64_t h, struct ConnName *c) {
  c->nlocal = sizeof(c->local);
  c->npeer = sizeof(c->peer);
  if (__imp_getsockname(h, c->local, &c->nlocal))
    return false;
  if (!__imp_getpeername(h, c->peer, &c->npeer))
    return true;
  // a handle winsock has yet to learn is connected, see inetsock-nt.c
  c->npeer = sizeof(c->peer);
  return WSAGetLastError() == WSAENOTCONN && __winsock_connected_nt(h) &&
         !__imp_getpeername(h, c->peer, &c->npeer);
}

// marks the other descriptors of the same tcp connection. a dup() gives
// both descriptors one twinid. a socket handed over by another process
// has none, and is the same connection when its two names match
static textwindows void shutdown_nt_dups(struct Fd *fd, int how) {
  if (!fd->twin && !__sock_foreign_nt)
    return;
  struct ConnName mine, theirs;
  bool named = shutdown_nt_name(fd->handle, &mine);
  // every one is marked before any is cancelled, see sys_shutdown_nt()
  int n = 0;
  int64_t hands[64];
  struct Fds *fds = &__get_pib()->fds;
  for (int i = 0; i < fds->n; ++i) {
    struct Fd *g = fds->p + i;
    if (g == fd || g->kind != kFdSocket || !__inet_stream_nt(g) ||
        (!g->twin && !__sock_foreign_nt))
      continue;
    if (!(fd->twinid && g->twinid == fd->twinid) &&
        (!named || !shutdown_nt_name(g->handle, &theirs) ||
         theirs.nlocal != mine.nlocal || theirs.npeer != mine.npeer ||
         memcmp(theirs.local, mine.local, mine.nlocal) ||
         memcmp(theirs.peer, mine.peer, mine.npeer)))
      continue;
    g->shut |= how == SHUT_RD ? 1 : how == SHUT_WR ? 2 : 3;
    if (n < ARRAYLEN(hands))
      hands[n++] = g->handle;
  }
  for (int i = 0; i < n; ++i)
    CancelIoEx(hands[i], 0);
}

textwindows int sys_shutdown_nt(struct Fd *fd, int how) {
  // the read side of a unix socket is shut down here and not in
  // winsock, which would throw away what's queued and reset the
  // connection once both ends are shut; linux hands the queue out
  // still. the receive paths read end of file once it's empty, and
  // the peer learns from the shared page that its writes are EPIPE.
  // winsock refuses a datagram socket's queue after SHUT_RD too, where
  // linux hands it out, so that read side is ours as well
  // and a tcp socket's: winsock resets the connection when data comes
  // after SHUT_RD, or when some was left unread, where linux sends
  // nothing and still hands out what came before
  bool ours = fd->family == AF_UNIX || fd->type == SOCK_DGRAM ||
              __inet_stream_nt(fd);
  int host = ours && how == SHUT_RDWR ? SHUT_WR : how;
  // a datagram socket with no peer says ENOTCONN on linux, after its
  // side is marked shut all the same, which wakes a waiting receive
  bool notconn = fd->family != AF_UNIX && fd->type == SOCK_DGRAM &&
                 fd->connecting != kSockConnected;
  if (__inet_stream_nt(fd)) {
    // a listener shut down stops listening: accept() refuses and
    // SO_ACCEPTCONN says no, until listen() again
    if (fd->listening) {
      if (how == SHUT_WR)
        return 0;
      fd->listening = false;
      fd->shut |= 1;
      return shutdown_nt_unlisten(fd);
    }
    // a connect under way is given up: the socket is then in an error
    // state that poll() reports and SO_ERROR explains as a reset
    __connect_failed_nt(fd);
    if (fd->connecting == kSockConnecting) {
      fd->connecting = kSockFailed;
      fd->soerror = ECONNRESET;
      __winsock_reopen_nt(fd);
      return 0;
    }
    if (fd->connecting != kSockConnected)
      return enotconn();
    // a connection over on both sides is in TIME_WAIT, a closed socket
    if (how != SHUT_RD && shutdown_nt_closed(fd))
      return enotconn();
  }
  // the page says so before the kernel wakes a poller at the other end,
  // which asks it whether the hangup it sees is only this
  __peer_shut_nt(fd, how);
  // a datagram socket has no page; its senders ask an event by its name
  if (__udg_nt(fd))
    __udg_shutdown_nt(fd, how);
  if (!notconn && !(ours && how == SHUT_RD) &&
      __imp_shutdown(fd->handle, host) == -1) {
    // a handle winsock has yet to learn is connected, see inetsock-nt.c
    if (WSAGetLastError() != WSAENOTCONN ||
        fd->connecting != kSockConnected ||
        !__winsock_connected_nt(fd->handle) ||
        __imp_shutdown(fd->handle, host) == -1)
      return __winsockerr();
  }
  // cancels the socket's pending i/o, on dup()'d descriptors as well;
  // a cancelled receive starts over and reads eof, a send starts over.
  // the mark goes first: the cancelled receive looks for it. a tcp
  // send another thread has waiting is cancelled by SHUT_WR as well,
  // which winsock leaves waiting; it
  // starts over, finds the socket shut and returns what it sent
  fd->shut |= how == SHUT_RD ? 1 : how == SHUT_WR ? 2 : 3;
  // linux shuts the socket, which every dup() of it shares; the mark
  // goes on this process's other descriptors of the same connection.
  // they're marked before anything is cancelled: the handles share one
  // socket, so cancelling ours wakes a receive on a dup, which looks
  // for the mark
  if (__inet_stream_nt(fd))
    shutdown_nt_dups(fd, how);
  if (how == SHUT_RD || how == SHUT_RDWR || __inet_stream_nt(fd))
    CancelIoEx(fd->handle, 0);
  if (_weaken(__epoll_shutdown))
    _weaken(__epoll_shutdown)(fd - __get_pib()->fds.p);
  // a thread of ours polling this socket for a hangup learns of it now
  // rather than when its wait runs out
  if (_weaken(__sig_wake_pollers))
    _weaken(__sig_wake_pollers)();
  return notconn ? enotconn() : 0;
}

#endif /* __x86_64__ */
