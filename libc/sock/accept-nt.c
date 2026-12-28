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
#include "libc/calls/internal.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/weaken.h"
#include "libc/intrin/strace.h"
#include "libc/nt/errors.h"
#include "libc/nt/struct/pollfd.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/nt/winsock.h"
#include "libc/sock/internal.h"
#include "libc/intrin/peer.internal.h"
#include "libc/sock/syscall_fd.internal.h"
#include "libc/sysv/consts/fio.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/poll.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/consts/sol.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/errno.h"
#include "libc/sysv/pib.h"
#include "libc/cosmo.h"
#include "libc/intrin/atomic.h"
#include "libc/macros.h"
#include "libc/nt/enum/wsaid.h"
#include "libc/nt/events.h"
#include "libc/nt/files.h"
#include "libc/nt/runtime.h"
#include "libc/nt/struct/guid.h"
#include "libc/nt/struct/overlapped.h"
#include "libc/nt/thread.h"
#include "libc/sock/wsaid.internal.h"
#include "libc/str/str.h"
#if SupportsWindows()

__msabi extern typeof(__sys_closesocket_nt) *const __imp_closesocket;
__msabi extern typeof(__sys_ioctlsocket_nt) *const __imp_ioctlsocket;
__msabi extern typeof(__sys_setsockopt_nt) *const __imp_setsockopt;
__msabi extern typeof(__sys_getsockopt_nt) *const __imp_getsockopt;

static struct {
  atomic_uint once;
  bool32 (*__msabi AcceptEx)(int64_t sListenSocket, int64_t sAcceptSocket,
                             void *lpOutputBuffer, uint32_t dwReceiveDataLength,
                             uint32_t dwLocalAddressLength,
                             uint32_t dwRemoteAddressLength,
                             uint32_t *lpdwBytesReceived,
                             struct NtOverlapped *lpOverlapped);
  void (*__msabi GetSockaddrs)(const void *lpOutputBuffer,
                               uint32_t dwReceiveDataLength,
                               uint32_t dwLocalAddressLength,
                               uint32_t dwRemoteAddressLength,
                               struct sockaddr **LocalSockaddr,
                               int *LocalSockaddrLength,
                               struct sockaddr **RemoteSockaddr,
                               int *RemoteSockaddrLength);
} g_acceptex;

static void acceptex_init(void) {
  static struct NtGuid AcceptExGuid = WSAID_ACCEPTEX;
  static struct NtGuid SockaddrsGuid = WSAID_GETACCEPTEXSOCKADDRS;
  g_acceptex.AcceptEx = __get_wsaid(&AcceptExGuid);
  g_acceptex.GetSockaddrs = __get_wsaid(&SockaddrsGuid);
}

#define ACCEPT_ADDR (sizeof(struct sockaddr_storage) + 16)

// takes a connection off the listener without ever waiting for one:
// its handle, or -1 w/ a winsock error. WSAAccept() looks for a
// connection and then waits for it in two steps, and when another
// thread or process took the one it saw, the second step blocks on a
// non-blocking socket too. an overlapped AcceptEx() that didn't
// finish at once is cancelled instead
textwindows static int64_t AcceptNow(struct Fd *f,
                                     struct sockaddr_storage *addr,
                                     uint32_t *err, bool *reset) {
  struct sys_pollfd_nt pfd = {f->handle, 0x0100 /* POLLRDNORM */};
  int rc = WSAPoll(&pfd, 1, 0);
  if (rc != 1 || !(pfd.revents & 0x0100)) {
    // a socket that isn't listening gets its error from WSAAccept()
    int on = 0;
    uint32_t onlen = sizeof(on);
    if (__imp_getsockopt(f->handle, 0xffff, 2 /* SO_ACCEPTCONN */, &on,
                         &onlen) ||
        !on) {
      int addrlen = sizeof(*addr);
      int64_t h = WSAAccept(f->handle, (struct sockaddr *)addr, &addrlen, 0, 0);
      if (h == -1)
        *err = WSAGetLastError();
      return h;
    }
    *err = rc == -1 ? WSAGetLastError() : WSAEWOULDBLOCK;
    return -1;
  }
  intptr_t event;
  if (!(event = CreateEventTls())) {
    *err = WSAENOBUFS;
    return -1;
  }
  int hosttype = f->type == SOCK_SEQPACKET ? SOCK_STREAM : f->type;
  __winsock_warmup_nt();
  int64_t h = WSASocket(__af2host(f->family), hosttype, f->protocol, NULL, 0,
                        kNtWsaFlagOverlapped);
  if (h == -1) {
    *err = WSAGetLastError();
    CloseEventTls(event);
    return -1;
  }
  cosmo_once(&g_acceptex.once, acceptex_init);
  char buf[ACCEPT_ADDR * 2] = {0};
  uint32_t got = 0;
  struct NtOverlapped ov = {.hEvent = event};
  bool32 ok = g_acceptex.AcceptEx(f->handle, h, buf, 0, ACCEPT_ADDR,
                                  ACCEPT_ADDR, &got, &ov);
  if (!ok && WSAGetLastError() == kNtErrorIoPending) {
    CancelIoEx(f->handle, &ov);
    ok = GetOverlappedResult(f->handle, &ov, &got, true);
  }
  uint32_t io_err = ok ? 0 : GetLastError();
  CloseEventTls(event);
  *reset = false;
  if (!ok) {
    *err = io_err;
    if (*err == kNtErrorNetnameDeleted) {
      // the peer reset the connection while it queued. linux hands
      // such a connection out and so does this, as a socket that
      // was never connected and is marked as reset
      *reset = true;
      uint32_t mode = 1;
      __imp_ioctlsocket(h, __ioctl2host(FIONBIO), &mode);
      struct sockaddr *la, *ra;
      int lalen = 0, ralen = 0;
      g_acceptex.GetSockaddrs(buf, 0, ACCEPT_ADDR, ACCEPT_ADDR, &la, &lalen,
                              &ra, &ralen);
      bzero(addr, sizeof(*addr));
      if (ralen > 0 && ra->sa_family == __af2host(f->family))
        memcpy(addr, ra, MIN(ralen, sizeof(*addr)));
      else
        addr->ss_family = __af2host(f->family);
      return h;
    }
    if (*err == kNtErrorOperationAborted)
      *err = WSAEWOULDBLOCK;
    __imp_closesocket(h);
    return -1;
  }
  __imp_setsockopt(h, 0xffff, kNtSoUpdateAcceptContext, &f->handle,
                   sizeof(f->handle));
  // what WSAAccept() handed down from a listener it needed non-blocking
  uint32_t mode = 1;
  __imp_ioctlsocket(h, __ioctl2host(FIONBIO), &mode);
  struct sockaddr *local, *remote;
  int locallen = 0, remotelen = 0;
  g_acceptex.GetSockaddrs(buf, 0, ACCEPT_ADDR, ACCEPT_ADDR, &local, &locallen,
                          &remote, &remotelen);
  bzero(addr, sizeof(*addr));
  if (remotelen > 0)
    memcpy(addr, remote, MIN(remotelen, sizeof(*addr)));
  else
    addr->ss_family = __af2host(f->family);
  return h;
}

textwindows static int sys_accept_nt_impl(struct Fd *f,
                                          struct sockaddr_storage *addr,
                                          int accept4_flags,
                                          sigset_t waitmask) {

  // a listener shutdown() took out of listening refuses, as on linux,
  // see shutdown-nt.c
  if (!f->listening && __inet_stream_nt(f))
    return einval();

  // get win32 handle of client
  int64_t handle;
  bool reset = false;
  for (;;) {

    uint32_t err = 0;
    handle = AcceptNow(f, addr, &err, &reset);
    if (handle != -1) {
      addr->ss_family = __af2linux(addr->ss_family);
      break;
    }

    // return on genuine errors
    // the listener was shut down meanwhile, see shutdown-nt.c
    if (!f->listening && __inet_stream_nt(f))
      return einval();
    if (err != WSAEWOULDBLOCK) {
      errno = __winerrno(err);
      if (errno == ECONNRESET)
        errno = ECONNABORTED;
      return -1;
    }

    // check for non-blocking
    if (f->flags & O_NONBLOCK)
      return eagain();

    // check for signals and thread cancelation
    // accept() will restart if SA_RESTART is used
    if (__sigcheck(waitmask, true) == -1)
      return -1;

    // time to block
    struct sys_pollfd_nt fds[1] = {{f->handle, 0x0300 /* POLLRDNORM | POLLRDBAND */}};
    if (WSAPoll(fds, 1, POLL_INTERVAL_MS) == -1)
      return !f->listening && __inet_stream_nt(f) ? einval() : __winsockerr();
  }

  // allocate file descriptor
  int client;
  if ((client = __reservefd(-1)) == -1) {
    STRACE("warning: dropping accepted client due to error");
    __imp_closesocket(handle);
    return -1;
  }

  // create file descriptor for new socket
  // don't inherit the file open mode bits
  int oflags = O_RDWR;
  if (accept4_flags & SOCK_CLOEXEC)
    oflags |= O_CLOEXEC;
  if (accept4_flags & SOCK_NONBLOCK)
    oflags |= O_NONBLOCK;
  __get_pib()->fds.p[client].flags = oflags;
  __get_pib()->fds.p[client].mode = 0140777;
  __get_pib()->fds.p[client].family = f->family;
  __get_pib()->fds.p[client].type = f->type;
  __get_pib()->fds.p[client].protocol = f->protocol;
  __get_pib()->fds.p[client].sndtimeo = f->sndtimeo;
  __get_pib()->fds.p[client].rcvtimeo = f->rcvtimeo;
  __get_pib()->fds.p[client].connecting = kSockConnected;
  __get_pib()->fds.p[client].handle = handle;
  __get_pib()->fds.p[client].credpid = __get_pib()->pid;
  __get_pib()->fds.p[client].kind = kFdSocket;
  __get_pib()->fds.p[client].was_created_during_vfork = __vforked;
  if (reset) {
    __get_pib()->fds.p[client].tcpreset = true;
    __get_pib()->fds.p[client].soerror = ECONNRESET;
  }
  // the tcp options linux's accepted socket takes from its listener
  if (__inet_stream_nt(f)) {
    struct Fd *a = __get_pib()->fds.p + client;
    a->usertimeout = f->usertimeout;
    a->linger2 = f->linger2;
    a->linger2set = f->linger2set;
    a->windowclamp = f->windowclamp;
    a->tcpcc = f->tcpcc;
    a->syncnt = f->syncnt;
    a->maxseg = f->maxseg;
    a->noquickack = f->noquickack;
    a->keepcntset = f->keepcntset;
  }
  if (f->family == AF_UNIX) {
    __unix_bufsize_nt(handle);
    __peer_accept_nt(f, __get_pib()->fds.p + client);
    // SO_PASSCRED comes down from the listener, as on linux
    if (f->passcred) {
      __get_pib()->fds.p[client].passcred = true;
      if (_weaken(__scm_passcred_nt))
        _weaken(__scm_passcred_nt)(__get_pib()->fds.p + client, true);
    }
  }
  return client;
}

textwindows int sys_accept_nt(struct Fd *f, struct sockaddr_storage *addr,
                              int accept4_flags) {
  int rc;
  BLOCK_SIGNALS;
  rc = sys_accept_nt_impl(f, addr, accept4_flags, _SigMask);
  ALLOW_SIGNALS;
  if ((rc >= 0 || errno == EAGAIN) && _weaken(__epoll_rearm_in))
    _weaken(__epoll_rearm_in)(f - __get_pib()->fds.p, 0);
  return rc;
}

#endif /* __x86_64__ */
