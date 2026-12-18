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
#include "libc/calls/struct/sigset.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/macros.h"
#include "libc/nt/errors.h"
#include "libc/nt/struct/fdset.h"
#include "libc/nt/struct/pollfd.h"
#include "libc/nt/struct/timeval.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/nt/winsock.h"
#include "libc/sock/internal.h"
#include "libc/intrin/peer.internal.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/sock/struct/sockaddr6.h"
#include "libc/sock/in.h"
#include "libc/sock/syscall_fd.internal.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/fio.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/poll.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/so.h"
#include "libc/sysv/consts/sock.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/sol.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/errno.h"
#if SupportsWindows()

#define UNCONNECTED 0
#define CONNECTING  1
#define CONNECTED   2

__msabi extern typeof(__sys_getsockopt_nt) *const __imp_getsockopt;
__msabi extern typeof(__sys_ioctlsocket_nt) *const __imp_ioctlsocket;
__msabi extern typeof(__sys_select_nt) *const __imp_select;

__HOSTCONST(int, SOL_SOCKET);
__HOSTCONST(int, SO_ERROR);

// 127.0.0.0/8, ::1, or 127.0.0.0/8 mapped into ipv6
textwindows static bool IsLoopback(const void *addr, uint32_t addrsize) {
  const struct sockaddr_in *in = addr;
  const struct sockaddr_in6 *in6 = addr;
  if (addrsize >= sizeof(*in) && in->sin_family == AF_INET)
    return (ntohl(in->sin_addr.s_addr) >> 24) == 127;
  if (addrsize >= sizeof(*in6) && in6->sin6_family == AF_INET6)
    return IN6_IS_ADDR_LOOPBACK(&in6->sin6_addr) ||
           (IN6_IS_ADDR_V4MAPPED(&in6->sin6_addr) &&
            in6->sin6_addr.s6_addr[12] == 127);
  return false;
}

textwindows static int sys_connect_nt_impl(struct Fd *f, const void *addr,
                                           uint32_t addrsize,
                                           sigset_t waitmask) {
  if (__udg_nt(f))
    return __udg_connect_nt(f, addr, addrsize);
  if (__icmp_nt(f))
    return __icmp_connect_nt(f, addr, addrsize);

  // normalize unix socket filenames
  struct sockaddr_un sun;
  int abstract;
  if ((abstract = __fixsunpath(&sun, &addr, &addrsize)) == -1)
    return -1;
  // a listening unix socket is past connecting, as linux says
  if (f->family == AF_UNIX && f->listening)
    return einval();

  // the unspecified address is this host, and an ipv6 socket takes an
  // ipv4 address, as on linux
  struct sockaddr_storage fixed;
  addr = __inet_fixaddr_nt(f, addr, &addrsize, &fixed);
  int mismatch;
  if ((mismatch = __inet6_mismatch_nt(f, addr, addrsize))) {
    errno = mismatch;
    return -1;
  }

  // a datagram socket may connect again, and AF_UNSPEC disconnects it,
  // which winsock does for an address that's all zeroes
  if (f->type == SOCK_DGRAM) {
    struct sockaddr_storage ss;
    bool unspec = addrsize >= sizeof(uint16_t) &&
                  ((struct sockaddr *)addr)->sa_family == AF_UNSPEC;
    if (unspec) {
      bzero(&ss, sizeof(ss));
      ss.ss_family = __af2host(f->family);
      addr = &ss;
      addrsize = f->family == AF_INET6 ? sizeof(struct sockaddr_in6)
                                       : sizeof(struct sockaddr_in);
    } else {
      // winsock binds a socket itself when a send comes first, which
      // a bind of ours then finds done
      if (!f->isbound) {
        struct sockaddr_storage any = {0};
        any.ss_family = ((struct sockaddr *)addr)->sa_family;
        if (sys_bind_nt(f, &any, sizeof(any)) == -1 && errno != EINVAL)
          return -1;
        f->isbound = true;
      }
      addr = __sockaddr2nt(addr, addrsize, &ss);
    }
    if (WSAConnect(f->handle, addr, addrsize, 0, 0, 0, 0))
      return __winsockerr();
    __winsock_udp_connreset(f->handle, !unspec || __udp_recverr_nt(f));
    f->connecting = unspec ? UNCONNECTED : CONNECTED;
    f->soerror = 0;
    // linux unbinds a disconnected socket whose port was its own choice
    if (unspec && !f->portlocked && f->family != AF_UNIX)
      f->unnamed = true;
    else if (!unspec)
      f->unnamed = false;
    return 0;
  }

  // check if already connected. a nonblocking connect that finished
  // while poll() or SO_ERROR looked is reported once as a success, the
  // way linux answers the connect() that finds it done
  if (f->connecting == CONNECTED) {
    if (f->connreport) {
      f->connreport = false;
      return 0;
    }
    return eisconn();
  }

  // a nonblocking connect that failed is answered once, by the first
  // connect() after it, with the error if nobody took it yet and
  // ECONNABORTED otherwise, after which the socket may try again
  if (f->connecting == kSockFailed) {
    int err = __sock_take_error_nt(f);
    __connect_reset_nt(f, true);
    errno = err ? err : ECONNABORTED;
    return -1;
  }

  // a tcp connect to port 0 gets a reset on linux; winsock refuses the
  // address instead
  if (__inet_stream_nt(f) && addrsize >= sizeof(struct sockaddr_in) &&
      !((const struct sockaddr_in *)addr)->sin_port)
    return econnrefused();

  // winsock requires bind() be called beforehand
  if (!f->isbound) {
    // don't use `= {0}` since gcc15+ only zeroes a union's first member
    struct sockaddr_storage ss;
    bzero(&ss, sizeof(ss));
    ss.ss_family = ((struct sockaddr *)addr)->sa_family;
    if (sys_bind_nt(f, &ss, sizeof(ss)) == -1)
      return -1;
  }

  // windows answers a reset to the syn of a loopback connect by trying
  // again, for two seconds, where linux refuses it at once. with nobody
  // listening there the syn goes once; a listener whose backlog is full
  // gets it again, as on linux
  if (__inet_stream_nt(f) && f->connecting == UNCONNECTED &&
      IsLoopback(addr, addrsize) &&
      !__tcp_listening_nt(((const struct sockaddr_in *)addr)->sin_port,
                          ((const struct sockaddr *)addr)->sa_family ==
                                  AF_INET6 &&
                              !IN6_IS_ADDR_V4MAPPED(
                                  &((const struct sockaddr_in6 *)addr)
                                       ->sin6_addr))) {
    struct {
      uint16_t Rtt;
      uint8_t MaxSynRetransmissions;
    } rto = {0xffff, 0xfe};  // unspecified rtt, no syn retransmissions
    uint32_t got, out;
    WSAIoctl(f->handle, 0x98000011 /* SIO_TCP_INITIAL_RTO */, &rto,
             sizeof(rto), &out, 0, &got, 0, 0);
  }

  struct sockaddr_storage ss;
  addr = __sockaddr2nt(addr, addrsize, &ss);

  if (f->connecting == UNCONNECTED) {

    // make sure winsock is in non-blocking mode
    uint32_t mode = 1;
    if (__imp_ioctlsocket(f->handle, __ioctl2host(FIONBIO), &mode))
      return __winsockerr();

    // perform non-blocking connect. a unix stream leaves a note for the
    // server first, and connects under a lock so the notes of this
    // process are in the order the kernel sees the connections
    bool isunix = f->family == AF_UNIX;
    if (isunix) {
      // a stream connecting to a seqpacket listener, or the other way
      // round, is refused the way linux words it
      int t = __peer_listener_type_nt(addr, addrsize);
      if (t && t != f->type)
        return abstract == 1 ? econnrefused() : eprototype();
    }
    if (isunix)
      __peer_connect_lock_nt();
    __peer_connect_nt(f, addr, addrsize);
    int connected = WSAConnect(f->handle, addr, addrsize, 0, 0, 0, 0);
    uint32_t err = connected ? WSAGetLastError() : 0;
    if (isunix)
      __peer_connect_unlock_nt();
    if (!connected) {
      f->connecting = CONNECTED;
      return 0;
    }

    // check for errors
    switch (err) {
      case WSAEISCONN:
        f->connecting = CONNECTED;
        return eisconn();
      case WSAEALREADY:
        f->connecting = CONNECTING;
        break;
      case WSAEWOULDBLOCK:
        break;
      default:
        __peer_unref_nt(f);
        __connect_reset_nt(f, true);
        errno = __winerrno(err);
        if (isunix && !abstract && errno == EINVAL)
          __unix_connect_path_errno_nt(&sun);
        return -1;
    }

    // a unix connect to a listener with room in its backlog completes
    // before linux returns from connect(), a nonblocking one as well.
    // afunix wants a moment, which is given here, so the caller never
    // sees EINPROGRESS for what linux would have done at once
    if (isunix && (f->flags & O_NONBLOCK) && err == WSAEWOULDBLOCK) {
      for (int i = 0; i < 100; ++i) {
        struct NtFdSet wr = {1, {f->handle}};
        struct NtFdSet ex = {1, {f->handle}};
        struct NtTimeval tv = {0, 10000};
        int ready = __imp_select(1, 0, &wr, &ex, &tv);
        if (ready == -1)
          return __winsockerr();
        if (!ready)
          continue;
        if (ex.fd_count) {
          int e;
          uint32_t len = sizeof(e);
          if (__imp_getsockopt(f->handle, __host_SOL_SOCKET, __host_SO_ERROR,
                               &e, &len) == -1)
            return __winsockerr();
          __peer_unref_nt(f);
          __connect_reset_nt(f, false);
          errno = e ? __winerrno(e) : EIO;
          return -1;
        }
        f->connecting = CONNECTED;
        __sockopt_replay(f);
        return 0;
      }
    }

    // handle non-blocking
    if (f->flags & O_NONBLOCK) {
      if (f->connecting == UNCONNECTED) {
        f->connecting = CONNECTING;
        return einprogress();
      } else {
        return ealready();
      }
    } else {
      f->connecting = CONNECTING;
    }
  } else if ((f->flags & O_NONBLOCK) && __inet_stream_nt(f)) {
    // a connect still in progress, asked about again
    if (__connect_failed_nt(f)) {
      int err = __sock_take_error_nt(f);
      __connect_reset_nt(f, true);
      errno = err ? err : ECONNABORTED;
      return -1;
    }
    if (f->connecting == CONNECTED)
      return 0;
    return ealready();
  }

  for (;;) {

    // check for signals and thread cancelation
    // connect() will restart if SA_RESTART is used
    if (!(f->flags & O_NONBLOCK))
      if (__sigcheck(waitmask, true) == -1)
        return -1;

    //
    // "Use select to determine the completion of the connection request
    //  by checking if the socket is writable."
    //
    //                  —Quoth MSDN § WSAConnect function
    //
    // "If a socket is processing a connect call (nonblocking), failure
    //  of the connect attempt is indicated in exceptfds (application
    //  must then call getsockopt SO_ERROR to determine the error value
    //  to describe why the failure occurred). This document does not
    //  define which other errors will be included."
    //
    //                  —Quoth MSDN § select function
    //
    struct NtFdSet wrfds;
    struct NtFdSet exfds;
    struct NtTimeval timeout;
    wrfds.fd_count = 1;
    wrfds.fd_array[0] = f->handle;
    exfds.fd_count = 1;
    exfds.fd_array[0] = f->handle;
    if (f->flags & O_NONBLOCK) {
      timeout.tv_sec = 0;
      timeout.tv_usec = 0;
    } else {
      timeout.tv_sec = POLL_INTERVAL_MS / 1000;
      timeout.tv_usec = POLL_INTERVAL_MS % 1000 * 1000;
    }
    int ready = __imp_select(1, 0, &wrfds, &exfds, &timeout);
    if (ready == -1)
      return __winsockerr();

    // check if we still need more time
    if (!ready) {
      if (f->flags & O_NONBLOCK) {
        return etimedout();
      } else {
        continue;
      }
    }

    // check if connect failed. a blocking connect that fails leaves
    // the socket unconnected, as on linux, where a nonblocking one
    // left in progress fails on its own, see inetsock-nt.c
    if (exfds.fd_count) {
      int err;
      uint32_t len = sizeof(err);
      if (__imp_getsockopt(f->handle, __host_SOL_SOCKET, __host_SO_ERROR, &err,
                           &len) == -1)
        return __winsockerr();
      if (!err)
        return eio();  // should be impossible
      __peer_unref_nt(f);
      if (!(f->flags & O_NONBLOCK))
        __connect_reset_nt(f, true);
      errno = __winerrno(err);
      return -1;
    }

    // handle successful connection
    if (!wrfds.fd_count)
      return eio();  // should be impossible
    f->connecting = CONNECTED;
    __sockopt_replay(f);
    return 0;
  }
}

textwindows int sys_connect_nt(struct Fd *f, const void *addr,
                               uint32_t addrsize) {
  int rc;
  BLOCK_SIGNALS;
  rc = sys_connect_nt_impl(f, addr, addrsize, _SigMask);
  if (__inet_stream_nt(f))
    __connect_share_nt(f);
  ALLOW_SIGNALS;
  return rc;
}

#endif /* __x86_64__ */
