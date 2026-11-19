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
#include "libc/calls/struct/timeval.h"
#include "libc/cosmotime.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/nt/errors.h"
#include "libc/nt/struct/linger.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/nt/winsock.h"
#include "libc/sock/internal.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/linger.h"
#include "libc/sock/syscall_fd.internal.h"
#include "libc/macros.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/so.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/ipproto.h"
#include "libc/sysv/consts/ip.h"
#include "libc/sysv/consts/ipv6.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/consts/sol.h"
#include "libc/sysv/consts/tcp.h"
#include "libc/sysv/consts/udp.h"
#include "libc/sysv/errfuns.h"

#define UDP_RECV_MAX_COALESCED_SIZE_NT 3
#include "libc/sysv/errno.h"
#if SupportsWindows()

// winsock's own SOL_SOCKET options that the translation table doesn't
// name, since linux's SO_REUSEADDR goes to SO_EXCLUSIVEADDRUSE there
#define kNtSoReuseaddr        0x0004
#define kNtSoExclusiveaddruse (~0x0004)

__msabi extern typeof(__sys_getsockopt_nt) *const __imp_getsockopt;

__HOSTCONST(int, SOL_SOCKET);
__HOSTCONST(int, SO_ERROR);

// the options whose value is one int, which linux lets a short buffer
// take part of
textwindows static bool getsockopt_nt_integer(int level, int optname) {
  if (level == SOL_TCP)
    switch (optname) {
      case TCP_INFO:
      case TCP_CONGESTION:
      case TCP_MD5SIG:
      case TCP_REPAIR_OPTIONS:
      case TCP_CC_INFO:
      case TCP_SAVED_SYN:
      case TCP_ULP:
        return false;
      default:
        return true;
    }
  if (level == SOL_SOCKET)
    switch (optname) {
      case SO_LINGER:
      case SO_RCVTIMEO:
      case SO_SNDTIMEO:
      case SO_PEERCRED:
      case SO_BINDTODEVICE:
      case SO_ATTACH_FILTER:
      case SO_DETACH_FILTER:
        return false;
      default:
        return true;
    }
  return false;
}

textwindows int sys_getsockopt_nt(struct Fd *fd, int level, int optname,
                                  void *out_opt_optval,
                                  uint32_t *inout_optlen) {
  uint64_t ms;
  uint32_t in_optlen;
  struct linger_nt linger;

  // linux's ip_getsockopt() says so of an ipv6 option on ipv4
  if (level == SOL_IPV6 && fd->family == AF_INET)
    return eopnotsupp();

  // linux's keepalive defaults, where winsock's are 1 second and 10
  if (level == SOL_TCP && __inet_stream_nt(fd) &&
      ((optname == TCP_KEEPCNT && !fd->keepcntset) ||
       (optname == TCP_KEEPINTVL && !fd->keepintvlset))) {
    if (!out_opt_optval || !inout_optlen)
      return efault();
    int v = optname == TCP_KEEPCNT ? 9 : 75;
    uint32_t n = MIN(*inout_optlen, sizeof(v));
    memcpy(out_opt_optval, &v, n);
    *inout_optlen = n;
    return 0;
  }

  if (out_opt_optval && inout_optlen) {
    in_optlen = *inout_optlen;
  } else {
    in_optlen = 0;
  }

  // linux copies as much of an integer option as the buffer holds and
  // says so, where winsock wants the whole of it
  if (in_optlen && in_optlen < sizeof(int) &&
      getsockopt_nt_integer(level, optname)) {
    int v;
    uint32_t len = sizeof(v);
    if (sys_getsockopt_nt(fd, level, optname, &v, &len) == -1)
      return -1;
    memcpy(out_opt_optval, &v, in_optlen);
    *inout_optlen = in_optlen;
    return 0;
  }

  // a unix socket's generic options live in the descriptor, and so do
  // the ones of an inet socket that linux has and winsock doesn't
  if (fd->family == AF_UNIX || fd->family == AF_INET ||
      fd->family == AF_INET6) {
    int rc = __unix_getsockopt_nt(fd, level, optname, out_opt_optval,
                                  inout_optlen);
    if (rc != -2)
      return rc;
    rc = __inet_sockopt_get_nt(fd, level, optname, out_opt_optval,
                               inout_optlen);
    if (rc != -2)
      return rc;
  }

  int parked;
  if (in_optlen >= sizeof(int) &&
      __sockopt_lookup(fd->handle, level, optname, &parked)) {
    *(int *)out_opt_optval = parked;
    *inout_optlen = sizeof(int);
    return 0;
  }

  // linux's multicast ttl and loop defaults, which a tcp socket has
  // too, where winsock refuses them
  if (level == SOL_IP &&
      (optname == IP_MULTICAST_TTL || optname == IP_MULTICAST_LOOP) &&
      in_optlen >= sizeof(int)) {
    *(int *)out_opt_optval = 1;
    *inout_optlen = sizeof(int);
    return 0;
  }

  // the options kept only for getsockopt(), see setsockopt-nt.c, off
  if (((level == SOL_IP &&
        (optname == IP_RECVORIGDSTADDR || optname == IP_RECVERR)) ||
       (level == SOL_IPV6 &&
        (optname == IPV6_RECVORIGDSTADDR || optname == IPV6_RECVERR))) &&
      in_optlen >= sizeof(int)) {
    // an ipv4 socket has no ipv6 options on linux
    if (level == SOL_IPV6 && fd->family != AF_INET6)
      return eopnotsupp();
    *(int *)out_opt_optval = 0;
    *inout_optlen = sizeof(int);
    return 0;
  }

  // UDP_GRO is on when winsock has a coalescing size, see setsockopt-nt.c
  if (level == SOL_UDP && optname == UDP_GRO) {
    uint32_t coalesced = 0, len = sizeof(coalesced);
    if (fd->type != SOCK_DGRAM)
      return enoprotoopt();
    if (in_optlen < sizeof(int))
      return einval();
    if (__imp_getsockopt(fd->handle, IPPROTO_UDP, UDP_RECV_MAX_COALESCED_SIZE_NT,
                         &coalesced, &len) == -1)
      return __winsockerr();
    *(int *)out_opt_optval = !!coalesced;
    *inout_optlen = sizeof(int);
    return 0;
  }

  // a datagram socket's SO_REUSEADDR as set, where winsock's own one
  // stands for SO_REUSEPORT as well, see setsockopt-nt.c
  if (level == SOL_SOCKET && optname == SO_REUSEADDR &&
      fd->type == SOCK_DGRAM) {
    if (in_optlen < sizeof(int))
      return einval();
    *(int *)out_opt_optval = fd->reuseaddr;
    *inout_optlen = sizeof(int);
    return 0;
  }

  if (level == SOL_SOCKET && optname == SO_REUSEPORT) {
    if (in_optlen < sizeof(int))
      return einval();
    *(int *)out_opt_optval = fd->reuseport;
    *inout_optlen = sizeof(int);
    return 0;
  }

  if (level == SOL_SOCKET && optname == SO_TYPE) {
    if (in_optlen < sizeof(int))
      return einval();
    *(int *)out_opt_optval = fd->type;
    *inout_optlen = sizeof(int);
    return 0;
  }

  if (level == SOL_SOCKET && (optname == SO_DOMAIN || optname == SO_PROTOCOL)) {
    if (in_optlen < sizeof(int))
      return einval();
    int v = fd->family;
    if (optname == SO_PROTOCOL) {
      v = fd->protocol;
      if (!v && (fd->family == AF_INET || fd->family == AF_INET6))
        v = fd->type == SOCK_STREAM  ? IPPROTO_TCP
            : fd->type == SOCK_DGRAM ? IPPROTO_UDP
                                     : 0;
    }
    *(int *)out_opt_optval = v;
    *inout_optlen = sizeof(int);
    return 0;
  }
  if (level == SOL_SOCKET && optname == SO_ERROR) {
    if (in_optlen < sizeof(int))
      return einval();
    int err;
    uint32_t len = sizeof(err);
    // an inet socket's error is reported once, as on linux, and a
    // failed connect's stays with winsock for good: see inetsock-nt.c
    if (__inet_nt(fd)) {
      if (fd->connecting == kSockConnecting)
        __connect_failed_nt(fd);
      if (fd->type == SOCK_DGRAM)
        __udp_pending_error_nt(fd);
      __tcp_reset_check_nt(fd);
      if (fd->soerror ||
          (fd->type == SOCK_STREAM && fd->connecting != kSockConnected)) {
        *(int *)out_opt_optval = __sock_take_error_nt(fd);
        *inout_optlen = sizeof(int);
        return 0;
      }
    }
    if (__imp_getsockopt(fd->handle, __host_SOL_SOCKET, __host_SO_ERROR, &err,
                         &len) == -1)
      return __winsockerr();
    err = __errno_windows2linux(err);
    // a unix stream reset under a listener that closed, which winsock
    // tells a receive only
    if (!err && __scm_stream_nt(fd))
      err = __scm_pending_error_nt(fd);
    *(int *)out_opt_optval = err;
    *inout_optlen = sizeof(int);
    return 0;
  }

  if (level == SOL_SOCKET &&
      (optname == SO_RCVTIMEO || optname == SO_SNDTIMEO)) {
    if (in_optlen < sizeof(struct timeval))
      return einval();
    if (optname == SO_RCVTIMEO) {
      ms = fd->rcvtimeo;
    } else {
      ms = fd->sndtimeo;
    }
    *(struct timeval *)out_opt_optval = timeval_frommillis(ms);
    *inout_optlen = sizeof(struct timeval);
    return 0;
  }

  int hopt = __sockopt2host(level, optname);
  if (!hopt)
    return enoprotoopt();

  // TODO(jart): Use WSAIoctl?
  if (__imp_getsockopt(fd->handle, __sol2host(level), hopt, out_opt_optval,
                       inout_optlen) == -1) {
    // an ipv6 socket bound to an ipv4-mapped address has no ipv6
    // options in winsock; linux answers them unset
    if (WSAGetLastError() == WSAEINVAL && level == SOL_IPV6 &&
        fd->family == AF_INET6 && in_optlen >= sizeof(int) &&
        __sock_v4mapped_nt(fd)) {
      *(int *)out_opt_optval = 0;
      *inout_optlen = sizeof(int);
      return 0;
    }
    return __winsockerr();
  }

  if (__is_pmtudisc(level, optname) && *inout_optlen >= sizeof(int))
    *(int *)out_opt_optval = __pmtudisc2linux_nt(*(int *)out_opt_optval);

  if (level == SOL_SOCKET) {
    if (optname == SO_LINGER && in_optlen == sizeof(struct linger)) {
      linger = *(struct linger_nt *)out_opt_optval;
      ((struct linger *)out_opt_optval)->l_onoff = !!linger.l_onoff;
      ((struct linger *)out_opt_optval)->l_linger = linger.l_linger;
      *inout_optlen = sizeof(struct linger);
    }
  }

  if (in_optlen == 4 && *inout_optlen == 1) {
    // handle cases like this
    // getsockopt(8, SOL_TCP, TCP_FASTOPEN, [u"☺"], [1]) → 0
    int32_t wut = *(signed char *)out_opt_optval;
    memcpy(out_opt_optval, &wut, 4);
    *inout_optlen = 4;
  }

  return 0;
}

#endif /* __x86_64__ */
