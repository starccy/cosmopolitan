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
#include "libc/nt/thunk/msabi.h"
#include "libc/nt/winsock.h"
#include "libc/sock/internal.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/consts/ipproto.h"
#include "libc/sysv/consts/ipv6.h"
#include "libc/sysv/consts/sol.h"
#include "libc/sysv/consts/so.h"
#if SupportsWindows()
#include "libc/calls/state.internal.h"
#include "libc/dce.h"
#include "libc/sock/yoink.inc"
#include "libc/sysv/pib.h"

// ioctl(SIOCGIFCONFIG) for Windows need to access the following
// functions through weak reference. This ensure those symbols are not
// stripped during final link.
__static_yoink("GetAdaptersAddresses");
__static_yoink("tprecode16to8");
// close() marks a unix stream shut with data unread for its peer
__static_yoink("__unix_close_unread_nt");

__msabi extern typeof(__sys_setsockopt_nt) *const __imp_setsockopt;

// winsock starts an af_unix socket with 64 KB buffers; linux's default is
// 212992
textwindows void __unix_bufsize_nt(int64_t h) {
  uint32_t v = 212992;
  __imp_setsockopt(h, __sol2host(SOL_SOCKET),
                   __sockopt2host(SOL_SOCKET, SO_SNDBUF), &v, sizeof(v));
  __imp_setsockopt(h, __sol2host(SOL_SOCKET),
                   __sockopt2host(SOL_SOCKET, SO_RCVBUF), &v, sizeof(v));
}

textwindows int sys_socket_nt(int family, int type, int protocol) {
  int64_t h;
  int fd, oflags, truetype;
  if (family == AF_PACKET)
    return sys_socket_packet_nt(type, protocol);
  fd = __reservefd(-1);
  if (fd == -1)
    return -1;
  truetype = type & ~(SOCK_CLOEXEC | SOCK_NONBLOCK);
  // linux makes a unix SOCK_RAW socket a datagram socket
  if (family == AF_UNIX && truetype == SOCK_RAW) {
    truetype = SOCK_DGRAM;
    type = (type & (SOCK_CLOEXEC | SOCK_NONBLOCK)) | SOCK_DGRAM;
  }
  __winsock_warmup_nt();
  if (family == AF_UNIX && truetype == SOCK_DGRAM) {
    if (__udg_socket_nt(fd, type, protocol) == -1) {
      __releasefd(fd);
      return -1;
    }
    return fd;
  }
  // afunix has no SOCK_SEQPACKET: one is a stream socket whose every
  // message goes out as a frame, see scmrights-nt.c
  int hosttype = truetype;
  if (family == AF_UNIX && truetype == SOCK_SEQPACKET)
    hosttype = SOCK_STREAM;
  // a ping socket is a udp socket here, see icmp-nt.c
  int hostproto = protocol, icmp = 0;
  if (truetype == SOCK_DGRAM &&
      ((family == AF_INET && protocol == IPPROTO_ICMP) ||
       (family == AF_INET6 && protocol == IPPROTO_ICMPV6))) {
    icmp = family == AF_INET ? 4 : 6;
    hostproto = IPPROTO_UDP;
  }
  if ((h = WSASocket(__af2host(family), hosttype, hostproto, NULL, 0,
                     kNtWsaFlagOverlapped)) != -1) {
    oflags = O_RDWR;
    if (type & SOCK_CLOEXEC)
      oflags |= O_CLOEXEC;
    if (type & SOCK_NONBLOCK)
      oflags |= O_NONBLOCK;
    __get_pib()->fds.p[fd].family = family;
    __get_pib()->fds.p[fd].type = truetype;
    __get_pib()->fds.p[fd].protocol = protocol;
    __get_pib()->fds.p[fd].credpid = __get_pib()->pid;
    __get_pib()->fds.p[fd].kind = kFdSocket;
    __get_pib()->fds.p[fd].flags = oflags;
    __get_pib()->fds.p[fd].mode = 0140777;
    __get_pib()->fds.p[fd].handle = h;
    __get_pib()->fds.p[fd].nticmp = icmp;
    __get_pib()->fds.p[fd].icmpconn = false;
    __get_pib()->fds.p[fd].was_created_during_vfork = __vforked;
    if (truetype == SOCK_DGRAM)
      __winsock_udp_connreset(h, false);
    if (family == AF_UNIX)
      __unix_bufsize_nt(h);
    // winsock makes them ipv6 only; linux takes ipv4 on them too
    if (family == AF_INET6) {
      uint32_t v = 0;
      __imp_setsockopt(h, IPPROTO_IPV6, __sockopt2host(SOL_IPV6, IPV6_V6ONLY),
                       &v, sizeof(v));
    }
    return fd;
  } else {
    __releasefd(fd);
    return __winsockerr();
  }
}

#endif /* __x86_64__ */
