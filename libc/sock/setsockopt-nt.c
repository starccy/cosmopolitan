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
#include "libc/calls/struct/timeval.h"
#include "libc/cosmotime.h"
#include "libc/dce.h"
#include "libc/sysv/consts/af.h"
#include "libc/intrin/fds.h"
#include "libc/nt/errors.h"
#include "libc/nt/struct/linger.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/nt/winsock.h"
#include "libc/sock/ifname.h"
#include "libc/sock/internal.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/ifreq.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/tcp.h"
#include "libc/sock/struct/linger.h"
#include "libc/sock/syscall_fd.internal.h"
#include "libc/stdio/sysparam.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/ip.h"
#include "libc/sysv/consts/ipproto.h"
#include "libc/sysv/consts/ipv6.h"
#include "libc/sysv/consts/so.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/consts/sol.h"
#include "libc/sysv/consts/udp.h"
#include "libc/sysv/errfuns.h"

#define UDP_RECV_MAX_COALESCED_SIZE_NT 3
#if SupportsWindows()

// winsock's own SOL_SOCKET options that the translation table doesn't
// name, since linux's SO_REUSEADDR goes to SO_EXCLUSIVEADDRUSE there
#define kNtSoReuseaddr        0x0004
#define kNtSoExclusiveaddruse (~0x0004)

__msabi extern typeof(__sys_setsockopt_nt) *const __imp_setsockopt;
__msabi extern typeof(__sys_getsockopt_nt) *const __imp_getsockopt;

// options linux takes that winsock refuses with WSAEINVAL, while the
// socket already is the way they ask for
textwindows static bool setsockopt_nt_moot(struct Fd *fd, int level,
                                           int optname, const void *optval,
                                           uint32_t optlen) {
  // an ipv4 option on an ipv6 socket: winsock refuses them unless the
  // socket is bound to an ipv4-mapped address, and then refuses the
  // ipv6 ones. linux takes them all
  if (level == SOL_IP && fd->family == AF_INET6)
    return true;
  if (level == SOL_IPV6 && fd->family == AF_INET6 && __sock_v4mapped_nt(fd))
    return true;
  uint32_t v = 0, len = sizeof(v);
  // IPV6_DONTFRAG after IPV6_MTU_DISCOVER, which decides the bit
  if (level == SOL_IPV6 && optname == IPV6_DONTFRAG && optval &&
      optlen >= sizeof(int) &&
      !__imp_getsockopt(fd->handle, IPPROTO_IPV6,
                        __sockopt2host(SOL_IPV6, IPV6_MTU_DISCOVER), &v,
                        &len) &&
      v)
    return !!*(const int *)optval == (v != __pmtudisc2nt(IP_PMTUDISC_DONT));
  return false;
}

textwindows int sys_setsockopt_nt(struct Fd *fd, int level, int optname,
                                  const void *optval, uint32_t optlen) {

  // an ipv4 socket has no ipv6 options on linux
  if (level == SOL_IPV6 && fd->family == AF_INET)
    return enoprotoopt();

  // linux's ranges for the keepalive times and count
  if (level == SOL_TCP && __inet_stream_nt(fd) &&
      (optname == TCP_KEEPIDLE || optname == TCP_KEEPINTVL ||
       optname == TCP_KEEPCNT)) {
    if (!optval)
      return efault();
    if (optlen < sizeof(int))
      return einval();
    int v = *(const int *)optval;
    if (v < 1 || v > (optname == TCP_KEEPCNT ? 127 : 32767))
      return einval();
    if (optname == TCP_KEEPCNT)
      fd->keepcntset = true;
    if (optname == TCP_KEEPINTVL)
      fd->keepintvlset = true;
  }

  // every SOL_PACKET option is either already true of an SIO_RCVALL
  // capture (promiscuous mode) or a tuning knob with no nt counterpart
  // (fanout, ring buffers); failing them would abort a capture that's
  // about to work
  if (fd->family == AF_PACKET && level == SOL_PACKET)
    return 0;

  // a unix socket's generic options live in the descriptor, and so do
  // the ones of an inet socket that linux has and winsock doesn't
  if (fd->family == AF_UNIX || fd->family == AF_INET ||
      fd->family == AF_INET6) {
    int rc = __unix_setsockopt_nt(fd, level, optname, optval, optlen);
    if (rc != -2)
      return rc;
    rc = __inet_sockopt_set_nt(fd, level, optname, optval, optlen);
    if (rc != -2)
      return rc;
  }

  // socket read/write timeouts
  // timeout of zero means wait forever (default)
  if (level == SOL_SOCKET &&
      (optname == SO_RCVTIMEO || optname == SO_SNDTIMEO)) {
    if (!optval)
      return einval();
    if (optlen < sizeof(struct timeval))
      return einval();
    const struct timeval *tv = optval;
    // linux refuses microseconds out of range, takes a negative count
    // of seconds as "don't wait", and never rounds a short wait to none
    if (tv->tv_usec < 0 || tv->tv_usec >= 1000000)
      return edom();
    int64_t ms = timeval_tomillis(*tv);
    if (tv->tv_sec < 0 || (!ms && tv->tv_usec))
      ms = 1;
    if (ms > -1u)
      ms = -1u;
    if (optname == SO_RCVTIMEO)
      fd->rcvtimeo = ms;
    if (optname == SO_SNDTIMEO)
      fd->sndtimeo = ms;
    return 0;  // we want to handle this on our own
  }

  // linux's ip_mreqn names the interface by index, which wins over its
  // address; winsock's ip_mreq takes an index written as 0.0.0.x
  struct {
    uint32_t multiaddr, iface;
  } mr;
  if (level == SOL_IP && optval && optlen >= 12 &&
      (optname == IP_ADD_MEMBERSHIP || optname == IP_DROP_MEMBERSHIP)) {
    const struct {
      uint32_t multiaddr, address;
      int ifindex;
    } *mn = optval;
    mr.multiaddr = mn->multiaddr;
    mr.iface = mn->ifindex ? htonl(mn->ifindex) : mn->address;
    optval = &mr;
    optlen = sizeof(mr);
  }

  // how to make close() a blocking i/o call lool
  union {
    uint32_t millis;
    struct linger_nt linger;
  } u;
  if (level == SOL_SOCKET &&             //
      optname == SO_LINGER && optval &&  //
      optlen == sizeof(struct linger)) {
    const struct linger *linger = optval;
    u.linger.l_onoff = linger->l_onoff;
    u.linger.l_linger = MIN(0xFFFF, MAX(0, linger->l_linger));
    optval = &u.linger;
    optlen = sizeof(u.linger);
  }

  // winsock binds a socket to an interface by index, with IP_UNICAST_IF
  // in network byte order for ipv4 and IPV6_UNICAST_IF for ipv6, which
  // a dual-stack socket needs both of
  if (level == SOL_SOCKET && optname == SO_BINDTODEVICE) {
    char name[IFNAMSIZ] = {0};
    uint32_t idx = 0, idx4;
    if (optval)
      memcpy(name, optval, MIN(optlen, sizeof(name) - 1));
    if (*name && !(idx = if_nametoindex(name)))
      return enodev();
    idx4 = htonl(idx);
    if (fd->family == AF_INET6) {
      if (__imp_setsockopt(fd->handle, IPPROTO_IPV6, 31, &idx, sizeof(idx)) ==
          -1)
        return __winsockerr();
      __imp_setsockopt(fd->handle, IPPROTO_IP, 31, &idx4, sizeof(idx4));
      return 0;
    }
    if (__imp_setsockopt(fd->handle, IPPROTO_IP, 31, &idx4, sizeof(idx4)) == -1)
      return __winsockerr();
    return 0;
  }

  // linux's SO_REUSEADDR lets datagram sockets share a port, which is
  // what winsock's option of that name does. a stream socket asks it
  // for the port back after TIME_WAIT, which winsock gives anyway, so
  // the table turns it into SO_EXCLUSIVEADDRUSE and a second listener
  // is refused like on linux. SO_REUSEPORT lets either kind share, and
  // winsock's SO_REUSEADDR is the nearest it has, so it replaces the
  // exclusive mark a stream socket may already carry
  if (level == SOL_SOCKET &&
      (optname == SO_REUSEADDR || optname == SO_REUSEPORT)) {
    if (!optval || optlen < sizeof(int))
      return einval();
    int on = !!*(const int *)optval;
    int off = 0;
    if (optname == SO_REUSEPORT)
      fd->reuseport = on;
    else
      fd->reuseaddr = on;
    if (optname == SO_REUSEADDR && fd->type != SOCK_DGRAM) {
      if (!fd->reuseport)
        goto table;
      return 0;
    }
    if (on)
      __imp_setsockopt(fd->handle, __sol2host(SOL_SOCKET),
                       kNtSoExclusiveaddruse, &off, sizeof(off));
    on = fd->reuseport || (fd->type == SOCK_DGRAM && fd->reuseaddr);
    if (__imp_setsockopt(fd->handle, __sol2host(SOL_SOCKET), kNtSoReuseaddr,
                         &on, sizeof(on)) == -1)
      return __winsockerr();
    return 0;
  }
table:

  // linux checks a multicast ttl, -1 for its default of 1 and 0 to 255
  // otherwise, takes it or the loop flag as a byte too, and answers
  // getsockopt() with what was set, which winsock doesn't always
  if (level == SOL_IP &&
      (optname == IP_MULTICAST_TTL || optname == IP_MULTICAST_LOOP ||
       optname == IP_PKTINFO)) {
    if (!optval || !optlen)
      return einval();
    int v = optlen >= sizeof(int) ? *(const int *)optval
                                  : *(const uint8_t *)optval;
    if (optname == IP_MULTICAST_TTL) {
      if (v == -1)
        v = 1;
      if (v < 0 || v > 255)
        return einval();
    } else {
      v = !!v;
    }
    uint32_t w = v;
    // winsock refuses an ipv4 option on an ipv6 socket unless it's bound
    // to an ipv4-mapped address, where linux takes them all, so a
    // refused value is only remembered. IP_MULTICAST_LOOP is only
    // remembered too: linux's is the sender's, and stops its packets
    // reaching local members; winsock's is the receiver's, and turned
    // off there drops what any local sender looped back
    if (optname != IP_MULTICAST_LOOP &&
        __imp_setsockopt(fd->handle, __sol2host(level),
                         __sockopt2host(level, optname), &w, sizeof(w)) == -1 &&
        fd->family != AF_INET6)
      return __winsockerr();
    __sockopt_park(fd->handle, level, optname, v);
    return 0;
  }

  // options winsock has nothing for, kept for getsockopt(): the
  // original destination comes with no message here; for IP_RECVERR /
  // IPV6_RECVERR on UDP, keep ICMP errors enabled so poll/epoll can
  // report POLLERR/EPOLLERR (the error queue itself stays empty)
  if ((level == SOL_IP &&
       (optname == IP_RECVORIGDSTADDR || optname == IP_RECVERR)) ||
      (level == SOL_IPV6 &&
       (optname == IPV6_RECVORIGDSTADDR || optname == IPV6_RECVERR))) {
    // an ipv4 socket has no ipv6 options on linux
    if (level == SOL_IPV6 && fd->family != AF_INET6)
      return enoprotoopt();
    if (!optval || optlen < sizeof(int))
      return einval();
    int on = !!*(const int *)optval;
    __sockopt_park(fd->handle, level, optname, on);
    if ((optname == IP_RECVERR || optname == IPV6_RECVERR) &&
        fd->type == SOCK_DGRAM) {
      bool want = fd->connecting == kSockConnected || __udp_recverr_nt(fd);
      __winsock_udp_connreset(fd->handle, want);
    }
    return 0;
  }

  // linux's UDP_GRO is a boolean; winsock coalesces up to a byte count
  // given with UDP_RECV_MAX_COALESCED_SIZE, which only WSARecvMsg()
  // honors. the coalesced size comes back as UDP_COALESCED_INFO and
  // cmsg-nt.c turns it into linux's UDP_GRO control message
  uint32_t coalesced;
  if (level == SOL_UDP && optname == UDP_GRO) {
    if (fd->type != SOCK_DGRAM)
      return enoprotoopt();
    if (!optval || optlen < sizeof(int))
      return einval();
    coalesced = *(const int *)optval ? 65535 : 0;
    if (__imp_setsockopt(fd->handle, IPPROTO_UDP, UDP_RECV_MAX_COALESCED_SIZE_NT,
                         &coalesced, sizeof(coalesced)) == -1)
      return __winsockerr();
    return 0;
  }

  int pmtud;
  if (__is_pmtudisc(level, optname) && optval && optlen >= sizeof(int)) {
    pmtud = __pmtudisc2nt(*(const int *)optval);
    optval = &pmtud;
    optlen = sizeof(pmtud);
  }

  int hopt = __sockopt2host(level, optname);
  if (!hopt)
    return enoprotoopt();
  if (__imp_setsockopt(fd->handle, __sol2host(level), hopt, optval, optlen) !=
      -1)
    return 0;
  int err = WSAGetLastError();
  if (err == WSAEINVAL &&
      setsockopt_nt_moot(fd, level, optname, optval, optlen))
    return 0;
  // joining a group the socket is already in is WSAEINVAL here and
  // EADDRINUSE on linux. a group address that isn't multicast is the
  // other way to get WSAEINVAL out of a join, so only a real one counts
  if (err == WSAEINVAL && optval &&
      ((level == SOL_IP && optname == IP_ADD_MEMBERSHIP && optlen >= 8 &&
        (*(const uint8_t *)optval & 0xf0) == 0xe0) ||
       (level == SOL_IPV6 && optname == IPV6_JOIN_GROUP && optlen >= 20 &&
        *(const uint8_t *)optval == 0xff)))
    return eaddrinuse();
  // a join on an address that's no interface's is ENODEV on linux
  if (err == WSAEADDRNOTAVAIL && level == SOL_IP &&
      optname == IP_ADD_MEMBERSHIP)
    return enodev();
  WSASetLastError(err);
  if (WSAGetLastError() == WSAEINVAL && fd->connecting == 1 && optval &&
      optlen == sizeof(int) &&
      __sockopt_park(fd->handle, level, optname, *(const int *)optval))
    return 0;
  return __winsockerr();
}

#endif /* __x86_64__ */
