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
#include "libc/calls/internal.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/struct/timeval.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/describeflags.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/strace.h"
#include "libc/nt/winsock.h"
#include "libc/sock/internal.h"
#include "libc/sock/sock.h"
#include "libc/sock/ifname.h"
#include "libc/sock/struct/ifreq.h"
#include "libc/stdio/sysparam.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/ipproto.h"
#include "libc/sock/struct/ip_mreq.h"
#include "libc/sysv/consts/so.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/consts/sio.h"
#include "libc/sock/struct/sockaddr.internal.h"
#include "libc/sock/syscall_fd.internal.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/ip.h"
#include "libc/sysv/consts/ipv6.h"
#include "libc/sysv/consts/sol.h"
#include "libc/sysv/consts/so.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"

// xnu refuses ipv4 options on an ipv6 socket, dual-stack or not, where
// linux applies them to the ipv4 traffic; say the socket lacks them
static void setsockopt_xnu_ipv4_on_ipv6(int fd, int level) {
  union sockaddr_storage_bsd ss;
  uint32_t len = sizeof(ss);
  if (IsXnu() && level == SOL_IP && errno == EINVAL &&
      __sys_getsockname(fd, &ss, &len) != -1 &&
      ss.sa.sa_family == __af2host(AF_INET6))
    errno = ENOPROTOOPT;
}

// linux takes IP_MULTICAST_TTL and IP_MULTICAST_LOOP on an ipv6 socket
// as well, where xnu wants the ipv6 options; they share the value
bool __sockopt_xnu_v4mcast_on_v6(int fd, int level, int optname,
                                 int *hopt) {
  union sockaddr_storage_bsd ss;
  uint32_t len = sizeof(ss);
  if (!IsXnu() || level != SOL_IP ||
      (optname != IP_MULTICAST_TTL && optname != IP_MULTICAST_LOOP))
    return false;
  if (__sys_getsockname(fd, &ss, &len) == -1 ||
      ss.sa.sa_family != __af2host(AF_INET6))
    return false;
  *hopt = optname == IP_MULTICAST_TTL ? 10 : 11;  // IPV6_MULTICAST_HOPS/LOOP
  return true;
}

// xnu binds a socket to an interface by index, with IP_BOUND_IF for
// ipv4 and IPV6_BOUND_IF for ipv6, where linux names it
static int setsockopt_xnu_bindtodevice(int fd, const void *optval,
                                       uint32_t optlen) {
  char name[IFNAMSIZ] = {0};
  unsigned idx = 0;
  union sockaddr_storage_bsd ss;
  uint32_t len = sizeof(ss);
  memcpy(name, optval, MIN(optlen, sizeof(name) - 1));
  if (*name && !(idx = if_nametoindex(name)))
    return enodev();
  if (__sys_getsockname(fd, &ss, &len) == -1)
    return -1;
  if (ss.sa.sa_family == __af2host(AF_INET6))
    return sys_setsockopt(fd, IPPROTO_IPV6, 125, &idx, sizeof(idx));
  return sys_setsockopt(fd, IPPROTO_IP, 25, &idx, sizeof(idx));
}

static bool setsockopt_polyfill(int *optname) {
  if (errno == ENOPROTOOPT && *optname == SO_REUSEPORT /* RHEL5 */) {
    *optname = SO_REUSEADDR; /* close enough */
    return true;             /* fudges errno */
  }
  return false;
}

/**
 * Modifies socket settings.
 *
 * Basic usage:
 *
 *     int yes = 1;
 *     setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
 *
 * @param level can be SOL_SOCKET, SOL_IP, SOL_TCP, etc.
 * @param optname can be SO_{REUSE{PORT,ADDR},KEEPALIVE,etc.} etc.
 * @return 0 on success, or -1 w/ errno
 * @error ENOPROTOOPT for unknown (level,optname)
 * @error EINVAL if `optlen` is invalid somehow
 * @error ENOTSOCK if `fd` is valid but not a socket
 * @error EBADF if `fd` isn't valid
 * @error EFAULT if optval memory isn't valid
 * @see libc/sysv/consts.sh for tuning catalogue
 * @see getsockopt()
 */
int setsockopt(int fd, int level, int optname, const void *optval,
               uint32_t optlen) {
  int e, rc, hopt6;

  // the bsds and windows order ip_mreq_source's fields differently
  struct ip_mreq_source mrs;
  bool shortmreq = false;
  if (!IsLinux() && level == SOL_IP && optval &&
      (optname == IP_ADD_SOURCE_MEMBERSHIP ||
       optname == IP_DROP_SOURCE_MEMBERSHIP || optname == IP_BLOCK_SOURCE ||
       optname == IP_UNBLOCK_SOURCE)) {
    if (optlen < sizeof(mrs)) {
      shortmreq = true;
    } else {
      const struct ip_mreq_source *m = optval;
      mrs.imr_multiaddr = m->imr_multiaddr;
      mrs.imr_interface = m->imr_sourceaddr;
      mrs.imr_sourceaddr = m->imr_interface;
      optval = &mrs;
      optlen = sizeof(mrs);
    }
  }

  // xnu takes a membership's interface by address only. linux's
  // ip_mreqn names it by index as well, and the index wins there, so
  // the address of that interface goes in its place
  struct ip_mreq mr4;
  if (IsXnu() && level == SOL_IP && optval && optlen == 12 &&
      (optname == IP_ADD_MEMBERSHIP || optname == IP_DROP_MEMBERSHIP)) {
    const struct {
      struct in_addr imr_multiaddr, imr_address;
      int imr_ifindex;
    } *m = optval;
    if (m->imr_ifindex) {
      struct ifreq ifr = {0};
      if (!if_indextoname(m->imr_ifindex, ifr.ifr_name))
        return enodev();
      if (ioctl(fd, SIOCGIFADDR, &ifr) == -1)
        return -1;
      mr4.imr_multiaddr = m->imr_multiaddr;
      mr4.imr_interface = ((struct sockaddr_in *)&ifr.ifr_addr)->sin_addr;
      optval = &mr4;
      optlen = sizeof(mr4);
    }
  }

  // xnu reads an ip_mreq given for IP_MULTICAST_IF as an in_addr, which
  // makes it the group field; linux takes the interface field. and linux
  // takes -1 as the default multicast ttl, 1, where xnu refuses it
  struct in_addr mif;
  int mttl;
  if (IsXnu() && level == SOL_IP && optname == IP_MULTICAST_IF && optval &&
      optlen == 8) {
    memcpy(&mif, (const char *)optval + 4, sizeof(mif));
    optval = &mif;
    optlen = sizeof(mif);
  }
  if (IsXnu() && level == SOL_IP && optname == IP_MULTICAST_TTL && optval &&
      optlen >= sizeof(int) && *(const int *)optval == -1) {
    mttl = 1;
    optval = &mttl;
    optlen = sizeof(mttl);
  }

  // the forced sizes need CAP_NET_ADMIN on linux, which a process
  // here never has (capget() says so), so they're refused like there.
  // linux also caps a size at wmem_max or rmem_max, 212992 by default,
  // before doubling it
  int bufsz;
  bool forced = false;
  // a group to join or leave has to be a multicast address, which the
  // hosts don't all check
  bool badgroup =
      !IsLinux() && level == SOL_IP && optval && optlen >= 4 &&
      (optname == IP_ADD_MEMBERSHIP || optname == IP_DROP_MEMBERSHIP) &&
      (ntohl(((const struct in_addr *)optval)->s_addr) & 0xf0000000) !=
          0xe0000000;
  if (!IsLinux() && level == SOL_SOCKET) {
    forced = optname == SO_SNDBUFFORCE || optname == SO_RCVBUFFORCE;
    if ((optname == SO_SNDBUF || optname == SO_RCVBUF) && optval &&
        optlen >= sizeof(int)) {
      // linux reads the value unsigned, caps it at wmem_max/rmem_max,
      // and floors the doubled result at 4608 (send) or 2304 (receive);
      // the host keeps half of that, which getsockopt() doubles. xnu
      // refuses a 0 outright
      unsigned v = *(const unsigned *)optval;
      unsigned floor = optname == SO_SNDBUF ? 2304 : 1152;
      if (v > 212992)
        v = 212992;
      if (v < floor && !IsWindows())
        v = floor;
      if (v != *(const unsigned *)optval) {
        bufsz = v;
        optval = &bufsz;
        optlen = sizeof(bufsz);
      }
    }
  }

  // linux reads an int and ignores the rest, where xnu wants the size exact
  if (IsXnu() && level == SOL_IPV6 && optlen > sizeof(int) &&
      (optname == IPV6_TCLASS || optname == IPV6_UNICAST_HOPS))
    optlen = sizeof(int);

  if (level == -1 || !optname) {
    rc = enoprotoopt();  // see libc/sysv/consts.sh
  } else if (forced) {
    rc = eperm();
  } else if (badgroup) {
    rc = einval();
  } else if (!optval && optlen && level != SOL_ALG) {
    rc = efault();
  } else if (shortmreq) {
    rc = einval();
  } else if (__isfdkind(fd, kFdZip)) {
    rc = enotsock();
  } else if (__xnu_tcpopt(fd, level, optname)) {
    rc = __xnu_tcpopt_set(fd, level, optname, optval, optlen);
  } else if (__tcphint(level, optname)) {
    rc = __tcphint_set(fd, optname, optval, optlen);
  } else if (__usertimeout(level, optname)) {
    rc = __usertimeout_set(fd, optval, optlen);
  } else if (__credopt(level, optname)) {
    rc = __credopt_set(fd, optname, optval, optlen);
  } else if (__bindif(level, optname)) {
    rc = __bindif_set(fd, level, optname, optval, optlen);
  } else if (IsXnu() && level == SOL_SOCKET && optname == SO_BINDTODEVICE) {
    rc = setsockopt_xnu_bindtodevice(fd, optval, optlen);
  } else if (IsXnu() && level == SOL_SOCKET &&
             (optname == SO_ATTACH_FILTER || optname == SO_DETACH_FILTER)) {
    // xnu has no socket filters: none is ever attached to detach, and a
    // tcp socket's is refused like linux refuses it without
    // CAP_NET_ADMIN. a datagram socket's would be taken on linux
    int type = __xnu_sock_type(fd);
    if (type == -1)
      rc = -1;
    else if (optname == SO_DETACH_FILTER)
      rc = enoent();
    else if (type == SOCK_STREAM)
      rc = eperm();
    else
      rc = enoprotoopt();
  } else if (IsXnu() && level == SOL_SOCKET && optname == SO_NO_CHECK) {
    // xnu hasn't got it; the flag is kept for getsockopt()
    if (__xnu_sock_type(fd) == -1) {
      rc = enotsock();
    } else if (!optval || optlen < sizeof(int)) {
      rc = einval();
    } else {
      __fds_lock();
      if ((rc = __ensurefds_unlocked(fd)) != -1) {
        __get_pib()->fds.p[fd].nocheck = !!*(const int *)optval;
        rc = 0;
      }
      __fds_unlock();
    }
  } else if (__sockopt_xnu_v4mcast_on_v6(fd, level, optname, &hopt6)) {
    int v = optlen == 1 ? *(const uint8_t *)optval : *(const int *)optval;
    rc = optlen != 1 && optlen < sizeof(int)
             ? einval()
             : sys_setsockopt(fd, IPPROTO_IPV6, hopt6, &v, sizeof(v));
  } else if (IsXnu() && level == SOL_IP && optval && optlen >= 8 &&
             (optname == IP_ADD_MEMBERSHIP || optname == IP_DROP_MEMBERSHIP) &&
             __xnu_udp(fd) && !__get_pib()->fds.p[fd].xnudgram6) {
    rc = __xnu_udp_member(fd, optname, optval);
  } else if (IsXnu() && level == SOL_IP && optname == IP_MULTICAST_LOOP &&
             optval && optlen && __xnu_udp(fd) &&
             !__get_pib()->fds.p[fd].xnudgram6) {
    rc = __xnu_udp_mcast_loop(
        fd, optlen == 1 ? *(const uint8_t *)optval : *(const int *)optval);
  } else if (__dsopt(fd, level, optname)) {
    rc = __dsopt_set(fd, level, optname, optval, optlen);
  } else if (IsXnu() && __iptos_opt(level, optname)) {
    rc = __iptos_set(fd, optname, optval, optlen);
  } else if (IsXnu() && __is_pmtudisc(level, optname)) {
    // xnu only has the don't fragment bit, IP_DONTFRAG and IPV6_DONTFRAG
    if (optlen < sizeof(int)) {
      rc = einval();
    } else {
      int mode = *(const int *)optval;
      int df = mode >= IP_PMTUDISC_DO;
      if (mode < IP_PMTUDISC_DONT || mode > IP_PMTUDISC_OMIT) {
        rc = einval();
      } else if ((rc = sys_setsockopt(fd, level, level == SOL_IP ? 28 : 62,
                                      &df, sizeof(df))) == -1) {
        // linux keeps the ipv4 mode of an ipv6 socket too
        setsockopt_xnu_ipv4_on_ipv6(fd, level);
        if (errno == ENOPROTOOPT)
          rc = 0;
      }
      if (rc != -1) {
        // the mode itself, for getsockopt(), which the bit can't tell
        __fds_lock();
        if (__ensurefds_unlocked(fd) != -1)
          __get_pib()->fds.p[fd].pmtudisc = mode + 1;
        __fds_unlock();
      }
    }
  } else if (IsBsd() && level == SOL_SOCKET &&
             (optname == SO_RCVTIMEO || optname == SO_SNDTIMEO) && optval &&
             optlen >= sizeof(struct timeval) &&
             ((const struct timeval *)optval)->tv_sec < 0) {
    // linux takes a negative timeout as no waiting at all: a receive or
    // send with nothing ready is EAGAIN at once. xnu refuses it (EDOM),
    // and its shortest timeout does the same
    struct timeval tv = {0, 1};
    rc = sys_setsockopt(fd, __sol2host(level), __sockopt2host(level, optname),
                        &tv, sizeof(tv));
  } else if (!IsWindows()) {
    rc = -1;
    e = errno;
    do {
      int hopt = __sockopt2host(level, optname);
      if (!hopt) {
        errno = ENOPROTOOPT;
      } else if (sys_setsockopt(fd, __sol2host(level), hopt, optval, optlen) !=
                 -1) {
        errno = e;
        rc = 0;
        break;
      }
    } while (setsockopt_polyfill(&optname));
    if (rc == -1)
      setsockopt_xnu_ipv4_on_ipv6(fd, level);
    // an AF_UNIX socket has no options outside SOL_SOCKET on linux
    if (rc == -1 && IsXnu() && level != SOL_SOCKET && __xnu_unix_family(fd))
      errno = EOPNOTSUPP;
    // linux's send buffer accounting, see unixpair-xnu.c
    if (!rc && IsXnu() && level == SOL_SOCKET && optname == SO_SNDBUF &&
        optval && optlen >= sizeof(int) && __xnu_unix_family(fd))
      __xnu_unix_sndbuf(fd, *(const int *)optval);
    // and an inet datagram socket's, see udp-xnu.c
    if (!rc && IsXnu() && level == SOL_SOCKET &&
        (optname == SO_SNDBUF || optname == SO_RCVBUF) && optval &&
        optlen >= sizeof(int) && __xnu_udp(fd))
      __xnu_udp_bufsize(fd, optname, 2 * *(const unsigned *)optval);
    if (!rc && IsXnu() && level == SOL_SOCKET && optname == SO_REUSEPORT &&
        optval && optlen >= sizeof(int) && __xnu_udp(fd))
      __get_pib()->fds.p[fd].reuseport = !!*(const int *)optval;
    if (!rc && IsXnu() && level == SOL_IP && optname == IP_MULTICAST_IF &&
        __xnu_udp(fd))
      __xnu_udp_mcast_if_changed(fd);
  } else if (!__isfdopen(fd)) {
    rc = ebadf();
  } else if (__isfdkind(fd, kFdSocket)) {
    rc = sys_setsockopt_nt(&__get_pib()->fds.p[fd], level, optname, optval,
                           optlen);
  } else if (__scm_msgpipe_nt(&__get_pib()->fds.p[fd])) {
    rc = __scm_msgpipe_setsockopt_nt(&__get_pib()->fds.p[fd], level, optname,
                                     optval, optlen);
  } else {
    rc = enotsock();
  }

  if (!rc && !IsLinux() && level == SOL_SOCKET &&
      (optname == SO_SNDBUF || optname == SO_RCVBUF))
    __sockbuf_set(fd, optname);

  // udp sockets that all set SO_REUSEADDR share a port on linux, any
  // address with any other; the bsds want SO_REUSEPORT for that
  if (!rc && IsXnu() && level == SOL_SOCKET && optname == SO_REUSEADDR &&
      optval && optlen >= sizeof(int) && *(const int *)optval &&
      __xnu_sock_type(fd) == SOCK_DGRAM && !__xnu_unix_family(fd)) {
    int on = 1, e2 = errno;
    sys_setsockopt(fd, 0xffff, 0x0200 /* SO_REUSEPORT */, &on, sizeof(on));
    errno = e2;
  }

#if SYSDEBUG
  if (!(rc == -1 && errno == EFAULT)) {
    STRACE("setsockopt(%d, %s, %s, %#.*hhs, %'u) → %d% lm", fd,
           DescribeSockLevel(level), DescribeSockOptname(level, optname),
           optlen, optval, optlen, rc);
  } else {
    STRACE("setsockopt(%d, %s, %s, %p, %'u) → %d% lm", fd,
           DescribeSockLevel(level), DescribeSockOptname(level, optname),
           optval, optlen, rc);
  }
#endif

  return rc;
}
