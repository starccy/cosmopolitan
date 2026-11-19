#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/struct/timeval.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/cosmotime.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/fds.h"
#include "libc/macros.h"
#include "libc/sock/internal.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/cmsghdr.h"
#include "libc/sock/struct/sockaddr.internal.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/ip.h"
#include "libc/sysv/consts/ipproto.h"
#include "libc/sysv/consts/ipv6.h"
#include "libc/sysv/consts/scm.h"
#include "libc/sysv/consts/so.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/consts/sol.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"

// the receive options linux has and xnu hasn't, kept on the descriptor
//
// - an ipv6 socket takes IP_RECVTOS, IP_RECVTTL and IP_PKTINFO for the
//   ipv4 traffic it carries. xnu only has the ipv6 forms, so those go
//   to the kernel in their place and a datagram from an ipv4-mapped
//   sender has its IPV6_TCLASS, IPV6_HOPLIMIT and IPV6_PKTINFO read
//   back as the ipv4 messages, which is what linux delivers for it;
//   the ipv6 messages themselves only show when the ipv6 option was
//   asked for
// - IP_RECVERR and IPV6_RECVERR are kept as set and read back; what
//   they deliver is in udp-xnu.c
// - IP_RECVORIGDSTADDR and IPV6_RECVORIGDSTADDR: the address comes
//   from xnu's IP_RECVDSTADDR or IPV6_PKTINFO, the port is the
//   socket's own
// - a datagram from an ipv4 sender to an ipv6 socket has no IPV6_TCLASS
//   or IPV6_HOPLIMIT on linux, and a time comes with every datagram
//   once SO_TIMESTAMP is set, whether or not the kernel stamped it
// - SO_TIMESTAMP: an inet datagram socket has xnu's turned on by it or
//   by SIOCGSTAMP, which says when the last datagram came; the message
//   reaches the caller only when it set the option itself. xnu's tcp
//   has none, and a read of one gets the time it was done, see
//   recvmsg.c

#define RECV_TOS      1
#define RECV_TTL      2
#define RECV_PKTINFO  4
#define RECV_TCLASS   8
#define RECV_HOPLIMIT 16
#define RECV_PKTINFO6 32
#define RECV_ERR      64
#define RECV_ORIGDST  128
#define RECV_ORIGDST6 256

#define XNU_AF_INET6 30

static int Family(int fd) {
  union sockaddr_storage_bsd ss;
  uint32_t len = sizeof(ss);
  int e = errno;
  int r = __sys_getsockname(fd, &ss, &len) != -1 ? ss.sa.sa_family : -1;
  errno = e;
  if (r == __af2host(AF_INET6))
    return AF_INET6;
  if (r == __af2host(AF_INET))
    return AF_INET;
  return r == -1 ? -1 : 0;
}

static struct Fd *FdOf(int fd) {
  if (fd < 0 || fd >= __get_pib()->fds.n)
    return 0;
  return __get_pib()->fds.p + fd;
}

// the bit an option is, 0 for one not kept here for this socket
static int Bit(int fd, int level, int optname, int fam) {
  if (level == SOL_IP) {
    if (optname == IP_RECVERR)
      return RECV_ERR;
    if (optname == IP_RECVORIGDSTADDR)
      return RECV_ORIGDST;
    if (fam != AF_INET6 && __xnu_icmp(fd) != 4)
      return 0;
    if (optname == IP_RECVTOS)
      return RECV_TOS;
    if (optname == IP_RECVTTL)
      return RECV_TTL;
    if (optname == IP_PKTINFO)
      return RECV_PKTINFO;
  } else if (level == SOL_IPV6 && fam == AF_INET6) {
    if (optname == IPV6_RECVERR)
      return RECV_ERR;
    if (optname == IPV6_RECVORIGDSTADDR)
      return RECV_ORIGDST6;
    if (optname == IPV6_RECVTCLASS)
      return RECV_TCLASS;
    if (optname == IPV6_RECVHOPLIMIT)
      return RECV_HOPLIMIT;
    if (optname == IPV6_RECVPKTINFO)
      return RECV_PKTINFO6;
  }
  return 0;
}

/**
 * Whether (level, optname) is an option kept here for fd on xnu.
 */
bool __dsopt(int fd, int level, int optname) {
  if (!IsXnu())
    return false;
  if (level == SOL_SOCKET && optname == SO_TIMESTAMP) {
    int type = __xnu_sock_type(fd);
    return (type == SOCK_DGRAM || type == SOCK_STREAM) && Family(fd) > 0;
  }
  if (level != SOL_IP && level != SOL_IPV6)
    return false;
  int fam = Family(fd);
  return fam > 0 && Bit(fd, level, optname, fam);
}

// the kernel option one of ours needs, 0 for none, at *level
static int KernelOpt(int bit, int fam, int *level) {
  *level = IPPROTO_IPV6;
  switch (bit) {
    case RECV_TOS:
    case RECV_TCLASS:
      return __sockopt2host(SOL_IPV6, IPV6_RECVTCLASS);
    case RECV_TTL:
    case RECV_HOPLIMIT:
      return __sockopt2host(SOL_IPV6, IPV6_RECVHOPLIMIT);
    case RECV_PKTINFO:
    case RECV_PKTINFO6:
    case RECV_ORIGDST6:
      return __sockopt2host(SOL_IPV6, IPV6_RECVPKTINFO);
    case RECV_ORIGDST:
      if (fam == AF_INET6)
        return __sockopt2host(SOL_IPV6, IPV6_RECVPKTINFO);
      *level = IPPROTO_IP;
      return 7;  // IP_RECVDSTADDR
    default:
      return 0;
  }
}

static uint16_t Port(int fd) {
  union sockaddr_storage_bsd ss;
  uint32_t len = sizeof(ss);
  int e = errno;
  uint16_t p = __sys_getsockname(fd, &ss, &len) != -1 && len >= 16
                   ? ss.sin.sin_port
                   : 0;
  errno = e;
  return p;
}

int __dsopt_set(int fd, int level, int optname, const void *optval,
                uint32_t optlen) {
  if (!optval)
    return efault();
  if (optlen != 1 && optlen < sizeof(int))
    return einval();
  int v = optlen == 1 ? *(const uint8_t *)optval : *(const int *)optval;
  struct Fd *f;
  __fds_lock();
  if (__ensurefds_unlocked(fd) == -1) {
    __fds_unlock();
    return -1;
  }
  f = __get_pib()->fds.p + fd;
  if (level == SOL_SOCKET) {
    f->sotimestamp = !!v;
    __fds_unlock();
    // the kernel's stays on once on, for SIOCGSTAMP
    if (v) {
      int one = 1;
      sys_setsockopt(fd, 0xffff, 0x400 /* SO_TIMESTAMP */, &one, sizeof(one));
    }
    return 0;
  }
  int fam = Family(fd);
  int bit = Bit(fd, level, optname, fam);
  if (v)
    f->recvopts |= bit;
  else
    f->recvopts &= ~bit;
  uint16_t opts = f->recvopts;
  __fds_unlock();
  int klevel, kopt = KernelOpt(bit, fam, &klevel);
  // an ipv4 ping socket's come from the ip header, see icmp-xnu.c
  if (!kopt || (fam == AF_INET && __xnu_icmp(fd) == 4))
    return 0;
  // the kernel's option stays on while any of ours that needs it is
  // wanted
  int group = 0;
  for (int b = 1; b <= RECV_ORIGDST6; b <<= 1) {
    int l;
    if (KernelOpt(b, fam, &l) == kopt && l == klevel)
      group |= b;
  }
  int on = !!(opts & group);
  return sys_setsockopt(fd, klevel, kopt, &on, sizeof(on));
}

int __dsopt_get(int fd, int level, int optname, void *optval,
                uint32_t *optlen) {
  if (!optval || !optlen)
    return efault();
  if (*optlen < sizeof(int))
    return einval();
  struct Fd *f = FdOf(fd);
  int v = 0;
  if (f) {
    if (level == SOL_SOCKET)
      v = f->sotimestamp;
    else
      v = !!(f->recvopts & Bit(fd, level, optname, Family(fd)));
  }
  *(int *)optval = v;
  *optlen = sizeof(int);
  return 0;
}

static size_t Put(char *out, size_t at, size_t cap, int level, int type,
                  const void *data, size_t n) {
  struct cmsghdr h = {.cmsg_len = CMSG_LEN(n), .cmsg_level = level,
                      .cmsg_type = type};
  if (at + CMSG_SPACE(n) > cap)
    return at;
  memcpy(out + at, &h, sizeof(h));
  memcpy(out + at + CMSG_LEN(0), data, n);
  return at + CMSG_SPACE(n);
}

/**
 * Rewrites the linux-layout control messages a receive on fd got, as
 * described at the top of this file. `bsdname` is the sender as the
 * kernel named it. Returns the new length.
 */
size_t __ds_rewrite(int fd, const void *bsdname, uint32_t namelen, char *buf,
                    size_t n, size_t cap) {
  struct Fd *f = FdOf(fd);
  uint16_t opts = f ? f->recvopts : 0;
  bool wanttime = f && f->sotimestamp;
  bool mapped = false;
  const uint8_t *nm = bsdname;
  static const uint8_t pfx[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
  if (nm && namelen >= 24 && nm[1] == XNU_AF_INET6)
    mapped = !memcmp(nm + 8, pfx, 12);
  // an ipv6 socket bound to a mapped address has its senders named
  // AF_INET
  if (nm && namelen >= 16 && nm[1] == 2 /* xnu AF_INET */ && f && f->xnudgram6)
    mapped = true;
  bool stamped = false;
  char out[4096];
  size_t r = 0, w = 0;
  if (cap > sizeof(out))
    cap = sizeof(out);
  while (r + sizeof(struct cmsghdr) <= n) {
    struct cmsghdr h;
    memcpy(&h, buf + r, sizeof(h));
    if (h.cmsg_len < sizeof(h) || h.cmsg_len > n - r)
      break;
    size_t step = CMSG_ALIGN(h.cmsg_len), plen = h.cmsg_len - CMSG_LEN(0);
    const char *p = buf + r + CMSG_LEN(0);
    bool keep = true;
    if (h.cmsg_level == SOL_SOCKET && h.cmsg_type == SCM_TIMESTAMP &&
        plen >= 16) {
      int64_t sec, usec;
      memcpy(&sec, p, 8);
      memcpy(&usec, p + 8, 8);
      // linux keeps a time for SIOCGSTAMP only when it gave no message
      if (f && !wanttime)
        f->stamp = sec * 1000000 + usec;
      stamped = true;
      keep = wanttime;
    } else if (h.cmsg_level == SOL_IPV6 && h.cmsg_type == IPV6_TCLASS &&
               plen >= sizeof(int)) {
      if (mapped && (opts & RECV_TOS)) {
        uint8_t tos = (uint8_t)*(const int *)p;
        w = Put(out, w, cap, SOL_IP, IP_TOS, &tos, 1);
      }
      keep = !mapped && (opts & RECV_TCLASS);
    } else if (h.cmsg_level == SOL_IPV6 && h.cmsg_type == IPV6_HOPLIMIT &&
               plen >= sizeof(int)) {
      if (mapped && (opts & RECV_TTL))
        w = Put(out, w, cap, SOL_IP, IP_TTL, p, sizeof(int));
      keep = !mapped && (opts & RECV_HOPLIMIT);
    } else if (h.cmsg_level == SOL_IPV6 && h.cmsg_type == IPV6_PKTINFO &&
               plen >= 20) {
      if (mapped && (opts & RECV_PKTINFO)) {
        struct {
          int ifindex;
          uint32_t spec_dst, addr;
        } pi;
        memcpy(&pi.ifindex, p + 16, 4);
        memcpy(&pi.addr, p + 12, 4);
        pi.spec_dst = pi.addr;
        if ((ntohl(pi.addr) & 0xf0000000) == 0xe0000000)
          pi.spec_dst = __xnu_udp_ifaddr(fd, pi.ifindex);
        w = Put(out, w, cap, SOL_IP, IP_PKTINFO, &pi, sizeof(pi));
      }
      if (mapped && (opts & RECV_ORIGDST)) {
        struct sockaddr_in in = {.sin_family = AF_INET, .sin_port = Port(fd)};
        memcpy(&in.sin_addr, p + 12, 4);
        w = Put(out, w, cap, SOL_IP, IP_RECVORIGDSTADDR, &in, sizeof(in));
      }
      if (!mapped && (opts & RECV_ORIGDST6)) {
        struct sockaddr_in6 in6 = {.sin6_family = AF_INET6,
                                   .sin6_port = Port(fd)};
        memcpy(in6.sin6_addr.s6_addr, p, 16);
        w = Put(out, w, cap, SOL_IPV6, IPV6_RECVORIGDSTADDR, &in6,
                sizeof(in6));
      }
      keep = opts & RECV_PKTINFO6;
    } else if (h.cmsg_level == SOL_IP && h.cmsg_type == IP_PKTINFO &&
               plen == 12) {
      // the local address of a multicast datagram is the interface's,
      // where xnu names the group, see cmsg2bsd.c
      struct {
        int ifindex;
        uint32_t spec_dst, addr;
      } pi;
      memcpy(&pi, p, sizeof(pi));
      if ((ntohl(pi.addr) & 0xf0000000) == 0xe0000000) {
        pi.spec_dst = __xnu_udp_ifaddr(fd, pi.ifindex);
        w = Put(out, w, cap, SOL_IP, IP_PKTINFO, &pi, sizeof(pi));
        keep = false;
      }
    } else if (h.cmsg_level == SOL_IP && h.cmsg_type == IP_RECVORIGDSTADDR &&
               plen == 4) {
      // xnu's IP_RECVDSTADDR, see cmsg2bsd.c
      if (opts & RECV_ORIGDST) {
        struct sockaddr_in in = {.sin_family = AF_INET, .sin_port = Port(fd)};
        memcpy(&in.sin_addr, p, 4);
        w = Put(out, w, cap, SOL_IP, IP_RECVORIGDSTADDR, &in, sizeof(in));
      }
      keep = false;
    }
    if (keep) {
      if (w + step > cap)
        break;
      memcpy(out + w, buf + r, step);
      w += step;
    }
    r += step;
  }
  // what the ip header of an ipv4 ping datagram said, see icmp-xnu.c
  if (f && f->xnuicmp == 4) {
    if (opts & RECV_TTL) {
      int ttl = f->icmpttl;
      w = Put(out, w, cap, SOL_IP, IP_TTL, &ttl, sizeof(ttl));
    }
    if (opts & RECV_TOS)
      w = Put(out, w, cap, SOL_IP, IP_TOS, &f->icmptos, 1);
    if (opts & RECV_PKTINFO) {
      struct {
        int ifindex;
        uint32_t spec_dst, addr;
      } pi = {0, 0, f->icmpdst};
      if ((ntohl(f->icmpdst) & 0xff000000) == 0x7f000000)
        pi.ifindex = __xnu_loopback_index();
      w = Put(out, w, cap, SOL_IP, IP_PKTINFO, &pi, sizeof(pi));
    }
  }
  // a datagram that came before SO_TIMESTAMP was set has no time from
  // the kernel; linux gives the message all the same
  if (!stamped && wanttime && __xnu_sock_type(fd) == SOCK_DGRAM) {
    struct timeval tv = timeval_real();
    if (f->stamp > 0)
      tv = (struct timeval){f->stamp / 1000000, f->stamp % 1000000};
    w = Put(out, w, cap, SOL_SOCKET, SCM_TIMESTAMP, &tv, sizeof(tv));
    stamped = true;
  }
  // a datagram that came without the kernel's time: linux's SIOCGSTAMP
  // takes the time it's asked, see ioctl.c
  if (!stamped && f && !wanttime && nm && namelen >= 2 &&
      (nm[1] == XNU_AF_INET6 || nm[1] == 2 /* xnu AF_INET */))
    f->stamp = -1;
  memcpy(buf, out, w);
  return w;
}
