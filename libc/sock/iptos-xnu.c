#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/sock/internal.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/sockaddr.internal.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/ip.h"
#include "libc/sysv/consts/ipproto.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/so.h"
#include "libc/sysv/consts/sol.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/calls/internal.h"
#include "libc/calls/state.internal.h"
#include "libc/intrin/fds.h"

// linux's reading of IP_TTL and IP_TOS, on xnu:
// - a value shorter than an int is its first byte, and none is 0
// - IP_TTL takes 1..255, or -1 for the default; xnu keeps whatever
//   byte it's given
// - IP_TOS is a byte, less the ECN bits on a stream socket; xnu
//   refuses what doesn't fit
// - getsockopt() with less than an int's room writes one byte
// - an ipv6 socket takes them for its ipv4 traffic, apart from the hop
//   limit and the traffic class; xnu has no such thing, so they're kept
//   on the descriptor and read back

#define XNU_IPV6_UNICAST_HOPS 4
#define XNU_IPV6_TCLASS       36

bool __iptos_opt(int level, int optname) {
  return level == SOL_IP && (optname == IP_TTL || optname == IP_TOS);
}

static bool Ipv6Socket(int fd) {
  union sockaddr_storage_bsd ss;
  uint32_t len = sizeof(ss);
  int e = errno;
  bool r = __sys_getsockname(fd, &ss, &len) != -1 &&
           ss.sa.sa_family == __af2host(AF_INET6);
  errno = e;
  return r;
}

static int HostLevel(int fd, int optname, int *hopt) {
  if (Ipv6Socket(fd)) {
    *hopt = optname == IP_TTL ? XNU_IPV6_UNICAST_HOPS : XNU_IPV6_TCLASS;
    return IPPROTO_IPV6;
  }
  *hopt = __sockopt2host(SOL_IP, optname);
  return IPPROTO_IP;
}

int __iptos_set(int fd, int optname, const void *optval, uint32_t optlen) {
  int val, hopt, level;
  if (optlen && !optval)
    return efault();
  if (optlen >= sizeof(int))
    val = *(const int *)optval;
  else if (optlen)
    val = *(const unsigned char *)optval;
  else
    val = 0;
  if (optname == IP_TTL) {
    if (!optlen)
      return einval();
    if (val != -1 && (val < 1 || val > 255))
      return einval();
    if (val == -1)
      val = 64;
  } else {
    int type = 0;
    uint32_t n = sizeof(type);
    if (!sys_getsockopt(fd, __sol2host(SOL_SOCKET),
                        __sockopt2host(SOL_SOCKET, SO_TYPE), &type, &n) &&
        type == SOCK_STREAM)
      val &= ~3;
    val = (unsigned char)val;
  }
  if (Ipv6Socket(fd)) {
    __fds_lock();
    if (__ensurefds_unlocked(fd) == -1) {
      __fds_unlock();
      return -1;
    }
    if (optname == IP_TTL)
      __get_pib()->fds.p[fd].ttl4 = val;
    else
      __get_pib()->fds.p[fd].tos4 = val;
    __fds_unlock();
    return 0;
  }
  level = HostLevel(fd, optname, &hopt);
  return sys_setsockopt(fd, level, hopt, &val, sizeof(val));
}

int __iptos_get(int fd, int optname, void *out, uint32_t *len) {
  int val = 0, hopt, level;
  uint32_t n = sizeof(val);
  if (!len || (*len && !out))
    return efault();
  if (Ipv6Socket(fd)) {
    struct Fd *f = fd < __get_pib()->fds.n ? __get_pib()->fds.p + fd : 0;
    val = optname == IP_TTL ? (f && f->ttl4 ? f->ttl4 : 64) : f ? f->tos4 : 0;
  } else {
    level = HostLevel(fd, optname, &hopt);
    if (sys_getsockopt(fd, level, hopt, &val, &n) == -1)
      return -1;
  }
  if (!*len)
    return 0;
  if (*len < sizeof(int)) {
    *(unsigned char *)out = val;
    *len = 1;
  } else {
    *(int *)out = val;
    *len = sizeof(int);
  }
  return 0;
}
