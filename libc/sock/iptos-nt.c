#include "libc/calls/internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/fds.h"
#include "libc/macros.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/nt/winsock.h"
#include "libc/sock/internal.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/ip.h"
#include "libc/sysv/consts/ipproto.h"
#include "libc/sysv/consts/ipv6.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/consts/sol.h"
#include "libc/sysv/errfuns.h"
#if SupportsWindows()

// linux's reading of IP_TTL, IP_TOS, IPV6_UNICAST_HOPS and IPV6_TCLASS
// on windows:
// - IP_TTL takes 1..255 or -1 for the default 64, and a value shorter
//   than an int is its first byte; IP_TOS keeps a byte of whatever it's
//   given, less the ECN bits on a tcp socket
// - IPV6_UNICAST_HOPS takes -1..255, -1 for the default 64, and
//   IPV6_TCLASS -1..255, -1 for 0; both want a whole int
// - the IP_ ones read back as one byte into a buffer shorter than an
//   int, the IPV6_ ones as that much of the int
// - an ipv6 socket takes the IP_ ones for its ipv4 traffic
// winsock's defaults are 128 hops, it has no IPV6_TCLASS and ignores
// IP_TOS, so the values are kept on the descriptor and the hop counts
// also given to winsock

__msabi extern typeof(__sys_setsockopt_nt) *const __imp_setsockopt;

#define ECN_MASK 3

textwindows static bool iptos_opt(int level, int optname) {
  return (level == SOL_IP && (optname == IP_TTL || optname == IP_TOS)) ||
         (level == SOL_IPV6 &&
          (optname == IPV6_UNICAST_HOPS || optname == IPV6_TCLASS));
}

/**
 * Sets IP_TTL, IP_TOS, IPV6_UNICAST_HOPS or IPV6_TCLASS of an inet
 * socket; returns -2 for any other option.
 */
textwindows int __iptos_set_nt(struct Fd *f, int level, int optname,
                               const void *optval, uint32_t optlen) {
  if (!iptos_opt(level, optname))
    return -2;
  int v;
  if (level == SOL_IP) {
    if (optlen >= sizeof(int))
      v = *(const int *)optval;
    else if (optlen)
      v = *(const unsigned char *)optval;
    else
      v = 0;
  } else {
    if (optlen < sizeof(int))
      return einval();
    v = optval ? *(const int *)optval : 0;
    if (v < -1 || v > 255)
      return einval();
  }
  uint32_t w;
  switch (optname) {
    case IP_TTL:
      if (!optlen || (v != -1 && (v < 1 || v > 255)))
        return einval();
      f->ttl4 = v == -1 ? 0 : v;
      w = v == -1 ? 64 : v;
      __imp_setsockopt(f->handle, IPPROTO_IP, __sockopt2host(SOL_IP, IP_TTL),
                       &w, sizeof(w));
      break;
    case IP_TOS:
      if (f->type == SOCK_STREAM)
        v &= ~ECN_MASK;
      f->tos4 = v;
      break;
    case IPV6_UNICAST_HOPS:
      f->hops6 = v + 1;
      w = v == -1 ? 64 : v;
      __imp_setsockopt(f->handle, IPPROTO_IPV6,
                       __sockopt2host(SOL_IPV6, IPV6_UNICAST_HOPS), &w,
                       sizeof(w));
      break;
    case IPV6_TCLASS:
      if (v == -1)
        v = 0;
      if (f->type == SOCK_STREAM)
        v &= ~ECN_MASK;
      f->tclass = v;
      break;
  }
  return 0;
}

/**
 * Reads IP_TTL, IP_TOS, IPV6_UNICAST_HOPS or IPV6_TCLASS of an inet
 * socket; returns -2 for any other option.
 */
textwindows int __iptos_get_nt(struct Fd *f, int level, int optname,
                               void *optval, uint32_t *optlen) {
  if (!iptos_opt(level, optname))
    return -2;
  if (!optlen)
    return efault();
  int v;
  switch (optname) {
    case IP_TTL:
      v = f->ttl4 ? f->ttl4 : 64;
      break;
    case IP_TOS:
      v = f->tos4;
      break;
    case IPV6_UNICAST_HOPS:
      v = f->hops6 ? f->hops6 - 1 : 64;
      break;
    default:
      v = f->tclass;
      break;
  }
  uint32_t n = MIN(*optlen, sizeof(int));
  if (n && !optval)
    return efault();
  if (level == SOL_IP && n && n < sizeof(int)) {
    *(unsigned char *)optval = v;
    *optlen = 1;
    return 0;
  }
  memcpy(optval, &v, n);
  *optlen = n;
  return 0;
}

#endif /* SupportsWindows() */
