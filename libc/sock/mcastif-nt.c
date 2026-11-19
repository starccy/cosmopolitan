#include "libc/calls/internal.h"
#include "libc/dce.h"
#include "libc/intrin/fds.h"
#include "libc/macros.h"
#include "libc/nt/errors.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/nt/winsock.h"
#include "libc/sock/internal.h"
#include "libc/sock/ifname.h"
#include "libc/sock/sock.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/ip.h"
#include "libc/sysv/consts/ipproto.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/consts/sol.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/errfuns.h"
#if SupportsWindows()

// IP_MULTICAST_IF on windows, the way linux reads it: an in_addr, an
// ip_mreq whose interface field counts, or an ip_mreqn whose index wins
// over its address. an address that's no interface's, or an index
// that's no interface, is EADDRNOTAVAIL. getsockopt() answers with the
// address set, 0 when the interface was named by index. winsock takes
// an in_addr alone, or an index written as 0.0.0.x

__msabi extern typeof(__sys_setsockopt_nt) *const __imp_setsockopt;

struct MreqN {
  uint32_t multiaddr, address;
  int ifindex;
};

textwindows int __mcastif_set_nt(struct Fd *f, int level, int optname,
                                 const void *optval, uint32_t optlen) {
  if (level != SOL_IP || optname != IP_MULTICAST_IF)
    return -2;
  if (f->type == SOCK_STREAM || optlen < 4)
    return einval();
  struct MreqN m = {0};
  if (optlen >= sizeof(m))
    memcpy(&m, optval, sizeof(m));
  else if (optlen >= 8)
    memcpy(&m, optval, 8);
  else
    memcpy(&m.address, optval, 4);
  uint32_t w;
  if (m.ifindex) {
    char name[16];
    if (m.ifindex < 0 || !if_indextoname(m.ifindex, name))
      return eaddrnotavail();
    w = htonl(m.ifindex);
  } else {
    w = m.address;
  }
  int hopt = __sockopt2host(SOL_IP, IP_MULTICAST_IF);
  if (__imp_setsockopt(f->handle, IPPROTO_IP, hopt, &w, sizeof(w)) == -1) {
    // an ipv6 socket takes it for its ipv4 traffic on linux, see
    // setsockopt_nt_moot()
    if (WSAGetLastError() != WSAEINVAL || f->family != AF_INET6)
      return eaddrnotavail();
  }
  f->mcaddr4 = m.ifindex ? 0 : m.address;
  return 0;
}

textwindows int __mcastif_get_nt(struct Fd *f, int level, int optname,
                                 void *optval, uint32_t *optlen) {
  if (level != SOL_IP || optname != IP_MULTICAST_IF)
    return -2;
  if (!optlen)
    return efault();
  uint32_t n = MIN(*optlen, sizeof(f->mcaddr4));
  if (n && !optval)
    return efault();
  memcpy(optval, &f->mcaddr4, n);
  *optlen = n;
  return 0;
}

#endif /* SupportsWindows() */
