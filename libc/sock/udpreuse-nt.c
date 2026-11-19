#include "libc/calls/internal.h"
#include "libc/dce.h"
#include "libc/intrin/fds.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/nt/winsock.h"
#include "libc/sock/internal.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/sock/struct/sockaddr6.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/ipproto.h"
#include "libc/sysv/consts/ipv6.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/consts/sol.h"
#include "libc/sysv/pib.h"
#if SupportsWindows()

// linux refuses a bind whose address overlaps one a socket of the same
// kind holds on the port, unless both have SO_REUSEADDR (and for tcp
// the other isn't listening) or both have SO_REUSEPORT. winsock lets a
// specific address in over a wildcard one, and its SO_REUSEADDR, which
// both udp options stand for here, lets everything in. the sockets of
// this process are looked at for it

__msabi extern typeof(__sys_getsockname_nt) *const __imp_getsockname;
__msabi extern typeof(__sys_getpeername_nt) *const __imp_getpeername;
__msabi extern typeof(__sys_getsockopt_nt) *const __imp_getsockopt;

// what a binding covers of the ipv4 and of the ipv6 addresses: 0 none,
// 1 all of them, 2 the one address
struct Cover {
  char v4, v6;
  uint32_t a4;
  uint8_t a6[16];
};

static textwindows bool v6only(struct Fd *f) {
  uint32_t v = 0, n = sizeof(v);
  if (f->family != AF_INET6)
    return false;
  __imp_getsockopt(f->handle, IPPROTO_IPV6,
                   __sockopt2host(SOL_IPV6, IPV6_V6ONLY), &v, &n);
  return !!v;
}

static textwindows bool cover(const void *sa, bool only6, uint16_t *port,
                              struct Cover *c) {
  static const uint8_t any6[16];
  static const uint8_t mapped[12] = {[10] = 0xff, [11] = 0xff};
  const struct sockaddr_in *in = sa;
  const struct sockaddr_in6 *in6 = sa;
  bzero(c, sizeof(*c));
  if (in->sin_family == AF_INET) {
    *port = in->sin_port;
    c->a4 = in->sin_addr.s_addr;
    c->v4 = c->a4 ? 2 : 1;
    return true;
  }
  if (in->sin_family != AF_INET6)
    return false;
  *port = in6->sin6_port;
  const uint8_t *a = in6->sin6_addr.s6_addr;
  if (!memcmp(a, any6, 16)) {
    c->v6 = 1;
    c->v4 = only6 ? 0 : 1;
  } else if (!memcmp(a, mapped, 12)) {
    memcpy(&c->a4, a + 12, 4);
    c->v4 = c->a4 ? 2 : 1;
  } else {
    memcpy(c->a6, a, 16);
    c->v6 = 2;
  }
  return true;
}

static textwindows bool overlap(const struct Cover *x, const struct Cover *y) {
  if (x->v4 && y->v4 && (x->v4 == 1 || y->v4 == 1 || x->a4 == y->a4))
    return true;
  if (x->v6 && y->v6 &&
      (x->v6 == 1 || y->v6 == 1 || !memcmp(x->a6, y->a6, 16)))
    return true;
  return false;
}

/**
 * Says whether linux would refuse to bind inet socket `f` to `addr`, a
 * Linux sockaddr, because a socket of this process holds the port.
 */
textwindows bool __inet_bind_conflict_nt(struct Fd *f, const void *addr,
                                         uint32_t addrsize) {
  if (!__inet_nt(f) || addrsize < sizeof(struct sockaddr_in))
    return false;
  if (((const struct sockaddr_in *)addr)->sin_family == AF_INET6 &&
      addrsize < sizeof(struct sockaddr_in6))
    return false;
  bool stream = __inet_stream_nt(f);
  uint16_t port;
  struct Cover want;
  if (!cover(addr, v6only(f), &port, &want) || !port)
    return false;
  struct Fds *fds = &__get_pib()->fds;
  for (int i = 0; i < fds->n; ++i) {
    struct Fd *g = fds->p + i;
    if (g == f || g->kind != kFdSocket ||
        !(stream ? __inet_stream_nt(g) : __inet_dgram_nt(g)))
      continue;
    char ss[128];
    uint32_t n = sizeof(ss);
    uint16_t gport;
    struct Cover have;
    if (__imp_getsockname(g->handle, ss, &n) == -1)
      continue;
    *(uint16_t *)ss = __af2linux(*(uint16_t *)ss);
    if (!cover(ss, v6only(g), &gport, &have) || gport != port ||
        !overlap(&want, &have))
      continue;
    // a connection, the listener's or its own, is the tcp table's
    if (stream && !g->listening) {
      n = sizeof(ss);
      if (!__imp_getpeername(g->handle, ss, &n))
        continue;
    }
    if (f->reuseport && g->reuseport)
      continue;
    if (f->reuseaddr && g->reuseaddr && !(stream && g->listening))
      continue;
    return true;
  }
  return false;
}

#endif /* SupportsWindows() */
