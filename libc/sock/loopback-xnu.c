#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/fds.h"
#include "libc/sock/internal.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/sock/struct/sockaddr6.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/pib.h"

/**
 * Reads a 127/8 address as 127.0.0.1 on xnu, and the any address as
 * the loopback one.
 *
 * Linux routes the whole of 127/8 to the loopback interface, where
 * xnu's lo0 has 127.0.0.1 alone: a connect to 127.0.0.2 there waits
 * out the tcp handshake timeout. Those addresses are
 * read as 127.0.0.1 for a connect or a send. Linux takes 0.0.0.0, ::
 * and ::ffff:0.0.0.0 as this host too, where xnu says EINVAL for the
 * two ipv6 ones. `buf` holds the copy.
 */
const void *__xnu_loopback(const void *addr, uint32_t len,
                           struct sockaddr_in6 *buf) {
  if (!IsXnu() || !addr || len < sizeof(struct sockaddr_in))
    return addr;
  struct sockaddr_in in;
  memcpy(&in, addr, sizeof(in));
  if (in.sin_family == AF_INET6 && len >= sizeof(struct sockaddr_in6)) {
    struct sockaddr_in6 in6;
    memcpy(&in6, addr, sizeof(in6));
    static const uint8_t kMapped[12] = {[10] = 0xff, [11] = 0xff};
    uint8_t *a = in6.sin6_addr.s6_addr;
    bool zero10 = !memcmp(a, kMapped, 10);
    if (zero10 && !a[10] && !a[11] && !a[12] && !a[13] && !a[14] && !a[15]) {
      a[15] = 1;
    } else if (!memcmp(a, kMapped, 12) &&
               (!a[12] && !a[13] && !a[14] && !a[15])) {
      a[12] = 127;
      a[15] = 1;
    } else if (!memcmp(a, kMapped, 12) && a[12] == 127 &&
               (a[13] || a[14] || a[15] != 1)) {
      a[13] = a[14] = 0;
      a[15] = 1;
    } else {
      return addr;
    }
    *buf = in6;
    return buf;
  }
  if (in.sin_family != AF_INET)
    return addr;
  uint32_t ip = ntohl(in.sin_addr.s_addr);
  if (ip && ((ip & 0xff000000) != 0x7f000000 || ip == 0x7f000001))
    return addr;
  in.sin_addr.s_addr = htonl(0x7f000001);
  memcpy(buf, &in, sizeof(in));
  return buf;
}

/**
 * Reads an ipv4 address given to an ipv6 udp socket `fd` as the mapped
 * one, as linux does, where xnu says EINVAL. `*len` becomes the ipv6
 * length and `buf` holds the copy. A socket that's IPV6_V6ONLY gets 0
 * and errno `err`.
 */
const void *__xnu_v4on6(int fd, const void *addr, uint32_t *len,
                        struct sockaddr_in6 *buf, int err) {
  if (!IsXnu() || !addr || *len < sizeof(struct sockaddr_in) ||
      ((const struct sockaddr *)addr)->sa_family != AF_INET || fd < 0 ||
      fd >= __get_pib()->fds.n || !__get_pib()->fds.p[fd].xnudgram6)
    return addr;
  int only = 0;
  uint32_t n = sizeof(only);
  int e = errno;
  sys_getsockopt(fd, 41 /* IPPROTO_IPV6 */, 27 /* IPV6_V6ONLY */, &only, &n);
  errno = e;
  if (only) {
    errno = err;
    return 0;
  }
  struct sockaddr_in in;
  memcpy(&in, addr, sizeof(in));
  memset(buf, 0, sizeof(*buf));
  buf->sin6_family = AF_INET6;
  buf->sin6_port = in.sin_port;
  buf->sin6_addr.s6_addr[10] = 0xff;
  buf->sin6_addr.s6_addr[11] = 0xff;
  memcpy(buf->sin6_addr.s6_addr + 12, &in.sin_addr, 4);
  *len = sizeof(*buf);
  return buf;
}
