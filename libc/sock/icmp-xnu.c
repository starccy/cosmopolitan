#include "libc/calls/internal.h"
#include "libc/calls/struct/iovec.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/errno.h"
#include "libc/intrin/fds.h"
#include "libc/macros.h"
#include "libc/mem/mem.h"
#include "libc/sock/internal.h"
#include "libc/sock/sock.h"
#include "libc/sock/ifname.h"
#include "libc/sock/struct/msghdr.internal.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/sock/struct/sockaddr6.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/ipproto.h"
#include "libc/sysv/errfuns.h"

// linux's ping sockets, SOCK_DGRAM with IPPROTO_ICMP or IPPROTO_ICMPV6,
// on xnu, which has the same socket with differences:
// - the icmp checksum is the sender's to fill in; linux computes it
// - a received ipv4 datagram carries its ip header; linux strips it,
//   and IP_RECVTTL, IP_RECVTOS and IP_PKTINFO describe what was cut
// - an ipv4 socket takes a sockaddr_in6 as EINVAL, linux EAFNOSUPPORT;
//   an ipv6 one takes a multicast address as EADDRNOTAVAIL, linux EINVAL
// - a datagram past 65507 bytes is EINVAL, linux EMSGSIZE

#define ICMP_MAX 65507

static struct Fd *FdOf(int fd) {
  if (fd < 0 || fd >= __get_pib()->fds.n)
    return 0;
  return __get_pib()->fds.p + fd;
}

/**
 * Whether fd is a ping socket on xnu: 4 or 6 by family, 0 for no.
 */
int __xnu_icmp(int fd) {
  struct Fd *f = FdOf(fd);
  return f ? f->xnuicmp : 0;
}

static uint16_t Cksum(const uint8_t *p, size_t n) {
  uint32_t s = 0;
  while (n > 1) {
    s += p[0] << 8 | p[1];
    p += 2;
    n -= 2;
  }
  if (n)
    s += p[0] << 8;
  while (s >> 16)
    s = (s & 0xffff) + (s >> 16);
  return ~s;
}

/**
 * Sends on an ipv4 ping socket with the checksum filled in.
 */
ssize_t __xnu_icmp_send(int fd, const struct iovec *iov, int iovlen,
                        const void *name, uint32_t namelen, int hflags) {
  size_t n = 0;
  for (int i = 0; i < iovlen; ++i)
    n += iov[i].iov_len;
  if (n > ICMP_MAX)
    return emsgsize();
  uint8_t *buf = malloc(n ? n : 1);
  if (!buf)
    return enomem();
  size_t at = 0;
  for (int i = 0; i < iovlen; ++i) {
    memcpy(buf + at, iov[i].iov_base, iov[i].iov_len);
    at += iov[i].iov_len;
  }
  if (n >= 4) {
    buf[2] = buf[3] = 0;
    uint16_t c = Cksum(buf, n);
    buf[2] = c >> 8;
    buf[3] = c;
  }
  struct msghdr_bsd m = {(void *)name, namelen, &(struct iovec){buf, n}, 1};
  ssize_t rc = sys_sendmsg(fd, (const struct msghdr *)&m, hflags);
  int e = errno;
  free(buf);
  errno = e;
  return rc;
}

// what a ping socket got: an ipv4 datagram loses its ip header, what
// it said kept for the control messages; an ipv6 socket sees the echo
// requests on the host as well, which linux never shows a ping socket:
// -2 for one of those
static ssize_t Strip(struct Fd *f, uint8_t *h, ssize_t n) {
  if (f->xnuicmp == 6)
    return n >= 1 && h[0] == 128 ? -2 : n;
  if (n < 20 || (h[0] >> 4) != 4)
    return n;
  size_t hl = (h[0] & 15) * 4;
  if (hl < 20 || (ssize_t)hl > n)
    return n;
  f->icmptos = h[1];
  f->icmpttl = h[8];
  memcpy(&f->icmpdst, h + 16, 4);
  memmove(h, h + hl, n - hl);
  return n - hl;
}

/**
 * Receives on a ping socket into the caller's buffers, through one with
 * room for the ip header the kernel puts first.
 */
ssize_t __xnu_icmp_recvmsg(int fd, struct msghdr_bsd *m, int hflags) {
  struct Fd *f = FdOf(fd);
  size_t n = 0;
  for (uint32_t i = 0; i < m->msg_iovlen; ++i)
    n += m->msg_iov[i].iov_len;
  size_t cap = n + 60;
  uint8_t *buf = malloc(cap);
  if (!buf)
    return enomem();
  struct msghdr_bsd t;
  struct iovec iov = {buf, cap};
  ssize_t rc;
  for (;;) {
    t = *m;
    t.msg_iov = &iov;
    t.msg_iovlen = 1;
    rc = sys_recvmsg(fd, (struct msghdr *)&t, hflags);
    if (rc <= 0 || !f)
      break;
    rc = Strip(f, buf, rc);
    if (rc != -2)
      break;
  }
  if (rc > 0) {
    size_t left = rc, at = 0;
    for (uint32_t i = 0; i < m->msg_iovlen && at < left; ++i) {
      size_t k = MIN(m->msg_iov[i].iov_len, left - at);
      memcpy(m->msg_iov[i].iov_base, buf + at, k);
      at += k;
    }
    if (left > n) {
      t.msg_controllen |= (uint64_t)0x10 /* xnu MSG_TRUNC */ << 32;
      rc = n;
    }
  }
  if (rc != -1) {
    m->msg_namelen = t.msg_namelen;
    m->msg_controllen = t.msg_controllen;
    m->msg_flags = t.msg_flags;
  }
  int e = errno;
  free(buf);
  errno = e;
  return rc;
}

/**
 * The index of the loopback interface.
 */
int __xnu_loopback_index(void) {
  int e = errno;
  int i = if_nametoindex("lo0");
  errno = e;
  return i ? i : 1;
}

/**
 * Linux's errno for a bind() on a ping socket, 0 when the kernel's
 * answer stands.
 */
int __xnu_icmp_bind_error(int fd, const struct sockaddr *addr,
                          uint32_t addrsize) {
  int kind = __xnu_icmp(fd);
  if (!kind || addrsize < 2)
    return 0;
  if (kind == 4 && addr->sa_family == AF_INET6)
    return EAFNOSUPPORT;
  if (kind == 6 && addr->sa_family == AF_INET6 &&
      addrsize >= sizeof(struct sockaddr_in6) &&
      ((const struct sockaddr_in6 *)addr)->sin6_addr.s6_addr[0] == 0xff)
    return EINVAL;
  return 0;
}
