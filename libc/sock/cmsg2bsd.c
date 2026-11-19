#include "libc/dce.h"
#include "libc/sock/struct/cmsghdr.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/ip.h"
#include "libc/sysv/consts/scm.h"
#include "libc/sysv/consts/sol.h"

/*
 * The BSDs lay out struct cmsghdr as {u32 len; i32 level; i32 type}
 * with entries aligned to 4 on XNU and 8 elsewhere. Linux, and cosmo,
 * use a 16 byte header aligned to 8.
 */

__HOSTCONST(int, SOL_SOCKET);

#define BSD_HDR 12

static size_t align_bsd(size_t n) {
  size_t a = IsXnu() ? 4 : 8;
  return (n + a - 1) & ~(a - 1);
}

static void level2host(int32_t *level, int32_t *type) {
  if (*level == SOL_SOCKET) {
    *level = __host_SOL_SOCKET;
  } else if (*level == SOL_IP || *level == SOL_IPV6) {
    *type = __sockopt2host(*level, *type);
  }
}

// xnu's SCM_TIMESTAMP, which linux numbers like SO_TIMESTAMP
#define SCM_TIMESTAMP_XNU 2

static void level2linux(int32_t *level, int32_t *type) {
  if (*level == __host_SOL_SOCKET) {
    *level = SOL_SOCKET;
    if (IsXnu() && *type == SCM_TIMESTAMP_XNU)
      *type = SCM_TIMESTAMP;
  } else if (*level == SOL_IP || *level == SOL_IPV6) {
    *type = __sockopt2linux(*level, *type);
    // the bsds tag the received tos with the option that asked for it
    if (*level == SOL_IP && *type == IP_RECVTOS)
      *type = IP_TOS;
  }
}

/**
 * Converts a Linux control buffer into the host BSD's layout.
 *
 * `dst` never needs more room than `srclen`, since a one byte payload
 * widened to an int still fits in the padding of the Linux entry.
 *
 * @return byte length written to `dst`, or -1 if it didn't fit
 */
ssize_t __cmsg2bsd(const void *src, size_t srclen, void *dst, size_t dstcap) {
  const unsigned char *s = src;
  unsigned char *d = dst;
  size_t si = 0, di = 0;
  ssize_t rights = -1;
  while (si + sizeof(struct cmsghdr) <= srclen) {
    struct cmsghdr h;
    memcpy(&h, s + si, sizeof(h));
    if (h.cmsg_len < sizeof(h) || h.cmsg_len > srclen - si)
      break;
    size_t payload = h.cmsg_len - sizeof(h);
    const unsigned char *data = s + si + sizeof(h);
    // checked by sendmsg(), and nothing the host knows
    if (h.cmsg_level == SOL_SOCKET && h.cmsg_type == SCM_CREDENTIALS) {
      si += CMSG_ALIGN(h.cmsg_len);
      continue;
    }
    // linux takes a one byte IP_TOS, the bsds want an int
    int tos;
    if (h.cmsg_level == SOL_IP && h.cmsg_type == IP_TOS && payload == 1) {
      tos = *data;
      data = (const unsigned char *)&tos;
      payload = sizeof(tos);
    }
    // xnu wants the descriptors of a message in one SCM_RIGHTS entry,
    // where linux takes several: a second one is appended to the first
    if (IsXnu() && h.cmsg_level == SOL_SOCKET && h.cmsg_type == SCM_RIGHTS &&
        rights >= 0) {
      uint32_t have;
      memcpy(&have, d + rights, 4);
      if (align_bsd(have + payload) > dstcap - rights)
        return -1;
      memmove(d + rights + have, data, payload);
      have += payload;
      memcpy(d + rights, &have, 4);
      di = rights + align_bsd(have);
      si += CMSG_ALIGN(h.cmsg_len);
      continue;
    }
    if (h.cmsg_level == SOL_SOCKET && h.cmsg_type == SCM_RIGHTS)
      rights = di;
    size_t blen = BSD_HDR + payload;
    if (align_bsd(blen) > dstcap - di)
      return -1;
    level2host(&h.cmsg_level, &h.cmsg_type);
    uint32_t len32 = blen;
    memcpy(d + di, &len32, 4);
    memcpy(d + di + 4, &h.cmsg_level, 4);
    memcpy(d + di + 8, &h.cmsg_type, 4);
    memcpy(d + di + BSD_HDR, data, payload);
    di += align_bsd(blen);
    si += CMSG_ALIGN(h.cmsg_len);
  }
  return di;
}

/**
 * Converts a host BSD control buffer into Linux's layout.
 *
 * The Linux form is larger per entry, so a result that outgrows
 * `dstcap` is cut at an entry boundary, the way MSG_CTRUNC does it.
 *
 * @return byte length written to `dst`
 */
size_t __cmsg2linux(const void *src, size_t srclen, void *dst, size_t dstcap) {
  const unsigned char *s = src;
  unsigned char *d = dst;
  size_t si = 0, di = 0;
  while (si + BSD_HDR <= srclen) {
    uint32_t blen;
    struct cmsghdr h = {0};
    memcpy(&blen, s + si, 4);
    if (blen < BSD_HDR || blen > srclen - si)
      break;
    size_t payload = blen - BSD_HDR;
    h.cmsg_len = sizeof(h) + payload;
    memcpy(&h.cmsg_level, s + si + 4, 4);
    memcpy(&h.cmsg_type, s + si + 8, 4);
    // xnu's IP_RECVDSTADDR carries the address linux's option for it
    // reports, see dualstack-xnu.c
    if (IsXnu() && h.cmsg_level == SOL_IP && h.cmsg_type == 7)
      h.cmsg_type = IP_RECVORIGDSTADDR;
    else
      level2linux(&h.cmsg_level, &h.cmsg_type);
    // xnu tags a received ttl with IP_RECVTTL and sends one byte; linux
    // tags it IP_TTL and sends an int
    bool ttl = IsXnu() && h.cmsg_level == SOL_IP && h.cmsg_type == IP_RECVTTL &&
               payload == 1;
    if (ttl) {
      h.cmsg_type = IP_TTL;
      h.cmsg_len = sizeof(h) + sizeof(int);
    }
    if (CMSG_ALIGN(h.cmsg_len) > dstcap - di)
      break;
    memcpy(d + di, &h, sizeof(h));
    if (ttl) {
      int v = s[si + BSD_HDR];
      memcpy(d + di + sizeof(h), &v, sizeof(v));
    } else {
      memcpy(d + di + sizeof(h), s + si + BSD_HDR, payload);
    }
    // xnu leaves ipi_spec_dst zero where linux puts the local address
    // the datagram was delivered to, which is ipi_addr here
    if (IsXnu() && h.cmsg_level == SOL_IP && h.cmsg_type == IP_PKTINFO &&
        payload == 12) {
      uint32_t spec, addr;
      memcpy(&spec, d + di + sizeof(h) + 4, 4);
      memcpy(&addr, d + di + sizeof(h) + 8, 4);
      if (!spec)
        memcpy(d + di + sizeof(h) + 4, &addr, 4);
    }
    // xnu's timeval has a 32-bit tv_usec and padding where linux's has
    // a 64-bit one
    if (IsXnu() && h.cmsg_level == SOL_SOCKET &&
        h.cmsg_type == SCM_TIMESTAMP && payload == 16) {
      int32_t usec;
      int64_t usec64;
      memcpy(&usec, s + si + BSD_HDR + 8, sizeof(usec));
      usec64 = usec;
      memcpy(d + di + sizeof(h) + 8, &usec64, sizeof(usec64));
    }
    di += CMSG_ALIGN(h.cmsg_len);
    si += align_bsd(blen);
  }
  return di;
}
