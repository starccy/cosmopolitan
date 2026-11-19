/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2023 Justine Alexandra Roberts Tunney                              │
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
#include "libc/sock/ifaddrs.h"
#include "libc/calls/calls.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/limits.h"
#include "libc/macros.h"
#include "libc/mem/mem.h"
#include "libc/nt/errors.h"
#include "libc/nt/iphlpapi.h"
#include "libc/nt/struct/ipadapteraddresses.h"
#include "libc/sock/internal.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/ifconf.h"
#include "libc/sock/struct/ifreq.h"
#include "libc/sock/struct/sockaddr6.h"
#include "libc/serialize.h"
#include "libc/sysv/errfuns.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/sock/ifname.h"
#include "libc/sock/struct/sockaddr_ll.h"
#include "libc/stdio/stdio.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/iff.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/sio.h"
#include "libc/sysv/consts/sock.h"

#define SIOCGIFAFLAG_IN6   3240126793  // bsd
#define SIOCGIFNETMASK_IN6 3240126757  // bsd

struct IfAddr {
  struct ifaddrs ifaddrs;
  char name[IFNAMSIZ];
  struct sockaddr_in addr;
  struct sockaddr_in netmask;
  struct sockaddr_in bstaddr;
  char pad[sizeof(struct sockaddr_storage)];
};

// linux's AF_PACKET entry for an interface, holding its link layer
// address; ifa_data (linux's rtnl_link_stats) is left null
struct IfAddrLL {
  struct ifaddrs ifaddrs;
  char name[IFNAMSIZ];
  struct sockaddr_ll addr;
};

struct IfAddr6Info {
  int addr_scope;
  int addr_flags;
};

struct IfAddr6 {
  struct ifaddrs ifaddrs;
  char name[IFNAMSIZ];
  struct sockaddr_in6 addr;
  struct sockaddr_in6 netmask;
  struct sockaddr_in6 bstaddr;  // unused
  struct IfAddr6Info info;
  char pad[sizeof(struct sockaddr_storage)];
};

/**
 * Frees network interface address list.
 */
void freeifaddrs(struct ifaddrs *ifp) {
  struct ifaddrs *next;
  while (ifp) {
    next = ifp->ifa_next;
    free(ifp);
    ifp = next;
  }
}

// hex repr to network order int
static uint128_t hex2no(const char *str) {
  uint128_t res = 0;
  const int max_quads = sizeof(uint128_t) * 2;
  int i = 0;
  while ((i < max_quads) && str[i]) {
    uint8_t acc = (((str[i] & 0xF) + (str[i] >> 6)) | ((str[i] >> 3) & 0x8));
    acc = acc << 4;
    i += 1;
    if (str[i]) {
      acc = acc | (((str[i] & 0xF) + (str[i] >> 6)) | ((str[i] >> 3) & 0x8));
      i += 1;
    }
    res = (res >> 8) | (((uint128_t)acc) << ((sizeof(uint128_t) - 1) * 8));
  }
  res = res >> ((max_quads - i) * 4);
  return res;
}

/**
 * Gets network interface IPv6 address list on linux.
 *
 * @return 0 on success, or -1 w/ errno
 */
static int getifaddrs_linux_ip6(struct ifconf *conf) {
  int fd;
  int n = 0;
  struct ifreq *ifreq = conf->ifc_req;
  const int bufsz = 44 + IFNAMSIZ + 1;
  char buf[bufsz + 1];  // one line max size
  if ((fd = sys_openat(0, "/proc/net/if_inet6", O_RDONLY, 0)) == -1) {
    return -1;
  }

  while ((n = sys_read(fd, &buf[n], bufsz - n)) &&
         ((char *)ifreq < (conf->ifc_buf + conf->ifc_len))) {
    // flags linux include/uapi/linux/if_addr.h:44
    // scope linux include/net/ipv6.h:L99

    //           *addr,   *index,   *plen,    *scope,   *flags,   *ifname
    char *s[] = {&buf[0], &buf[33], &buf[36], &buf[39], &buf[42], &buf[45]};
    int ifnamelen = 0;
    while (*s[5] == ' ') {
      ++s[5];
    }
    while (s[5][ifnamelen] > '\n') {
      ++ifnamelen;
    }
    buf[32] = buf[35] = buf[38] = buf[41] = buf[44] = s[5][ifnamelen] = '\0';
    bzero(ifreq, sizeof(*ifreq));
    ifreq->ifr_addr.sa_family = AF_INET6;
    memcpy(&ifreq->ifr_name, s[5], ifnamelen);
    *((uint128_t *)&ifreq->ifr6_addr) = hex2no(s[0]);
    ifreq->ifr6_ifindex = hex2no(s[1]);
    ifreq->ifr6_prefixlen = hex2no(s[2]);
    ifreq->ifr6_scope = hex2no(s[3]);
    ifreq->ifr6_flags = hex2no(s[4]);
    ++ifreq;
    int tlen = &s[5][ifnamelen] - &buf[0] + 1;
    n = bufsz - tlen;
    memcpy(&buf, &buf[tlen], n);
  }

  conf->ifc_len = (char *)ifreq - conf->ifc_buf;
  return sys_close(fd);
}

#define IFA_F_TEMPORARY  0x01
#define IFA_F_DEPRECATED 0x20
#define IFA_F_TENTATIVE  0x40
#define IFA_F_PERMANENT  0x80

#define IPV6_ADDR_LOOPBACK  0x10
#define IPV6_ADDR_LINKLOCAL 0x20
#define IPV6_ADDR_SITELOCAL 0x40

#define NT_AF_INET6 23

static int ip6_scope(const unsigned char *a) {
  static const unsigned char loopback[16] = {[15] = 1};
  if (a[0] == 0xfe && (a[1] & 0xc0) == 0x80)
    return IPV6_ADDR_LINKLOCAL;
  if (a[0] == 0xfe && (a[1] & 0xc0) == 0xc0)
    return IPV6_ADDR_SITELOCAL;
  if (!memcmp(a, loopback, 16))
    return IPV6_ADDR_LOOPBACK;
  return 0;
}

// the IPv6 addresses out of GetAdaptersAddresses, as the records the
// linux reader makes from /proc/net/if_inet6, with each one's interface
// flags alongside since SIOCGIFFLAGS knows only adapters that have an
// IPv4 address
static textwindows int getifaddrs_nt_ip6(struct ifconf *conf,
                                         unsigned short *iff, int maxiff) {
  uint32_t size = 0;
  uint32_t flags = kNtGaaFlagSkipAnycast | kNtGaaFlagSkipMulticast |
                   kNtGaaFlagSkipDnsServer | kNtGaaFlagIncludePrefix;
  struct NtIpAdapterAddresses *list;
  struct ifreq *ifreq = conf->ifc_req;
  struct ifreq *end = (struct ifreq *)(conf->ifc_buf + conf->ifc_len);
  int n = 0;
  conf->ifc_len = 0;
  if (GetAdaptersAddresses(NT_AF_INET6, flags, 0, 0, &size) !=
      kNtErrorBufferOverflow)
    return 0;
  if (!(list = malloc(size)))
    return -1;
  if (GetAdaptersAddresses(NT_AF_INET6, flags, 0, list, &size)) {
    free(list);
    return 0;
  }
  for (struct NtIpAdapterAddresses *aa = list; aa; aa = aa->Next) {
    char name[IFNAMSIZ];
    __nt_adapter_name(aa, name);
    short fl = __nt_adapter_flags(aa);
    for (struct NtIpAdapterUnicastAddress *ua = aa->FirstUnicastAddress;
         ua && ifreq + 1 <= end && n < maxiff; ua = ua->Next) {
      const unsigned char *sa = (const unsigned char *)ua->Address.lpSockaddr;
      if (ua->Address.iSockaddrLength < 28 || READ16LE(sa) != NT_AF_INET6)
        continue;
      bzero(ifreq, sizeof(*ifreq));
      ifreq->ifr_addr.sa_family = AF_INET6;
      memcpy(ifreq->ifr_name, name, IFNAMSIZ);
      memcpy(&ifreq->ifr6_addr, sa + 8, 16);
      ifreq->ifr6_ifindex = aa->Ipv6IfIndex;
      ifreq->ifr6_prefixlen = ua->OnLinkPrefixLength;
      ifreq->ifr6_scope = ip6_scope(sa + 8);
      ifreq->ifr6_flags =
          ua->SuffixOrigin == kNtIpSuffixOriginRandom ? IFA_F_TEMPORARY
                                                      : IFA_F_PERMANENT;
      if (ua->DadState == kNtIpDadStateTentative)
        ifreq->ifr6_flags |= IFA_F_TENTATIVE;
      else if (ua->DadState == kNtIpDadStateDeprecated)
        ifreq->ifr6_flags |= IFA_F_DEPRECATED;
      iff[n++] = fl;
      ++ifreq;
    }
  }
  free(list);
  conf->ifc_len = (char *)ifreq - conf->ifc_buf;
  return 0;
}

// xnu's NET_RT_IFLIST dump for AF_INET6: an RTM_IFINFO (struct
// if_msghdr, 112 bytes, index at 12, then a sockaddr_dl with the name)
// per interface, each followed by an RTM_NEWADDR (struct ifa_msghdr, 20
// bytes, addrs at 4, index at 12) per address and the sockaddrs its
// addrs bits name, rounded up to 4 bytes: the netmask at bit 2, which
// can stop short after its last nonzero byte, and the address at bit 5.
// A link-local address carries its interface index in bytes 2 and 3.
static int getifaddrs_xnu_ip6(struct ifconf *conf) {
  int mib[6] = {4 /* CTL_NET */, 17 /* PF_ROUTE */, 0, 30 /* AF_INET6 */,
                3 /* NET_RT_IFLIST */, 0};
  size_t len = 0;
  char *buf;
  char name[IFNAMSIZ] = "";
  uint16_t nameidx = 0;
  struct ifreq *ifreq = conf->ifc_req;
  struct ifreq *end = (struct ifreq *)(conf->ifc_buf + conf->ifc_len);
  conf->ifc_len = 0;
  if (sysctl(mib, 6, 0, &len, 0, 0) == -1 || !(buf = malloc(len)))
    return -1;
  if (sysctl(mib, 6, buf, &len, 0, 0) == -1) {
    free(buf);
    return -1;
  }
  for (size_t i = 0; i + 4 <= len && ifreq + 1 <= end;) {
    const unsigned char *p = (const unsigned char *)buf + i;
    uint16_t msglen = READ16LE(p);
    int addrs = READ32LE(p + 4);
    if (!msglen || msglen > len - i)
      break;
    if (p[3] == 0xe /* RTM_IFINFO */ && msglen >= 112 + 8) {
      const unsigned char *sdl = p + 112;
      nameidx = READ16LE(p + 12);
      name[0] = 0;
      if ((addrs & 0x10 /* RTA_IFP */) && sdl[1] == 18 /* AF_LINK */ &&
          sdl[5] && sdl[5] < IFNAMSIZ && 8 + sdl[5] <= msglen - 112) {
        memcpy(name, sdl + 8, sdl[5]);
        name[sdl[5]] = 0;
        if (!strcmp(name, "lo0"))
          strcpy(name, "lo");
      }
    } else if (p[3] == 0xc /* RTM_NEWADDR */ && msglen >= 20) {
      const unsigned char *sa = p + 20, *e = p + msglen, *mask = 0, *addr = 0;
      for (int bit = 0; bit < 8 && sa < e; bit++) {
        if (!(addrs & 1 << bit))
          continue;
        if (bit == 2)
          mask = sa;
        else if (bit == 5)
          addr = sa;
        sa += sa[0] ? (sa[0] + 3) & ~3u : 4;
      }
      if (addr && addr[0] >= 24 && addr[1] == 30 && name[0] &&
          READ16LE(p + 12) == nameidx) {
        bzero(ifreq, sizeof(*ifreq));
        ifreq->ifr_addr.sa_family = AF_INET6;
        memcpy(ifreq->ifr_name, name, IFNAMSIZ);
        unsigned char *a = (unsigned char *)&ifreq->ifr6_addr;
        memcpy(a, addr + 8, 16);
        if (a[0] == 0xfe && (a[1] & 0xc0) == 0x80)
          a[2] = a[3] = 0;
        int plen = 0;
        if (mask) {
          for (int k = 0; k < 16; k++) {
            unsigned b = 8 + k < mask[0] ? mask[8 + k] : 0;
            if (b == 0xff) {
              plen += 8;
              continue;
            }
            for (; b & 0x80; b <<= 1)
              plen++;
            break;
          }
        } else {
          plen = 128;
        }
        ifreq->ifr6_prefixlen = plen;
        ifreq->ifr6_ifindex = nameidx;
        ifreq->ifr6_scope = ip6_scope(a);
        ifreq->ifr6_flags = IFA_F_PERMANENT;
        ++ifreq;
      }
    }
    i += msglen;
  }
  free(buf);
  conf->ifc_len = (char *)ifreq - conf->ifc_buf;
  return 0;
}

/**
 * Gets network interface address list.
 *
 * @return 0 on success, or -1 w/ errno
 * @see tool/viz/getifaddrs.c for example code
 */

// linux: the rtnetlink dumps glibc and musl read, so every link is listed
// (down ones and ones without addresses too) with its full flags, its
// link layer address (none for a tun device) and its counters, ahead of
// the addresses in the order the kernel gives them

struct NlMsg {
  uint32_t len;
  uint16_t type;
  uint16_t flags;
  uint32_t seq;
  uint32_t pid;
};

struct NlIfInfo {
  uint8_t family;
  uint8_t pad;
  uint16_t type;
  int32_t index;
  uint32_t flags;
  uint32_t change;
};

struct NlIfAddr {
  uint8_t family;
  uint8_t prefixlen;
  uint8_t flags;
  uint8_t scope;
  uint32_t index;
};

struct NlAttr {
  uint16_t len;
  uint16_t type;
};

#define NL_ALIGN(n) (((n) + 3) & -4)

struct IfAddrNL {
  struct ifaddrs ifaddrs;
  char name[IFNAMSIZ];
  struct sockaddr_ll addr;
  struct sockaddr_ll brd;
  uint32_t stats[32];
};

struct NlLink {
  int index;
  unsigned flags;
  char name[IFNAMSIZ];
};

static int getifaddrs_nl_dump(int fd, int type, int seq, char **buf,
                              size_t *len) {
  struct {
    struct NlMsg h;
    uint8_t family;
    uint8_t pad[3];
  } req = {{sizeof(req), type, 1 | 0x300, seq, 0}, AF_UNSPEC};
  if (send(fd, &req, sizeof(req), 0) != sizeof(req))
    return -1;
  size_t cap = 0, n = 0;
  char *b = 0;
  for (;;) {
    if (cap - n < 65536) {
      char *b2;
      if (!(b2 = realloc(b, (cap += 65536)))) {
        free(b);
        return -1;
      }
      b = b2;
    }
    ssize_t got = recv(fd, b + n, cap - n, 0);
    if (got <= 0) {
      free(b);
      return -1;
    }
    // stop after the message that ends the dump
    for (char *m = b + n; m + sizeof(struct NlMsg) <= b + n + got;) {
      struct NlMsg *h = (struct NlMsg *)m;
      if (h->len < sizeof(*h) || m + h->len > b + n + got)
        break;
      if (h->seq == seq && (h->type == 3 || h->type == 2)) {
        *buf = b;
        *len = m - b;
        return h->type == 3 ? 0 : -1;
      }
      m += NL_ALIGN(h->len);
    }
    n += got;
  }
}

static int getifaddrs_linux_nl(struct ifaddrs **out) {
  int fd;
  if ((fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0)) == -1)
    return -1;
  char *lb = 0, *ab = 0;
  size_t ln, an;
  if (getifaddrs_nl_dump(fd, 18, 1, &lb, &ln) ||
      getifaddrs_nl_dump(fd, 22, 2, &ab, &an)) {
    free(lb);
    close(fd);
    return -1;
  }
  close(fd);

  int nlinks = 0;
  struct NlLink *links = 0;
  struct ifaddrs *res = 0, **tail = &res;
  int rc = 0;
  for (char *m = lb; m < lb + ln; m += NL_ALIGN(((struct NlMsg *)m)->len)) {
    struct NlMsg *h = (struct NlMsg *)m;
    if (h->type != 16)
      continue;
    struct NlIfInfo *ii = (struct NlIfInfo *)(h + 1);
    struct IfAddrNL *e;
    struct NlLink *l2;
    if (!(e = calloc(1, sizeof(*e))) ||
        !(l2 = realloc(links, (nlinks + 1) * sizeof(*links)))) {
      free(e);
      rc = -1;
      break;
    }
    links = l2;
    e->ifaddrs.ifa_name = e->name;
    e->ifaddrs.ifa_flags = ii->flags;
    for (char *a = (char *)(ii + 1); a + sizeof(struct NlAttr) <= m + h->len;
         a += NL_ALIGN(((struct NlAttr *)a)->len)) {
      struct NlAttr *at = (struct NlAttr *)a;
      if (at->len < sizeof(*at))
        break;
      char *pay = (char *)(at + 1);
      size_t plen = at->len - sizeof(*at);
      if (at->type == 3) {
        memcpy(e->name, pay, MIN(plen, IFNAMSIZ - 1));
      } else if (at->type == 1 || at->type == 2) {
        struct sockaddr_ll *ll = at->type == 1 ? &e->addr : &e->brd;
        ll->sll_family = AF_PACKET;
        ll->sll_ifindex = ii->index;
        ll->sll_hatype = ii->type;
        ll->sll_halen = MIN(plen, sizeof(ll->sll_addr));
        memcpy(ll->sll_addr, pay, ll->sll_halen);
        if (at->type == 1)
          e->ifaddrs.ifa_addr = (struct sockaddr *)ll;
        else
          e->ifaddrs.ifa_broadaddr = (struct sockaddr *)ll;
      } else if (at->type == 7) {
        memcpy(e->stats, pay, MIN(plen, sizeof(e->stats)));
        e->ifaddrs.ifa_data = e->stats;
      }
    }
    links[nlinks].index = ii->index;
    links[nlinks].flags = ii->flags;
    memcpy(links[nlinks].name, e->name, IFNAMSIZ);
    ++nlinks;
    *tail = (struct ifaddrs *)e;
    tail = &e->ifaddrs.ifa_next;
  }

  for (char *m = ab; !rc && m < ab + an;
       m += NL_ALIGN(((struct NlMsg *)m)->len)) {
    struct NlMsg *h = (struct NlMsg *)m;
    if (h->type != 20)
      continue;
    struct NlIfAddr *ia = (struct NlIfAddr *)(h + 1);
    if (ia->family != AF_INET && ia->family != AF_INET6)
      continue;
    struct NlLink *link = 0;
    for (int i = 0; i < nlinks; ++i)
      if (links[i].index == ia->index)
        link = links + i;
    char *local = 0, *address = 0, *brd = 0, *label = 0;
    uint32_t aflags = ia->flags;
    for (char *a = (char *)(ia + 1); a + sizeof(struct NlAttr) <= m + h->len;
         a += NL_ALIGN(((struct NlAttr *)a)->len)) {
      struct NlAttr *at = (struct NlAttr *)a;
      if (at->len < sizeof(*at))
        break;
      char *pay = (char *)(at + 1);
      if (at->type == 1)
        address = pay;
      else if (at->type == 2)
        local = pay;
      else if (at->type == 3)
        label = pay;
      else if (at->type == 4)
        brd = pay;
      else if (at->type == 8 && at->len >= sizeof(*at) + 4)
        aflags = READ32LE(pay);
    }
    char *addr = local ? local : address;
    char *peer = local && address ? address : 0;
    if (!addr)
      continue;
    struct ifaddrs *e;
    if (ia->family == AF_INET) {
      struct IfAddr *a4;
      if (!(a4 = calloc(1, sizeof(*a4)))) {
        rc = -1;
        break;
      }
      e = &a4->ifaddrs;
      e->ifa_name = a4->name;
      if (label)
        strlcpy(a4->name, label, IFNAMSIZ);
      else if (link)
        memcpy(a4->name, link->name, IFNAMSIZ);
      a4->addr.sin_family = AF_INET;
      memcpy(&a4->addr.sin_addr, addr, 4);
      e->ifa_addr = (struct sockaddr *)&a4->addr;
      a4->netmask.sin_family = AF_INET;
      a4->netmask.sin_addr.s_addr =
          ia->prefixlen ? htonl(~0u << (32 - MIN(ia->prefixlen, 32))) : 0;
      e->ifa_netmask = (struct sockaddr *)&a4->netmask;
      // the broadcast address, else IFA_ADDRESS when IFA_LOCAL came too
      // (the peer of a point to point link, or the address again)
      char *other = brd ? brd : peer;
      if (other) {
        a4->bstaddr.sin_family = AF_INET;
        memcpy(&a4->bstaddr.sin_addr, other, 4);
        e->ifa_broadaddr = (struct sockaddr *)&a4->bstaddr;
      }
    } else {
      struct IfAddr6 *a6;
      if (!(a6 = calloc(1, sizeof(*a6)))) {
        rc = -1;
        break;
      }
      e = &a6->ifaddrs;
      e->ifa_name = a6->name;
      if (link)
        memcpy(a6->name, link->name, IFNAMSIZ);
      a6->addr.sin6_family = AF_INET6;
      memcpy(&a6->addr.sin6_addr, addr, 16);
      unsigned char *b = (unsigned char *)addr;
      if ((b[0] == 0xfe && (b[1] & 0xc0) == 0x80) ||
          (b[0] == 0xff && (b[1] & 0x0f) == 2))
        a6->addr.sin6_scope_id = ia->index;
      e->ifa_addr = (struct sockaddr *)&a6->addr;
      a6->netmask.sin6_family = AF_INET6;
      unsigned char *mk = (unsigned char *)&a6->netmask.sin6_addr;
      for (int k = 0, plen = ia->prefixlen; k < 16; k++)
        mk[k] = (unsigned char)(0xff00 >> MIN(8, MAX(0, plen - 8 * k)));
      e->ifa_netmask = (struct sockaddr *)&a6->netmask;
      if (peer) {
        a6->bstaddr.sin6_family = AF_INET6;
        memcpy(&a6->bstaddr.sin6_addr, peer, 16);
        e->ifa_broadaddr = (struct sockaddr *)&a6->bstaddr;
      }
      // cosmo's extension, as /proc/net/if_inet6 has them
      a6->info.addr_flags = aflags;
      a6->info.addr_scope = ia->scope == 254   ? IPV6_ADDR_LOOPBACK
                            : ia->scope == 253 ? IPV6_ADDR_LINKLOCAL
                            : ia->scope == 200 ? IPV6_ADDR_SITELOCAL
                                               : 0;
      e->ifa_data = &a6->info;
    }
    if (link)
      e->ifa_flags = link->flags;
    *tail = e;
    tail = &e->ifa_next;
  }
  free(links);
  free(lb);
  free(ab);
  if (rc) {
    freeifaddrs(res);
    return enomem();
  }
  *out = res;
  return 0;
}

int getifaddrs(struct ifaddrs **out_ifpp) {
  // linux has it all in two netlink dumps; the ioctls are the fallback
  if (IsLinux() && !getifaddrs_linux_nl(out_ifpp))
    return 0;
  int rc = -1;
  int fd, fd6 = -1;
  if ((fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0)) != -1) {
    char *data;
    size_t size;
    if ((data = malloc((size = 16384)))) {
      struct ifconf conf;
      conf.ifc_buf = data;
      conf.ifc_len = size;
      if (!ioctl(fd, SIOCGIFCONF, &conf)) {
        unsigned short iff6[64];
        int niff6 = 0;
        if (IsLinux() || IsWindows() || IsXnu()) {
          struct ifconf confl6;
          confl6.ifc_buf = data + conf.ifc_len;
          confl6.ifc_len = size - conf.ifc_len;
          if (IsLinux()) {
            rc = getifaddrs_linux_ip6(&confl6);
          } else if (IsWindows()) {
            rc = getifaddrs_nt_ip6(&confl6, iff6, ARRAYLEN(iff6));
          } else {
            rc = getifaddrs_xnu_ip6(&confl6);
          }
          if (rc) {
            free(data);
            close(fd);
            return rc;
          }
          conf.ifc_len += confl6.ifc_len;
        }

        // entries go on the end, so the list reads in the order the
        // kernel gave them like it does with glibc
        struct ifaddrs *res = 0;
        struct ifaddrs **tail = &res;
        for (struct ifreq *ifr = (struct ifreq *)data;
             (char *)ifr < data + conf.ifc_len; ++ifr) {
          uint16_t family = ifr->ifr_addr.sa_family;
          if (family == AF_INET) {
            struct IfAddr *addr;
            if ((addr = calloc(1, sizeof(struct IfAddr)))) {
              memcpy(addr->name, ifr->ifr_name, IFNAMSIZ);
              addr->ifaddrs.ifa_name = addr->name;
              memcpy(&addr->addr, &ifr->ifr_addr, sizeof(struct sockaddr_in));
              addr->ifaddrs.ifa_addr = (struct sockaddr *)&addr->addr;
              addr->ifaddrs.ifa_netmask = (struct sockaddr *)&addr->netmask;
              if (!ioctl(fd, SIOCGIFFLAGS, ifr)) {
                addr->ifaddrs.ifa_flags = ifr->ifr_flags;
              }
              if (!ioctl(fd, SIOCGIFNETMASK, ifr)) {
                memcpy(&addr->netmask, &ifr->ifr_addr,
                       sizeof(struct sockaddr_in));
              }
              unsigned long op;
              if (addr->ifaddrs.ifa_flags & IFF_BROADCAST) {
                op = SIOCGIFBRDADDR;
              } else if (addr->ifaddrs.ifa_flags & IFF_POINTOPOINT) {
                op = SIOCGIFDSTADDR;
              } else {
                op = 0;
              }
              if (op && !ioctl(fd, op, ifr)) {
                memcpy(&addr->bstaddr, &ifr->ifr_addr,
                       sizeof(struct sockaddr_in));
                addr->ifaddrs.ifa_broadaddr =  // is union'd w/ ifu_dstaddr
                    (struct sockaddr *)&addr->bstaddr;
              }
              *tail = (struct ifaddrs *)addr;
              tail = &addr->ifaddrs.ifa_next;
            }
          } else if (family == AF_INET6) {
            struct IfAddr6 *addr6;
            if ((addr6 = calloc(1, sizeof(struct IfAddr6)))) {
              addr6->ifaddrs.ifa_name = addr6->name;
              addr6->ifaddrs.ifa_addr = (struct sockaddr *)&addr6->addr;
              addr6->ifaddrs.ifa_netmask = (struct sockaddr *)&addr6->netmask;
              addr6->ifaddrs.ifa_broadaddr = (struct sockaddr *)&addr6->bstaddr;
              addr6->ifaddrs.ifa_data = (void *)&addr6->info;

              addr6->info.addr_scope = ifr->ifr6_scope;
              addr6->info.addr_flags = ifr->ifr6_flags;

              memcpy(&addr6->name, &ifr->ifr_name, IFNAMSIZ);

              // the scope id names the interface for link and site
              // local addresses only, as glibc has it
              bool scoped = ifr->ifr6_scope == IPV6_ADDR_LINKLOCAL ||
                            ifr->ifr6_scope == IPV6_ADDR_SITELOCAL;
              addr6->addr.sin6_family = AF_INET6;
              addr6->addr.sin6_port = 0;
              addr6->addr.sin6_flowinfo = 0;
              addr6->addr.sin6_scope_id = scoped ? ifr->ifr6_ifindex : 0;
              memcpy(&addr6->addr.sin6_addr, &ifr->ifr6_addr,
                     sizeof(struct in6_addr));

              addr6->netmask.sin6_family = AF_INET6;
              addr6->netmask.sin6_port = 0;
              addr6->netmask.sin6_flowinfo = 0;
              addr6->netmask.sin6_scope_id = addr6->addr.sin6_scope_id;
              if (IsBsd() && !IsXnu()) {
                // on non-xnu bsd, SIOCGIFCONF omits prefixlen and addr flags
                if (fd6 == -1) {
                  fd6 = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
                }
                if (fd6 != -1) {
                  uint8_t in6req[288];  // BSD struct in6_ifreq
                  uint8_t host_af6 = __af2host(AF_INET6);
                  bzero(&in6req, sizeof(in6req));
                  memcpy(&in6req, &ifr->ifr_name, IFNAMSIZ);
                  in6req[16] = 28;  // sin6_len sizeof(struct sockaddr_in6_bsd)
                  in6req[17] = host_af6;  // sin6_family
                  memcpy(&in6req[24], &addr6->addr.sin6_addr,
                         sizeof(struct in6_addr));  // sin6_addr
                  if (!ioctl(fd6, SIOCGIFAFLAG_IN6, &in6req)) {
                    addr6->info.addr_flags =
                        *(int *)(&in6req[16]);  // ifru_flags6
                  }
                  in6req[16] = 28;        // sin6_len
                  in6req[17] = host_af6;  // sin6_family
                  if (!ioctl(fd6, SIOCGIFNETMASK_IN6, &in6req)) {
                    memcpy(&(addr6->netmask.sin6_addr), &in6req[24],
                           sizeof(struct in6_addr));
                  }
                }
              } else {
                unsigned char *m = (unsigned char *)&addr6->netmask.sin6_addr;
                for (int k = 0, plen = ifr->ifr6_prefixlen; k < 16; k++) {
                  int bits = MIN(8, MAX(0, plen - 8 * k));
                  m[k] = (unsigned char)(0xff00 >> bits);
                }
              }

              if (IsWindows()) {
                if (niff6 < ARRAYLEN(iff6))
                  addr6->ifaddrs.ifa_flags = iff6[niff6];
              } else if (!ioctl(fd, SIOCGIFFLAGS, ifr)) {
                addr6->ifaddrs.ifa_flags = ifr->ifr_flags;
              }
              niff6++;

              bzero(&addr6->bstaddr, sizeof(struct sockaddr_in6));
              *tail = (struct ifaddrs *)addr6;
              tail = &addr6->ifaddrs.ifa_next;
            }
          }
        }
        // one AF_PACKET entry per interface, in front like linux
        struct ifaddrs *pkt = 0;
        struct ifaddrs **pkttail = &pkt;
        char names[64][IFNAMSIZ];
        int nnames = 0;
        for (struct ifreq *ifr = (struct ifreq *)data;
             (char *)ifr < data + conf.ifc_len && nnames < 64; ++ifr) {
          char base[IFNAMSIZ];
          size_t len = strcspn(ifr->ifr_name, ":");
          int dup = 0;
          if (!len || len >= IFNAMSIZ)
            continue;
          memcpy(base, ifr->ifr_name, len);
          base[len] = 0;
          for (int i = 0; i < nnames; ++i)
            if (!strcmp(names[i], base))
              dup = 1;
          if (dup)
            continue;
          strcpy(names[nnames++], base);
          struct ifreq hw = {0};
          strcpy(hw.ifr_name, base);
          if (ioctl(fd, SIOCGIFHWADDR, &hw))
            continue;
          struct IfAddrLL *ll;
          if (!(ll = calloc(1, sizeof(*ll))))
            continue;
          strcpy(ll->name, base);
          ll->ifaddrs.ifa_name = ll->name;
          ll->ifaddrs.ifa_addr = (struct sockaddr *)&ll->addr;
          ll->addr.sll_family = AF_PACKET;
          ll->addr.sll_ifindex = if_nametoindex(base);
          ll->addr.sll_hatype = hw.ifr_hwaddr.sa_family;
          ll->addr.sll_halen = 6;
          memcpy(ll->addr.sll_addr, hw.ifr_hwaddr.sa_data, 6);
          struct ifreq fl = {0};
          strcpy(fl.ifr_name, base);
          if (!ioctl(fd, SIOCGIFFLAGS, &fl))
            ll->ifaddrs.ifa_flags = (unsigned short)fl.ifr_flags;
          *pkttail = (struct ifaddrs *)ll;
          pkttail = &ll->ifaddrs.ifa_next;
        }
        *pkttail = res;
        *out_ifpp = pkt;
        rc = 0;
      }
      free(data);
    }
    close(fd);
    if (fd6 != -1) {
      close(fd6);
    }
  }
  return rc;
}
