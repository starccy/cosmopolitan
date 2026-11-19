#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/struct/iovec.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/cosmotime.h"
#include "libc/errno.h"
#include "libc/intrin/fds.h"
#include "libc/macros.h"
#include "libc/mem/mem.h"
#include "libc/sock/internal.h"
#include "libc/sock/ifname.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/cmsghdr.h"
#include "libc/sock/struct/ifreq.h"
#include "libc/sock/struct/msghdr.h"
#include "libc/sock/struct/pollfd.h"
#include "libc/sock/struct/pollfd.internal.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/sock/struct/sockaddr.internal.h"
#include "libc/sock/struct/sockaddr6.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/ip.h"
#include "libc/sysv/consts/ipproto.h"
#include "libc/sysv/consts/ipv6.h"
#include "libc/sysv/consts/msg.h"
#include "libc/sysv/consts/sio.h"
#include "libc/sysv/consts/poll.h"
#include "libc/sysv/consts/so.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/consts/sol.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/errno.h"
#include "libc/sysv/pib.h"

// an inet datagram socket on xnu, the parts linux has differently
//
// - an icmp error for a connected socket: xnu keeps it as so_error,
//   which poll() shows as readable and the next receive, send or
//   SO_ERROR takes. linux shows POLLERR. poll() takes it here when it
//   finds the socket readable with nothing to read, and keeps it on the
//   descriptor for the call that comes next
// - IP_RECVERR and IPV6_RECVERR: linux queues the datagram the error
//   is about along with it, for recvmsg(MSG_ERRQUEUE), which also
//   clears the error. the last datagram sent is kept here while the
//   option is on. an ipv6 datagram too big to send is queued too, with
//   no data, as linux's ipv6_local_error() queues it
// - a datagram to a multicast group with no IP_MULTICAST_IF set goes
//   out the interface of the address the socket is bound to, which is
//   how linux routes it; xnu wants the interface named
// - SO_SNDBUF: linux sends a datagram bigger than the buffer when
//   nothing is in flight; xnu says EMSGSIZE above it, so the kernel's
//   figure stays at a datagram's maximum. SO_RCVBUF: linux's empty
//   queue takes a datagram bigger than the buffer, and a datagram in
//   it costs more than its size; xnu's queue takes what fits the
//   figure, which is set a little over linux's. both are read back as
//   linux reports them
// - a disconnect (connect to AF_UNSPEC) on linux keeps what bind()
//   named and drops the rest of the address; xnu drops the address and
//   keeps the port. a connect to port 0 is a connect with no peer on
//   linux, whose unbound socket gets a loopback address of its own,
//   where xnu says EADDRNOTAVAIL
// - SO_REUSEADDR and SO_REUSEPORT: two sockets of this process share
//   an address when both set the same one of the two, as linux has
//   it; xnu takes any pair with SO_REUSEPORT, which setsockopt() sets
//   for SO_REUSEADDR as well
// - a datagram an ipv4 sender sent to an ipv6 socket is named AF_INET
//   by xnu, where linux maps the address
// - IP_MULTICAST_LOOP off still has a datagram sent over the loopback
//   interface come back on linux; xnu drops it, so the kernel's flag
//   stays on while the interface is lo0
// - a socket that left a group still gets its datagrams on linux while
//   another socket of the host is in it (IP_MULTICAST_ALL); xnu stops
//   them, so a membership another socket of this process shares is
//   dropped only when the last of them leaves

#define XSOL_SOCKET  0xffff
#define XSO_REUSEADDR 0x0004
#define XSO_SNDBUF   0x1001
#define XSO_RCVBUF   0x1002
#define XSO_ERROR    0x1007
#define XIP_MULTICAST_IF 9
#define XIP_MULTICAST_LOOP 11
#define XIP_ADD_MEMBERSHIP 12
#define XIP_DROP_MEMBERSHIP 13
#define XAF_INET     2
#define XAF_INET6    30
#define XPOLLIN      1
#define XPOLLERR     8

#define RECV_ERR 64  // see dualstack-xnu.c

// linux's sock_extended_err
struct ExtErr {
  uint32_t ee_errno;
  uint8_t ee_origin, ee_type, ee_code, ee_pad;
  uint32_t ee_info, ee_data;
};
#define SO_EE_ORIGIN_LOCAL 1
#define SO_EE_ORIGIN_ICMP  2
#define SO_EE_ORIGIN_ICMP6 3

// a group a socket joined, and whether it has left as far as linux is
// concerned while the kernel still has it in
struct Member {
  struct Member *next;
  int fd;
  uint32_t group, iface;
  bool left;
};

// the last datagram a socket with IP_RECVERR sent, and the error about
// it when one is queued
struct Slot {
  struct Slot *next;
  int fd;
  bool queued;
  int err;
  uint8_t origin, type, code;
  uint32_t info;
  union sockaddr_storage_linux peer;
  uint32_t peerlen;
  size_t len;
  char *data;
};

static struct {
  atomic_int lock;
  struct Slot *head;
  struct Member *members;
} g_udp;

static void Lock(void) {
  while (atomic_exchange_explicit(&g_udp.lock, 1, memory_order_acquire))
    pthread_pause_np();
}

static void Unlock(void) {
  atomic_store_explicit(&g_udp.lock, 0, memory_order_release);
}

static struct Fd *FdOf(int fd) {
  if (fd < 0 || fd >= __get_pib()->fds.n)
    return 0;
  return __get_pib()->fds.p + fd;
}

bool __xnu_udp(int fd) {
  struct Fd *f = FdOf(fd);
  return f && f->xnuudp;
}

// the slot of fd, made if asked
static struct Slot *Find(int fd, bool make) {
  struct Slot *s;
  for (s = g_udp.head; s; s = s->next)
    if (s->fd == fd)
      return s;
  if (!make || !(s = calloc(1, sizeof(*s))))
    return 0;
  s->fd = fd;
  s->next = g_udp.head;
  g_udp.head = s;
  return s;
}

static void Drop(int fd) {
  struct Slot **p, *s;
  for (p = &g_udp.head; (s = *p); p = &s->next)
    if (s->fd == fd) {
      *p = s->next;
      free(s->data);
      free(s);
      return;
    }
}

// the kernel's membership of fd in a group, off
static void HostDrop(int fd, uint32_t group, uint32_t iface) {
  struct {
    uint32_t group, iface;
  } mr = {group, iface};
  int e = errno;
  sys_setsockopt(fd, IPPROTO_IP, XIP_DROP_MEMBERSHIP, &mr, sizeof(mr));
  errno = e;
}

// drops the kernel memberships kept for sockets that left the group,
// once nobody of this process is in it
static void Settle(uint32_t group, uint32_t iface) {
  struct Member *m;
  for (m = g_udp.members; m; m = m->next)
    if (m->group == group && m->iface == iface && !m->left)
      return;
  struct Member **p;
  while ((m = *(p = &g_udp.members)) || 1) {
    for (p = &g_udp.members; (m = *p); p = &m->next)
      if (m->group == group && m->iface == iface)
        break;
    if (!m)
      break;
    *p = m->next;
    HostDrop(m->fd, group, iface);
    free(m);
  }
}

/**
 * IP_ADD_MEMBERSHIP and IP_DROP_MEMBERSHIP on an ipv4 datagram socket,
 * `mr` an ip_mreq.
 */
int __xnu_udp_member(int fd, int optname, const void *mr) {
  uint32_t group, iface;
  memcpy(&group, mr, 4);
  memcpy(&iface, (const char *)mr + 4, 4);
  if (optname == IP_ADD_MEMBERSHIP) {
    struct Member *m;
    Lock();
    for (m = g_udp.members; m; m = m->next)
      if (m->fd == fd && m->group == group && m->iface == iface && m->left) {
        // back in a group the kernel never saw it leave
        m->left = false;
        Unlock();
        return 0;
      }
    Unlock();
    if (sys_setsockopt(fd, IPPROTO_IP, XIP_ADD_MEMBERSHIP, mr, 8) == -1)
      return -1;
    if ((m = calloc(1, sizeof(*m)))) {
      m->fd = fd;
      m->group = group;
      m->iface = iface;
      Lock();
      m->next = g_udp.members;
      g_udp.members = m;
      Unlock();
    }
    return 0;
  }
  struct Member *m, *other = 0, *gone = 0;
  Lock();
  for (m = g_udp.members; m; m = m->next) {
    if (m->group != group || m->iface != iface)
      continue;
    if (m->fd == fd && !m->left)
      break;
    if (m->fd == fd)
      gone = m;
    if (m->fd != fd && !m->left)
      other = m;
  }
  if (!m) {
    Unlock();
    // left already, as far as linux knows
    if (gone)
      return eaddrnotavail();
    return sys_setsockopt(fd, IPPROTO_IP, XIP_DROP_MEMBERSHIP, mr, 8);
  }
  if (other) {
    m->left = true;
    Unlock();
    return 0;
  }
  m->left = true;
  Settle(group, iface);
  Unlock();
  return 0;
}

static void Forget(int fd) {
  struct Member **p, *m;
  for (p = &g_udp.members; (m = *p);) {
    if (m->fd != fd) {
      p = &m->next;
      continue;
    }
    *p = m->next;
    uint32_t group = m->group, iface = m->iface;
    free(m);
    Settle(group, iface);
    p = &g_udp.members;
  }
}

void __xnu_udp_close(int fd) {
  Lock();
  Drop(fd);
  Forget(fd);
  Unlock();
}

// whether the socket's multicast interface is lo0
static bool LoopbackIf(int fd) {
  struct in_addr ifa = {0};
  uint32_t n = sizeof(ifa);
  int e = errno;
  int r = sys_getsockopt(fd, IPPROTO_IP, XIP_MULTICAST_IF, &ifa, &n);
  errno = e;
  return r != -1 && (ntohl(ifa.s_addr) & 0xff000000) == 0x7f000000;
}

/**
 * The kernel's IP_MULTICAST_LOOP after the interface or the option
 * changed: on over lo0, as set otherwise.
 */
void __xnu_udp_mcast_if_changed(int fd) {
  struct Fd *f = FdOf(fd);
  if (!f || f->xnumloop != 1)
    return;
  int on = LoopbackIf(fd) ? 1 : 0;
  int e = errno;
  sys_setsockopt(fd, IPPROTO_IP, XIP_MULTICAST_LOOP, &on, sizeof(on));
  errno = e;
}

int __xnu_udp_mcast_loop(int fd, int v) {
  struct Fd *f = FdOf(fd);
  if (f)
    f->xnumloop = v ? 2 : 1;
  int on = v || LoopbackIf(fd) ? 1 : 0;
  return sys_setsockopt(fd, IPPROTO_IP, XIP_MULTICAST_LOOP, &on, sizeof(on));
}

bool __xnu_udp_mcast_loop_get(int fd, int *out) {
  struct Fd *f = FdOf(fd);
  if (!f || !f->xnumloop)
    return false;
  *out = f->xnumloop - 1;
  return true;
}

/**
 * The ipv4 address of interface `ifindex`, 0 if it has none.
 */
uint32_t __xnu_udp_ifaddr(int fd, int ifindex) {
  struct ifreq ifr = {0};
  int e = errno;
  uint32_t r = 0;
  if (if_indextoname(ifindex, ifr.ifr_name) &&
      ioctl(fd, SIOCGIFADDR, &ifr) != -1)
    r = ((struct sockaddr_in *)&ifr.ifr_addr)->sin_addr.s_addr;
  errno = e;
  return r;
}

static int Family(int fd, union sockaddr_storage_bsd *ss, uint32_t *len) {
  int e = errno;
  *len = sizeof(*ss);
  int r = __sys_getsockname(fd, ss, len) == -1 ? -1 : ss->sa.sa_family;
  errno = e;
  return r;
}

// the peer in linux's layout, 0 for none
static uint32_t Peer(int fd, union sockaddr_storage_linux *out) {
  union sockaddr_storage_bsd bsd;
  uint32_t len = sizeof(bsd), n = sizeof(*out);
  int e = errno;
  bzero(out, sizeof(*out));
  if (__sys_getpeername(fd, &bsd, &len) != -1)
    sockaddr2linux(&bsd, len, out, &n);
  else
    n = 0;
  errno = e;
  return n;
}

// queues err about the last datagram sent, when IP_RECVERR is on
static void Note(int fd, int err) {
  struct Fd *f = FdOf(fd);
  if (!f || !(f->recvopts & RECV_ERR))
    return;
  Lock();
  struct Slot *s = Find(fd, false);
  if (s && s->data) {
    bool v6 = f->xnudgram6;
    s->queued = true;
    s->err = err;
    s->origin = v6 ? SO_EE_ORIGIN_ICMP6 : SO_EE_ORIGIN_ICMP;
    s->type = v6 ? 1 /* ICMP6_DST_UNREACH */ : 3 /* ICMP_DEST_UNREACH */;
    s->code = v6 ? 4 /* ICMP6_DST_UNREACH_NOPORT */ : 3 /* ICMP_PORT_UNREACH */;
    s->info = 0;
  }
  Unlock();
}

// takes the error kept on fd, or `kernel`, which is one the kernel
// already gave for it; 0 for none
int __xnu_udp_take_error(int fd, int kernel) {
  struct Fd *f = FdOf(fd);
  if (!f)
    return kernel;
  int e = f->soerror;
  f->soerror = 0;
  if (!e && kernel) {
    e = kernel;
    Note(fd, e);
  }
  return e;
}

void __xnu_udp_failed(int fd, int err) {
  if (err == ECONNREFUSED)
    Note(fd, err);
}

static bool Multicast4(const void *addr, uint32_t len) {
  if (!addr || len < sizeof(struct sockaddr_in))
    return false;
  const struct sockaddr_in *in = addr;
  return in->sin_family == AF_INET &&
         (ntohl(in->sin_addr.s_addr) & 0xf0000000) == 0xe0000000;
}

/**
 * Names the socket's bound address as its multicast interface when a
 * datagram goes to a group and none was named.
 */
void __xnu_udp_mcast_if(int fd, const void *addr, uint32_t len) {
  if (!Multicast4(addr, len))
    return;
  int e = errno;
  struct in_addr ifa = {0};
  uint32_t n = sizeof(ifa);
  union sockaddr_storage_bsd me;
  uint32_t melen;
  if (sys_getsockopt(fd, IPPROTO_IP, XIP_MULTICAST_IF, &ifa, &n) != -1 &&
      !ifa.s_addr && Family(fd, &me, &melen) == XAF_INET &&
      me.sin.sin_addr.s_addr &&
      sys_setsockopt(fd, IPPROTO_IP, XIP_MULTICAST_IF, &me.sin.sin_addr,
                     sizeof(me.sin.sin_addr)) != -1)
    __xnu_udp_mcast_if_changed(fd);
  errno = e;
}

static bool Mapped(const void *addr, uint32_t len) {
  static const uint8_t pfx[12] = {[10] = 0xff, [11] = 0xff};
  if (!addr || len < sizeof(struct sockaddr_in))
    return false;
  const struct sockaddr *sa = addr;
  if (sa->sa_family == AF_INET)
    return true;
  return sa->sa_family == AF_INET6 && len >= sizeof(struct sockaddr_in6) &&
         !memcmp(((const struct sockaddr_in6 *)addr)->sin6_addr.s6_addr, pfx,
                 12);
}

/**
 * What linux does before a send on an inet datagram socket: an error
 * waiting is the send's, and an ipv6 datagram over 65527 bytes is too
 * big. Returns -1 with errno for those.
 */
int __xnu_udp_presend(int fd, const void *addr, uint32_t len, size_t bytes) {
  struct Fd *f = FdOf(fd);
  int e = __xnu_udp_take_error(fd, 0);
  if (e) {
    errno = e;
    return -1;
  }
  union sockaddr_storage_linux peer;
  uint32_t peerlen = 0;
  if (f && f->xnudgram6 && bytes > 65527 && !addr)
    peerlen = Peer(fd, &peer);
  if (f && f->xnudgram6 && bytes > 65527 &&
      !Mapped(addr ? addr : &peer, addr ? len : peerlen)) {
    if (f->recvopts & RECV_ERR) {
      Lock();
      struct Slot *s = Find(fd, true);
      if (s) {
        s->queued = true;
        s->err = EMSGSIZE;
        s->origin = SO_EE_ORIGIN_LOCAL;
        s->type = s->code = 0;
        s->info = bytes;
        s->len = 0;
        bzero(&s->peer, sizeof(s->peer));
        if (addr && len) {
          s->peerlen = MIN(len, sizeof(s->peer));
          memcpy(&s->peer, addr, s->peerlen);
        } else {
          s->peerlen = Peer(fd, &s->peer);
        }
      }
      Unlock();
    }
    return emsgsize();
  }
  __xnu_udp_mcast_if(fd, addr, len);
  return 0;
}

/**
 * Notes how a send went: a copy of the datagram is kept for the error
 * queue while IP_RECVERR is on, and a refusal is queued.
 */
void __xnu_udp_sent(int fd, ssize_t rc, const struct iovec *iov, int iovlen,
                    const void *addr, uint32_t len) {
  struct Fd *f = FdOf(fd);
  if (rc == -1) {
    __xnu_udp_failed(fd, errno);
    return;
  }
  if (!f || !(f->recvopts & RECV_ERR))
    return;
  size_t total = 0;
  for (int i = 0; i < iovlen; ++i)
    total += iov[i].iov_len;
  char *copy = malloc(total ? total : 1);
  if (!copy)
    return;
  size_t at = 0;
  for (int i = 0; i < iovlen; ++i) {
    memcpy(copy + at, iov[i].iov_base, iov[i].iov_len);
    at += iov[i].iov_len;
  }
  Lock();
  struct Slot *s = Find(fd, true);
  if (!s) {
    free(copy);
  } else {
    free(s->data);
    s->data = copy;
    s->len = total;
    s->queued = false;
    bzero(&s->peer, sizeof(s->peer));
    if (addr && len) {
      s->peerlen = MIN(len, sizeof(s->peer));
      memcpy(&s->peer, addr, s->peerlen);
    } else {
      s->peerlen = Peer(fd, &s->peer);
    }
  }
  Unlock();
}

/**
 * recvmsg(MSG_ERRQUEUE) on an inet datagram socket: the queued error
 * with the datagram it's about, as linux's ip_recv_error() gives it.
 * EAGAIN when none is queued.
 */
ssize_t __xnu_udp_errqueue(int fd, struct msghdr *msg, int flags) {
  struct Fd *f = FdOf(fd);
  Lock();
  struct Slot *s = Find(fd, false);
  if (!s || !s->queued) {
    Unlock();
    return eagain();
  }
  // the data
  size_t at = 0;
  for (int i = 0; i < msg->msg_iovlen && at < s->len; ++i) {
    size_t n = MIN(msg->msg_iov[i].iov_len, s->len - at);
    memcpy(msg->msg_iov[i].iov_base, s->data + at, n);
    at += n;
  }
  msg->msg_flags = MSG_ERRQUEUE;
  if (at < s->len)
    msg->msg_flags |= MSG_TRUNC;
  // the destination
  if (msg->msg_name && msg->msg_namelen) {
    memcpy(msg->msg_name, &s->peer, MIN(msg->msg_namelen, s->peerlen));
    msg->msg_namelen = s->peerlen;
  } else {
    msg->msg_namelen = 0;
  }
  // the error, and who sent it: this host for an icmp error, nobody
  // for a local one
  bool v6 = f && f->xnudgram6 && !(s->peerlen >= 2 &&
                                   s->peer.sa.sa_family == AF_INET);
  size_t addrlen = v6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
  size_t plen = sizeof(struct ExtErr) + addrlen;
  if (msg->msg_control && msg->msg_controllen >= CMSG_SPACE(plen)) {
    char *c = msg->msg_control;
    struct cmsghdr h = {.cmsg_len = CMSG_LEN(plen),
                        .cmsg_level = v6 ? SOL_IPV6 : SOL_IP,
                        .cmsg_type = v6 ? IPV6_RECVERR : IP_RECVERR};
    struct ExtErr ee = {s->err, s->origin, s->type, s->code, 0, s->info, 0};
    union sockaddr_storage_linux from = {0};
    if (s->origin != SO_EE_ORIGIN_LOCAL) {
      if (v6) {
        from.sin6.sin6_family = AF_INET6;
        from.sin6.sin6_addr.s6_addr[15] = 1;
      } else {
        from.sin.sin_family = AF_INET;
        from.sin.sin_addr.s_addr = htonl(0x7f000001);
      }
    }
    bzero(c, CMSG_SPACE(plen));
    memcpy(c, &h, sizeof(h));
    memcpy(c + CMSG_LEN(0), &ee, sizeof(ee));
    memcpy(c + CMSG_LEN(0) + sizeof(ee), &from, addrlen);
    msg->msg_controllen = CMSG_SPACE(plen);
  } else {
    msg->msg_controllen = 0;
    msg->msg_flags |= MSG_CTRUNC;
  }
  s->queued = false;
  Unlock();
  // the socket's error goes with it
  if (f)
    f->soerror = 0;
  int kerr = 0;
  uint32_t n = sizeof(kerr);
  int e = errno;
  sys_getsockopt(fd, XSOL_SOCKET, XSO_ERROR, &kerr, &n);
  errno = e;
  return at;
}

/**
 * Asks the kernel for readability on every inet datagram socket in a
 * poll set, so an error wakes the wait. `added` notes which entries
 * got it: 1 for one the caller didn't ask for, 2 for one it did.
 * Returns whether any entry is watched.
 */
bool __xnu_udp_poll_prep(struct pollfd *host, size_t nfds, uint8_t *added) {
  bool any = false;
  for (size_t i = 0; i < nfds; ++i) {
    added[i] = 0;
    if (host[i].fd < 0 || !__xnu_udp(host[i].fd))
      continue;
    any = true;
    if (host[i].events & XPOLLIN) {
      added[i] = 2;
    } else {
      host[i].events |= XPOLLIN;
      added[i] = 1;
    }
  }
  return any;
}

/**
 * After the kernel's poll: a watched socket reported readable has its
 * error taken and reported as POLLERR; readability nobody asked for
 * goes. Returns whether an entry was left with nothing.
 */
bool __xnu_udp_poll_fix(struct pollfd *host, size_t nfds, const uint8_t *added) {
  bool stripped = false;
  int e = errno;
  for (size_t i = 0; i < nfds; ++i) {
    if (!added[i] || host[i].fd < 0 || !(host[i].revents & XPOLLIN))
      continue;
    int fd = host[i].fd, err = 0;
    uint32_t n = sizeof(err);
    bool had = host[i].revents != 0;
    if (sys_getsockopt(fd, XSOL_SOCKET, XSO_ERROR, &err, &n) != -1 && err) {
      struct Fd *f = FdOf(fd);
      int le = __errno_host2linux(err);
      if (f)
        f->soerror = le;
      Note(fd, le);
      host[i].revents |= XPOLLERR;
      // readable still means data now
      struct pollfd again = {fd, XPOLLIN, 0};
      if (sys_poll(&again, 1, 0) != 1 || !(again.revents & XPOLLIN))
        host[i].revents &= ~XPOLLIN;
    }
    if (added[i] == 1)
      host[i].revents &= ~XPOLLIN;
    if (had && !host[i].revents)
      stripped = true;
  }
  errno = e;
  return stripped;
}

/**
 * SO_SNDBUF or SO_RCVBUF set to linux's doubled figure: the kernel gets
 * what the top of this file says, and the figure is kept to read back.
 */
void __xnu_udp_bufsize(int fd, int optname, unsigned linux) {
  struct Fd *f = FdOf(fd);
  int host = optname == SO_SNDBUF ? MAX(linux, 65536 + 1024) : linux + 128;
  int e = errno;
  sys_setsockopt(fd, XSOL_SOCKET, optname == SO_SNDBUF ? XSO_SNDBUF : XSO_RCVBUF,
                 &host, sizeof(host));
  errno = e;
  if (f) {
    if (optname == SO_SNDBUF)
      f->sndbuf = linux;
    else
      f->rcvbuf = linux;
  }
}

bool __xnu_udp_bufget(int fd, int optname, int *out) {
  struct Fd *f = FdOf(fd);
  unsigned v = f ? (optname == SO_SNDBUF ? f->sndbuf : f->rcvbuf) : 0;
  if (!v)
    return false;
  *out = v;
  return true;
}

static bool V6Only(int fd) {
  int v = 0;
  uint32_t n = sizeof(v);
  int e = errno;
  sys_getsockopt(fd, IPPROTO_IPV6, 27 /* IPV6_V6ONLY */, &v, &n);
  errno = e;
  return v;
}

// whether two local addresses of one family overlap the way linux's
// inet_rcv_saddr_equal() has it: the any address covers all but, when
// IPV6_V6ONLY, the mapped ipv4 ones
static bool SameAddr(int afd, const union sockaddr_storage_bsd *a, int bfd,
                     const union sockaddr_storage_bsd *b) {
  static const uint8_t zero[16], pfx[12] = {[10] = 0xff, [11] = 0xff};
  if (a->sa.sa_family == XAF_INET)
    return !a->sin.sin_addr.s_addr || !b->sin.sin_addr.s_addr ||
           a->sin.sin_addr.s_addr == b->sin.sin_addr.s_addr;
  const uint8_t *x = a->sin6.sin6_addr.s6_addr, *y = b->sin6.sin6_addr.s6_addr;
  bool xany = !memcmp(x, zero, 16), yany = !memcmp(y, zero, 16);
  bool xmap = !memcmp(x, pfx, 12), ymap = !memcmp(y, pfx, 12);
  if (xany && ymap && V6Only(afd))
    return false;
  if (yany && xmap && V6Only(bfd))
    return false;
  if (xany || yany)
    return true;
  return xmap == ymap && !memcmp(x, y, 16);
}

static bool ReuseAddr(int fd) {
  int v = 0;
  uint32_t n = sizeof(v);
  int e = errno;
  sys_getsockopt(fd, XSOL_SOCKET, XSO_REUSEADDR, &v, &n);
  errno = e;
  return v;
}

/**
 * Linux's bind conflict rule for the inet datagram sockets of this
 * process: a port in use at an address that overlaps is EADDRINUSE
 * unless both sockets set SO_REUSEADDR or both SO_REUSEPORT.
 */
int __xnu_udp_bind_conflict(int fd, const struct sockaddr *addr, uint32_t len) {
  union sockaddr_storage_bsd me, other;
  uint32_t melen, olen;
  if (sockaddr2bsd(addr, len, &me, &melen) == -1 || melen < 16 ||
      !me.sin.sin_port)
    return 0;
  struct Fd *f = FdOf(fd);
  bool mera = ReuseAddr(fd), merp = f && f->reuseport;
  for (int i = 0; i < __get_pib()->fds.n; ++i) {
    if (i == fd || !__get_pib()->fds.p[i].xnuudp)
      continue;
    if (Family(i, &other, &olen) != me.sa.sa_family || olen < 16 ||
        other.sin.sin_port != me.sin.sin_port ||
        !SameAddr(fd, &me, i, &other))
      continue;
    if ((mera && ReuseAddr(i)) || (merp && __get_pib()->fds.p[i].reuseport))
      continue;
    return eaddrinuse();
  }
  return 0;
}

/**
 * Notes what bind() named, for the disconnect rule.
 */
void __xnu_udp_bound(int fd, const struct sockaddr *addr, uint32_t len) {
  struct Fd *f = FdOf(fd);
  if (!f)
    return;
  static const uint8_t zero[16];
  f->xnudisc = 0;
  f->portlocked = false;
  f->xnuladdrset = 0;
  if (addr->sa_family == AF_INET && len >= sizeof(struct sockaddr_in)) {
    const struct sockaddr_in *in = (const void *)addr;
    f->portlocked = !!in->sin_port;
    f->xnuladdrset = !!in->sin_addr.s_addr;
    memcpy(f->xnuladdr, &in->sin_addr, 4);
  } else if (addr->sa_family == AF_INET6 && len >= sizeof(struct sockaddr_in6)) {
    const struct sockaddr_in6 *in6 = (const void *)addr;
    f->portlocked = !!in6->sin6_port;
    f->xnuladdrset = !!memcmp(in6->sin6_addr.s6_addr, zero, 16);
    memcpy(f->xnuladdr, in6->sin6_addr.s6_addr, 16);
  }
}

/**
 * A connect to port 0, which linux takes as a connect with no peer:
 * an unbound socket gets the loopback address a connect would have
 * given it, so getsockname() names one.
 */
void __xnu_udp_connect0(int fd, const struct sockaddr *addr, uint32_t len) {
  struct Fd *f = FdOf(fd);
  union sockaddr_storage_bsd me;
  uint32_t melen;
  int fam = Family(fd, &me, &melen);
  if (!f || f->xnuladdrset || melen < 16 || me.sin.sin_port)
    return;
  union sockaddr_storage_bsd to = {0};
  uint32_t tolen;
  struct sockaddr_in6 in6 = {.sin6_family = AF_INET6};
  struct sockaddr_in in = {.sin_family = AF_INET,
                           .sin_addr.s_addr = htonl(0x7f000001)};
  if (fam == XAF_INET6) {
    if (Mapped(addr, len)) {
      in6.sin6_addr.s6_addr[10] = in6.sin6_addr.s6_addr[11] = 0xff;
      in6.sin6_addr.s6_addr[12] = 127;
    }
    in6.sin6_addr.s6_addr[15] = 1;
    sockaddr2bsd(&in6, sizeof(in6), &to, &tolen);
  } else if (fam == XAF_INET) {
    sockaddr2bsd(&in, sizeof(in), &to, &tolen);
  } else {
    return;
  }
  int e = errno;
  if (__sys_bind(fd, &to, tolen) != -1) {
    f->xnuladdrset = 2;
    memcpy(f->xnuladdr, fam == XAF_INET6 ? (void *)in6.sin6_addr.s6_addr
                                         : (void *)&in.sin_addr,
           fam == XAF_INET6 ? 16 : 4);
  }
  errno = e;
}

void __xnu_udp_disconnected(int fd, int how) {
  struct Fd *f = FdOf(fd);
  if (f)
    f->xnudisc = how;
}

void __xnu_udp_connected(int fd) {
  struct Fd *f = FdOf(fd);
  if (f)
    f->xnudisc = 0;
}

/**
 * Reads the kernel's name of a disconnected socket as linux names it.
 * `bsd` is the kernel's layout.
 */
void __xnu_udp_sockname(int fd, union sockaddr_storage_bsd *bsd, uint32_t len) {
  struct Fd *f = FdOf(fd);
  if (!f || !f->xnudisc || len < 16)
    return;
  bool v6 = bsd->sa.sa_family == XAF_INET6;
  if (v6 && len < 28)
    return;
  if (f->xnuladdrset == 1 || (f->xnuladdrset && f->xnudisc == 2))
    memcpy(v6 ? (void *)bsd->sin6.sin6_addr.s6_addr : (void *)&bsd->sin.sin_addr,
           f->xnuladdr, v6 ? 16 : 4);
  else if (f->xnudisc == 1)
    bzero(v6 ? (void *)bsd->sin6.sin6_addr.s6_addr : (void *)&bsd->sin.sin_addr,
          v6 ? 16 : 4);
  if (f->xnudisc == 1 && !f->portlocked)
    bsd->sin.sin_port = 0;
}

/**
 * Maps the AF_INET name xnu gives the sender of a datagram an ipv6
 * socket got.
 */
void __xnu_udp_mapname(int fd, union sockaddr_storage_bsd *bsd, uint32_t *len) {
  struct Fd *f = FdOf(fd);
  if (!f || !f->xnudgram6 || *len < 16 || bsd->sa.sa_family != XAF_INET)
    return;
  struct sockaddr_in_bsd in = bsd->sin;
  bzero(bsd, sizeof(bsd->sin6));
  bsd->sin6.sin6_len = sizeof(bsd->sin6);
  bsd->sin6.sin6_family = XAF_INET6;
  bsd->sin6.sin6_port = in.sin_port;
  bsd->sin6.sin6_addr.s6_addr[10] = bsd->sin6.sin6_addr.s6_addr[11] = 0xff;
  memcpy(bsd->sin6.sin6_addr.s6_addr + 12, &in.sin_addr, 4);
  *len = sizeof(bsd->sin6);
}
