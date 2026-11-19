#include "libc/calls/internal.h"
#include "libc/calls/struct/iovec.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/maps.h"
#include "libc/macros.h"
#include "libc/mem/mem.h"
#include "libc/nt/dll.h"
#include "libc/nt/enum/processcreationflags.h"
#include "libc/nt/ntdll.h"
#include "libc/nt/runtime.h"
#include "libc/nt/synchronization.h"
#include "libc/nt/thread.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/nt/winsock.h"
#include "libc/runtime/runtime.h"
#include "libc/sock/ifname.h"
#include "libc/sock/internal.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/cmsghdr.h"
#include "libc/sock/struct/in6_pktinfo.h"
#include "libc/sock/struct/in_pktinfo.h"
#include "libc/sock/struct/msghdr.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/sock/struct/sockaddr6.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/ip.h"
#include "libc/sysv/consts/ipproto.h"
#include "libc/sysv/consts/ipv6.h"
#include "libc/sysv/consts/map.h"
#include "libc/sysv/consts/msg.h"
#include "libc/sysv/consts/prot.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/consts/sol.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/thread/tls.h"
#if SupportsWindows()

// linux's ping sockets, SOCK_DGRAM with IPPROTO_ICMP or IPPROTO_ICMPV6,
// which winsock hasn't got. the fd is a udp socket, whose port is the
// echo id; an echo request goes to iphlpapi's IcmpSendEcho2 from a
// worker thread, and the reply comes back to the udp socket as a
// datagram from the worker's own socket on loopback, a Note in front
// of the icmp message linux would hand over. poll, epoll and blocking
// are the udp socket's

#define ICMP_MAX     65507
#define ICMP_WAIT_MS 10000
#define NOTE_MAGIC   0x504d4349
#define STACK_SIZE   65536

// the bits of Fd::recvopts, see inetsock-nt.c
#define RECV_TOS      1
#define RECV_TTL      2
#define RECV_PKTINFO  4
#define RECV_TCLASS   8
#define RECV_HOPLIMIT 16
#define RECV_PKTINFO6 32

#define NT_AF_INET6 23

struct Note {
  uint32_t magic;
  uint8_t fam;   // 4 or 6
  uint8_t ttl;   // the reply's ttl or hop limit, 0 unknown
  uint8_t tos;   // the reply's tos or traffic class
  uint8_t loop;  // the peer is a loopback address
  uint8_t peer[16];
  uint8_t local[16];
};

struct Req {
  int fam;
  uint32_t n;
  uint8_t ttl, tos;
  uint16_t id, seq;
  uint8_t src[16], dst[16];
  struct sockaddr_storage to;  // the udp socket's nt address
  uint32_t tolen;
  uint32_t replysize;
  uint8_t *reply;
  uint8_t *out;  // room for the note and the reply delivered
  struct Req *next;
  uint8_t data[];
};

struct NtIpOptions {
  uint8_t Ttl, Tos, Flags, OptionsSize;
  uint8_t *OptionsData;
};

struct NtSockaddrIn6 {
  uint16_t family, port;
  uint32_t flowinfo;
  uint8_t addr[16];
  uint32_t scope;
};

typedef void __msabi (*ApcF)(void *, void *, uint32_t);
typedef int64_t __msabi (*IcmpCreateFileF)(void);
typedef uint32_t __msabi (*IcmpSendEcho2ExF)(int64_t, int64_t, ApcF, void *,
                                             uint32_t, uint32_t, void *,
                                             uint16_t, struct NtIpOptions *,
                                             void *, uint32_t, uint32_t);
typedef uint32_t __msabi (*Icmp6SendEcho2F)(int64_t, int64_t, ApcF, void *,
                                            struct NtSockaddrIn6 *,
                                            struct NtSockaddrIn6 *, void *,
                                            uint16_t, struct NtIpOptions *,
                                            void *, uint32_t, uint32_t);
typedef uint32_t __msabi (*ParseRepliesF)(void *, uint32_t);
typedef uint32_t __msabi (*QueueUserApcF)(void __msabi (*)(uint64_t), int64_t,
                                          uint64_t);

__msabi extern typeof(__sys_bind_nt) *const __imp_bind;
__msabi extern typeof(__sys_getsockname_nt) *const __imp_getsockname;
typedef int __msabi (*SendtoF)(uint64_t, const void *, int, int, const void *,
                              int);
extern const SendtoF __imp_sendto;

static struct {
  atomic_int lock;
  int owner;
  int64_t thread;
  int64_t h4, h6;
  int64_t feed4, feed6;
  uint16_t port4, port6;  // network order
  IcmpSendEcho2ExF send4;
  Icmp6SendEcho2F send6;
  ParseRepliesF parse4, parse6;
  QueueUserApcF queue;
  _Atomic(struct Req *) done;
} g_icmp;

// the worker neither allocates nor frees; what it's done with waits on
// a list for the next send or receive to free
static void Retire(struct Req *r) {
  struct Req *top = atomic_load_explicit(&g_icmp.done, memory_order_relaxed);
  do
    r->next = top;
  while (!atomic_compare_exchange_weak_explicit(
      &g_icmp.done, &top, r, memory_order_release, memory_order_relaxed));
}

static void Reap(void) {
  struct Req *r = atomic_exchange_explicit(&g_icmp.done, 0,
                                           memory_order_acquire);
  while (r) {
    struct Req *next = r->next;
    free(r);
    r = next;
  }
}

static void Lock(void) {
  while (atomic_exchange_explicit(&g_icmp.lock, 1, memory_order_acquire))
    NtYieldExecution();
}

static void Unlock(void) {
  atomic_store_explicit(&g_icmp.lock, 0, memory_order_release);
}

/**
 * Whether `f` is a ping socket on windows.
 */
textwindows bool __icmp_nt(const struct Fd *f) {
  return f->kind == kFdSocket && f->nticmp;
}

static uint16_t Cksum(uint32_t s, const uint8_t *p, size_t n) {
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

static uint32_t Sum16(const uint8_t *p, size_t n) {
  uint32_t s = 0;
  for (size_t i = 0; i + 1 < n; i += 2)
    s += p[i] << 8 | p[i + 1];
  return s;
}

static textwindows int64_t Feeder(int fam, uint16_t *port) {
  int64_t h = WSASocket(fam == 4 ? AF_INET : NT_AF_INET6, SOCK_DGRAM, 17, 0,
                        0, 0);
  if (h == -1)
    return -1;
  struct sockaddr_storage ss = {0};
  uint32_t len;
  if (fam == 4) {
    struct sockaddr_in *in = (struct sockaddr_in *)&ss;
    in->sin_family = AF_INET;
    in->sin_addr.s_addr = htonl(0x7f000001);
    len = sizeof(*in);
  } else {
    struct NtSockaddrIn6 *in6 = (struct NtSockaddrIn6 *)&ss;
    in6->family = NT_AF_INET6;
    in6->addr[15] = 1;
    len = sizeof(*in6);
  }
  if (__imp_bind(h, &ss, len) == -1 || __imp_getsockname(h, &ss, &len) == -1)
    return -1;
  *port = fam == 4 ? ((struct sockaddr_in *)&ss)->sin_port
                   : ((struct NtSockaddrIn6 *)&ss)->port;
  return h;
}

textwindows dontinstrument static uint32_t Worker(void *arg) {
  struct CosmoTib tls;
  char *sp = __builtin_frame_address(0);
  __bootstrap_tls(&tls, sp);
  __maps_lock();
  __maps_track(
      (char *)(((uintptr_t)sp + __pagesize - 1) & -__pagesize) - STACK_SIZE,
      STACK_SIZE, PROT_READ | PROT_WRITE,
      MAP_PRIVATE | MAP_ANONYMOUS | MAP_NOFORK);
  __maps_unlock();
  for (;;)
    SleepEx(-1u, true);
  return 0;
}

static textwindows bool Start(void) {
  bool ok;
  Lock();
  if (g_icmp.owner != __get_pib()->pid) {
    g_icmp.owner = 0;
    g_icmp.thread = 0;
    int64_t ip = LoadLibrary(u"iphlpapi.dll");
    int64_t k32 = GetModuleHandleW(u"kernel32.dll");
    IcmpCreateFileF c4 = 0, c6 = 0;
    if (ip && k32) {
      c4 = (IcmpCreateFileF)GetProcAddress(ip, "IcmpCreateFile");
      c6 = (IcmpCreateFileF)GetProcAddress(ip, "Icmp6CreateFile");
      g_icmp.send4 = (IcmpSendEcho2ExF)GetProcAddress(ip, "IcmpSendEcho2Ex");
      g_icmp.send6 = (Icmp6SendEcho2F)GetProcAddress(ip, "Icmp6SendEcho2");
      g_icmp.parse4 = (ParseRepliesF)GetProcAddress(ip, "IcmpParseReplies");
      g_icmp.parse6 = (ParseRepliesF)GetProcAddress(ip, "Icmp6ParseReplies");
      g_icmp.queue = (QueueUserApcF)GetProcAddress(k32, "QueueUserAPC");
    }
    if (c4 && c6 && g_icmp.send4 && g_icmp.send6 && g_icmp.parse4 &&
        g_icmp.parse6 && g_icmp.queue &&
        (g_icmp.h4 = c4()) != -1 && (g_icmp.h6 = c6()) != -1 &&
        (g_icmp.feed4 = Feeder(4, &g_icmp.port4)) != -1 &&
        (g_icmp.feed6 = Feeder(6, &g_icmp.port6)) != -1 &&
        (g_icmp.thread = CreateThread(0, STACK_SIZE, Worker, 0,
                                      kNtStackSizeParamIsAReservation, 0)))
      g_icmp.owner = __get_pib()->pid;
  }
  ok = g_icmp.owner == __get_pib()->pid;
  Unlock();
  return ok;
}

// the echo reply as linux hands it over, after the note
static textwindows void Deliver(struct Req *r, const uint8_t *peer,
                                const uint8_t *data, uint32_t n, int ttl,
                                int tos) {
  uint32_t len = sizeof(struct Note) + 8 + n;
  uint8_t *b = r->out;
  struct Note *note = (struct Note *)b;
  bzero(note, sizeof(*note));
  note->magic = NOTE_MAGIC;
  note->fam = r->fam;
  if (r->fam == 4) {
    memcpy(note->peer, peer, 4);
    note->loop = peer[0] == 127;
  } else {
    static const uint8_t lo6[16] = {[15] = 1};
    memcpy(note->peer, peer, 16);
    note->loop = !memcmp(peer, lo6, 16);
  }
  memcpy(note->local, r->src, 16);
  if (note->loop) {
    // linux's own stack answers with its default ttl and the request's tos
    if (r->fam == 4 && !*(uint32_t *)note->local)
      memcpy(note->local, peer, 4);
    if (r->fam == 6 && !memcmp(note->local, (uint8_t[16]){0}, 16))
      memcpy(note->local, peer, 16);
    note->ttl = 64;
    note->tos = r->tos;
  } else {
    note->ttl = ttl;
    note->tos = tos;
  }
  uint8_t *m = b + sizeof(*note);
  m[0] = r->fam == 4 ? 0 : 129;
  m[1] = 0;
  m[2] = m[3] = 0;
  memcpy(m + 4, &r->id, 2);
  memcpy(m + 6, &r->seq, 2);
  memcpy(m + 8, data, n);
  uint16_t c;
  if (r->fam == 4) {
    c = Cksum(0, m, 8 + n);
  } else {
    uint32_t s = Sum16(note->peer, 16) + Sum16(note->local, 16) + 8 + n + 58;
    c = Cksum(s, m, 8 + n);
  }
  m[2] = c >> 8;
  m[3] = c;
  __imp_sendto(r->fam == 4 ? g_icmp.feed4 : g_icmp.feed6, b, len, 0, &r->to,
               r->tolen);
}

static textwindows void __msabi Done(void *ctx, void *iosb, uint32_t res) {
  struct Req *r = ctx;
  uint8_t *p = r->reply;
  if (r->fam == 4) {
    if (g_icmp.parse4(p, r->replysize) >= 1 && !*(uint32_t *)(p + 4)) {
      uint16_t n = *(uint16_t *)(p + 12);
      uint8_t *data = *(uint8_t **)(p + 16);
      Deliver(r, p, data, MIN(n, r->n), p[24], p[25]);
    }
  } else {
    // ICMPV6_ECHO_REPLY: a packed IPV6_ADDRESS_EX (port, flowinfo, addr,
    // scope), then Status and RoundTripTime, then the data
    if (g_icmp.parse6(p, r->replysize) >= 1 && !*(uint32_t *)(p + 28))
      Deliver(r, p + 6, p + 36, r->n, 0, 0);
  }
  Retire(r);
}

static textwindows void __msabi Submit(uint64_t arg) {
  struct Req *r = (struct Req *)arg;
  struct NtIpOptions o = {.Ttl = r->ttl, .Tos = r->tos};
  uint32_t rc;
  if (r->fam == 4) {
    uint32_t src, dst;
    memcpy(&src, r->src, 4);
    memcpy(&dst, r->dst, 4);
    rc = g_icmp.send4(g_icmp.h4, 0, Done, r, src, dst, r->data, r->n, &o,
                      r->reply, r->replysize, ICMP_WAIT_MS);
  } else {
    struct NtSockaddrIn6 src = {.family = NT_AF_INET6};
    struct NtSockaddrIn6 dst = {.family = NT_AF_INET6};
    memcpy(src.addr, r->src, 16);
    memcpy(dst.addr, r->dst, 16);
    rc = g_icmp.send6(g_icmp.h6, 0, Done, r, &src, &dst, r->data, r->n, &o,
                      r->reply, r->replysize, ICMP_WAIT_MS);
  }
  if (!rc && GetLastError() != 997)  // ERROR_IO_PENDING
    Retire(r);
}

static textwindows bool Mcast4(uint32_t a) {
  a = ntohl(a);
  return (a >> 28) == 14 || a == 0xffffffff || a == 0x7fffffff;
}

// the udp socket gets a port, the echo id, when it has none
static textwindows int Autobind(struct Fd *f) {
  if (f->isbound)
    return 0;
  struct sockaddr_storage ss = {0};
  uint32_t len;
  if (f->nticmp == 4) {
    ss.ss_family = AF_INET;
    len = sizeof(struct sockaddr_in);
  } else {
    ss.ss_family = NT_AF_INET6;
    len = sizeof(struct NtSockaddrIn6);
  }
  if (__imp_bind(f->handle, &ss, len) == -1)
    return eagain();
  f->isbound = true;
  return 0;
}

/**
 * Binds a ping socket by linux's rules.
 */
textwindows int __icmp_bind_nt(struct Fd *f, const void *addr,
                               uint32_t addrsize) {
  const struct sockaddr_in *in = addr;
  const struct sockaddr_in6 *in6 = addr;
  struct sockaddr_storage ss;
  if (f->nticmp == 4) {
    if (addrsize < sizeof(*in))
      return einval();
    if (in->sin_family != AF_INET)
      return eafnosupport();
    if (Mcast4(in->sin_addr.s_addr))
      return eaddrnotavail();
  } else {
    if (addrsize < 24 || in6->sin6_family != AF_INET6)
      return einval();
    if (in6->sin6_addr.s6_addr[0] == 0xff)
      return einval();
  }
  if (f->isbound)
    return einval();
  const void *nt = __sockaddr2nt(addr, addrsize, &ss);
  if (__imp_bind(f->handle, nt, addrsize) == -1) {
    int rc = __winsockerr();
    if (errno == EACCES)
      errno = EADDRINUSE;
    return rc;
  }
  f->isbound = true;
  return 0;
}

/**
 * Connects a ping socket: a peer to send to, kept here.
 */
textwindows int __icmp_connect_nt(struct Fd *f, const void *addr,
                                  uint32_t addrsize) {
  const struct sockaddr_in *in = addr;
  if (addrsize >= sizeof(uint16_t) && in->sin_family == AF_UNSPEC) {
    f->icmpconn = false;
    return 0;
  }
  if (f->nticmp == 4) {
    if (addrsize < sizeof(struct sockaddr_in))
      return einval();
    if (in->sin_family != AF_INET)
      return eafnosupport();
  } else {
    if (addrsize < sizeof(struct sockaddr_in6))
      return einval();
    if (in->sin_family != AF_INET6)
      return eafnosupport();
  }
  if (Autobind(f) == -1)
    return -1;
  memcpy(f->icmppeer, addr,
         f->nticmp == 4 ? sizeof(struct sockaddr_in)
                        : sizeof(struct sockaddr_in6));
  f->icmpconn = true;
  return 0;
}

/**
 * Says the peer of a connected ping socket.
 */
textwindows bool __icmp_peer_nt(struct Fd *f, void *addr, uint32_t *size) {
  if (!f->icmpconn)
    return false;
  uint32_t n = f->nticmp == 4 ? sizeof(struct sockaddr_in)
                              : sizeof(struct sockaddr_in6);
  memcpy(addr, f->icmppeer, MIN(n, *size));
  *size = n;
  return true;
}

/**
 * Sends an echo request on a ping socket.
 */
textwindows ssize_t __icmp_send_nt(int fd, const struct iovec *iov,
                                   size_t iovlen, const void *addr,
                                   uint32_t addrsize) {
  struct Fd *f = __get_pib()->fds.p + fd;
  size_t n = 0;
  for (size_t i = 0; i < iovlen; ++i)
    n += iov[i].iov_len;
  if (n > ICMP_MAX)
    return emsgsize();
  if (!addr) {
    if (!f->icmpconn)
      return edestaddrreq();
    addr = f->icmppeer;
    addrsize = f->nticmp == 4 ? sizeof(struct sockaddr_in)
                              : sizeof(struct sockaddr_in6);
  }
  const struct sockaddr_in *in = addr;
  const struct sockaddr_in6 *in6 = addr;
  if (f->nticmp == 4) {
    if (addrsize < sizeof(*in))
      return einval();
    if (in->sin_family != AF_INET)
      return eafnosupport();
  } else {
    if (addrsize < sizeof(*in6))
      return einval();
    if (in6->sin6_family != AF_INET6)
      return eafnosupport();
  }
  if (n < 8)
    return einval();
  uint8_t head[8] = {0};
  size_t at = 0;
  for (size_t i = 0; i < iovlen && at < 8; ++i) {
    size_t k = MIN(iov[i].iov_len, 8 - at);
    memcpy(head + at, iov[i].iov_base, k);
    at += k;
  }
  if (head[0] != (f->nticmp == 4 ? 8 : 128) || head[1])
    return einval();
  if (Autobind(f) == -1 || !Start())
    return -1;
  Reap();
  uint32_t replysize = (n + 256 + 15) & -16;
  struct Req *r = calloc(1, sizeof(*r) + ((n + 15) & -16) + replysize +
                                sizeof(struct Note) + n);
  if (!r)
    return enomem();
  r->fam = f->nticmp;
  r->n = n - 8;
  r->replysize = replysize;
  r->reply = r->data + ((n + 15) & -16);
  r->out = r->reply + replysize;
  at = 0;
  for (size_t i = 0; i < iovlen; ++i) {
    size_t skip = at < 8 ? MIN(8 - at, iov[i].iov_len) : 0;
    memcpy(r->data + (at + skip - 8), (char *)iov[i].iov_base + skip,
           iov[i].iov_len - skip);
    at += iov[i].iov_len;
  }
  memcpy(&r->seq, head + 6, 2);
  // the udp socket's name: the echo id, and where the reply goes
  r->tolen = sizeof(r->to);
  __imp_getsockname(f->handle, &r->to, &r->tolen);
  int v = 0;
  uint32_t vl = sizeof(v);
  if (r->fam == 4) {
    struct sockaddr_in *to = (struct sockaddr_in *)&r->to;
    r->id = to->sin_port;
    memcpy(r->src, &to->sin_addr, 4);
    memcpy(r->dst, &in->sin_addr, 4);
    if (!to->sin_addr.s_addr)
      to->sin_addr.s_addr = htonl(0x7f000001);
    if (!getsockopt(fd, SOL_IP, IP_TTL, &v, &vl))
      r->ttl = v;
    vl = sizeof(v);
    v = 0;
    if (!getsockopt(fd, SOL_IP, IP_TOS, &v, &vl))
      r->tos = v;
  } else {
    struct NtSockaddrIn6 *to = (struct NtSockaddrIn6 *)&r->to;
    static const uint8_t any6[16];
    r->id = to->port;
    memcpy(r->src, to->addr, 16);
    memcpy(r->dst, in6->sin6_addr.s6_addr, 16);
    if (!memcmp(to->addr, any6, 16))
      to->addr[15] = 1;
    if (!getsockopt(fd, SOL_IPV6, IPV6_UNICAST_HOPS, &v, &vl))
      r->ttl = v;
    vl = sizeof(v);
    v = 0;
    if (!getsockopt(fd, SOL_IPV6, IPV6_TCLASS, &v, &vl))
      r->tos = v;
  }
  if (!g_icmp.queue(Submit, g_icmp.thread, (uintptr_t)r)) {
    free(r);
    return enomem();
  }
  return n;
}

static size_t Cmsg(unsigned char *p, size_t n, size_t cap, int level,
                   int type, const void *data, size_t len, bool *cut) {
  if (cap - n < CMSG_SPACE(len)) {
    *cut = true;
    return n;
  }
  struct cmsghdr h = {CMSG_LEN(len), level, type};
  memcpy(p + n, &h, sizeof(h));
  memcpy(p + n + sizeof(h), data, len);
  return n + CMSG_SPACE(len);
}

static textwindows bool FromFeeder(const struct sockaddr_storage *ss) {
  const struct sockaddr_in *in = (const struct sockaddr_in *)ss;
  const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)ss;
  if (in->sin_family == AF_INET)
    return in->sin_port == g_icmp.port4 &&
           ntohl(in->sin_addr.s_addr) == 0x7f000001;
  if (in6->sin6_family == AF_INET6)
    return in6->sin6_port == g_icmp.port6 || in6->sin6_port == g_icmp.port4;
  return false;
}

/**
 * Receives an echo reply on a ping socket.
 */
textwindows ssize_t __icmp_recvmsg_nt(int fd, struct msghdr *msg,
                                      uint32_t flags) {
  struct Fd *f = __get_pib()->fds.p + fd;
  Reap();
  size_t cap = sizeof(struct Note) + 8 + ICMP_MAX + 1;
  uint8_t *b = malloc(cap);
  if (!b)
    return enomem();
  ssize_t rc;
  struct sockaddr_storage from;
  for (;;) {
    uint32_t fromlen = sizeof(from);
    rc = __recvfrom_raw_nt(fd, &(struct iovec){b, cap}, 1,
                           flags & (MSG_DONTWAIT | MSG_PEEK), &from, &fromlen);
    if (rc == -1) {
      free(b);
      return -1;
    }
    if (rc >= (ssize_t)sizeof(struct Note) + 8 && FromFeeder(&from) &&
        ((struct Note *)b)->magic == NOTE_MAGIC)
      break;
    // not ours: drop it
    if (flags & MSG_PEEK) {
      fromlen = sizeof(from);
      __recvfrom_raw_nt(fd, &(struct iovec){b, cap}, 1, MSG_DONTWAIT, &from,
                        &fromlen);
    }
  }
  struct Note note;
  memcpy(&note, b, sizeof(note));
  uint8_t *m = b + sizeof(note);
  size_t len = rc - sizeof(note), at = 0;
  for (size_t i = 0; i < msg->msg_iovlen && at < len; ++i) {
    size_t k = MIN(msg->msg_iov[i].iov_len, len - at);
    memcpy(msg->msg_iov[i].iov_base, m + at, k);
    at += k;
  }
  msg->msg_flags = at < len ? MSG_TRUNC : 0;
  if (msg->msg_name) {
    struct sockaddr_storage ss = {0};
    uint32_t n;
    if (note.fam == 4) {
      struct sockaddr_in *in = (struct sockaddr_in *)&ss;
      in->sin_family = AF_INET;
      memcpy(&in->sin_addr, note.peer, 4);
      n = sizeof(*in);
    } else {
      struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)&ss;
      in6->sin6_family = AF_INET6;
      memcpy(in6->sin6_addr.s6_addr, note.peer, 16);
      n = sizeof(*in6);
    }
    memcpy(msg->msg_name, &ss, MIN(n, msg->msg_namelen));
    msg->msg_namelen = n;
  }
  if (msg->msg_control) {
    unsigned char *p = msg->msg_control;
    size_t n = 0, ccap = msg->msg_controllen;
    bool cut = false;
    int ifindex = note.loop ? if_nametoindex("lo") : 0;
    if (note.fam == 4) {
      if (f->recvopts & RECV_PKTINFO) {
        struct in_pktinfo pi = {.ipi_ifindex = ifindex};
        memcpy(&pi.ipi_addr, note.local, 4);
        n = Cmsg(p, n, ccap, SOL_IP, IP_PKTINFO, &pi, sizeof(pi), &cut);
      }
      if ((f->recvopts & RECV_TTL) && note.ttl) {
        int v = note.ttl;
        n = Cmsg(p, n, ccap, SOL_IP, IP_TTL, &v, sizeof(v), &cut);
      }
      if (f->recvopts & RECV_TOS)
        n = Cmsg(p, n, ccap, SOL_IP, IP_TOS, &note.tos, 1, &cut);
    } else {
      if (f->recvopts & RECV_PKTINFO6) {
        struct in6_pktinfo pi = {.ipi6_ifindex = ifindex};
        memcpy(&pi.ipi6_addr, note.local, 16);
        n = Cmsg(p, n, ccap, SOL_IPV6, IPV6_PKTINFO, &pi, sizeof(pi), &cut);
      }
      if ((f->recvopts & RECV_HOPLIMIT) && note.ttl) {
        int v = note.ttl;
        n = Cmsg(p, n, ccap, SOL_IPV6, IPV6_HOPLIMIT, &v, sizeof(v), &cut);
      }
      if ((f->recvopts & RECV_TCLASS) && note.loop) {
        int v = note.tos;
        n = Cmsg(p, n, ccap, SOL_IPV6, IPV6_TCLASS, &v, sizeof(v), &cut);
      }
    }
    msg->msg_controllen = n;
    if (cut)
      msg->msg_flags |= MSG_CTRUNC;
  } else {
    msg->msg_controllen = 0;
  }
  free(b);
  return (flags & MSG_TRUNC) ? (ssize_t)len : (ssize_t)at;
}

#endif /* SupportsWindows() */
