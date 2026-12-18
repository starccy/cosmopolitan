#include "libc/calls/internal.h"
#include "libc/calls/struct/iovec.h"
#include "libc/calls/struct/timeval.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/cosmotime.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/fds.h"
#include "libc/macros.h"
#include "libc/nt/errors.h"
#include "libc/nt/struct/fdset.h"
#include "libc/nt/struct/timeval.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/nt/winsock.h"
#include "libc/sock/in.h"
#include "libc/sock/internal.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/cmsghdr.h"
#include "libc/sock/struct/in6_pktinfo.h"
#include "libc/sock/struct/in_pktinfo.h"
#include "libc/sock/struct/msghdr.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/sock/struct/sockaddr6.h"
#include "libc/sock/syscall_fd.internal.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/fio.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/inaddr.h"
#include "libc/sysv/consts/ip.h"
#include "libc/sysv/consts/ipproto.h"
#include "libc/sysv/consts/ipv6.h"
#include "libc/sysv/consts/msg.h"
#include "libc/sysv/consts/so.h"
#include "libc/sysv/consts/sol.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/consts/sol.h"
#include "libc/sysv/consts/tcp.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/errno.h"
#include "libc/sysv/pib.h"

/**
 * @fileoverview The inet sockets on Windows, where linux and winsock
 * part ways.
 *
 * Linux reads the unspecified address as this host, takes an ipv4
 * address on an ipv6 socket as the mapped one, and treats a datagram
 * socket's connect to port 0 as leaving it without a peer. A connect
 * that fails leaves the socket unconnected, free to try again, and a
 * nonblocking one that fails is a socket in an error state that poll()
 * reports and the next connect, send or receive answers once; the port
 * the kernel picked for it is given back. An ICMP error a connected
 * datagram socket's sends drew is one error, which poll() reports and
 * SO_ERROR, send or receive answers once. Winsock reports failed
 * connects only to select() and to a WSAPoll() asking for POLLWRNORM,
 * keeps SO_ERROR set for good, answers an ICMP error to every receive
 * once per error and to nothing else, and gives a port back only when
 * the socket closes.
 */

#if SupportsWindows()

__msabi extern typeof(__sys_getsockopt_nt) *const __imp_getsockopt;
__msabi extern typeof(__sys_setsockopt_nt) *const __imp_setsockopt;
__msabi extern typeof(__sys_select_nt) *const __imp_select;
__msabi extern typeof(__sys_closesocket_nt) *const __imp_closesocket;
__msabi extern typeof(__sys_getsockname_nt) *const __imp_getsockname;
__msabi extern typeof(__sys_getpeername_nt) *const __imp_getpeername;
__msabi extern typeof(__sys_ioctlsocket_nt) *const __imp_ioctlsocket;

__HOSTCONST(int, SOL_SOCKET);
__HOSTCONST(int, SO_ERROR);

// winsock's numbers for the ipv4 and ipv6 options the receive side
// asks for; the ones the translation table has go through it
#define NT_IP_PKTINFO    19
#define NT_IP_RECVTTL    21
#define NT_IP_RECVTOS    40
#define NT_IPV6_PKTINFO  19
#define NT_IPV6_HOPLIMIT 21
#define NT_IPV6_RECVTCLASS 40

// the bits of Fd::recvopts
#define RECV_TOS     1
#define RECV_TTL     2
#define RECV_PKTINFO 4
#define RECV_TCLASS  8
#define RECV_HOPLIMIT 16
#define RECV_PKTINFO6 32

textwindows bool __inet_nt(const struct Fd *f) {
  return f->kind == kFdSocket && (f->family == AF_INET || f->family == AF_INET6);
}

textwindows bool __inet_stream_nt(const struct Fd *f) {
  return __inet_nt(f) && f->type == SOCK_STREAM;
}

textwindows bool __inet_dgram_nt(const struct Fd *f) {
  return __inet_nt(f) && f->type == SOCK_DGRAM;
}

/**
 * Reads an inet address the way linux does.
 *
 * The unspecified address, ipv4 or ipv6, means this host. An ipv4
 * address given to an ipv6 socket is the mapped address. The address
 * to use comes back, in `buf` when it isn't the caller's.
 */
textwindows const void *__inet_fixaddr_nt(const struct Fd *f, const void *addr,
                                          uint32_t *addrsize,
                                          struct sockaddr_storage *buf) {
  if (!__inet_nt(f) || *addrsize < sizeof(uint16_t))
    return addr;
  uint16_t fam = *(const uint16_t *)addr;
  if (fam == AF_INET && *addrsize >= sizeof(struct sockaddr_in)) {
    const struct sockaddr_in *in = addr;
    uint32_t a = in->sin_addr.s_addr ? in->sin_addr.s_addr
                                     : htonl(INADDR_LOOPBACK);
    if (f->family == AF_INET6) {
      struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)buf;
      bzero(in6, sizeof(*in6));
      in6->sin6_family = AF_INET6;
      in6->sin6_port = in->sin_port;
      in6->sin6_addr.s6_addr[10] = in6->sin6_addr.s6_addr[11] = 0xff;
      memcpy(in6->sin6_addr.s6_addr + 12, &a, 4);
      *addrsize = sizeof(*in6);
      return buf;
    }
    if (!in->sin_addr.s_addr) {
      struct sockaddr_in *o = (struct sockaddr_in *)buf;
      memcpy(o, in, sizeof(*o));
      o->sin_addr.s_addr = a;
      *addrsize = sizeof(*o);
      return buf;
    }
  } else if (fam == AF_INET6 && *addrsize >= sizeof(struct sockaddr_in6)) {
    const struct sockaddr_in6 *in6 = addr;
    static const uint8_t zero[16];
    static const uint8_t mapped0[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    bool any = !memcmp(in6->sin6_addr.s6_addr, zero, 16);
    bool anymapped = !any && !memcmp(in6->sin6_addr.s6_addr, mapped0, 16);
    if (any || anymapped) {
      struct sockaddr_in6 *o = (struct sockaddr_in6 *)buf;
      memcpy(o, in6, sizeof(*o));
      if (any) {
        o->sin6_addr.s6_addr[15] = 1;
      } else {
        o->sin6_addr.s6_addr[12] = 127;
        o->sin6_addr.s6_addr[15] = 1;
      }
      *addrsize = sizeof(*o);
      return buf;
    }
  }
  return addr;
}

/**
 * Brings what winsock keeps for a handle up to date with a connection
 * that is established.
 *
 * Winsock reads a socket's state when it first sees a handle. One it
 * first sees while a nonblocking connect is still being recorded, a
 * dup() or an inherited handle, is taken for unconnected from then
 * on, and getpeername() and shutdown() are refused on it. Returns
 * whether winsock took the update.
 */
textwindows bool __winsock_connected_nt(int64_t handle) {
  return !__imp_setsockopt(handle, __host_SOL_SOCKET,
                           0x7010 /* SO_UPDATE_CONNECT_CONTEXT */, 0, 0);
}

/**
 * Gives the other descriptors dup() made of a socket the state its
 * connect has come to.
 */
textwindows void __connect_share_nt(struct Fd *f) {
  if (!f->twinid)
    return;
  struct Fds *fds = &__get_pib()->fds;
  for (int i = 0; i < fds->n; ++i) {
    struct Fd *g = fds->p + i;
    if (g != f && g->kind == kFdSocket && g->twinid == f->twinid) {
      g->connecting = f->connecting;
      g->soerror = f->soerror;
    }
  }
}

/**
 * Asks winsock whether a connect under way has failed.
 *
 * The socket becomes kSockFailed, with the error kept for the one
 * report linux makes of it, or kSockConnected once the handshake is
 * done. Returns whether the socket has failed.
 */
textwindows bool __connect_failed_nt(struct Fd *f) {
  if (f->connecting == kSockFailed)
    return true;
  if (f->connecting != kSockConnecting || !__inet_stream_nt(f))
    return false;
  struct NtFdSet wr = {1, {f->handle}};
  struct NtFdSet ex = {1, {f->handle}};
  struct NtTimeval tv = {0, 0};
  if (__imp_select(1, 0, &wr, &ex, &tv) <= 0)
    return false;
  if (ex.fd_count) {
    int err = 0;
    uint32_t len = sizeof(err);
    __imp_getsockopt(f->handle, __host_SOL_SOCKET, __host_SO_ERROR, &err,
                     &len);
    f->soerror = err ? __winerrno(err) : ECONNREFUSED;
    f->connecting = kSockFailed;
    __connect_share_nt(f);
    return true;
  }
  f->connecting = kSockConnected;
  f->connreport = true;
  __connect_share_nt(f);
  __sockopt_replay(f);
  return false;
}

/**
 * Says whether a handle is a datagram or tcp socket shut for reading by us,
 * which __winsock_block() asks when CancelIoEx() ended its receive: the
 * receive then reads end of file rather than starting over.
 */
textwindows bool __winsock_shutrd_nt(int64_t handle) {
  struct Fds *fds = &__get_pib()->fds;
  for (int fd = 0; fd < fds->n; ++fd) {
    struct Fd *f = fds->p + fd;
    if (f->kind == kFdSocket && f->handle == handle)
      return f->family != AF_UNIX &&
             (f->type == SOCK_DGRAM || f->type == SOCK_STREAM) &&
             (f->shut & 1);
  }
  return false;
}

/**
 * Opens a new socket under the descriptor, in place of one whose
 * connect failed.
 *
 * Linux gives the port a failed connect's socket was given back, and
 * lets the socket connect again; winsock keeps the port until the
 * socket closes. The options a program sets before connecting are
 * carried over.
 */
textwindows int __winsock_reopen_nt(struct Fd *f) {
  static const struct {
    int level;
    int optname;
  } kKept[] = {
      {SOL_SOCKET, SO_REUSEADDR}, {SOL_SOCKET, SO_KEEPALIVE},
      {SOL_SOCKET, SO_BROADCAST}, {SOL_SOCKET, SO_OOBINLINE},
      {SOL_SOCKET, SO_SNDBUF},    {SOL_SOCKET, SO_RCVBUF},
      {SOL_SOCKET, SO_LINGER},    {SOL_TCP, TCP_NODELAY},
      {SOL_IP, IP_TTL},           {SOL_IPV6, IPV6_UNICAST_HOPS},
  };
  int hosttype = f->type == SOCK_SEQPACKET ? SOCK_STREAM : f->type;
  int64_t h = WSASocket(__af2host(f->family), hosttype,
                        f->nticmp ? IPPROTO_UDP : f->protocol, 0, 0,
                        kNtWsaFlagOverlapped);
  if (h == -1)
    return __winsockerr();
  if (f->family == AF_INET6) {
    uint32_t v = 0;
    __imp_setsockopt(h, IPPROTO_IPV6, __sockopt2host(SOL_IPV6, IPV6_V6ONLY), &v,
                     sizeof(v));
  }
  for (int i = 0; i < ARRAYLEN(kKept); ++i) {
    char v[16];
    uint32_t n = sizeof(v);
    int hopt = __sockopt2host(kKept[i].level, kKept[i].optname);
    if (!hopt || __imp_getsockopt(f->handle, __sol2host(kKept[i].level), hopt,
                                  v, &n) == -1)
      continue;
    __imp_setsockopt(h, __sol2host(kKept[i].level), hopt, v, n);
  }
  __sockopt_forget(f->handle);
  __imp_closesocket(f->handle);
  f->handle = h;
  f->isbound = false;
  f->bound6 = 0;
  f->mcbind = 0;
  f->fionbio = 0;
  if (f->type == SOCK_DGRAM)
    __winsock_udp_connreset(h, false);
  return 0;
}

/**
 * Puts a socket whose connect failed back the way linux leaves it:
 * unconnected, and if the port was the kernel's choice, without it.
 */
textwindows void __connect_reset_nt(struct Fd *f, bool reopen) {
  f->connecting = kSockUnconnected;
  if (reopen && __inet_nt(f) && !f->portlocked)
    __winsock_reopen_nt(f);
}

// a receive of nothing, which winsock answers with the ICMP error a
// connected datagram socket has to report, without taking it, or with
// WSAEMSGSIZE when a datagram is queued, or WSAEWOULDBLOCK
textwindows static bool udp_error_next(struct Fd *f) {
  int e = errno;
  char c;
  ssize_t rc = __winsock_recv_nonblock(f, &(struct iovec){&c, 0}, 1,
                                       __msg2host(MSG_PEEK), 0, 0);
  bool err = rc == -1 && (errno == ECONNRESET || errno == ECONNREFUSED);
  errno = e;
  return err;
}

// takes one queued ICMP error, which only a receive that isn't a peek
// does; called when udp_error_next() said one is next
textwindows static void udp_error_eat(struct Fd *f) {
  int e = errno;
  char c;
  __winsock_recv_nonblock(f, &(struct iovec){&c, 1}, 1, 0, 0, 0);
  errno = e;
}

textwindows bool __udp_recverr_nt(const struct Fd *f) {
  int on = 0;
  if (!__inet_dgram_nt(f))
    return false;
  return (__sockopt_lookup(f->handle, SOL_IP, IP_RECVERR, &on) && on) ||
         (__sockopt_lookup(f->handle, SOL_IPV6, IPV6_RECVERR, &on) && on);
}

textwindows static bool udp_wants_errors(const struct Fd *f) {
  return f->connecting == kSockConnected || __udp_recverr_nt(f);
}

/**
 * Throws away the ICMP errors winsock has queued for a connected
 * datagram socket, one per message, where linux has a single error.
 */
textwindows void __udp_drain_errors_nt(struct Fd *f) {
  if (!__inet_dgram_nt(f) || !udp_wants_errors(f))
    return;
  for (int i = 0; i < 1000 && udp_error_next(f); ++i)
    udp_error_eat(f);
}

/**
 * Finds out whether a connected datagram socket has an ICMP error to
 * report, which linux's poll() tells of as POLLERR; the error is kept
 * for the one report and winsock's queue of them emptied.
 */
textwindows bool __udp_pending_error_nt(struct Fd *f) {
  if (f->soerror)
    return true;
  if (!__inet_dgram_nt(f) || !udp_wants_errors(f))
    return false;
  if (!udp_error_next(f))
    return false;
  f->soerror = ECONNREFUSED;
  __udp_drain_errors_nt(f);
  return true;
}

/**
 * Takes the error a socket reports once: to SO_ERROR, or to the next
 * send or receive, whichever comes first.
 */
textwindows int __sock_take_error_nt(struct Fd *f) {
  int e = f->soerror;
  f->soerror = 0;
  return e;
}

/**
 * Notes when a datagram arrived, for SIOCGSTAMP.
 *
 * With SO_TIMESTAMP on, the time goes out with the datagram as a
 * control message instead, and SIOCGSTAMP keeps what it had.
 */
textwindows void __sock_stamp_nt(struct Fd *f) {
  if (f->sotimestamp)
    return;
  struct timeval tv = timeval_real();
  f->stamp = tv.tv_sec * 1000000ll + tv.tv_usec;
  if (!f->stamp)
    f->stamp = 1;
}

// set once a socket came from another process, by SCM_RIGHTS or across
// exec: a descriptor here may then be a second one of a socket this
// process already has, without dup() having said so
bool __sock_foreign_nt;

/**
 * Learns the state of an inet socket another process handed over,
 * which the descriptor it came with doesn't say: whether it's bound,
 * connected or listening.
 */
textwindows void __inet_adopt_nt(struct Fd *f) {
  if (!__inet_nt(f))
    return;
  struct sockaddr_storage ss;
  uint32_t n = sizeof(ss);
  if (!__imp_getpeername(f->handle, &ss, &n)) {
    // two connections inherited may be one, dup()'d by the parent
    static int connected;
    f->connecting = kSockConnected;
    if (++connected > 1)
      __sock_foreign_nt = true;
  }
  n = sizeof(ss);
  if (!__imp_getsockname(f->handle, &ss, &n)) {
    f->isbound = true;
    f->portlocked = true;
  }
  int v = 0;
  uint32_t vl = sizeof(v);
  if (!__imp_getsockopt(f->handle, __host_SOL_SOCKET,
                        __sockopt2host(SOL_SOCKET, SO_ACCEPTCONN), &v, &vl) &&
      v)
    f->listening = true;
}

// socket handles whose close() came while a send or receive of theirs
// was blocked. linux lets the operation finish on the file it holds,
// so the operation's thread closes the handle once it's done
#define kDeferredMax 16
static atomic_long g_deferred[kDeferredMax];

textwindows bool __closesocket_defer_nt(int64_t handle) {
  for (int i = 0; i < kDeferredMax; ++i) {
    long want = 0;
    if (atomic_compare_exchange_strong_explicit(&g_deferred[i], &want, handle,
                                                memory_order_acq_rel,
                                                memory_order_relaxed))
      return true;
  }
  return false;
}

textwindows static void closesocket_finish(int64_t handle) {
  for (int i = 0; i < kDeferredMax; ++i) {
    long want = handle;
    if (atomic_compare_exchange_strong_explicit(&g_deferred[i], &want, 0,
                                                memory_order_acq_rel,
                                                memory_order_relaxed)) {
      __sockopt_forget(handle);
      __imp_closesocket(handle);
      return;
    }
  }
}

/**
 * Counts a blocking send or receive on a socket as under way, so a
 * close() meanwhile waits for it, see sys_closesocket_nt().
 */
textwindows void __winsock_inflight_enter(struct Fd *f) {
  atomic_fetch_add_explicit(&f->inflight, 1, memory_order_acq_rel);
}

/**
 * Ends what __winsock_inflight_enter() began; `handle` is the one the
 * operation used, which is closed here if close() left it to us.
 */
textwindows void __winsock_inflight_leave(struct Fd *f, int64_t handle) {
  if (f->kind == kFdSocket && f->handle == handle) {
    atomic_fetch_sub_explicit(&f->inflight, 1, memory_order_acq_rel);
  } else {
    closesocket_finish(handle);
  }
}

/**
 * Says whether an ipv6 socket is bound to an ipv4-mapped address,
 * where winsock refuses its ipv6 options and takes the ipv4 ones.
 */
textwindows bool __sock_v4mapped_nt(const struct Fd *f) {
  if (f->family != AF_INET6)
    return false;
  struct sockaddr_in6 a;
  uint32_t n = sizeof(a);
  if (__imp_getsockname(f->handle, &a, &n) == -1 || n < sizeof(a))
    return false;
  return IN6_IS_ADDR_V4MAPPED(&a.sin6_addr);
}

/**
 * Says what linux refuses an ipv6 socket's connect() or sendto() to
 * `addr` with, given the address it's bound to: a native ipv6 one
 * reaches no ipv4-mapped address (ENETUNREACH), and an ipv4-mapped one
 * no native ipv6 address (EAFNOSUPPORT). 0 when it lets it through.
 */
textwindows int __inet6_mismatch_nt(const struct Fd *f, const void *addr,
                                    uint32_t addrsize) {
  if (f->family != AF_INET6 || !f->bound6 ||
      addrsize < sizeof(struct sockaddr_in6) ||
      ((const struct sockaddr_in6 *)addr)->sin6_family != AF_INET6)
    return 0;
  bool tomapped =
      IN6_IS_ADDR_V4MAPPED(&((const struct sockaddr_in6 *)addr)->sin6_addr);
  if (f->bound6 == 'n' && tomapped)
    return ENETUNREACH;
  if (f->bound6 == 'm' && !tomapped)
    return EAFNOSUPPORT;
  return 0;
}

/**
 * Writes the control messages a socket's options ask for and winsock
 * doesn't give: SO_TIMESTAMP, and TCP_INQ with the bytes still queued.
 *
 * @return bytes written to `control`
 */
textwindows size_t __inet_cmsgs_nt(struct Fd *f, void *control, size_t cap) {
  size_t n = 0;
  unsigned char *p = control;
  if (f->sotimestamp && cap - n >= CMSG_SPACE(sizeof(struct timeval))) {
    struct timeval tv = timeval_real();
    struct cmsghdr h = {CMSG_LEN(sizeof(tv)), SOL_SOCKET, SO_TIMESTAMP};
    memcpy(p + n, &h, sizeof(h));
    memcpy(p + n + sizeof(h), &tv, sizeof(tv));
    n += CMSG_SPACE(sizeof(tv));
  }
  if (f->tcpinq && f->type == SOCK_STREAM &&
      cap - n >= CMSG_SPACE(sizeof(int))) {
    uint32_t inq = 0;
    __imp_ioctlsocket(f->handle, __ioctl2host(FIONREAD), &inq);
    int v = inq;
    struct cmsghdr h = {CMSG_LEN(sizeof(v)), SOL_TCP, TCP_INQ};
    memcpy(p + n, &h, sizeof(h));
    memcpy(p + n + sizeof(h), &v, sizeof(v));
    n += CMSG_SPACE(sizeof(v));
  }
  return n;
}

// winsock's poll bits, see poll-nt.c
#define POLLERR_    0x0001
#define POLLHUP_    0x0002
#define POLLRDNORM_ 0x0100
#define POLLWRNORM_ 0x0010

/**
 * Says what an inet socket's poll() reports without asking winsock: a
 * connect that failed is a hangup, with an error until SO_ERROR took
 * it; an ICMP error a connected datagram socket drew is an error. The
 * events WSAPoll() has to be asked for beyond the caller's come back in
 * `*extra`: a connect under way is reported to a POLLWRNORM, and an
 * ICMP error to a POLLRDNORM.
 */
textwindows short __inet_poll_nt(struct Fd *f, short events, short *extra) {
  *extra = 0;
  if (!__inet_nt(f))
    return 0;
  if (f->type == SOCK_STREAM) {
    if (f->connecting == kSockConnecting)
      __connect_failed_nt(f);
    if (f->connecting == kSockFailed)
      return POLLHUP_ | (f->soerror ? POLLERR_ : 0) |
             (events & (POLLRDNORM_ | POLLWRNORM_));
    if (f->connecting == kSockConnecting)
      *extra = POLLWRNORM_;
    // a tcp socket that was never connected is hung up, and writable,
    // on linux
    if (f->connecting == kSockUnconnected && !f->listening)
      return POLLHUP_ | (events & POLLWRNORM_);
    return 0;
  }
  if (f->type == SOCK_DGRAM && udp_wants_errors(f)) {
    if (__udp_pending_error_nt(f))
      return POLLERR_;
    *extra = POLLRDNORM_;
  }
  return 0;
}

/**
 * Adds the IPV6_PKTINFO message linux gives an ipv6 socket for an ipv4
 * packet along with IP_PKTINFO, when both were asked for; winsock
 * gives the ipv4 one alone. Returns the new control length.
 */
textwindows size_t __inet_pktinfo6_nt(struct Fd *f, void *control, size_t len,
                                      size_t cap) {
  if (f->family != AF_INET6 || !(f->recvopts & RECV_PKTINFO6))
    return len;
  unsigned char *p = control;
  struct in_pktinfo pi;
  bool have4 = false, have6 = false;
  size_t off = 0;
  while (off + sizeof(struct cmsghdr) <= len) {
    struct cmsghdr h;
    memcpy(&h, p + off, sizeof(h));
    if (h.cmsg_len < sizeof(h) || h.cmsg_len > len - off)
      break;
    if (h.cmsg_level == SOL_IP && h.cmsg_type == IP_PKTINFO &&
        h.cmsg_len >= CMSG_LEN(sizeof(pi))) {
      memcpy(&pi, p + off + sizeof(h), sizeof(pi));
      have4 = true;
    }
    if (h.cmsg_level == SOL_IPV6 && h.cmsg_type == IPV6_PKTINFO)
      have6 = true;
    off += CMSG_ALIGN(h.cmsg_len);
  }
  if (!have4 || have6 || cap - len < CMSG_SPACE(sizeof(struct in6_pktinfo)))
    return len;
  struct in6_pktinfo pi6;
  bzero(&pi6, sizeof(pi6));
  pi6.ipi6_addr.s6_addr[10] = pi6.ipi6_addr.s6_addr[11] = 0xff;
  memcpy(pi6.ipi6_addr.s6_addr + 12, &pi.ipi_addr, 4);
  pi6.ipi6_ifindex = pi.ipi_ifindex;
  struct cmsghdr h = {CMSG_LEN(sizeof(pi6)), SOL_IPV6, IPV6_PKTINFO};
  memcpy(p + len, &h, sizeof(h));
  memcpy(p + len + sizeof(h), &pi6, sizeof(pi6));
  bzero(p + len + CMSG_LEN(sizeof(pi6)),
        CMSG_SPACE(sizeof(pi6)) - CMSG_LEN(sizeof(pi6)));
  return len + CMSG_SPACE(sizeof(pi6));
}

// which bit of Fd::recvopts an option is, and winsock's name for it
textwindows static int recvopt_bit(int level, int optname, int *hopt,
                                   int *hopt4) {
  *hopt4 = 0;
  if (level == SOL_IP) {
    switch (optname) {
      case IP_RECVTOS:
        return *hopt = NT_IP_RECVTOS, RECV_TOS;
      case IP_RECVTTL:
        return *hopt = NT_IP_RECVTTL, RECV_TTL;
      case IP_PKTINFO:
        return *hopt = NT_IP_PKTINFO, RECV_PKTINFO;
    }
  } else if (level == SOL_IPV6) {
    switch (optname) {
      case IPV6_RECVTCLASS:
        return *hopt = NT_IPV6_RECVTCLASS, *hopt4 = NT_IP_RECVTOS, RECV_TCLASS;
      case IPV6_RECVHOPLIMIT:
        return *hopt = NT_IPV6_HOPLIMIT, *hopt4 = NT_IP_RECVTTL, RECV_HOPLIMIT;
      case IPV6_RECVPKTINFO:
        return *hopt = NT_IPV6_PKTINFO, *hopt4 = NT_IP_PKTINFO, RECV_PKTINFO6;
    }
  }
  return 0;
}

// the congestion control algorithms linux has by default
static const char kTcpCc[][16] = {"cubic", "reno"};

/**
 * Sets an option linux has and winsock either doesn't or refuses on
 * this socket; returns -2 for one that isn't handled here.
 */
textwindows int __inet_sockopt_set_nt(struct Fd *f, int level, int optname,
                                      const void *optval, uint32_t optlen) {
  int bit, hopt, hopt4;
  if (!__inet_nt(f))
    return -2;
  int rc = __iptos_set_nt(f, level, optname, optval, optlen);
  if (rc != -2)
    return rc;
  if ((rc = __mcastif_set_nt(f, level, optname, optval, optlen)) != -2)
    return rc;
  if ((bit = recvopt_bit(level, optname, &hopt, &hopt4))) {
    if (!optval)
      return efault();
    if (optlen < sizeof(int))
      return einval();
    int v = !!*(const int *)optval;
    uint32_t w = v;
    if (__imp_setsockopt(f->handle, __sol2host(level), hopt, &w, sizeof(w)) ==
        -1) {
      int err = WSAGetLastError();
      // an ipv6 socket bound to an ipv4-mapped address takes the ipv4
      // options and no ipv6 ones; linux takes both and delivers the
      // ipv4 messages for ipv4 traffic
      if (err != WSAEINVAL || f->family != AF_INET6)
        return __winsockerr();
      if (hopt4)
        __imp_setsockopt(f->handle, IPPROTO_IP, hopt4, &w, sizeof(w));
    }
    if (v) {
      f->recvopts |= bit;
    } else {
      f->recvopts &= ~bit;
    }
    return 0;
  }
  if (level == SOL_IP && optname == IP_MTU_DISCOVER) {
    if (!optval || optlen < sizeof(int))
      return einval();
    int v = *(const int *)optval;
    if (v < IP_PMTUDISC_DONT || v > IP_PMTUDISC_OMIT)
      return einval();
    // winsock refuses it on an ipv6 socket, where linux keeps it for the
    // ipv4 traffic; the value is remembered for getsockopt()
    if (f->family == AF_INET6) {
      __sockopt_park(f->handle, level, optname, v);
      return 0;
    }
    return -2;
  }
  if (level != SOL_TCP || f->type != SOCK_STREAM)
    return -2;
  if (optname == TCP_CONGESTION) {
    if (!optval)
      return efault();
    char name[17] = {0};
    memcpy(name, optval, MIN(optlen, 16));
    for (int i = 0; i < ARRAYLEN(kTcpCc); ++i)
      if (!strcmp(name, kTcpCc[i])) {
        f->tcpcc = i;
        return 0;
      }
    return enoent();
  }
  if (optname != TCP_MAXSEG && optname != TCP_SYNCNT &&
      optname != TCP_WINDOW_CLAMP && optname != TCP_LINGER2 &&
      optname != TCP_INQ)
    return -2;
  if (!optval)
    return efault();
  if (optlen < sizeof(int))
    return einval();
  int v = *(const int *)optval;
  switch (optname) {
    case TCP_MAXSEG:
      // linux takes TCP_MIN_MSS to MAX_TCP_WINDOW
      if (v && (v < 88 || v > 32767))
        return einval();
      f->maxseg = v;
      break;
    case TCP_SYNCNT:
      if (v < 1 || v > 127)
        return einval();
      f->syncnt = v;
      break;
    case TCP_WINDOW_CLAMP:
      // zero clears it; otherwise no less than half of SOCK_MIN_RCVBUF
      f->windowclamp = v ? MAX(v, 2304 / 2) : 0;
      break;
    case TCP_LINGER2:
      // a negative count turns the FIN_WAIT2 timer off, and the ceiling
      // is TCP_FIN_TIMEOUT_MAX, 120 seconds
      f->linger2 = v < 0 ? -1 : MIN(v, 120);
      f->linger2set = true;
      break;
    case TCP_INQ:
      f->tcpinq = !!v;
      break;
  }
  return 0;
}

/**
 * Reads an option __inet_sockopt_set_nt() keeps; returns -2 for one
 * that isn't kept here.
 */
textwindows int __inet_sockopt_get_nt(struct Fd *f, int level, int optname,
                                      void *optval, uint32_t *optlen) {
  int bit, hopt, hopt4, v;
  if (!__inet_nt(f))
    return -2;
  int rc = __iptos_get_nt(f, level, optname, optval, optlen);
  if (rc != -2)
    return rc;
  if ((rc = __mcastif_get_nt(f, level, optname, optval, optlen)) != -2)
    return rc;
  if ((bit = recvopt_bit(level, optname, &hopt, &hopt4))) {
    v = !!(f->recvopts & bit);
  } else if (level == SOL_TCP && f->type == SOCK_STREAM &&
             optname == TCP_CONGESTION) {
    // linux copies the lesser of the buffer and TCP_CA_NAME_MAX, and
    // says that's how long the answer is
    if (!optval || !optlen)
      return efault();
    uint32_t n = MIN(*optlen, 16);
    memcpy(optval, kTcpCc[(int)f->tcpcc], n);
    *optlen = n;
    return 0;
  } else if (level == SOL_TCP && f->type == SOCK_STREAM) {
    switch (optname) {
      case TCP_MAXSEG:
        // the default MSS of a socket that isn't connected
        v = f->maxseg ? f->maxseg : 536;
        break;
      case TCP_SYNCNT:
        v = f->syncnt ? f->syncnt : 6;
        break;
      case TCP_WINDOW_CLAMP:
        v = f->windowclamp;
        break;
      case TCP_LINGER2:
        // tcp_fin_timeout, 60 seconds, when never set
        v = f->linger2set ? f->linger2 : 60;
        break;
      case TCP_INQ:
        v = f->tcpinq;
        break;
      default:
        return -2;
    }
  } else {
    return -2;
  }
  if (!optval || !optlen)
    return efault();
  if (*optlen < sizeof(int))
    return einval();
  *(int *)optval = v;
  *optlen = sizeof(int);
  return 0;
}

#endif /* __x86_64__ */
