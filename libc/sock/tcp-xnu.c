#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/state.internal.h"
#include "libc/cosmotime.h"
#include "libc/calls/struct/rlimit.h"
#include "libc/calls/struct/timespec.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/fds.h"
#include "libc/macros.h"
#include "libc/sock/internal.h"
#include "libc/sock/struct/pollfd.h"
#include "libc/sock/struct/pollfd.internal.h"
#include "libc/sock/struct/sockaddr.internal.h"
#include "libc/sock/tcpinfo.internal.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/ip.h"
#include "libc/sysv/consts/ipproto.h"
#include "libc/sysv/consts/poll.h"
#include "libc/sysv/consts/shut.h"
#include "libc/sysv/consts/so.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/consts/sol.h"
#include "libc/sysv/consts/tcp.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/errno.h"
#include "libc/sysv/pib.h"
#include "libc/thread/thread.h"

// /proc/net/snmp's Tcp counters, which the kernel's own block answers
// as zeros: what this process opened, accepted, failed to reach and
// reset. ActiveOpens PassiveOpens AttemptFails EstabResets OutRsts
atomic_uint __tcp_snmp_xnu[5];

// linux's tcp where xnu's stack differs:
//
// - poll() says POLLHUP once both directions are down or the
//   connection is gone, where xnu says it as soon as nothing more can
//   be received, and POLLERR with a pending error, which xnu never says
// - SHUT_RD is this side's doing alone: xnu throws the queue away, so
//   the kernel is told only when the queue is empty, which wakes a read
//   waiting in another thread, and a read past the queue says end of
//   file
// - shutdown() of a listener stops it listening, which xnu refuses
//   (ENOTCONN); the fd gets a fresh socket, and a listen() of it binds
//   the old address again. linux keeps the port meanwhile, which can't
//   be done here: a socket bound and not listening has xnu drop a SYN
//   for it rather than reset it, where linux refuses the connection
// - the last close with unread data resets the connection
// - TCP_LINGER2 bounds FIN_WAIT2: a closed socket is kept aside and
//   reset once its time is up, which the next socket(), bind() or
//   connect() of the process looks for
// - a socket whose connect() failed may connect again, which xnu
//   refuses (EINVAL); the fd gets a fresh socket. a connect() after a
//   nonblocking one says how that went: 0 once it got through, and
//   ECONNABORTED once after it failed

#define XSOL_SOCKET      0xffff
#define XSO_REUSEADDR    0x0004
#define XSO_KEEPALIVE    0x0008
#define XSO_LINGER       0x0080
#define XSO_REUSEPORT    0x0200
#define XSO_SNDBUF       0x1001
#define XSO_RCVBUF       0x1002
#define XSO_NP_EXTENSIONS 0x1083
#define XSONPX_SETOPTSHUT 0x1
#define XTCP_NODELAY     0x01
#define XIPV6_V6ONLY     27
#define XFIONREAD        0x4004667f
#define XF_GETFD         1
#define XF_SETFD         2
#define XF_GETFL         3
#define XF_SETFL         4
#define XF_DUPFD_CLOEXEC 67
#define XEVFILT_READ     (-1)
#define XEV_ADD          0x0001
#define XEV_EOF          0x8000

struct KeventXnu {
  uint64_t ident;
  int16_t filter;
  uint16_t flags;
  uint32_t fflags;
  int64_t data;
  uint64_t udata;
};

static atomic_int g_parklock;

static void Lock(void) {
  while (atomic_exchange_explicit(&g_parklock, 1, memory_order_acquire))
    pthread_pause_np();
}

static void Unlock(void) {
  atomic_store_explicit(&g_parklock, 0, memory_order_release);
}

// listeners shut down, with the address a listen() binds again, the fd
// plus one
static struct {
  int fd;
  uint32_t len;
  union sockaddr_storage_bsd addr;
} g_stopped[8];

static struct Fd *Slot(int fd) {
  return fd >= 0 && fd < __get_pib()->fds.n ? __get_pib()->fds.p + fd : 0;
}

static bool IsInet(int fd, int want) {
  int type;
  uint32_t len = sizeof(type);
  union sockaddr_storage_bsd ss;
  uint32_t sslen = sizeof(ss);
  return sys_getsockopt(fd, XSOL_SOCKET, 0x1008, &type, &len) != -1 &&
         type == want && __sys_getsockname(fd, &ss, &sslen) != -1 &&
         (ss.sa.sa_family == __af2host(AF_INET) ||
          ss.sa.sa_family == __af2host(AF_INET6));
}

static bool IsTcp(int fd) {
  return IsInet(fd, SOCK_STREAM);
}

/**
 * Forgets the address of a listener `fd` shut down, see the top of this
 * file.
 */
void __xnu_tcp_forget(int fd) {
  Lock();
  for (int i = 0; i < ARRAYLEN(g_stopped); ++i)
    if (g_stopped[i].fd == fd + 1)
      g_stopped[i].fd = 0;
  Unlock();
}

/**
 * Binds listener `fd` shut down to its old address again before
 * listen(), see the top of this file.
 */
void __xnu_tcp_relisten(int fd) {
  union sockaddr_storage_bsd ss;
  uint32_t len = 0;
  Lock();
  for (int i = 0; i < ARRAYLEN(g_stopped); ++i)
    if (g_stopped[i].fd == fd + 1) {
      len = g_stopped[i].len;
      memcpy(&ss, &g_stopped[i].addr, len);
      g_stopped[i].fd = 0;
    }
  Unlock();
  if (len) {
    int e = errno;
    __sys_bind(fd, &ss, len);
    errno = e;
  }
}

/**
 * Sets up a new socket on xnu: options may be set after a shutdown, as
 * on linux, where xnu says EINVAL once both directions are down; and a
 * tcp socket is noted as this fd's alone.
 */
void __xnu_sock_setup(int fd) {
  int e = errno;
  struct {
    uint32_t flags, mask;
  } npx = {XSONPX_SETOPTSHUT, XSONPX_SETOPTSHUT};
  sys_setsockopt(fd, XSOL_SOCKET, XSO_NP_EXTENSIONS, &npx, sizeof(npx));
  bool tcp = IsTcp(fd);
  __xnu_tcp_forget(fd);
  __fds_lock();
  if (__ensurefds_unlocked(fd) != -1) {
    __get_pib()->fds.p[fd].xnuown = tcp;
    __get_pib()->fds.p[fd].keepcntset = false;
    __get_pib()->fds.p[fd].xnuconnecting = false;
    __get_pib()->fds.p[fd].xnudgram6 = false;
  }
  __fds_unlock();
  errno = e;
}

/**
 * Forgets that any tcp socket is one fd's alone, after a fork, which
 * shares them all with the child.
 */
void __xnu_tcp_forked(void) {
  struct Fd *p = __get_pib()->fds.p;
  for (int i = 0, n = __get_pib()->fds.n; i < n; ++i)
    p[i].xnuown = false;
}

void __xnu_tcp_shared(int fd) {
  struct Fd *f = Slot(fd);
  if (f)
    f->xnuown = false;
}

// the error xnu would hand SO_ERROR, read from a kevent without taking it
static int PendingError(int fd) {
  int kq = sys_kqueue();
  if (kq == -1)
    return 0;
  struct KeventXnu in = {fd, XEVFILT_READ, XEV_ADD}, out = {0};
  struct timespec zero = {0};
  int n = sys_kevent(kq, &in, 1, &out, 1, &zero);
  sys_close(kq);
  return n == 1 && (out.flags & XEV_EOF) ? (int)out.fflags : 0;
}

/**
 * Decides the POLLHUP xnu reported on a tcp socket the way linux's
 * tcp_poll() would. Returns revents unchanged for any other socket.
 */
int __xnu_tcp_hup(int fd, int events, int revents) {
  int e = errno;
  int state = __tcp_state_xnu(fd);
  errno = e;
  if (state == -1 || state == TCPI_LISTEN)
    return revents;
  struct Fd *f = Slot(fd);
  int shut = f ? f->shut : 0;
  bool sentfin = state == TCPI_FIN_WAIT1 || state == TCPI_FIN_WAIT2 ||
                 state == TCPI_CLOSING || state == TCPI_LAST_ACK ||
                 state == TCPI_TIME_WAIT;
  bool gotfin = state == TCPI_CLOSE_WAIT || state == TCPI_CLOSING ||
                state == TCPI_LAST_ACK || state == TCPI_TIME_WAIT;
  if (state == TCPI_CLOSE) {
    revents |= POLLHUP | (events & (POLLIN | POLLRDNORM | POLLRDHUP));
    if (PendingError(fd))
      revents |= POLLERR;
    errno = e;
    return revents;
  }
  if ((sentfin || (shut & 2)) && (gotfin || (shut & 1)))
    return revents;
  revents &= ~POLLHUP;
  if (!gotfin && !(shut & 1))
    revents &= ~POLLRDHUP;
  return revents;
}

// gives `fd` a fresh tcp socket of host family `family`, with the old
// one's options and descriptor flags. the old socket goes with the dup2
static int Renew(int fd, int family) {
  int nfd = sys_socket(family, SOCK_STREAM, IPPROTO_TCP);
  if (nfd == -1)
    return -1;
  static const int kOpts[][2] = {
      {XSOL_SOCKET, XSO_REUSEPORT}, {XSOL_SOCKET, XSO_KEEPALIVE},
      {XSOL_SOCKET, XSO_SNDBUF},    {XSOL_SOCKET, XSO_RCVBUF},
      {IPPROTO_TCP, XTCP_NODELAY},  {IPPROTO_IPV6, XIPV6_V6ONLY},
  };
  for (int i = 0; i < ARRAYLEN(kOpts); ++i) {
    int v;
    uint32_t vl = sizeof(v);
    if (sys_getsockopt(fd, kOpts[i][0], kOpts[i][1], &v, &vl) != -1)
      sys_setsockopt(nfd, kOpts[i][0], kOpts[i][1], &v, sizeof(v));
  }
  int reuse = 0;
  uint32_t rl = sizeof(reuse);
  sys_getsockopt(fd, XSOL_SOCKET, XSO_REUSEADDR, &reuse, &rl);
  sys_setsockopt(nfd, XSOL_SOCKET, XSO_REUSEADDR, &reuse, sizeof(reuse));
  struct {
    uint32_t flags, mask;
  } npx = {XSONPX_SETOPTSHUT, XSONPX_SETOPTSHUT};
  sys_setsockopt(nfd, XSOL_SOCKET, XSO_NP_EXTENSIONS, &npx, sizeof(npx));
  int fl = __sys_fcntl(fd, XF_GETFL);
  int fdfl = __sys_fcntl(fd, XF_GETFD);
  if (sys_dup2(nfd, fd, 0) == -1) {
    sys_close(nfd);
    return -1;
  }
  sys_close(nfd);
  if (fl != -1)
    __sys_fcntl(fd, XF_SETFL, fl);
  if (fdfl != -1)
    __sys_fcntl(fd, XF_SETFD, fdfl);
  return 0;
}

/**
 * Makes listener `fd` stop listening, the way linux's shutdown() with
 * SHUT_RD does: connections still queued are reset, the port stays
 * held, and listen() may be called again.
 */
static int StopListening(int fd) {
  union sockaddr_storage_bsd ss;
  uint32_t len = sizeof(ss);
  if (__sys_getsockname(fd, &ss, &len) == -1)
    return -1;
  // a connection still queued is reset, and an accept() waiting on the
  // old socket wakes with ECONNABORTED, which accept4() says as EINVAL
  if (Renew(fd, ss.sa.sa_family) == -1)
    return -1;
  Lock();
  int slot = -1;
  for (int i = 0; i < ARRAYLEN(g_stopped); ++i)
    if (g_stopped[i].fd == fd + 1 || (slot == -1 && !g_stopped[i].fd))
      slot = i;
  if (slot != -1) {
    g_stopped[slot].fd = fd + 1;
    g_stopped[slot].len = len;
    memcpy(&g_stopped[slot].addr, &ss, len);
  }
  Unlock();
  struct Fd *f = Slot(fd);
  if (f) {
    f->listening = false;
    f->shut = 0;
  }
  return 0;
}

/**
 * Does shutdown() on an xnu tcp socket, see the top of this file.
 * Returns -2 when `fd` is no tcp socket.
 */
int __xnu_tcp_shutdown(int fd, int how) {
  int e = errno;
  if (!IsTcp(fd)) {
    errno = e;
    return -2;
  }
  // xnu has no SO_ACCEPTCONN to ask, the state tells
  int state = __tcp_state_xnu(fd);
  errno = e;
  if (state == TCPI_LISTEN) {
    if (how == SHUT_WR)
      return 0;
    return StopListening(fd);
  }
  // the socket a linux user holds is closed once the connection is in
  // TIME_WAIT, which goes on without it
  if (state == TCPI_CLOSE || state == TCPI_TIME_WAIT || state == -1)
    return enotconn();
  int unread = 0;
  if (how != SHUT_WR && !sys_ioctl(fd, XFIONREAD, &unread) && !unread)
    sys_shutdown(fd, SHUT_RD);
  errno = e;
  if (how != SHUT_RD && sys_shutdown(fd, SHUT_WR) == -1) {
    // linux minds a shutdown only once a tcp socket is closed; xnu
    // once its own side has sent the fin, so a second SHUT_WR fails
    if (errno != ENOTCONN)
      return -1;
    errno = e;
  }
  __fds_lock();
  if (__ensurefds_unlocked(fd) != -1)
    __get_pib()->fds.p[fd].shut |=
        how == SHUT_RD ? 1 : how == SHUT_WR ? 2 : 3;
  __fds_unlock();
  return 0;
}

/**
 * Does shutdown() on an xnu udp socket. xnu throws the queue away for
 * SHUT_RD, where linux still hands out what came; so the kernel is told
 * only when the queue is empty, as for tcp. Returns -2 when `fd` is no
 * udp socket.
 */
int __xnu_udp_shutdown(int fd, int how) {
  int e = errno;
  if (!IsInet(fd, SOCK_DGRAM)) {
    errno = e;
    return -2;
  }
  union sockaddr_storage_bsd ss;
  uint32_t len = sizeof(ss);
  bool connected = __sys_getpeername(fd, &ss, &len) != -1;
  // an empty queue has nothing to lose, and the kernel's shutdown wakes
  // a read waiting in another thread
  int unread = 0;
  if (connected && how != SHUT_WR && !sys_ioctl(fd, XFIONREAD, &unread) &&
      !unread)
    sys_shutdown(fd, SHUT_RD);
  errno = e;
  if (connected && how != SHUT_RD && sys_shutdown(fd, SHUT_WR) == -1)
    return -1;
  // linux marks an unconnected one too, and says ENOTCONN
  __fds_lock();
  if (__ensurefds_unlocked(fd) != -1)
    __get_pib()->fds.p[fd].shut |=
        how == SHUT_RD ? 1 : how == SHUT_WR ? 2 : 3;
  __fds_unlock();
  return connected ? 0 : enotconn();
}

/**
 * Returns 1 when `fd` is a tcp socket shut for reading here, 2 when a
 * udp one, 0 otherwise.
 */
int __xnu_tcp_rdshut(int fd) {
  struct Fd *f = Slot(fd);
  if (!f || !(f->shut & 1))
    return 0;
  int e = errno;
  int r = IsTcp(fd) ? 1 : IsInet(fd, SOCK_DGRAM) ? 2 : 0;
  errno = e;
  return r;
}

// sockets closed in FIN_WAIT2 under TCP_LINGER2, kept until their time
static struct {
  int fd;
  int64_t until;
} g_parked[16];
static atomic_int g_nparked;

static int64_t NowMillis(void) {
  return timespec_tomillis(timespec_mono());
}

// moves a socket up out of the way, where the numbers open() and the
// like hand out don't reach
static int Aside(int fd) {
  struct rlimit rl;
  int lo = 200;
  if (!getrlimit(RLIMIT_NOFILE, &rl) && rl.rlim_cur > 256 &&
      rl.rlim_cur != RLIM_INFINITY)
    lo = MIN(rl.rlim_cur, 10240) - 64;
  return __sys_fcntl(fd, XF_DUPFD_CLOEXEC, lo);
}

static void Reset(int fd) {
  struct {
    int onoff, secs;
  } l = {1, 0};
  sys_setsockopt(fd, XSOL_SOCKET, XSO_LINGER, &l, sizeof(l));
  // both ends of a loopback connection leave ESTABLISHED
  atomic_fetch_add_explicit(&__tcp_snmp_xnu[3], 2, memory_order_relaxed);
  atomic_fetch_add_explicit(&__tcp_snmp_xnu[4], 1, memory_order_relaxed);
}

static void Park(int fd, int secs) {
  int e = errno;
  Lock();
  int slot = -1;
  for (int i = 0; i < ARRAYLEN(g_parked); ++i)
    if (!g_parked[i].fd) {
      slot = i;
      break;
    }
  if (slot != -1) {
    int kept = Aside(fd);
    if (kept != -1) {
      sys_shutdown(fd, SHUT_WR);
      g_parked[slot].fd = kept;
      g_parked[slot].until = NowMillis() + secs * 1000ll;
      atomic_fetch_add(&g_nparked, 1);
    }
  }
  Unlock();
  errno = e;
}

/**
 * Resets the sockets whose TCP_LINGER2 time is up, see Park().
 */
void __xnu_tcp_reap(void) {
  if (!atomic_load_explicit(&g_nparked, memory_order_relaxed))
    return;
  int e = errno;
  int64_t now = NowMillis();
  Lock();
  for (int i = 0; i < ARRAYLEN(g_parked); ++i) {
    if (g_parked[i].fd && g_parked[i].until <= now) {
      Reset(g_parked[i].fd);
      sys_close(g_parked[i].fd);
      g_parked[i].fd = 0;
      atomic_fetch_sub(&g_nparked, 1);
    }
  }
  Unlock();
  errno = e;
}

#define XPROC_INFO_CALL_PIDINFO   2
#define XPROC_INFO_CALL_PIDFDINFO 3
#define XPROC_PIDLISTFDS          1
#define XPROC_PIDFDSOCKETINFO     3
#define XPROX_FDTYPE_SOCKET       2

// the kernel's name for the socket behind fd: soi_so, after the 24
// bytes of proc_fileinfo and the 136 of vinfo_stat
static uint64_t SocketId(int fd) {
  _Alignas(8) char buf[1024];
  int n = sys_proc_info(XPROC_INFO_CALL_PIDFDINFO, getpid(),
                        XPROC_PIDFDSOCKETINFO, fd, buf, sizeof(buf));
  if (n < 168)
    return 0;
  uint64_t so;
  memcpy(&so, buf + 160, sizeof(so));
  return so;
}

// whether another fd of this process is on the same socket, as a dup()
// makes; true when that can't be told
static bool Duplicated(int fd) {
  uint64_t me = SocketId(fd);
  if (!me)
    return true;
  struct {
    int32_t fd;
    uint32_t type;
  } list[512];
  int n = sys_proc_info(XPROC_INFO_CALL_PIDINFO, getpid(), XPROC_PIDLISTFDS,
                        0, list, sizeof(list));
  if (n <= 0 || n >= (int)sizeof(list))
    return true;
  for (int i = 0; i < n / (int)sizeof(*list); ++i)
    if (list[i].fd != fd && list[i].type == XPROX_FDTYPE_SOCKET &&
        SocketId(list[i].fd) == me)
      return true;
  return false;
}

/**
 * Called by close() on xnu before the kernel's close of `fd`: the
 * last close of a tcp socket with unread data resets the connection,
 * and one under TCP_LINGER2 is kept aside until its time is up.
 */
void __xnu_tcp_closing(int fd) {
  struct Fd *f = Slot(fd);
  if (!f || !f->xnuown)
    return;
  f->xnuown = false;
  int e = errno;
  int state = __tcp_state_xnu(fd);
  if (state == TCPI_ESTABLISHED || state == TCPI_CLOSE_WAIT ||
      state == TCPI_FIN_WAIT1 || state == TCPI_FIN_WAIT2) {
    int unread = 0;
    sys_ioctl(fd, XFIONREAD, &unread);
    if (unread > 0) {
      if (!Duplicated(fd))
        Reset(fd);
    } else if (f->linger2set && f->linger2 > 0 && state != TCPI_CLOSE_WAIT &&
               !Duplicated(fd)) {
      Park(fd, f->linger2);
    }
  }
  errno = e;
}

/**
 * Says a connect() of xnu tcp socket `fd` failed the way linux would:
 * a bound address and port already connected to that peer is
 * EADDRNOTAVAIL there, which xnu says as EADDRINUSE.
 */
void __xnu_tcp_connect_error(int fd) {
  if (errno == EADDRINUSE && IsTcp(fd))
    errno = EADDRNOTAVAIL;
}

/**
 * Says what linux says for a connect or send from ipv6 socket `fd` to
 * `addr` across the two families, or 0: an ipv4-mapped address from a
 * socket bound to an ipv6 address of its own is ENETUNREACH, an ipv6
 * one from a socket bound to an ipv4-mapped address EAFNOSUPPORT. xnu
 * connects a datagram socket either way, and says EAFNOSUPPORT,
 * EADDRNOTAVAIL or EHOSTUNREACH otherwise.
 */
int __xnu_af_mismatch(int fd, const void *addr, uint32_t len) {
  static const uint8_t kMapped[12] = {[10] = 0xff, [11] = 0xff};
  static const uint8_t kZero[16];
  if (!addr || len < 24 ||
      ((const struct sockaddr *)addr)->sa_family != AF_INET6)
    return 0;
  bool tomapped = !memcmp((const uint8_t *)addr + 8, kMapped, 12);
  int e = errno;
  union sockaddr_storage_bsd ss;
  uint32_t sslen = sizeof(ss);
  int r = 0;
  if (__sys_getsockname(fd, &ss, &sslen) != -1 &&
      ss.sa.sa_family == __af2host(AF_INET6)) {
    const uint8_t *me = ss.sin6.sin6_addr.s6_addr;
    bool memapped = !memcmp(me, kMapped, 12);
    if (tomapped && !memapped && memcmp(me, kZero, 16))
      r = ENETUNREACH;
    else if (!tomapped && memapped)
      r = EAFNOSUPPORT;
  }
  errno = e;
  return r;
}

static int Family(int fd) {
  union sockaddr_storage_bsd ss;
  uint32_t len = sizeof(ss);
  if (__sys_getsockname(fd, &ss, &len) == -1)
    return -1;
  return ss.sa.sa_family == __af2host(AF_INET)    ? AF_INET
         : ss.sa.sa_family == __af2host(AF_INET6) ? AF_INET6
                                                  : AF_UNSPEC;
}

/**
 * Whether an option is one xnu answers unlike linux: the keepalive
 * ranges and TCP_KEEPCNT's default of 9 (xnu's is 8), the multicast
 * options a tcp socket has on linux, and ipv6 options on an ipv4
 * socket, ENOPROTOOPT there.
 */
bool __xnu_tcpopt(int fd, int level, int optname) {
  if (!IsXnu())
    return false;
  if (level == SOL_TCP)
    return optname == TCP_KEEPIDLE || optname == TCP_KEEPINTVL ||
           optname == TCP_KEEPCNT;
  if (level == SOL_IP)
    return (optname == IP_MULTICAST_TTL || optname == IP_MULTICAST_LOOP) &&
           IsTcp(fd);
  if (level == SOL_IPV6)
    return Family(fd) == AF_INET;
  return false;
}

int __xnu_tcpopt_set(int fd, int level, int optname, const void *optval,
                     uint32_t optlen) {
  if (level == SOL_IPV6)
    return enoprotoopt();
  if (!optval)
    return efault();
  if (optlen < sizeof(int))
    return einval();
  int v = *(const int *)optval;
  if (level == SOL_IP)
    return 0;
  int max = optname == TCP_KEEPCNT ? 127 : 32767;
  if (v < 1 || v > max)
    return einval();
  if (sys_setsockopt(fd, IPPROTO_TCP, __sockopt2host(SOL_TCP, optname), &v,
                     sizeof(v)) == -1)
    return -1;
  if (optname == TCP_KEEPCNT) {
    __fds_lock();
    if (__ensurefds_unlocked(fd) != -1)
      __get_pib()->fds.p[fd].keepcntset = true;
    __fds_unlock();
  }
  return 0;
}

int __xnu_tcpopt_get(int fd, int level, int optname, void *optval,
                     uint32_t *optlen) {
  // linux's ip_getsockopt() says so, where ip_setsockopt() says
  // ENOPROTOOPT
  if (level == SOL_IPV6)
    return eopnotsupp();
  if (!optval || !optlen)
    return efault();
  int v = 1;
  if (level == SOL_TCP) {
    uint32_t len = sizeof(v);
    if (sys_getsockopt(fd, IPPROTO_TCP, __sockopt2host(SOL_TCP, optname), &v,
                       &len) == -1)
      return -1;
    struct Fd *f = Slot(fd);
    if (optname == TCP_KEEPCNT && !(f && f->keepcntset))
      v = 9;
  }
  uint32_t n = MIN(*optlen, sizeof(v));
  memcpy(optval, &v, n);
  *optlen = n;
  return 0;
}

/**
 * Says a send on xnu tcp socket `fd` failed the way linux would: a
 * reset connection is ECONNRESET to the first send, and any pending
 * error is what a send reports and takes, where xnu says EPIPE. kevent
 * doesn't show that error on xnu once the connection is gone, so it's
 * taken from SO_ERROR, as linux takes it too.
 */
void __xnu_tcp_send_error(int fd) {
  if (errno != EPIPE)
    return;
  int e = errno;
  int err = 0;
  uint32_t len = sizeof(err);
  if (IsTcp(fd) &&
      sys_getsockopt(fd, XSOL_SOCKET, 0x1007 /* SO_ERROR */, &err, &len) !=
          -1 &&
      err)
    e = __errno_host2linux(err);
  errno = e;
}

// tcp sockets of ours bound and not listening, by port: a SYN for one
// is dropped by xnu, so a connect to it waits out the handshake, where
// linux refuses it at once
static struct {
  int fd;
  uint16_t port;
} g_bound[32];
static atomic_uint g_boundnext;

static uint16_t LocalPort(int fd) {
  union sockaddr_storage_bsd ss;
  uint32_t len = sizeof(ss);
  if (__sys_getsockname(fd, &ss, &len) == -1)
    return 0;
  return ss.sin.sin_port;  // the same place in sin6
}

/**
 * Notes a bind() of xnu tcp socket `fd`, see BoundIdle().
 */
void __xnu_tcp_bound(int fd) {
  int e = errno;
  uint16_t port;
  if (IsTcp(fd) && (port = LocalPort(fd))) {
    Lock();
    int slot = -1;
    for (int i = 0; i < ARRAYLEN(g_bound); ++i)
      if (g_bound[i].fd == fd + 1)
        slot = i;
    if (slot == -1)
      slot = atomic_fetch_add(&g_boundnext, 1) % ARRAYLEN(g_bound);
    g_bound[slot].fd = fd + 1;
    g_bound[slot].port = port;
    Unlock();
  }
  errno = e;
}

// whether a tcp socket of ours holds `port` without listening
static bool BoundIdle(uint16_t port) {
  int fds[ARRAYLEN(g_bound)], n = 0;
  Lock();
  for (int i = 0; i < ARRAYLEN(g_bound); ++i)
    if (g_bound[i].fd && g_bound[i].port == port)
      fds[n++] = g_bound[i].fd - 1;
  Unlock();
  for (int i = 0; i < n; ++i) {
    if (LocalPort(fds[i]) == port && __tcp_state_xnu(fds[i]) == TCPI_CLOSE)
      return true;
  }
  return false;
}

/**
 * Turns a connect() of a tcp socket on xnu to a loopback port that a
 * socket of ours holds without listening into one to a port nobody
 * holds, which xnu refuses as linux would have; `buf` holds the copy.
 */
const void *__xnu_tcp_refused(const void *addr, uint32_t len,
                              struct sockaddr_in6 *buf) {
  if (!addr || len < sizeof(struct sockaddr_in))
    return addr;
  const struct sockaddr_in *in = addr;
  const uint8_t *a6 = (const uint8_t *)addr + 8;
  static const uint8_t kLo6[16] = {[15] = 1};
  static const uint8_t kMapped[12] = {[10] = 0xff, [11] = 0xff};
  bool lo;
  if (in->sin_family == AF_INET)
    lo = (ntohl(in->sin_addr.s_addr) >> 24) == 127;
  else if (in->sin_family == AF_INET6 && len >= sizeof(struct sockaddr_in6))
    lo = !memcmp(a6, kLo6, 16) || (!memcmp(a6, kMapped, 12) && a6[12] == 127);
  else
    return addr;
  int e = errno;
  if (!lo || !in->sin_port || !BoundIdle(in->sin_port)) {
    errno = e;
    return addr;
  }
  // a port just let go of, which nothing holds
  int t = sys_socket(__af2host(in->sin_family), SOCK_STREAM, IPPROTO_TCP);
  if (t == -1) {
    errno = e;
    return addr;
  }
  union sockaddr_storage_bsd ss = {0};
  uint32_t sslen;
  if (in->sin_family == AF_INET) {
    ss.sin.sin_len = sslen = sizeof(ss.sin);
    ss.sin.sin_family = __af2host(AF_INET);
    ss.sin.sin_addr.s_addr = htonl(0x7f000001);
  } else {
    ss.sin6.sin6_len = sslen = sizeof(ss.sin6);
    ss.sin6.sin6_family = __af2host(AF_INET6);
    ss.sin6.sin6_addr.s6_addr[15] = 1;
  }
  uint16_t port = 0;
  if (__sys_bind(t, &ss, sslen) != -1)
    port = LocalPort(t);
  sys_close(t);
  errno = e;
  if (!port)
    return addr;
  memcpy(buf, addr, MIN(len, sizeof(*buf)));
  ((struct sockaddr_in *)buf)->sin_port = port;
  return buf;
}

// whether linux address `to` is a loopback one
static bool ToLoopback(const void *to, uint32_t len) {
  static const uint8_t kLo[16] = {[15] = 1};
  static const uint8_t kMapped[12] = {[10] = 0xff, [11] = 0xff};
  const uint8_t *p = to;
  int family = ((const struct sockaddr *)to)->sa_family;
  if (family == AF_INET && len >= 8)
    return p[4] == 127;
  if (family == AF_INET6 && len >= 24)
    return !memcmp(p + 8, kLo, 16) ||
           (!memcmp(p + 8, kMapped, 12) && p[20] == 127);
  return false;
}

/**
 * Notes how a connect() of xnu tcp socket `fd` went, `rc` and errno
 * being what it returned, and says what linux would have where that
 * differs, see the top of this file. `to` is where it went.
 */
int __xnu_tcp_connected(int fd, int rc, const void *to, uint32_t len) {
  struct Fd *f = Slot(fd);
  int e0 = errno;
  if (!f || (rc != -1 && !f->xnuconnecting) || !IsTcp(fd)) {
    errno = e0;
    return rc;
  }
  errno = e0;
  // a socket whose connect failed: EINVAL up to macOS 26.6, EISCONN since
  if (rc == -1 && errno == EISCONN && __tcp_state_xnu(fd) == TCPI_CLOSE)
    errno = EINVAL;
  bool was = f->xnuconnecting;
  f->xnuconnecting =
      rc == -1 && (errno == EINPROGRESS || (was && errno == EALREADY));
  if (!was && f->xnuconnecting && ToLoopback(to, len)) {
    // linux is done with a loopback handshake when connect() returns,
    // xnu a moment later; a listener closed meanwhile drops the SYN
    // without a reset and the client learns of it a second later
    struct pollfd p = {fd, POLLOUT};
    sys_poll(&p, 1, 10);
    errno = EINPROGRESS;
  }
  if (rc != -1 || !was || (errno != EISCONN && errno != EINVAL))
    goto Again;
  // what became of the nonblocking connect
  if (errno == EISCONN)
    return 0;
  errno = ECONNABORTED;
  return -1;
Again:
  if (rc != -1 || errno != EINVAL)
    return rc;
  int e = errno;
  if (__tcp_state_xnu(fd) != TCPI_CLOSE) {
    errno = e;
    return rc;
  }
  // a socket that connected and failed, which may try again. a port a
  // bind() named stays, if it's still to be had
  union sockaddr_storage_bsd ss;
  uint32_t sslen = sizeof(ss);
  bool bound = false;
  if (__sys_getsockname(fd, &ss, &sslen) != -1) {
    Lock();
    for (int i = 0; i < ARRAYLEN(g_bound); ++i)
      if (g_bound[i].fd == fd + 1 && g_bound[i].port == ss.sin.sin_port)
        bound = true;
    Unlock();
  } else {
    ss.sa.sa_family = __af2host(((const struct sockaddr *)to)->sa_family);
  }
  if (Renew(fd, ss.sa.sa_family) == -1) {
    errno = e;
    return rc;
  }
  __xnu_sock_setup(fd);
  if (bound) {
    int e2 = errno;
    __sys_bind(fd, &ss, sslen);
    errno = e2;
  }
  rc = sys_connect(fd, to, len);
  if ((f = Slot(fd)))
    f->xnuconnecting = rc == -1 && errno == EINPROGRESS;
  return rc;
}
