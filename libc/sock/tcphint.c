#include "libc/calls/internal.h"
#include "libc/calls/state.internal.h"
#include "libc/dce.h"
#include "libc/intrin/fds.h"
#include "libc/macros.h"
#include "libc/sock/internal.h"
#include "libc/sock/tcpinfo.internal.h"
#include "libc/sock/struct/cmsghdr.h"
#include "libc/sock/struct/msghdr.h"
#include "libc/sock/struct/sockaddr.internal.h"
#include "libc/sysv/consts/msg.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/so.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/consts/sol.h"
#include "libc/sysv/consts/tcp.h"
#include "libc/sysv/errfuns.h"

// TCP_QUICKACK and TCP_DEFER_ACCEPT off linux, where no host has them,
// and TCP_CORK on windows, which has no TCP_NOPUSH either: setsockopt()
// takes them on a tcp socket and getsockopt() answers with what was set,
// kept in the descriptor table. quickack starts on, as on linux

bool __tcphint(int level, int optname) {
  return !IsLinux() && level == SOL_TCP &&
         (optname == TCP_QUICKACK || optname == TCP_DEFER_ACCEPT ||
          (IsWindows() && (optname == TCP_CORK || optname == TCP_LINGER2 ||
                           optname == TCP_WINDOW_CLAMP)) ||
          (IsXnu() && (optname == TCP_SYNCNT || optname == TCP_WINDOW_CLAMP ||
                       optname == TCP_CONGESTION || optname == TCP_INQ ||
                       optname == TCP_LINGER2 || optname == TCP_MAXSEG)));
}

// linux's SOCK_MIN_RCVBUF, the floor SO_RCVBUF reads back after a zero
#define SOCK_MIN_RCVBUF_LINUX 2304

// the congestion controls linux ships by default; the name is kept
// and nothing else changes, xnu having one algorithm
static const char *const kTcpCc[] = {"cubic", "reno"};

static int SetCongestion(struct Fd *f, const void *optval, uint32_t optlen) {
  char name[16];
  if (optlen > 15)
    optlen = 15;
  memcpy(name, optval, optlen);
  name[optlen] = 0;
  for (int i = 0; i < 2; ++i) {
    if (!strcmp(name, kTcpCc[i])) {
      f->tcpcc = i;
      return 0;
    }
  }
  return enoent();
}

int __tcphint_check(int fd) {
  if (IsWindows()) {
    if (!__isfdopen(fd))
      return ebadf();
    if (!__isfdkind(fd, kFdSocket))
      return enotsock();
    struct Fd *f = __get_pib()->fds.p + fd;
    if (f->family == AF_UNIX)
      return eopnotsupp();
    if (f->type != SOCK_STREAM ||
        (f->family != AF_INET && f->family != AF_INET6))
      return enoprotoopt();
    return 0;
  }
  int type;
  uint32_t len = sizeof(type);
  if (sys_getsockopt(fd, __sol2host(SOL_SOCKET),
                     __sockopt2host(SOL_SOCKET, SO_TYPE), &type, &len) == -1)
    return -1;
  union sockaddr_storage_bsd ss;
  len = sizeof(ss);
  if (__sys_getsockname(fd, &ss, &len) == -1)
    return -1;
  if (ss.sa.sa_family == __af2host(AF_UNIX))
    return eopnotsupp();
  if (type != SOCK_STREAM || (ss.sa.sa_family != __af2host(AF_INET) &&
                              ss.sa.sa_family != __af2host(AF_INET6)))
    return enoprotoopt();
  return 0;
}

int __tcphint_set(int fd, int optname, const void *optval, uint32_t optlen) {
  bool text = optname == TCP_CONGESTION;
  if (!optval || (text ? !optlen : optlen < sizeof(int)))
    return einval();
  if (__tcphint_check(fd) == -1)
    return -1;
  int v = text ? 0 : *(const int *)optval;
  // what linux refuses before touching the socket
  if (optname == TCP_SYNCNT && (v < 1 || v > 127))
    return einval();
  if (IsXnu() && optname == TCP_WINDOW_CLAMP && !v &&
      __tcp_state_xnu(fd) != TCPI_CLOSE)
    return einval();
  if (IsWindows() && optname == TCP_WINDOW_CLAMP && !v &&
      __get_pib()->fds.p[fd].connecting == kSockConnected)
    return einval();
  if (optname == TCP_MAXSEG) {
    // linux takes TCP_MIN_MSS to MAX_TCP_WINDOW; xnu takes a segment
    // size on a connected socket only, so one set earlier is kept here
    if (v < 88 || v > 32767)
      return einval();
    int hopt = __sockopt2host(SOL_TCP, TCP_MAXSEG);
    sys_setsockopt(fd, __sol2host(SOL_TCP), hopt, &v, sizeof(v));
  }
  __fds_lock();
  if (__ensurefds_unlocked(fd) == -1) {
    __fds_unlock();
    return -1;
  }
  int rc = 0;
  struct Fd *f = __get_pib()->fds.p + fd;
  if (optname == TCP_QUICKACK) {
    f->noquickack = !v;
  } else if (optname == TCP_CORK) {
    f->cork = !!v;
  } else if (optname == TCP_SYNCNT) {
    f->syncnt = v;
  } else if (optname == TCP_MAXSEG) {
    f->maxseg = v;
  } else if (optname == TCP_WINDOW_CLAMP) {
    // below half the smallest receive buffer linux rounds up to it;
    // zero means no clamp, which linux only takes on a closed socket
    f->windowclamp = v && v < SOCK_MIN_RCVBUF_LINUX / 2
                         ? SOCK_MIN_RCVBUF_LINUX / 2
                         : MAX(v, 0);
  } else if (optname == TCP_CONGESTION) {
    rc = SetCongestion(f, optval, optlen);
  } else if (optname == TCP_INQ) {
    f->tcpinq = !!v;
  } else if (optname == TCP_LINGER2) {
    f->linger2 = v < 0 ? -1 : MIN(v, 120);
    f->linger2set = true;
  } else {
    f->deferaccept = MAX(v, 0);
  }
  __fds_unlock();
  return rc;
}

int __tcphint_get(int fd, int optname, void *optval, uint32_t *optlen) {
  if (!optval || !optlen)
    return efault();
  if (__tcphint_check(fd) == -1)
    return -1;
  struct Fd *f = fd < __get_pib()->fds.n ? __get_pib()->fds.p + fd : 0;
  if (optname == TCP_CONGESTION) {
    // linux copies up to the 16 bytes of the name slot, nul padding
    // and all, and answers with how many it copied
    char name[16] = {0};
    strcpy(name, kTcpCc[f && f->tcpcc == 1]);
    uint32_t n = MIN(*optlen, sizeof(name));
    memcpy(optval, name, n);
    *optlen = n;
    return 0;
  }
  int v = optname == TCP_QUICKACK;
  if (optname == TCP_SYNCNT)
    v = 6;
  if (optname == TCP_MAXSEG) {
    // the kernel's figure once connected; xnu's 512 before that is
    // linux's 536
    uint32_t len = sizeof(v);
    if (sys_getsockopt(fd, __sol2host(SOL_TCP),
                       __sockopt2host(SOL_TCP, TCP_MAXSEG), &v, &len) == -1)
      v = 536;
    if (v == 512)
      v = f && f->maxseg ? f->maxseg : 536;
    uint32_t n = MIN(*optlen, sizeof(v));
    memcpy(optval, &v, n);
    *optlen = n;
    return 0;
  }
  if (f) {
    switch (optname) {
      case TCP_QUICKACK:
        v = !f->noquickack;
        break;
      case TCP_CORK:
        v = f->cork;
        break;
      case TCP_SYNCNT:
        v = f->syncnt ? f->syncnt : 6;
        break;
      case TCP_WINDOW_CLAMP:
        v = f->windowclamp;
        break;
      case TCP_INQ:
        v = f->tcpinq;
        break;
      case TCP_LINGER2:
        // zero is the default, tcp_fin_timeout's 60 seconds
        v = f->linger2set && f->linger2 ? f->linger2 : 60;
        break;
      default:
        v = f->deferaccept;
        break;
    }
  }
  uint32_t n = MIN(*optlen, sizeof(v));
  memcpy(optval, &v, n);
  *optlen = n;
  return 0;
}

// TCP_INQ is on: recvmsg() on xnu adds the bytes still queued
bool __tcpinq_p(int fd) {
  return IsXnu() && fd >= 0 && fd < __get_pib()->fds.n &&
         __get_pib()->fds.p[fd].tcpinq;
}

#define SO_NREAD_XNU     0x1020

// the TCP_CM_INQ control message linux adds under TCP_INQ: the bytes
// still queued after this read, from xnu's SO_NREAD. it goes after
// whatever the message already carries; one that doesn't fit is a
// control truncation
void __inq_append(int fd, struct msghdr *msg, size_t cap) {
  int inq = 0;
  uint32_t len = sizeof(inq);
  if (!msg->msg_control)
    return;
  if (sys_getsockopt(fd, 0xffff, SO_NREAD_XNU, &inq, &len) == -1)
    return;
  size_t used = CMSG_ALIGN(msg->msg_controllen);
  size_t need = CMSG_SPACE(sizeof(int));
  if (used + need > cap) {
    msg->msg_flags |= MSG_CTRUNC;
    return;
  }
  struct cmsghdr h = {.cmsg_len = CMSG_LEN(sizeof(int)),
                      .cmsg_level = SOL_TCP,
                      .cmsg_type = TCP_INQ};
  char *p = (char *)msg->msg_control + used;
  memcpy(p, &h, sizeof(h));
  memcpy(p + sizeof(h), &inq, sizeof(inq));
  msg->msg_controllen = used + need;
}

// a new socket off linux and windows, whose number may have been some
// other socket's with hints or SO_PASSCRED set
void __tcphint_reset(int fd) {
  if (!IsLinux() && !IsWindows() && fd >= 0 && fd < __get_pib()->fds.n) {
    __get_pib()->fds.p[fd].noquickack = 0;
    __get_pib()->fds.p[fd].deferaccept = 0;
    __get_pib()->fds.p[fd].windowclamp = 0;
    __get_pib()->fds.p[fd].linger2 = 0;
    __get_pib()->fds.p[fd].linger2set = 0;
    __get_pib()->fds.p[fd].syncnt = 0;
    __get_pib()->fds.p[fd].tcpinq = 0;
    __get_pib()->fds.p[fd].tcpcc = 0;
    __get_pib()->fds.p[fd].maxseg = 0;
    __get_pib()->fds.p[fd].usertimeout = 0;
    __get_pib()->fds.p[fd].passcred = 0;
    __get_pib()->fds.p[fd].sockbuf = 0;
    __get_pib()->fds.p[fd].nocheck = 0;
    __get_pib()->fds.p[fd].recvopts = 0;
    __get_pib()->fds.p[fd].sotimestamp = 0;
    __get_pib()->fds.p[fd].stamp = 0;
    __get_pib()->fds.p[fd].pmtudisc = 0;
    __get_pib()->fds.p[fd].ttl4 = 0;
    __get_pib()->fds.p[fd].tos4 = 0;
    __get_pib()->fds.p[fd].shut = 0;
    __get_pib()->fds.p[fd].credpid = 0;
    __get_pib()->fds.p[fd].ncredseg = 0;
    __get_pib()->fds.p[fd].xnupeer = 0;
    __get_pib()->fds.p[fd].xnureset = 0;
    __get_pib()->fds.p[fd].xnusndbuf = 0;
    __get_pib()->fds.p[fd].xnusnddeficit = false;
    __get_pib()->fds.p[fd].xnupeeked = false;
    __get_pib()->fds.p[fd].xnuudp = false;
    __get_pib()->fds.p[fd].xnuicmp = 0;
    __get_pib()->fds.p[fd].xnudisc = 0;
    __get_pib()->fds.p[fd].xnuladdrset = 0;
    __get_pib()->fds.p[fd].xnumloop = 0;
    __get_pib()->fds.p[fd].soerror = 0;
    __get_pib()->fds.p[fd].portlocked = false;
    __get_pib()->fds.p[fd].reuseport = false;
    __get_pib()->fds.p[fd].sndbuf = 0;
    __get_pib()->fds.p[fd].rcvbuf = 0;
  }
}

// linux doubles SO_SNDBUF and SO_RCVBUF when they're set and reports
// the doubled figure; the other hosts keep the figure as given. the
// descriptor remembers which of the two was set so getsockopt()
// answers like linux for those.
void __sockbuf_set(int fd, int optname) {
  __fds_lock();
  if (__ensurefds_unlocked(fd) != -1)
    __get_pib()->fds.p[fd].sockbuf |= optname == SO_SNDBUF ? 1 : 2;
  __fds_unlock();
}

bool __sockbuf_set_p(int fd, int optname) {
  return fd >= 0 && fd < __get_pib()->fds.n &&
         (__get_pib()->fds.p[fd].sockbuf & (optname == SO_SNDBUF ? 1 : 2));
}
