#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/struct/timespec.h"
#include "libc/calls/struct/timeval.h"
#include "libc/cosmotime.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/fds.h"
#include "libc/limits.h"
#include "libc/macros.h"
#include "libc/str/str.h"
#include "libc/sock/struct/ucred.h"
#include "libc/mem/mem.h"
#include "libc/mem/alloca.h"
#include "libc/sock/internal.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/msghdr.h"
#include "libc/sock/struct/msghdr.internal.h"
#include "libc/sysv/consts/ipproto.h"
#include "libc/sock/struct/pollfd.h"
#include "libc/sock/struct/pollfd.internal.h"
#include "libc/sock/struct/sockaddr.internal.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/msg.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/poll.h"
#include "libc/sysv/consts/sig.h"
#include "libc/sysv/consts/so.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/consts/sol.h"
#include "libc/sysv/errfuns.h"
#include "libc/thread/thread.h"

// AF_UNIX datagram sockets on xnu, made to behave like linux's
//
// - socketpair(SOCK_SEQPACKET) is a datagram pair, since xnu has no
//   SOCK_SEQPACKET for AF_UNIX. its ends are marked in the descriptor
//   table with their inode, which tells a live mark from one left on a
//   number the kernel has since handed to something else
// - buffers start at linux's 212992 bytes, where xnu's 2048 byte send
//   buffer caps a datagram at 2kb
// - a full peer is EAGAIN, or waited out, where xnu says ENOBUFS
// - a gone peer: SOCK_SEQPACKET reads end of file and writes EPIPE,
//   SOCK_DGRAM reads nothing more and writes ECONNREFUSED once, then
//   ENOTCONN, where xnu says ECONNRESET to whichever call comes first
//   and EDESTADDRREQ after
// - MSG_WAITALL is ignored and MSG_TRUNC returns the datagram's length
// - the marks live in this process's table, which an end another
//   process gets through SCM_RIGHTS doesn't carry: SO_NOSIGPIPE,
//   which nothing else here sets, is kept on every seqpacket socket of
//   ours as the sign recvmsg() reads to mark what it was handed
//
// xnu wakes nobody when a datagram peer goes away, so a blocking read on
// a seqpacket end, and a poll() that has one, wait in slices of up to
// 50ms that look for that
//
// SO_PASSCRED: xnu can't tell a receiver who sent a datagram. a named
// datagram socket of ours with SO_PASSCRED on puts an attribute on the
// file it's bound to; a sender of ours that finds it there puts a head
// with its pid in front of each datagram, and the receiver takes it off
// again. host programs never set the attribute and never see the head.
// a connected socket's sender is the one LOCAL_PEERPID names
//
// a SOCK_SEQPACKET socket made by socket(), which xnu hasn't got, is a
// stream socket on which every message is a frame: a 4 byte length in
// front of the data. a receive takes one frame and drops what doesn't
// fit, saying MSG_TRUNC, as linux does. a frame only goes out whole: a
// nonblocking send that doesn't fit the room the peer has left is
// EAGAIN, since the kernel would otherwise send part of it. passed
// descriptors ride on the frame's first bytes, so the header is
// received with the caller's control buffer and the data after it. the
// ends are marked in the descriptor table like the pairs, and a socket
// accept() takes from a marked listener is marked too

#define LINUX_BUFSIZE 212992
#define SEQ_HDR       4
#define SEQ_MAX       (LINUX_BUFSIZE - SEQ_HDR)
#define XNU_FIONSPACE 0x40046676
#define XNU_SO_NREAD  0x1020
#define XNU_SO_NWRITE 0x1024
#define XNU_FIONREAD  0x4004667f
#define XNU_SO_NOSIGPIPE 0x1022
#define SLICE_MS      50

#define XNU_LOCAL_PEERPID   2
#define XNU_XATTR_NOFOLLOW  1
#define CRED_XATTR          "cosmo.passcred"

struct CredHead {
  char magic[16];
  int32_t pid;
  uint32_t reserved[3];
};

static const char kCredMagic[16] = "cosmo-unix-cred";

ssize_t sys_getxattr(const char *, const char *, void *, size_t, uint32_t,
                     int);
int sys_setxattr(const char *, const char *, const void *, size_t, long, int);
int sys_removexattr(const char *, const char *, int);

#define KIND_OTHER     0
#define KIND_DGRAM     1
#define KIND_SEQPACKET 2
#define SEND_PIECE     65536

static int GetSockInt(int fd, int opt) {
  int v = 0;
  uint32_t n = sizeof(v);
  if (sys_getsockopt(fd, __sol2host(SOL_SOCKET), opt, &v, &n) == -1)
    return -1;
  return v;
}

static int64_t Inode(int fd) {
  struct stat st;
  int e = errno;
  if (fstat(fd, &st) == -1) {
    errno = e;
    return -1;
  }
  return st.st_ino;
}

// whether fd carries a seqpacket mark, without asking the kernel
static bool Marked(int fd) {
  return fd >= 0 && fd < __get_pib()->fds.n &&
         __get_pib()->fds.p[fd].xnupkt;
}

static int Kind(int fd) {
  int e = errno;
  if (Marked(fd)) {
    if (Inode(fd) == __get_pib()->fds.p[fd].xnuino)
      return KIND_SEQPACKET;
    __get_pib()->fds.p[fd].xnupkt = false;
  }
  int kind = KIND_OTHER;
  if (GetSockInt(fd, __sockopt2host(SOL_SOCKET, SO_TYPE)) == SOCK_DGRAM) {
    union sockaddr_storage_bsd ss;
    uint32_t len = sizeof(ss);
    if (__sys_getsockname(fd, &ss, &len) != -1 &&
        ss.sa.sa_family == __af2host(AF_UNIX))
      kind = KIND_DGRAM;
  }
  errno = e;
  return kind;
}

/**
 * Sets up a new AF_UNIX datagram socket on xnu.
 */
void __xnu_unix_setup(int fd, bool seqpacket, bool pair) {
  if (fd >= 0 && fd < __get_pib()->fds.n)
    __get_pib()->fds.p[fd].shut = 0;
  int v = LINUX_BUFSIZE;
  int e = errno;
  sys_setsockopt(fd, __sol2host(SOL_SOCKET),
                 __sockopt2host(SOL_SOCKET, SO_SNDBUF), &v, sizeof(v));
  sys_setsockopt(fd, __sol2host(SOL_SOCKET),
                 __sockopt2host(SOL_SOCKET, SO_RCVBUF), &v, sizeof(v));
  if (seqpacket) {
    v = 1;
    sys_setsockopt(fd, __sol2host(SOL_SOCKET), XNU_SO_NOSIGPIPE, &v,
                   sizeof(v));
  }
  int64_t ino = Inode(fd);
  errno = e;
  __fds_lock();
  if (__ensurefds_unlocked(fd) != -1) {
    __get_pib()->fds.p[fd].xnupkt = seqpacket && ino != -1;
    __get_pib()->fds.p[fd].xnudgram = !pair && ino != -1;
    __get_pib()->fds.p[fd].xnugone = false;
    __get_pib()->fds.p[fd].xnuino = ino;
  }
  __fds_unlock();
}

/**
 * Returns whether fd is a socketpair(SOCK_SEQPACKET) end on xnu.
 */
bool __xnu_seqpacket(int fd) {
  return Marked(fd) && Kind(fd) == KIND_SEQPACKET;
}

// whether fd carries a framed seqpacket mark, without asking the kernel
static bool SeqMarked(int fd) {
  return fd >= 0 && fd < __get_pib()->fds.n && __get_pib()->fds.p[fd].xnuseq;
}

// a framed seqpacket socket whose mark is still its own
static bool Seq(int fd) {
  if (!SeqMarked(fd))
    return false;
  if (Inode(fd) == __get_pib()->fds.p[fd].xnuino)
    return true;
  __get_pib()->fds.p[fd].xnuseq = false;
  return false;
}

/**
 * Marks a stream socket on xnu as a SOCK_SEQPACKET one, framed as
 * described at the top of this file.
 */
void __xnu_unix_seq_setup(int fd) {
  int v = LINUX_BUFSIZE;
  int e = errno;
  sys_setsockopt(fd, __sol2host(SOL_SOCKET),
                 __sockopt2host(SOL_SOCKET, SO_SNDBUF), &v, sizeof(v));
  sys_setsockopt(fd, __sol2host(SOL_SOCKET),
                 __sockopt2host(SOL_SOCKET, SO_RCVBUF), &v, sizeof(v));
  v = 1;
  sys_setsockopt(fd, __sol2host(SOL_SOCKET), XNU_SO_NOSIGPIPE, &v, sizeof(v));
  int64_t ino = Inode(fd);
  errno = e;
  __fds_lock();
  if (__ensurefds_unlocked(fd) != -1) {
    __get_pib()->fds.p[fd].xnuseq = ino != -1;
    __get_pib()->fds.p[fd].xnupkt = false;
    __get_pib()->fds.p[fd].xnudgram = false;
    __get_pib()->fds.p[fd].xnuino = ino;
  }
  __fds_unlock();
}

/**
 * Gives a new AF_UNIX stream socket on xnu linux's buffers.
 *
 * xnu's are 8 KiB each way; a socket of another kind is left alone,
 * so accept() can call this for whatever it got.
 */
void __xnu_unix_stream_setup(int fd) {
  if (fd >= 0 && fd < __get_pib()->fds.n)
    __get_pib()->fds.p[fd].shut = 0;
  int e = errno;
  union sockaddr_storage_bsd ss;
  uint32_t len = sizeof(ss);
  if (GetSockInt(fd, __sockopt2host(SOL_SOCKET, SO_TYPE)) == SOCK_STREAM &&
      __sys_getsockname(fd, &ss, &len) != -1 &&
      ss.sa.sa_family == __af2host(AF_UNIX)) {
    int v = LINUX_BUFSIZE;
    sys_setsockopt(fd, __sol2host(SOL_SOCKET),
                   __sockopt2host(SOL_SOCKET, SO_SNDBUF), &v, sizeof(v));
    sys_setsockopt(fd, __sol2host(SOL_SOCKET),
                   __sockopt2host(SOL_SOCKET, SO_RCVBUF), &v, sizeof(v));
  }
  errno = e;
}

static struct Fd *FdOf(int fd) {
  if (fd < 0 || fd >= __get_pib()->fds.n)
    return 0;
  return __get_pib()->fds.p + fd;
}

// the bytes queued at fd, -1 when it can't be asked
static int Queued(int fd) {
  int n = 0;
  int e = errno;
  if (sys_ioctl(fd, XNU_FIONREAD, &n) == -1)
    n = -1;
  errno = e;
  return n;
}

// SO_SNDBUF as a program sees it: twice what was set, or the default
static int LinuxSndbuf(int fd) {
  struct Fd *f = FdOf(fd);
  return f && f->xnusndbuf ? 2 * f->xnusndbuf : LINUX_BUFSIZE;
}

// SO_SNDTIMEO or SO_RCVTIMEO in milliseconds, 0 when there's none
static int64_t TimeoutMs(int fd, int opt) {
  struct timeval tv = {0};
  uint32_t n = sizeof(tv);
  int e = errno;
  if (sys_getsockopt(fd, __sol2host(SOL_SOCKET), __sockopt2host(SOL_SOCKET, opt),
                     &tv, &n) == -1) {
    errno = e;
    return 0;
  }
  return tv.tv_sec * 1000 + (tv.tv_usec + 999) / 1000;
}

static bool UnixFamily(int fd) {
  union sockaddr_storage_bsd ss;
  uint32_t len = sizeof(ss);
  int e = errno;
  bool r = __sys_getsockname(fd, &ss, &len) != -1 &&
           ss.sa.sa_family == __af2host(AF_UNIX);
  errno = e;
  return r;
}

/**
 * Returns whether fd is a socket(SOCK_SEQPACKET) end on xnu.
 */
bool __xnu_unix_seq(int fd) {
  return Seq(fd);
}

/**
 * Marks a descriptor recvmsg() was just handed on xnu, when the socket
 * carries the sign of a seqpacket one of ours: a datagram socket is a
 * socketpair() end, a stream one is framed. Whatever mark the number
 * had before is cleared either way.
 */
void __xnu_unix_adopt(int fd) {
  int e = errno;
  int type = GetSockInt(fd, __sockopt2host(SOL_SOCKET, SO_TYPE));
  if (type == -1)
    __pidfd_adopt_xnu(fd);
  bool seq = (type == SOCK_DGRAM || type == SOCK_STREAM) &&
             GetSockInt(fd, XNU_SO_NOSIGPIPE) > 0;
  union sockaddr_storage_bsd ss;
  uint32_t len = sizeof(ss);
  if (seq)
    seq = __sys_getsockname(fd, &ss, &len) != -1 &&
          ss.sa.sa_family == __af2host(AF_UNIX);
  int64_t ino = seq ? Inode(fd) : -1;
  errno = e;
  __fds_lock();
  if (__ensurefds_unlocked(fd) != -1) {
    struct Fd *f = __get_pib()->fds.p + fd;
    f->xnupkt = ino != -1 && type == SOCK_DGRAM;
    f->xnuseq = ino != -1 && type == SOCK_STREAM;
    f->xnudgram = false;
    f->xnugone = false;
    if (ino != -1)
      f->xnuino = ino;
  }
  __fds_unlock();
}

static bool NonBlocking(int, int);

// the iovecs a receive or send moves: the host msghdr's, or the call's
static const struct iovec *SeqIov(struct XnuIo *io, int *n) {
  if (io->msg) {
    struct msghdr *m = io->msg;
    *n = (int)(uint32_t)m->msg_iovlen;
    return m->msg_iov;
  }
  *n = io->iovlen;
  return io->iov;
}

// the receive flags the kernel gets, with the ones handled here left out
static int SeqHostFlags(int flags) {
  return __msg2host(flags & ~(MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT | MSG_WAITALL));
}

// MSG_TRUNC added to the host flags a receive packed above its control
// length, see recvmsg.c
static uint64_t SeqPack(uint64_t packed, bool trunc) {
  uint32_t hostflags = packed >> 32;
  if (trunc)
    hostflags |= __msg2host(MSG_TRUNC);
  return (uint32_t)packed | ((uint64_t)hostflags << 32);
}

// the rest of a frame a nonblocking send couldn't fit, which goes out
// ahead of the next send on the socket. the room the peer has left
// can't be asked for, so the kernel sends what fits and the rest is
// kept here; the caller is told the whole message went, as it would
// be if the kernel had it. a list inherited through fork() belongs to
// the parent, which keeps sending it
struct SeqTail {
  struct SeqTail *next;
  int fd;
  int pid;
  int64_t ino;
  char *p;
  size_t n;
  size_t off;
};

static struct SeqTail *g_seqtails;
static pthread_mutex_t g_seqtaillock = PTHREAD_MUTEX_INITIALIZER;

// under g_seqtaillock: the tail of fd, dropping what's stale
static struct SeqTail **SeqTailOf(int fd) {
  int pid = getpid();
  struct SeqTail **pp = &g_seqtails, *t;
  while ((t = *pp)) {
    if (t->pid != pid || (t->fd == fd && t->ino != Inode(fd))) {
      *pp = t->next;
      free(t->p);
      free(t);
      continue;
    }
    if (t->fd == fd)
      return pp;
    pp = &t->next;
  }
  return 0;
}

// sends what's kept for fd: 0 when nothing is left, -1 w/ errno
static int SeqFlush(int fd, bool nonblock) {
  int hdontwait = __msg2host(MSG_DONTWAIT);
  int rc = 0;
  pthread_mutex_lock(&g_seqtaillock);
  struct SeqTail **pp = SeqTailOf(fd), *t = pp ? *pp : 0;
  while (t && t->off < t->n) {
    ssize_t r = sys_sendto(fd, t->p + t->off, t->n - t->off,
                           nonblock ? hdontwait : 0, 0, 0);
    if (r == -1) {
      rc = -1;
      break;
    }
    t->off += r;
  }
  if (pp && !rc) {
    *pp = t->next;
    free(t->p);
    free(t);
  }
  pthread_mutex_unlock(&g_seqtaillock);
  return rc;
}

// keeps what sendmsg() left of a frame: bytes from `sent` on
static void SeqKeep(int fd, const struct iovec *iov, int n, size_t sent) {
  struct SeqTail *t = calloc(1, sizeof(*t));
  size_t total = 0;
  for (int i = 0; i < n; ++i)
    total += iov[i].iov_len;
  if (!t || !(t->p = malloc(total - sent))) {
    free(t);
    return;
  }
  size_t at = 0;
  for (int i = 0; i < n; ++i) {
    const char *p = iov[i].iov_base;
    size_t l = iov[i].iov_len;
    if (sent >= l) {
      sent -= l;
      continue;
    }
    memcpy(t->p + at, p + sent, l - sent);
    at += l - sent;
    sent = 0;
  }
  t->n = at;
  t->fd = fd;
  t->pid = getpid();
  t->ino = Inode(fd);
  pthread_mutex_lock(&g_seqtaillock);
  t->next = g_seqtails;
  g_seqtails = t;
  pthread_mutex_unlock(&g_seqtaillock);
}

/**
 * Sends what's kept for a seqpacket socket on xnu before it closes,
 * without waiting.
 */
void __xnu_unix_seq_closing(int fd) {
  int e = errno;
  SeqFlush(fd, true);
  pthread_mutex_lock(&g_seqtaillock);
  struct SeqTail **pp = SeqTailOf(fd), *t;
  if (pp) {
    t = *pp;
    *pp = t->next;
    free(t->p);
    free(t);
  }
  pthread_mutex_unlock(&g_seqtaillock);
  errno = e;
}

// one message out as a frame, see the top of this file
static ssize_t SeqSend(int fd, int flags, struct XnuIo *io) {
  int n;
  const struct iovec *iov = SeqIov(io, &n);
  size_t len = 0;
  for (int i = 0; i < n; ++i)
    len += iov[i].iov_len;
  if (len > SEQ_MAX)
    return emsgsize();
  int hflags = __msg2host(flags);
  if (hflags == -1)
    return einval();
  bool nonblock = NonBlocking(fd, flags);
  if (SeqFlush(fd, nonblock) == -1)
    return -1;
  uint32_t hdr = len;
  struct iovec *iov2 = alloca((n + 1) * sizeof(*iov2));
  iov2[0].iov_base = &hdr;
  iov2[0].iov_len = SEQ_HDR;
  memcpy(iov2 + 1, iov, n * sizeof(*iov));
  struct msghdr m = {.msg_iov = iov2, .msg_iovlen = n + 1};
  if (io->msg) {
    struct msghdr *um = io->msg;
    m.msg_control = um->msg_control;
    m.msg_controllen = (uint32_t)um->msg_controllen;
  }
  ssize_t rc = sys_sendmsg(fd, &m, hflags);
  if (rc == -1)
    return -1;
  if ((size_t)rc < SEQ_HDR + len)
    SeqKeep(fd, iov2, n + 1, rc);
  return len;
}

// one frame in, see the top of this file
static ssize_t SeqRecv(int fd, int flags, struct XnuIo *io) {
  int n;
  const struct iovec *iov = SeqIov(io, &n);
  size_t room = 0;
  for (int i = 0; i < n; ++i)
    room += iov[i].iov_len;
  bool nonblock = NonBlocking(fd, flags);
  int hpeek = __msg2host(MSG_PEEK);
  int hwaitall = __msg2host(MSG_WAITALL);
  int hdontwait = __msg2host(MSG_DONTWAIT);
  int hflags = SeqHostFlags(flags);
  if (hflags == -1)
    return einval();
  struct msghdr *um = io->msg;
  if (io->addrsize)
    *io->addrsize = 0;
  // linux names the sender, which is the peer
  if (um) {
    uint32_t len = um->msg_namelen;
    int e = errno;
    um->msg_namelen = 0;
    if (um->msg_name && __sys_getpeername(fd, um->msg_name, &len) != -1)
      um->msg_namelen = len;
    errno = e;
  }
  // the whole frame has to be there before any of it is taken
  uint32_t len;
  for (int ms = 1;; ms = MIN(ms * 2, SLICE_MS)) {
    int avail = GetSockInt(fd, XNU_SO_NREAD);
    ssize_t r;
    if (avail < SEQ_HDR) {
      if (avail <= 0) {
        // the peek waits for data or end of file
        r = sys_recvfrom(fd, &len, 1, hpeek | (nonblock ? hdontwait : 0), 0,
                         0);
        if (r <= 0)
          return r;
        continue;
      }
    } else {
      r = sys_recvfrom(fd, &len, SEQ_HDR, hpeek | hwaitall, 0, 0);
      if (r <= 0)
        return r;
      if (len > SEQ_MAX)
        return eproto();  // not framed by us
      if (r == SEQ_HDR && avail >= (int)(SEQ_HDR + len))
        break;
    }
    if (nonblock)
      return eagain();
    if (poll(0, 0, ms) == -1)
      return -1;
  }
  size_t take = MIN((size_t)len, room);
  bool trunc = len > room;
  if (flags & MSG_PEEK) {
    char *tmp;
    if (!(tmp = malloc(SEQ_HDR + take)))
      return enomem();
    struct iovec piov = {tmp, SEQ_HDR + take};
    struct msghdr m = {.msg_iov = &piov, .msg_iovlen = 1};
    if (um) {
      m.msg_control = um->msg_control;
      m.msg_controllen = (uint32_t)um->msg_controllen;
    }
    ssize_t r = sys_recvmsg(fd, &m, hflags | hpeek | hwaitall);
    if (r == -1) {
      free(tmp);
      return -1;
    }
    size_t got = r > SEQ_HDR ? r - SEQ_HDR : 0, at = 0;
    for (int i = 0; i < n && at < got; ++i) {
      size_t c = MIN(iov[i].iov_len, got - at);
      memcpy(iov[i].iov_base, tmp + SEQ_HDR + at, c);
      at += c;
    }
    free(tmp);
    if (um)
      um->msg_controllen = SeqPack(m.msg_controllen, trunc);
    return trunc && (flags & MSG_TRUNC) ? len : (ssize_t)got;
  }
  // the header, with the descriptors that came on it
  uint32_t hdr;
  struct iovec hiov = {&hdr, SEQ_HDR};
  struct msghdr hm = {.msg_iov = &hiov, .msg_iovlen = 1};
  if (um) {
    hm.msg_control = um->msg_control;
    hm.msg_controllen = (uint32_t)um->msg_controllen;
  }
  ssize_t r = sys_recvmsg(fd, &hm, hflags | hwaitall);
  if (r < SEQ_HDR)
    return r < 0 ? r : 0;
  // then the data, what fits of it
  struct iovec *riov = alloca(n * sizeof(*riov));
  size_t done = 0;
  while (done < take) {
    int k = 0;
    size_t skip = done, left = take - done;
    for (int i = 0; i < n && left; ++i) {
      size_t l = iov[i].iov_len;
      if (skip >= l) {
        skip -= l;
        continue;
      }
      riov[k].iov_base = (char *)iov[i].iov_base + skip;
      riov[k].iov_len = MIN(l - skip, left);
      left -= riov[k].iov_len;
      skip = 0;
      ++k;
    }
    struct msghdr dm = {.msg_iov = riov, .msg_iovlen = k};
    r = sys_recvmsg(fd, &dm, hflags | hwaitall);
    if (r <= 0)
      return done ? (ssize_t)done : r;
    done += r;
  }
  // and the rest of the frame is dropped
  char drop[4096];
  for (size_t left = len - take; left;) {
    r = sys_recvfrom(fd, drop, MIN(left, sizeof(drop)), hwaitall, 0, 0);
    if (r <= 0)
      break;
    left -= r;
  }
  if (um)
    um->msg_controllen = SeqPack(hm.msg_controllen, trunc);
  io->consumed = SEQ_HDR + len;
  return trunc && (flags & MSG_TRUNC) ? len : (ssize_t)take;
}

// a datagram socket made by socket(), whose mark is still its own
static bool NamedDgram(int fd) {
  if (fd < 0 || fd >= __get_pib()->fds.n || !__get_pib()->fds.p[fd].xnudgram)
    return false;
  if (Inode(fd) == __get_pib()->fds.p[fd].xnuino)
    return true;
  __get_pib()->fds.p[fd].xnudgram = false;
  return false;
}

// the path in a host AF_UNIX address, false for an unnamed one
static bool SunPath(const void *addr, uint32_t len, char path[105]) {
  const char *p = (const char *)addr + 2;
  if (len <= 2 || !*p)
    return false;
  size_t n = MIN(len - 2, 104);
  memcpy(path, p, n);
  path[n] = 0;
  return true;
}

static bool BoundPath(int fd, bool peer, char path[105]) {
  union sockaddr_storage_bsd ss;
  uint32_t len = sizeof(ss);
  int e = errno;
  bool ok = (peer ? __sys_getpeername(fd, &ss, &len)
                  : __sys_getsockname(fd, &ss, &len)) != -1 &&
            SunPath(&ss, len, path);
  errno = e;
  return ok;
}

/**
 * Says on the file a named datagram socket is bound to whether it wants
 * SO_PASSCRED heads, see above.
 */
void __xnu_unix_passcred(int fd, bool on) {
  char path[105];
  if (!NamedDgram(fd) || !BoundPath(fd, false, path))
    return;
  int e = errno;
  if (on)
    sys_setxattr(path, CRED_XATTR, "1", 1, 0, XNU_XATTR_NOFOLLOW);
  else
    sys_removexattr(path, CRED_XATTR, XNU_XATTR_NOFOLLOW);
  errno = e;
}

// whether the receiver of what `io` sends asked for our pid
static bool CredWanted(int fd, struct XnuIo *io) {
  char path[105];
  struct msghdr *m = io->msg;
  bool named;
  if (io->addrsize && *io->addrsize)
    named = SunPath(io->addr, *io->addrsize, path);
  else if (m && m->msg_name && m->msg_namelen)
    named = SunPath(m->msg_name, m->msg_namelen, path);
  else
    named = BoundPath(fd, true, path);
  if (!named)
    return false;
  int e = errno;
  bool want = sys_getxattr(path, CRED_XATTR, 0, 0, 0, XNU_XATTR_NOFOLLOW) >= 0;
  errno = e;
  if (want)
    return true;
  // the attribute doesn't take on every file system's socket nodes: a
  // receiver of this process is asked directly, by the path it's bound to
  for (int i = 0; i < __get_pib()->fds.n; ++i) {
    struct Fd *f = __get_pib()->fds.p + i;
    char have[105];
    if (i == fd || !f->xnudgram || !f->passcred)
      continue;
    if (BoundPath(i, false, have) && !strcmp(have, path))
      return true;
  }
  return false;
}

// `io` as a host msghdr with `extra` in front of its iovecs, which go
// in `iov`; its iovecs and address stay the caller's
static void CredMsg(struct XnuIo *io, struct iovec *extra, struct iovec *iov,
                    struct msghdr *m) {
  const struct iovec *src;
  int n;
  if (io->msg) {
    *m = *(struct msghdr *)io->msg;
    src = m->msg_iov;
    n = (uint32_t)m->msg_iovlen;
  } else {
    bzero(m, sizeof(*m));
    m->msg_name = io->addr;
    m->msg_namelen = io->addrsize ? *io->addrsize : 0;
    src = io->iov;
    n = io->iovlen;
  }
  iov[0] = *extra;
  memcpy(iov + 1, src, n * sizeof(*iov));
  m->msg_iov = iov;
  m->msg_iovlen = n + 1;
}

static ssize_t XnuCredRecvmsg(struct XnuIo *a, int flags) {
  int hflags = __msg2host(flags);
  if (hflags == -1)
    return einval();
  if (__xnu_icmp(a->fd))
    return __xnu_icmp_recvmsg(a->fd, a->msg, hflags);
  return sys_recvmsg(a->fd, a->msg, hflags);
}

static ssize_t XnuCredSendmsg(struct XnuIo *a, int flags) {
  int hflags = __msg2host(flags);
  if (hflags == -1)
    return einval();
  return sys_sendmsg(a->fd, a->msg, hflags);
}

/**
 * The sender of what the last receive on fd returned, for SO_PASSCRED:
 * the pid a head or the queue's segments had, else the process
 * LOCAL_PEERPID names. 0 for nobody's, which linux reports as pid 0
 * and the overflow ids.
 */
int __xnu_unix_cred(int fd) {
  int pid = 0;
  if (fd >= 0 && fd < __get_pib()->fds.n &&
      (pid = __get_pib()->fds.p[fd].credfrom)) {
    __get_pib()->fds.p[fd].credfrom = 0;
    // -1 is nobody's, -2 the peer's, see unixpeer-xnu.c
    if (pid == -1)
      return 0;
    if (pid > 0)
      return pid;
  }
  uint32_t len = sizeof(pid);
  int e = errno;
  if (sys_getsockopt(fd, 0, XNU_LOCAL_PEERPID, &pid, &len) == -1)
    pid = 0;
  errno = e;
  return pid;
}

/**
 * SO_PEERCRED where LOCAL_PEERPID has no answer: nothing more to know.
 */
int __xnu_unix_peer_pid(int fd, struct ucred *c) {
  return 0;
}

// remembers that a datagram socket's peer is gone, which a later send
// reports as ECONNREFUSED
static void SetGone(int fd) {
  int64_t ino = Inode(fd);
  __fds_lock();
  if (ino != -1 && __ensurefds_unlocked(fd) != -1) {
    __get_pib()->fds.p[fd].xnugone = true;
    __get_pib()->fds.p[fd].xnuino = ino;
  }
  __fds_unlock();
}

// takes back what SetGone() left, if it's for this socket
static bool TakeGone(int fd) {
  if (fd < 0 || fd >= __get_pib()->fds.n || !__get_pib()->fds.p[fd].xnugone)
    return false;
  __get_pib()->fds.p[fd].xnugone = false;
  return Inode(fd) == __get_pib()->fds.p[fd].xnuino;
}

// a seqpacket end whose peer is gone, with nothing left to read. a
// message without bytes, which may carry descriptors, counts for
// nothing in SO_NREAD, so a peek says whether one is there
static bool SeqpacketEof(int fd) {
  union sockaddr_storage_bsd ss;
  uint32_t len = sizeof(ss);
  int e = errno;
  char c;
  bool eof = __sys_getpeername(fd, &ss, &len) == -1 && errno == ENOTCONN &&
             !GetSockInt(fd, XNU_SO_NREAD) &&
             sys_recvfrom(fd, &c, 1, __msg2host(MSG_PEEK | MSG_DONTWAIT), 0,
                          0) == -1;
  errno = e;
  return eof;
}

// end of file for a receive that never reached the kernel: the
// caller's name and control lengths are set to none
static ssize_t SeqpacketEnd(struct XnuIo *io) {
  if (io->msg) {
    struct msghdr *um = io->msg;
    um->msg_namelen = 0;
    um->msg_controllen = 0;
  } else if (io->addrsize) {
    *io->addrsize = 0;
  }
  return 0;
}

static bool NonBlocking(int fd, int flags) {
  if (flags & MSG_DONTWAIT)
    return true;
  int e = errno;
  int fl = fcntl(fd, F_GETFL);
  errno = e;
  return fl != -1 && (fl & O_NONBLOCK);
}

// the bytes a receive or send asks for
static size_t IoBytes(const struct XnuIo *io) {
  const struct iovec *iov;
  int n;
  if (io->msg) {
    const struct msghdr *m = io->msg;
    iov = m->msg_iov;
    n = (uint32_t)m->msg_iovlen;
  } else {
    iov = io->iov;
    n = io->iovlen;
  }
  size_t total = 0;
  for (int i = 0; i < n; ++i)
    total += iov[i].iov_len;
  return total;
}

static ssize_t XnuRecvmsg(struct XnuIo *, int);
static ssize_t RecvCore(int, int, ssize_t op(struct XnuIo *, int),
                        struct XnuIo *);

// MSG_WAITALL on a stream socket with a receive timeout: xnu gives up
// with EAGAIN when the timeout runs out part way, where linux returns
// the part. the flag comes off and the receive is repeated until the
// buffer's full, the stream ends, or the time's up
static ssize_t WaitAllRecv(int fd, int flags, ssize_t op(struct XnuIo *, int),
                           struct XnuIo *io, int64_t tmo) {
  const struct iovec *iov;
  int n;
  struct msghdr m;
  struct XnuIo io2 = *io;
  if (io->msg) {
    m = *(struct msghdr *)io->msg;
    iov = m.msg_iov;
    n = (uint32_t)m.msg_iovlen;
  } else {
    iov = io->iov;
    n = io->iovlen;
  }
  struct iovec *v = alloca(sizeof(*v) * MAX(n, 1));
  memcpy(v, iov, n * sizeof(*v));
  size_t total = IoBytes(io), got = 0;
  int first = 0;
  struct timespec deadline =
      timespec_add(timespec_mono(), timespec_frommillis(tmo));
  flags &= ~MSG_WAITALL;
  for (;;) {
    if (io->msg) {
      m.msg_iov = v + first;
      m.msg_iovlen = n - first;
      io2.msg = &m;
    } else {
      io2.iov = v + first;
      io2.iovlen = n - first;
    }
    ssize_t r = op(&io2, flags);
    if (r == -1) {
      if (got)
        break;
      return -1;
    }
    if (!r)
      break;
    got += r;
    while (r && first < n) {
      size_t k = MIN((size_t)r, v[first].iov_len);
      v[first].iov_base = (char *)v[first].iov_base + k;
      v[first].iov_len -= k;
      r -= k;
      if (!v[first].iov_len)
        ++first;
    }
    if (got >= total || timespec_cmp(timespec_mono(), deadline) >= 0)
      break;
  }
  if (io->msg) {
    struct msghdr *um = io->msg;
    um->msg_namelen = m.msg_namelen;
    um->msg_controllen = m.msg_controllen;
  }
  return got;
}

// a zero-length receive, which xnu refuses with EMSGSIZE. linux looks
// at the head of the queue without taking any of it: a packet socket's
// message is consumed unless MSG_PEEK, and comes back as 0 with
// MSG_TRUNC in msg_flags, or as its length under MSG_TRUNC; a stream
// gives 0 once something's queued, or at the end of file, and waits
// like any receive. the byte goes into a scratch buffer here, which a
// stream only peeks at
static ssize_t ZeroLengthRecv(int fd, int flags, struct XnuIo *io) {
  char scratch;
  struct iovec iov1 = {&scratch, 1};
  struct msghdr m = {0};
  int nread = 0;
  bool want = flags & MSG_TRUNC;
  bool stream = GetSockInt(fd, __sockopt2host(SOL_SOCKET, SO_TYPE)) ==
                SOCK_STREAM;
  if (io->msg) {
    m = *(struct msghdr *)io->msg;
    m.msg_controllen = (uint32_t)m.msg_controllen;
  } else {
    m.msg_name = io->addr;
    m.msg_namelen = io->addr && io->addrsize ? *io->addrsize : 0;
  }
  // a socketpair(SOCK_SEQPACKET) end shut for reading, by itself or by
  // the peer's SHUT_WR, reads end of file once its queue is empty
  if (!stream && Marked(fd) && Kind(fd) == KIND_SEQPACKET &&
      ((fd < __get_pib()->fds.n && (__get_pib()->fds.p[fd].shut & 1)) ||
       __xnu_unix_peer_wrshut(fd)) &&
      GetSockInt(fd, XNU_SO_NREAD) <= 0) {
    if (io->msg) {
      ((struct msghdr *)io->msg)->msg_controllen = 0;
      ((struct msghdr *)io->msg)->msg_namelen = 0;
    } else if (io->addrsize) {
      *io->addrsize = 0;
    }
    return 0;
  }
  m.msg_iov = &iov1;
  m.msg_iovlen = 1;
  flags &= ~(MSG_TRUNC | MSG_WAITALL);
  if (stream && io->msg && m.msg_control && m.msg_controllen) {
    // the rights on the first message come off and its bytes stay, as
    // linux has it; linux waits for a byte first, or says EAGAIN, so a
    // peek of one goes ahead of it
    ssize_t pk = RecvCore(fd, flags | MSG_PEEK, XnuRecvmsg,
                          &(struct XnuIo){.fd = fd, .msg = &m});
    if (pk <= 0) {
      if (io->msg) {
        ((struct msghdr *)io->msg)->msg_controllen = 0;
        ((struct msghdr *)io->msg)->msg_namelen = m.msg_namelen;
      }
      return pk;
    }
    iov1.iov_len = 0;
  } else if (stream) {
    m.msg_control = 0;
    m.msg_controllen = 0;
    flags |= MSG_PEEK;
  } else if (want) {
    // the message has to be there to be measured
    if (!NonBlocking(fd, flags)) {
      // a handler with SA_RESTART starts the receive over, as the
      // kernel would, where poll() alone would say EINTR
      struct pollfd p = {fd, POLLIN};
      unsigned ran = __sig_norestart_xnu;
      while (poll(&p, 1, -1) == -1)
        if (errno != EINTR || __sig_norestart_xnu != ran)
          return -1;
    }
    nread = GetSockInt(fd, XNU_SO_NREAD);
  }
  bool tracked =
      fd >= 0 && fd < __get_pib()->fds.n && UnixFamily(fd) && !NamedDgram(fd);
  if (tracked)
    __xnu_cred_limit(fd);  // the queue's segments brought up to date
  ssize_t r =
      RecvCore(fd, flags, XnuRecvmsg, &(struct XnuIo){.fd = fd, .msg = &m});
  if (r == -1)
    return -1;
  if (tracked) {
    // whose the message was, and what of it came off the queue: the
    // rights of a stream's, the whole datagram of a datagram socket's
    size_t raw = (uint32_t)m.msg_controllen;
    if (!stream)
      raw += (size_t)MAX(nread, r) + 16;
    __xnu_cred_consumed(fd, raw, (flags & MSG_PEEK) || (stream && !raw));
  }
  if (io->msg) {
    struct msghdr *um = io->msg;
    um->msg_namelen = m.msg_namelen;
    um->msg_controllen = m.msg_controllen;
    if (!stream && (r > 0 || nread > 0))
      um->msg_controllen |= (uint64_t)__msg2host(MSG_TRUNC) << 32;
  } else if (io->addrsize) {
    *io->addrsize = m.msg_namelen;
  }
  if (stream || !want)
    return 0;
  return MAX(nread, r);
}

/**
 * Decides whether a POLLHUP xnu reported on an AF_UNIX socket is one
 * linux would report. xnu says it whenever the socket can't receive any
 * more, which its own SHUT_RD and the peer's SHUT_WR bring about as
 * well; linux says it when both directions are down: shut down on this
 * side, the peer gone, or each side having shut its sending. The bits
 * shutdown() recorded and the peer's presence (getpeername() says
 * ENOTCONN once it's gone) tell which.
 */
int __xnu_unix_hup(int fd, int events, int revents) {
  if (!UnixFamily(fd))
    return __xnu_tcp_hup(fd, events, revents);
  int shut = fd >= 0 && fd < __get_pib()->fds.n ? __get_pib()->fds.p[fd].shut : 0;
  if (shut == 3)
    return revents;
  int e = errno;
  union sockaddr_storage_bsd ss;
  uint32_t len = sizeof(ss);
  // xnu says EINVAL for a stream whose peer closed, ENOTCONN for a
  // datagram pair's
  bool gone = __sys_getpeername(fd, &ss, &len) == -1 &&
              (errno == ENOTCONN || errno == EINVAL);
  int kind = Kind(fd);
  bool rdshut = shut & 1, wrshut = shut & 2;
  if (kind == KIND_OTHER && !gone && !rdshut) {
    // the peer's SHUT_WR shows as end of file
    char c;
    rdshut = !sys_recvfrom(fd, &c, 1, __msg2host(MSG_PEEK | MSG_DONTWAIT), 0, 0);
  }
  errno = e;
  if (kind != KIND_DGRAM && gone)
    return revents;
  if (kind == KIND_OTHER && rdshut && wrshut)
    return revents;
  // not hung up by linux's lights: the read side's state stands on its
  // own, and a sending side this end shut is still "writable"
  revents &= ~(POLLHUP | POLLRDHUP);
  if (rdshut)
    revents |= POLLRDHUP & events;
  if (wrshut)
    revents |= POLLOUT & events;
  return revents;
}

/**
 * Sets up a new AF_INET or AF_INET6 datagram socket on xnu: its send
 * buffer is linux's 212992 bytes, where xnu's is 9216.
 */
void __xnu_inet_dgram_setup(int fd, int family, int protocol) {
  int v = LINUX_BUFSIZE;
  int e = errno;
  sys_setsockopt(fd, __sol2host(SOL_SOCKET), __sockopt2host(SOL_SOCKET, SO_SNDBUF),
                 &v, sizeof(v));
  __fds_lock();
  if (__ensurefds_unlocked(fd) != -1) {
    __get_pib()->fds.p[fd].xnudgram6 = family == AF_INET6;
    __get_pib()->fds.p[fd].xnuudp = true;
    __get_pib()->fds.p[fd].xnuicmp =
        family == AF_INET && protocol == IPPROTO_ICMP     ? 4
        : family == AF_INET6 && protocol == IPPROTO_ICMPV6 ? 6
                                                           : 0;
  }
  __fds_unlock();
  errno = e;
}

/**
 * Fills in the peer's name for a receive on a unix stream socket on
 * xnu, which gives none, where linux gives the bound name of the peer.
 */
void __xnu_unix_stream_sender(int fd, void *name, uint32_t *namelen,
                              uint32_t cap) {
  int e = errno;
  if (GetSockInt(fd, __sockopt2host(SOL_SOCKET, SO_TYPE)) == SOCK_STREAM &&
      UnixFamily(fd)) {
    uint32_t n = cap;
    if (getpeername(fd, name, &n) != -1 && n > sizeof(uint16_t))
      *namelen = n;
  }
  errno = e;
}

/**
 * Says what kind of socket `fd` is on xnu, or -1 if it isn't one.
 */
int __xnu_sock_type(int fd) {
  int e = errno;
  int t = GetSockInt(fd, __sockopt2host(SOL_SOCKET, SO_TYPE));
  errno = e;
  return t;
}

/**
 * Returns true if `fd` is an AF_UNIX socket on xnu.
 */
bool __xnu_unix_family(int fd) {
  return UnixFamily(fd);
}

/**
 * Says whether `fd` is an AF_UNIX stream socket on xnu: 0 if not, 1
 * for one without a peer, 2 for a connected one. linux won't let
 * sendto() name a destination on either (EOPNOTSUPP, EISCONN).
 */
int __xnu_unix_stream_state(int fd) {
  int e = errno;
  int r = 0;
  if (GetSockInt(fd, __sockopt2host(SOL_SOCKET, SO_TYPE)) == SOCK_STREAM &&
      !(SeqMarked(fd) && Seq(fd)) && UnixFamily(fd)) {
    union sockaddr_storage_bsd ss;
    uint32_t len = sizeof(ss);
    r = __sys_getpeername(fd, &ss, &len) != -1 ? 2 : 1;
  }
  errno = e;
  return r;
}

/**
 * Reads a socket's unsent byte count on xnu, for TIOCOUTQ.
 */
int __xnu_sock_outq(int fd, int *out) {
  int e = errno;
  int v = GetSockInt(fd, XNU_SO_NWRITE);
  if (v == -1) {
    errno = e;
    return -1;
  }
  *out = v;
  return 0;
}

// whether a host msghdr's control is one empty SCM_RIGHTS, the boundary
// a sender of ours puts after a rights message, see unixpeer-xnu.c
static bool MarkOnly(const struct msghdr *m) {
  uint32_t len = (uint32_t)m->msg_controllen, clen;
  int32_t level, type;
  if (len != 12 || !m->msg_control)
    return false;
  memcpy(&clen, m->msg_control, 4);
  memcpy(&level, (char *)m->msg_control + 4, 4);
  memcpy(&type, (char *)m->msg_control + 8, 4);
  return clen == 12 && level == 0xffff && type == 1;
}

// the receive, see __xnu_unix_recv()
static ssize_t RecvCore(int fd, int flags, ssize_t op(struct XnuIo *, int),
                        struct XnuIo *ctx) {
  int kind = -1;
  int nread = -1;
  if (SeqMarked(fd) && Seq(fd))
    return SeqRecv(fd, flags, ctx);
  if (Marked(fd) && (kind = Kind(fd)) == KIND_SEQPACKET) {
    if (SeqpacketEof(fd))
      return SeqpacketEnd(ctx);
    if (!NonBlocking(fd, flags)) {
      int64_t tmo = TimeoutMs(fd, SO_RCVTIMEO), waited = 0;
      for (int ms = 1;; ms = MIN(ms * 2, SLICE_MS)) {
        if (tmo && waited >= tmo)
          return eagain();
        struct pollfd p = {fd, POLLIN};
        int r = poll(&p, 1, ms);
        if (r == -1)
          return -1;
        if (SeqpacketEof(fd))
          return SeqpacketEnd(ctx);
        if (r)
          break;
        waited += ms;
      }
    }
  }
  // MSG_WAITALL on a receive that can't wait: linux returns what's
  // there, xnu says EAGAIN
  if ((flags & MSG_WAITALL) && NonBlocking(fd, flags))
    flags &= ~MSG_WAITALL;
  if (flags & (MSG_WAITALL | MSG_TRUNC)) {
    if (kind == -1)
      kind = Kind(fd);
    if (kind != KIND_OTHER ||
        GetSockInt(fd, __sockopt2host(SOL_SOCKET, SO_TYPE)) == SOCK_DGRAM) {
      flags &= ~MSG_WAITALL;
      if (flags & MSG_TRUNC) {
        flags &= ~MSG_TRUNC;
        // the datagram has to be there to be measured
        if (!NonBlocking(fd, flags)) {
          struct pollfd p = {fd, POLLIN};
          if (poll(&p, 1, -1) == -1)
            return -1;
        }
        nread = GetSockInt(fd, XNU_SO_NREAD);
      }
    }
  }
  if ((flags & MSG_TRUNC) && kind == KIND_OTHER &&
      GetSockInt(fd, __sockopt2host(SOL_SOCKET, SO_TYPE)) == SOCK_STREAM &&
      !UnixFamily(fd)) {
    // MSG_TRUNC on a tcp socket discards on linux: the bytes go into a
    // scratch buffer here and the count comes back, with MSG_PEEK they
    // stay queued. xnu would copy them out
    size_t want = MIN(IoBytes(ctx), 65536);
    char *scratch = alloca(want ? want : 1);
    struct iovec iov1 = {scratch, want};
    struct msghdr m = {0};
    if (ctx->msg) {
      m = *(struct msghdr *)ctx->msg;
      m.msg_controllen = (uint32_t)m.msg_controllen;
    }
    m.msg_iov = &iov1;
    m.msg_iovlen = 1;
    ssize_t r = XnuRecvmsg(&(struct XnuIo){.fd = fd, .msg = &m},
                           flags & ~MSG_TRUNC);
    if (r != -1 && ctx->msg) {
      ((struct msghdr *)ctx->msg)->msg_namelen = m.msg_namelen;
      ((struct msghdr *)ctx->msg)->msg_controllen = m.msg_controllen;
    }
    return r;
  }
  if ((flags & MSG_WAITALL) && !(flags & (MSG_DONTWAIT | MSG_PEEK))) {
    if (kind == -1)
      kind = Kind(fd);
    int64_t tmo;
    if (kind == KIND_OTHER && !NonBlocking(fd, 0) &&
        (tmo = TimeoutMs(fd, SO_RCVTIMEO)) > 0)
      return WaitAllRecv(fd, flags, op, ctx, tmo);
  }
  for (int tries = 0;; ++tries) {
    ssize_t rc = op(ctx, flags);
    if (rc != -1)
      return nread > rc ? nread : rc;
    if (errno != ECONNRESET)
      return -1;
    if (kind == -1)
      kind = Kind(fd);
    if (kind == KIND_SEQPACKET)
      return SeqpacketEnd(ctx);
    if (kind != KIND_DGRAM || tries)
      return -1;
    SetGone(fd);
    // the error was the peer going away, which linux doesn't report on a
    // datagram socket; reading again finds what linux would
  }
}

/**
 * SO_SNDBUF was set to v, the host's figure, on an AF_UNIX socket.
 *
 * linux bounds what a sender has in flight by its own SO_SNDBUF: twice
 * what was set. xnu bounds a datagram sender by the peer's receive
 * buffer, which the peer's gets set to when it's a socket of this
 * process. a stream sender's space on xnu is its send buffer's high
 * water mark, which sends take from and the peer's reads give back,
 * where linux's is the buffer less what's in flight: so the mark is
 * set to that, and when what's in flight is already more, to the
 * least it can be, with a deficit that a send waits out, see
 * DeficitWait().
 */
void __xnu_unix_sndbuf(int fd, int v) {
  struct Fd *f;
  int type = GetSockInt(fd, __sockopt2host(SOL_SOCKET, SO_TYPE));
  if (v < 1 || !(f = FdOf(fd)))
    return;
  int e = errno;
  f->xnusndbuf = v;
  f->xnusnddeficit = false;
  int peer;
  if (type == SOCK_DGRAM) {
    if ((peer = __xnu_unix_dgram_peer(fd)) != -1) {
      int cap = 2 * v;
      sys_setsockopt(peer, __sol2host(SOL_SOCKET),
                     __sockopt2host(SOL_SOCKET, SO_RCVBUF), &cap, sizeof(cap));
    }
  } else if (type == SOCK_STREAM && (peer = __xnu_unix_peer(fd)) != -1) {
    int inflight = MAX(Queued(peer), 0);
    int h = 2 * v - inflight;
    if (h < 1) {
      h = 1;
      f->xnusnddeficit = true;
    }
    int low = MIN(2048, h);
    sys_setsockopt(fd, __sol2host(SOL_SOCKET),
                   __sockopt2host(SOL_SOCKET, SO_SNDBUF), &h, sizeof(h));
    sys_setsockopt(fd, __sol2host(SOL_SOCKET),
                   __sockopt2host(SOL_SOCKET, SO_SNDLOWAT), &low, sizeof(low));
  }
  errno = e;
}

// waits for the peer to read down to SO_SNDBUF, see __xnu_unix_sndbuf()
static int DeficitWait(int fd, struct Fd *f, int flags) {
  int ms = 1;
  int64_t tmo = -1, waited = 0;
  for (;;) {
    int peer = __xnu_unix_peer(fd);
    int q = peer == -1 ? 0 : MAX(Queued(peer), 0);
    if (q < 2 * f->xnusndbuf) {
      int h = 2 * f->xnusndbuf - q, low = MIN(2048, h);
      int e = errno;
      sys_setsockopt(fd, __sol2host(SOL_SOCKET),
                     __sockopt2host(SOL_SOCKET, SO_SNDBUF), &h, sizeof(h));
      sys_setsockopt(fd, __sol2host(SOL_SOCKET),
                     __sockopt2host(SOL_SOCKET, SO_SNDLOWAT), &low, sizeof(low));
      errno = e;
      f->xnusnddeficit = false;
      return 0;
    }
    if (NonBlocking(fd, flags))
      return eagain();
    if (tmo == -1)
      tmo = TimeoutMs(fd, SO_SNDTIMEO);
    if (tmo && waited >= tmo)
      return eagain();
    if (poll(0, 0, ms) == -1)
      return -1;
    waited += ms;
    ms = MIN(ms * 2, 10);
  }
}

// a connected stream socket, unix or tcp, in blocking mode
static bool BlockingStream(int fd, int flags) {
  if (NonBlocking(fd, flags))
    return false;
  int e = errno;
  union sockaddr_storage_bsd ss;
  uint32_t len = sizeof(ss);
  bool r = GetSockInt(fd, __sockopt2host(SOL_SOCKET, SO_TYPE)) == SOCK_STREAM &&
           __sys_getpeername(fd, &ss, &len) != -1;
  errno = e;
  return r;
}

static ssize_t SendOne(int, int, ssize_t op(struct XnuIo *, int),
                       struct XnuIo *);

// the send, see __xnu_unix_send()
static ssize_t SendCore(int fd, int flags, ssize_t op(struct XnuIo *, int),
                        struct XnuIo *ctx) {
  if (SeqMarked(fd) && Seq(fd))
    return SeqSend(fd, flags, ctx);
  // a blocking stream send bigger than a piece goes in pieces, so what
  // went before the peer closed is returned, as linux returns it; xnu
  // drops the count for a unix stream and for a reset tcp connection
  if (BlockingStream(fd, flags)) {
    const struct iovec *iov = ctx->msg ? ((struct msghdr *)ctx->msg)->msg_iov
                                       : ctx->iov;
    int n = ctx->msg ? (int)(uint32_t)((struct msghdr *)ctx->msg)->msg_iovlen
                     : ctx->iovlen;
    size_t total = 0;
    for (int i = 0; i < n; ++i)
      total += iov[i].iov_len;
    if (total > SEND_PIECE) {
      struct XnuIo piece = *ctx;
      struct msghdr pm;
      struct iovec one;
      if (ctx->msg) {
        pm = *(struct msghdr *)ctx->msg;
        piece.msg = &pm;
      }
      ssize_t done = 0;
      size_t off = 0;
      for (int i = 0; i < n;) {
        if (off == iov[i].iov_len) {
          ++i;
          off = 0;
          continue;
        }
        one.iov_base = (char *)iov[i].iov_base + off;
        one.iov_len = MIN(iov[i].iov_len - off, SEND_PIECE);
        if (ctx->msg) {
          pm.msg_iov = &one;
          pm.msg_iovlen = 1;
          if (done) {
            pm.msg_control = 0;
            pm.msg_controllen = 0;
          }
        } else {
          piece.iov = &one;
          piece.iovlen = 1;
        }
        ssize_t rc = SendOne(fd, flags, op, &piece);
        if (rc == -1)
          return done ? done : -1;
        done += rc;
        off += rc;
      }
      return done;
    }
  }
  return SendOne(fd, flags, op, ctx);
}

// one send to the kernel, with linux's shape of its errors and waits
static ssize_t SendOne(int fd, int flags, ssize_t op(struct XnuIo *, int),
                       struct XnuIo *ctx) {
  int kind = -1;
  int ms = 1;
  int64_t tmo = -1, waited = 0;
  struct Fd *f;
  if ((f = FdOf(fd)) && f->xnusnddeficit && DeficitWait(fd, f, flags) == -1)
    return -1;
  // MSG_DONTWAIT on a socket in blocking mode: xnu honours it only while
  // the send fits, and waits for one that doesn't, where linux sends
  // what fits and says EAGAIN for none. so a stream send is
  // cut to what can't wait: a unix stream doesn't tell its room, so
  // poll() is asked whether the low-water mark's worth is free and that
  // much goes; a tcp socket's queue is SO_NWRITE
  struct XnuIo clamped;
  struct msghdr mclamped;
  if ((flags & MSG_DONTWAIT) && !NonBlocking(fd, 0) &&
      GetSockInt(fd, __sockopt2host(SOL_SOCKET, SO_TYPE)) == SOCK_STREAM) {
    size_t limit;
    int peer, queued;
    if (UnixFamily(fd) && (peer = __xnu_unix_peer(fd)) != -1 &&
        (queued = Queued(peer)) >= 0) {
      // the room is the buffer less what the peer has unread; under
      // the low-water mark the kernel would wait
      int room = LinuxSndbuf(fd) - queued;
      int low = GetSockInt(fd, __sockopt2host(SOL_SOCKET, SO_SNDLOWAT));
      if (room < MAX(low, 1))
        return eagain();
      limit = room;
    } else if (UnixFamily(fd)) {
      struct pollfd p = {fd, POLLOUT};
      if (poll(&p, 1, 0) <= 0 || !(p.revents & POLLOUT))
        return eagain();
      limit = 2048;
    } else {
      int sndbuf = GetSockInt(fd, __sockopt2host(SOL_SOCKET, SO_SNDBUF));
      int queued = GetSockInt(fd, XNU_SO_NWRITE);
      if (queued < 0)
        queued = 0;
      if (sndbuf > 0 && queued >= sndbuf)
        return eagain();
      limit = sndbuf > 0 ? sndbuf - queued : SIZE_MAX;
    }
    const struct iovec *iov;
    int n;
    if (ctx->msg) {
      mclamped = *(struct msghdr *)ctx->msg;
      iov = mclamped.msg_iov;
      n = (int)(uint32_t)mclamped.msg_iovlen;
    } else {
      iov = ctx->iov;
      n = ctx->iovlen;
    }
    size_t total = 0;
    for (int i = 0; i < n; ++i)
      total += iov[i].iov_len;
    if (total > limit) {
      struct iovec *v = alloca(sizeof(*v) * MAX(n, 1));
      size_t left = limit;
      int m = 0;
      for (int i = 0; i < n && left; ++i) {
        v[m].iov_base = iov[i].iov_base;
        v[m].iov_len = MIN(iov[i].iov_len, left);
        left -= v[m].iov_len;
        ++m;
      }
      clamped = *ctx;
      if (ctx->msg) {
        mclamped.msg_iov = v;
        mclamped.msg_iovlen = m;
        clamped.msg = &mclamped;
      } else {
        clamped.iov = v;
        clamped.iovlen = m;
      }
      ctx = &clamped;
    }
  }
  for (;;) {
    ssize_t rc = op(ctx, flags);
    if (rc != -1)
      return rc;
    if (errno == EPIPE)
      __xnu_tcp_send_error(fd);
    int e = errno;
    if (e == ENOTCONN &&
        GetSockInt(fd, __sockopt2host(SOL_SOCKET, SO_TYPE)) == SOCK_STREAM &&
        !UnixFamily(fd)) {
      // linux: a tcp socket that was never connected is a broken pipe
      if (!(flags & MSG_NOSIGNAL))
        raise(SIGPIPE);
      return epipe();
    }
    errno = e;
    if (e != ENOBUFS && e != EDESTADDRREQ && e != ECONNRESET)
      return -1;
    if (kind == -1)
      kind = Kind(fd);
    if (kind == KIND_OTHER) {
      errno = e;
      return -1;
    }
    if (e == EDESTADDRREQ || e == ECONNRESET) {
      if (kind == KIND_SEQPACKET)
        return epipe();
      // the peer leaving queued ECONNRESET, which goes the first time
      int err = 0;
      uint32_t n = sizeof(err);
      if (e == EDESTADDRREQ)
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &n);
      if (TakeGone(fd) || e == ECONNRESET || err == ECONNRESET)
        return econnrefused();
      return enotconn();
    }
    // the peer's queue is full, which xnu reports at once; a send
    // timeout bounds the wait, as linux's does
    if (NonBlocking(fd, flags))
      return eagain();
    if (tmo == -1)
      tmo = TimeoutMs(fd, SO_SNDTIMEO);
    if (tmo && waited >= tmo)
      return eagain();
    if (poll(0, 0, ms) == -1)
      return -1;
    waited += ms;
    ms = MIN(ms * 2, 10);
  }
}

// a receive on a named datagram socket with SO_PASSCRED on, which takes
// off the head a sender of ours put in front, see the top of this file
static ssize_t CredRecv(int fd, int flags, struct XnuIo *io) {
  struct CredHead head;
  int n = io->msg ? (uint32_t)((struct msghdr *)io->msg)->msg_iovlen
                  : io->iovlen;
  struct iovec *iov = alloca((n + 1) * sizeof(*iov));
  struct msghdr m;
  CredMsg(io, &(struct iovec){&head, sizeof(head)}, iov, &m);
  ssize_t rc = RecvCore(fd, flags, XnuCredRecvmsg,
                        &(struct XnuIo){.fd = fd, .msg = &m});
  if (rc == -1)
    return -1;
  size_t cap = 0;
  for (int i = 1; i <= n; ++i)
    cap += iov[i].iov_len;
  size_t got = MIN((size_t)rc, sizeof(head) + cap);
  if (got >= sizeof(head) && !memcmp(head.magic, kCredMagic, sizeof(kCredMagic))) {
    __get_pib()->fds.p[fd].credfrom = head.pid;
    rc -= sizeof(head);
  } else {
    // not from us, or from us before anyone wanted credentials: nobody's.
    // the bytes that went into the head go in front
    __get_pib()->fds.p[fd].credfrom = -1;
    char *tmp;
    if (!(tmp = malloc(got ? got : 1)))
      return enomem();
    size_t k = MIN(got, sizeof(head)), at = k;
    memcpy(tmp, &head, k);
    for (int i = 1; i <= n && at < got; ++i) {
      size_t c = MIN(iov[i].iov_len, got - at);
      memcpy(tmp + at, iov[i].iov_base, c);
      at += c;
    }
    size_t out = MIN(got, cap);
    at = 0;
    for (int i = 1; i <= n && at < out; ++i) {
      size_t c = MIN(iov[i].iov_len, out - at);
      memcpy(iov[i].iov_base, tmp + at, c);
      at += c;
    }
    free(tmp);
    if (got > cap)
      m.msg_controllen |= (uint64_t)__msg2host(MSG_TRUNC) << 32;
    if (!(flags & MSG_TRUNC))
      rc = out;
  }
  if (io->msg) {
    struct msghdr *um = io->msg;
    um->msg_namelen = m.msg_namelen;
    um->msg_controllen = m.msg_controllen;
  } else if (io->addrsize) {
    *io->addrsize = m.msg_namelen;
  }
  return rc;
}

/**
 * Does a read or receive on xnu, the way linux would on an AF_UNIX
 * datagram socket. `flags` are linux's MSG_* bits, which `op` turns
 * into the host's.
 */
// a receive on a socket whose queue's credentials are kept, see
// unixpeer-xnu.c: a datagram socket shut for reading here reads 0 of
// an empty queue, a stream receive with SO_PASSCRED on stops where the
// credentials change, and what was taken comes off the segments
// the caller's iovecs from `skip` bytes in, at most `limit` bytes of
// them, into v; the count
static int IovWindow(const struct iovec *iov, int n, size_t skip,
                     size_t limit, struct iovec *v) {
  int m = 0;
  for (int i = 0; i < n && limit; ++i) {
    size_t l = iov[i].iov_len;
    if (skip >= l) {
      skip -= l;
      continue;
    }
    v[m].iov_base = (char *)iov[i].iov_base + skip;
    v[m].iov_len = MIN(l - skip, limit);
    limit -= v[m].iov_len;
    skip = 0;
    ++m;
  }
  return m;
}

static ssize_t TrackedRecv(int fd, int flags, ssize_t op(struct XnuIo *, int),
                           struct XnuIo *ctx) {
  struct Fd *f =
      fd >= 0 && fd < __get_pib()->fds.n ? __get_pib()->fds.p + fd : 0;
  int inetshut;
  if (f && !UnixFamily(fd) && (inetshut = __xnu_tcp_rdshut(fd))) {
    // SHUT_RD of a tcp or udp socket is ours alone, see tcp-xnu.c. the
    // kernel is asked, since poll() itself reports a SHUT_RD as readable.
    // linux's udp waits for nothing then, but a nonblocking read still
    // says EAGAIN
    struct pollfd p = {fd, POLLIN};
    int e = errno;
    int pr = sys_poll(&p, 1, 0);
    errno = e;
    if (pr <= 0 || !(p.revents & POLLIN)) {
      if (inetshut == 2 &&
          ((flags & MSG_DONTWAIT) || (__sys_fcntl(fd, F_GETFL) & 4)))
        return eagain();
      return 0;
    }
    ssize_t rc = RecvCore(fd, flags | MSG_DONTWAIT, op, ctx);
    if (rc == -1 && errno == EAGAIN) {
      errno = e;
      rc = 0;
    }
    return rc;
  }
  if (!f || !UnixFamily(fd) || NamedDgram(fd))
    return RecvCore(fd, flags, op, ctx);
  bool dgram =
      GetSockInt(fd, __sockopt2host(SOL_SOCKET, SO_TYPE)) == SOCK_DGRAM;
  bool framed = SeqMarked(fd) && Seq(fd);
  // SHUT_RD is this side's doing, see unixpeer-xnu.c: the queue stays,
  // and once it's empty a read says so rather than waiting
  bool rdshut = f->shut & 1;
  // a socketpair(SOCK_SEQPACKET) end whose peer shut its sending reads
  // end of file on linux; xnu would wait
  if (!rdshut && dgram && Marked(fd)) {
    int peer = __xnu_unix_peer(fd);
    if (peer != -1 && (__get_pib()->fds.p[peer].shut & 2))
      rdshut = true;
  }
  size_t limit = dgram || framed ? 0 : __xnu_cred_limit(fd);
  struct XnuIo *orig = ctx, clamped;
  struct msghdr mclamped;
  const struct iovec *iov;
  int n;
  if (ctx->msg) {
    iov = ((struct msghdr *)ctx->msg)->msg_iov;
    n = (int)(uint32_t)((struct msghdr *)ctx->msg)->msg_iovlen;
  } else {
    iov = ctx->iov;
    n = ctx->iovlen;
  }
  size_t room = IoBytes(ctx);
  if (limit && room > limit) {
    struct iovec *v = alloca(sizeof(*v) * MAX(n, 1));
    int m = IovWindow(iov, n, 0, limit, v);
    clamped = *ctx;
    if (ctx->msg) {
      mclamped = *(struct msghdr *)ctx->msg;
      mclamped.msg_iov = v;
      mclamped.msg_iovlen = m;
      clamped.msg = &mclamped;
    } else {
      clamped.iov = v;
      clamped.iovlen = m;
    }
    ctx = &clamped;
    room = limit;
  }
  int nread = dgram ? GetSockInt(fd, XNU_SO_NREAD) : 0;
  uint32_t ctlcap = ctx->msg ? (uint32_t)((struct msghdr *)ctx->msg)->msg_controllen : 0;
  int e = errno;
  if (rdshut) {
    struct pollfd p = {fd, POLLIN};
    int pr = sys_poll(&p, 1, 0);
    errno = e;
    if (pr <= 0 || !(p.revents & POLLIN)) {
      if (ctx->msg) {
        ((struct msghdr *)ctx->msg)->msg_controllen = 0;
        ((struct msghdr *)ctx->msg)->msg_namelen = 0;
      }
      return 0;
    }
  }
  ssize_t rc = RecvCore(fd, rdshut ? flags | MSG_DONTWAIT : flags, op, ctx);
  // the boundary after a rights message, see __xnu_unix_rights_mark():
  // alone at the head of the queue it reads as no bytes with an empty
  // rights control, which isn't the end of file. it comes off and the
  // receive goes again; a peek takes it off first
  for (int tries = 0; rc == 0 && room && !dgram && !framed && ctx->msg &&
                      MarkOnly(ctx->msg) && tries < 8;
       ++tries) {
    if (flags & MSG_PEEK) {
      char tiny;
      struct {
        uint32_t len;
        int32_t level, type;
      } cm;
      struct iovec iov1 = {&tiny, 0};
      struct msghdr mm = {.msg_iov = &iov1,
                          .msg_iovlen = 1,
                          .msg_control = &cm,
                          .msg_controllen = sizeof(cm)};
      if (RecvCore(fd, (flags & ~MSG_PEEK) | MSG_DONTWAIT, XnuRecvmsg,
                   &(struct XnuIo){.fd = fd, .msg = &mm}) == -1)
        break;
    }
    ((struct msghdr *)ctx->msg)->msg_controllen = ctlcap;
    rc = RecvCore(fd, rdshut ? flags | MSG_DONTWAIT : flags, op, ctx);
  }
  if (rc == -1 && rdshut && errno == EAGAIN) {
    errno = e;
    rc = 0;
  }
  // the peer closed with unread data, see unixpeer-xnu.c: the end of
  // file a real read meets is ECONNRESET
  if (rc == 0 && room && !dgram && f->xnureset) {
    f->xnureset = false;
    return econnreset();
  }
  struct msghdr *um = ctx->msg;
  uint32_t ctl = um ? (uint32_t)um->msg_controllen : 0;
  // xnu stops a stream receive short of a message that carries rights,
  // where linux takes that message too and stops after it. so a short
  // receive that got no control is tried once more for the rest,
  // without waiting: what comes is the rights message, or data that
  // had just arrived, which linux would have taken as well
  if (rc > 0 && (size_t)rc < room && !dgram && !framed && !ctl &&
      !(flags & MSG_PEEK)) {
    struct iovec *v = alloca(sizeof(*v) * MAX(n, 1));
    int m = IovWindow(iov, n, rc, room - rc, v);
    struct XnuIo more = *ctx;
    struct msghdr mm;
    if (um) {
      mm = *um;
      mm.msg_iov = v;
      mm.msg_iovlen = m;
      mm.msg_controllen = ctlcap;
      more.msg = &mm;
    } else {
      more.iov = v;
      more.iovlen = m;
    }
    // a read() has no flags, so MSG_DONTWAIT alone would wait there
    int e2 = errno;
    struct pollfd p = {fd, POLLIN};
    ssize_t r = sys_poll(&p, 1, 0) == 1 && (p.revents & POLLIN)
                    ? RecvCore(fd, flags | MSG_DONTWAIT, op, &more)
                    : 0;
    if (r > 0) {
      rc += r;
      if (um) {
        um->msg_controllen = mm.msg_controllen;
        ctl = (uint32_t)mm.msg_controllen;
      }
    }
    errno = e2;
  }
  if (ctx != orig && orig->msg) {
    ((struct msghdr *)orig->msg)->msg_namelen = mclamped.msg_namelen;
    ((struct msghdr *)orig->msg)->msg_controllen = mclamped.msg_controllen;
  }
  if (rc != -1) {
    // what came off the kernel's queue, which counts a datagram's 16
    // byte address record and any control with the data
    size_t raw = ctx->consumed ? ctx->consumed
                 : dgram        ? (size_t)MAX(nread, rc) + 16
                                : (size_t)rc;
    __xnu_cred_consumed(fd, raw + ctl, flags & MSG_PEEK);
  }
  return rc;
}

ssize_t __xnu_unix_recv(int fd, int flags, ssize_t op(struct XnuIo *, int),
                        struct XnuIo *ctx) {
  ssize_t rc;
  // a message a MSG_PEEK took off the queue comes first, see
  // unixpeek-xnu.c
  if (__xnu_peek_pending(fd) && (rc = __xnu_peek_serve(fd, flags, ctx)) != -2)
    return rc;
  if (!IoBytes(ctx) && !(SeqMarked(fd) && Seq(fd)) &&
      GetSockInt(fd, __sockopt2host(SOL_SOCKET, SO_TYPE)) != -1) {
    rc = ZeroLengthRecv(fd, flags, ctx);
  } else {
    if (fd >= 0 && fd < __get_pib()->fds.n)
      __get_pib()->fds.p[fd].credfrom = 0;
    // a named datagram socket of ours may get heads whether or not it
    // asked for credentials, since a sender with SO_PASSCRED on puts one
    // on regardless, as linux attaches them; the head says whose, and
    // its absence that nobody's are on the datagram
    if (NamedDgram(fd))
      rc = CredRecv(fd, flags, ctx);
    else
      rc = TrackedRecv(fd, flags, op, ctx);
  }
  // a peek that met rights, which xnu hands back without descriptors:
  // the message is taken and kept, see unixpeek-xnu.c
  struct msghdr *um = ctx->msg;
  if (rc >= 0 && (flags & MSG_PEEK) && um && um->msg_control &&
      __xnu_peek_rights(um->msg_control, (uint32_t)um->msg_controllen)) {
    int e = errno;
    ssize_t kept = __xnu_peek_take(fd, flags, ctx);
    if (kept != -1)
      return kept;
    errno = e;
    __xnu_peek_strip(um);
  }
  return rc;
}

/**
 * Does a write or send on xnu, the way linux would on an AF_UNIX
 * datagram socket. `flags` are linux's MSG_* bits, which `op` turns
 * into the host's.
 */
// set by sendmsg() around a send whose control carried SCM_CREDENTIALS,
// which linux attaches whether or not either end has SO_PASSCRED on
_Thread_local bool __xnu_send_creds;

ssize_t __xnu_unix_send(int fd, int flags, ssize_t op(struct XnuIo *, int),
                        struct XnuIo *ctx) {
  bool passcred =
      (fd >= 0 && fd < __get_pib()->fds.n && __get_pib()->fds.p[fd].passcred) ||
      __xnu_send_creds;
  if (!NamedDgram(fd)) {
    // a sender with SO_PASSCRED on puts its pid on what it sends to a
    // peer of this process, see unixpeer-xnu.c
    int peer = passcred ? __xnu_cred_sending(fd) : -1;
    bool framed = peer != -1 && SeqMarked(fd) && Seq(fd);
    ssize_t rc = SendCore(fd, flags, op, ctx);
    if (rc > 0 && peer != -1)
      __xnu_cred_sent(fd, peer, framed ? SEQ_HDR + rc : rc);
    return rc;
  }
  if (!CredWanted(fd, ctx) && !passcred)
    return SendCore(fd, flags, op, ctx);
  struct CredHead head = {0};
  memcpy(head.magic, kCredMagic, sizeof(kCredMagic));
  head.pid = getpid();
  int n = ctx->msg ? (uint32_t)((struct msghdr *)ctx->msg)->msg_iovlen
                   : ctx->iovlen;
  struct iovec *iov = alloca((n + 1) * sizeof(*iov));
  struct msghdr m;
  CredMsg(ctx, &(struct iovec){&head, sizeof(head)}, iov, &m);
  ssize_t rc = SendCore(fd, flags, XnuCredSendmsg,
                        &(struct XnuIo){.fd = fd, .msg = &m});
  if (rc != -1)
    rc = rc > (ssize_t)sizeof(head) ? rc - (ssize_t)sizeof(head) : 0;
  return rc;
}

// a connected udp socket on linux sends to whatever address it's given:
// the connected peer is sent to without one, and anyone else by taking
// the connection down for the send and putting it back. -2 when fd is
// no such socket
static ssize_t InetSendtoConnected(int fd, const struct msghdr *msg,
                                   int flags) {
  union sockaddr_storage_bsd peer;
  uint32_t len = sizeof(peer);
  if (GetSockInt(fd, __sockopt2host(SOL_SOCKET, SO_TYPE)) != SOCK_DGRAM ||
      __sys_getpeername(fd, &peer, &len) == -1 ||
      (peer.sa.sa_family != __af2host(AF_INET) &&
       peer.sa.sa_family != __af2host(AF_INET6)))
    return -2;
  union sockaddr_storage_bsd to;
  uint32_t tolen;
  if (sockaddr2bsd(msg->msg_name, msg->msg_namelen, &to, &tolen) == -1)
    return -1;
  struct msghdr m = *msg;
  m.msg_name = 0;
  m.msg_namelen = 0;
  // family, port and address: sin_len and the padding are the kernel's
  bool same = to.sa.sa_family == peer.sa.sa_family;
  if (same && to.sa.sa_family == __af2host(AF_INET)) {
    same = !memcmp(&to.sin.sin_port, &peer.sin.sin_port, 2) &&
           !memcmp(&to.sin.sin_addr, &peer.sin.sin_addr, 4);
  } else if (same) {
    same = !memcmp(&to.sin6.sin6_port, &peer.sin6.sin6_port, 2) &&
           !memcmp(&to.sin6.sin6_addr, &peer.sin6.sin6_addr, 16);
  }
  if (same)
    return sendmsg(fd, &m, flags);
  struct sockaddr_in_bsd unspec = {sizeof(unspec), 0 /* AF_UNSPEC */};
  if (__sys_connect(fd, &unspec, sizeof(unspec)) == -1 &&
      __sys_getpeername(fd, &peer, &len) != -1)
    return -1;
  ssize_t rc = sendmsg(fd, msg, flags);
  int e = errno;
  __sys_connect(fd, &peer, len);
  errno = e;
  return rc;
}

/**
 * Sends to an address on a connected AF_UNIX datagram socket on xnu,
 * which says EISCONN where linux sends there anyway. SOCK_SEQPACKET
 * ignores the address and SOCK_DGRAM sends from an unnamed socket.
 * Returns -2 if fd is neither.
 */
ssize_t __xnu_unix_sendto_connected(int fd, const struct msghdr *msg,
                                    int flags) {
  int kind = Kind(fd);
  if (kind == KIND_SEQPACKET || (SeqMarked(fd) && Seq(fd))) {
    struct msghdr m = *msg;
    m.msg_name = 0;
    m.msg_namelen = 0;
    return sendmsg(fd, &m, flags);
  }
  if (kind != KIND_DGRAM)
    return InetSendtoConnected(fd, msg, flags);
  int s = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (s == -1)
    return -1;
  ssize_t rc = sendmsg(s, msg, flags);
  int e = errno;
  close(s);
  errno = e;
  return rc;
}

/**
 * Returns whether any of fds is a socketpair(SOCK_SEQPACKET) end, for
 * which poll() waits in slices.
 */
// a unix socket this side shut for reading, see unixpeer-xnu.c, which
// the kernel doesn't know about: readable at once, as linux has it
static bool RdShut(const struct pollfd *p) {
  return p->fd >= 0 && p->fd < __get_pib()->fds.n &&
         (__get_pib()->fds.p[p->fd].shut & 1) &&
         (p->events & (POLLIN | POLLRDNORM | POLLRDHUP)) &&
         (UnixFamily(p->fd) || __xnu_tcp_rdshut(p->fd));
}

// xnu checks for a hangup or an error only when POLLIN, POLLOUT or
// POLLPRI is asked for, where linux always reports them; a socket
// asked for neither is looked at with POLLIN between slices of waiting
static bool HupOnly(const struct pollfd *p) {
  return p->fd >= 0 &&
         !(p->events & (POLLIN | POLLOUT | POLLPRI | POLLRDNORM | POLLWRNORM |
                        POLLRDBAND | POLLWRBAND)) &&
         __xnu_sock_type(p->fd) != -1;
}

static int HupProbe(const struct pollfd *p) {
  // linux's unix_poll(): a socket shut both ways, ours partly in user
  // space, is hung up
  if (UnixFamily(p->fd) && __get_pib()->fds.p[p->fd].shut == 3)
    return POLLHUP;
  struct pollfd q = {p->fd, POLLIN};
  int e = errno;
  int n = sys_poll(&q, 1, 0);
  int r = n == 1 ? q.revents & (POLLHUP | POLLERR) : 0;
  if (r & POLLHUP)
    r = __xnu_unix_hup(p->fd, p->events, r) & (POLLHUP | POLLERR);
  // a stream whose peer shut its writing reads end of file, which is the
  // read hangup a POLLRDHUP poller waits for
  char c;
  if (n == 1 && (q.revents & POLLIN) && (p->events & POLLRDHUP) &&
      __xnu_sock_type(p->fd) == SOCK_STREAM &&
      sys_recvfrom(p->fd, &c, 1, __msg2host(MSG_PEEK | MSG_DONTWAIT), 0, 0) == 0)
    r |= POLLRDHUP;
  errno = e;
  return r;
}

// the peer of this process whose unread bytes bound fd's writing, -1
// for none: a datagram socket's, or a stream's while its SO_SNDBUF
// deficit stands, see __xnu_unix_sndbuf()
static int WritePeer(int fd, int *type) {
  struct Fd *f;
  if (!UnixFamily(fd))
    return -1;
  *type = GetSockInt(fd, __sockopt2host(SOL_SOCKET, SO_TYPE));
  if (*type == SOCK_DGRAM)
    return __xnu_unix_dgram_peer(fd);
  if (*type == SOCK_STREAM && (f = FdOf(fd)) && f->xnusnddeficit)
    return __xnu_unix_peer(fd);
  return -1;
}

// linux's unix_writable(): a socket with more than a quarter of its
// send buffer in flight isn't writable, which xnu, where a datagram
// socket's send buffer is always empty, reports anyway
static bool Writable(int fd) {
  int type, peer, q;
  if ((peer = WritePeer(fd, &type)) == -1 || (q = Queued(peer)) < 0)
    return true;
  if (type == SOCK_DGRAM)
    return q * 4 <= LinuxSndbuf(fd);
  return q < LinuxSndbuf(fd);
}

static bool WriteSliced(const struct pollfd *p) {
  int type;
  return (p->events & (POLLOUT | POLLWRNORM)) && WritePeer(p->fd, &type) != -1;
}

/**
 * Strips the POLLOUT xnu reported on fds, host events, that linux
 * wouldn't report, see Writable(); the count of fds with events left.
 */
int __xnu_unix_poll_strip(struct pollfd *fds, size_t n) {
  int left = 0;
  for (size_t i = 0; i < n; ++i) {
    if ((fds[i].revents & 4) && !Writable(fds[i].fd))
      fds[i].revents &= ~4;
    left += !!fds[i].revents;
  }
  return left;
}

// what a MSG_PEEK took off the queue, see unixpeek-xnu.c: readable
static bool Kept(const struct pollfd *p) {
  return (p->events & (POLLIN | POLLRDNORM)) && __xnu_peek_bytes(p->fd) > 0;
}

// a socketpair(SOCK_SEQPACKET) end whose peer shut its sending, which
// linux's unix_dgram_poll() reports as readable and hung up for reading
static int PeerShut(const struct pollfd *p) {
  if (!(p->events & (POLLIN | POLLRDNORM | POLLRDHUP)) || !Marked(p->fd) ||
      Kind(p->fd) != KIND_SEQPACKET || !__xnu_unix_peer_wrshut(p->fd))
    return 0;
  return p->events & (POLLIN | POLLRDNORM | POLLRDHUP);
}

bool __xnu_unix_poll_sliced(const struct pollfd *fds, size_t n) {
  for (size_t i = 0; i < n; ++i)
    if ((Marked(fds[i].fd) && Kind(fds[i].fd) == KIND_SEQPACKET) ||
        RdShut(&fds[i]) || HupOnly(&fds[i]) || Kept(&fds[i]) ||
        WriteSliced(&fds[i]))
      return true;
  return false;
}

/**
 * Counts the socketpair(SOCK_SEQPACKET) ends among fds whose peer is
 * gone, which linux's poll() reports as a hangup and end of file to
 * read, and with `apply` adds that to their revents.
 */
int __xnu_unix_poll(struct pollfd *fds, size_t n, bool apply) {
  int gone = 0;
  for (size_t i = 0; i < n; ++i) {
    if (apply && (fds[i].revents & (POLLOUT | POLLWRNORM)) &&
        !Writable(fds[i].fd)) {
      fds[i].revents &= ~(POLLOUT | POLLWRNORM);
      ++gone;
    }
    if (Kept(&fds[i])) {
      ++gone;
      if (apply)
        fds[i].revents |= fds[i].events & (POLLIN | POLLRDNORM);
      continue;
    }
    int shut = PeerShut(&fds[i]);
    if (shut) {
      ++gone;
      if (apply)
        fds[i].revents |= shut;
      continue;
    }
    if (RdShut(&fds[i])) {
      ++gone;
      if (apply)
        fds[i].revents |= fds[i].events & (POLLIN | POLLRDNORM | POLLRDHUP);
      continue;
    }
    if (HupOnly(&fds[i])) {
      int r = HupProbe(&fds[i]);
      if (r) {
        ++gone;
        if (apply)
          fds[i].revents |= r;
      }
      continue;
    }
    if (!Marked(fds[i].fd) || Kind(fds[i].fd) != KIND_SEQPACKET)
      continue;
    union sockaddr_storage_bsd ss;
    uint32_t len = sizeof(ss);
    int e = errno;
    if (__sys_getpeername(fds[i].fd, &ss, &len) == -1 && errno == ENOTCONN) {
      ++gone;
      if (apply)
        fds[i].revents |= POLLHUP | (fds[i].events & POLLIN);
    }
    errno = e;
  }
  return gone;
}

static ssize_t XnuRecvfrom(struct XnuIo *a, int flags) {
  int hflags = __msg2host(flags);
  if (hflags == -1)
    return einval();
  if (__xnu_icmp(a->fd)) {
    struct msghdr_bsd m = {a->addr, a->addrsize ? *a->addrsize : 0,
                           (struct iovec *)a->iov, 1};
    ssize_t rc = __xnu_icmp_recvmsg(a->fd, &m, hflags);
    if (a->addrsize)
      *a->addrsize = m.msg_namelen;
    return rc;
  }
  return sys_recvfrom(a->fd, a->iov[0].iov_base, a->iov[0].iov_len, hflags,
                      a->addr, a->addrsize);
}

static ssize_t XnuSendto(struct XnuIo *a, int flags) {
  int hflags = __msg2host(flags);
  if (hflags == -1)
    return einval();
  if (__xnu_icmp(a->fd) == 4)
    return __xnu_icmp_send(a->fd, a->iov, 1, a->addr,
                           a->addrsize ? *a->addrsize : 0, hflags);
  return sys_sendto(a->fd, a->iov[0].iov_base, a->iov[0].iov_len, hflags,
                    a->addr, a->addrsize ? *a->addrsize : 0);
}

static ssize_t XnuRecvmsg(struct XnuIo *a, int flags) {
  int hflags = __msg2host(flags);
  if (hflags == -1)
    return einval();
  if (__xnu_icmp(a->fd))
    return __xnu_icmp_recvmsg(a->fd, a->msg, hflags);
  return sys_recvmsg(a->fd, a->msg, hflags);
}

static ssize_t XnuSendmsg(struct XnuIo *a, int flags) {
  int hflags = __msg2host(flags);
  if (hflags == -1)
    return einval();
  if (__xnu_icmp(a->fd) == 4) {
    const struct msghdr_bsd *m = a->msg;
    return __xnu_icmp_send(a->fd, m->msg_iov, m->msg_iovlen, m->msg_name,
                           m->msg_namelen, hflags);
  }
  return sys_sendmsg(a->fd, a->msg, hflags);
}

/**
 * Calls the host's recvfrom() on xnu, see __xnu_unix_recv().
 */
ssize_t __xnu_unix_recvfrom(int fd, void *buf, size_t size, int flags,
                            void *addr, uint32_t *addrsize) {
  return __xnu_unix_recv(
      fd, flags, XnuRecvfrom,
      &(struct XnuIo){fd, &(struct iovec){buf, size}, 1, addr, addrsize});
}

/**
 * Calls the host's sendto() on xnu with a host address, see
 * __xnu_unix_send().
 */
ssize_t __xnu_unix_sendto(int fd, const void *buf, size_t size, int flags,
                          const void *addr, uint32_t addrsize) {
  return __xnu_unix_send(fd, flags, XnuSendto,
                         &(struct XnuIo){fd, &(struct iovec){(void *)buf, size},
                                         1, (void *)addr, &addrsize});
}

/**
 * Calls the host's recvmsg() on xnu with a host msghdr, see
 * __xnu_unix_recv().
 */
ssize_t __xnu_unix_recvmsg(int fd, void *msg, int flags) {
  return __xnu_unix_recv(fd, flags, XnuRecvmsg,
                         &(struct XnuIo){.fd = fd, .msg = msg});
}

/**
 * Calls the host's sendmsg() on xnu with a host msghdr, see
 * __xnu_unix_send().
 */
ssize_t __xnu_unix_sendmsg(int fd, const void *msg, int flags) {
  return __xnu_unix_send(fd, flags, XnuSendmsg,
                         &(struct XnuIo){.fd = fd, .msg = (void *)msg});
}

// a socketpair(SOCK_SEQPACKET) end that came through exec() has no mark
// in the new image's table. the sign recvmsg() goes by says which of
// the descriptors this process started with are such ends
__attribute__((__constructor__)) static void Inherited(void) {
  if (!IsXnu())
    return;
  struct {
    int32_t fd;
    uint32_t type;
  } list[64];
  int e = errno;
  int n = sys_proc_info(2 /* PIDINFO */, getpid(), 1 /* PIDLISTFDS */, 0, list,
                        sizeof(list));
  for (int i = 0; i < n / (int)sizeof(*list); ++i) {
    int fd = list[i].fd;
    union sockaddr_storage_bsd ss;
    uint32_t len = sizeof(ss);
    int64_t ino;
    if (list[i].type != 2 /* SOCKET */ ||
        GetSockInt(fd, __sockopt2host(SOL_SOCKET, SO_TYPE)) != SOCK_DGRAM ||
        GetSockInt(fd, XNU_SO_NOSIGPIPE) <= 0 ||
        __sys_getsockname(fd, &ss, &len) == -1 ||
        ss.sa.sa_family != __af2host(AF_UNIX) || (ino = Inode(fd)) == -1)
      continue;
    __fds_lock();
    if (__ensurefds_unlocked(fd) != -1) {
      __get_pib()->fds.p[fd].xnupkt = true;
      __get_pib()->fds.p[fd].xnuino = ino;
    }
    __fds_unlock();
  }
  errno = e;
}
