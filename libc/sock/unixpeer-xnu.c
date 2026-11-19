#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/fds.h"
#include "libc/macros.h"
#include "libc/sock/internal.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/msghdr.h"
#include "libc/sock/struct/msghdr.internal.h"
#include "libc/sock/struct/sockaddr.internal.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/shut.h"
#include "libc/sysv/consts/so.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/consts/sol.h"
#include "libc/sysv/pib.h"
#include "libc/thread/thread.h"

// what xnu doesn't keep about an AF_UNIX socket's peer, kept here for
// the sockets of this process
//
// - which descriptor the other end is: the two of a socketpair(), and
//   a connect() with the accept() a listener of ours gave it, matched
//   by the order the connections went in, which a lock around
//   connect() keeps the notes in. shutdown(SHUT_RD) then
//   shuts the peer's sending too, as linux does, and a sender with
//   SO_PASSCRED on tells the peer what it sent
// - whose credentials ride on the bytes queued at a socket, for
//   SO_PASSCRED. linux puts the sender's on a message when either end
//   has the option on as it's sent, and a receiver that turns it on
//   afterwards reads what came before as nobody's: pid 0 and the
//   overflow ids. xnu only names the current peer. so the queue is
//   kept as a run of segments, each a byte count and a pid, brought up
//   to date whenever the socket is looked at: what came in since the
//   last look is the peer's when the receiver had the option on and
//   nobody's when not, unless a sender of ours with the option on said
//   otherwise. a receive with the option on stops where the
//   credentials change, as unix_stream_read_generic() does
// - a datagram socket keeps its queue through SHUT_RD, which xnu
//   flushes and linux doesn't: only the sending side goes to the
//   kernel, and a read of the empty queue ends with 0 here

#define XNU_FIONREAD      0x4004667f
#define XNU_LOCAL_PEERPID 2

// the pid of a segment: nobody's, or the peer's whoever LOCAL_PEERPID
// says it is; a pid above 0 is a sender of this process that said so
#define PID_NONE 0
#define PID_PEER -1

static struct Fd *FdOf(int fd) {
  if (fd < 0 || fd >= __get_pib()->fds.n)
    return 0;
  return __get_pib()->fds.p + fd;
}

static int Queued(int fd) {
  int n = 0;
  int e = errno;
  if (sys_ioctl(fd, XNU_FIONREAD, &n) == -1)
    n = -1;
  errno = e;
  return n;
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

static int PeerPid(int fd) {
  int pid = 0;
  uint32_t len = sizeof(pid);
  int e = errno;
  if (sys_getsockopt(fd, 0, XNU_LOCAL_PEERPID, &pid, &len) == -1)
    pid = 0;
  errno = e;
  return pid;
}

static bool SockName(int fd, bool peer, char path[105]) {
  union sockaddr_storage_bsd ss;
  uint32_t len = sizeof(ss);
  int e = errno;
  bool ok = (peer ? __sys_getpeername(fd, &ss, &len)
                  : __sys_getsockname(fd, &ss, &len)) != -1 &&
            ss.sa.sa_family == __af2host(AF_UNIX) && len > 2 &&
            ss.sun.sun_path[0];
  errno = e;
  if (!ok)
    return false;
  size_t n = MIN(len - 2, 104);
  memcpy(path, ss.sun.sun_path, n);
  path[n] = 0;
  return true;
}

// the peer fd recorded for fd, -1 for none or one whose number has
// since gone to another socket. the fds lock is held
static int PeerOf(int fd) {
  struct Fd *f = FdOf(fd), *g;
  if (!f || !f->xnupeer)
    return -1;
  int p = f->xnupeer - 1;
  if (!(g = FdOf(p)) || g->xnupeer != fd + 1 || Inode(p) != f->xnupeerino ||
      Inode(fd) != g->xnupeerino) {
    f->xnupeer = 0;
    if (g && g->xnupeer == fd + 1)
      g->xnupeer = 0;
    return -1;
  }
  return p;
}

/**
 * Records that a and b are the two ends of one AF_UNIX connection.
 */
void __xnu_unix_pair(int a, int b) {
  __fds_lock();
  if (__ensurefds_unlocked(MAX(a, b)) != -1) {
    struct Fd *f = __get_pib()->fds.p;
    f[a].xnupeer = b + 1;
    f[a].xnupeerino = Inode(b);
    f[b].xnupeer = a + 1;
    f[b].xnupeerino = Inode(a);
  }
  __fds_unlock();
}

/**
 * The other end of fd when it's a socket of this process, else -1.
 */
int __xnu_unix_peer(int fd) {
  __fds_lock();
  int p = PeerOf(fd);
  __fds_unlock();
  return p;
}

/**
 * Whether the peer of fd, a socket of this process, shut its sending,
 * which xnu tells only a stream's other end.
 */
bool __xnu_unix_peer_wrshut(int fd) {
  __fds_lock();
  int p = PeerOf(fd);
  bool shut = p != -1 && (__get_pib()->fds.p[p].shut & 2);
  __fds_unlock();
  return shut;
}

/**
 * Forgets what's known here about fd, which is closing.
 */
void __xnu_unix_peer_closing(int fd) {
  struct Fd *f, *g;
  __fds_lock();
  if ((f = FdOf(fd))) {
    if (f->xnupeer && (g = FdOf(f->xnupeer - 1)) && g->xnupeer == fd + 1) {
      // a stream closed with unread data resets the peer on linux
      if (__xnu_sock_type(fd) == SOCK_STREAM && Queued(fd) > 0)
        g->xnureset = true;
      g->xnupeer = 0;
    }
    f->xnupeer = 0;
    f->xnupeerino = 0;
    f->ncredseg = 0;
  }
  __fds_unlock();
}

// connections made here and not yet accepted here, oldest first

struct Pending {
  int fd;
  int64_t ino;
  char path[105];
};

static struct {
  atomic_int lock;
  atomic_int connecting;
  int n;
  struct Pending p[16];
} g_pend;

static void Lock(atomic_int *lock) {
  while (atomic_exchange_explicit(lock, 1, memory_order_acquire))
    pthread_pause_np();
}

static void Unlock(atomic_int *lock) {
  atomic_store_explicit(lock, 0, memory_order_release);
}

/**
 * Serializes connect() calls on AF_UNIX sockets, so the notes they
 * leave are in the order the listener will accept them.
 */
void __xnu_unix_connect_lock(void) {
  Lock(&g_pend.connecting);
}

void __xnu_unix_connect_unlock(void) {
  Unlock(&g_pend.connecting);
}

static void PendDrop(int i) {
  memmove(g_pend.p + i, g_pend.p + i + 1, (g_pend.n - i - 1) * sizeof(*g_pend.p));
  --g_pend.n;
}

// the pids of the connects to a listener's path not accepted yet,
// oldest first, on an attribute of the socket file: linux gives the
// accepted socket the connector's credentials as they were at connect(),
// where LOCAL_PEERPID has no answer once the connector is gone
#define CONN_XATTR "cosmo.connpid"
#define TYPE_XATTR "cosmo.socktype"
#define XNU_XATTR_NOFOLLOW 1
ssize_t sys_getxattr(const char *, const char *, void *, size_t, uint32_t,
                     int);
int sys_setxattr(const char *, const char *, const void *, size_t, long, int);
int sys_removexattr(const char *, const char *, int);

static void ConnNote(const char *path, int pid) {
  int pids[64];
  int e = errno;
  ssize_t n = sys_getxattr(path, CONN_XATTR, pids, sizeof(pids), 0,
                           XNU_XATTR_NOFOLLOW);
  n = n < 0 ? 0 : n / sizeof(int);
  if (n == ARRAYLEN(pids)) {
    memmove(pids, pids + 1, (n - 1) * sizeof(int));
    --n;
  }
  pids[n++] = pid;
  sys_setxattr(path, CONN_XATTR, pids, n * sizeof(int), 0, XNU_XATTR_NOFOLLOW);
  errno = e;
}

// takes the connector accept() got off the path's notes: `pid` when
// the kernel still names it, else the oldest, which is who it was
static int ConnTake(const char *path, int pid) {
  int pids[64];
  int e = errno;
  ssize_t n = sys_getxattr(path, CONN_XATTR, pids, sizeof(pids), 0,
                           XNU_XATTR_NOFOLLOW);
  n = n < 0 ? 0 : n / sizeof(int);
  int i = 0;
  if (pid)
    while (i < n && pids[i] != pid)
      ++i;
  int got = i < n ? pids[i] : 0;
  if (got) {
    memmove(pids + i, pids + i + 1, (n - i - 1) * sizeof(int));
    if (--n)
      sys_setxattr(path, CONN_XATTR, pids, n * sizeof(int), 0,
                   XNU_XATTR_NOFOLLOW);
    else
      sys_removexattr(path, CONN_XATTR, XNU_XATTR_NOFOLLOW);
  }
  errno = e;
  return got;
}

/**
 * Notes a stream socket connect() just connected, for the accept()
 * that may follow in this process.
 */
void __xnu_unix_connected(int fd) {
  struct Pending e;
  if (!SockName(fd, true, e.path))
    return;
  ConnNote(e.path, getpid());
  e.fd = fd;
  e.ino = Inode(fd);
  if (e.ino == -1)
    return;
  Lock(&g_pend.lock);
  for (int i = 0; i < g_pend.n;) {
    if (g_pend.p[i].fd == fd || Inode(g_pend.p[i].fd) != g_pend.p[i].ino)
      PendDrop(i);
    else
      ++i;
  }
  if (g_pend.n == ARRAYLEN(g_pend.p))
    PendDrop(0);
  g_pend.p[g_pend.n++] = e;
  Unlock(&g_pend.lock);
}

/**
 * Pairs the socket accept() on listener lfd just returned with the
 * connect() of this process it came from, if that's where it's from.
 */
void __xnu_unix_accepted(int lfd, int fd) {
  char path[105];
  if (!SockName(lfd, false, path))
    return;
  int pid = PeerPid(fd);
  int noted = ConnTake(path, pid);
  if (!pid && noted) {
    __fds_lock();
    if (__ensurefds_unlocked(fd) != -1)
      __get_pib()->fds.p[fd].credpid = noted;
    __fds_unlock();
  }
  if (pid != getpid())
    return;
  int other = -1;
  Lock(&g_pend.lock);
  for (int i = 0; i < g_pend.n; ++i) {
    if (strcmp(g_pend.p[i].path, path))
      continue;
    if (Inode(g_pend.p[i].fd) == g_pend.p[i].ino)
      other = g_pend.p[i].fd;
    PendDrop(i);
    if (other != -1)
      break;
    --i;
  }
  Unlock(&g_pend.lock);
  if (other != -1)
    __xnu_unix_pair(fd, other);
}

// the peer of a named datagram socket connected to another of this
// process: the one bound where it's connected to
static int DgramPeer(int fd) {
  char want[105], have[105];
  if (!SockName(fd, true, want))
    return -1;
  for (int i = 0; i < __get_pib()->fds.n; ++i) {
    struct Fd *f = __get_pib()->fds.p + i;
    if (i == fd || !f->xnudgram || Inode(i) != f->xnuino)
      continue;
    if (SockName(i, false, have) && !strcmp(want, have))
      return i;
  }
  return -1;
}

/**
 * The other end of a datagram socket when it's one of this process:
 * a pair's, or the one bound where a named socket is connected.
 */
int __xnu_unix_dgram_peer(int fd) {
  __fds_lock();
  int p = PeerOf(fd);
  if (p == -1)
    p = DgramPeer(fd);
  __fds_unlock();
  return p;
}

/**
 * shutdown() on an AF_UNIX socket on xnu, the way linux has it: a
 * datagram socket keeps its queue through SHUT_RD, and the peer of a
 * socket shut for reading can't send to it any more.
 */
int __xnu_unix_shutdown(int fd, int how) {
  int e = errno;
  int rc;
  bool dgram = __xnu_sock_type(fd) == SOCK_DGRAM;
  // xnu flushes the queue on SHUT_RD, stream or datagram, so only the
  // sending side goes to the kernel
  if (how == SHUT_RD)
    rc = 0;
  else
    rc = sys_shutdown(fd, SHUT_WR);
  if (rc == -1 && errno == ENOTCONN) {
    errno = e;
    rc = 0;
  }
  if (rc == -1)
    return -1;
  int bits = how == SHUT_RD ? 1 : how == SHUT_WR ? 2 : 3;
  __fds_lock();
  if (__ensurefds_unlocked(fd) != -1)
    __get_pib()->fds.p[fd].shut |= bits;
  int peer = bits & 1 ? PeerOf(fd) : -1;
  if (peer == -1 && (bits & 1) && dgram)
    peer = DgramPeer(fd);
  __fds_unlock();
  if (peer != -1) {
    sys_shutdown(peer, SHUT_WR);
    __fds_lock();
    if (__ensurefds_unlocked(peer) != -1)
      __get_pib()->fds.p[peer].shut |= 2;
    __fds_unlock();
    errno = e;
  }
  return 0;
}

// the credentials on what's queued, see the top of this file. the fds
// lock is held throughout


static int Implicit(struct Fd *f) {
  return f->passcred ? PID_PEER : PID_NONE;
}

static void SegPush(struct Fd *f, uint32_t len, int pid) {
  if (!len)
    return;
  int n = f->ncredseg;
  if (n && f->credseg[n - 1].pid == pid) {
    f->credseg[n - 1].len += len;
  } else if (n == ARRAYLEN(f->credseg)) {
    // out of room: the last run takes the new bytes and their pid, so
    // the boundary before it is the one kept
    f->credseg[n - 1].len += len;
    f->credseg[n - 1].pid = pid;
  } else {
    f->credseg[n].len = len;
    f->credseg[n].pid = pid;
    f->ncredseg = n + 1;
  }
}

static void SegPop(struct Fd *f, size_t n) {
  while (n && f->ncredseg) {
    if (f->credseg[0].len > n) {
      f->credseg[0].len -= n;
      return;
    }
    n -= f->credseg[0].len;
    memmove(f->credseg, f->credseg + 1, (f->ncredseg - 1) * sizeof(*f->credseg));
    --f->ncredseg;
  }
}

static uint32_t SegKnown(struct Fd *f) {
  uint32_t n = 0;
  for (int i = 0; i < f->ncredseg; ++i)
    n += f->credseg[i].len;
  return n;
}

// brings the segments up to what the kernel has queued
static void Observe(int fd, struct Fd *f) {
  int q = Queued(fd);
  if (q < 0)
    return;
  uint32_t known = SegKnown(f);
  if ((uint32_t)q > known)
    SegPush(f, q - known, Implicit(f));
  else if ((uint32_t)q < known)
    SegPop(f, known - q);
}

/**
 * Settles the credentials of what's queued at fd before its
 * SO_PASSCRED changes.
 */
void __xnu_cred_passcred(int fd) {
  __fds_lock();
  if (__ensurefds_unlocked(fd) != -1)
    Observe(fd, __get_pib()->fds.p + fd);
  __fds_unlock();
}

/**
 * How many bytes a receive on fd may take before the credentials on
 * the queue change, 0 for no limit. Only a receiver with SO_PASSCRED
 * on minds the boundary, as on linux.
 */
size_t __xnu_cred_limit(int fd) {
  size_t lim = 0;
  __fds_lock();
  struct Fd *f;
  if ((f = FdOf(fd)) && f->passcred) {
    Observe(fd, f);
    if (f->ncredseg) {
      int next = f->ncredseg > 1 ? f->credseg[1].pid : Implicit(f);
      if (next != f->credseg[0].pid)
        lim = f->credseg[0].len;
    }
  }
  __fds_unlock();
  return lim;
}

/**
 * Takes n bytes a receive on fd returned (or looked at, with MSG_PEEK)
 * off the queue's segments, and leaves in credfrom whose they were:
 * -1 nobody's, -2 the peer's, a pid, or 0 for nothing known.
 */
void __xnu_cred_consumed(int fd, size_t n, bool peek) {
  struct Fd *f;
  __fds_lock();
  if ((f = FdOf(fd))) {
    int pid = 0;
    if (f->ncredseg) {
      pid = f->credseg[0].pid;
      pid = pid == PID_NONE ? -1 : pid == PID_PEER ? -2 : pid;
    }
    f->credfrom = pid;
    if (!peek)
      SegPop(f, n);
  }
  __fds_unlock();
}

/**
 * Settles the peer's queue before fd, whose SO_PASSCRED is on, sends
 * to it. Returns the peer, or -1 for none known.
 */
int __xnu_cred_sending(int fd) {
  int peer;
  __fds_lock();
  if ((peer = PeerOf(fd)) != -1 && __ensurefds_unlocked(peer) != -1)
    Observe(peer, __get_pib()->fds.p + peer);
  __fds_unlock();
  return peer;
}

/**
 * Puts the n bytes fd just sent its peer under this process's pid.
 */
void __xnu_cred_sent(int fd, int peer, size_t n) {
  struct Fd *f;
  __fds_lock();
  if (PeerOf(fd) == peer && (f = FdOf(peer)))
    SegPush(f, n, PeerPid(peer) == getpid() ? PID_PEER : getpid());
  __fds_unlock();
}

/**
 * Sends the record boundary that follows a rights message on a unix
 * stream: an SCM_RIGHTS with no descriptors and no data, which xnu
 * takes and which stops the receiver's next read where linux stops
 * it, after the message that carried the rights. The
 * receiver drops the empty message.
 */
void __xnu_unix_rights_mark(int fd) {
  struct {
    uint32_t len;
    int32_t level, type;
  } cm = {12, 0xffff, 1};
  // xnu wants an iovec, which may be empty
  char c;
  struct iovec iov = {&c, 0};
  struct msghdr m = {.msg_iov = &iov,
                     .msg_iovlen = 1,
                     .msg_control = &cm,
                     .msg_controllen = sizeof(cm)};
  int e = errno;
  sys_sendmsg(fd, &m, 0x80 /* MSG_DONTWAIT */);
  errno = e;
}

/**
 * Notes who the peer of fd is now, for SO_PEERCRED once it's gone.
 */
void __xnu_unix_note_peer(int fd) {
  int pid = PeerPid(fd);
  __fds_lock();
  if (__ensurefds_unlocked(fd) != -1)
    __get_pib()->fds.p[fd].credpid = pid;
  __fds_unlock();
}

// the socket's linux type: 1 stream, 2 datagram, 5 seqpacket
static char TypeOf(int fd) {
  if (__xnu_unix_seq(fd))
    return 5;
  int t = __xnu_sock_type(fd);
  return t == SOCK_STREAM ? 1 : t == SOCK_DGRAM ? 2 : 0;
}

static bool PathOf(const void *addr, uint32_t len, char *path, size_t cap) {
  union sockaddr_storage_bsd bsd;
  uint32_t n;
  if (sockaddr2bsd(addr, len, &bsd, &n) == -1 ||
      n <= offsetof(struct sockaddr_un_bsd, sun_path))
    return false;
  size_t m = MIN(n - offsetof(struct sockaddr_un_bsd, sun_path), cap - 1);
  memcpy(path, bsd.sun.sun_path, m);
  path[m] = 0;
  return path[0] != 0;
}

/**
 * Notes a bound socket's type on its path: xnu's stream sockets stand
 * for linux's seqpacket ones too, so the kernel can't tell a connect
 * of the wrong type apart, see __xnu_unix_type_mismatch().
 */
void __xnu_unix_note_type(int fd, const void *addr, uint32_t len) {
  char path[128], t = TypeOf(fd);
  int e = errno;
  if (t && PathOf(addr, len, path, sizeof(path)))
    sys_setxattr(path, TYPE_XATTR, &t, 1, 0, XNU_XATTR_NOFOLLOW);
  errno = e;
}

/**
 * What linux says to a stream socket connecting to a seqpacket one or
 * the other way round: EPROTOTYPE for a path, ECONNREFUSED for an
 * abstract name. 0 when the types agree or nothing is known.
 */
int __xnu_unix_type_mismatch(int fd, const void *addr, uint32_t len) {
  char path[128], t = TypeOf(fd), other = 0;
  const char *name;
  size_t namelen;
  int e = errno;
  if ((t == 1 || t == 5) && PathOf(addr, len, path, sizeof(path)) &&
      sys_getxattr(path, TYPE_XATTR, &other, 1, 0, XNU_XATTR_NOFOLLOW) == 1 &&
      (other == 1 || other == 5) && other != t) {
    errno = e;
    return __abstract_name(addr, len, &name, &namelen) ? ECONNREFUSED
                                                        : EPROTOTYPE;
  }
  errno = e;
  return 0;
}
