#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/atomic.h"
#include "libc/calls/calls.h"
#include "libc/calls/struct/timespec.h"
#include "libc/cosmotime.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/nt/createfile.h"
#include "libc/nt/enum/accessmask.h"
#include "libc/nt/enum/creationdisposition.h"
#include "libc/nt/enum/filesharemode.h"
#include "libc/nt/errors.h"
#include "libc/nt/events.h"
#include "libc/calls/state.internal.h"
#include "libc/nt/runtime.h"
#include "libc/nt/synchronization.h"
#include "libc/sock/syscall_fd.internal.h"
#include "libc/stdio/rand.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/peer.internal.h"
#include "libc/sysv/consts/fio.h"
#include "libc/sysv/consts/sock.h"
#include "libc/limits.h"
#include "libc/macros.h"
#include "libc/nt/enum/fileflagandattributes.h"
#include "libc/nt/files.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/nt/winsock.h"
#include "libc/sock/internal.h"
#include "libc/sock/struct/linger.h"
#include "libc/sock/struct/pollfd.h"
#include "libc/sysv/pib.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/so.h"
#include "libc/sysv/consts/sol.h"
#include "libc/sysv/errfuns.h"

/**
 * @fileoverview The SOL_SOCKET options of a unix socket on Windows.
 *
 * Linux keeps the generic options on every socket whatever its family.
 * What stands in for a unix socket here
 * (afunix, a loopback UDP socket, a named pipe) refuses most of them,
 * so they live in the descriptor: the booleans, SO_RCVLOWAT, SO_LINGER
 * and the buffer sizes, with linux's rules for those. A size is kept
 * capped at wmem_max and no smaller than linux's floor, before the
 * doubling getsockopt() does for every host but linux.
 */

#if SupportsWindows()

__msabi extern typeof(__sys_setsockopt_nt) *const __imp_setsockopt;
__msabi extern typeof(__sys_ioctlsocket_nt) *const __imp_ioctlsocket;
__msabi extern typeof(__sys_bind_nt) *const __imp_bind;
__msabi extern typeof(__sys_closesocket_nt) *const __imp_closesocket;

#define UNIX_BUF_MAX    212992  // linux's wmem_max and rmem_max
#define UNIX_SNDBUF_MIN 2304    // half of SOCK_MIN_SNDBUF
#define UNIX_RCVBUF_MIN 1152    // half of SOCK_MIN_RCVBUF

// the options linux answers with 0 or 1, each a bit of Fd::unixopts
static const int kUnixBools[] = {
    SO_DEBUG,     SO_REUSEADDR, SO_KEEPALIVE, SO_DONTROUTE,
    SO_BROADCAST, SO_OOBINLINE, SO_NO_CHECK,  SO_REUSEPORT,
    SO_TIMESTAMP,
};

// linux's BPF program, which only is checked for shape here
struct SockFprog {
  uint16_t len;
  const void *filter;
};

textwindows static int unix_bool_bit(int optname) {
  for (int i = 0; i < ARRAYLEN(kUnixBools); ++i)
    if (kUnixBools[i] == optname)
      return 1 << i;
  return 0;
}

// whether an option of an inet socket is kept here too: the sizes and
// the low water mark follow linux's rules on every socket, and the
// options winsock refuses on a UDP socket are taken like on linux
textwindows static bool sock_inet_kept(struct Fd *f, int optname) {
  if (optname == SO_SNDBUF || optname == SO_RCVBUF || optname == SO_RCVLOWAT ||
      optname == SO_NO_CHECK || optname == SO_ACCEPTCONN ||
      optname == SO_TIMESTAMP || optname == SO_ATTACH_FILTER ||
      optname == SO_DETACH_FILTER)
    return true;
  if (f->type == SOCK_DGRAM)
    return optname == SO_KEEPALIVE || optname == SO_LINGER ||
           optname == SO_OOBINLINE || optname == SO_DEBUG;
  // winsock refuses SO_BROADCAST on a stream socket; linux keeps it
  return optname == SO_BROADCAST;
}

/**
 * Takes a generic option for a unix socket, or one of an inet socket
 * that linux keeps and winsock won't; returns -2 for one that isn't
 * kept here.
 */
textwindows int __unix_setsockopt_nt(struct Fd *f, int level, int optname,
                                     const void *optval, uint32_t optlen) {
  int bit = 0;
  if (level != SOL_SOCKET)
    return f->family == AF_UNIX ? eopnotsupp() : -2;
  if (f->family != AF_UNIX && !sock_inet_kept(f, optname))
    return -2;
  if (optname == SO_LINGER) {
    if (!optval)
      return efault();
    if (optlen < sizeof(struct linger))
      return einval();
    const struct linger *l = optval;
    f->lingeron = !!l->l_onoff;
    f->lingersecs = l->l_linger;
    return 0;
  }
  // a filter is taken and never run, there being no packet filter
  // here; detaching one that isn't there is ENOENT, as on linux
  if (optname == SO_ATTACH_FILTER) {
    if (!optval)
      return efault();
    if (optlen < sizeof(struct SockFprog))
      return einval();
    const struct SockFprog *p = optval;
    if (!p->len || p->len > 4096 || !p->filter)
      return einval();
    f->bpf = true;
    return 0;
  }
  if (optname == SO_DETACH_FILTER) {
    if (!f->bpf)
      return enoent();
    f->bpf = false;
    return 0;
  }
  if (optname != SO_SNDBUF && optname != SO_RCVBUF &&
      optname != SO_RCVLOWAT && !(bit = unix_bool_bit(optname)))
    return f->family == AF_UNIX && optname == SO_ACCEPTCONN ? enoprotoopt()
                                                             : -2;
  if (!optval)
    return efault();
  if (optlen < sizeof(int))
    return einval();
  int v = *(const int *)optval;
  if (optname == SO_TIMESTAMP)
    f->sotimestamp = !!v;
  if (optname == SO_SNDBUF || optname == SO_RCVBUF) {
    // linux reads the size unsigned, so a negative one is the cap
    if (v < 0 || v > UNIX_BUF_MAX)
      v = UNIX_BUF_MAX;
    if (optname == SO_SNDBUF) {
      f->sndbuf = MAX(v, UNIX_SNDBUF_MIN);
    } else {
      f->rcvbuf = MAX(v, UNIX_RCVBUF_MIN);
    }
    // afunix and the inet providers take a size too, and hold the
    // amount linux would
    if (f->kind == kFdSocket && !f->udg) {
      int w = 2 * (optname == SO_SNDBUF ? f->sndbuf : f->rcvbuf);
      __imp_setsockopt(f->handle, __sol2host(SOL_SOCKET),
                       __sockopt2host(SOL_SOCKET, optname), &w, sizeof(w));
    }
    return 0;
  }
  if (optname == SO_RCVLOWAT) {
    f->rcvlowat = v > 0 ? v : 1;
    return 0;
  }
  if (v) {
    f->unixopts |= bit;
  } else {
    f->unixopts &= ~bit;
  }
  return 0;
}

/**
 * Reads a generic option of a unix socket back; returns -2 for one
 * that isn't kept here.
 */
textwindows int __unix_getsockopt_nt(struct Fd *f, int level, int optname,
                                     void *optval, uint32_t *optlen) {
  int bit, v;
  if (level != SOL_SOCKET)
    return f->family == AF_UNIX ? eopnotsupp() : -2;
  if (f->family != AF_UNIX && !sock_inet_kept(f, optname))
    return -2;
  // a filter can't be read back
  if (optname == SO_ATTACH_FILTER || optname == SO_DETACH_FILTER)
    return enoprotoopt();
  // an inet socket's size that was never set is the provider's
  if (f->family != AF_UNIX &&
      ((optname == SO_SNDBUF && !f->sndbuf) ||
       (optname == SO_RCVBUF && !f->rcvbuf)))
    return -2;
  if (optname == SO_LINGER) {
    if (!optval || !optlen)
      return efault();
    struct linger l = {f->lingeron, f->lingersecs};
    uint32_t n = MIN(*optlen, sizeof(l));
    memcpy(optval, &l, n);
    *optlen = n;
    return 0;
  }
  if (optname == SO_SNDBUF) {
    v = f->sndbuf ? f->sndbuf : UNIX_BUF_MAX;
  } else if (optname == SO_RCVBUF) {
    v = f->rcvbuf ? f->rcvbuf : UNIX_BUF_MAX;
  } else if (optname == SO_RCVLOWAT) {
    v = f->rcvlowat ? f->rcvlowat : 1;
  } else if (optname == SO_ACCEPTCONN) {
    v = f->listening;
  } else if ((bit = unix_bool_bit(optname))) {
    v = !!(f->unixopts & bit);
  } else {
    return -2;
  }
  if (!optval || !optlen)
    return efault();
  uint32_t n = MIN(*optlen, sizeof(v));
  memcpy(optval, &v, n);
  *optlen = n;
  return 0;
}

/**
 * Marks a unix stream closed with data unread in the page it shares
 * with its peer, whose next read at end of file is then ECONNRESET,
 * the way linux resets the connection.
 */
textwindows void __unix_close_unread_nt(struct Fd *f) {
  uint32_t n = 0;
  if (f->family != AF_UNIX || f->type == SOCK_DGRAM || !__peer_last_nt(f))
    return;
  if (!__imp_ioctlsocket(f->handle, __ioctl2host(FIONREAD), &n) && n)
    __peer_mark_nt(f, 4);
}

/**
 * Waits until what the peer of a unix stream has unread fits SO_SNDBUF,
 * when the peer is a descriptor of this process; EAGAIN rather than a
 * wait with `nonblock`, and after SO_SNDTIMEO. Linux counts a sender's
 * bytes queued at its peer against its send buffer; a peer elsewhere
 * can't be asked, and winsock's buffer stands in.
 */
textwindows int __unix_sndbuf_wait_nt(struct Fd *f, bool nonblock) {
  struct Peer *p = __peer_of_nt(f);
  if (!p)
    return 0;
  struct Fds *fds = &__get_pib()->fds;
  struct Fd *peer = 0;
  for (int fd = 0; fd < fds->n && !peer; ++fd) {
    struct Fd *g = fds->p + fd;
    struct Peer *q;
    // the same page, through the same struct or one opened by accept()
    if (g != f && g->kind == kFdSocket && (q = __peer_of_nt(g)) &&
        q->id == p->id && (g->peerend & 1) != (f->peerend & 1))
      peer = g;
  }
  if (!peer)
    return 0;
  struct timespec deadline;
  if (f->sndtimeo)
    deadline = timespec_add(timespec_mono(), timespec_frommillis(f->sndtimeo));
  for (;;) {
    uint32_t unread = 0;
    if (__imp_ioctlsocket(peer->handle, __ioctl2host(FIONREAD), &unread) ||
        unread < 2 * f->sndbuf)
      return 0;
    if (nonblock)
      return eagain();
    struct timespec slice = timespec_frommillis(1);
    if (f->sndtimeo) {
      struct timespec left = timespec_subz(deadline, timespec_mono());
      if (timespec_iszero(left))
        return eagain();
      if (timespec_cmp(left, slice) < 0)
        slice = left;
    }
    if (ppoll(0, 0, &slice, 0) == -1)
      return -1;
  }
}

// what linux checks of the address before the socket: a family that
// isn't AF_UNIX is EINVAL, a path in a directory that isn't there ENOENT
textwindows static int unix_bind_check(const void *addr, uint32_t addrsize) {
  const struct sockaddr_un *sun = addr;
  if (addrsize < sizeof(sun->sun_family) || sun->sun_family != AF_UNIX)
    return einval();
  size_t n = addrsize - offsetof(struct sockaddr_un, sun_path);
  if (n > sizeof(sun->sun_path))
    n = sizeof(sun->sun_path);
  if (n && sun->sun_path[0]) {
    char path[sizeof(sun->sun_path) + 1];
    char16_t path16[PATH_MAX];
    n = strnlen(sun->sun_path, n);
    memcpy(path, sun->sun_path, n);
    path[n] = 0;
    if (__mkntpath(path, path16) == -1)
      return -1;
    size_t len = strlen16(path16);
    while (len && path16[len - 1] != '\\' && path16[len - 1] != '/')
      --len;
    if (len) {
      path16[len] = 0;
      uint32_t attr = GetFileAttributes(path16);
      if (attr == -1u)
        return enoent();
      if (!(attr & kNtFileAttributeDirectory))
        return enotdir();
    }
  }
  return 0;
}

/**
 * Fails bind() on a unix socket that has a name or a peer already.
 */
textwindows int __unix_bind_taken_nt(const void *addr, uint32_t addrsize) {
  if (unix_bind_check(addr, addrsize) == -1)
    return -1;
  return einval();
}

/**
 * Names a connected unix stream, as linux lets a program do.
 *
 * afunix won't name a connected socket, so a socket of its own makes
 * the file, and the name is kept on the page both ends share for
 * the other end's getpeername() and recvfrom(). A socket without a
 * page, or one named already, is EINVAL.
 */
textwindows int __unix_bind_connected_nt(struct Fd *f, const void *addr,
                                         uint32_t addrsize) {
  if (unix_bind_check(addr, addrsize) == -1)
    return -1;
  struct Peer *p = __peer_of_nt(f);
  struct PeerShared *sh = p ? __peer_shared_nt(p) : 0;
  if (!sh || sh->namelen[(int)f->peerend])
    return einval();
  struct sockaddr_un fixed;
  const void *a = addr;
  uint32_t alen = addrsize;
  int abstract = __fixsunpath(&fixed, &a, &alen);
  if (abstract == -1)
    return -1;
  if (!abstract) {
    struct sockaddr_storage ss;
    const void *nt = __sockaddr2nt(a, alen, &ss);
    int64_t h = WSASocket(__af2host(AF_UNIX), SOCK_STREAM, 0, 0, 0, 0);
    if (h == -1)
      return __winsockerr();
    if (__imp_bind(h, nt, alen) == -1) {
      int rc = __winsockerr();
      __imp_closesocket(h);
      return rc;
    }
    __imp_closesocket(h);
  }
  if (addrsize > sizeof(sh->name[0]))
    addrsize = sizeof(sh->name[0]);
  memcpy(sh->name[(int)f->peerend], addr, addrsize);
  sh->namelen[(int)f->peerend] = addrsize;
  f->isbound = true;
  return 0;
}

/**
 * Gives the name an end of a unix stream bound after connecting, this
 * end's or the peer's; false when there's none.
 */
textwindows bool __unix_page_name_nt(struct Fd *f, bool peer, void *out,
                                     uint32_t *len) {
  struct Peer *p;
  struct PeerShared *sh;
  if (!__scm_stream_nt(f) || !(p = __peer_of_nt(f)) ||
      !(sh = __peer_shared_nt(p)))
    return false;
  int end = peer ? PEER_END_OTHER(f->peerend) : f->peerend;
  uint32_t n = sh->namelen[end];
  if (!n)
    return false;
  memcpy(out, sh->name[end], n);
  *len = n;
  return true;
}

/**
 * Says what linux says to a unix connect that afunix called EINVAL: a
 * path that isn't there is ENOENT, one that isn't a socket refuses.
 */
textwindows void __unix_connect_path_errno_nt(const struct sockaddr_un *sun) {
  char16_t path16[PATH_MAX];
  if (__mkntpath(sun->sun_path, path16) == -1) {
    errno = EINVAL;
    return;
  }
  uint32_t attr = GetFileAttributes(path16);
  if (attr == -1u) {
    errno = ENOENT;
  } else if (!(attr & kNtFileAttributeReparsePoint)) {
    errno = ECONNREFUSED;
  }
}

/**
 * @section abstract names
 *
 * An abstract name lives as long as a socket holds it on linux. afunix
 * wants a file for every name (fixsunpath.c hashes the name into one),
 * and the file outlives the socket, so the process that binds a name
 * also holds an event by it, inherited by its children, until the
 * socket closes. A name whose event nobody holds is free, and its file
 * goes. The name's own bytes go in a file beside the socket's, since
 * winsock answers getsockname() with the hashed file.
 */

static struct {
  atomic_int lock;
  int n;
  struct {
    int fd;
    int64_t ev;
  } held[64];
} g_abstract;

textwindows static void abstract_lock(void) {
  while (atomic_exchange_explicit(&g_abstract.lock, 1, memory_order_acquire))
    SleepEx(0, false);
}

textwindows static void abstract_unlock(void) {
  atomic_store_explicit(&g_abstract.lock, 0, memory_order_release);
}

// the hashed file's directory, which names the abstract ones
textwindows static bool abstract_dir(const char16_t *path16, size_t *dirlen) {
  static const char16_t kDir[] = u"cosmo-unix-abstract\\";
  size_t n = strlen16(path16), k = ARRAYLEN(kDir) - 1;
  if (n < 16 + k)
    return false;
  if (memcmp(path16 + n - 16 - k, kDir, k * sizeof(char16_t)))
    return false;
  *dirlen = n - 16;
  return true;
}

textwindows static void abstract_side(const char16_t *path16,
                                      char16_t side[PATH_MAX]) {
  static const char16_t kExt[] = u".name";
  size_t n = strlen16(path16);
  memcpy(side, path16, n * sizeof(char16_t));
  memcpy(side + n, kExt, sizeof(kExt));
}

/**
 * Takes an abstract name for fd, whose hashed file is path16: EADDRINUSE
 * when a socket anywhere holds it already.
 */
textwindows int __unix_abstract_claim_nt(int fd, const char16_t *path16,
                                         const void *addr, uint32_t addrsize) {
  static const char16_t kPrefix[] = u"Local\\cosmo.abstract.";
  size_t dirlen;
  if (!abstract_dir(path16, &dirlen))
    return einval();
  char16_t ev[64];
  memcpy(ev, kPrefix, sizeof(kPrefix));
  memcpy(ev + ARRAYLEN(kPrefix) - 1, path16 + dirlen, 16 * sizeof(char16_t));
  ev[ARRAYLEN(kPrefix) - 1 + 16] = 0;
  int64_t h = CreateEvent(&kNtIsInheritable, true, false, ev);
  if (!h)
    return __winerr();
  if (GetLastError() == kNtErrorAlreadyExists) {
    CloseHandle(h);
    return eaddrinuse();
  }
  abstract_lock();
  if (g_abstract.n < ARRAYLEN(g_abstract.held)) {
    g_abstract.held[g_abstract.n].fd = fd;
    g_abstract.held[g_abstract.n].ev = h;
    ++g_abstract.n;
  }
  abstract_unlock();
  DeleteFile(path16);
  // the name as given, for getsockname() and getpeername()
  char16_t side[PATH_MAX];
  abstract_side(path16, side);
  int64_t fh = CreateFile(side, kNtGenericWrite, kNtFileShareRead, 0,
                          kNtCreateAlways, kNtFileAttributeNormal, 0);
  if (fh != -1) {
    uint32_t off = offsetof(struct sockaddr_un, sun_path), wrote;
    if (addrsize > off)
      WriteFile(fh, (const char *)addr + off, addrsize - off, &wrote, 0);
    CloseHandle(fh);
  }
  return 0;
}

/**
 * Lets go of the abstract name fd holds, if any.
 */
textwindows void __unix_abstract_release_nt(int fd) {
  abstract_lock();
  for (int i = 0; i < g_abstract.n; ++i) {
    if (g_abstract.held[i].fd != fd)
      continue;
    CloseHandle(g_abstract.held[i].ev);
    g_abstract.held[i] = g_abstract.held[--g_abstract.n];
    break;
  }
  abstract_unlock();
}

/**
 * Reads back the abstract name whose hashed file is path16 into a
 * sockaddr_un at addr, whose size is in *addrsize; false when it isn't
 * one of ours.
 */
textwindows bool __unix_abstract_name_nt(const char16_t *path16, void *addr,
                                         uint32_t *addrsize,
                                         uint32_t addrcapacity) {
  size_t dirlen;
  if (!abstract_dir(path16, &dirlen))
    return false;
  char16_t side[PATH_MAX];
  abstract_side(path16, side);
  int64_t fh = CreateFile(side, kNtGenericRead,
                          kNtFileShareRead | kNtFileShareWrite |
                              kNtFileShareDelete,
                          0, kNtOpenExisting, kNtFileAttributeNormal, 0);
  if (fh == -1)
    return false;
  uint32_t off = offsetof(struct sockaddr_un, sun_path), got = 0;
  char name[sizeof(((struct sockaddr_un *)0)->sun_path)];
  bool ok = ReadFile(fh, name, sizeof(name), &got, 0);
  CloseHandle(fh);
  if (!ok)
    return false;
  if (addrcapacity > sizeof(struct sockaddr_un))
    addrcapacity = sizeof(struct sockaddr_un);
  if (addrcapacity < off)
    return false;
  uint32_t n = MIN(got, addrcapacity - off);
  memcpy((char *)addr + off, name, n);
  *addrsize = off + got;
  return true;
}

/**
 * Binds a unix socket to an abstract name made up for it, five hex
 * digits as linux picks them, when bind() was given just the family.
 */
textwindows int __unix_autobind_nt(struct Fd *f) {
  struct sockaddr_un sun = {AF_UNIX};
  for (int tries = 0; tries < 256; ++tries) {
    uint32_t r = _rand64() & 0xfffff;
    for (int i = 0; i < 5; ++i)
      sun.sun_path[1 + i] = "0123456789abcdef"[(r >> (16 - 4 * i)) & 15];
    int rc = sys_bind_nt(f, &sun, offsetof(struct sockaddr_un, sun_path) + 6);
    if (rc != -1 || errno != EADDRINUSE)
      return rc;
  }
  return eaddrinuse();
}

#endif /* SupportsWindows() */
