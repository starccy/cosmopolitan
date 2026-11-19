#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/errno.h"
#include "libc/intrin/fds.h"
#include "libc/macros.h"
#include "libc/mem/mem.h"
#include "libc/sock/internal.h"
#include "libc/sock/struct/msghdr.h"
#include "libc/sock/struct/sockaddr.internal.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/msg.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/errfuns.h"
#include "libc/thread/thread.h"

// MSG_PEEK on an AF_UNIX socket on xnu: the kernel hands back an
// SCM_RIGHTS control with no descriptors made of it, and nothing about
// the message tells how many it carries. linux makes new descriptors
// for a peek just as for a receive. so a peek that meets rights takes
// the message off the queue, with its descriptors, and keeps it here;
// the receives that follow are served from it first: a peek with
// copies of the descriptors, a receive with the descriptors themselves,
// after which the rest of a stream's message is plain data
//
// a datagram or seqpacket message kept is one receive; a stream's is
// taken by as many as it needs. what's kept is readable, which poll()
// and FIONREAD are told; the kernel has no part in it

#define XNU_SOL_SOCKET  0xffff
#define XNU_SCM_RIGHTS  1
#define XNU_MSG_TRUNC   0x10
#define XNU_MSG_CTRUNC  0x20
#define XNU_SO_NREAD    0x1020

struct Peeked {
  struct Peeked *next;
  int fd;
  int64_t ino;
  bool packet;
  int credfrom;
  int nfds;
  int *fds;
  uint32_t namelen;
  char name[128];
  size_t len, pos;
  char *data;
};

static struct {
  atomic_int lock;
  struct Peeked *head;
} g_peek;

static void Lock(void) {
  while (atomic_exchange_explicit(&g_peek.lock, 1, memory_order_acquire))
    pthread_pause_np();
}

static void Unlock(void) {
  atomic_store_explicit(&g_peek.lock, 0, memory_order_release);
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

static void Free(struct Peeked *p) {
  int e = errno;
  for (int i = 0; i < p->nfds; ++i)
    sys_close(p->fds[i]);
  errno = e;
  free(p->fds);
  free(p->data);
  free(p);
}

// under the lock: the message kept for fd, dropping one left on a
// number the kernel has since given to something else
static struct Peeked **Of(int fd) {
  for (struct Peeked **pp = &g_peek.head; *pp;) {
    struct Peeked *p = *pp;
    if (p->fd != fd) {
      pp = &p->next;
      continue;
    }
    if (Inode(fd) == p->ino)
      return pp;
    *pp = p->next;
    Free(p);
  }
  return 0;
}

static void Mark(int fd, bool on) {
  if (fd >= 0 && fd < __get_pib()->fds.n)
    __get_pib()->fds.p[fd].xnupeeked = on;
}

/**
 * Whether a receive on fd has a message kept here to take first.
 */
bool __xnu_peek_pending(int fd) {
  if (fd < 0 || fd >= __get_pib()->fds.n || !__get_pib()->fds.p[fd].xnupeeked)
    return false;
  Lock();
  bool has = !!Of(fd);
  Unlock();
  if (!has)
    Mark(fd, false);
  return has;
}

/**
 * How many bytes are kept for fd, -1 for none.
 */
int __xnu_peek_bytes(int fd) {
  int n = -1;
  if (fd < 0 || fd >= __get_pib()->fds.n || !__get_pib()->fds.p[fd].xnupeeked)
    return -1;
  Lock();
  struct Peeked **pp = Of(fd);
  if (pp)
    n = (*pp)->len - (*pp)->pos;
  Unlock();
  return n;
}

/**
 * Drops what's kept for fd, which is closing: the descriptors on it
 * go with it, as the kernel's would.
 */
void __xnu_peek_drop(int fd) {
  Lock();
  struct Peeked **pp = Of(fd);
  if (pp) {
    struct Peeked *p = *pp;
    *pp = p->next;
    Free(p);
  }
  Unlock();
  Mark(fd, false);
}

/**
 * Whether a host control buffer a MSG_PEEK filled carries rights.
 */
bool __xnu_peek_rights(const void *control, uint32_t len) {
  const char *p = control;
  for (uint32_t r = 0; r + 12 <= len;) {
    uint32_t clen;
    int32_t level, type;
    memcpy(&clen, p + r, 4);
    memcpy(&level, p + r + 4, 4);
    memcpy(&type, p + r + 8, 4);
    if (clen < 12 || clen > len - r)
      break;
    if (level == XNU_SOL_SOCKET && type == XNU_SCM_RIGHTS && clen > 12)
      return true;
    r += (clen + 3) & ~3u;
  }
  return false;
}

// the descriptors in a host control buffer, which it's left without
static int TakeFds(char *control, uint32_t *len, int **fds) {
  int n = 0;
  uint32_t r = 0, w = 0;
  *fds = 0;
  while (r + 12 <= *len) {
    uint32_t clen;
    int32_t level, type;
    memcpy(&clen, control + r, 4);
    memcpy(&level, control + r + 4, 4);
    memcpy(&type, control + r + 8, 4);
    if (clen < 12 || clen > *len - r)
      break;
    uint32_t step = MIN((clen + 3) & ~3u, *len - r);
    if (level == XNU_SOL_SOCKET && type == XNU_SCM_RIGHTS) {
      int k = (clen - 12) / 4;
      int *more = realloc(*fds, (n + k) * sizeof(int));
      if (more) {
        memcpy(more + n, control + r + 12, k * sizeof(int));
        *fds = more;
        n += k;
      } else {
        for (int i = 0; i < k; ++i)
          sys_close(((int *)(control + r + 12))[i]);
      }
    } else {
      memmove(control + w, control + r, step);
      w += step;
    }
    r += step;
  }
  *len = w;
  return n;
}

static ssize_t Serve(struct Peeked *p, int fd, int flags, struct XnuIo *io);

/**
 * Drops the rights a MSG_PEEK handed back in a host control buffer,
 * which stand for no descriptors, leaving MSG_CTRUNC as if they
 * hadn't fit.
 */
void __xnu_peek_strip(struct msghdr *m) {
  uint32_t len = (uint32_t)m->msg_controllen;
  uint64_t hflags = m->msg_controllen >> 32;
  int *fds;
  if (TakeFds(m->msg_control, &len, &fds)) {
    free(fds);
    hflags |= XNU_MSG_CTRUNC;
  }
  m->msg_controllen = len | (hflags << 32);
}

/**
 * Takes the message at the head of fd's queue, which a MSG_PEEK just
 * found rights on, and serves the peek from what was taken. Returns -1
 * when nothing could be taken, the peek's own result then standing.
 */
ssize_t __xnu_peek_take(int fd, int flags, struct XnuIo *io) {
  int avail = 0;
  uint32_t n = sizeof(avail);
  if (sys_getsockopt(fd, XNU_SOL_SOCKET, XNU_SO_NREAD, &avail, &n) == -1)
    avail = 0;
  size_t room = MAX(avail, 1);
  struct Peeked *p = calloc(1, sizeof(*p));
  if (!p)
    return enomem();
  if (!(p->data = malloc(room))) {
    free(p);
    return enomem();
  }
  alignas(8) char own[2048];
  struct iovec iov = {p->data, room};
  struct msghdr m = {.msg_name = p->name,
                     .msg_namelen = sizeof(p->name),
                     .msg_iov = &iov,
                     .msg_iovlen = 1,
                     .msg_control = own,
                     .msg_controllen = sizeof(own)};
  ssize_t rc = __xnu_unix_recvmsg(fd, &m, MSG_DONTWAIT);
  if (rc == -1) {
    free(p->data);
    free(p);
    return -1;
  }
  p->fd = fd;
  p->ino = Inode(fd);
  p->len = rc;
  p->namelen = m.msg_namelen;
  uint32_t ctl = (uint32_t)m.msg_controllen;
  p->nfds = TakeFds(own, &ctl, &p->fds);
  p->packet = !(SOCK_STREAM == __xnu_sock_type(fd)) || __xnu_unix_seq(fd);
  p->credfrom =
      fd >= 0 && fd < __get_pib()->fds.n ? __get_pib()->fds.p[fd].credfrom : 0;
  Lock();
  struct Peeked **pp = Of(fd);
  if (pp) {
    // one was kept while this was taken: the newer goes behind it
    p->next = (*pp)->next;
    (*pp)->next = p;
    p = *pp;
  } else {
    p->next = g_peek.head;
    g_peek.head = p;
  }
  Mark(fd, true);
  ssize_t r = Serve(p, fd, flags, io);
  Unlock();
  return r;
}

/**
 * Serves a receive on fd from the message kept for it.
 */
ssize_t __xnu_peek_serve(int fd, int flags, struct XnuIo *io) {
  Lock();
  struct Peeked **pp = Of(fd);
  if (!pp) {
    Unlock();
    Mark(fd, false);
    return -2;
  }
  ssize_t r = Serve(*pp, fd, flags, io);
  Unlock();
  return r;
}

// under the lock
static ssize_t Serve(struct Peeked *p, int fd, int flags, struct XnuIo *io) {
  struct msghdr *um = io->msg;
  const struct iovec *iov = um ? um->msg_iov : io->iov;
  int n = um ? (int)(uint32_t)um->msg_iovlen : io->iovlen;
  bool peek = flags & MSG_PEEK;
  size_t left = p->len - p->pos, at = 0;
  for (int i = 0; i < n && at < left; ++i) {
    size_t c = MIN(iov[i].iov_len, left - at);
    memcpy(iov[i].iov_base, p->data + p->pos + at, c);
    at += c;
  }
  size_t take = at;
  int hflags = 0;
  if (p->packet && take < left)
    hflags |= XNU_MSG_TRUNC;
  // the sender's name
  if (um && um->msg_name) {
    memcpy(um->msg_name, p->name, MIN(um->msg_namelen, p->namelen));
    um->msg_namelen = p->namelen;
  } else if (io->addr && io->addrsize) {
    memcpy(io->addr, p->name, MIN(*io->addrsize, p->namelen));
    *io->addrsize = p->namelen;
  }
  // the descriptors: copies for a peek, these for a receive. what
  // doesn't fit the control buffer is lost, as linux loses it, and a
  // receive without one drops them
  uint32_t ctl = 0;
  if (p->nfds) {
    uint32_t cap = um ? (uint32_t)um->msg_controllen : 0;
    int k = um && um->msg_control && cap >= 12 ? MIN(p->nfds, (int)((cap - 12) / 4))
                                               : 0;
    if (k < p->nfds)
      hflags |= XNU_MSG_CTRUNC;
    if (k) {
      char *c = um->msg_control;
      uint32_t clen = 12 + 4 * k;
      int32_t level = XNU_SOL_SOCKET, type = XNU_SCM_RIGHTS;
      memcpy(c, &clen, 4);
      memcpy(c + 4, &level, 4);
      memcpy(c + 8, &type, 4);
      int e = errno;
      for (int i = 0; i < k; ++i) {
        int v = peek ? sys_dup(p->fds[i]) : p->fds[i];
        memcpy(c + 12 + 4 * i, &v, 4);
      }
      errno = e;
      ctl = clen;
    }
    if (!peek) {
      int e = errno;
      for (int i = k; i < p->nfds; ++i)
        sys_close(p->fds[i]);
      errno = e;
      p->nfds = 0;
    }
  }
  if (um)
    um->msg_controllen = ctl | ((uint64_t)hflags << 32);
  if (fd >= 0 && fd < __get_pib()->fds.n)
    __get_pib()->fds.p[fd].credfrom = p->credfrom;
  ssize_t rc = p->packet && (flags & MSG_TRUNC) ? (ssize_t)left : (ssize_t)take;
  if (!peek) {
    p->pos += p->packet ? left : take;
    if (p->pos >= p->len) {
      for (struct Peeked **pp = &g_peek.head; *pp; pp = &(*pp)->next)
        if (*pp == p) {
          *pp = p->next;
          break;
        }
      Free(p);
      Mark(fd, false);
    }
  }
  return rc;
}
