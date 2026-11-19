#include "libc/calls/internal.h"
#include "libc/calls/sig.internal.h"
#include "libc/calls/calls.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/consts/fio.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/sock/epoll.h"
#include "libc/sysv/consts/shut.h"
#include "libc/sysv/consts/sicode.h"
#include "libc/sysv/consts/sig.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/weaken.h"
#include "libc/calls/struct/iovec.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/peer.internal.h"
#include "libc/intrin/pgrp.h"
#include "libc/mem/mem.h"
#include "libc/nt/enum/processaccess.h"
#include "libc/nt/files.h"
#include "libc/nt/enum/accessmask.h"
#include "libc/nt/enum/fileinfobyhandleclass.h"
#include "libc/nt/events.h"
#include "libc/nt/process.h"
#include "libc/nt/runtime.h"
#include "libc/nt/struct/iovec.h"
#include "libc/nt/struct/overlapped.h"
#include "libc/nt/winsock.h"
#include "libc/sock/internal.h"
#include "libc/nt/ipc.h"
#include "libc/nt/nt/file.h"
#include "libc/nt/enum/fileinformationclass.h"
#include "libc/nt/struct/filepipelocalinformation.h"
#include "libc/nt/struct/iostatusblock.h"
#include "libc/sysv/consts/poll.h"
#include "libc/sock/struct/pollfd.h"
#include "libc/macros.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/calls/struct/iovec.internal.h"
#include "libc/sock/struct/cmsghdr.h"
#include "libc/sock/struct/msghdr.h"
#include "libc/sock/struct/ucred.h"
#include "libc/cosmotime.h"
#include "libc/nt/errors.h"
#include "libc/nt/synchronization.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/msg.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/scm.h"
#include "libc/calls/struct/timeval.h"
#include "libc/cosmotime.h"
#include "libc/sysv/consts/so.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/consts/sol.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#if SupportsWindows()

#define MSGPIPE_BUFSIZE 212992  // linux's default socket buffer

__msabi extern typeof(__sys_ioctlsocket_nt) *const __imp_ioctlsocket;

/**
 * @fileoverview SCM_RIGHTS over AF_UNIX sockets on Windows.
 *
 * NT has no ancillary data. A message that carries descriptors goes out
 * as a frame in the byte stream: a 16 byte magic, the count, then one
 * entry per descriptor holding a handle that was already duplicated into
 * the receiving process (SIO_AF_UNIX_GETPEERPID names it), followed by
 * the message bytes in the same WSASend. Every receive on such a socket
 * looks for the magic, pulls frames out of the data before it reaches
 * the caller, installs the handles in the descriptor table and queues
 * the new numbers on the socket until a recvmsg() with a control buffer
 * takes them.
 *
 * When the peer is this very process, as with a socketpair() whose other
 * end may since have gone to a child, the receiver can't be known. Then
 * the handles stay in the sender and the frame names it as their source;
 * a receiver in another process takes them over from there, closing the
 * sender's copies. A socket that travels this way arrives as a plain
 * handle, which sends and receives but which WSAPoll() doesn't know.
 *
 * SOCK_DGRAM and SOCK_SEQPACKET pairs are message mode named pipes on NT
 * (socketpair-nt.c), where one message is one write. Their frame goes in
 * front of the data in the same message, and reads look for it there.
 *
 * A SOCK_SEQPACKET socket made by socket() is a stream socket underneath
 * (afunix has no other kind) on which every message is a frame, with or
 * without descriptors, and a receive takes one frame: what doesn't fit
 * is dropped and reported as MSG_TRUNC, as linux does.
 *
 * The sender of what a receive returns, for SO_PASSCRED: a socket comes
 * from a process (Fd::credpid), the one that made it or accepted it. A
 * peer's SIO_AF_UNIX_GETPEERPID names that process, and for a pair it's
 * the one that called socketpair(). Anyone else, a fork()ed child say,
 * puts a frame with its pid in front of each message it sends, but only
 * to a receiver that turned SO_PASSCRED on, since a host program at the
 * other end would take the frame for data. The receiver says so with a
 * named event under a key both ends work out: the pipe's name for a
 * pair, the two addresses of a stream socket.
 */

#define SIO_AF_UNIX_GETPEERPID 0x58000100u
#define SCM_MAX_FD             253
#define SCM_MAGIC_LEN          16

static const unsigned char kScmMagic[SCM_MAGIC_LEN] = {
    0xC0, 0x5E, 0x0F, 0xD5, 'c', 'o', 's', 'm', 'o', '.', 's', 'c', 'm', 0x01, 0xF3, 0x9A};

struct ScmHead {
  unsigned char magic[SCM_MAGIC_LEN];
  uint32_t nfds;
  uint32_t datalen;
  uint32_t srcpid;  // 0 when the handles are already the receiver's
  int32_t credpid;  // the sending process when it isn't the usual one
};

struct ScmEntry {
  int64_t handle;
  int32_t kind;
  uint32_t flags;
  uint32_t mode;
  int32_t family;
  int32_t type;
  int32_t protocol;
  uint32_t evflags;
  int64_t offset;  // file position at the time of sending
  uint64_t peerid;   // unix stream: the page shared with its other end
  int64_t peersect;  // its section handle in the receiver
  int32_t peerend;
  int32_t pidfd;  // a pidfd's process, see pidfd-nt.c
  // what the sender's descriptor knew about its socket
  int8_t connecting;
  int8_t shut;
  int8_t listening;
  int8_t syncio;  // a file's, see __nt_syncio()
};

struct ScmQueue {
  int n;
  int cap;
  int fds[];
};

struct ScmRecvArgs {
  struct NtIovec iov;
};

textwindows bool __scm_stream_nt(struct Fd *f) {
  return f->kind == kFdSocket && f->family == AF_UNIX &&
         (f->type == SOCK_STREAM || f->type == SOCK_SEQPACKET);
}

// a socket() made SOCK_SEQPACKET, framed on a stream
textwindows bool __scm_seqpacket_nt(struct Fd *f) {
  return f->kind == kFdSocket && f->family == AF_UNIX &&
         f->type == SOCK_SEQPACKET;
}

textwindows static int ScmRecvStart(int64_t handle, struct NtOverlapped *overlap,
                                    uint32_t *flags, void *arg) {
  struct ScmRecvArgs *args = arg;
  return WSARecv(handle, &args->iov, 1, 0, flags, overlap, 0);
}

// pulls exactly n bytes out of the socket
textwindows static int ScmRecvAll(int64_t handle, void *buf, size_t n,
                                  uint64_t waitmask) {
  char *p = buf;
  while (n) {
    struct ScmRecvArgs args = {{n, p}};
    ssize_t got = __winsock_block(handle, 0, false, 0, waitmask, ScmRecvStart,
                                  &args);
    if (got == -1)
      return -1;
    if (!got)
      return econnreset();
    p += got;
    n -= got;
  }
  return 0;
}

// looks at the first n queued bytes without taking them. a frame is
// sent in one WSASend but a receive that was already pending completes
// as soon as the first bytes land, so when what is there so far looks
// like the start of the magic this waits up to `waitms` for the rest
// before calling it data. Returns how many bytes were peeked, or -1
textwindows static ssize_t ScmPeek(int64_t handle, void *buf, size_t n,
                                   int waitms, uint64_t waitmask) {
  ssize_t got = 0;
  struct timespec deadline =
      timespec_add(timespec_mono(), timespec_frommillis(waitms));
  for (;;) {
    if (__winsock_recv_ready(handle, MSG_PEEK)) {
      struct ScmRecvArgs args = {{n, buf}};
      got = __winsock_block(handle, __msg2host(MSG_PEEK), true, 0, waitmask,
                            ScmRecvStart, &args);
      if (got == -1) {
        if (errno != EAGAIN)
          return -1;
        got = 0;
      }
      if ((size_t)got == n)
        return got;
      if (got && memcmp(buf, kScmMagic, got))
        return got;  // not a frame, no point waiting
    }
    if (timespec_cmp(timespec_mono(), deadline) >= 0)
      return got;
    SleepEx(1, false);
  }
}

textwindows static size_t ScmCopyOut(const struct iovec *, size_t,
                                     const unsigned char *, size_t);

struct ScmRecvIov {
  const struct iovec *iov;
  size_t iovlen;
  struct NtIovec iovnt[16];
};

textwindows static int ScmRecvIovStart(int64_t handle,
                                       struct NtOverlapped *overlap,
                                       uint32_t *flags, void *arg) {
  struct ScmRecvIov *a = arg;
  return WSARecv(handle, a->iovnt, __iovec2nt(a->iovnt, a->iov, a->iovlen), 0,
                 flags, overlap, 0);
}

// the bytes a receive landed in the caller's iovecs, seen as one buffer

textwindows static unsigned char *ViewPtr(const struct iovec *iov, size_t iovlen,
                                          size_t off, size_t *run) {
  for (size_t i = 0; i < iovlen; ++i) {
    if (off < iov[i].iov_len) {
      *run = iov[i].iov_len - off;
      return (unsigned char *)iov[i].iov_base + off;
    }
    off -= iov[i].iov_len;
  }
  *run = 0;
  return 0;
}

// the leading n bytes of the caller's buffers as an iovec array of
// their own, so a receive can be told where to stop
textwindows static size_t ViewTrim(const struct iovec *iov, size_t iovlen,
                                   size_t n, struct iovec out[16]) {
  size_t k = 0;
  for (size_t i = 0; i < iovlen && k < 16 && n; ++i) {
    if (!iov[i].iov_len)
      continue;
    out[k].iov_base = iov[i].iov_base;
    out[k].iov_len = iov[i].iov_len < n ? iov[i].iov_len : n;
    n -= out[k].iov_len;
    ++k;
  }
  return k;
}

// finds the magic at or after `from`; a tail that matches only the
// start of the magic is reported through *partial
textwindows static ssize_t ViewFind(const struct iovec *iov, size_t iovlen,
                                    size_t total, size_t from, size_t *partial) {
  *partial = 0;
  size_t off = from;
  while (off < total) {
    size_t run;
    unsigned char *p = ViewPtr(iov, iovlen, off, &run);
    if (run > total - off)
      run = total - off;
    unsigned char *q = memchr(p, kScmMagic[0], run);
    if (!q) {
      off += run;
      continue;
    }
    off += q - p;
    size_t avail = total - off;
    size_t k = avail < SCM_MAGIC_LEN ? avail : SCM_MAGIC_LEN;
    size_t j;
    for (j = 1; j < k; ++j) {
      size_t r;
      if (*ViewPtr(iov, iovlen, off + j, &r) != kScmMagic[j])
        break;
    }
    if (j == SCM_MAGIC_LEN)
      return off;
    if (j == k) {
      *partial = k;
      return -1;
    }
    ++off;
  }
  return -1;
}

// a handle the frame carries, made ours. `src` is the sending process
// when the handles are still in it
textwindows static int64_t ScmTake(int64_t src, int64_t h) {
  int64_t mine;
  if (!src)
    return h;
  if (!DuplicateHandle(src, h, GetCurrentProcess(), &mine, 0, false,
                       kNtDuplicateSameAccess | kNtDuplicateCloseSource))
    return -1;
  return mine;
}

// a copy of a handle the frame carries, which stays in the frame
textwindows static int64_t ScmCopy(int64_t src, int64_t h) {
  int64_t mine;
  if (!DuplicateHandle(src ? src : GetCurrentProcess(), h, GetCurrentProcess(),
                       &mine, 0, false, kNtDuplicateSameAccess))
    return -1;
  return mine;
}

// installs a frame's descriptors on f. with `copy` the frame keeps its
// handles, for MSG_PEEK
textwindows static void ScmInstall(struct Fd *f, uint32_t n,
                                   const struct ScmEntry *e,
                                   const struct NtWsaProtocolInfo *pi,
                                   uint32_t srcpid, bool copy) {
  int64_t src = 0;
  bool ours = !srcpid || srcpid == GetCurrentProcessId();
  if (!ours && !(src = OpenProcess(kNtProcessDupHandle, false, srcpid)))
    return;  // the sender is gone and its handles with it
  struct ScmQueue *q = f->scm;
  if (!q || q->n + n > q->cap) {
    int cap = (q ? q->cap : 0) + n + 8;
    struct ScmQueue *nq = realloc(q, sizeof(*q) + cap * sizeof(int));
    if (!nq) {
      for (uint32_t i = 0; i < n && !copy; ++i)
        if (e[i].handle) {
          if (src)
            DuplicateHandle(src, e[i].handle, 0, 0, 0, false,
                            kNtDuplicateCloseSource);
          else
            CloseHandle(e[i].handle);
        }
      if (src)
        CloseHandle(src);
      return;
    }
    if (!q)
      nq->n = 0;
    nq->cap = cap;
    f->scm = q = nq;
  }
  uint32_t sk = 0;
  for (uint32_t i = 0; i < n; ++i) {
    int64_t handle;
    if (e[i].kind == kFdSocket && ours) {
      // a socket travels as a WSAPROTOCOL_INFO blob so the receiver's
      // winsock provider knows it; a raw DuplicateHandle would let
      // recv/send through but leave WSAPoll() answering ENOTSOCK
      handle = WSASocket(-1, -1, -1, &pi[sk++], 0, kNtWsaFlagOverlapped);
      if (e[i].handle && !copy)
        CloseHandle(e[i].handle);  // the raw copy kept for other takers
      if (handle == -1)
        continue;
    } else {
      if (e[i].kind == kFdSocket)
        ++sk;
      if ((handle = copy ? ScmCopy(src, e[i].handle)
                         : ScmTake(src, e[i].handle)) == -1)
        continue;
      // the sender made the blob for itself, and the handle the blob
      // names stays open there until it's closed from here
      if (e[i].kind == kFdSocket && src && !copy)
        DuplicateHandle(src, pi[sk - 1].dwProviderReserved, 0, 0, 0, false,
                        kNtDuplicateCloseSource);
    }
    int fd = __reservefd(-1);
    if (fd == -1) {
      if (e[i].kind == kFdSocket)
        CloseHandle(handle);
      else
        CloseHandle(handle);
      continue;
    }
    struct Fd *g = __get_pib()->fds.p + fd;
    if (e[i].kind == kFdSocket)
      __sock_foreign_nt = true;
    g->flags = e[i].flags & ~O_CLOEXEC;
    g->mode = e[i].mode;
    g->handle = handle;
    g->family = e[i].family;
    g->type = e[i].type;
    g->protocol = e[i].protocol;
    g->evflags = e[i].evflags;
    g->xnupidfd = e[i].pidfd;
    g->connecting = e[i].connecting;
    g->shut = e[i].shut;
    g->listening = e[i].listening;
    g->was_created_during_vfork = __vforked;
    if (e[i].peersect) {
      int64_t ps = copy ? ScmCopy(src, e[i].peersect)
                        : ScmTake(src, e[i].peersect);
      if (ps != -1) {
        __peer_adopt_nt(g, e[i].peerid, ps, e[i].peerend);
        // a peeked install is one more holder than the frame counted
        if (copy)
          __peer_ref_nt(g);
      }
    }
    if (e[i].kind == kFdFile) {
      __fds_lock();
      g->cursor = __cursor_new();
      __fds_unlock();
      if (g->cursor) {
        g->cursor->shared->pointer = e[i].offset;
        g->cursor->shared->cursorio = e[i].syncio == 2;
      }
      g->syncio = e[i].syncio;
    }
    g->kind = e[i].kind;
    q->fds[q->n++] = fd;
  }
  if (src)
    CloseHandle(src);
}

// consumes a frame that sits at the front of the queue and installs
// its descriptors. returns how many data bytes belong to the message,
// whose sender it notes for SO_PASSCRED, and how many descriptors it
// carried through *nfds
textwindows static ssize_t ScmTakeFrame(struct Fd *f, uint64_t waitmask,
                                        uint32_t *nfds) {
  struct ScmHead head;
  if (ScmRecvAll(f->handle, &head, sizeof(head), waitmask) == -1)
    return -1;
  f->credfrom = head.credpid;
  f->credleft = head.datalen;
  *nfds = head.nfds;
  if (head.nfds > SCM_MAX_FD)
    return eproto();
  if (head.nfds) {
    size_t elen = head.nfds * sizeof(struct ScmEntry);
    struct ScmEntry *ents = malloc(elen);
    if (!ents)
      return enomem();
    if (ScmRecvAll(f->handle, ents, elen, waitmask) == -1) {
      free(ents);
      return -1;
    }
    uint32_t nsock = 0;
    for (uint32_t i = 0; i < head.nfds; ++i)
      nsock += ents[i].kind == kFdSocket;
    struct NtWsaProtocolInfo *pi = 0;
    if (nsock) {
      if (!(pi = malloc(nsock * sizeof(*pi)))) {
        free(ents);
        return enomem();
      }
      if (ScmRecvAll(f->handle, pi, nsock * sizeof(*pi), waitmask) == -1) {
        free(pi);
        free(ents);
        return -1;
      }
    }
    ScmInstall(f, head.nfds, ents, pi, head.srcpid, false);
    free(pi);
    free(ents);
  }
  return head.datalen;
}

// what's queued, peeked into the caller's buffers; -1 w/ errno, 0 at
// end of file, which is ECONNRESET once after a close with data unread
textwindows static ssize_t ScmPeekInto(struct Fd *f, const struct iovec *iov,
                                       size_t iovlen, uint32_t pflags,
                                       bool nonblock, uint64_t waitmask) {
  struct ScmRecvIov args = {iov, iovlen};
  ssize_t got = __winsock_block(f->handle, pflags, nonblock, f->rcvtimeo,
                                waitmask, ScmRecvIovStart, &args);
  if (got == -1 && errno == kNtErrorHandleEof)
    got = 0;
  if (got == -1 && errno == ECONNRESET)
    f->peergone = true;  // reported once, then end of file, as on linux
  if (!got && (__peer_clear_other_nt(f, 4) & 4))
    return econnreset();
  return got;
}

// the rest of a SOCK_SEQPACKET message, thrown away
textwindows static void ScmDrain(struct Fd *f, uint64_t waitmask) {
  char drop[512];
  while (f->credleft) {
    size_t k = MIN(f->credleft, sizeof(drop));
    if (ScmRecvAll(f->handle, drop, k, waitmask) == -1)
      break;
    f->credleft -= k;
  }
}

// a receive into no room takes the descriptors of a message at the
// front of the queue and nothing else, on SOCK_SEQPACKET the whole
// message, cut to nothing; an empty queue is waited for like any
textwindows static ssize_t ScmRecvNothing(struct Fd *f, uint32_t flags,
                                          bool nonblock, uint64_t waitmask) {
  bool peek = flags & MSG_PEEK;
  bool seq = f->type == SOCK_SEQPACKET;
  // the wait is a receive of its own so that a handler with SA_RESTART
  // restarts it, as linux does, rather than the EINTR a poll would give
  while (!__winsock_recv_ready(f->handle, flags)) {
    char b;
    if (nonblock)
      return eagain();
    struct ScmRecvArgs args = {{1, &b}};
    ssize_t n = __winsock_block(f->handle, __msg2host(MSG_PEEK), false,
                                f->rcvtimeo, waitmask, ScmRecvStart, &args);
    if (n == -1)
      return -1;
    if (!n)
      return 0;
  }
  unsigned char magic[SCM_MAGIC_LEN];
  ssize_t n = ScmPeek(f->handle, magic, SCM_MAGIC_LEN, 20, waitmask);
  if (n == -1)
    return -1;
  ssize_t msglen = 0;
  if (!f->credleft && (size_t)n == SCM_MAGIC_LEN &&
      !memcmp(magic, kScmMagic, SCM_MAGIC_LEN)) {
    if (peek) {
      // the frame stays; its head says how long the message is
      struct ScmHead head;
      if (ScmPeek(f->handle, &head, sizeof(head), 20, waitmask) ==
          sizeof(head))
        msglen = head.datalen;
    } else {
      uint32_t nfds;
      if ((msglen = ScmTakeFrame(f, waitmask, &nfds)) == -1)
        return -1;
      if (seq)
        ScmDrain(f, waitmask);
    }
    if (seq)
      f->msgtrunc = msglen > 0;
  } else if (f->credleft) {
    msglen = f->credleft;
    if (seq && !peek) {
      ScmDrain(f, waitmask);
      f->msgtrunc = true;
    }
  }
  // MSG_TRUNC answers with the message's length on SOCK_SEQPACKET
  return seq && (flags & MSG_TRUNC) ? msglen : 0;
}

// a MSG_PEEK receive: what's queued is peeked into a buffer of our own,
// with room for the heads of a few messages past the caller's, and
// looked over the way the taking receive would walk it, so it ends
// where that one will. A frame at the very front comes off the queue
// now, its descriptors kept for the receive that takes the message
// (this one gets copies); a frame further in stays, and only its head
// is taken out of the copy when the message behind it glues on
textwindows static ssize_t ScmRecvPeek(struct Fd *f, const struct iovec *iov,
                                       size_t iovlen, uint32_t flags,
                                       uint32_t pflags, bool nonblock,
                                       size_t room, uint64_t waitmask) {
  bool seq = f->type == SOCK_SEQPACKET;
  ssize_t got, msglen = f->credleft;
  size_t size = room + 8 * sizeof(struct ScmHead);
  unsigned char *buf = malloc(size);
  if (!buf)
    return enomem();
  struct iovec one = {buf, size};
  ssize_t tailgot = -1;
  struct timespec taildeadline = timespec_zero;
again:
  for (;;) {
    if (nonblock && !__winsock_recv_ready(f->handle, flags)) {
      free(buf);
      return eagain();
    }
    if ((got = ScmPeekInto(f, &one, 1, pflags, nonblock, waitmask)) <= 0) {
      free(buf);
      return got;
    }
    if (f->credleft)
      break;
    bool frame = seq;
    if (!seq) {
      size_t k = MIN((size_t)got, SCM_MAGIC_LEN);
      if (!memcmp(buf, kScmMagic, k)) {
        frame = k == SCM_MAGIC_LEN;
        if (!frame) {
          // everything queued so far could be the start of a frame
          unsigned char magic[SCM_MAGIC_LEN];
          ssize_t n = ScmPeek(f->handle, magic, SCM_MAGIC_LEN,
                              k >= 2 ? 200 : 20, waitmask);
          if (n == -1) {
            free(buf);
            return -1;
          }
          frame = (size_t)n == SCM_MAGIC_LEN &&
                  !memcmp(magic, kScmMagic, SCM_MAGIC_LEN);
        }
      }
    }
    if (!frame) {
      f->credfrom = 0;  // plain bytes, from nobody in particular
      break;
    }
    uint32_t nfds;
    ssize_t datalen = ScmTakeFrame(f, waitmask, &nfds);
    if (datalen == -1) {
      free(buf);
      return -1;
    }
    if (!datalen) {
      if (seq) {
        free(buf);
        return 0;  // an empty message
      }
      continue;  // nothing but descriptors
    }
    msglen = datalen;
  }
  size_t have = got;
  if (seq) {
    // one message, cut to the room, with MSG_TRUNC saying how long it was
    size_t want = MIN(MIN(have, f->credleft), room);
    f->msgtrunc = f->credleft > want;
    ScmCopyOut(iov, iovlen, buf, want);
    free(buf);
    return (flags & MSG_TRUNC) ? msglen : (ssize_t)want;
  }
  // walk the rest the way a taking receive would, see __scm_recv_nt
  bool creds = f->passcred;
  int32_t cred = f->credleft ? f->credfrom : 0;
  size_t p = MIN(have, f->credleft);
  // the message whose descriptors wait in the queue is the last one
  if (f->scm && ((struct ScmQueue *)f->scm)->n > 0)
    have = p;
  while (p < have) {
    unsigned char *q = memmem(buf + p, have - p, kScmMagic, SCM_MAGIC_LEN);
    if (!q) {
      // plain bytes to the end, less a tail that could start a frame
      size_t partial = 0;
      for (size_t k = MIN(have - p, SCM_MAGIC_LEN - 1); k > 0; --k)
        if (!memcmp(buf + have - k, kScmMagic, k)) {
          partial = k;
          break;
        }
      // the rest of that frame is given the time ScmPeek() gives it,
      // and a tail nothing follows is plain bytes
      if (partial) {
        struct timespec now = timespec_mono();
        if (got != tailgot) {
          tailgot = got;
          taildeadline =
              timespec_add(now, timespec_frommillis(partial >= 2 ? 200 : 20));
        }
        if (timespec_cmp(now, taildeadline) < 0) {
          SleepEx(1, false);
          goto again;
        }
        partial = 0;
      }
      have = creds && cred ? p : have - partial;
      break;
    }
    size_t at = q - buf;
    if (at > p) {
      // plain bytes before a frame
      if (creds && cred) {
        have = p;
        break;
      }
      p = at;
    }
    // a frame at p: one with descriptors, or from another sender, is
    // left for a receive of its own; a bare head is taken out of the
    // copy and its message glued on
    struct ScmHead head;
    if (have - p < sizeof(head)) {
      have = p;
      break;
    }
    memcpy(&head, buf + p, sizeof(head));
    if (head.nfds || !head.datalen || (creds && head.credpid != cred)) {
      have = p;
      break;
    }
    memmove(buf + p, buf + p + sizeof(head), have - p - sizeof(head));
    have -= sizeof(head);
    p += MIN(head.datalen, have - p);
  }
  have = MIN(have, room);
  ScmCopyOut(iov, iovlen, buf, have);
  free(buf);
  return have;
}

/**
 * Receives from a unix stream socket the way linux delivers it.
 *
 * Linux walks the queue a message at a time: a receive glues messages
 * together until it has what it was asked for, except that it never
 * glues messages from different senders once SO_PASSCRED is on, and
 * it stops after the message whose descriptors it took. The queue is
 * peeked first so nothing past such a boundary leaves the socket. On
 * SOCK_SEQPACKET a receive is one message, whatever fit.
 *
 * @return bytes received, 0 on eof, or -1 w/ errno
 */
textwindows ssize_t __scm_recv_nt(struct Fd *f, const struct iovec *iov,
                                  size_t iovlen, uint32_t flags, bool nonblock,
                                  uint64_t waitmask) {
  bool peek = flags & MSG_PEEK;
  bool seq = f->type == SOCK_SEQPACKET;
  uint32_t pflags =
      __msg2host((flags & ~(MSG_DONTWAIT | MSG_WAITALL | MSG_TRUNC)) | MSG_PEEK);
  uint32_t hflags = __msg2host(
      flags & ~(MSG_DONTWAIT | MSG_WAITALL | MSG_PEEK | MSG_TRUNC));
  if (iovlen > 16)
    iovlen = 16;
  size_t room = __iovec_total(iov, iovlen);
  f->msgtrunc = false;
  // a connection the peer reset reads end of file once that was told
  if (f->peergone)
    return 0;
  if (!room)
    return ScmRecvNothing(f, flags, nonblock, waitmask);
  if (peek)
    return ScmRecvPeek(f, iov, iovlen, flags, pflags, nonblock, room,
                       waitmask);
  bool creds = f->passcred;  // never glue messages from different writers
  bool credset = false;
  // descriptors already queued came off a frame an earlier MSG_PEEK
  // took: this receive is the one that takes them, and ends with their
  // message, as it does with a frame it takes itself
  bool tookfds = f->scm && ((struct ScmQueue *)f->scm)->n > 0;
  int32_t cred = 0;
  size_t copied = 0;
  ssize_t msglen = f->credleft;
  struct iovec rest[16];
  for (;;) {
    const struct iovec *view = iov;
    size_t viewlen = iovlen;
    if (copied) {
      // what's queued already is taken; more isn't waited for
      if (!__winsock_recv_ready(f->handle, flags))
        break;
      viewlen = __iovec_skip(rest, iov, iovlen, copied);
      view = rest;
    } else if (nonblock && !__winsock_recv_ready(f->handle, flags)) {
      return eagain();
    }
    ssize_t got =
        ScmPeekInto(f, view, viewlen, pflags, nonblock || copied, waitmask);
    if (got <= 0) {
      if (copied)
        break;
      return got;
    }
    size_t partial, want = got;
    ssize_t off = -1;
    int32_t segcred = 0;
    if (f->credleft) {
      // the rest of a framed message, from its sender
      want = MIN(want, f->credleft);
      segcred = f->credfrom;
    } else if (seq) {
      off = 0;  // every message is a frame, so what's queued starts with one
    } else {
      off = ViewFind(view, viewlen, got, 0, &partial);
      if (off > 0) {
        want = off;
      } else if (off < 0 && partial) {
        want = got - partial;
        if (!want) {
          // everything queued so far could be the start of a frame
          unsigned char magic[SCM_MAGIC_LEN];
          ssize_t n = ScmPeek(f->handle, magic, SCM_MAGIC_LEN,
                              partial >= 2 ? 200 : 20, waitmask);
          if (n == -1) {
            if (copied)
              break;
            return -1;
          }
          if ((size_t)n == SCM_MAGIC_LEN &&
              !memcmp(magic, kScmMagic, SCM_MAGIC_LEN)) {
            off = 0;
          } else {
            want = got;
          }
        }
      }
    }
    if (off == 0) {
      // a frame at the front. its head says who sent the message, and
      // one from another writer isn't glued on
      struct ScmHead head;
      ssize_t n = ScmPeek(f->handle, &head, sizeof(head), 200, waitmask);
      if (n == -1) {
        if (copied)
          break;
        return -1;
      }
      if (n == sizeof(head) && creds && credset && head.credpid != cred)
        break;
      uint32_t nfds;
      ssize_t datalen = ScmTakeFrame(f, waitmask, &nfds);
      if (datalen == -1) {
        if (copied)
          break;
        return -1;
      }
      if (nfds)
        tookfds = true;
      if (!credset) {
        cred = f->credfrom;
        credset = true;
      }
      msglen = datalen;
      if (!datalen) {
        if (seq)
          return 0;  // an empty message
        continue;    // nothing but descriptors, keep going
      }
      continue;  // its bytes are next, measured by credleft
    }
    // plain bytes, or the rest of a framed message
    if (creds && credset && segcred != cred)
      break;
    if (!credset) {
      cred = segcred;
      credset = true;
    }
    bool inframe = f->credleft > 0;
    if (!inframe)
      f->credfrom = 0;
    struct iovec trim[16];
    struct ScmRecvIov take = {trim, ViewTrim(view, viewlen, want, trim)};
    ssize_t rc = __winsock_block(f->handle, hflags, true, f->rcvtimeo,
                                 waitmask, ScmRecvIovStart, &take);
    if (rc == -1 && errno == kNtErrorHandleEof)
      rc = 0;
    if (rc == -1 && errno == EAGAIN && !copied)
      continue;  // another reader got there first
    if (rc <= 0) {
      if (copied)
        break;
      return rc;
    }
    copied += rc;
    if (inframe)
      f->credleft -= MIN((size_t)rc, f->credleft);
    if (seq) {
      // a message is one receive: the rest of it is thrown away, and
      // MSG_TRUNC answers with the whole message's length
      if (f->credleft) {
        ScmDrain(f, waitmask);
        f->msgtrunc = true;
      }
      if ((flags & MSG_TRUNC) && msglen > (ssize_t)copied)
        return msglen;
      break;
    }
    if ((size_t)rc < want)
      break;  // the queue ran dry partway
    if (inframe && !f->credleft && tookfds)
      break;  // the descriptors' message ends here
    if (copied >= room)
      break;
  }
  return copied;
}

/**
 * The process at the other end: for a stream socket the one the peer
 * comes from, for a pair the one that made it. 0 when there's none.
 */
textwindows int __scm_peer_pid_nt(struct Fd *f) {
  uint32_t pid = 0, br;
  struct Peer *p;
  struct PeerShared *ps;
  // the page says who made the other end, as linux remembers the
  // credentials of a connect() whose process has since gone
  if ((p = __peer_of_nt(f)) && (ps = __peer_shared_nt(p)) &&
      ps->pid[PEER_END_OTHER(f->peerend & 1)])
    return ps->pid[PEER_END_OTHER(f->peerend & 1)];
  // a listener's peer credentials are its own, from listen() on
  if (f->kind == kFdSocket && f->family == AF_UNIX && f->listening)
    return __get_pib()->pid;
  if (__scm_msgpipe_nt(f)) {
    if (f->credpid)
      return f->credpid;
    GetNamedPipeServerProcessId(f->handle, &pid);
  } else if (f->kind == kFdSocket && f->family == AF_UNIX &&
             f->type == SOCK_STREAM) {
    if (WSAIoctl(f->handle, SIO_AF_UNIX_GETPEERPID, 0, 0, &pid, sizeof(pid),
                 &br, 0, 0) == -1)
      pid = 0;
  }
  return pid ? __pid_of_winpid(pid) : 0;
}

/**
 * Hands queued descriptors to a recvmsg() caller through msg_control,
 * after the sender's credentials when SO_PASSCRED asks for them.
 */
textwindows void __scm_take_nt(struct Fd *f, struct msghdr *msg, bool cloexec,
                               bool peek) {
  size_t off = 0;
  // the sender's pid when the message was sent with credentials, else
  // the nobody linux reports for one that wasn't
  if (f->passcred)
    off = __cred_cmsg(msg, f->credfrom);
  struct ScmQueue *q = f->scm;
  if (!q || !q->n) {
    msg->msg_controllen = off;
    return;
  }
  size_t space = msg->msg_controllen - off;
  size_t fit = space >= CMSG_LEN(0) ? (space - CMSG_LEN(0)) / sizeof(int) : 0;
  if (fit > (size_t)q->n)
    fit = q->n;
  if (!fit) {
    msg->msg_controllen = off;
    msg->msg_flags |= MSG_CTRUNC;
    return;
  }
  struct cmsghdr *c = (struct cmsghdr *)((char *)msg->msg_control + off);
  c->cmsg_len = CMSG_LEN(fit * sizeof(int));
  c->cmsg_level = SOL_SOCKET;
  c->cmsg_type = SCM_RIGHTS;
  int *out = (int *)CMSG_DATA(c);
  for (size_t i = 0; i < fit; ++i) {
    if (peek) {
      // MSG_PEEK on a stream hands out copies and keeps the originals
      // for the receive that takes the message
      out[i] = fcntl(q->fds[i], cloexec ? F_DUPFD_CLOEXEC : F_DUPFD, 0);
      continue;
    }
    out[i] = q->fds[i];
    if (cloexec)
      __get_pib()->fds.p[q->fds[i]].flags |= O_CLOEXEC;
  }
  size_t used = CMSG_SPACE(fit * sizeof(int));
  msg->msg_controllen = off + (used <= space ? used : c->cmsg_len);
  if (peek)
    return;
  // the ones that didn't fit are closed, as linux does, with MSG_CTRUNC
  for (size_t i = fit; i < (size_t)q->n; ++i)
    close(q->fds[i]);
  if ((size_t)q->n > fit)
    msg->msg_flags |= MSG_CTRUNC;
  q->n = 0;
}

/**
 * The error a unix stream socket has pending, for SO_ERROR: a listener
 * closed with this connection waiting on it resets the connection on
 * linux, which winsock says only to a receive; it's reported once.
 */
textwindows int __scm_pending_error_nt(struct Fd *f) {
  if (f->peergone || !__winsock_recv_ready(f->handle, 0))
    return 0;
  char b;
  int e = errno, err = 0;
  struct ScmRecvArgs args = {{1, &b}};
  sigset_t m = __sig_block();
  ssize_t n = __winsock_block(f->handle, __msg2host(MSG_PEEK), true, 0, m,
                              ScmRecvStart, &args);
  __sig_unblock(m);
  if (n == -1 && errno == ECONNRESET) {
    f->peergone = true;
    err = ECONNRESET;
  }
  errno = e;
  return err;
}

/**
 * Closes descriptors a message carried that nobody took, as linux does
 * when a receive comes with no control buffer; says whether there were
 * any.
 */
textwindows bool __scm_discard_nt(struct Fd *f) {
  struct ScmQueue *q = f->scm;
  if (!q || !q->n)
    return false;
  for (int i = 0; i < q->n; ++i)
    close(q->fds[i]);
  q->n = 0;
  return true;
}

/**
 * Says how many bytes FIONREAD should report for a unix stream or
 * SOCK_SEQPACKET socket: the first message's own bytes when a frame
 * sits at the front of the queue, not the frame's.
 */
textwindows int __scm_fionread_nt(struct Fd *f, uint32_t *out) {
  uint32_t n = 0;
  if (__imp_ioctlsocket(f->handle, __ioctl2host(FIONREAD), &n) == -1)
    return __winsockerr();
  if (n >= sizeof(struct ScmHead) && !f->credleft) {
    struct ScmHead head;
    sigset_t m = __sig_block();
    ssize_t got = ScmPeek(f->handle, &head, sizeof(head), 0, m);
    __sig_unblock(m);
    if (got == sizeof(head) && !memcmp(head.magic, kScmMagic, SCM_MAGIC_LEN))
      n = f->type == SOCK_SEQPACKET ? head.datalen : n - sizeof(head);
  }
  *out = n;
  return 0;
}

/**
 * Closes descriptors nobody took before the socket went away.
 */
textwindows void __scm_forget_nt(struct Fd *f) {
  struct ScmQueue *q = f->scm;
  if (!q)
    return;
  f->scm = 0;
  for (int i = 0; i < q->n; ++i)
    close(q->fds[i]);
  free(q);
}

textwindows static bool ScmPassable(int fd) {
  if (!__isfdopen(fd))
    return false;
  struct Fd *g = __get_pib()->fds.p + fd;
  switch (g->kind) {
    case kFdFile:
    case kFdConsole:
    case kFdDevNull:
    case kFdDevRandom:
    case kFdEvent:
      return true;
    case kFdSocket:
      return g->family != AF_PACKET;
    default:
      return false;
  }
}

// a SOCK_DGRAM or SOCK_SEQPACKET socketpair end, a message mode pipe
textwindows bool __scm_msgpipe_nt(struct Fd *f) {
  return f->kind == kFdFile && (f->mode & 0170000) == 0140000;
}

// the descriptors a message's SCM_RIGHTS carry, into list; -1 w/ errno
__msabi extern typeof(__sys_getsockname_nt) *const __imp_getsockname;
__msabi extern typeof(__sys_getpeername_nt) *const __imp_getpeername;

// the path in an address winsock gave back, which may be empty
textwindows static size_t ScmSunPath(const char *addr, uint32_t len,
                                     const char **path) {
  *path = addr + 2;
  return len > 2 ? strnlen(addr + 2, len - 2) : 0;
}

textwindows static uint64_t ScmHash(uint64_t h, const void *p, size_t n) {
  for (size_t i = 0; i < n; ++i)
    h = (h ^ ((const unsigned char *)p)[i]) * 0x100000001b3;
  return h;
}

// the event a receiver with SO_PASSCRED makes, see the top of this file
textwindows static bool ScmCredName(struct Fd *f, char16_t name[64]) {
  uint64_t h = 0xcbf29ce484222325;
  if (__scm_msgpipe_nt(f)) {
    struct {
      uint32_t n;
      char16_t s[128];
    } ni;
    if (!GetFileInformationByHandleEx(f->handle, kNtFileNameInfo, &ni,
                                      sizeof(ni)))
      return false;
    h = ScmHash(h, ni.s, ni.n);
  } else {
    char a[128], b[128];
    uint32_t al = sizeof(a), bl = sizeof(b);
    if (__imp_getsockname(f->handle, a, &al))
      al = 0;
    if (__imp_getpeername(f->handle, b, &bl))
      bl = 0;
    const char *pa, *pb;
    size_t na = ScmSunPath(a, al, &pa), nb = ScmSunPath(b, bl, &pb);
    int c = memcmp(pa, pb, MIN(na, nb));
    if (c > 0 || (!c && na > nb)) {
      const char *pt = pa;
      size_t nt = na;
      pa = pb, na = nb;
      pb = pt, nb = nt;
    }
    h = ScmHash(h, pa, na);
    h = ScmHash(h, "", 1);
    h = ScmHash(h, pb, nb);
  }
  static const char16_t kPrefix[] = u"Local\\cosmo.passcred.";
  memcpy(name, kPrefix, sizeof(kPrefix));
  char16_t *p = name + ARRAYLEN(kPrefix) - 1;
  for (int i = 16; i--;)
    *p++ = "0123456789abcdef"[(h >> (i * 4)) & 15];
  *p = 0;
  return true;
}

/**
 * Lets the senders at the other end of f know that it wants to be told
 * who they are, see the top of this file.
 */
textwindows void __scm_passcred_nt(struct Fd *f, bool on) {
  static struct {
    atomic_int lock;
    int n;
    struct {
      uint64_t key;
      int64_t ev;
    } made[64];
  } g;
  char16_t name[64];
  if (__udg_nt(f)) {
    __udg_passcred_nt(f, on);
    return;
  }
  if (!(__scm_msgpipe_nt(f) || __scm_stream_nt(f)))
    return;
  // a sender at the other end looks in the page first
  if (on) {
    __peer_mark_nt(f, 8);
  } else {
    __peer_unmark_nt(f, 8);
  }
  if (!ScmCredName(f, name))
    return;
  uint64_t key = ScmHash(0, name, 64);
  while (atomic_exchange_explicit(&g.lock, 1, memory_order_acquire))
    SleepEx(0, false);
  int have = -1;
  for (int i = 0; i < g.n; ++i)
    if (g.made[i].key == key)
      have = i;
  int64_t ev;
  if (on && have == -1 && g.n < ARRAYLEN(g.made) &&
      (ev = CreateEvent(0, true, false, name))) {
    g.made[g.n].key = key;
    g.made[g.n].ev = ev;
    ++g.n;
  } else if (!on && have != -1) {
    ev = g.made[have].ev;
    g.made[have] = g.made[--g.n];
    CloseHandle(ev);
  }
  atomic_store_explicit(&g.lock, 0, memory_order_release);
}

// this process's pid when its messages need a frame to say who sent
// them: linux records the sender's credentials on a message when
// either end has SO_PASSCRED as it's sent, which the page both ends
// share says, or the event a receiver with no page made
textwindows static int32_t ScmCredPid(struct Fd *f) {
  int pid = __get_pib()->pid;
  if (f->passcred || (__peer_shut_other_nt(f) & 8))
    return pid;
  if (__peer_of_nt(f))
    return 0;
  char16_t name[64];
  int64_t h;
  if (!ScmCredName(f, name) || !(h = OpenEvent(kNtSynchronize, false, name)))
    return 0;
  CloseHandle(h);
  return pid;
}

/**
 * Whether a message sent on f has to carry the sender's credentials.
 */
textwindows bool __scm_cred_wanted_nt(struct Fd *f) {
  return ScmCredPid(f) != 0;
}

textwindows static ssize_t ScmList(const struct msghdr *msg,
                                   int list[SCM_MAX_FD]) {
  size_t n = 0;
  if (!msg->msg_control || !msg->msg_controllen)
    return 0;
  for (struct cmsghdr *c = CMSG_FIRSTHDR(msg); c; c = CMSG_NXTHDR(msg, c)) {
    // the receiver learns who sent anyway, see the top of this file
    if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_CREDENTIALS) {
      if (__cred_check(c) == -1)
        return -1;
      continue;
    }
    if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS ||
        c->cmsg_len < CMSG_LEN(0))
      return einval();
    size_t k = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
    if (n + k > SCM_MAX_FD)
      return einval();
    memcpy(list + n, CMSG_DATA(c), k * sizeof(int));
    n += k;
  }
  for (size_t i = 0; i < n; ++i)
    if (!ScmPassable(list[i]))
      return ebadf();
  return n;
}

/**
 * The pid of an SCM_CREDENTIALS message the sender put in `msg`, 0 for
 * none: linux records credentials a sender names whether or not the
 * receiver asked for them.
 */
textwindows int32_t __scm_creds_in_nt(const struct msghdr *msg) {
  if (!msg->msg_control || !msg->msg_controllen)
    return 0;
  for (struct cmsghdr *c = CMSG_FIRSTHDR(msg); c; c = CMSG_NXTHDR(msg, c)) {
    if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_CREDENTIALS &&
        c->cmsg_len >= CMSG_LEN(sizeof(struct ucred))) {
      struct ucred u;
      memcpy(&u, CMSG_DATA(c), sizeof(u));
      return u.pid;
    }
  }
  return 0;
}


// Builds the head of a frame for n descriptors, made for process pid. When
// that's this process the handles stay ours, see the top of this file.
// Returns 0 or -1 w/ errno
// takes back what a frame that never went out counted for the receiver
textwindows static void ScmUnpeer(struct ScmFrame *fr, struct ScmEntry *ents) {
  for (size_t i = 0; i < fr->made; ++i) {
    struct PeerShared *ps;
    if (!fr->peers[i])
      continue;
    if ((ps = __peer_shared_nt(fr->peers[i])))
      atomic_fetch_sub_explicit(&ps->refs[ents[i].peerend & 1], 1,
                                memory_order_release);
    DuplicateHandle(fr->proc, ents[i].peersect, 0, 0, 0, false,
                    kNtDuplicateCloseSource);
    fr->peers[i] = 0;
  }
}

textwindows static int ScmBuild(struct ScmFrame *fr, const int *list, size_t n,
                                uint32_t pid, size_t datalen, size_t room,
                                int32_t credpid) {
  bool keep = pid == GetCurrentProcessId();
  if (keep) {
    fr->proc = GetCurrentProcess();
  } else if (!(fr->proc = OpenProcess(kNtProcessDupHandle, false, pid))) {
    return __winerr();
  }
  size_t nsock = 0;
  for (size_t i = 0; i < n; ++i)
    nsock += __get_pib()->fds.p[list[i]].kind == kFdSocket;
  fr->hlen = sizeof(struct ScmHead) + n * sizeof(struct ScmEntry) +
             nsock * sizeof(struct NtWsaProtocolInfo);
  fr->made = 0;
  fr->peers = 0;
  if (!(fr->p = malloc(fr->hlen + room)) ||
      !(fr->peers = calloc(n ? n : 1, sizeof(*fr->peers)))) {
    free(fr->p);
    if (!keep)
      CloseHandle(fr->proc);
    return enomem();
  }
  struct ScmHead *head = (struct ScmHead *)fr->p;
  struct ScmEntry *ents = (struct ScmEntry *)(fr->p + sizeof(*head));
  struct NtWsaProtocolInfo *pinfo =
      (struct NtWsaProtocolInfo *)(fr->p + sizeof(*head) +
                                   n * sizeof(struct ScmEntry));
  memcpy(head->magic, kScmMagic, SCM_MAGIC_LEN);
  head->nfds = n;
  head->datalen = datalen;
  head->srcpid = keep ? GetCurrentProcessId() : 0;
  head->credpid = credpid;
  size_t pk = 0;
  for (; fr->made < n; ++fr->made) {
    struct Fd *g = __get_pib()->fds.p + list[fr->made];
    struct ScmEntry *e = ents + fr->made;
    e->handle = 0;
    if (g->kind == kFdSocket) {
      // hand the socket over the winsock way so WSAPoll() works there
      if (WSADuplicateSocket(g->handle, pid, &pinfo[pk++]) == -1) {
        __winsockerr();
        break;
      }
    }
    if (g->kind != kFdSocket || keep) {
      if (!DuplicateHandle(GetCurrentProcess(), g->handle, fr->proc, &e->handle,
                           0, false, kNtDuplicateSameAccess)) {
        __winerr();
        break;
      }
    }
    e->kind = g->kind;
    e->flags = g->flags;
    e->mode = g->mode;
    e->family = g->family;
    e->type = g->type;
    e->protocol = g->protocol;
    e->evflags = g->evflags;
    e->pidfd = g->xnupidfd;
    e->connecting = g->connecting;
    e->shut = g->shut;
    e->listening = g->listening;
    e->syncio = g->kind == kFdFile ? 1 + !__nt_syncio(g) : 0;
    e->offset = g->cursor ? g->cursor->shared->pointer : 0;
    // a descriptor in flight holds its end of the connection open,
    // the way the kernel's reference does on linux
    e->peerid = 0;
    e->peersect = 0;
    e->peerend = 0;
    struct Peer *peer;
    struct PeerShared *ps;
    if ((peer = __peer_of_nt(g)) && (ps = __peer_shared_nt(peer)) &&
        DuplicateHandle(GetCurrentProcess(), peer->sect, fr->proc,
                        &e->peersect, 0, false, kNtDuplicateSameAccess)) {
      e->peerid = peer->id;
      e->peerend = g->peerend & 1;
      atomic_fetch_add_explicit(&ps->refs[e->peerend], 1,
                                memory_order_relaxed);
      fr->peers[fr->made] = peer;
    } else {
      e->peersect = 0;
    }
  }
  if (fr->made < n) {
    int e = errno;
    ScmUnpeer(fr, ents);
    for (size_t i = 0; i < fr->made; ++i)
      if (ents[i].handle)
        DuplicateHandle(fr->proc, ents[i].handle, 0, 0, 0, false,
                        kNtDuplicateCloseSource);
    if (!keep)
      CloseHandle(fr->proc);
    free(fr->p);
    free(fr->peers);
    errno = e;
    return -1;
  }
  return 0;
}

// frees a frame, taking its handles back if it never went out
// the handles of sent frames that stay in this process until their
// receiver takes them, which closes them here. a process on its way out
// waits up to SCM_LINGER_MS for that
#define SCM_KEPT      64
#define SCM_LINGER_MS 250

static struct {
  atomic_int lock;
  uint32_t pid;
  int n;
  int64_t h[SCM_KEPT];
} g_scmkept;

textwindows static void ScmKeep(int64_t h) {
  uint32_t flags;
  while (atomic_exchange_explicit(&g_scmkept.lock, 1, memory_order_acquire))
    SleepEx(0, false);
  if (g_scmkept.pid != GetCurrentProcessId()) {
    g_scmkept.pid = GetCurrentProcessId();
    g_scmkept.n = 0;
  }
  int n = 0;
  for (int i = 0; i < g_scmkept.n; ++i)
    if (GetHandleInformation(g_scmkept.h[i], &flags))
      g_scmkept.h[n++] = g_scmkept.h[i];
  if (n < SCM_KEPT)
    g_scmkept.h[n++] = h;
  g_scmkept.n = n;
  atomic_store_explicit(&g_scmkept.lock, 0, memory_order_release);
}

textwindows void __scm_exit_nt(void) {
  if (!g_scmkept.n || g_scmkept.pid != GetCurrentProcessId())
    return;
  uint64_t start = GetTickCount64();
  for (;;) {
    uint32_t flags;
    bool any = false;
    for (int i = 0; i < g_scmkept.n && !any; ++i)
      any = GetHandleInformation(g_scmkept.h[i], &flags);
    if (!any || GetTickCount64() - start >= SCM_LINGER_MS)
      break;
    SleepEx(1, false);
  }
}

textwindows static void ScmDone(struct ScmFrame *fr, bool sent) {
  if (!sent) {
    struct ScmEntry *ents =
        (struct ScmEntry *)(fr->p + sizeof(struct ScmHead));
    ScmUnpeer(fr, ents);
    for (size_t i = 0; i < fr->made; ++i)
      if (ents[i].handle)
        DuplicateHandle(fr->proc, ents[i].handle, 0, 0, 0, false,
                        kNtDuplicateCloseSource);
  }
  if (sent && fr->proc == GetCurrentProcess()) {
    struct ScmEntry *ents =
        (struct ScmEntry *)(fr->p + sizeof(struct ScmHead));
    for (size_t i = 0; i < fr->made; ++i)
      if (ents[i].handle)
        ScmKeep(ents[i].handle);
  }
  if (fr->proc != GetCurrentProcess())
    CloseHandle(fr->proc);
  free(fr->p);
  free(fr->peers);
}

/**
 * Sends a message with SCM_RIGHTS attached.
 */
textwindows ssize_t __scm_send_nt(int fd, const struct msghdr *msg, int flags) {
  struct Fd *f = __get_pib()->fds.p + fd;
  // a peer that shut its read side or went away takes nothing, which
  // the page both ends share says before the kernel would. linux raises
  // SIGPIPE for that on a stream only, not on SOCK_SEQPACKET
  if (__peer_gone_nt(f)) {
    if (!(flags & MSG_NOSIGNAL) && f->type == SOCK_STREAM)
      __sig_raise(SIGPIPE, SI_KERNEL);
    return epipe();
  }
  int list[SCM_MAX_FD];
  ssize_t n = ScmList(msg, list);
  if (n == -1)
    return -1;
  int32_t credpid = ScmCredPid(f);
  if (!credpid)
    credpid = __scm_creds_in_nt(msg);
  bool seq = f->type == SOCK_SEQPACKET;
  if (!n && !credpid && !seq)
    return __winsock_send_nt(fd, msg->msg_iov, msg->msg_iovlen, flags);
  size_t datalen = 0;
  for (size_t i = 0; i < msg->msg_iovlen; ++i)
    datalen += msg->msg_iov[i].iov_len;
  if (!datalen && !seq)
    return 0;
  // linux refuses a message the send buffer can't hold, less its 32
  // bytes of overhead, rather than wait for the reader to make room
  if (seq && datalen > 2 * (f->sndbuf ? f->sndbuf : 212992) - 32)
    return emsgsize();

  uint32_t pid = GetCurrentProcessId(), br;
  if (n && WSAIoctl(f->handle, SIO_AF_UNIX_GETPEERPID, 0, 0, &pid, sizeof(pid),
                    &br, 0, 0) == -1)
    return __winsockerr();

  bool gather = msg->msg_iovlen < 16;
  struct ScmFrame fr;
  if (ScmBuild(&fr, list, n, pid, datalen, gather ? 0 : datalen, credpid) ==
      -1)
    return -1;
  ssize_t rc;
  if (gather) {
    struct iovec iov[16];
    iov[0].iov_base = fr.p;
    iov[0].iov_len = fr.hlen;
    for (size_t i = 0; i < msg->msg_iovlen; ++i)
      iov[i + 1] = msg->msg_iov[i];
    rc = __winsock_send_nt(fd, iov, msg->msg_iovlen + 1, flags);
  } else {
    unsigned char *p = fr.p + fr.hlen;
    for (size_t i = 0; i < msg->msg_iovlen; ++i) {
      memcpy(p, msg->msg_iov[i].iov_base, msg->msg_iov[i].iov_len);
      p += msg->msg_iov[i].iov_len;
    }
    rc = __winsock_send_nt(fd, &(struct iovec){fr.p, fr.hlen + datalen}, 1,
                           flags);
  }
  if (rc != -1 && (size_t)rc < fr.hlen) {
    rc = eio();
  } else if (rc != -1) {
    rc -= fr.hlen;
  }
  int e = errno;
  ScmDone(&fr, rc != -1);
  errno = e;
  return rc;
}

// the frame for the descriptors in msg, made out to pid: how many there
// were, 0 leaving fr empty, or -1 w/ errno
textwindows ssize_t __scm_frame_build_nt(struct ScmFrame *fr,
                                         const struct msghdr *msg,
                                         uint32_t pid, size_t datalen) {
  int list[SCM_MAX_FD];
  ssize_t n = ScmList(msg, list);
  if (n <= 0) {
    fr->p = 0;
    fr->hlen = 0;
    return n;
  }
  if (ScmBuild(fr, list, n, pid, datalen, 0, 0) == -1)
    return -1;
  return n;
}

textwindows void __scm_frame_done_nt(struct ScmFrame *fr, bool sent) {
  ScmDone(fr, sent);
}

// a frame at the front of buf: its descriptors are installed on f when
// `install` says so, and its length comes back; -1 when it isn't one
textwindows ssize_t __scm_frame_take_nt(struct Fd *f, const unsigned char *buf,
                                        size_t len, int install) {
  const struct ScmHead *h = (const struct ScmHead *)buf;
  if (len < sizeof(*h) || memcmp(h->magic, kScmMagic, SCM_MAGIC_LEN) ||
      h->nfds > SCM_MAX_FD)
    return -1;
  const struct ScmEntry *ents = (const struct ScmEntry *)(buf + sizeof(*h));
  size_t hlen = sizeof(*h) + h->nfds * sizeof(struct ScmEntry);
  if (len < hlen)
    return -1;
  size_t nsock = 0;
  for (uint32_t i = 0; i < h->nfds; ++i)
    nsock += ents[i].kind == kFdSocket;
  hlen += nsock * sizeof(struct NtWsaProtocolInfo);
  if (len < hlen)
    return -1;
  // 1 installs the descriptors, 2 installs copies for a MSG_PEEK that
  // leaves the message where it is, 0 only measures the frame
  if (install)
    ScmInstall(f, h->nfds, ents,
               (const struct NtWsaProtocolInfo *)(buf + sizeof(*h) +
                                                  h->nfds *
                                                      sizeof(struct ScmEntry)),
               h->srcpid, install == 2);
  return hlen;
}

/**
 * Says what linux does to a write on a socketpair end whose peer is
 * gone: ECONNREFUSED for SOCK_DGRAM the first time, which leaves it
 * unconnected, ENOTCONN after that, and EPIPE for SOCK_SEQPACKET. No
 * SIGPIPE either way.
 */
textwindows int __msgpipe_gone_nt(struct Fd *f) {
  if (f->type != SOCK_DGRAM)
    return epipe();
  if (f->peergone)
    return enotconn();
  f->peergone = true;
  return econnrefused();
}

/**
 * Says how many bytes a socketpair message end has written that its
 * peer hasn't read, and what SO_SNDBUF lets it have in flight: linux's
 * send buffer, which the pipe (made bigger, for frames) stands in for.
 */
textwindows bool __scm_msgpipe_inflight_nt(struct Fd *f, uint32_t *used,
                                           uint32_t *limit) {
  struct NtFilePipeLocalInformation pi;
  struct NtIoStatusBlock io;
  if (NtQueryInformationFile(f->handle, &io, &pi, sizeof(pi),
                             kNtFilePipeLocalInformation))
    return false;
  uint32_t quota = f->pipeend ? pi.InboundQuota : pi.OutboundQuota;
  *used = quota > pi.WriteQuotaAvailable ? quota - pi.WriteQuotaAvailable : 0;
  *limit = f->sndbuf ? 2 * f->sndbuf : MSGPIPE_BUFSIZE;
  return true;
}

// one message out on a message mode pipe, MSG_DONTWAIT applying to this
// call only
textwindows static ssize_t MsgPipeWrite(int fd, void *p, size_t n, int flags) {
  struct Fd *f = __get_pib()->fds.p + fd;
  bool dontwait = flags & MSG_DONTWAIT;
  bool nonblock = dontwait || (f->flags & O_NONBLOCK);
  // SO_SNDTIMEO bounds the wait for room. a message goes whole or not
  // at all, so the pipe is tried without waiting, a millisecond apart,
  // until the deadline
  struct timespec deadline;
  bool timed = !nonblock && f->sndtimeo;
  if (timed) {
    deadline = timespec_add(timespec_mono(), timespec_frommillis(f->sndtimeo));
    dontwait = true;
  }
  ssize_t rc;
  for (;;) {
    // the pipe holds more than SO_SNDBUF says, so a message that would
    // put more than that in flight waits for the reader, as on linux
    uint32_t used, limit;
    if (__scm_msgpipe_inflight_nt(f, &used, &limit) && used + n > limit) {
      rc = -1;
      errno = EAGAIN;
      if (nonblock)
        break;
    } else {
      sigset_t m = __sig_block();
      rc = sys_readwrite_nt_dontwait(fd, p, n, -1, f->handle, m,
                                     (void *)WriteFile, dontwait);
      __sig_unblock(m);
      if (rc != -1 || errno != EAGAIN || nonblock)
        break;
    }
    struct timespec slice = timespec_frommillis(1);
    if (timed) {
      struct timespec left = timespec_subz(deadline, timespec_mono());
      if (timespec_iszero(left))
        break;
      if (timespec_cmp(left, slice) < 0)
        slice = left;
    }
    if (ppoll(0, 0, &slice, 0) == -1)
      return -1;
  }
  if (rc == -2) {
    switch (GetLastError()) {
      case kNtErrorBrokenPipe:
      case kNtErrorNoData:
      case kNtErrorPipeNotConnected:
        rc = __msgpipe_gone_nt(f);
        break;
      default:
        rc = __winerr();
        break;
    }
  }
  if (rc == -1 && errno == EAGAIN && _weaken(__epoll_rearm_out))
    _weaken(__epoll_rearm_out)(fd);
  return rc;
}

/**
 * Sends one message on a SOCK_DGRAM or SOCK_SEQPACKET socketpair end.
 *
 * The iovecs go out as a single write, since each write is a message
 * of its own on a message mode pipe, with a frame in front when the
 * message carries descriptors. `flags` may have MSG_DONTWAIT and
 * MSG_NOSIGNAL, which changes nothing here; MSG_OOB is EOPNOTSUPP, as
 * on linux. An address is ignored on SOCK_SEQPACKET, while SOCK_DGRAM
 * sends there instead of to the peer, from an unnamed socket.
 */

// the most a frame's head can add to a message: every descriptor an
// entry, every socket its protocol info on top
textwindows size_t __scm_frame_max_nt(void) {
  return sizeof(struct ScmHead) +
         SCM_MAX_FD * (sizeof(struct ScmEntry) + sizeof(struct NtWsaProtocolInfo));
}

textwindows ssize_t __scm_msgpipe_send_nt(int fd, const struct msghdr *msg,
                                          int flags) {
  if (flags & MSG_OOB)
    return eopnotsupp();
  struct Fd *f = __get_pib()->fds.p + fd;
  if (__scm_msgpipe_epipe_nt(f, flags))
    return -1;
  if (msg->msg_name && msg->msg_namelen && f->type == SOCK_DGRAM) {
    int s = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s == -1)
      return -1;
    ssize_t rc = sendmsg(s, msg, flags);
    int e = errno;
    close(s);
    errno = e;
    return rc;
  }
  int list[SCM_MAX_FD];
  ssize_t n = ScmList(msg, list);
  if (n == -1)
    return -1;
  size_t datalen = 0;
  for (size_t i = 0; i < msg->msg_iovlen; ++i)
    datalen += msg->msg_iov[i].iov_len;
  // linux refuses a datagram the send buffer can't hold (less its 32
  // bytes of overhead) rather than wait for the reader to make room
  if (datalen > (f->sndbuf ? 2 * f->sndbuf : MSGPIPE_BUFSIZE) - 32)
    return emsgsize();
  int32_t credpid = ScmCredPid(f);
  if (!credpid)
    credpid = __scm_creds_in_nt(msg);
  if (!n && datalen && msg->msg_iovlen == 1 && !credpid)
    return MsgPipeWrite(fd, msg->msg_iov[0].iov_base, datalen, flags);
  // an empty message goes out as a bare frame, since PeekNamedPipe() can't
  // tell an empty message from no message
  bool framed = n || !datalen || credpid;
  struct ScmFrame fr = {0};
  if (framed) {
    if (ScmBuild(&fr, list, n, GetCurrentProcessId(), datalen, datalen,
                 credpid) == -1)
      return -1;
  } else if (!(fr.p = malloc(datalen ? datalen : 1))) {
    return enomem();
  }
  unsigned char *p = fr.p + fr.hlen;
  for (size_t i = 0; i < msg->msg_iovlen; ++i) {
    memcpy(p, msg->msg_iov[i].iov_base, msg->msg_iov[i].iov_len);
    p += msg->msg_iov[i].iov_len;
  }
  ssize_t rc = MsgPipeWrite(fd, fr.p, fr.hlen + datalen, flags);
  if (rc != -1)
    rc = rc > (ssize_t)fr.hlen ? rc - (ssize_t)fr.hlen : 0;
  int e = errno;
  if (framed) {
    ScmDone(&fr, rc != -1);
  } else {
    free(fr.p);
  }
  errno = e;
  return rc;
}

// copies up to n bytes into the caller's iovecs, returns how many
textwindows static size_t ScmCopyOut(const struct iovec *iov, size_t iovlen,
                                     const unsigned char *p, size_t n) {
  size_t done = 0;
  for (size_t i = 0; i < iovlen && done < n; ++i) {
    size_t k = MIN(iov[i].iov_len, n - done);
    memcpy(iov[i].iov_base, p + done, k);
    done += k;
  }
  return done;
}

// the rest of a message that didn't fit, read and thrown away; returns
// how many bytes that was
textwindows static size_t MsgPipeDrain(int fd, uint64_t waitmask) {
  struct Fd *f = __get_pib()->fds.p + fd;
  char scratch[512];
  size_t n = 0;
  for (;;) {
    ssize_t rc = sys_readwrite_nt_dontwait(fd, scratch, sizeof(scratch), -1,
                                           f->handle, waitmask,
                                           (void *)ReadFile, true);
    if (rc >= 0)
      return n + rc;
    if (rc != -2 || GetLastError() != kNtErrorMoreData)
      return n;
    n += sizeof(scratch);
  }
}

// closes descriptors a message carried that nobody took, as linux does,
// returning whether there were any
textwindows static bool ScmDiscard(struct Fd *f) {
  struct ScmQueue *q = f->scm;
  if (!q || !q->n)
    return false;
  for (int i = 0; i < q->n; ++i)
    close(q->fds[i]);
  q->n = 0;
  return true;
}

// waits a moment for a message on a message pipe end (or, with fd 0,
// for nothing but a signal), with the signals in waitmask held off so
// that a handler runs here and not inside ppoll, which would be EINTR
// whatever its SA_RESTART: a receive restarts unless SO_RCVTIMEO is
// set, as on linux. EAGAIN once the deadline passes
textwindows static int MsgPipeWait(struct Fd *f, int fd,
                                   const struct timespec *deadline,
                                   uint64_t waitmask) {
  struct timespec slice = timespec_frommillis(10);
  if (deadline) {
    struct timespec left = timespec_subz(*deadline, timespec_mono());
    if (timespec_iszero(left))
      return eagain();
    if (timespec_cmp(left, slice) < 0)
      slice = left;
  }
  sigset_t held;
  sigfillset(&held);
  struct pollfd p = {fd, POLLIN};
  if (ppoll(&p, fd ? 1 : 0, &slice, &held) == -1 && errno != EINTR)
    return -1;
  return __sigcheck(waitmask, !f->rcvtimeo);
}

/**
 * Receives one message from a SOCK_DGRAM or SOCK_SEQPACKET socketpair
 * end, the way linux does.
 *
 * A message longer than the iovecs is cut short and the rest dropped,
 * with MSG_TRUNC in `msg->msg_flags`. `flags` may have MSG_PEEK, which
 * leaves the message queued and hands out copies of its descriptors,
 * MSG_TRUNC, which returns the full length of the message, and
 * MSG_DONTWAIT. Descriptors go to `msg`'s control buffer, and those that
 * don't fit, or have no `msg` to go to, are closed. With the peer gone
 * and nothing queued, SOCK_SEQPACKET reads end of file while SOCK_DGRAM
 * has nothing to wait for but a signal.
 */
textwindows ssize_t __scm_msgpipe_recv_nt(int fd, const struct iovec *iov,
                                          size_t iovlen, int flags,
                                          struct msghdr *msg, bool cloexec,
                                          uint64_t waitmask) {
  struct Fd *f = __get_pib()->fds.p + fd;
  bool dontwait = (flags & MSG_DONTWAIT) || (f->flags & O_NONBLOCK);
  struct ScmHead head;
  uint32_t got, avail, left;
  // SO_RCVTIMEO bounds the wait for a message, as on a socket
  struct timespec deadline, remain, *until = 0;
  if (f->rcvtimeo) {
    deadline = timespec_add(timespec_mono(), timespec_frommillis(f->rcvtimeo));
    until = &remain;
  }
  for (;;) {
    if (PeekNamedPipe(f->handle, &head, sizeof(head), &got, &avail, &left)) {
      if (avail)
        break;
    } else if (GetLastError() == kNtErrorBrokenPipe ||
               GetLastError() == kNtErrorPipeNotConnected) {
      if (f->type != SOCK_DGRAM)
        return 0;
      if (dontwait)
        return eagain();
      for (;;) {
        if (MsgPipeWait(f, 0, until ? &deadline : 0, waitmask) == -1)
          return -1;
      }
    } else {
      return __winerr();
    }
    // end of file once the queue is empty: this side's read half is
    // shut, or on SOCK_SEQPACKET the peer's write half. a SOCK_DGRAM
    // end that doesn't wait is told there's nothing, as on linux
    if ((f->shut & 1) ||
        (f->type != SOCK_DGRAM && (__peer_shut_other_nt(f) & 2)))
      return f->type == SOCK_DGRAM && dontwait ? eagain() : 0;
    if (dontwait)
      return eagain();
    if (MsgPipeWait(f, fd, until ? &deadline : 0, waitmask) == -1)
      return -1;
  }
  size_t size = (size_t)got + left;
  unsigned char *buf = malloc(size ? size : 1);
  if (!buf)
    return enomem();
  ssize_t rc;
  size_t dropped = 0;
  if (flags & MSG_PEEK) {
    if (!PeekNamedPipe(f->handle, buf, size, &got, 0, 0)) {
      free(buf);
      return __winerr();
    }
    rc = got;
  } else {
    rc = sys_readwrite_nt_dontwait(fd, buf, size, -1, f->handle, waitmask,
                                   (void *)ReadFile, dontwait);
    if (rc == -2) {
      // another reader took the message we sized, and the next is longer
      if (GetLastError() == kNtErrorMoreData) {
        rc = size;
        dropped = MsgPipeDrain(fd, waitmask);
      } else if (GetLastError() == kNtErrorBrokenPipe) {
        free(buf);
        return f->type == SOCK_DGRAM ? eagain() : 0;
      } else {
        free(buf);
        return __winerr();
      }
    } else if (rc < 0) {
      free(buf);
      return rc;
    }
  }
  unsigned char *data = buf;
  size_t datalen = rc;
  ssize_t hlen = __scm_frame_take_nt(f, buf, rc, 0);
  struct ScmHead *h = (struct ScmHead *)buf;
  f->credfrom = 0;
  if (hlen != -1 && (size_t)rc - hlen >= h->datalen) {
    f->credfrom = h->credpid;
    struct ScmEntry *ents = (struct ScmEntry *)(buf + sizeof(*h));
    if (h->nfds)
      ScmInstall(f, h->nfds, ents,
                 (struct NtWsaProtocolInfo *)(ents + h->nfds), h->srcpid,
                 flags & MSG_PEEK);
    data = buf + hlen;
    datalen = h->datalen;
  }
  size_t room = 0;
  for (size_t i = 0; i < iovlen; ++i)
    room += iov[i].iov_len;
  size_t copied = ScmCopyOut(iov, iovlen, data, datalen);
  free(buf);
  datalen += dropped;
  if (msg) {
    msg->msg_flags = datalen > room ? MSG_TRUNC : 0;
    if (msg->msg_control) {
      __scm_take_nt(f, msg, cloexec, false);
    } else {
      msg->msg_controllen = 0;
    }
    if (ScmDiscard(f))
      msg->msg_flags |= MSG_CTRUNC;
  } else {
    ScmDiscard(f);
  }
  return (flags & MSG_TRUNC) ? (ssize_t)datalen : (ssize_t)copied;
}

/**
 * Shuts down a SOCK_DGRAM or SOCK_SEQPACKET socketpair end, the way
 * linux does: a shut read side reads end of file once its queue is
 * empty and the peer's writes are EPIPE; a shut write side writes
 * EPIPE, and on SOCK_SEQPACKET the peer reads end of file after what's
 * queued. The pipe itself stays, so what's queued isn't lost.
 */
textwindows int __scm_msgpipe_shutdown_nt(struct Fd *f, int how) {
  f->shut |= how == SHUT_RD ? 1 : how == SHUT_WR ? 2 : 3;
  __peer_shut_nt(f, how);
  if (_weaken(__epoll_shutdown))
    _weaken(__epoll_shutdown)(f - __get_pib()->fds.p);
  if (_weaken(__sig_wake_pollers))
    _weaken(__sig_wake_pollers)();
  return 0;
}

/**
 * Whether a write to a SOCK_DGRAM or SOCK_SEQPACKET socketpair end is
 * EPIPE for a shutdown: this end's write side, or the peer's read side.
 * Linux raises no SIGPIPE for either on SOCK_DGRAM or SOCK_SEQPACKET.
 */
textwindows bool __scm_msgpipe_epipe_nt(struct Fd *f, int flags) {
  if (!(f->shut & 2) && !(__peer_shut_other_nt(f) & 1))
    return false;
  epipe();
  return true;
}

#define SO_PROTOCOL_linux 38
#define SO_DOMAIN_linux   39

/**
 * Answers getsockopt() for a SOCK_DGRAM or SOCK_SEQPACKET socketpair
 * end, which is a named pipe and not a winsock socket.
 */
textwindows int __scm_msgpipe_getsockopt_nt(struct Fd *f, int level,
                                            int optname, void *optval,
                                            uint32_t *optlen) {
  int v;
  if ((v = __unix_getsockopt_nt(f, level, optname, optval, optlen)) != -2)
    return v;
  if (level != SOL_SOCKET)
    return eopnotsupp();
  if (optname == SO_RCVTIMEO || optname == SO_SNDTIMEO) {
    if (!optval || !optlen)
      return efault();
    struct timeval tv = timeval_frommillis(optname == SO_RCVTIMEO
                                               ? f->rcvtimeo
                                               : f->sndtimeo);
    uint32_t n = MIN(*optlen, sizeof(tv));
    memcpy(optval, &tv, n);
    *optlen = n;
    return 0;
  }
  switch (optname) {
    case SO_TYPE:
      v = f->type ? f->type : SOCK_DGRAM;
      break;
    case SO_DOMAIN_linux:
      v = AF_UNIX;
      break;
    case SO_PROTOCOL_linux:
    case SO_ERROR:
    case SO_ACCEPTCONN:
      v = 0;
      break;
    case SO_SNDBUF:
    case SO_RCVBUF:
      v = MSGPIPE_BUFSIZE;
      break;
    default:
      return enoprotoopt();
  }
  if (!optval || !optlen)
    return efault();
  uint32_t n = MIN(*optlen, sizeof(v));
  memcpy(optval, &v, n);
  *optlen = n;
  return 0;
}

/**
 * Answers setsockopt() for a SOCK_DGRAM or SOCK_SEQPACKET socketpair
 * end. The buffer sizes are taken and dropped, since the pipe is made
 * with linux's default already and can't be resized. The timeouts are
 * kept the way setsockopt-nt.c keeps them for a socket.
 */
textwindows int __scm_msgpipe_setsockopt_nt(struct Fd *f, int level,
                                            int optname, const void *optval,
                                            uint32_t optlen) {
  int rc;
  if ((rc = __unix_setsockopt_nt(f, level, optname, optval, optlen)) != -2)
    return rc;
  if (level != SOL_SOCKET)
    return eopnotsupp();
  if (optname == SO_RCVTIMEO || optname == SO_SNDTIMEO) {
    if (!optval)
      return efault();
    if (optlen < sizeof(struct timeval))
      return einval();
    const struct timeval *tv = optval;
    if (tv->tv_usec < 0 || tv->tv_usec >= 1000000)
      return edom();
    int64_t ms = timeval_tomillis(*tv);
    if (tv->tv_sec < 0 || (!ms && tv->tv_usec))
      ms = 1;
    if (ms > -1u)
      ms = -1u;
    if (optname == SO_RCVTIMEO)
      f->rcvtimeo = ms;
    else
      f->sndtimeo = ms;
    return 0;
  }
  if (optname != SO_SNDBUF && optname != SO_RCVBUF)
    return enoprotoopt();
  if (optlen < sizeof(int))
    return einval();
  return 0;
}

/**
 * Receives one message from a SOCK_DGRAM or SOCK_SEQPACKET socketpair
 * end for recv(), recvfrom() and recvmsg(), see __scm_msgpipe_recv_nt().
 */
textwindows ssize_t sys_recv_msgpipe_nt(int fd, const struct iovec *iov,
                                        size_t iovlen, int flags,
                                        struct msghdr *msg, bool cloexec) {
  sigset_t m = __sig_block();
  ssize_t rc =
      __scm_msgpipe_recv_nt(fd, iov, iovlen, flags, msg, cloexec, m);
  // MSG_WAITALL on a stream fills the buffer, across messages
  if (rc > 0 && (flags & MSG_WAITALL) && !(flags & MSG_PEEK) &&
      __get_pib()->fds.p[fd].type != SOCK_DGRAM &&
      __get_pib()->fds.p[fd].type != SOCK_SEQPACKET && iovlen <= 16) {
    size_t total = __iovec_total(iov, iovlen);
    struct iovec rest[16];
    while ((size_t)rc < total) {
      size_t n = __iovec_skip(rest, iov, iovlen, rc);
      ssize_t more = __scm_msgpipe_recv_nt(fd, rest, n, flags, 0, cloexec, m);
      if (more <= 0)
        break;
      rc += more;
    }
  }
  __sig_unblock(m);
  if ((rc > 0 || (rc == -1 && errno == EAGAIN)) && _weaken(__epoll_rearm_in))
    _weaken(__epoll_rearm_in)(fd, (flags & MSG_PEEK) ? 0 : rc);
  return rc;
}

#endif /* SupportsWindows() */
