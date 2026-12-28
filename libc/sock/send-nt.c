/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2020 Justine Alexandra Roberts Tunney                              │
│                                                                              │
│ Permission to use, copy, modify, and/or distribute this software for         │
│ any purpose with or without fee is hereby granted, provided that the         │
│ above copyright notice and this permission notice appear in all copies.      │
│                                                                              │
│ THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL                │
│ WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED                │
│ WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE             │
│ AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL         │
│ DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR        │
│ PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER               │
│ TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR             │
│ PERFORMANCE OF THIS SOFTWARE.                                                │
╚─────────────────────────────────────────────────────────────────────────────*/
#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/struct/timespec.h"
#include "libc/cosmotime.h"
#include "libc/calls/struct/timespec.h"
#include "libc/cosmotime.h"
#include "libc/calls/sig.internal.h"
#include "libc/calls/struct/iovec.internal.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/weaken.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/peer.internal.h"
#include "libc/intrin/strace.h"
#include "libc/nt/errors.h"
#include "libc/nt/struct/iovec.h"
#include "libc/nt/struct/overlapped.h"
#include "libc/nt/winsock.h"
#include "libc/macros.h"
#include "libc/sock/internal.h"
#include "libc/sock/struct/pollfd.h"
#include "libc/sysv/consts/poll.h"
#include "libc/sysv/consts/fio.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/msg.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/sicode.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/consts/sig.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/vga/vga.internal.h"
#if SupportsWindows()

struct SendArgs {
  const struct iovec *iov;
  size_t iovlen;
  struct NtIovec iovnt[16];
};

textwindows static int sys_send_nt_start(int64_t handle,
                                         struct NtOverlapped *overlap,
                                         uint32_t *flags, void *arg) {
  struct SendArgs *args = arg;
  return WSASend(handle, args->iovnt,
                 __iovec2nt(args->iovnt, args->iov, args->iovlen), 0, *flags,
                 overlap, 0);
}

__msabi extern typeof(__sys_ioctlsocket_nt) *const __imp_ioctlsocket;

// puts the socket in winsock's nonblocking mode, which only changes
// calls made without an overlapped structure
textwindows int __winsock_fionbio(struct Fd *f) {
  int pid = __get_pib()->pid;
  if (f->fionbio == f->handle && f->fionbio_pid == pid)
    return 0;
  if (__imp_ioctlsocket(f->handle, __ioctl2host(FIONBIO), (uint32_t[]){1}))
    return -1;
  f->fionbio = f->handle;
  f->fionbio_pid = pid;
  return 0;
}

// a send that fails with WSAEWOULDBLOCK when there's no room, rather
// than one that waits. afd tells epoll the socket is writable again only
// after such a failure, so a nonblocking send has to actually try
textwindows ssize_t __winsock_send_nonblock(struct Fd *f,
                                            const struct iovec *iov,
                                            size_t iovlen, uint32_t flags,
                                            const void *addr,
                                            uint32_t addrsize) {
  struct NtIovec iovnt[16];
  uint32_t sent;
  if (__winsock_fionbio(f))
    return __winsockerr();
  if (WSASendTo(f->handle, iovnt, __iovec2nt(iovnt, iov, iovlen), &sent,
                flags, addr, addrsize, 0, 0))
    return __winsockerr();
  return sent;
}

// afunix takes a waiting send of any size at once, the whole buffer
// copied into the kernel, where linux stops at the socket buffer and
// lets the reader set the pace. so a waiting send on a unix stream
// goes the nonblocking way a piece at a time, with poll() between
// pieces: a reader that leaves is seen between two of them, what went
// before is returned, and the next call gets the error
// whether a failed send says the connection is gone rather than full
textwindows static bool sys_send_nt_gone(void) {
  return errno == ECONNRESET || errno == EPIPE || errno == ESHUTDOWN ||
         errno == ECONNABORTED || errno == ENOTCONN;
}

textwindows static ssize_t sys_send_nt_unix(int fd, struct Fd *f,
                                            const struct iovec *iov,
                                            size_t iovlen, uint32_t flags) {
  // afunix takes bytes for a peer that's gone and throws them away,
  // where linux answers EPIPE. a zero byte send is refused once the
  // peer's departure has landed, which a send carrying bytes only
  // reports a moment later, so a write of more than NONBLOCK_SEND_MAX
  // asks before it starts and again at the end
  size_t total = 0;
  for (size_t i = 0; i < iovlen; ++i)
    total += iov[i].iov_len;
  // a socket sharing a page with its peer knows without asking
  bool known = !!__peer_of_nt(f);
  bool ask = total > NONBLOCK_SEND_MAX && !known;
  if (ask &&
      __winsock_send_nonblock(f, &(struct iovec){0, 0}, 1, flags, 0, 0) == -1 &&
      sys_send_nt_gone())
    return -1;
  size_t sent = 0;
  size_t checkpoint = 0;
  bool waited = false;
  for (;;) {
    // where the next piece starts, counted from the front of the
    // caller's iovecs every time, since sent is the total
    size_t skip = sent;
    const struct iovec *at = iov;
    size_t left = iovlen;
    while (left && skip >= at->iov_len) {
      skip -= at->iov_len;
      ++at;
      --left;
    }
    if (!left) {
      // nt takes bytes for a peer that's already gone and throws them
      // away for a moment before it says the connection is reset, so a
      // write that could have outrun that asks once more. what went
      // before the last wait is what the reader can have had
      if ((ask || (waited && !known)) &&
          __winsock_send_nonblock(f, &(struct iovec){0, 0}, 1, flags, 0, 0) ==
              -1 &&
          sys_send_nt_gone())
        return checkpoint ? (ssize_t)checkpoint : -1;
      return sent;
    }
    struct iovec rest[16], view[16];
    size_t n = MIN(left, 16);
    for (size_t i = 0; i < n; ++i)
      rest[i] = at[i];
    rest[0].iov_base = (char *)rest[0].iov_base + skip;
    rest[0].iov_len -= skip;
    // a piece bigger than the buffer goes in whole, so the pieces are
    // kept to what a buffer with room takes
    n = __winsock_clamp_send(view, rest, n);
    ssize_t rc = __winsock_send_nonblock(f, view, n, flags, 0, 0);
    if (rc > 0) {
      sent += rc;
      continue;
    }
    if (rc == -1 && errno == EAGAIN) {
      struct pollfd p = {fd, POLLOUT};
      checkpoint = sent;
      waited = true;
      int pr = poll(&p, 1, f->sndtimeo ? (int)f->sndtimeo : -1);
      if (pr > 0) {
        // a reset is the peer leaving; a hangup alone is its read side
        // shutting down, which still takes bytes. the shared page says
        // so at once, where the kernel takes a moment
        if (!(p.revents & POLLERR) && !__peer_gone_nt(f))
          continue;
        if (sent)
          return sent;
        errno = EPIPE;
        return -1;
      }
      if (!pr)
        errno = EAGAIN;
    }
    // a socket with nothing queued takes one send for a peer that's
    // already gone and throws it away, telling us only on the next one.
    // so a reset after a single piece means this write delivered
    // nothing, which is linux's EPIPE rather than a short write
    if (rc == -1 && sent && sent <= NONBLOCK_SEND_MAX && sys_send_nt_gone())
      return -1;
    return sent ? sent : rc;
  }
}

// waits for room on a socket whose last send was cut short, see
// below. winsock has no wait for room that leaves the bytes behind,
// so this looks again every few milliseconds, which only a send after
// an interrupted one ever does
textwindows static int sys_send_nt_room(struct Fd *f, int64_t handle,
                                        uint32_t sndtimeo, sigset_t waitmask) {
  struct timespec end = timespec_max;
  if (sndtimeo)
    end = timespec_add(timespec_real(), timespec_frommillis(sndtimeo));
  for (int ms = 1;; ms = MIN(ms * 2, 16)) {
    // a socket shut for writing gets its error from winsock
    if ((f->shut & 2) || __winsock_send_ready(handle)) {
      f->sendover = false;
      return 0;
    }
    struct timespec now = timespec_real();
    if (timespec_cmp(now, end) >= 0)
      return eagain();
    struct timespec nap = timespec_add(now, timespec_frommillis(ms));
    if (timespec_cmp(nap, end) > 0)
      nap = end;
    // a timeout makes the wait one a handler ends, as on linux
    if ((sndtimeo ? _park_norestart(nap, waitmask)
                  : _park_restartable(nap, waitmask)) == -1)
      return -1;
  }
}

// winsock takes a waiting send of any size at once on a loopback tcp
// connection: a sender is held back only between calls, where linux
// stops it at the socket buffer. so a waiting send on an inet stream
// goes a piece at a time, each a waiting send of its own, and winsock
// holds the sender back once its buffers are full. what went before an
// error is returned and the next call gets the error.
//
// a piece winsock holds back is already copied and on its way, so one
// whose wait a signal or SO_SNDTIMEO ends can't be taken back: it's
// counted and the call returns short. the socket then holds a piece
// more than its buffer, and the next send waits for room before it
// gives winsock anything, so that EINTR and EAGAIN mean nothing went.
// a socket with SO_SNDTIMEO waits for room before every piece, so the
// timeout runs out with nothing taken
textwindows static ssize_t sys_send_nt_inet(struct Fd *f,
                                            const struct iovec *iov,
                                            size_t iovlen, uint32_t flags) {
  size_t sent = 0;
  ssize_t rc = 0;
  int over = 0;
  sigset_t waitmask = __sig_block();
  int64_t handle = f->handle;
  uint32_t sndtimeo = f->sndtimeo;
  __winsock_inflight_enter(f);
  for (;;) {
    if ((f->sendover || sndtimeo) &&
        (rc = sys_send_nt_room(f, handle, sndtimeo, waitmask)) == -1)
      break;
    size_t skip = sent;
    const struct iovec *at = iov;
    size_t left = iovlen;
    while (left && skip >= at->iov_len) {
      skip -= at->iov_len;
      ++at;
      --left;
    }
    if (!left)
      break;
    struct iovec rest[16], piece[16];
    size_t n = MIN(left, 16);
    for (size_t i = 0; i < n; ++i)
      rest[i] = at[i];
    rest[0].iov_base = (char *)rest[0].iov_base + skip;
    rest[0].iov_len -= skip;
    n = __winsock_clamp_send(piece, rest, n);
    size_t len = 0;
    for (size_t i = 0; i < n; ++i)
      len += piece[i].iov_len;
    rc = __winsock_block_send(handle, flags, sndtimeo, waitmask,
                              sys_send_nt_start, &(struct SendArgs){piece, n},
                              len, &over);
    if (rc <= 0)
      break;
    sent += rc;
    f->sendover = !!over;
    if (over == 1)
      break;
    over = 0;
  }
  __winsock_inflight_leave(f, handle);
  __sig_unblock(waitmask);
  if (sent)
    return sent;
  return rc;
}

/**
 * Refuses a send the way linux does before any bytes move, for an inet
 * socket: EPIPE (and SIGPIPE) on a stream with no connection, the
 * error a failed connect or an ICMP message left, EAGAIN while a
 * connect is under way, EPIPE on a datagram socket shut for writing.
 *
 * @return 1 to go ahead, otherwise -1 w/ errno
 */
textwindows ssize_t __inet_send_check_nt(struct Fd *f, uint32_t flags) {
  if (!__inet_nt(f))
    return 1;
  if (f->type == SOCK_STREAM) {
    if (f->connecting == kSockConnecting && __connect_failed_nt(f)) {
      // fell through to the failed state
    }
    if (f->connecting == kSockConnecting)
      return eagain();
    if (f->connecting == kSockConnected)
      return 1;
    int err = __sock_take_error_nt(f);
    if (err) {
      errno = err;
      return -1;
    }
    errno = EPIPE;
    if (!(flags & MSG_NOSIGNAL))
      __sig_raise(SIGPIPE, SI_KERNEL);
    return -1;
  }
  if (f->type == SOCK_DGRAM) {
    if (f->shut & 2)
      return epipe();
    if (__udp_pending_error_nt(f)) {
      errno = __sock_take_error_nt(f);
      return -1;
    }
  }
  return 1;
}

textwindows static ssize_t sys_send_nt_impl(int fd, const struct iovec *iov,
                                            size_t iovlen, uint32_t flags) {

  if (flags & ~(MSG_DONTWAIT | MSG_OOB | MSG_DONTROUTE | MSG_NOSIGNAL))
    return einval();

  if (iovlen) {
    if (kisdangerous(iov))
      return efault();
    for (size_t i = 0; i < iovlen; ++i)
      if (iov[i].iov_len && kisdangerous(iov[i].iov_base))
        return efault();
  }

  ssize_t rc;
  struct iovec clamped[16];
  struct Fd *f = __get_pib()->fds.p + fd;
  if (__udg_nt(f))
    return __udg_sendto_nt(fd, iov, iovlen, flags, 0, 0, 0);
  if (__icmp_nt(f))
    return __icmp_send_nt(fd, iov, iovlen, 0, 0);
  // linux raises SIGPIPE on a stream, not on SOCK_SEQPACKET
  if (__scm_stream_nt(f) && __peer_gone_nt(f)) {
    errno = EPIPE;
    if (!(flags & MSG_NOSIGNAL) && f->type == SOCK_STREAM)
      __sig_raise(SIGPIPE, SI_KERNEL);
    return -1;
  }
  if ((rc = __inet_send_check_nt(f, flags)) != 1)
    return rc;
  if (f->type == SOCK_STREAM) {
    while (iovlen && !iov[0].iov_len)
      iov++, iovlen--;
    if (!iovlen)
      return 0;
  }
  uint32_t hostflags = __msg2host(flags & ~(MSG_DONTWAIT | MSG_NOSIGNAL));
  __sockopt_replay(f);
  // SO_SNDBUF bounds what the peer may have unread on linux, which is
  // seen here when the peer is in this process; winsock's own buffer
  // bounds the rest
  if (__scm_stream_nt(f) && f->sndbuf &&
      __unix_sndbuf_wait_nt(f, (flags & MSG_DONTWAIT) ||
                                   (f->flags & O_NONBLOCK)) == -1)
    return -1;
  // a seqpacket message is a frame that must not be cut, so it's sent
  // the waiting way once WSAPoll says there's room
  bool seq = __scm_seqpacket_nt(f);
  if ((f->flags & O_NONBLOCK) && !seq) {
    iovlen = __winsock_clamp_send(clamped, iov, iovlen);
    rc = __winsock_send_nonblock(f, clamped, iovlen, hostflags, 0, 0);
  } else {
    // MSG_DONTWAIT on a blocking socket can't change its mode under
    // another thread's blocking call, so it asks WSAPoll instead
    if ((flags & MSG_DONTWAIT) || (f->flags & O_NONBLOCK)) {
      if (!__winsock_send_ready(f->handle))
        return eagain();
      if (!seq) {
        iovlen = __winsock_clamp_send(clamped, iov, iovlen);
        iov = clamped;
      }
    }
    size_t total = 0;
    for (size_t i = 0; i < iovlen; ++i)
      total += iov[i].iov_len;
    if (__scm_stream_nt(f) && !seq && !(flags & MSG_DONTWAIT) &&
        !(f->flags & O_NONBLOCK)) {
      rc = sys_send_nt_unix(fd, f, iov, iovlen, hostflags);
    } else if (__inet_stream_nt(f) && total &&
               !(flags & (MSG_DONTWAIT | MSG_OOB)) &&
               !(f->flags & O_NONBLOCK)) {
      rc = sys_send_nt_inet(f, iov, iovlen, hostflags);
    } else {
      sigset_t waitmask = __sig_block();
      int64_t handle = f->handle;
      __winsock_inflight_enter(f);
      // a datagram socket's SHUT_RD from another thread ends a blocked
      // send too, see winsockblock.c; the send goes again
      int over = 0;
      do {
        rc = __winsock_block_send(handle, hostflags, f->sndtimeo, waitmask,
                                  sys_send_nt_start,
                                  &(struct SendArgs){iov, iovlen}, total,
                                  &over);
      } while (rc == -1 && errno == ESHUTDOWN && !(f->shut & 2) &&
               __inet_dgram_nt(f));
      __winsock_inflight_leave(f, handle);
      __sig_unblock(waitmask);
    }
  }
  rc = __winsock_dgram_rc(f, rc, 0, 0, 0);
  rc = __tcp_send_rc_nt(f, rc, flags & MSG_NOSIGNAL);

  // a unix stream whose peer left gets EPIPE on linux, never a reset
  if (rc == -1 && (errno == ESHUTDOWN ||      // WSAESHUTDOWN
                   errno == ECONNABORTED ||   // WSAECONNABORTED
                   (errno == ECONNRESET && __scm_stream_nt(f)))) {
    errno = EPIPE;
    if (!(flags & MSG_NOSIGNAL) && !__scm_seqpacket_nt(f))
      __sig_raise(SIGPIPE, SI_KERNEL);
  }

  return rc;
}

// a send as is, with no frame naming the sender, see scmrights-nt.c
textwindows ssize_t __winsock_send_nt(int fd, const struct iovec *iov,
                                      size_t iovlen, uint32_t flags) {
  ssize_t rc = sys_send_nt_impl(fd, iov, iovlen, flags);
  if (_weaken(__epoll_rearm_out)) {
    size_t want = 0;
    for (size_t i = 0; i < iovlen; ++i)
      want += iov[i].iov_len;
    if ((rc >= 0 && rc < want) || (rc == -1 && errno == EAGAIN))
      _weaken(__epoll_rearm_out)(fd);
  }
  return rc;
}

textwindows ssize_t sys_send_nt(int fd, const struct iovec *iov, size_t iovlen,
                                uint32_t flags) {
  struct Fd *f = __get_pib()->fds.p + fd;
  // a receiver that asked for credentials gets them in the frame
  // sendmsg() puts in front of a message, so a plain send goes that way
  if (__scm_stream_nt(f) &&
      (f->credpid != __get_pib()->pid || __scm_seqpacket_nt(f) ||
       __scm_cred_wanted_nt(f)))
    return __scm_send_nt(
        fd, &(struct msghdr){.msg_iov = (void *)iov, .msg_iovlen = iovlen},
        flags);
  return __winsock_send_nt(fd, iov, iovlen, flags);
}

#endif /* __x86_64__ */
