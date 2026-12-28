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
#include "libc/calls/internal.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/dce.h"
#include "libc/sysv/consts/af.h"
#include "libc/intrin/kprintf.h"
#include "libc/nt/struct/iovec.h"
#include "libc/nt/struct/overlapped.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/nt/winsock.h"
#include "libc/intrin/maps.h"
#include "libc/mem/mem.h"
#include "libc/sock/internal.h"
#include "libc/sock/struct/msghdr.h"
#include "libc/sock/syscall_fd.internal.h"
#include "libc/sysv/consts/fio.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/msg.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/vga/vga.internal.h"
#include "libc/errno.h"
#include "libc/intrin/weaken.h"
#include "libc/nt/errors.h"
#include "libc/sysv/consts/sock.h"
#if SupportsWindows()

__msabi extern typeof(__sys_ioctlsocket_nt) *const __imp_ioctlsocket;

struct RecvArgs {
  const struct iovec *iov;
  size_t iovlen;
  struct NtIovec iovnt[16];
};

textwindows static ssize_t sys_recv_nt_once(struct Fd *, const struct iovec *,
                                            size_t, int, bool, sigset_t);

textwindows static int sys_recv_nt_start(int64_t handle,
                                         struct NtOverlapped *overlap,
                                         uint32_t *flags, void *arg) {
  struct RecvArgs *args = arg;
  return WSARecv(handle, args->iovnt,
                 __iovec2nt(args->iovnt, args->iov, args->iovlen), 0, flags,
                 overlap, 0);
}

// a receive that fails with WSAEWOULDBLOCK when nothing's there,
// instead of asking WSAPoll and then waiting on an overlapped read
textwindows ssize_t __winsock_recv_nonblock(struct Fd *f,
                                            const struct iovec *iov,
                                            size_t iovlen, uint32_t flags,
                                            void *addr, uint32_t *addrsize) {
  struct NtIovec iovnt[16];
  uint32_t got;
  if (__winsock_fionbio(f))
    return __winsockerr();
  if (WSARecvFrom(f->handle, iovnt, __iovec2nt(iovnt, iov, iovlen), &got,
                  &flags, addr, addrsize, 0, 0))
    return __winsockerr();
  return got;
}

textwindows static ssize_t sys_recv_nt_impl(int fd, const struct iovec *iov,
                                            size_t iovlen, uint32_t flags) {

  if (__get_pib()->fds.p[fd].family == AF_PACKET)
    return sys_recv_packet_nt(__get_pib()->fds.p + fd, iov, iovlen, flags, 0,
                              0);

  // MSG_CTRUNC is an output flag that linux ignores on the way in, and
  // MSG_WAITALL means nothing for a datagram, which comes whole
  flags &= ~MSG_CTRUNC;
  if (__get_pib()->fds.p[fd].type != SOCK_STREAM)
    flags &= ~MSG_WAITALL;
  if (flags & ~(MSG_DONTWAIT | MSG_OOB | MSG_PEEK | MSG_WAITALL | MSG_TRUNC |
                MSG_CMSG_CLOEXEC | MSG_NOSIGNAL))
    return einval();
  if (__icmp_nt(__get_pib()->fds.p + fd)) {
    struct msghdr m = {.msg_iov = (struct iovec *)iov, .msg_iovlen = iovlen};
    return __icmp_recvmsg_nt(fd, &m, flags);
  }
  if (__udg_nt(__get_pib()->fds.p + fd)) {
    ssize_t rc = __udg_recv_nt(fd, iov, iovlen, flags, 0, 0, 0);
    // descriptors the datagram carried are closed when the receive that
    // took it had no control buffer, as on linux
    if (!(flags & MSG_PEEK))
      __scm_discard_nt(__get_pib()->fds.p + fd);
    return rc;
  }
  // MSG_TRUNC on a datagram socket answers with the datagram's length
  // rather than what fit, which recvfrom knows how to find out; on a
  // stream it changes nothing
  if ((flags & MSG_TRUNC) && __get_pib()->fds.p[fd].type != SOCK_STREAM &&
      !__scm_stream_nt(__get_pib()->fds.p + fd))
    return __winsock_recvfrom_nt(fd, iov, iovlen, flags & ~MSG_WAITALL, 0, 0,
                                 0);
  // a SOCK_SEQPACKET socket answers MSG_TRUNC with the message's length,
  // and a tcp socket takes the bytes without copying them
  bool trunc = (flags & MSG_TRUNC) && __inet_stream_nt(__get_pib()->fds.p + fd);
  if (!__scm_seqpacket_nt(__get_pib()->fds.p + fd))
    flags &= ~MSG_TRUNC;
  flags &= ~(MSG_CMSG_CLOEXEC | MSG_NOSIGNAL);

  if (iovlen) {
    if (kisdangerous(iov))
      return efault();
    for (size_t i = 0; i < iovlen; ++i)
      if (iov[i].iov_len && kisdangerous(iov[i].iov_base))
        return efault();
  }

  ssize_t rc;
  struct Fd *f = __get_pib()->fds.p + fd;
  sigset_t waitmask = __sig_block();

  bool nonblock = (f->flags & O_NONBLOCK) || (flags & MSG_DONTWAIT);

  // what linux answers before asking the network, see inetsock-nt.c
  if ((rc = __inet_recv_check_nt(f, flags, nonblock)) != 1) {
    __sig_unblock(waitmask);
    return rc;
  }

  if (f->type == SOCK_STREAM) {
    while (iovlen && !iov[0].iov_len)
      iov++, iovlen--;
    if (!iovlen) {
      __sig_unblock(waitmask);
      return 0;
    }
  }

  // MSG_TRUNC on a tcp socket takes the bytes without copying them,
  // which winsock doesn't do; they're taken into a buffer of ours
  struct iovec scratch;
  if (trunc) {
    size_t total = __iovec_total(iov, iovlen);
    if (!(scratch.iov_base = malloc(total))) {
      __sig_unblock(waitmask);
      return enomem();
    }
    scratch.iov_len = total;
    iov = &scratch;
    iovlen = 1;
  }

  // MSG_WAITALL on a stream keeps receiving until the buffer is full,
  // which is done here: winsock's own would lose what it had taken
  // when the receive timed out, where linux returns it
  bool waitall = (flags & MSG_WAITALL) && f->type == SOCK_STREAM &&
                 !(flags & MSG_PEEK) && iovlen <= 16;
  flags &= ~MSG_WAITALL;
  rc = sys_recv_nt_once(f, iov, iovlen, flags, nonblock, waitmask);
  if (rc > 0 && waitall) {
    int e = errno;
    size_t total = __iovec_total(iov, iovlen);
    struct iovec rest[16];
    while ((size_t)rc < total) {
      size_t n = __iovec_skip(rest, iov, iovlen, rc);
      ssize_t more = sys_recv_nt_once(f, rest, n, flags, nonblock, waitmask);
      if (more <= 0)
        break;
      rc += more;
    }
    errno = e;
  }
  rc = __winsock_dgram_rc(f, rc, iov, iovlen, 0);
  // an ICMP error is one error on linux; winsock queues one per message
  if (rc == -1 && errno == ECONNREFUSED)
    __udp_drain_errors_nt(f);
  if (rc >= 0 && f->type == SOCK_DGRAM && !(flags & MSG_PEEK))
    __sock_stamp_nt(f);
  if (trunc) {
    int e = errno;
    free(scratch.iov_base);
    errno = e;
  }

  __sig_unblock(waitmask);

  return rc;
}


// the kernel fails a receive into memory that's only reserved so far
// (MAP_NORESERVE, or pages madvise gave back) with WSAEFAULT rather
// than faulting it in, so commit the buffers and try once more
textwindows static bool __recv_nt_commit(const struct iovec *iov,
                                         size_t iovlen) {
  bool any = false;
  for (size_t i = 0; i < iovlen; ++i)
    if (iov[i].iov_len)
      any |= __nt_commit_range(iov[i].iov_base, iov[i].iov_len);
  return any;
}

textwindows static ssize_t sys_recv_nt_once(struct Fd *f,
                                            const struct iovec *iov,
                                            size_t iovlen, int flags,
                                            bool nonblock, sigset_t waitmask) {
  ssize_t rc;
  // a shut read side reads end of file once nothing's queued, where
  // winsock would wait for what can't come; a datagram socket that
  // wouldn't wait says so instead
  if ((f->shut & 1) && !__winsock_recv_ready(f->handle, flags))
    return f->type == SOCK_DGRAM && nonblock ? eagain() : 0;
  if (__scm_stream_nt(f)) {
    rc = __scm_recv_nt(f, iov, iovlen, flags, nonblock, waitmask);
    // descriptors the message carried go to a recvmsg() that takes
    // them; a receive that can't is their end, as on linux
    if (!(flags & MSG_PEEK))
      __scm_discard_nt(f);
  } else if ((f->flags & O_NONBLOCK) && !(flags & MSG_WAITALL)) {
    rc = __winsock_recv_nonblock(f, iov, iovlen,
                                 __msg2host(flags & ~MSG_DONTWAIT), 0, 0);
  } else if (nonblock && !__winsock_recv_ready(f->handle, flags)) {
    rc = eagain();
  } else {
    int64_t handle = f->handle;
    __winsock_inflight_enter(f);
    rc = __winsock_block(handle, __msg2host(flags & ~MSG_DONTWAIT), nonblock,
                         f->rcvtimeo, waitmask, sys_recv_nt_start,
                         &(struct RecvArgs){iov, iovlen});
    __winsock_inflight_leave(f, handle);
    if (rc == -1 && errno == kNtErrorHandleEof)
      rc = 0;
  }
  return rc;
}

/**
 * Answers a receive the way linux does before asking the network, for
 * an inet socket: the error a failed connect or an ICMP message left,
 * once; end of file on a tcp socket whose connect failed; EAGAIN on a
 * nonblocking one still connecting.
 *
 * @return 1 to go ahead, otherwise the receive's result
 */
textwindows ssize_t __inet_recv_check_nt(struct Fd *f, uint32_t flags,
                                         bool nonblock) {
  if (!__inet_nt(f))
    return 1;
  if (f->type == SOCK_STREAM) {
    if (f->connecting == kSockConnecting)
      __connect_failed_nt(f);
    if (f->connecting == kSockFailed) {
      int err = __sock_take_error_nt(f);
      if (!err)
        return 0;
      errno = err;
      return -1;
    }
    if (f->connecting == kSockConnecting)
      return nonblock ? eagain() : enotconn();
    return 1;
  }
  if (f->type == SOCK_DGRAM && __udp_pending_error_nt(f)) {
    errno = __sock_take_error_nt(f);
    return -1;
  }
  return 1;
}

textwindows ssize_t sys_recv_nt(int fd, const struct iovec *iov, size_t iovlen,
                                uint32_t flags) {
  int e = errno;
  ssize_t rc = sys_recv_nt_impl(fd, iov, iovlen, flags);
  if (rc == -1 && errno == EFAULT && __recv_nt_commit(iov, iovlen))
    rc = sys_recv_nt_impl(fd, iov, iovlen, flags);
  // winsock fails a receive after shutdown(SHUT_RD), linux reads eof
  if (rc == -1 && errno == ESHUTDOWN) {
    errno = e;
    rc = 0;
  }
  rc = __tcp_recv_rc_nt(__get_pib()->fds.p + fd, rc, e);
  if ((rc > 0 || (rc == -1 && errno == EAGAIN)) && _weaken(__epoll_rearm_in))
    _weaken(__epoll_rearm_in)(fd, (flags & MSG_PEEK) ? 0 : rc);
  return rc;
}

#endif /* __x86_64__ */
