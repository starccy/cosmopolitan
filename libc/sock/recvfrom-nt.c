/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2023 Justine Alexandra Roberts Tunney                              │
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
#include "libc/errno.h"
#include "libc/intrin/weaken.h"
#include "libc/calls/internal.h"
#include "libc/calls/struct/iovec.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/dce.h"
#include "libc/sysv/consts/af.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/kprintf.h"
#include "libc/nt/struct/iovec.h"
#include "libc/nt/winsock.h"
#include "libc/intrin/maps.h"
#include "libc/sock/internal.h"
#include "libc/sock/struct/msghdr.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/sock/syscall_fd.internal.h"
#include "libc/mem/mem.h"
#include "libc/sysv/consts/msg.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/msg.h"
#include "libc/atomic.h"
#include "libc/cosmo.h"
#include "libc/nt/enum/wsaid.h"
#include "libc/nt/struct/guid.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/runtime/stack.h"
#include "libc/sock/wsaid.internal.h"
#include "libc/stdio/sysparam.h"
#if SupportsWindows()

#define kNtMsgTrunc  0x0100
#define kNtMsgCtrunc 0x0200

struct RecvFromArgs {
  const struct iovec *iov;
  size_t iovlen;
  void *opt_out_srcaddr;
  uint32_t *opt_inout_srcaddrsize;
  struct NtMsgHdr *msg;
  struct NtIovec iovnt[16];
};

static struct {
  atomic_uint once;
  int (*__msabi fn)(int64_t, struct NtMsgHdr *, uint32_t *,
                    struct NtOverlapped *, NtWsaOverlappedCompletionRoutine);
} g_wsarecvmsg;

textwindows static void wsarecvmsg_init(void) {
  static struct NtGuid guid = WSAID_WSARECVMSG;
  g_wsarecvmsg.fn = __get_wsaid(&guid);
}

textwindows static int sys_recvfrom_nt_msg(int64_t handle,
                                           struct RecvFromArgs *args,
                                           uint32_t flags, uint32_t *got,
                                           struct NtOverlapped *overlap) {
  struct NtMsgHdr *m = args->msg;
  m->name = args->opt_out_srcaddr;
  m->namelen = args->opt_inout_srcaddrsize ? *args->opt_inout_srcaddrsize : 0;
  m->lpBuffers = args->iovnt;
  m->dwBufferCount = __iovec2nt(args->iovnt, args->iov, args->iovlen);
  m->dwFlags = flags;
  cosmo_once(&g_wsarecvmsg.once, wsarecvmsg_init);
  return g_wsarecvmsg.fn(handle, m, got, overlap, 0);
}

textwindows static int sys_recvfrom_nt_start(int64_t handle,
                                             struct NtOverlapped *overlap,
                                             uint32_t *flags, void *arg) {
  struct RecvFromArgs *args = arg;
  if (args->msg)
    return sys_recvfrom_nt_msg(handle, args, *flags, 0, overlap);
  return WSARecvFrom(
      handle, args->iovnt, __iovec2nt(args->iovnt, args->iov, args->iovlen), 0,
      flags, args->opt_out_srcaddr, args->opt_inout_srcaddrsize, overlap, 0);
}

textwindows ssize_t __winsock_recvfrom_nt(int fd, const struct iovec *iov,
                                          size_t iovlen, uint32_t flags,
                                          void *opt_out_srcaddr,
                                          uint32_t *opt_inout_srcaddrsize,
                                          struct NtMsgHdr *msg) {

  if (__get_pib()->fds.p[fd].family == AF_PACKET)
    return sys_recv_packet_nt(__get_pib()->fds.p + fd, iov, iovlen, flags,
                              opt_out_srcaddr, opt_inout_srcaddrsize);

  bool trunc = flags & MSG_TRUNC;
  // MSG_WAITALL means something on a stream, where the receive below
  // is repeated until the buffers are full; a datagram comes whole
  bool waitall = flags & MSG_WAITALL;
  flags &= ~(MSG_TRUNC | MSG_CMSG_CLOEXEC | MSG_NOSIGNAL | MSG_WAITALL |
             MSG_CTRUNC);
  if (flags & ~(MSG_DONTWAIT | MSG_OOB | MSG_PEEK))
    return einval();

  if (iovlen) {
    if (kisdangerous(iov))
      return efault();
    for (size_t i = 0; i < iovlen; ++i)
      if (iov[i].iov_len && kisdangerous(iov[i].iov_base))
        return efault();
  }

  ssize_t rc;
  struct Fd *f = __get_pib()->fds.p + fd;

  if (f->type == SOCK_STREAM) {
    while (iovlen && !iov[0].iov_len)
      iov++, iovlen--;
    if (!iovlen)
      return 0;
  }

  // MSG_TRUNC on a datagram socket answers with the datagram's length
  // rather than what fit. winsock cuts a datagram to the buffers and
  // doesn't say how long it was, so it's taken whole and cut here
  if (trunc && f->type != SOCK_STREAM && !__scm_stream_nt(f)) {
    size_t room = 0;
    for (size_t i = 0; i < iovlen; ++i)
      room += iov[i].iov_len;
    unsigned char *buf;
    if (!(buf = malloc(65536)))
      return enomem();
    rc = __winsock_recvfrom_nt(fd, &(struct iovec){buf, 65536}, 1, flags,
                               opt_out_srcaddr, opt_inout_srcaddrsize, msg);
    if (rc > 0) {
      size_t done = 0;
      for (size_t i = 0; i < iovlen && done < (size_t)rc; ++i) {
        size_t k = MIN(iov[i].iov_len, (size_t)rc - done);
        memcpy(iov[i].iov_base, buf + done, k);
        done += k;
      }
      if ((size_t)rc > room && msg)
        msg->dwFlags |= kNtMsgTrunc;
    }
    int e = errno;
    free(buf);
    errno = e;
    return rc;
  }

  sigset_t waitmask = __sig_block();
  uint32_t addrcapacity = opt_inout_srcaddrsize ? *opt_inout_srcaddrsize : 0;

  bool nonblock = (f->flags & O_NONBLOCK) || (flags & MSG_DONTWAIT);
  // a shut read side reads end of file once nothing's queued, except
  // that a datagram socket that wouldn't wait says so
  if ((f->shut & 1) && !__winsock_recv_ready(f->handle, flags)) {
    __sig_unblock(waitmask);
    if (opt_inout_srcaddrsize)
      *opt_inout_srcaddrsize = 0;
    if (f->type == SOCK_DGRAM && nonblock)
      return eagain();
    return 0;
  }
  // what linux answers before asking the network, see inetsock-nt.c
  ssize_t checked = __inet_recv_check_nt(f, flags, nonblock);
  if (checked != 1) {
    __sig_unblock(waitmask);
    return checked;
  }
  if (__scm_stream_nt(f)) {
    // a SOCK_SEQPACKET socket answers MSG_TRUNC with the message's length
    rc = __scm_recv_nt(f, iov, iovlen, flags | (trunc ? MSG_TRUNC : 0),
                       nonblock, waitmask);
    if (rc > 0 && waitall && !(flags & MSG_PEEK) && f->type == SOCK_STREAM &&
        iovlen <= 16) {
      size_t total = __iovec_total(iov, iovlen);
      struct iovec rest[16];
      while ((size_t)rc < total) {
        size_t n = __iovec_skip(rest, iov, iovlen, rc);
        ssize_t more = __scm_recv_nt(f, rest, n, flags, nonblock, waitmask);
        if (more <= 0)
          break;
        rc += more;
      }
    }
    if (opt_inout_srcaddrsize)
      *opt_inout_srcaddrsize = 0;
  } else if (msg && (f->flags & O_NONBLOCK)) {
    uint32_t got;
    struct RecvFromArgs args = {iov, iovlen, opt_out_srcaddr,
                                opt_inout_srcaddrsize, msg};
    if (__winsock_fionbio(f) ||
        sys_recvfrom_nt_msg(f->handle, &args, __msg2host(flags & ~MSG_DONTWAIT),
                            &got, 0)) {
      rc = __winsockerr();
    } else {
      rc = got;
    }
  } else if (f->flags & O_NONBLOCK) {
    rc = __winsock_recv_nonblock(f, iov, iovlen,
                                 __msg2host(flags & ~MSG_DONTWAIT),
                                 opt_out_srcaddr, opt_inout_srcaddrsize);
  } else if (nonblock && !__winsock_recv_ready(f->handle, flags)) {
    rc = eagain();
  } else {
    int64_t handle = f->handle;
    __winsock_inflight_enter(f);
    rc = __winsock_block(handle, __msg2host(flags & ~MSG_DONTWAIT),
                         nonblock, f->rcvtimeo, waitmask,
                         sys_recvfrom_nt_start,
                         &(struct RecvFromArgs){iov, iovlen, opt_out_srcaddr,
                                                opt_inout_srcaddrsize, msg});
    __winsock_inflight_leave(f, handle);
  }
  bool truncated = false;
  rc = __winsock_dgram_rc(f, rc, iov, iovlen, &truncated);
  // winsock fails a receive after shutdown(SHUT_RD), linux reads eof
  if (rc == -1 && errno == ESHUTDOWN) {
    errno = 0;
    rc = 0;
    if (opt_inout_srcaddrsize)
      *opt_inout_srcaddrsize = 0;
  }
  // an ICMP error is one error on linux; winsock queues one per message
  if (rc == -1 && errno == ECONNREFUSED)
    __udp_drain_errors_nt(f);
  if (rc >= 0 && f->type == SOCK_DGRAM && !(flags & MSG_PEEK))
    __sock_stamp_nt(f);
  if (truncated && msg)
    msg->dwFlags |= kNtMsgTrunc;
  if (rc != -1 && msg && opt_inout_srcaddrsize)
    *opt_inout_srcaddrsize = msg->namelen;
  if (rc != -1) {
    __unfixsunpath(opt_out_srcaddr, opt_inout_srcaddrsize, addrcapacity);
    if (opt_out_srcaddr && opt_inout_srcaddrsize && *opt_inout_srcaddrsize >= 2)
      ((struct sockaddr *)opt_out_srcaddr)->sa_family =
          __af2linux(((struct sockaddr *)opt_out_srcaddr)->sa_family);
    // what a unix stream or seqpacket socket reads comes with its
    // sender's name, as on linux, and an unbound peer has none
    if (__scm_stream_nt(f) && opt_out_srcaddr && opt_inout_srcaddrsize) {
      uint32_t cap = addrcapacity;
      if (!getpeername(fd, opt_out_srcaddr, &cap) && cap > sizeof(uint16_t))
        *opt_inout_srcaddrsize = cap;
    }
  }
  __sig_unblock(waitmask);
  return rc;
}

textwindows static ssize_t sys_recvfrom_nt_rearm(int fd, const struct iovec *iov,
                                                 size_t iovlen, uint32_t flags,
                                                 void *opt_out_srcaddr,
                                                 uint32_t *opt_inout_srcaddrsize,
                                                 struct NtMsgHdr *msg) {
  ssize_t rc;
  int e = errno;
  if (__udg_nt(__get_pib()->fds.p + fd)) {
    rc = __udg_recv_nt(fd, iov, iovlen, flags, opt_out_srcaddr,
                       opt_inout_srcaddrsize, 0);
  } else {
    rc = __winsock_recvfrom_nt(fd, iov, iovlen, flags, opt_out_srcaddr,
                               opt_inout_srcaddrsize, msg);
    // a receive into memory that's only reserved so far fails with
    // WSAEFAULT rather than faulting it in; commit and try once more
    if (rc == -1 && errno == EFAULT) {
      bool any = false;
      for (size_t i = 0; i < iovlen; ++i)
        if (iov[i].iov_len)
          any |= __nt_commit_range(iov[i].iov_base, iov[i].iov_len);
      if (any)
        rc = __winsock_recvfrom_nt(fd, iov, iovlen, flags, opt_out_srcaddr,
                                   opt_inout_srcaddrsize, msg);
    }
    rc = __tcp_recv_rc_nt(__get_pib()->fds.p + fd, rc, e);
  }
  if ((rc > 0 || (rc == -1 && errno == EAGAIN)) && _weaken(__epoll_rearm_in))
    _weaken(__epoll_rearm_in)(fd, (flags & MSG_PEEK) ? 0 : rc);
  return rc;
}

textwindows ssize_t __recvfrom_raw_nt(int fd, const struct iovec *iov,
                                      size_t iovlen, uint32_t flags,
                                      void *opt_out_srcaddr,
                                      uint32_t *opt_inout_srcaddrsize) {
  return sys_recvfrom_nt_rearm(fd, iov, iovlen, flags, opt_out_srcaddr,
                               opt_inout_srcaddrsize, 0);
}

textwindows ssize_t sys_recvfrom_nt(int fd, const struct iovec *iov,
                                    size_t iovlen, uint32_t flags,
                                    void *opt_out_srcaddr,
                                    uint32_t *opt_inout_srcaddrsize) {
  if (__icmp_nt(__get_pib()->fds.p + fd)) {
    struct msghdr m = {.msg_iov = (struct iovec *)iov,
                       .msg_iovlen = iovlen,
                       .msg_name = opt_out_srcaddr,
                       .msg_namelen = opt_inout_srcaddrsize
                                          ? *opt_inout_srcaddrsize
                                          : 0};
    ssize_t rc = __icmp_recvmsg_nt(fd, &m, flags);
    if (rc != -1 && opt_inout_srcaddrsize)
      *opt_inout_srcaddrsize = m.msg_namelen;
    return rc;
  }
  return sys_recvfrom_nt_rearm(fd, iov, iovlen, flags, opt_out_srcaddr,
                               opt_inout_srcaddrsize, 0);
}

// recvmsg() with room for ancillary data on a datagram or raw socket
textwindows ssize_t sys_recvmsg_nt(int fd, struct msghdr *msg,
                                   uint32_t flags) {
  if (__icmp_nt(__get_pib()->fds.p + fd))
    return __icmp_recvmsg_nt(fd, msg, flags);
  size_t cap = MAX(msg->msg_controllen, 256);
  size_t usercap = msg->msg_controllen;
#pragma GCC push_options
#pragma GCC diagnostic ignored "-Walloca-larger-than="
  void *control = alloca(cap);
#pragma GCC pop_options
  CheckLargeStackAllocation(control, cap);
  struct NtMsgHdr m = {.Control = {cap, control}};
  ssize_t rc = sys_recvfrom_nt_rearm(fd, msg->msg_iov, msg->msg_iovlen, flags,
                                     msg->msg_name,
                                     msg->msg_name ? &msg->msg_namelen : 0, &m);
  if (rc == -1)
    return -1;
  bool truncated = !!(m.dwFlags & kNtMsgCtrunc);
  // the messages the socket's options ask for and winsock doesn't
  // give come first, as on linux
  size_t ours = msg->msg_control ? __inet_cmsgs_nt(__get_pib()->fds.p + fd,
                                                   msg->msg_control,
                                                   msg->msg_controllen)
                                 : 0;
  msg->msg_controllen =
      ours + __cmsg2linux_nt(control, m.Control.len,
                             (char *)msg->msg_control + ours,
                             msg->msg_controllen - ours, &truncated);
  // an ipv4 packet on an ipv6 socket asking for IPV6_RECVPKTINFO brings
  // both packet infos on linux; winsock gives the ipv4 one
  if (msg->msg_control)
    msg->msg_controllen = __inet_pktinfo6_nt(__get_pib()->fds.p + fd,
                                             msg->msg_control,
                                             msg->msg_controllen, usercap);
  msg->msg_flags = 0;
  if (truncated)
    msg->msg_flags |= MSG_CTRUNC;
  if (m.dwFlags & kNtMsgTrunc)
    msg->msg_flags |= MSG_TRUNC;
  return rc;
}

#endif /* __x86_64__ */
