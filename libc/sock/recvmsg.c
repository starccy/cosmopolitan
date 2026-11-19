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
#include "libc/assert.h"
#include "libc/calls/cp.internal.h"
#include "libc/calls/internal.h"
#include "libc/calls/struct/iovec.h"
#include "libc/calls/struct/iovec.internal.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/strace.h"
#include "libc/runtime/runtime.h"
#include "libc/sock/internal.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/cmsghdr.h"
#include "libc/sock/struct/msghdr.h"
#include "libc/sock/struct/msghdr.internal.h"
#include "libc/sock/struct/sockaddr.internal.h"
#include "libc/sock/syscall_fd.internal.h"
#include "libc/runtime/stack.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/consts/so.h"
#include "libc/calls/struct/timeval.h"
#include "libc/cosmotime.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/consts/msg.h"
#include "libc/sysv/consts/scm.h"
#include "libc/sysv/consts/sol.h"
#include "libc/calls/calls.h"

/**
 * Sends a message from a socket.
 *
 * Note: Ancillary data currently isn't polyfilled across platforms.
 *
 * @param fd is the file descriptor returned by socket()
 * @param msg is a pointer to a struct msghdr containing all the allocated
 *            buffers where to store incoming data.
 * @param flags MSG_OOB, MSG_DONTROUTE, MSG_PARTIAL, MSG_NOSIGNAL, etc.
 * @return number of bytes received, or -1 w/ errno
 * @error EINTR, EHOSTUNREACH, ECONNRESET (UDP ICMP Port Unreachable),
 *     EPIPE (if MSG_NOSIGNAL), EMSGSIZE, ENOTSOCK, EFAULT, etc.
 * @cancelationpoint
 * @asyncsignalsafe
 * @restartable (unless SO_RCVTIMEO)
 */
// copies linux-layout control messages into the caller's buffer the
// way the linux kernel's put_cmsg() does: whole messages while they
// fit, then a cut one and MSG_CTRUNC. a rights message that fits only
// in part delivers the descriptors there's room for and closes the
// rest, as scm_detach_fds() does; one with no descriptors at all is
// dropped, as linux never queues such a thing
static size_t recvmsg_cut(const char *src, size_t n, void *dst, size_t cap,
                          bool *ctrunc) {
  char *out = dst;
  size_t r = 0, w = 0;
  while (r + sizeof(struct cmsghdr) <= n) {
    struct cmsghdr h;
    memcpy(&h, src + r, sizeof(h));
    if (h.cmsg_len < sizeof(h) || h.cmsg_len > n - r)
      break;
    size_t step = CMSG_ALIGN(h.cmsg_len);
    bool rights = h.cmsg_level == SOL_SOCKET && h.cmsg_type == SCM_RIGHTS;
    size_t nfds = rights ? (h.cmsg_len - CMSG_LEN(0)) / sizeof(int) : 0;
    const int *fds = (const int *)(src + r + CMSG_LEN(0));
    size_t room = out && cap > w ? cap - w : 0;
    if (rights && !nfds) {
      // nothing to deliver
    } else if (room < sizeof(h)) {
      *ctrunc = true;
      for (size_t i = 0; i < nfds; ++i)
        sys_close(fds[i]);
    } else if (rights) {
      size_t k = MIN(nfds, (room - CMSG_LEN(0)) / sizeof(int));
      if (k < nfds) {
        *ctrunc = true;
        for (size_t i = k; i < nfds; ++i)
          sys_close(fds[i]);
      }
      if (k) {
        h.cmsg_len = CMSG_LEN(k * sizeof(int));
        memcpy(out + w, &h, sizeof(h));
        memcpy(out + w + CMSG_LEN(0), fds, k * sizeof(int));
        w += MIN(CMSG_SPACE(k * sizeof(int)), room);
      } else {
        *ctrunc = true;
      }
    } else {
      size_t len = h.cmsg_len;
      if (room < len) {
        *ctrunc = true;
        len = room;
      }
      h.cmsg_len = len;
      memcpy(out + w, &h, sizeof(h));
      memcpy(out + w + sizeof(h), src + r + sizeof(h), len - sizeof(h));
      w += MIN(step, room);
    }
    r += step;
  }
  return w;
}

// what MSG_CMSG_CLOEXEC asks the linux kernel to do with the
// descriptors it hands over
static void recvmsg_cloexec(struct msghdr *msg) {
  for (struct cmsghdr *c = CMSG_FIRSTHDR(msg); c; c = CMSG_NXTHDR(msg, c)) {
    if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS)
      continue;
    int *fds = (int *)CMSG_DATA(c);
    int n = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
    for (int i = 0; i < n; ++i)
      fcntl(fds[i], F_SETFD, FD_CLOEXEC);
  }
}

// xnu: the descriptors handed over take the marks of what they are,
// see unixpair-xnu.c
static void recvmsg_adopt(struct msghdr *msg) {
  for (struct cmsghdr *c = CMSG_FIRSTHDR(msg); c; c = CMSG_NXTHDR(msg, c)) {
    if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS)
      continue;
    int *fds = (int *)CMSG_DATA(c);
    int n = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
    for (int i = 0; i < n; ++i)
      __xnu_unix_adopt(fds[i]);
  }
}

// appends an SCM_TIMESTAMP of now to what's in msg's control buffer
static void recvmsg_stamp(struct msghdr *msg, size_t cap) {
  size_t n = msg->msg_control ? msg->msg_controllen : 0;
  if (!msg->msg_control || cap < n || cap - n < CMSG_SPACE(16)) {
    msg->msg_flags |= MSG_CTRUNC;
    return;
  }
  struct timeval tv = timeval_real();
  struct cmsghdr h = {CMSG_LEN(sizeof(tv)), SOL_SOCKET, SO_TIMESTAMP};
  memcpy((char *)msg->msg_control + n, &h, sizeof(h));
  memcpy((char *)msg->msg_control + n + sizeof(h), &tv, sizeof(tv));
  msg->msg_controllen = n + CMSG_SPACE(sizeof(tv));
}

ssize_t recvmsg(int fd, struct msghdr *msg, int flags) {
  ssize_t rc, got;
  struct msghdr msg2;
  union sockaddr_storage_bsd bsd;
  bool cloexec = !IsLinux() && (flags & MSG_CMSG_CLOEXEC);
  bool errqueue = !IsLinux() && (flags & MSG_ERRQUEUE);
  if (!IsLinux())
    flags &= __MSG_NAMED;

  BEGIN_CANCELATION_POINT;
  if (__isfdkind(fd, kFdZip)) {
    rc = enotsock();
  } else if (errqueue && IsXnu() && __xnu_udp(fd)) {
    rc = __xnu_udp_errqueue(fd, msg, flags);
  } else if (errqueue && !IsWindows()) {
    // no error queue here either; an empty one is EAGAIN on linux
    rc = eagain();
  } else if (!IsWindows()) {
    int hflags = __msg2host(flags);
    if (hflags == -1) {
      rc = einval();
    } else if (IsBsd()) {
      size_t cap = msg->msg_controllen;
      uint32_t cap_name = msg->msg_namelen;
      // the bsd msghdr has a 32-bit msg_controllen with msg_flags right
      // after it, where linux has a 64-bit msg_controllen
      memcpy(&msg2, msg, sizeof(msg2));
      msg2.msg_controllen = (uint32_t)msg->msg_controllen;
      // xnu is asked for the sender whether or not the caller was,
      // which the control rewrite below goes by
      if (msg->msg_name || IsXnu()) {
        msg2.msg_name = &bsd.sa;
        msg2.msg_namelen = sizeof(bsd);
      }
      // on xnu the control data lands in a buffer of our own with room
      // for all of it, so that what doesn't fit the caller's is cut the
      // way linux cuts it: at a message, the descriptors that didn't fit
      // closed, MSG_CTRUNC set, and an unaligned buffer served too.
      // MSG_CTRUNC given as an input flag isn't passed on
      alignas(8) char own[2048];
      bool cut = IsXnu();
      if (cut) {
        flags &= ~MSG_CTRUNC;
        hflags = __msg2host(flags);
        msg2.msg_control = own;
        msg2.msg_controllen = sizeof(own);
      }
      int ue = IsXnu() && __xnu_udp(fd) ? __xnu_udp_take_error(fd, 0) : 0;
      if (ue) {
        errno = ue;
        rc = -1;
      } else if ((rc = IsXnu() ? __xnu_unix_recvmsg(fd, &msg2, flags)
                               : sys_recvmsg(fd, &msg2, hflags)) == -1) {
        if (IsXnu() && __xnu_udp(fd))
          __xnu_udp_failed(fd, errno);
      } else {
        if (IsXnu() && __xnu_udp(fd) && msg2.msg_namelen)
          __xnu_udp_mapname(fd, &bsd, &msg2.msg_namelen);
        int bsdflags = msg2.msg_controllen >> 32;
        bool ctrunc = false;
        msg2.msg_controllen = (uint32_t)msg2.msg_controllen;
        if (msg->msg_name) {
          sockaddr2linux(&bsd, msg2.msg_namelen, msg->msg_name,
                         &msg->msg_namelen);
          // linux gives an unnamed sender no address at all
          if (msg2.msg_namelen < 2 ||
              (bsd.sa.sa_family == __af2host(AF_UNIX) &&
               msg->msg_namelen <= 2))
            msg->msg_namelen = 0;
          // and a unix stream's bound peer, which xnu never names
          if (IsXnu() && !msg->msg_namelen)
            __xnu_unix_stream_sender(fd, msg->msg_name, &msg->msg_namelen,
                                     cap_name);
        }
        if (cut) {
          alignas(8) char lin[4096];
          size_t n = __cmsg2linux(own, msg2.msg_controllen, lin, sizeof(lin));
          n = __ds_rewrite(fd, &bsd, msg2.msg_namelen, lin, n, sizeof(lin));
          msg->msg_controllen = recvmsg_cut(lin, n, msg->msg_control, cap,
                                            &ctrunc);
          if (cloexec)
            recvmsg_cloexec(msg);
          recvmsg_adopt(msg);
        } else if (msg->msg_control) {
          // the linux layout grows, so convert out of a copy
          size_t bytes = msg2.msg_controllen;
#pragma GCC push_options
#pragma GCC diagnostic ignored "-Walloca-larger-than="
          void *control = alloca(bytes);
#pragma GCC pop_options
          CheckLargeStackAllocation(control, bytes);
          memcpy(control, msg->msg_control, bytes);
          msg->msg_controllen = __cmsg2linux(control, bytes, msg->msg_control,
                                             msg->msg_controllen);
          if (cloexec)
            recvmsg_cloexec(msg);
          if (IsXnu())
            recvmsg_adopt(msg);
        } else {
          msg->msg_controllen = 0;
        }
        // xnu hands back the flags it was called with as well
        msg->msg_flags = __msg2linux(bsdflags) &
                         (MSG_TRUNC | MSG_CTRUNC | MSG_OOB);
        if (ctrunc)
          msg->msg_flags |= MSG_CTRUNC;
        // SO_PASSCRED, see passcred.c: a message that carries no
        // credentials reads as nobody's, as linux has it
        if (IsXnu() && fd < __get_pib()->fds.n &&
            __get_pib()->fds.p[fd].passcred && (rc > 0 || msg->msg_controllen))
          __cred_prepend(msg, cap, __xnu_unix_cred(fd));
        // SO_TIMESTAMP of an inet stream socket, see dualstack-xnu.c
        if (IsXnu() && rc > 0 && fd < __get_pib()->fds.n &&
            __get_pib()->fds.p[fd].sotimestamp &&
            __xnu_sock_type(fd) == SOCK_STREAM)
          recvmsg_stamp(msg, cap);
        // TCP_INQ, see tcphint.c
        if (__tcpinq_p(fd))
          __inq_append(fd, msg, cap);
      }
    } else {
      rc = sys_recvmsg(fd, msg, hflags);
      if (rc != -1)
        msg->msg_flags = __msg2linux(msg->msg_flags);
    }
  } else if (__isfdopen(fd)) {
    struct Fd *f = __get_pib()->fds.p + fd;
    if (errqueue) {
      // there's no error queue here, and an empty one is EAGAIN on linux
      // whether or not the socket would block
      rc = eagain();
    } else if (__isfdkind(fd, kFdSocket) && f->type != SOCK_STREAM &&
               f->family != AF_UNIX && f->family != AF_PACKET) {
      rc = sys_recvmsg_nt(fd, msg, flags);
    } else if (__isfdkind(fd, kFdSocket) && __udg_nt(f)) {
      rc = __udg_recvmsg_nt(fd, msg, flags, cloexec);
    } else if (__isfdkind(fd, kFdSocket)) {
      rc = sys_recvfrom_nt(fd, msg->msg_iov, msg->msg_iovlen, flags,
                           msg->msg_name,
                           msg->msg_name ? &msg->msg_namelen : 0);
      if (rc != -1) {
        msg->msg_flags = f->msgtrunc ? MSG_TRUNC : 0;
        if (msg->msg_control) {
          if (__scm_stream_nt(f)) {
            __scm_take_nt(f, msg, cloexec, flags & MSG_PEEK);
          } else {
            // a tcp socket's SO_TIMESTAMP and TCP_INQ messages
            msg->msg_controllen =
                __inet_cmsgs_nt(f, msg->msg_control, msg->msg_controllen);
          }
        } else {
          // descriptors with nowhere to go are closed, as linux does
          msg->msg_controllen = 0;
          if (__scm_stream_nt(f) && !(flags & MSG_PEEK) &&
              __scm_discard_nt(f))
            msg->msg_flags |= MSG_CTRUNC;
        }
      }
    } else if (__sockpair_nt(f) && __isfdkind(fd, kFdFile)) {
      if ((got = sys_recv_msgpipe_nt(fd, msg->msg_iov, msg->msg_iovlen, flags,
                                     msg, cloexec)) != -1) {
        if (msg->msg_name)
          msg->msg_namelen = 0;  // the peer is unnamed
        rc = got;
      } else {
        rc = -1;
      }
    } else {
      rc = enotsock();
    }
  } else {
    rc = ebadf();
  }
  END_CANCELATION_POINT;

#if SYSDEBUG && _DATATRACE
  if (__strace > 0 && strace_enabled(0) > 0) {
    if (!msg || (rc == -1 && errno == EFAULT)) {
      DATATRACE("recvmsg(%d, %p, %#x) → %'ld% m", fd, msg, flags, rc);
    } else {
      kprintf(STRACE_PROLOGUE "recvmsg(%d, [{", fd);
      if (msg->msg_namelen)
        kprintf(".name=%#.*hhs, ", msg->msg_namelen, msg->msg_name);
      if (msg->msg_controllen)
        kprintf(".control=%#.*hhs, ", msg->msg_controllen, msg->msg_control);
      if (msg->msg_flags)
        kprintf(".flags=%#x, ", msg->msg_flags);
      kprintf(".iov=%s", DescribeIovec(rc, msg->msg_iov, msg->msg_iovlen));
      kprintf("], %#x) → %'ld% m\n", flags, rc);
    }
  }
#endif

  return rc;
}
