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
#include "libc/calls/fasync.internal.h"
#include "libc/intrin/weaken.h"
#include "libc/calls/internal.h"
#include "libc/calls/struct/iovec.h"
#include "libc/calls/struct/iovec.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/describeflags.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/strace.h"
#include "libc/runtime/runtime.h"
#include "libc/sock/internal.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/msghdr.h"
#include "libc/sock/struct/msghdr.internal.h"
#include "libc/sock/struct/sockaddr.internal.h"
#include "libc/runtime/stack.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sock/struct/cmsghdr.h"
#include "libc/sysv/consts/scm.h"
#include "libc/sysv/consts/ip.h"
#include "libc/sysv/consts/ipv6.h"
#include "libc/sysv/consts/sol.h"
#include "libc/sysv/errfuns.h"

// whether an SCM_RIGHTS of msg carries a pidfd of xnu's kind
static bool RightsHavePidfd(const struct msghdr *msg) {
  struct Fds *t = &__get_pib()->fds;
  for (struct cmsghdr *c = CMSG_FIRSTHDR(msg); c; c = CMSG_NXTHDR(msg, c)) {
    if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS ||
        c->cmsg_len < CMSG_LEN(0))
      continue;
    int *fds = (int *)CMSG_DATA(c);
    for (size_t i = 0; i < (c->cmsg_len - CMSG_LEN(0)) / sizeof(int); ++i)
      if (fds[i] >= 0 && fds[i] < t->n && t->p[fds[i]].xnupidfd)
        return true;
  }
  return false;
}

/**
 * Sends a message on a socket.
 *
 * @param fd is the file descriptor returned by socket()
 * @param msg is a pointer to a struct msghdr containing all the required
 *            parameters (the destination address, buffers, ...)
 * @param flags MSG_OOB, MSG_DONTROUTE, MSG_PARTIAL, MSG_NOSIGNAL, etc.
 * @return number of bytes transmitted, or -1 w/ errno
 * @error EINTR, EHOSTUNREACH, ECONNRESET (UDP ICMP Port Unreachable),
 *     EPIPE (if MSG_NOSIGNAL), EMSGSIZE, ENOTSOCK, EFAULT, etc.
 * @cancelationpoint
 * @asyncsignalsafe
 * @restartable (unless SO_RCVTIMEO)
 */
ssize_t sendmsg(int fd, const struct msghdr *msg, int flags) {
  int ttl_saved = -1;
  int64_t rc;
  struct msghdr msg2, fixed, noted;
  union sockaddr_storage_bsd bsd;
  if (!IsLinux())
    flags &= __MSG_NAMED;

  // a control buffer written through musl's cmsghdr, see __cmsg_musl_lengths
  if (msg->msg_control && msg->msg_controllen &&
      __cmsg_musl_lengths(msg->msg_control, msg->msg_controllen, false)) {
    size_t bytes = msg->msg_controllen;
#pragma GCC push_options
#pragma GCC diagnostic ignored "-Walloca-larger-than="
    void *control = alloca(bytes);
#pragma GCC pop_options
    CheckLargeStackAllocation(control, bytes);
    memcpy(control, msg->msg_control, bytes);
    __cmsg_musl_lengths(control, bytes, true);
    memcpy(&fixed, msg, sizeof(fixed));
    fixed.msg_control = control;
    msg = &fixed;
  }

  // a pidfd among the rights goes as a note on xnu, see pidfdpass-xnu.c
  int notes[8], nnotes = 0;
  if (IsXnu() && msg->msg_control && msg->msg_controllen &&
      RightsHavePidfd(msg)) {
    size_t bytes = msg->msg_controllen;
#pragma GCC push_options
#pragma GCC diagnostic ignored "-Walloca-larger-than="
    void *control = alloca(bytes);
#pragma GCC pop_options
    CheckLargeStackAllocation(control, bytes);
    memcpy(control, msg->msg_control, bytes);
    memcpy(&noted, msg, sizeof(noted));
    noted.msg_control = control;
    msg = &noted;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(msg); c; c = CMSG_NXTHDR(msg, c)) {
      if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS ||
          c->cmsg_len < CMSG_LEN(0))
        continue;
      int *fds = (int *)CMSG_DATA(c);
      for (size_t i = 0; i < (c->cmsg_len - CMSG_LEN(0)) / sizeof(int); ++i) {
        int note;
        if (nnotes < ARRAYLEN(notes) &&
            (note = __pidfd_standin_xnu(fds[i])) != -1)
          fds[i] = notes[nnotes++] = note;
      }
    }
  }

  BEGIN_CANCELATION_POINT;
  if (__isfdkind(fd, kFdZip)) {
    rc = enotsock();
  } else if (!IsWindows()) {
    int hflags = __msg2host(flags);
    if (hflags == -1) {
      rc = einval();
    } else if (IsBsd() && (msg->msg_name || msg->msg_control)) {
      rc = 0;
      memcpy(&msg2, msg, sizeof(msg2));
      // the control messages are checked before the address, as linux
      // does. SCM_CREDENTIALS doesn't go to the host, see passcred.c; a
      // per-packet TOS or TTL is a byte or an int, a hop limit or a
      // traffic class an int
      if (msg->msg_control)
        for (struct cmsghdr *c = CMSG_FIRSTHDR(msg); c && !rc;
             c = CMSG_NXTHDR(msg, c)) {
          size_t data = c->cmsg_len >= CMSG_LEN(0) ? c->cmsg_len - CMSG_LEN(0) : 0;
          if (c->cmsg_len < CMSG_LEN(0))
            rc = einval();
          else if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_CREDENTIALS)
            rc = __cred_check(c);
          else if (c->cmsg_level == SOL_IP &&
                   (c->cmsg_type == IP_TOS || c->cmsg_type == IP_TTL) &&
                   data != 1 && data != sizeof(int))
            rc = einval();
          else if (c->cmsg_level == SOL_IPV6 &&
                   (c->cmsg_type == IPV6_TCLASS ||
                    c->cmsg_type == IPV6_HOPLIMIT) &&
                   data != sizeof(int))
            rc = einval();
        }
      // linux takes a zero length as no address, whatever msg_name is
      if (rc) {
      } else if (msg->msg_name && msg->msg_namelen) {
        struct sockaddr_in6 v4on6;
        uint32_t namelen = msg->msg_namelen;
        const void *name = __xnu_v4on6(fd, msg->msg_name, &namelen, &v4on6,
                                       EHOSTUNREACH);
        if (!name)
          rc = -1;
        else if (!(rc = sockaddr2bsd(name, namelen, &bsd, &msg2.msg_namelen)))
          msg2.msg_name = &bsd.sa;
      } else {
        msg2.msg_name = 0;
        msg2.msg_namelen = 0;
      }
      if (!rc && msg->msg_control) {
        // the bsd layout is never bigger than the linux one
        size_t bytes = msg->msg_controllen;
#pragma GCC push_options
#pragma GCC diagnostic ignored "-Walloca-larger-than="
        void *control = alloca(bytes);
#pragma GCC pop_options
        CheckLargeStackAllocation(control, bytes);
        ssize_t n = __cmsg2bsd(msg->msg_control, bytes, control, bytes);
        msg2.msg_control = n > 0 ? control : 0;
        msg2.msg_controllen = n > 0 ? n : 0;
        // xnu pays no attention to an IP_TTL control message: the
        // socket's ttl is changed for this send and put back after
        if (IsXnu()) {
          for (struct cmsghdr *c = CMSG_FIRSTHDR(msg); c;
               c = CMSG_NXTHDR(msg, c)) {
            if (c->cmsg_level != SOL_IP || c->cmsg_type != IP_TTL)
              continue;
            size_t dlen = c->cmsg_len - CMSG_LEN(0);
            int v = dlen == 1 ? *CMSG_DATA(c) : 0;
            if (dlen >= sizeof(int))
              memcpy(&v, CMSG_DATA(c), sizeof(v));
            uint32_t len = sizeof(ttl_saved);
            if (!getsockopt(fd, SOL_IP, IP_TTL, &ttl_saved, &len) &&
                setsockopt(fd, SOL_IP, IP_TTL, &v, sizeof(v)) == -1)
              ttl_saved = -1;
          }
        }
      }
      size_t bytes = 0;
      for (size_t i = 0; i < (uint32_t)msg->msg_iovlen; ++i)
        bytes += msg->msg_iov[i].iov_len;
      if (!rc && IsXnu() && __xnu_udp(fd) &&
          __xnu_udp_presend(fd, msg->msg_name && msg->msg_namelen ? msg->msg_name : 0,
                            msg->msg_namelen, bytes) == -1)
        rc = -1;
      if (!rc && IsXnu() && !bytes && msg2.msg_control &&
          __xnu_unix_stream_state(fd) == 2)
        // linux's unix_stream_sendmsg() never sends a message with no
        // data, so the rights with it go nowhere; xnu delivers them
        rc = 0;
      else if (!rc) {
        bool rights = false, creds = false;
        if (IsXnu() && msg->msg_control)
          for (struct cmsghdr *c = CMSG_FIRSTHDR(msg); c;
               c = CMSG_NXTHDR(msg, c)) {
            if (c->cmsg_level != SOL_SOCKET)
              continue;
            if (c->cmsg_type == SCM_RIGHTS && c->cmsg_len > CMSG_LEN(0)) {
              rights = true;
              // a tcp socket sent is shared, see tcp-xnu.c
              for (size_t i = 0; i < (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
                   ++i)
                __xnu_tcp_shared(((int *)CMSG_DATA(c))[i]);
            }
            if (c->cmsg_type == SCM_CREDENTIALS)
              creds = true;
          }
        if (IsXnu())
          __xnu_send_creds = creds;
        rc = IsXnu() ? __xnu_unix_sendmsg(fd, &msg2, flags)
                     : sys_sendmsg(fd, &msg2, hflags);
        if (IsXnu())
          __xnu_send_creds = false;
        // the boundary after a rights message, see unixpeer-xnu.c
        if (rc > 0 && rights && __xnu_unix_stream_state(fd) == 2 &&
            !__xnu_unix_seq(fd))
          __xnu_unix_rights_mark(fd);
      }
      if (ttl_saved != -1) {
        int e = errno;
        setsockopt(fd, SOL_IP, IP_TTL, &ttl_saved, sizeof(ttl_saved));
        errno = e;
      }
      if (rc == -1 && errno == EISCONN && IsXnu() && msg->msg_name &&
          msg->msg_namelen) {
        ssize_t r = __xnu_unix_sendto_connected(fd, msg, flags);
        if (r != -2)
          rc = r;
        else
          errno = EISCONN;
      }
      if (IsXnu() && __xnu_udp(fd))
        __xnu_udp_sent(fd, rc, msg->msg_iov, msg->msg_iovlen,
                       msg->msg_name && msg->msg_namelen ? msg->msg_name : 0,
                       msg->msg_namelen);
    } else {
      size_t bytes = 0;
      for (size_t i = 0; i < (uint32_t)msg->msg_iovlen; ++i)
        bytes += msg->msg_iov[i].iov_len;
      if (IsXnu() && __xnu_udp(fd) &&
          __xnu_udp_presend(fd, 0, 0, bytes) == -1)
        rc = -1;
      else
        rc = IsXnu() ? __xnu_unix_sendmsg(fd, msg, flags)
                     : sys_sendmsg(fd, msg, hflags);
      if (IsXnu() && __xnu_udp(fd))
        __xnu_udp_sent(fd, rc, msg->msg_iov, msg->msg_iovlen, 0, 0);
    }
  } else if (__isfdopen(fd)) {
    if (msg->msg_control && msg->msg_controllen) {
      if (__isfdkind(fd, kFdSocket) &&
          __scm_stream_nt(__get_pib()->fds.p + fd)) {
        rc = __scm_send_nt(fd, msg, flags);
      } else if (__isfdkind(fd, kFdSocket) &&
                 __udg_nt(__get_pib()->fds.p + fd)) {
        rc = __udg_sendto_nt(fd, msg->msg_iov, msg->msg_iovlen, flags,
                             msg->msg_name, msg->msg_namelen, msg);
      } else if (__isfdkind(fd, kFdSocket) &&
                 __icmp_nt(__get_pib()->fds.p + fd)) {
        rc = __icmp_send_nt(fd, msg->msg_iov, msg->msg_iovlen, msg->msg_name,
                            msg->msg_namelen);
      } else if (__scm_msgpipe_nt(__get_pib()->fds.p + fd)) {
        rc = __scm_msgpipe_send_nt(fd, msg, flags);
      } else if (__isfdkind(fd, kFdSocket) &&
                 __get_pib()->fds.p[fd].type != SOCK_STREAM &&
                 __get_pib()->fds.p[fd].family != AF_UNIX) {
        rc = sys_sendmsg_nt(fd, msg, flags);
      } else {
        rc = einval();
      }
    } else if (__isfdkind(fd, kFdSocket)) {
      rc = sys_sendto_nt(fd, msg->msg_iov, msg->msg_iovlen, flags,
                         msg->msg_name, msg->msg_namelen);
    } else if (__scm_msgpipe_nt(__get_pib()->fds.p + fd)) {
      rc = __scm_msgpipe_send_nt(fd, msg, flags);  // iovecs make one message
    } else if (__isfdkind(fd, kFdFile)) {  // e.g. socketpair
      rc = sys_write_nt(fd, msg->msg_iov, msg->msg_iovlen, -1);
    } else {
      rc = enotsock();
    }
  } else {
    rc = ebadf();
  }
  if (IsWindows() && rc > 0 && _weaken(__fasync_wrote))
    _weaken(__fasync_wrote)(fd);
  END_CANCELATION_POINT;
  for (int i = 0; i < nnotes; ++i)
    close(notes[i]);

#if SYSDEBUG && _DATATRACE
  // TODO(jart): Write a DescribeMsg() function.
  if (strace_enabled(0) > 0) {
    kprintf(STRACE_PROLOGUE "sendmsg(%d, ", fd);
    if (kisdangerous(msg)) {
      kprintf("%p", msg);
    } else {
      kprintf("{");
      kprintf(".name=%#.*hhs, ", msg->msg_namelen, msg->msg_name);
      if (msg->msg_controllen)
        kprintf(", .control=%#.*hhs, ", msg->msg_controllen, msg->msg_control);
      if (msg->msg_flags)
        kprintf(".flags=%#x, ", msg->msg_flags);
      kprintf(", .iov=%s",
              DescribeIovec(rc != -1 ? rc : -2, msg->msg_iov, msg->msg_iovlen));
    }
    kprintf(", %#x) → %'ld% m\n", flags, rc);
  }
#endif

  return rc;
}
