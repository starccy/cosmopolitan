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
#include "libc/intrin/kprintf.h"
#include "libc/intrin/strace.h"
#include "libc/macros.h"
#include "libc/sock/internal.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/msghdr.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/sock/struct/sockaddr6.h"
#include "libc/sock/struct/sockaddr.internal.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/errfuns.h"

/**
 * Sends data over network.
 *
 * This function blocks unless MSG_DONTWAIT is passed. In that case, the
 * non-error EWOULDBLOCK might be returned. It basically means we didn't
 * wait around to learn an amount of bytes were written that we know in
 * advance are guaranteed to be atomic.
 *
 * @param fd is the file descriptor returned by socket()
 * @param buf is the data to send, which we'll copy if necessary
 * @param size is the byte-length of buf
 * @param flags can have `MSG_OOB`, `MSG_DONTROUTE`, and `MSG_DONTWAIT`
 * @param opt_addr is a binary ip:port destination override, which is
 *     mandatory for UDP if connect() wasn't called
 * @param addrsize is the byte-length of addr's true polymorphic form
 * @return number of bytes transmitted, or -1 w/ errno
 * @error EINTR, EHOSTUNREACH, ECONNRESET (UDP ICMP Port Unreachable),
 *     EPIPE (if MSG_NOSIGNAL), EMSGSIZE, ENOTSOCK, EFAULT, etc.
 * @cancelationpoint
 * @asyncsignalsafe
 * @restartable (unless SO_SNDTIMEO on Linux or Windows)
 */
ssize_t sendto(int fd, const void *buf, size_t size, int flags,
               const struct sockaddr *opt_addr, uint32_t addrsize) {
  ssize_t rc;
  uint32_t bsdaddrsize;
  union sockaddr_storage_bsd bsd;
  if (!IsLinux())
    flags &= __MSG_NAMED;
  BEGIN_CANCELATION_POINT;

  struct sockaddr_in6 v4on6;
  if (IsXnu() && addrsize >= sizeof(struct sockaddr_in) && opt_addr &&
      !kisdangerous(opt_addr) &&
      !(opt_addr =
            __xnu_v4on6(fd, opt_addr, &addrsize, &v4on6, EHOSTUNREACH))) {
    rc = -1;
  } else if (addrsize && addrsize < sizeof(opt_addr->sa_family)) {
    rc = einval();
  } else if (addrsize && kisdangerous(opt_addr)) {
    rc = efault();
  } else if (addrsize && __sockaddr_too_short(opt_addr, addrsize)) {
    rc = einval();
  } else if (__isfdkind(fd, kFdZip)) {
    rc = enotsock();
  } else if (!IsWindows()) {
    int hflags = __msg2host(flags);
    int ustream, mismatch;
    struct sockaddr_in6 lo;
    opt_addr = __xnu_loopback(opt_addr, addrsize, &lo);
    if (hflags == -1) {
      rc = einval();
    } else if (IsXnu() && opt_addr && addrsize &&
               opt_addr->sa_family == AF_UNIX &&
               (ustream = __xnu_unix_stream_state(fd))) {
      // linux won't take a destination on a unix stream: EISCONN on a
      // connected one, EOPNOTSUPP otherwise. xnu sends, or says ENOTCONN
      rc = ustream == 2 ? eisconn() : eopnotsupp();
    } else if (IsXnu() && opt_addr && addrsize >= 4 &&
               (opt_addr->sa_family == AF_INET ||
                opt_addr->sa_family == AF_INET6) &&
               !((const struct sockaddr_in *)opt_addr)->sin_port &&
               __xnu_sock_type(fd) == SOCK_DGRAM && !__xnu_icmp(fd)) {
      // linux refuses a datagram to port 0; xnu says EADDRNOTAVAIL
      rc = einval();
    } else if (IsXnu() && (mismatch = __xnu_af_mismatch(fd, opt_addr, addrsize))) {
      errno = mismatch;
      rc = -1;
    } else if (IsXnu() && __xnu_udp(fd) &&
               __xnu_udp_presend(fd, opt_addr, addrsize, size) == -1) {
      rc = -1;
    } else if (IsXnu() && (!opt_addr || !addrsize)) {
      rc = __xnu_unix_sendto(fd, buf, size, flags, 0, 0);
    } else if (!IsBsd() || !opt_addr || !addrsize) {
      rc = sys_sendto(fd, buf, size, hflags, opt_addr, addrsize);
    } else if (!(rc = sockaddr2bsd(opt_addr, addrsize, &bsd, &bsdaddrsize))) {
      rc = IsXnu() ? __xnu_unix_sendto(fd, buf, size, flags, &bsd, bsdaddrsize)
                   : sys_sendto(fd, buf, size, hflags, &bsd, bsdaddrsize);
      if (rc == -1 && errno == EISCONN && IsXnu()) {
        ssize_t r = __xnu_unix_sendto_connected(
            fd,
            &(struct msghdr){.msg_name = (void *)opt_addr,
                             .msg_namelen = addrsize,
                             .msg_iov = &(struct iovec){(void *)buf, size},
                             .msg_iovlen = 1},
            flags);
        if (r != -2)
          rc = r;
        else
          errno = EISCONN;
      }
    }
    if (IsXnu() && __xnu_udp(fd))
      __xnu_udp_sent(fd, rc, &(struct iovec){(void *)buf, size}, 1, opt_addr,
                     addrsize);
  } else if (__isfdopen(fd)) {
    if (__isfdkind(fd, kFdSocket)) {
      rc = sys_sendto_nt(fd, (struct iovec[]){{(void *)buf, size}}, 1, flags,
                         opt_addr, addrsize);
    } else if (__scm_msgpipe_nt(__get_pib()->fds.p + fd)) {
      rc = __scm_msgpipe_send_nt(
          fd,
          &(struct msghdr){.msg_name = (void *)opt_addr,
                           .msg_namelen = opt_addr ? addrsize : 0,
                           .msg_iov = &(struct iovec){(void *)buf, size},
                           .msg_iovlen = 1},
          flags);
    } else if (__isfdkind(fd, kFdFile)) {
      if (flags) {
        rc = einval();
      } else if (opt_addr) {
        rc = eisconn();
      } else {
        rc = sys_write_nt(fd, (struct iovec[]){{(void *)buf, size}}, 1, -1);
      }
    } else {
      rc = enotsock();
    }
  } else {
    rc = ebadf();
  }

  if (IsWindows() && rc > 0 && _weaken(__fasync_wrote))
    _weaken(__fasync_wrote)(fd);
  END_CANCELATION_POINT;
  DATATRACE("sendto(%d, %#.*hhs%s, %'zu, %s, %s) → %'ld% lm", fd,
            MAX(0, MIN(40, rc)), buf, rc > 40 ? "..." : "", size,
            DescribeMsg(flags), DescribeSockaddr(opt_addr, addrsize), rc);
  return rc;
}
