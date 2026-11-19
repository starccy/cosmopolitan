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
#include "libc/calls/cp.internal.h"
#include "libc/calls/internal.h"
#include "libc/dce.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/af.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/intrin/weaken.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/strace.h"
#include "libc/errno.h"
#include "libc/sock/internal.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/sock/struct/sockaddr6.h"
#include "libc/sock/struct/sockaddr.internal.h"
#include "libc/sock/syscall_fd.internal.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/intrin/atomic.h"

extern atomic_uint __tcp_snmp_xnu[5];

/**
 * Connects socket to remote end.
 *
 * When `fd` is in `O_NONBLOCK` mode, this raises `EINPROGRESS`. To wait
 * for establishment poll() function may be called using `POLLOUT`. Then
 * `SO_ERROR` may be used to check for errors.
 *
 * Connectionless sockets, e.g. UDP, can be connected too. The benefit
 * is not needing to specify the remote address on each send. It also
 * means getsockname() can be called to retrieve routing details.
 *
 * On Linux, your `SO_SNDTIMEO` will timeout connect(). Other OSes (i.e.
 * Windows, MacOS, and BSDs) do not support this and will block forever.
 *
 * On Windows, when this function blocks, there may be a 10 millisecond
 * delay on the handling of signals or thread cancelation.
 *
 * @return 0 on success or -1 w/ errno
 * @raise EINPROGRESS if `O_NONBLOCK` and connecting process initiated
 * @raise EALREADY if a `O_NONBLOCK` connecting already in flight
 * @raise EADDRINUSE if local address is already in use
 * @raise EINTR if a signal handler was called instead
 * @raise ENETUNREACH if network is unreachable
 * @raise ETIMEDOUT if connection timed out
 * @raise EISCONN if already connected
 * @cancelationpoint
 * @asyncsignalsafe
 * @restartable (unless SO_RCVTIMEO)
 */
int connect(int fd, const struct sockaddr *addr, uint32_t addrsize) {
  int rc;
  BEGIN_CANCELATION_POINT;

  struct sockaddr_in6 v4on6;
  if (IsXnu() && addrsize >= sizeof(struct sockaddr_in) &&
      !kisdangerous(addr) &&
      !(addr = __xnu_v4on6(fd, addr, &addrsize, &v4on6, EAFNOSUPPORT))) {
    rc = -1;
  } else if (addrsize < sizeof(addr->sa_family)) {
    rc = einval();
  } else if (kisdangerous(addr)) {
    rc = efault();
  } else if (__sockaddr_too_short(addr, addrsize)) {
    rc = einval();
  } else if (__isfdkind(fd, kFdZip)) {
    rc = enotsock();
  } else if (!IsWindows()) {
    struct sockaddr_in6 lo;
    const char *name;
    size_t namelen;
    // the connects of this process on unix sockets go one at a time,
    // in the order a listener of ours will accept them, see
    // unixpeer-xnu.c
    bool unix_xnu = IsXnu() && addr->sa_family == AF_UNIX;
    if (unix_xnu)
      __xnu_unix_connect_lock();
    // linux takes a datagram connect to port 0 as a disconnect, which
    // leaves the socket bound and getpeername() ENOTCONN; xnu says
    // EADDRNOTAVAIL
    struct sockaddr unspec = {AF_UNSPEC};
    int mismatch;
    if (unix_xnu && (mismatch = __xnu_unix_type_mismatch(fd, addr, addrsize))) {
      errno = mismatch;
      rc = -1;
    } else if (IsXnu() && (mismatch = __xnu_af_mismatch(fd, addr, addrsize))) {
      errno = mismatch;
      rc = -1;
    } else if (IsXnu() && addrsize >= 4 &&
        (addr->sa_family == AF_INET || addr->sa_family == AF_INET6) &&
        !((const struct sockaddr_in *)addr)->sin_port &&
        __xnu_sock_type(fd) == SOCK_DGRAM) {
      int e = errno;
      if (__xnu_udp(fd))
        __xnu_udp_connect0(fd, addr, addrsize);
      sys_connect(fd, &unspec, sizeof(unspec));
      if (__xnu_udp(fd))
        __xnu_udp_disconnected(fd, 2);
      errno = e;
      rc = 0;
    } else if (IsXnu() && addrsize >= 4 &&
               (addr->sa_family == AF_INET || addr->sa_family == AF_INET6) &&
               !((const struct sockaddr_in *)addr)->sin_port &&
               __xnu_sock_type(fd) == SOCK_STREAM) {
      // nothing listens on port 0, which linux refuses as it would any
      // port; xnu says EADDRNOTAVAIL
      rc = econnrefused();
    } else {
      if (IsXnu())
        __xnu_tcp_reap();
      const void *to = __xnu_loopback(addr, addrsize, &lo);
      struct sockaddr_in6 lo2;
      if (IsXnu() && __xnu_sock_type(fd) == SOCK_STREAM)
        to = __xnu_tcp_refused(to, addrsize, &lo2);
      if (IsXnu() && __xnu_udp(fd))
        __xnu_udp_mcast_if(fd, to, addrsize);
      rc = sys_connect(fd, to, addrsize);
      if (IsXnu())
        rc = __xnu_tcp_connected(fd, rc, to, addrsize);
      if (IsXnu() && __xnu_sock_type(fd) == SOCK_STREAM &&
          _weaken(__tcp_snmp_xnu)) {
        atomic_fetch_add_explicit(&(*_weaken(__tcp_snmp_xnu))[0], 1,
                                  memory_order_relaxed);
        if (rc == -1 && errno == ECONNREFUSED) {
          atomic_fetch_add_explicit(&(*_weaken(__tcp_snmp_xnu))[2], 1,
                                    memory_order_relaxed);
          atomic_fetch_add_explicit(&(*_weaken(__tcp_snmp_xnu))[4], 1,
                                    memory_order_relaxed);
        }
      }
      if (rc != -1 && IsXnu() && __xnu_udp(fd)) {
        if (addr->sa_family == AF_UNSPEC)
          __xnu_udp_disconnected(fd, 1);
        else
          __xnu_udp_connected(fd);
      }
      if (rc == -1 && IsXnu())
        __xnu_tcp_connect_error(fd);
    }
    if (unix_xnu) {
      if (rc != -1) {
        __xnu_unix_note_peer(fd);
        if (__xnu_sock_type(fd) == SOCK_STREAM)
          __xnu_unix_connected(fd);
      }
      __xnu_unix_connect_unlock();
    }
    if (rc == -1 && IsXnu() && addr->sa_family == AF_UNIX) {
      // a missing abstract name, a plain file, and a listener's own
      // address: ECONNREFUSED, ECONNREFUSED and EINVAL on linux
      if (errno == ENOENT && __abstract_name(addr, addrsize, &name, &namelen))
        errno = ECONNREFUSED;
      else if (errno == ENOTSOCK)
        errno = ECONNREFUSED;
      else if (errno == EOPNOTSUPP)
        errno = EINVAL;
    }
  } else if (!__isfdopen(fd)) {
    rc = ebadf();
  } else if (__isfdkind(fd, kFdSocket)) {
    rc = sys_connect_nt(&__get_pib()->fds.p[fd], addr, addrsize);
  } else {
    rc = enotsock();
  }

  END_CANCELATION_POINT;
  STRACE("connect(%d, %s) → %d% lm", fd, DescribeSockaddr(addr, addrsize), rc);
  return rc;
}
