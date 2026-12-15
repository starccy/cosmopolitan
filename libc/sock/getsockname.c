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
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/strace.h"
#include "libc/nt/errors.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/nt/winsock.h"
#include "libc/sock/internal.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/sock/struct/sockaddr.internal.h"
#include "libc/sock/struct/sockaddr6.h"
#include "libc/sock/syscall_fd.internal.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"

__msabi extern typeof(__sys_getsockname_nt) *const __imp_getsockname;
__msabi extern typeof(__sys_getpeername_nt) *const __imp_getpeername;

textwindows static int getsockname_nt_thunk(uint64_t x, void *y, uint32_t *z) {
  return __imp_getsockname(x, y, z);
}

textwindows static int getpeername_nt_thunk(uint64_t x, void *y, uint32_t *z) {
  return __imp_getpeername(x, y, z);
}

textwindows static int getname_nt(uint64_t x, void *y, uint32_t *z,
                                  int impl(uint64_t, void *, uint32_t *)) {
  uint32_t addrcapacity = *z;
  if (impl(x, y, z) == -1)
    return -1;
  __unfixsunpath(y, z, addrcapacity);
  return 0;
}

textwindows dontinline static int getsockname_nt(uint64_t x, void *y,
                                                 uint32_t *z) {
  return getname_nt(x, y, z, getsockname_nt_thunk);
}

textwindows dontinline static int getpeername_nt(uint64_t x, void *y,
                                                 uint32_t *z) {
  return getname_nt(x, y, z, getpeername_nt_thunk);
}

static int __getsockpeername(int fd, struct sockaddr *out_addr,
                             uint32_t *inout_addrsize, const char *name,
                             int impl_sysv(int, void *, uint32_t *),
                             int impl_win32(uint64_t, void *, uint32_t *)) {
  int rc;
  struct sockaddr_storage ss;
  uint32_t size = sizeof(ss);

  memset(&ss, 0, sizeof(ss));
  if (kisdangerous(out_addr) || kisdangerous(inout_addrsize)) {
    rc = efault();
  } else if (IsWindows()) {
    if (__isfdkind(fd, kFdSocket) &&
        __unix_page_name_nt(__get_pib()->fds.p + fd,
                            impl_win32 == getpeername_nt, &ss, &size)) {
      // a name bound after the connect, see bind-nt.c
      rc = 0;
    } else if (__isfdopen(fd) && __sockpair_nt(__get_pib()->fds.p + fd)) {
      // unnamed, which linux says with the family alone
      ss.ss_family = AF_UNIX;
      size = sizeof(ss.ss_family);
      rc = 0;
    } else if (__isfdkind(fd, kFdSocket) &&
               __udg_nt(__get_pib()->fds.p + fd)) {
      rc = __udg_getname_nt(__get_pib()->fds.p + fd,
                            impl_win32 == getpeername_nt, &ss, &size);
    } else if (__isfdkind(fd, kFdSocket) && impl_win32 == getpeername_nt &&
               __icmp_nt(__get_pib()->fds.p + fd)) {
      // a ping socket's peer is kept by connect-nt.c, see icmp-nt.c
      rc = __icmp_peer_nt(__get_pib()->fds.p + fd, &ss, &size) ? 0
                                                               : enotconn();
    } else if (__isfdkind(fd, kFdSocket) &&
               __get_pib()->fds.p[fd].unnamed &&
               impl_win32 == getsockname_nt) {
      // a datagram socket linux unbound when it was disconnected, see
      // connect-nt.c: the family alone
      ss.ss_family = __get_pib()->fds.p[fd].family;
      size = ss.ss_family == AF_INET6 ? sizeof(struct sockaddr_in6)
                                      : sizeof(struct sockaddr_in);
      rc = 0;
    } else if (__isfdkind(fd, kFdSocket) &&
               impl_win32 == getpeername_nt &&
               __inet_stream_nt(__get_pib()->fds.p + fd) &&
               (__connect_failed_nt(__get_pib()->fds.p + fd) ||
                __get_pib()->fds.p[fd].connecting != kSockConnected ||
                __tcp_was_reset_nt(__get_pib()->fds.p + fd))) {
      // winsock would say so of a socket whose connect failed too,
      // but one still has the old peer until a new socket replaces it.
      // a reset connection has no peer either
      rc = enotconn();
    } else if (__isfdkind(fd, kFdSocket)) {
      rc = impl_win32(__get_pib()->fds.p[fd].handle, &ss, &size);
      // a handle winsock has yet to learn is connected, see inetsock-nt.c
      if (rc && impl_win32 == getpeername_nt &&
          WSAGetLastError() == WSAENOTCONN &&
          __get_pib()->fds.p[fd].connecting == kSockConnected &&
          __winsock_connected_nt(__get_pib()->fds.p[fd].handle)) {
        size = sizeof(ss);
        rc = impl_win32(__get_pib()->fds.p[fd].handle, &ss, &size);
      }
      if (rc) {
        if (impl_win32 == getsockname_nt && WSAGetLastError() == WSAEINVAL) {
          // The socket has not been bound to an address with bind, or
          // ADDR_ANY is specified in bind but connection has not yet
          // occurred. -MSDN
          ss.ss_family = __get_pib()->fds.p[fd].family;
          rc = 0;
        } else {
          rc = __winsockerr();
        }
      } else {
        ss.ss_family = __af2linux(ss.ss_family);
        if (impl_win32 == getsockname_nt && __get_pib()->fds.p[fd].mcbind &&
            ss.ss_family == AF_INET && size >= sizeof(struct sockaddr_in))
          ((struct sockaddr_in *)&ss)->sin_addr.s_addr =
              __get_pib()->fds.p[fd].mcbind;
        // a datagram socket connected to port 0 has no peer on linux
        if (impl_win32 == getpeername_nt &&
            __inet_dgram_nt(__get_pib()->fds.p + fd) &&
            size >= sizeof(struct sockaddr_in) &&
            !((struct sockaddr_in *)&ss)->sin_port)
          rc = enotconn();
      }
    } else {
      rc = ebadf();
    }
  } else {
    rc = impl_sysv(fd, &ss, &size);
    // a disconnected inet datagram socket as linux names it
    if (!rc && IsXnu() && impl_sysv == __sys_getsockname && __xnu_udp(fd))
      __xnu_udp_sockname(fd, (union sockaddr_storage_bsd *)&ss, size);
    // xnu says EINVAL for the peer of a connection that's gone
    if (rc == -1 && IsXnu() && errno == EINVAL && impl_sysv == __sys_getpeername)
      errno = ENOTCONN;
  }

  if (!rc) {
    if (IsBsd())
      __convert_bsd_to_sockaddr(&ss);
    // a windows path is measured as a string, as linux measures one; an
    // abstract name (a nul first) is as long as it was given
    bool measured = IsWindows() && !(__isfdkind(fd, kFdSocket) &&
                                     __udg_nt(__get_pib()->fds.p + fd));
    if (measured && ss.ss_family == AF_UNIX &&
        size > offsetof(struct sockaddr_un, sun_path) &&
        !((struct sockaddr_un *)&ss)->sun_path[0])
      measured = false;
    __write_sockaddr(&ss, measured ? 0 : size, out_addr, inout_addrsize);
  }

  STRACE("%s(%d, [%s]) -> %d% lm", name, fd,
         DescribeSockaddr(out_addr, inout_addrsize ? *inout_addrsize : 0), rc);
  return rc;
}

/**
 * Returns details about network interface kernel granted socket.
 * @return 0 on success or -1 w/ errno
 * @see getpeername()
 */
int getsockname(int fd, struct sockaddr *out_addr, uint32_t *inout_addrsize) {
  return __getsockpeername(fd, out_addr, inout_addrsize, "getsockname",
                           __sys_getsockname,
                           SupportsWindows() ? getsockname_nt : 0);
}

/**
 * Returns details about remote end of connected socket.
 * @return 0 on success or -1 w/ errno
 * @see getsockname()
 */
int getpeername(int fd, struct sockaddr *out_addr, uint32_t *inout_addrsize) {
  return __getsockpeername(fd, out_addr, inout_addrsize, "getpeername",
                           __sys_getpeername,
                           SupportsWindows() ? getpeername_nt : 0);
}
