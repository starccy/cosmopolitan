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
#include "libc/intrin/fds.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/strace.h"
#include "libc/sock/internal.h"
#include "libc/sysv/consts/at.h"
#include "libc/sysv/consts/sock.h"
#include "libc/errno.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/stdio/rand.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/sock/struct/sockaddr.internal.h"
#include "libc/intrin/weaken.h"
#include "libc/macros.h"
#include "libc/str/str.h"
#include "libc/sock/sock.h"
bool __procfs_port_range(int *, int *);
bool __tcp_port_timewait_only_xnu(uint16_t);
#include "libc/sock/syscall_fd.internal.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"

/**
 * Assigns local address and port number to socket, e.g.
 *
 *     struct sockaddr_in in = {AF_INET, htons(12345), {htonl(0x7f000001)}};
 *     int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
 *     bind(fd, (struct sockaddr *)&in, sizeof(in));
 *
 * On Windows, Cosmopolitan's implementation of bind() takes care of
 * always setting the WIN32-specific `SO_EXCLUSIVEADDRUSE` option on
 * inet stream sockets in order to safeguard your servers from tests
 *
 * @param fd is the file descriptor returned by socket()
 * @param addr is usually the binary-encoded ip:port on which to listen
 * @param addrsize is the byte-length of addr's true polymorphic form
 * @return 0 on success or -1 w/ errno
 * @error ENETDOWN, EPFNOSUPPORT, etc.
 * @asyncsignalsafe
 */
int bind(int fd, const struct sockaddr *addr, uint32_t addrsize) {
  int rc;
  if (addrsize < sizeof(addr->sa_family)) {
    rc = einval();
  } else if (kisdangerous(addr)) {
    rc = efault();
  } else if (__sockaddr_too_short(addr, addrsize)) {
    rc = einval();
  } else if (__isfdkind(fd, kFdZip)) {
    rc = enotsock();
  } else if (addr->sa_family == AF_UNIX &&
             addrsize > sizeof(struct sockaddr_un)) {
    rc = einval();
  } else if (IsXnu() && addr->sa_family == AF_UNSPEC) {
    // linux lets an ipv4 socket bind AF_UNSPEC for compatibility, and
    // refuses it for ipv6; xnu refuses it for both
    union sockaddr_storage_bsd ss;
    uint32_t len = sizeof(ss);
    if (__sys_getsockname(fd, &ss, &len) == -1)
      rc = -1;
    else if (ss.sa.sa_family == AF_INET)
      rc = 0;
    else
      rc = eafnosupport();
  } else if (IsXnu() && addr->sa_family != AF_UNIX && __xnu_unix_family(fd)) {
    // linux's answer for a name of another family, where xnu says
    // EAFNOSUPPORT
    rc = einval();
  } else if (!IsWindows()) {
    const char *name;
    size_t namelen;
    struct sockaddr_un autobind;
    bool abstract = IsXnu() && __abstract_name(addr, addrsize, &name, &namelen);
    if (IsXnu() && !abstract && addrsize == offsetof(struct sockaddr_un, sun_path) &&
        addr->sa_family == AF_UNIX && __xnu_unix_family(fd)) {
      // linux's autobind: a fresh abstract name of five hex digits
      autobind.sun_family = AF_UNIX;
      autobind.sun_path[0] = 0;
      addr = (const struct sockaddr *)&autobind;
      addrsize = offsetof(struct sockaddr_un, sun_path) + 6;
      abstract = true;
      for (int try = 0;; ++try) {
        uint64_t r = _rand64();
        for (int i = 0; i < 5; ++i, r >>= 4)
          autobind.sun_path[1 + i] = "0123456789abcdef"[r & 15];
        if (!(rc = sys_bind(fd, addr, addrsize)) || errno != EADDRINUSE ||
            try == 64)
          break;
      }
    } else {
      if (IsXnu() && addr->sa_family != AF_UNIX)
        __xnu_tcp_reap();
      int lo, hi, ie;
      if (IsXnu() && (ie = __xnu_icmp_bind_error(fd, addr, addrsize))) {
        errno = ie;
        rc = -1;
      } else if (IsXnu() && __xnu_udp(fd) &&
          __xnu_udp_bind_conflict(fd, addr, addrsize) == -1) {
        rc = -1;
      } else if (IsXnu() && _weaken(__procfs_port_range) &&
                 (addr->sa_family == AF_INET || addr->sa_family == AF_INET6) &&
                 addrsize >= sizeof(struct sockaddr_in) &&
                 !((const struct sockaddr_in *)addr)->sin_port &&
                 _weaken(__procfs_port_range)(&lo, &hi)) {
        // the range /proc/sys/net/ipv4/ip_local_port_range was set to,
        // which xnu's kernel doesn't know about: the port is picked here
        union sockaddr_storage_linux pick;
        memcpy(&pick, addr, MIN(addrsize, sizeof(pick)));
        rc = -1;
        for (int port = lo; port <= hi; ++port) {
          pick.sin.sin_port = htons(port);
          if (!(rc = sys_bind(fd, &pick, addrsize)) || errno != EADDRINUSE)
            break;
        }
        // a port whose occupants are all connections in TIME_WAIT is
        // handed out again by linux; xnu does the same for a socket with
        // SO_REUSEADDR, which is set for the bind alone (0xffff and 4 are
        // its SOL_SOCKET and SO_REUSEADDR). the pcb list says which
        // ports those are
        int on = 0;
        uint32_t onlen = sizeof on;
        if (rc == -1 && errno == EADDRINUSE &&
            __xnu_sock_type(fd) == SOCK_STREAM &&
            _weaken(__tcp_port_timewait_only_xnu) &&
            !sys_getsockopt(fd, 0xffff, 4, &on, &onlen) && !on) {
          on = 1;
          sys_setsockopt(fd, 0xffff, 4, &on, sizeof on);
          for (int port = lo; port <= hi; ++port) {
            if (!_weaken(__tcp_port_timewait_only_xnu)(port))
              continue;
            pick.sin.sin_port = htons(port);
            if (!(rc = sys_bind(fd, &pick, addrsize)) || errno != EADDRINUSE)
              break;
          }
          on = 0;
          sys_setsockopt(fd, 0xffff, 4, &on, sizeof on);
          if (rc == -1)
            errno = EADDRINUSE;
        }
        if (rc == -1 && errno == EADDRINUSE)
          errno = EADDRINUSE;
      } else {
        rc = sys_bind(fd, addr, addrsize);
      }
      if (!rc && IsXnu() &&
          (addr->sa_family == AF_INET || addr->sa_family == AF_INET6)) {
        __xnu_tcp_bound(fd);
        if (__xnu_udp(fd))
          __xnu_udp_bound(fd, addr, addrsize);
      }
    }
    if (rc == -1 && errno == EADDRINUSE && abstract) {
      // the name's file may be a dead socket's, see abstract-xnu.c
      union sockaddr_storage_bsd bsd;
      uint32_t bsdsize;
      if (!sockaddr2bsd(addr, addrsize, &bsd, &bsdsize) &&
          __abstract_stale(&bsd, bsdsize)) {
        sys_unlinkat(AT_FDCWD, bsd.sun.sun_path, 0);
        rc = sys_bind(fd, addr, addrsize);
      }
      if (rc == -1)
        errno = EADDRINUSE;
    }
    if (!rc && abstract)
      __abstract_bound(fd);
    if (!rc && IsXnu() && addr->sa_family == AF_UNIX)
      __xnu_unix_note_type(fd, addr, addrsize);
    // a socket file is made with linux's mode: what fchmod() set on
    // the socket, else 0777 less the umask, where xnu uses 0666
    if (!rc && IsXnu() && !abstract && addr->sa_family == AF_UNIX &&
        addrsize > offsetof(struct sockaddr_un, sun_path) &&
        ((const struct sockaddr_un *)addr)->sun_path[0]) {
      char path[sizeof(((struct sockaddr_un *)0)->sun_path) + 1];
      size_t n = MIN(addrsize - offsetof(struct sockaddr_un, sun_path),
                     sizeof(path) - 1);
      memcpy(path, ((const struct sockaddr_un *)addr)->sun_path, n);
      path[n] = 0;
      unsigned mode = fd < __get_pib()->fds.n ? __get_pib()->fds.p[fd].mode : 0;
      unsigned mask = umask(0);
      umask(mask);
      if ((mode & 0170000) == 0140000) {
        mode &= 07777 & ~mask;
      } else {
        mode = 0777 & ~mask;
      }
      sys_fchmodat(AT_FDCWD, path, mode, 0);
    }
    // SO_PASSCRED set before the socket had a name
    if (!rc && IsXnu() && fd < __get_pib()->fds.n &&
        __get_pib()->fds.p[fd].passcred)
      __xnu_unix_passcred(fd, true);
  } else if (!__isfdopen(fd)) {
    rc = ebadf();
  } else if (__isfdkind(fd, kFdSocket)) {
    rc = sys_bind_nt(&__get_pib()->fds.p[fd], addr, addrsize);
  } else if (__scm_msgpipe_nt(&__get_pib()->fds.p[fd])) {
    rc = __unix_bind_taken_nt(addr, addrsize);
  } else {
    rc = enotsock();
  }
  STRACE("bind(%d, %s) -> %d% lm", fd, DescribeSockaddr(addr, addrsize), rc);
  return rc;
}
