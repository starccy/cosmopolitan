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
#include "libc/intrin/strace.h"
#include "libc/errno.h"
#include "libc/calls/state.internal.h"
#include "libc/sock/internal.h"
#include "libc/sock/tcpinfo.internal.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sock/sock.h"
#include "libc/sock/syscall_fd.internal.h"
#include "libc/sysv/consts/shut.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"

/**
 * Disables sends or receives on a socket, without closing.
 *
 * @param fd is the open file descriptor for the socket
 * @param how can be SHUT_RD, SHUT_WR, or SHUT_RDWR
 * @return 0 on success or -1 on error
 * @asyncsignalsafe
 */
int shutdown(int fd, int how) {
  int rc;
  if (__isfdkind(fd, kFdZip)) {
    rc = enotsock();
  } else if (IsXnu() && (how == SHUT_RD || how == SHUT_WR || how == SHUT_RDWR) &&
             __xnu_unix_family(fd)) {
    rc = __xnu_unix_shutdown(fd, how);
  } else if (IsXnu() && (how == SHUT_RD || how == SHUT_WR || how == SHUT_RDWR) &&
             (rc = __xnu_tcp_shutdown(fd, how)) != -2) {
    // see tcp-xnu.c
  } else if (IsXnu() && (how == SHUT_RD || how == SHUT_WR || how == SHUT_RDWR) &&
             (rc = __xnu_udp_shutdown(fd, how)) != -2) {
  } else if (!IsWindows()) {
    int e = errno;
    rc = sys_shutdown(fd, how);
    // what's been shut, for poll() to tell linux's POLLHUP from xnu's
    if (!rc && IsXnu()) {
      __fds_lock();
      if (__ensurefds_unlocked(fd) != -1)
        __get_pib()->fds.p[fd].shut |=
            how == SHUT_RD ? 1 : how == SHUT_WR ? 2 : 3;
      __fds_unlock();
    }
    // linux shuts a unix socket down without a word whatever its state,
    // where xnu says ENOTCONN once there's no connection, or no longer
    if (rc == -1 && errno == ENOTCONN && IsXnu() && __xnu_unix_family(fd)) {
      errno = e;
      rc = 0;
    }
    // linux minds a shutdown only once a tcp socket is closed; xnu
    // once its own side has sent the fin, so a second SHUT_WR fails
    if (rc == -1 && errno == ENOTCONN && IsXnu() &&
        __xnu_sock_type(fd) == SOCK_STREAM && !__xnu_unix_family(fd)) {
      int state = __tcp_state_xnu(fd);
      if (state == TCPI_FIN_WAIT1 || state == TCPI_FIN_WAIT2 ||
          state == TCPI_CLOSING || state == TCPI_LAST_ACK ||
          state == TCPI_CLOSE_WAIT || state == TCPI_ESTABLISHED) {
        errno = e;
        rc = 0;
      }
    }
  } else if (!__isfdopen(fd)) {
    rc = ebadf();
  } else if (how != SHUT_RD && how != SHUT_WR && how != SHUT_RDWR) {
    rc = einval();
  } else if (__isfdkind(fd, kFdSocket)) {
    rc = sys_shutdown_nt(&__get_pib()->fds.p[fd], how);
  } else if (__scm_msgpipe_nt(&__get_pib()->fds.p[fd])) {
    rc = __scm_msgpipe_shutdown_nt(&__get_pib()->fds.p[fd], how);
  } else {
    rc = enotsock();
  }
  STRACE("shutdown(%d, %d) -> %d% lm", fd, how, rc);
  return rc;
}
