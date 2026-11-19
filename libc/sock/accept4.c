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
#include "libc/errno.h"
#include "libc/intrin/strace.h"
#include "libc/calls/state.internal.h"
#include "libc/intrin/fds.h"
#include "libc/sock/internal.h"
#include "libc/sock/tcpinfo.internal.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/sock/struct/sockaddr.internal.h"
#include "libc/sock/syscall_fd.internal.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/weaken.h"
#include "libc/sysv/consts/sock.h"

extern atomic_uint __tcp_snmp_xnu[5];

/**
 * Creates client socket file descriptor for incoming connection.
 *
 * When `fd` is in `O_NONBLOCK` mode, this function will raise `EAGAIN`
 * when no client is available to accept. To wait until a client exists
 * the poll() function may be called using `POLLIN`.
 *
 * On Linux, your `SO_RCVTIMEO` will timeout accept4(). Other OSes (i.e.
 * Windows, MacOS, and BSDs) do not support this and will block forever.
 *
 * On Windows, when this function blocks, there may be a 10 millisecond
 * delay on the handling of signals or thread cancelation.
 *
 * @param fd is the server socket file descriptor
 * @param opt_out_addr will receive the remote address
 * @param opt_inout_addrsize provides and receives out_addr's byte length
 * @param flags can have SOCK_{CLOEXEC,NONBLOCK}, which may apply to
 *     both the newly created socket and the server one
 * @return client fd which needs close(), or -1 w/ errno
 * @raise EAGAIN if `O_NONBLOCK` and no clients pending
 * @cancelationpoint
 * @asyncsignalsafe
 * @restartable (unless SO_RCVTIMEO)
 */
int accept4(int fd, struct sockaddr *opt_out_addr, uint32_t *opt_inout_addrsize,
            int flags) {
  int rc;
  struct sockaddr_storage ss;
  uint32_t size = 0;
  BEGIN_CANCELATION_POINT;

  memset(&ss, 0, sizeof(ss));
  if (__isfdkind(fd, kFdZip)) {
    rc = enotsock();
  } else if (opt_out_addr && opt_inout_addrsize &&
             (int32_t)*opt_inout_addrsize < 0) {
    rc = einval();
  } else if (!IsWindows()) {
    // the kernel only asks the peer's name when a buffer is given,
    // and AF_ALG has no name to give (ECONNABORTED)
    rc = sys_accept4(fd, opt_out_addr ? &ss : 0, &size, flags);
    // xnu wakes an accept() whose listener went with ECONNABORTED; on
    // linux that's a shutdown(), which leaves a socket that isn't
    // listening, see tcp-xnu.c
    if (rc == -1 && IsXnu() && errno == ECONNABORTED) {
      int e = errno;
      int state = __tcp_state_xnu(fd);
      errno = state != -1 && state != TCPI_LISTEN ? EINVAL : e;
    }
    __tcphint_reset(rc);
    if (rc != -1 && IsXnu()) {
      __xnu_sock_setup(rc);
      if (_weaken(__tcp_snmp_xnu) && __xnu_sock_type(fd) == SOCK_STREAM)
        atomic_fetch_add_explicit(&(*_weaken(__tcp_snmp_xnu))[1], 1,
                                  memory_order_relaxed);
      // the tcp options linux's accepted socket takes from its listener
      __fds_lock();
      if (fd < __get_pib()->fds.n && __ensurefds_unlocked(rc) != -1) {
        struct Fd *l = __get_pib()->fds.p + fd, *a = __get_pib()->fds.p + rc;
        a->usertimeout = l->usertimeout;
        a->linger2 = l->linger2;
        a->linger2set = l->linger2set;
        a->windowclamp = l->windowclamp;
        a->tcpcc = l->tcpcc;
        a->syncnt = l->syncnt;
        a->maxseg = l->maxseg;
        a->noquickack = l->noquickack;
        a->keepcntset = l->keepcntset;
      }
      __fds_unlock();
    }
    if (rc != -1 && IsXnu() && __xnu_unix_seq(fd))
      __xnu_unix_seq_setup(rc);
    else if (rc != -1 && IsXnu())
      __xnu_unix_stream_setup(rc);
    // the peer's pid, and the connect() of ours it may be, see
    // unixpeer-xnu.c
    if (rc != -1 && IsXnu() && __xnu_unix_family(rc)) {
      __xnu_unix_note_peer(rc);
      __xnu_unix_accepted(fd, rc);
    }
    // the socket accepted inherits SO_PASSCRED on linux, see passcred.c
    if (rc != -1 && IsXnu() && fd < __get_pib()->fds.n &&
        __get_pib()->fds.p[fd].passcred) {
      __fds_lock();
      if (__ensurefds_unlocked(rc) != -1)
        __get_pib()->fds.p[rc].passcred = true;
      __fds_unlock();
    }
  } else if (!__isfdopen(fd)) {
    rc = ebadf();
  } else if (__isfdkind(fd, kFdSocket)) {
    rc = sys_accept_nt(__get_pib()->fds.p + fd, &ss, flags);
  } else {
    rc = enotsock();
  }

  if (rc != -1) {
    if (IsBsd()) {
      __convert_bsd_to_sockaddr(&ss);
    }
    // xnu names no peer for a connection reset before it was accepted,
    // linux still does; the listener's family with nothing in it is the
    // nearest this gets
    if (IsXnu() && opt_out_addr && !ss.ss_family) {
      struct sockaddr_storage me;
      uint32_t melen = sizeof(me);
      int e = errno;
      if (!getsockname(fd, (struct sockaddr *)&me, &melen))
        ss.ss_family = me.ss_family;
      errno = e;
    }
    __write_sockaddr(&ss, size, opt_out_addr, opt_inout_addrsize);
  }

  END_CANCELATION_POINT;
  STRACE("accept4(%d, [%s]) -> %d% lm", fd,
         DescribeSockaddr(opt_out_addr,
                          opt_inout_addrsize ? *opt_inout_addrsize : 0),
         rc);
  return rc;
}
