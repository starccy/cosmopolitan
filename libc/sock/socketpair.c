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
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/sock/internal.h"
#include "libc/sock/sock.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/errfuns.h"

/**
 * Creates bidirectional pipe, e.g.
 *
 *     int sv[2];
 *     socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
 *
 * @param family should be AF_UNIX or synonymously AF_LOCAL
 * @param type can be SOCK_STREAM or SOCK_DGRAM and additionally,
 *     may be or'd with SOCK_NONBLOCK, SOCK_CLOEXEC
 * @param sv a vector of 2 integers to store the created sockets
 * @return 0 if success, -1 in case of error
 * @error EFAULT, EPFNOSUPPORT, etc.
 * @see libc/sysv/consts.sh
 * @asyncsignalsafe
 */
int socketpair(int family, int type, int protocol, int sv[2]) {
  if (family == AF_UNSPEC)
    family = AF_UNIX;
  if (!IsWindows()) {
    int base = type & ~(SOCK_CLOEXEC | SOCK_NONBLOCK);
    // linux makes an AF_UNIX SOCK_RAW pair a datagram one
    if (!IsLinux() && family == AF_UNIX && base == SOCK_RAW) {
      type = (type & (SOCK_CLOEXEC | SOCK_NONBLOCK)) | SOCK_DGRAM;
      base = SOCK_DGRAM;
    }
    // xnu has no SOCK_SEQPACKET for AF_UNIX, so a datagram pair stands in
    // for one, see unixpair-xnu.c
    bool seqpacket = IsXnu() && family == AF_UNIX && base == SOCK_SEQPACKET;
    if (seqpacket)
      type = (type & (SOCK_CLOEXEC | SOCK_NONBLOCK)) | SOCK_DGRAM;
    // linux takes PF_UNIX as the protocol, the bsds only 0
    if (!IsLinux() && family == AF_UNIX && protocol == 1)
      protocol = 0;
    // linux has no ip socket of another type, xnu says EPROTONOSUPPORT
    if (IsXnu() && (family == AF_INET || family == AF_INET6) &&
        base != SOCK_STREAM && base != SOCK_DGRAM && base != SOCK_RAW)
      return esocktnosupport();
    int rc = sys_socketpair(__af2host(family), type, protocol, sv);
    if (rc != -1) {
      __tcphint_reset(sv[0]);
      __tcphint_reset(sv[1]);
      if (IsXnu()) {
        __xnu_sock_setup(sv[0]);
        __xnu_sock_setup(sv[1]);
      }
    }
    if (rc != -1 && IsXnu() && family == AF_UNIX &&
        (seqpacket || base == SOCK_DGRAM)) {
      __xnu_unix_setup(sv[0], seqpacket, true);
      __xnu_unix_setup(sv[1], seqpacket, true);
    } else if (rc != -1 && IsXnu() && family == AF_UNIX &&
               base == SOCK_STREAM) {
      __xnu_unix_stream_setup(sv[0]);
      __xnu_unix_stream_setup(sv[1]);
    }
    if (rc != -1 && IsXnu() && family == AF_UNIX) {
      __xnu_unix_pair(sv[0], sv[1]);
      __xnu_unix_note_peer(sv[0]);
      __xnu_unix_note_peer(sv[1]);
    }
    return rc;
  } else {
    // an ip socket of no type linux has is ESOCKTNOSUPPORT, the others
    // pair up as nothing (EOPNOTSUPP)
    int base = type & ~(SOCK_CLOEXEC | SOCK_NONBLOCK);
    if (family == AF_INET || family == AF_INET6)
      return base != SOCK_STREAM && base != SOCK_DGRAM && base != SOCK_RAW
                 ? esocktnosupport()
                 : eopnotsupp();
    return sys_socketpair_nt(family, type, protocol, sv);
  }
}
