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
#include "libc/str/str.h"
#include "libc/errno.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/calls/calls.h"
#include "libc/intrin/describeflags.h"
#include "libc/intrin/strace.h"
#include "libc/sock/internal.h"
#include "libc/sock/sock.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/errfuns.h"

/**
 * Makes the socket file mknod() asks for on xnu, where mknod() itself
 * wants root: a unix socket bound to the path leaves one.
 */
int __mknod_socket_xnu(const char *path, uint32_t mode) {
  struct {
    uint8_t len, family;
    char path[104];
  } sun = {sizeof(sun), 1};
  if (strlen(path) >= sizeof(sun.path))
    return enametoolong();
  strcpy(sun.path, path);
  int s = sys_socket(1, 2, 0);
  if (s == -1)
    return -1;
  int rc = __sys_bind(s, &sun, sizeof(sun));
  int e = errno;
  sys_close(s);
  if (!rc)
    chmod(path, mode & 07777);
  errno = e;
  return rc;
}

/**
 * Creates new system resource for network communication, e.g.
 *
 *     int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
 *
 * @param family can be AF_UNIX, AF_INET, AF_INET6, etc.
 * @param type can be SOCK_STREAM (for TCP), SOCK_DGRAM (e.g. UDP), or
 *     SOCK_RAW (IP) so long as IP_HDRINCL was passed to setsockopt();
 *     and additionally, may be or'd with SOCK_NONBLOCK, SOCK_CLOEXEC
 * @param protocol can be IPPROTO_TCP, IPPROTO_UDP, or IPPROTO_ICMP
 * @return socket file descriptor or -1 w/ errno
 * @raise EAFNOSUPPORT if `family` isn't supported by system or platform
 * @see libc/sysv/consts.sh
 * @asyncsignalsafe
 */
int socket(int family, int type, int protocol) {
  int rc;
  if (family == AF_UNSPEC)
    family = AF_INET;
  // windows has no packet sockets of its own; packet-nt.c builds one
  int hfam = IsWindows() && family == AF_PACKET ? family : __af2host(family);
  int truetype = type & ~(SOCK_CLOEXEC | SOCK_NONBLOCK);
  if (hfam == -1) {
    rc = eafnosupport();
  } else if (IsXnu() && (family == AF_INET || family == AF_INET6) &&
             truetype != SOCK_STREAM && truetype != SOCK_DGRAM &&
             truetype != SOCK_RAW) {
    // linux has no ip socket of another type, xnu says EPROTONOSUPPORT
    rc = esocktnosupport();
  } else if (!IsWindows()) {
    // linux takes PF_UNIX as the protocol of a unix socket, the bsds
    // only 0
    if (!IsLinux() && family == AF_UNIX && protocol == 1)
      protocol = 0;
    // linux makes an AF_UNIX SOCK_RAW socket a datagram one
    if (!IsLinux() && family == AF_UNIX && truetype == SOCK_RAW) {
      type = (type & (SOCK_CLOEXEC | SOCK_NONBLOCK)) | SOCK_DGRAM;
      truetype = SOCK_DGRAM;
    }
    // xnu has no SOCK_SEQPACKET for AF_UNIX: one is a stream socket
    // whose every message goes out as a frame, see unixpair-xnu.c
    bool seq = IsXnu() && family == AF_UNIX && truetype == SOCK_SEQPACKET;
    if (IsXnu())
      __xnu_tcp_reap();
    rc = sys_socket(hfam, seq ? (type & ~SOCK_SEQPACKET) | SOCK_STREAM : type,
                    protocol);
    __tcphint_reset(rc);
    if (rc != -1 && IsXnu())
      __xnu_sock_setup(rc);
    if (rc != -1 && seq)
      __xnu_unix_seq_setup(rc);
    else if (rc != -1 && IsXnu() && family == AF_UNIX &&
             truetype == SOCK_DGRAM)
      __xnu_unix_setup(rc, false, false);
    else if (rc != -1 && IsXnu() && family == AF_UNIX &&
             truetype == SOCK_STREAM)
      __xnu_unix_stream_setup(rc);
    else if (rc != -1 && IsXnu() && (family == AF_INET || family == AF_INET6) &&
             truetype == SOCK_DGRAM)
      __xnu_inet_dgram_setup(rc, family, protocol);
  } else {
    // PF_UNIX as the protocol of a unix socket, see above
    if (family == AF_UNIX && protocol == 1)
      protocol = 0;
    rc = sys_socket_nt(family, type, protocol);
  }
  STRACE("socket(%s, %s, %s) → %d% lm", DescribeSocketFamily(family),
         DescribeSocketType(type), DescribeSocketProtocol(protocol), rc);
  return rc;
}
