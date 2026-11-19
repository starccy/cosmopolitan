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
#include "libc/intrin/fds.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/nt/winsock.h"
#include "libc/sock/internal.h"
#include "libc/sock/in.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/sock/struct/sockaddr6.h"
#include "libc/sock/syscall_fd.internal.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/errfuns.h"
#include "libc/limits.h"
#include "libc/macros.h"
#include "libc/nt/createfile.h"
#include "libc/nt/files.h"
#include "libc/nt/runtime.h"
#include "libc/nt/enum/fileflagandattributes.h"
#include "libc/nt/enum/filesharemode.h"
#include "libc/nt/enum/creationdisposition.h"
#include "libc/nt/enum/accessmask.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/sysv/pib.h"
#include "libc/str/str.h"
#if SupportsWindows()

__msabi extern typeof(__sys_bind_nt) *const __imp_bind;

// the mode linux gives the file a unix socket's bind() makes: the
// socket's own, which fchmod() may have changed, less the umask
textwindows uint32_t __unix_sockmode_nt(struct Fd *f) {
  uint32_t mode = (f->mode & 0170000) == 0140000 ? f->mode & 07777 : 0777;
  return 0140000 | (mode & ~__get_pib()->umask);
}

textwindows void __unix_sockfile_mode_nt(struct Fd *f, const char *path) {
  char16_t path16[PATH_MAX];
  if (__mkntpath(path, path16) == -1)
    return;
  int64_t h = CreateFile(
      path16, kNtFileReadAttributes | kNtFileWriteAttributes | kNtFileReadEa |
                  kNtFileWriteEa,
      kNtFileShareRead | kNtFileShareWrite | kNtFileShareDelete, 0,
      kNtOpenExisting,
      kNtFileFlagOpenReparsePoint | kNtFileFlagBackupSemantics, 0);
  if (h == -1)
    return;
  __lxmode_put_nt(h, __unix_sockmode_nt(f));
  CloseHandle(h);
}

textwindows int sys_bind_nt(struct Fd *f, const void *addr, uint32_t addrsize) {

  // a packet socket binds to an interface, not an address
  if (f->family == AF_PACKET)
    return sys_bind_packet_nt(f, addr, addrsize);
  // a unix socket bound to a family and nothing else gets an abstract
  // name made up for it, as on linux
  if (f->family == AF_UNIX && addrsize >= sizeof(uint16_t) &&
      addrsize <= offsetof(struct sockaddr_un, sun_path) &&
      *(const uint16_t *)addr == AF_UNIX &&
      (__udg_nt(f) ? !__udg_bound_nt(f) : !f->isbound))
    return __unix_autobind_nt(f);
  if (__udg_nt(f))
    return __udg_bind_nt(f, addr, addrsize);
  if (__icmp_nt(f))
    return __icmp_bind_nt(f, addr, addrsize);
  // a connected unix stream takes a name linux's way, see unixsock-nt.c
  if (f->family == AF_UNIX && f->connecting == 2)
    return __unix_bind_connected_nt(f, addr, addrsize);
  // linux lets an ipv4 socket bind with AF_UNSPEC, as the any address
  struct sockaddr_in unspec;
  if (f->family == AF_INET && addrsize >= sizeof(uint16_t) &&
      *(const uint16_t *)addr == AF_UNSPEC) {
    bzero(&unspec, sizeof(unspec));
    unspec.sin_family = AF_INET;
    addr = &unspec;
    addrsize = sizeof(unspec);
  }
  // whether the port is the program's choice, which a failed connect
  // or a disconnect then leaves alone, see inetsock-nt.c
  if (__inet_nt(f) && addrsize >= sizeof(struct sockaddr_in))
    f->portlocked = !!((const struct sockaddr_in *)addr)->sin_port;
  f->unnamed = false;

  // normalize unix socket filenames. an abstract name dies with its
  // socket on linux; here the process that binds one holds it, and
  // the file its last holder left gives way, see unixsock-nt.c
  struct sockaddr_un sun;
  int abstract;
  const void *given = addr;
  uint32_t givensize = addrsize;
  if ((abstract = __fixsunpath(&sun, &addr, &addrsize)) == -1)
    return -1;
  bool unixpath = !abstract && addr == (const void *)&sun;
  if (abstract == 1) {
    char16_t path16[PATH_MAX];
    if (__mkntpath(sun.sun_path, path16) == -1 ||
        __unix_abstract_claim_nt(f - __get_pib()->fds.p, path16, given,
                                 givensize) == -1)
      return -1;
  }

  // an ipv6 socket takes nothing shorter than a sockaddr_in6 (less its
  // scope id) to bind to
  if (__inet_nt(f) && f->family == AF_INET6 && addrsize < 24)
    return einval();

  // a port a connection still holds, or one a socket of ours has on an
  // address overlapping this one, which winsock hands out
  if (__tcp_port_taken_nt(f, addr, addrsize) ||
      __inet_bind_conflict_nt(f, addr, addrsize))
    return eaddrinuse();

  // winsock won't bind a udp socket to a multicast or the broadcast
  // address; it gets the any address and getsockname() the one asked
  struct sockaddr_in any4;
  uint32_t mcbind = 0;
  if (__inet_dgram_nt(f) && f->family == AF_INET &&
      addrsize >= sizeof(struct sockaddr_in)) {
    uint32_t a = ntohl(((const struct sockaddr_in *)addr)->sin_addr.s_addr);
    if ((a >> 28) == 14 || a == 0xffffffff) {
      mcbind = htonl(a);
      memcpy(&any4, addr, sizeof(any4));
      any4.sin_addr.s_addr = 0;
      addr = &any4;
    }
  }

  struct sockaddr_storage ss;
  addr = __sockaddr2nt(addr, addrsize, &ss);

  // what an ipv6 socket was bound to, see __inet6_mismatch_nt()
  char bound6 = 0;
  if (__inet_nt(f) && f->family == AF_INET6 &&
      addrsize >= sizeof(struct sockaddr_in6)) {
    const struct in6_addr *a = &((const struct sockaddr_in6 *)addr)->sin6_addr;
    if (IN6_IS_ADDR_V4MAPPED(a))
      bound6 = *(const uint32_t *)(a->s6_addr + 12) ? 'm' : 0;
    else if (!IN6_IS_ADDR_UNSPECIFIED(a))
      bound6 = 'n';
  }

  // bind socket
  if (__imp_bind(f->handle, addr, addrsize) == -1) {
    int rc = __winsockerr();
    // what winsock says of a port a socket holds exclusively
    if (__inet_nt(f) && errno == EACCES)
      errno = EADDRINUSE;
    if (abstract == 1)
      __unix_abstract_release_nt(f - __get_pib()->fds.p);
    return rc;
  }

  // the name as given, for getsockname(), see unfixsunpath.c
  if (unixpath && sun.sun_path[0] &&
      givensize > offsetof(struct sockaddr_un, sun_path)) {
    char name[sizeof(sun.sun_path) + 1] = {0};
    memcpy(name, ((const struct sockaddr_un *)given)->sun_path,
           MIN(givensize - offsetof(struct sockaddr_un, sun_path),
               sizeof(sun.sun_path)));
    __unix_name_note_nt(sun.sun_path, name);
  }

  if (unixpath && sun.sun_path[0])
    __unix_sockfile_mode_nt(f, sun.sun_path);

  // finish up
  f->isbound = true;
  f->bound6 = bound6;
  f->mcbind = mcbind;
  return 0;
}

#endif /* __x86_64__ */
