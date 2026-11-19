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
#include "libc/dce.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/nt/winsock.h"
#include "libc/sock/internal.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/sock/syscall_fd.internal.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/fio.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/errfuns.h"
#if SupportsWindows()

__msabi extern typeof(__sys_listen_nt) *const __imp_listen;

textwindows int sys_listen_nt(struct Fd *f, int backlog) {
  unassert(f->kind == kFdSocket);

  // only a stream socket listens, as linux says
  if (f->type != SOCK_STREAM && f->type != SOCK_SEQPACKET)
    return eopnotsupp();

  // winsock listen() requires bind() be called beforehand; a unix
  // socket has to have been given a name, as linux says
  if (!f->isbound) {
    if (f->family == AF_UNIX)
      return einval();
    struct sockaddr_storage any = {.ss_family = f->family};
    if (sys_bind_nt(f, &any, f->family == AF_INET6 ? sizeof(struct sockaddr_in6)
                                                   : sizeof(struct sockaddr_in)) ==
        -1)
      return -1;
  }

  // a listener shut down, see shutdown-nt.c
  if (!f->listening && (f->shut & 1) && f->family != AF_UNIX)
    f->shut = 0;

  if (__imp_listen(f->handle, backlog) == -1)
    return __winsockerr();
  if (f->family == AF_UNIX)
    __peer_listen_nt(f);

  return 0;
}

#endif /* __x86_64__ */
