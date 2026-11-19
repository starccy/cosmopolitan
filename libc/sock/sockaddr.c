/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2023 Justine Alexandra Roberts Tunney                              │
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
#include "libc/sock/struct/sockaddr.h"
#include "libc/dce.h"
#include "libc/macros.h"
#include "libc/sock/internal.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/sock/struct/sockaddr.internal.h"
#include "libc/sock/struct/sockaddr6.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/host.internal.h"

// computes byte length of socket address
uint8_t __get_sockaddr_len(const struct sockaddr_storage *addr) {
  if (addr->ss_family == AF_INET) {
    return sizeof(struct sockaddr_in);
  } else if (addr->ss_family == AF_INET6) {
    return sizeof(struct sockaddr_in6);
  } else if (addr->ss_family == AF_UNIX) {
    struct sockaddr_un *sun = (struct sockaddr_un *)addr;
    if (!sun->sun_path[0])
      return sizeof(sun->sun_family);  // unnamed
    return sizeof(sun->sun_family) +
           strnlen(sun->sun_path, sizeof(sun->sun_path)) + 1;
  } else {
    return sizeof(struct sockaddr_storage);
  }
}

// converts bsd sockaddr to cosmo abi
void __convert_bsd_to_sockaddr(struct sockaddr_storage *addr) {
  union {
    struct sockaddr cosmo;
    struct sockaddr_bsd bsd;
  } *pun = (void *)addr;
  pun->cosmo.sa_family = __af2linux(pun->bsd.sa_family);
}

// converts cosmo sockaddr abi to bsd
void __convert_sockaddr_to_bsd(struct sockaddr_storage *addr) {
  uint8_t len;
  union {
    struct sockaddr cosmo;
    struct sockaddr_bsd bsd;
  } *pun = (void *)addr;
  len = __get_sockaddr_len(addr);
  pun->bsd.sa_family = __af2host(pun->cosmo.sa_family);
  pun->bsd.sa_len = len;
}

// copies sockaddr from internal memory to user's buffer. `len` is the
// size the kernel reported, or 0 when there's none to go by. it decides
// for AF_UNIX, whose path isn't always a string: linux's abstract names
// start with a nul and may hold more of them, and an unnamed socket is
// just the family. bsd has no abstract names, and its length leaves out
// the path's nul and is 16 for an unnamed socket, so there the path is
// measured instead
void __write_sockaddr(const struct sockaddr_storage *addr, uint32_t len,
                      void *out_addr, uint32_t *inout_addrsize) {
  if (IsBsd())
    len = 0;
  if (!out_addr)
    return;
  if (!inout_addrsize)
    return;
  uint32_t insize = *inout_addrsize;
  if (insize)
    bzero(out_addr, insize);
  uint32_t outsize = __get_sockaddr_len(addr);
  struct sockaddr_un abs;
  size_t namelen;
  if (IsXnu() && addr->ss_family == AF_UNIX &&
      __abstract_unpath(((const struct sockaddr_un *)addr)->sun_path,
                        strnlen(((const struct sockaddr_un *)addr)->sun_path,
                                sizeof(abs.sun_path)),
                        abs.sun_path + 1, &namelen)) {
    // a path standing for an abstract name, see abstract-xnu.c
    abs.sun_family = AF_UNIX;
    abs.sun_path[0] = 0;
    addr = (const struct sockaddr_storage *)&abs;
    outsize = sizeof(abs.sun_family) + 1 + namelen;
    len = 0;
  }
  if (len && addr->ss_family == AF_UNIX)
    outsize = MIN(len, sizeof(struct sockaddr_un));
  else if (len && outsize == sizeof(struct sockaddr_storage))
    outsize = MIN(len, sizeof(struct sockaddr_storage));
  uint32_t copysize = MIN(insize, outsize);
  if (copysize)
    memcpy(out_addr, addr, copysize);
  *inout_addrsize = outsize;
}
