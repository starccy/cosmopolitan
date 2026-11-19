/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2025 Justine Alexandra Roberts Tunney                              │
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
#include "libc/intrin/atomic.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/limits.h"
#include "libc/sock/internal.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/errfuns.h"

// the names this process bound its unix sockets to, as given and as
// afunix has them, newest first: what getsockname() and the like hand
// back is the name a socket was bound by, whichever way the temp
// directory was spelled in it
#define NAMES 32
static struct {
  atomic_int lock;
  int next;
  struct {
    char host[sizeof(((struct sockaddr_un *)0)->sun_path)];
    char given[sizeof(((struct sockaddr_un *)0)->sun_path)];
  } e[NAMES];
} g_unixnames;

static void NamesLock(void) {
  while (atomic_exchange_explicit(&g_unixnames.lock, 1, memory_order_acquire))
    ;
}

static void NamesUnlock(void) {
  atomic_store_explicit(&g_unixnames.lock, 0, memory_order_release);
}

textwindows void __unix_name_note_nt(const char *host, const char *given) {
  if (strlen(host) >= sizeof(g_unixnames.e[0].host) ||
      strlen(given) >= sizeof(g_unixnames.e[0].given))
    return;
  NamesLock();
  int i = g_unixnames.next++ % NAMES;
  strcpy(g_unixnames.e[i].host, host);
  strcpy(g_unixnames.e[i].given, given);
  NamesUnlock();
}

static textwindows bool NameGiven(const char *host, char *out) {
  bool found = false;
  NamesLock();
  for (int k = 0; k < NAMES && !found; ++k) {
    int i = ((g_unixnames.next - 1 - k) % NAMES + NAMES) % NAMES;
    if (g_unixnames.e[i].host[0] && !strcasecmp(g_unixnames.e[i].host, host)) {
      strcpy(out, g_unixnames.e[i].given);
      found = true;
    }
  }
  NamesUnlock();
  return found;
}


// performs inverse of __fixsunpath()
textwindows void __unfixsunpath(void *addr, uint32_t *addrsize,
                                uint32_t addrcapacity) {
  int off = offsetof(struct sockaddr_un, sun_path);

  // ignore recvfrom() case where addr isn't supplied
  if (!addrsize)
    return;

  // ignore empty string case
  if (*addrsize < off + 1)
    return;

  // ignore if it's not a unix domain socket address
  if (*(uint16_t *)addr != AF_UNIX)
    return;

  // create nul-terminated version of sun_path
  const struct sockaddr_un *sunp = addr;
  char sun_path[sizeof(sunp->sun_path) + 1];
  uint32_t bytes = *addrsize - off;
  if (bytes > sizeof(sunp->sun_path))
    return;
  memcpy(sun_path, sunp->sun_path, bytes);
  sun_path[bytes] = 0;

  // convert windows utf-8 sun_path into unix utf-8 sun_path
  // when things get hairy, err on the side of doing nothing
  char16_t path16[PATH_MAX];
  tprecode8to16(path16, PATH_MAX, sun_path);
  int len;
  int e = errno;
  // an abstract name's file stands for the name, which is kept beside it
  if (IsWindows() &&
      __unix_abstract_name_nt(path16, addr, addrsize, addrcapacity)) {
    errno = e;
    return;
  }
  char path8[PATH_MAX];
  if (IsWindows() && NameGiven(sun_path, path8)) {
    len = strlen(path8);
  } else if ((len = __mkunixpath(path16, path8)) == -1) {
    errno = e;
    return;
  }
  if (addrcapacity > sizeof(struct sockaddr_un))
    addrcapacity = sizeof(struct sockaddr_un);
  if (addrcapacity < off)
    return;
  if (len + 1 > addrcapacity - off)
    return;
  memcpy((char *)addr + off, path8, len);
  ((char *)addr)[off + len] = 0;
  *addrsize = off + len;
}
