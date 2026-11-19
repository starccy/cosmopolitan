/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2022 Justine Alexandra Roberts Tunney                              │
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
#include "libc/intrin/getenv.h"
#include "libc/intrin/kprintf.h"

// the windows environment is case insensitive and comes in with its
// names uppercased (getdosenviron.c), so a name that matches nothing as
// given is looked up once more without regard to case there
__privileged optimizesize static struct Env lookup(char **p, const char *k,
                                                   int fold) {
  char *t;
  int i, j;
  for (i = 0; (t = p[i]); ++i) {
    for (j = 0;; ++j) {
      if (!k[j] || k[j] == '=') {
        if (!t[j])
          return (struct Env){t + j, i};
        if (t[j] == '=')
          return (struct Env){t + j + 1, i};
        break;
      }
      int a = k[j], b = t[j];
      if (fold) {
        if (a >= 'a' && a <= 'z')
          a -= 'a' - 'A';
        if (b >= 'a' && b <= 'z')
          b -= 'a' - 'A';
      }
      if (a != b) {
        break;
      }
    }
  }
  return (struct Env){0, i};
}

__privileged optimizesize struct Env __getenv(char **p, const char *k) {
  struct Env e = lookup(p, k, 0);
  if (!e.s && IsWindows())
    e = lookup(p, k, 1);
  return e;
}
