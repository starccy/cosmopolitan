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
#include "ape/sections.internal.h"
#include "libc/elf/def.h"
#include "libc/elf/link.h"
#include "libc/elf/struct/ehdr.h"
#include "libc/serialize.h"
#include "libc/runtime/runtime.h"

// the host's libraries, once cosmo_dlopen() has loaded one; see dlopen.c
int __dl_iterate_phdr_host(int (*)(struct dl_phdr_info *, size_t, void *),
                           void *) __attribute__((__weak__));

/**
 * Calls `callback` for this program and then, on Linux once a host
 * library is loaded, for each object the host's loader has mapped.
 */
int dl_iterate_phdr(int callback(struct dl_phdr_info *info, size_t size,
                                 void *data),
                    void *data) {
  int rc;
  const Elf64_Phdr *phdr = (const Elf64_Phdr *)ape_phdrs;
  size_t phnum = 3;
  if (!phdr) {
    // aarch64 links a plain elf, whose header is the first thing mapped
    const Elf64_Ehdr *e = (const Elf64_Ehdr *)__executable_start;
    if (READ32LE(e->e_ident) == READ32LE(ELFMAG)) {
      phdr = (const Elf64_Phdr *)((const char *)e + e->e_phoff);
      phnum = e->e_phnum;
    }
  }
  // the program headers carry the addresses they were linked at and
  // that's where the image is, so the bias a caller adds to them is zero
  struct dl_phdr_info info = {
      .dlpi_addr = 0,
      .dlpi_name = GetProgramExecutableName(),
      .dlpi_phdr = phdr,
      .dlpi_phnum = phnum,
  };
  if ((rc = callback(&info, sizeof(info), data)))
    return rc;
  if (__dl_iterate_phdr_host)
    rc = __dl_iterate_phdr_host(callback, data);
  return rc;
}
