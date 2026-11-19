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
#include "libc/calls/syscall-nt.internal.h"
#include "libc/intrin/dll.h"
#include "libc/intrin/maps.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/nt/enum/memflags.h"
#include "libc/nt/errors.h"
#include "libc/nt/runtime.h"
#include "libc/nt/memory.h"
#include "libc/nt/struct/memorybasicinformation.h"
#include "libc/runtime/runtime.h"
#include "libc/stdio/sysparam.h"
#include "libc/sysv/consts/map.h"
#include "libc/sysv/consts/prot.h"
#include "libc/sysv/errfuns.h"

#define PGUP(x) (((x) + __pagesize - 1) & -__pagesize)

#define SYNCRANGE_CONTAINER(e) DLL_CONTAINER(struct SyncRange, elem, e)

struct SyncRange {
  char *data;
  size_t size;
  struct Dll elem;
};

textwindows static void *sys_msync_nt_malloc(size_t size) {
  return HeapAlloc(GetProcessHeap(), 0, size);
}

textwindows static void sys_msync_nt_free(void *ptr) {
  HeapFree(GetProcessHeap(), 0, ptr);
}

textwindows int sys_msync_nt(char *addr, size_t size, int flags) {

  // validate arguments
  if ((uintptr_t)addr & (__pagesize - 1))
    return einval();

  // round up size
  size += __pagesize - 1;
  size &= -__pagesize;

  // linux says ENOMEM for a range with a hole in it. an munmap()'d part
  // of an allocation is one, which windows still has reserved, and what
  // the tree doesn't know is asked of windows
  for (char *p = addr; p < addr + size;) {
    __maps_lock();
    struct Map *map = __maps_floor(p);
    char *next = 0;
    if (map && p < map->addr + PGUP(map->size)) {
      bool hole = map->flags & MAP_HOLE;
      p = map->addr + PGUP(map->size);
      __maps_unlock();
      if (hole)
        return enomem();
      continue;
    }
    if ((map = map ? __maps_next(map) : __maps_first()))
      next = map->addr;
    __maps_unlock();
    struct NtMemoryBasicInformation mbi;
    if (!VirtualQuery(p, &mbi, sizeof(mbi)) || mbi.State == kNtMemFree)
      return enomem();
    p = (char *)mbi.BaseAddress + mbi.RegionSize;
    if (next && p > next)
      p = next;
  }

  // create list planning which ranges we need to sync
  __maps_lock();
  struct Map *map;
  struct Dll *ranges = 0;
  if (!(map = __maps_floor(addr)))
    map = __maps_first();
  for (; map && map->addr <= addr + size; map = __maps_next(map)) {
    if (map->flags & MAP_ANONYMOUS)
      continue;  // msync() is about coherency between file and memory
    // a private copy has nothing to write back, and its view, made with
    // FILE_MAP_COPY, refuses FlushViewOfFile()
    if ((map->flags & MAP_TYPE) != MAP_SHARED &&
        (map->flags & MAP_TYPE) != MAP_SHARED_VALIDATE)
      continue;
    // nor does a view that can't be written
    if (!(map->prot & PROT_WRITE))
      continue;
    char *beg = MAX(addr, map->addr);
    char *end = MIN(addr + size, map->addr + map->size);
    if (beg >= end)
      continue;  // didn't overlap mapping
    struct SyncRange *range;
    if ((range = sys_msync_nt_malloc(sizeof(*range)))) {
      range->data = beg;
      range->size = end - beg;
      dll_init(&range->elem);
      dll_make_first(&ranges, &range->elem);
    }
  }
  __maps_unlock();

  // perform the i/o operation
  int rc = 0;
  struct Dll *e, *e2;
  for (e = dll_first(ranges); e; e = e2) {
    e2 = dll_next(ranges, e);
    struct SyncRange *range = SYNCRANGE_CONTAINER(e);
    // a page past the end of the file, which cosmo backs with memory of
    // its own, is no view to flush
    if (!FlushViewOfFile(range->data, range->size) &&
        GetLastError() != kNtErrorInvalidAddress &&
        GetLastError() != kNtErrorNoaccess)
      rc = __winerr();
    // TODO(jart): FlushFileBuffers too on fd handle if MS_SYNC?
    sys_msync_nt_free(range);
  }

  return rc;
}
