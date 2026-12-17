/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2024 Justine Alexandra Roberts Tunney                              │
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
#include "libc/assert.h"
#include "libc/calls/calls.h"
#include "libc/calls/struct/stat.h"
#include "libc/sysv/consts/s.h"
#include "libc/sysv/consts/f.h"
#include "libc/calls/internal.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/struct/rlimit.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/cosmo.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/bsr.h"
#include "libc/intrin/describebacktrace.h"
#include "libc/intrin/describeflags.h"
#include "libc/intrin/directmap.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/maps.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/tree.h"
#include "libc/intrin/weaken.h"
#include "libc/calls/syscall_support-sysv.internal.h"
uint64_t __xnu_vsize(void);
#include "libc/inttypes.h"
#include "libc/limits.h"
#include "libc/macros.h"
#include "libc/nt/enum/fileinfobyhandleclass.h"
#include "libc/nt/enum/filemapflags.h"
#include "libc/nt/enum/memoryinformationclass.h"
#include "libc/nt/nt/memory.h"
#include "libc/nt/enum/memflags.h"
#include "libc/nt/enum/pageflags.h"
#include "libc/nt/errors.h"
#include "libc/nt/enum/accessmask.h"
#include "libc/nt/files.h"
#include "libc/str/str.h"
#include "libc/nt/enum/filesharemode.h"
#include "libc/nt/memory.h"
#include "libc/nt/runtime.h"
#include "libc/nt/struct/memorybasicinformation.h"
#include "libc/runtime/runtime.h"
#include "libc/runtime/syslib.internal.h"
#include "libc/runtime/zipos.internal.h"
#include "libc/stdckdint.h"
#include "libc/stdio/sysparam.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/map.h"
#include "libc/sysv/consts/mremap.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/prot.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/thread/lock.h"
#include "libc/thread/posixthread.internal.h"
#include "libc/thread/thread.h"
#include "libc/thread/tls.h"
#include "third_party/nsync/common.internal.h"
#include "libc/nt/enum/fileflagandattributes.h"
#include "libc/nt/enum/filetype.h"
#include "libc/nt/struct/byhandlefileinformation.h"

#define MAX_SIZE 0x0ff800000000ul

#define SPARSE_GROWTH  8
#define SPARSE_MINIMUM 2097152
#define SPARSE_RANDPAD 2097152

#define MAP_EXCL_freebsd 0x4000

#define MAP_FIXED_NOREPLACE_linux 0x100000

#define PGUP(x) (((x) + __pagesize - 1) & -__pagesize)
#define GRUP(x) (((x) + __gransize - 1) & -__gransize)

struct DirectMap {
  void *addr;
  int64_t hand;
  int64_t file;
};

static bool __maps_overlaps(const char *addr, size_t size) {
  struct Map *map;
  if (!(map = __maps_floor(addr)))
    map = __maps_first();
  for (; map && map->addr <= addr + size; map = __maps_next(map))
    if (MAX(addr, map->addr) <
        MIN(addr + PGUP(size), map->addr + PGUP(map->size)))
      return true;
  return false;
}

// returns true if all fragments of all allocations which overlap
// [addr,addr+size) are completely contained by [addr,addr+size).
textwindows static bool __maps_envelops(const char *addr, size_t size) {
  struct Map *map;
  size = PGUP(size);
  if (!(map = __maps_floor(addr)))
    map = __maps_first();
  while (map && map->addr <= addr + size) {
    if (MAX(addr, map->addr) < MIN(addr + size, map->addr + map->size)) {
      if (!__maps_isalloc(map))
        return false;  // didn't include first fragment of alloc
      if (addr > map->addr)
        return false;    // excluded leading pages of first fragment
      struct Map *next;  // set map to last fragment in allocation
      for (; (next = __maps_next(map)) && !__maps_isalloc(next); map = next)
        MAPS_ASSERT(map->addr + map->size == next->addr);  // contiguous
      if (addr + size < map->addr + PGUP(map->size))
        return false;  // excluded trailing pages of allocation
      map = next;
    } else {
      map = __maps_next(map);
    }
  }
  return true;
}

// windows can't release part of a VirtualAlloc() allocation. munmap()
// of a subrange decommits its pages and keeps the fragment in the tree
// as a hole, address space nothing may be handed until every fragment
// of the allocation is a hole, at which point it's released for real.
// mmap(MAP_FIXED) of anonymous private memory into such an allocation
// recommits in place, which is how allocators commit and decommit.
//
// a file view can't be split either, and a view of part of a section
// has to start on a granule of the file, so its holes keep their pages
// and are made inaccessible instead; the view goes once all of it is
// holes. nothing can be mapped into such a hole.

// splits map at `at`, which must lie strictly inside it. returns the
// new righthand fragment, or null if a tracking object couldn't be had
textwindows static struct Map *__maps_split(struct Map *map, char *at) {
  struct Map *right;
  if (!(right = __maps_alloc()))
    return 0;
  size_t left = at - map->addr;
  right->addr = at;
  right->size = map->size - left;
  right->off = ((map->flags & MAP_ANONYMOUS) &&
                (map->flags & MAP_TYPE) != MAP_SHARED)
                   ? 0
                   : map->off + left;
  right->prot = map->prot;
  right->flags = map->flags;
  right->shmid = map->shmid;
  right->iscow = map->iscow;
  right->readonlyfile = map->readonlyfile;
  right->hand = MAPS_SUBREGION;
  right->file = 0;
  map->size = left;
  tree_insert(&__maps.maps, &right->tree, __maps_compare);
  __maps.count += 1;
  return right;
}

// an inheritable duplicate of the file behind a view that stops short
// of its mapping, kept so the view can follow the file as it grows
textwindows static int64_t __nt_keep_file(int64_t file_handle) {
  int64_t h;
  if (file_handle == -1)
    return 0;
  if (!DuplicateHandle(GetCurrentProcess(), file_handle, GetCurrentProcess(),
                       &h, 0, true, kNtDuplicateSameAccess))
    return 0;
  return h;
}

// keeps the rest of a mapping past a short view from being handed out
textwindows static void __nt_reserve_tail(void *addr, size_t vsize,
                                          size_t size) {
  char *t = (char *)GRUP((uintptr_t)addr + vsize);
  char *end = (char *)addr + size;
  if (t < end)
    VirtualAlloc(t, end - t, kNtMemReserve, kNtPageNoaccess);
}

// releases the reservations within a mapping that aren't its view
textwindows static void __nt_release_tail(struct Map *map) {
  struct NtMemoryBasicInformation mbi;
  char *p = map->addr, *end = map->addr + PGUP(map->size);
  while (p < end && VirtualQuery(p, &mbi, sizeof(mbi)) == sizeof(mbi)) {
    char *re = (char *)mbi.BaseAddress + mbi.RegionSize;
    if (mbi.State == kNtMemReserve && mbi.Type != kNtMemMapped &&
        (char *)mbi.AllocationBase >= map->addr &&
        (char *)mbi.AllocationBase < end)
      VirtualFree(mbi.AllocationBase, 0, kNtMemRelease);
    p = re;
  }
}

textwindows static void __maps_nt_release_tail(struct Map *map) {
  if (!map->file)
    return;
  __nt_release_tail(map);
  CloseHandle(map->file);
  map->file = 0;
}

// maps the file behind `map` again, `vsize` bytes of it from map->off at
// map->addr, through a section made from the file as it is now
textwindows static bool __nt_remap_view(struct Map *map, size_t vsize) {
  __nt_release_tail(map);
  int64_t oldsec = map->hand > 0 ? map->hand : 0;
  if (oldsec)
    UnmapViewOfFile(map->addr);
  bool exec = !!(map->prot & PROT_EXEC);
  uint32_t access = __prot2ntview(map->prot, false, true);
  int64_t sec = 0;
  void *view = 0;
  for (int pass = exec ? 0 : 1; pass < 2 && !view; ++pass) {
    uint32_t page = map->readonlyfile ? kNtPageReadonly : kNtPageReadwrite;
    uint32_t acc = access;
    if (!pass) {
      page = map->readonlyfile ? kNtPageExecuteRead : kNtPageExecuteReadwrite;
      acc |= kNtFileMapExecute;
    }
    if (!(sec = CreateFileMapping(map->file, 0, page, 0, 0, 0)))
      continue;
    // the view stops at the file's end when that's inside the last page
    size_t viewsize = vsize;
    int64_t fsize;
    if (GetFileSizeEx(map->file, &fsize) && (uint64_t)fsize > (uint64_t)map->off &&
        (uint64_t)(fsize - map->off) < viewsize)
      viewsize = fsize - map->off;
    if (!(view = MapViewOfFileEx(sec, acc, map->off >> 32, map->off, viewsize,
                                 map->addr))) {
      CloseHandle(sec);
      sec = 0;
    } else {
      access = acc;
    }
  }
  if (!view) {
    if (oldsec)
      MapViewOfFileEx(oldsec, access, map->off >> 32, map->off, 0, map->addr);
    return false;
  }
  uint32_t op;
  if (__ntview2prot(access) != __prot2nt(map->prot, false))
    VirtualProtect(view, vsize, __prot2nt(map->prot, false), &op);
  if (oldsec)
    CloseHandle(oldsec);
  map->hand = sec;
  if (vsize < PGUP(map->size)) {
    __nt_reserve_tail(map->addr, vsize, PGUP(map->size));
  } else {
    CloseHandle(map->file);
    map->file = 0;
  }
  return true;
}

// called by the vectored exception handler on an access violation. a
// shared file view stops where the file ended when it was mapped, and
// the rest of the mapping is reserved. linux shows the pages of a file
// that grew afterwards, so a touch there maps the view again when the
// file now reaches the page, and the access runs again
textwindows bool __nt_grow_view(void *addr) {
  struct NtMemoryBasicInformation mbi;
  if (VirtualQuery(addr, &mbi, sizeof(mbi)) != sizeof(mbi))
    return false;
  if (mbi.State == kNtMemCommit)
    return false;
  if (!__maps_lock_unless_mine())
    return false;
  bool ok = false;
  int64_t fsize;
  struct Map *map = __maps_floor(addr);
  if (map && map->file && (char *)addr >= map->addr &&
      (char *)addr < map->addr + PGUP(map->size) &&
      (map->flags & MAP_TYPE) == MAP_SHARED && __maps_isalloc(map)) {
    struct Map *next = __maps_next(map);
    if ((!next || __maps_isalloc(next)) && GetFileSizeEx(map->file, &fsize) &&
        (uint64_t)fsize > (uint64_t)map->off + ((char *)addr - map->addr)) {
      size_t vsize = PGUP(fsize - map->off);
      if (vsize > PGUP(map->size))
        vsize = PGUP(map->size);
      ok = __nt_remap_view(map, vsize);
    }
  }
  __maps_unlock();
  return ok;
}

// the nt path of the file behind the view at addr. `out` is also the
// query buffer: the name header lands first and its characters after
textwindows static bool __nt_view_path(const void *addr, char16_t *out,
                                       size_t n) {
  struct {
    uint16_t len;
    uint16_t max;
    char16_t *s;
  } *name = (void *)out;
  size_t rl;
  if ((int32_t)NtQueryVirtualMemory(GetCurrentProcess(), addr,
                                    kNtMemorySectionName, name,
                                    n * sizeof(char16_t), &rl) < 0)
    return false;
  size_t len = name->len / sizeof(char16_t);
  const char16_t *s = name->s;
  if (len + 1 > n)
    return false;
  for (size_t i = 0; i < len; ++i)
    out[i] = s[i];
  out[len] = 0;
  return true;
}

textwindows static bool __nt_path_equal(const char16_t *a, const char16_t *b) {
  for (;; ++a, ++b) {
    char16_t x = *a, y = *b;
    if (x >= 'A' && x <= 'Z')
      x += 'a' - 'A';
    if (y >= 'A' && y <= 'Z')
      y += 'a' - 'A';
    if (x != y)
      return false;
    if (!x)
      return true;
  }
}

// the bytes of the win32 allocation that starts with `map`
textwindows static size_t __nt_allocsize(struct Map *map) {
  size_t size = PGUP(map->size);
  for (struct Map *m = __maps_next(map); m && !__maps_isalloc(m);
       m = __maps_next(m))
    size += PGUP(m->size);
  return size;
}

// releases whatever is reserved, rather than mapped, within an allocation
textwindows static void __nt_release_reserved(char *addr, size_t size) {
  struct NtMemoryBasicInformation mbi;
  for (char *p = addr; p < addr + size &&
                       VirtualQuery(p, &mbi, sizeof(mbi)) == sizeof(mbi);
       p = (char *)mbi.BaseAddress + mbi.RegionSize)
    if (mbi.State == kNtMemReserve && mbi.Type != kNtMemMapped &&
        (char *)mbi.AllocationBase >= addr &&
        (char *)mbi.AllocationBase < addr + size)
      VirtualFree(mbi.AllocationBase, 0, kNtMemRelease);
}

// a view of a file that's about to be cut: the pages of a private view
// that were written to are copied out, since the view is made again
// afterwards and such pages belong to the process, not the file
struct NtCutView {
  struct Map *map;
  size_t allocsize;
  char *saved;
  size_t savedsize;
};

textwindows static void __nt_cut_save(struct NtCutView *v) {
  struct Map *map = v->map;
  if ((map->flags & MAP_TYPE) == MAP_SHARED)
    return;
  struct NtMemoryBasicInformation mbi;
  size_t pages = v->allocsize / __pagesize;
  char *buf = 0;
  for (char *p = map->addr;
       p < map->addr + v->allocsize &&
       VirtualQuery(p, &mbi, sizeof(mbi)) == sizeof(mbi);
       p = (char *)mbi.BaseAddress + mbi.RegionSize) {
    if (mbi.State != kNtMemCommit ||
        !(mbi.Protect & (kNtPageReadwrite | kNtPageExecuteReadwrite)))
      continue;
    if (!buf && !(buf = VirtualAlloc(0, v->allocsize + pages, kNtMemCommit,
                                     kNtPageReadwrite)))
      return;
    char *re = (char *)mbi.BaseAddress + mbi.RegionSize;
    if (re > map->addr + v->allocsize)
      re = map->addr + v->allocsize;
    for (char *q = p; q < re; q += __pagesize) {
      size_t i = (q - map->addr) / __pagesize;
      buf[v->allocsize + i] = 1;
      for (size_t j = 0; j < __pagesize; ++j)
        buf[i * __pagesize + j] = q[j];
    }
  }
  v->saved = buf;
  v->savedsize = v->allocsize;
}

textwindows static void __nt_cut_restore(struct NtCutView *v, size_t vsize) {
  if (!v->saved)
    return;
  struct Map *map = v->map;
  for (size_t i = 0; i * __pagesize < vsize; ++i) {
    if (!v->saved[v->allocsize + i])
      continue;
    char *p = map->addr + i * __pagesize;
    uint32_t old;
    if (!VirtualProtect(p, __pagesize, kNtPageWritecopy, &old))
      continue;
    for (size_t j = 0; j < __pagesize; ++j)
      p[j] = v->saved[i * __pagesize + j];
    if (old != kNtPageWritecopy && old != kNtPageExecuteWritecopy)
      VirtualProtect(p, __pagesize, old, &old);
  }
  VirtualFree(v->saved, 0, kNtMemRelease);
  v->saved = 0;
}

// maps the view of `v` again from map->file, as far as a file of fsize
// bytes goes, and gives every fragment its page protection back
textwindows static bool __nt_cut_remap(struct NtCutView *v, uint64_t fsize) {
  struct Map *map = v->map;
  bool shared = (map->flags & MAP_TYPE) == MAP_SHARED;
  size_t viewsize = 0, vsize = 0;
  if (fsize > (uint64_t)map->off) {
    viewsize = fsize - map->off;
    if (viewsize > v->allocsize)
      viewsize = v->allocsize;
    vsize = PGUP(viewsize);
  }
  __nt_release_reserved(map->addr, v->allocsize);
  if (vsize) {
    int64_t sec = 0;
    void *view = 0;
    uint32_t page = shared ? (map->readonlyfile ? kNtPageExecuteRead
                                                : kNtPageExecuteReadwrite)
                           : kNtPageExecuteWritecopy;
    uint32_t access = shared ? (map->readonlyfile
                                    ? kNtFileMapRead
                                    : kNtFileMapRead | kNtFileMapWrite)
                             : kNtFileMapCopy;
    for (int pass = 0; pass < 2 && !view; ++pass) {
      uint32_t pg = page, acc = access | kNtFileMapExecute;
      if (pass) {
        pg = shared ? (map->readonlyfile ? kNtPageReadonly : kNtPageReadwrite)
                    : kNtPageWritecopy;
        acc = access;
      }
      if (!(sec = CreateFileMapping(map->file, shared ? &kNtIsInheritable : 0,
                                    pg, 0, 0, 0)))
        continue;
      if (!(view = MapViewOfFileEx(sec, acc, map->off >> 32, map->off,
                                   viewsize, map->addr))) {
        CloseHandle(sec);
        sec = 0;
      }
    }
    if (!view) {
      VirtualAlloc(map->addr, v->allocsize, kNtMemReserve, kNtPageNoaccess);
      return false;
    }
    map->hand = sec;
    for (struct Map *m = map; m && (m == map || !__maps_isalloc(m));
         m = __maps_next(m)) {
      if (m->addr >= map->addr + vsize)
        break;
      size_t n = PGUP(m->size);
      if (m->addr + n > map->addr + vsize)
        n = map->addr + vsize - m->addr;
      uint32_t old;
      VirtualProtect(m->addr, n,
                     (m->flags & MAP_HOLE) ? kNtPageNoaccess
                                           : __prot2nt(m->prot, m->iscow),
                     &old);
    }
    __nt_cut_restore(v, vsize);
  }
  if (vsize < v->allocsize)
    __nt_reserve_tail(map->addr, vsize, v->allocsize);
  return true;
}

// cuts a file this process has views of down to `length`. windows
// won't shorten a file while a view of it exists, where linux shortens
// it and faults the pages past the end. every view of the file is
// unmapped, the file is set, and the views are made again as far as
// the file now goes, with the rest of each mapping reserved so that a
// touch there is a SIGBUS. views held by other processes still stop
// the cut, with EBUSY
textwindows int __nt_truncate_views(int64_t fh, uint64_t length) {
  struct NtCutView views[16];
  char16_t *want, *have;
  int64_t oldsize;
  if (!(want = VirtualAlloc(0, 2 * PATH_MAX * sizeof(char16_t), kNtMemCommit,
                            kNtPageReadwrite)))
    return ebusy();
  have = want + PATH_MAX;
  if (!GetFinalPathNameByHandle(fh, want, PATH_MAX, kNtVolumeNameNt) ||
      !GetFileSizeEx(fh, &oldsize)) {
    VirtualFree(want, 0, kNtMemRelease);
    return ebusy();
  }
  __maps_lock();
  int n = 0;
  for (struct Map *map = __maps_first(); map && n < ARRAYLEN(views);
       map = __maps_next(map)) {
    if (!__maps_isalloc(map) || map->hand <= 0)
      continue;
    if (!__nt_view_path(map->addr, have, PATH_MAX) ||
        !__nt_path_equal(have, want))
      continue;
    if (!map->file && !(map->file = __nt_keep_file(fh)))
      continue;
    struct NtCutView *v = &views[n++];
    v->map = map;
    v->allocsize = __nt_allocsize(map);
    v->saved = 0;
    v->savedsize = 0;
    __nt_cut_save(v);
    UnmapViewOfFile(map->addr);
    CloseHandle(map->hand);
    map->hand = MAPS_VIRTUAL;
  }
  int rc;
  uint64_t now;
  if (!n) {
    rc = ebusy();
    now = oldsize;
  } else if (SetFileInformationByHandle(fh, kNtFileEndOfFileInfo, &length,
                                        sizeof(length))) {
    rc = 0;
    now = length;
  } else {
    rc = __winerr();
    now = oldsize;
  }
  for (int i = 0; i < n; ++i)
    __nt_cut_remap(&views[i], now);
  __maps_unlock();
  VirtualFree(want, 0, kNtMemRelease);
  return rc;
}

// whether a fault at `addr` hit the part of a file mapping past the
// file's end, which linux reports as SIGBUS rather than SIGSEGV
textwindows bool __nt_tail_fault(void *addr) {
  struct NtMemoryBasicInformation mbi;
  if (VirtualQuery(addr, &mbi, sizeof(mbi)) != sizeof(mbi))
    return false;
  if (mbi.State == kNtMemCommit)
    return false;
  if (!__maps_lock_unless_mine())
    return false;
  struct Map *map = __maps_floor(addr);
  bool tail = map && map->file && (char *)addr >= map->addr &&
              (char *)addr < map->addr + PGUP(map->size);
  __maps_unlock();
  return tail;
}

// returns true if every mapping overlapping [addr,addr+size) is part of
// a VirtualAlloc() allocation, or with `views` a file view, that may
// have holes punched into it. with `gaps` false the range must also be
// covered without unmapped space
textwindows static bool __maps_nt_punchable(const char *addr, size_t size,
                                            bool gaps, bool views) {
  struct Map *map;
  const char *cur = addr;
  if (!(map = __maps_floor(addr)))
    map = __maps_first();
  for (; map && map->addr < addr + size; map = __maps_next(map)) {
    if (map->addr + PGUP(map->size) <= addr)
      continue;
    if (map->addr > cur && !gaps)
      return false;
    if (map->hand == MAPS_RESERVATION || (map->flags & MAP_NOFORK))
      return false;
    intptr_t hand = __maps_head(map)->hand;
    if (hand != MAPS_VIRTUAL && !(views && hand > 0))
      return false;
    cur = map->addr + PGUP(map->size);
  }
  return gaps || cur >= addr + size;
}

// turns [addr,addr+size) into holes. the range must be punchable
textwindows static int __maps_nt_punch(char *addr, size_t size) {
  int rc = 0;
  struct Map *map, *next;
  if (!(map = __maps_floor(addr)))
    map = __maps_first();
  for (; map && map->addr < addr + size; map = next) {
    next = __maps_next(map);
    char *beg = MAX(addr, map->addr);
    char *end = MIN(addr + size, map->addr + PGUP(map->size));
    if (beg >= end)
      continue;
    if (map->flags & MAP_HOLE)
      continue;
    if (beg > map->addr)
      if (!(map = __maps_split(map, beg)))
        return enomem();
    if (end < map->addr + map->size)
      if (!(next = __maps_split(map, end)))
        return enomem();
    if (__maps_head(map)->hand == MAPS_VIRTUAL) {
      if (!VirtualFree(map->addr, map->size, kNtMemDecommit))
        rc = __winerr();
      map->flags |= MAP_NOCOMMIT;
    } else {
      uint32_t old;
      if (!VirtualProtect(map->addr, PGUP(map->size), kNtPageNoaccess, &old))
        rc = __winerr();
    }
    __maps_unmark(map->addr, PGUP(map->size));
    map->prot = PROT_NONE;
    map->flags |= MAP_HOLE;
    map->iscow = false;
  }
  return rc;
}

// releases every allocation touching [addr,addr+size) that's all holes
textwindows static int __maps_nt_release_holes(char *addr, size_t size) {
  int rc = 0;
  struct Map *map, *head, *next;
  if (!(map = __maps_floor(addr)))
    map = __maps_first();
  if (map)
    map = __maps_head(map);
  while (map && map->addr < addr + size) {
    head = map;
    bool holes = true;
    for (next = map; next && (next == head || !__maps_isalloc(next));
         next = __maps_next(next))
      if (!(next->flags & MAP_HOLE))
        holes = false;
    if (holes && (head->hand == MAPS_VIRTUAL || head->hand > 0)) {
      if (head->hand == MAPS_VIRTUAL) {
        if (!VirtualFree(head->addr, 0, kNtMemRelease))
          rc = __winerr();
      } else {
        if (!UnmapViewOfFile(head->addr))
          rc = __winerr();
        if (!CloseHandle(head->hand))
          rc = __winerr();
      }
      __maps_nt_release_tail(head);
      for (map = head; map != next;) {
        struct Map *gone = map;
        map = __maps_next(map);
        tree_remove(&__maps.maps, &gone->tree);
        __maps.pages -= (gone->size + __pagesize - 1) / __pagesize;
        __maps.count -= 1;
        __maps_free(gone);
      }
    }
    map = next;
  }
  return rc;
}

// called by the vectored exception handler on an access violation. a
// page that's reserved but not committed inside a private anonymous
// mapping whose protection allows the access is committed, a granule
// at a time, and the faulting instruction runs again. that's how
// MAP_NORESERVE memory and pages madvise(MADV_DONTNEED) decommitted
// come back: zero filled, charged only once touched, as on linux
textwindows bool __nt_commit_on_fault(void *addr, int kind) {
  struct NtMemoryBasicInformation mbi;
  if (VirtualQuery(addr, &mbi, sizeof(mbi)) != sizeof(mbi))
    return false;
  if (mbi.State != kNtMemReserve && mbi.State != kNtMemCommit)
    return false;
  // a fault by the thread that holds the lock (the memory manager
  // touching memory it hasn't committed) is a real one; anyone else
  // waits for the holder to finish
  if (!__maps_lock_unless_mine())
    return false;
  bool ok = false;
  int prot = 0;
  char *beg = 0, *end = 0;
  struct Map *map = __maps_floor(addr);
  if (map && (char *)addr >= map->addr &&
      (char *)addr < map->addr + PGUP(map->size) &&
      (map->flags & MAP_ANONYMOUS) && (map->flags & MAP_TYPE) != MAP_SHARED &&
      !(map->flags & (MAP_HOLE | MAP_NOFORK)) &&
      __maps_head(map)->hand == MAPS_VIRTUAL) {
    prot = map->prot;
    // only an access the mapping allows is ours to satisfy
    if (kind == 1)
      ok = prot & PROT_WRITE;
    else if (kind == 8)
      ok = prot & PROT_EXEC;
    else
      ok = prot & (PROT_READ | PROT_WRITE);
  }
  if (ok) {
    // look again under the lock: another thread may have committed
    // this granule since the fault, and then the access just retries
    if (VirtualQuery(addr, &mbi, sizeof(mbi)) != sizeof(mbi)) {
      ok = false;
    } else if (mbi.State == kNtMemCommit) {
      ok = mbi.Protect == (uint32_t)__prot2nt(prot, false);
      __maps_unlock();
      return ok;
    } else if (mbi.State != kNtMemReserve) {
      ok = false;
    }
  }
  if (ok) {
    beg = (char *)((uintptr_t)addr & -__gransize);
    end = beg + __gransize;
    if (beg < map->addr)
      beg = map->addr;
    if (end > map->addr + PGUP(map->size))
      end = map->addr + PGUP(map->size);
    char *rend = (char *)mbi.BaseAddress + mbi.RegionSize;
    if (end > rend)
      end = rend;
    if (beg < (char *)mbi.BaseAddress)
      beg = mbi.BaseAddress;
    ok = beg < end &&
         VirtualAlloc(beg, end - beg, kNtMemCommit, __prot2nt(prot, false));
  }
  __maps_unlock();
  return ok;
}

// how many bytes from addr can be read, or written when `writing`, by
// the page protections, up to size. an i/o call the kernel failed for
// a bad buffer is retried with this much, since linux moves what it
// can before the fault and reports the fault only when nothing moved
textwindows size_t __nt_accessible_range(const void *addr, size_t size,
                                         bool writing) {
  const char *p = addr;
  const char *e = p + size;
  while (p < e) {
    struct NtMemoryBasicInformation mbi;
    if (VirtualQuery(p, &mbi, sizeof(mbi)) != sizeof(mbi))
      break;
    uint32_t prot = mbi.Protect & 0xff;
    bool ok = mbi.State == kNtMemCommit && !(mbi.Protect & kNtPageGuard) &&
              prot != kNtPageNoaccess &&
              (!writing || (prot != kNtPageReadonly &&
                            prot != kNtPageExecute &&
                            prot != kNtPageExecuteRead));
    if (!ok)
      break;
    p = (const char *)mbi.BaseAddress + mbi.RegionSize;
  }
  if (p > e)
    p = e;
  return p - (const char *)addr;
}

// commits whatever of [addr,addr+size) is reserved but not committed in
// memory __nt_commit_on_fault() would commit on a touch. the kernel
// doesn't take our fault handler's help for buffers it's handed, it
// fails the call (ERROR_NOACCESS, WSAEFAULT) instead, so i/o calls this
// and retries. returns true if anything was committed
textwindows bool __nt_commit_range(void *addr, size_t size) {
  if (!size || !__maps_lock_unless_mine())
    return false;
  bool any = false;
  char *p = (char *)((uintptr_t)addr & -__pagesize);
  char *e = (char *)addr + size;
  while (p < e) {
    struct NtMemoryBasicInformation mbi;
    if (VirtualQuery(p, &mbi, sizeof(mbi)) != sizeof(mbi))
      break;
    char *re = (char *)mbi.BaseAddress + mbi.RegionSize;
    if (re > e)
      re = e;
    if (mbi.State == kNtMemReserve) {
      struct Map *map = __maps_floor(p);
      if (!map || p >= map->addr + PGUP(map->size) ||
          !(map->prot & (PROT_READ | PROT_WRITE)) ||
          !(map->flags & MAP_ANONYMOUS) ||
          (map->flags & MAP_TYPE) == MAP_SHARED ||
          (map->flags & (MAP_HOLE | MAP_NOFORK)) ||
          __maps_head(map)->hand != MAPS_VIRTUAL)
        break;
      if (re > map->addr + PGUP(map->size))
        re = map->addr + PGUP(map->size);
      if (!VirtualAlloc(p, re - p, kNtMemCommit, __prot2nt(map->prot, false)))
        break;
      any = true;
    }
    p = re;
  }
  __maps_unlock();
  return any;
}

// fixed anonymous private mapping inside VirtualAlloc() memory, done in
// place: decommit, then commit again for fresh zeroed pages. the range
// must be punchable without gaps. called with the lock held
textwindows static void *__mmap_nt_inplace(char *addr, size_t size, int prot,
                                           int flags) {
  if (__maps_nt_punch(addr, size))
    return MAP_FAILED;
  struct Map *map;
  if (!(map = __maps_floor(addr)))
    map = __maps_first();
  for (; map && map->addr < addr + size; map = __maps_next(map)) {
    if (map->addr + PGUP(map->size) <= addr)
      continue;
    if (prot != PROT_NONE) {
      if (!VirtualAlloc(map->addr, map->size, kNtMemCommit,
                        __prot2nt(prot, false)))
        return (void *)enomem();
      map->flags = flags;
      if (prot & (PROT_READ | PROT_WRITE))
        __maps_mark(map->addr, PGUP(map->size));
    } else {
      map->flags = flags | MAP_NOCOMMIT;
    }
    map->prot = prot;
  }
  return addr;
}

// whether everything mapped in [addr,addr+size) is holes
textwindows static bool __maps_nt_allholes(const char *addr, size_t size) {
  struct Map *map;
  if (!(map = __maps_floor(addr)))
    map = __maps_first();
  for (; map && map->addr < addr + size; map = __maps_next(map)) {
    if (map->addr + PGUP(map->size) <= addr)
      continue;
    if (!(map->flags & MAP_HOLE))
      return false;
  }
  return true;
}

// fixed anonymous private memory at a page address in free space. the
// granules around it are reserved, the pages asked for are committed in
// place and the rest of the granules are holes, so that an munmap() of
// the pages releases the lot. called with the lock held
textwindows static void *__mmap_nt_span(char *addr, size_t size, int prot,
                                        int flags) {
  char *beg = (char *)((uintptr_t)addr & -__gransize);
  char *end = (char *)GRUP((uintptr_t)addr + size);
  if (__maps_overlaps(beg, end - beg))
    return (void *)((flags & MAP_FIXED_NOREPLACE) ? eexist() : eperm());
  for (char *p = beg; p < end;) {
    struct NtMemoryBasicInformation mbi;
    if (VirtualQuery(p, &mbi, sizeof(mbi)) != sizeof(mbi) ||
        mbi.State != kNtMemFree)
      return (void *)eperm();
    p = (char *)mbi.BaseAddress + mbi.RegionSize;
  }
  struct Map *map;
  if (!(map = __maps_alloc()))
    return MAP_FAILED;
  if (!VirtualAlloc(beg, end - beg, kNtMemReserve, kNtPageNoaccess)) {
    __maps_free(map);
    return (void *)eperm();
  }
  map->addr = beg;
  map->size = end - beg;
  map->off = 0;
  map->prot = PROT_NONE;
  map->flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NOCOMMIT;
  map->hand = MAPS_VIRTUAL;
  map->file = 0;
  map->iscow = false;
  map->readonlyfile = false;
  __maps_insert(map);
  void *res = __mmap_nt_inplace(addr, size, prot, flags);
  if (res == MAP_FAILED) {
    __maps_nt_punch(beg, end - beg);
    __maps_nt_release_holes(beg, end - beg);
    return MAP_FAILED;
  }
  if (addr > beg)
    __maps_nt_punch(beg, addr - beg);
  if (addr + PGUP(size) < end)
    __maps_nt_punch(addr + PGUP(size), end - (addr + PGUP(size)));
  return res;
}

#if MMAP_DEBUG
void __maps_check(void) {
  MAPS_ASSERT(!__tls_enabled || __maps_held());
  size_t maps = 0;
  size_t pages = 0;
  static unsigned mono;
  unsigned id = ++mono;
  for (struct Map *map = __maps_first(); map; map = __maps_next(map)) {
    MAPS_ASSERT(map->addr != MAP_FAILED);
    MAPS_ASSERT(map->visited != id);
    MAPS_ASSERT(map->size);  // todo: how did this fail
    map->visited = id;
    pages += (map->size + __pagesize - 1) / __pagesize;
    maps += 1;
    struct Map *next;
    if ((next = __maps_next(map))) {
      MAPS_ASSERT(map->addr < next->addr);
      MAPS_ASSERT(
          MAX(map->addr, next->addr) >=
          MIN(map->addr + PGUP(map->size), next->addr + PGUP(next->size)));
    }
  }
  MAPS_ASSERT(maps == __maps.count);
  MAPS_ASSERT(pages == __maps.pages);
}
#endif

#if MMAP_DEBUG
static void __maps_ok(void) {
  __maps_lock();
  __maps_check();
  __maps_unlock();
}
__attribute__((__constructor__)) static void __maps_ctor(void) {
  atexit(__maps_ok);
  __maps_ok();
}
__attribute__((__destructor__)) static void __maps_dtor(void) {
  __maps_ok();
}
#endif

static int __muntrack(char *addr, size_t size, struct Map **deleted,
                      struct Map **untracked, struct Map temp[2]) {
  int rc = 0;
  size_t ti = 0;
  struct Map *map;
  struct Map *next;
  size = PGUP(size);
  if (!(map = __maps_floor(addr)))
    map = __maps_first();
  for (; map && map->addr <= addr + size; map = next) {
    next = __maps_next(map);
    char *map_addr = map->addr;
    size_t map_size = map->size;
    if (MAX(addr, map_addr) >= MIN(addr + size, map_addr + PGUP(map_size)))
      continue;
    if (addr <= map_addr && addr + size >= map_addr + PGUP(map_size)) {
      if (map->hand == MAPS_RESERVATION)
        continue;
      // remove mapping completely
      tree_remove(&__maps.maps, &map->tree);
      map->freed = *deleted;
      *deleted = map;
      __maps.pages -= (map_size + __pagesize - 1) / __pagesize;
      __maps.count -= 1;
      __maps_check();
    } else if (addr <= map_addr) {
      // shave off lefthand side of mapping
      MAPS_ASSERT(addr + size < map_addr + PGUP(map_size));
      size_t left = addr + size - map_addr;
      size_t right = map_size - left;
      MAPS_ASSERT(right > 0);
      MAPS_ASSERT(left > 0);
      map->addr += left;
      map->size = right;
      MAPS_ASSERT(map->size);
      if (!(map->flags & MAP_ANONYMOUS) ||
          (map->flags & MAP_TYPE) == MAP_SHARED)
        map->off += left;
      __maps.pages -= (left + __pagesize - 1) / __pagesize;
      if (untracked) {
        MAPS_ASSERT(ti < 2);
        temp[ti].addr = map_addr;
        temp[ti].size = left;
        MAPS_ASSERT(temp[ti].size);
        temp[ti].freed = *untracked;
        *untracked = temp;
        ++ti;
      }
      __maps_check();
    } else if (addr + size >= map_addr + PGUP(map_size)) {
      // shave off righthand side of mapping
      size_t left = addr - map_addr;
      size_t right = map_addr + map_size - addr;
      map->size = left;
      MAPS_ASSERT(map->size);
      __maps.pages -= (right + __pagesize - 1) / __pagesize;
      if (untracked) {
        MAPS_ASSERT(ti < 2);
        temp[ti].addr = addr;
        temp[ti].size = right;
        MAPS_ASSERT(temp[ti].size);
        temp[ti].freed = *untracked;
        *untracked = temp;
        ++ti;
      }
      __maps_check();
    } else {
      // punch hole in mapping
      size_t left = addr - map_addr;
      size_t middle = size;
      size_t right = map_size - middle - left;
      struct Map *leftmap;
      if ((leftmap = __maps_alloc())) {
        leftmap->addr = map_addr;
        leftmap->size = left;
        MAPS_ASSERT(leftmap->size);
        leftmap->off = map->off;
        leftmap->prot = map->prot;
        leftmap->flags = map->flags;
        leftmap->shmid = map->shmid;
        map->addr += left + middle;
        map->size = right;
        MAPS_ASSERT(map->size);
        if (!(map->flags & MAP_ANONYMOUS) ||
            (map->flags & MAP_TYPE) == MAP_SHARED)
          map->off += left + middle;
        tree_insert(&__maps.maps, &leftmap->tree, __maps_compare);
        __maps.pages -= (middle + __pagesize - 1) / __pagesize;
        __maps.count += 1;
        if (untracked) {
          MAPS_ASSERT(ti < 2);
          temp[ti].addr = addr;
          temp[ti].size = size;
          MAPS_ASSERT(temp[ti].size);
          temp[ti].freed = *untracked;
          *untracked = temp;
          ++ti;
        }
        __maps_check();
      } else {
        rc = -1;
      }
    }
  }
  return rc;
}

static void __maps_free_all(struct Map *list) {
  struct Map *next;
  for (struct Map *map = list; map; map = next) {
    next = map->freed;
    __maps_free(map);
  }
}

static void __maps_insert_all(struct Map *list) {
  struct Map *next;
  for (struct Map *map = list; map; map = next) {
    next = map->freed;
    __maps_insert(map);
  }
}

static int __maps_destroy_all(struct Map *list) {
  int rc = 0;
  for (struct Map *map = list; map; map = map->freed) {
    if (!IsWindows()) {
      if (sys_munmap(map->addr, map->size))
        rc = -1;
    } else {
      switch (map->hand) {
        case MAPS_SUBREGION:
        case MAPS_RESERVATION:
          break;
        case MAPS_VIRTUAL:
          if (!VirtualFree(map->addr, 0, kNtMemRelease))
            rc = __winerr();
          __maps_nt_release_tail(map);
          break;
        default:
          MAPS_ASSERT(map->hand > 0);
          if (!UnmapViewOfFile(map->addr))
            rc = __winerr();
          if (!CloseHandle(map->hand))
            rc = __winerr();
          __maps_nt_release_tail(map);
          break;
      }
    }
  }
  return rc;
}

static int __maps_funge_flags(int flags) {
  flags &= ~MAP_FIXED;
  flags &= ~MAP_FIXED_NOREPLACE;
  if ((flags & MAP_TYPE) == MAP_SHARED_VALIDATE) {
    flags &= ~MAP_TYPE;
    flags |= MAP_SHARED;
  }
  return flags;
}

static bool __maps_fungible(const struct Map *map) {
  // anonymous memory is fungible on unix, so we may coalesce such
  // mappings in the rbtree to have fewer objects. on windows even
  // anonymous memory has unique win32 handles we need to preserve
  return !IsWindows() && (map->flags & MAP_ANONYMOUS);
}

static bool __maps_adjacent(const struct Map *x, const struct Map *y) {
  char *a = x->addr + PGUP(x->size);
  char *b = y->addr;
  MAPS_ASSERT(a <= b);
  return a == b;
}

static bool __maps_mergeable(const struct Map *x, const struct Map *y) {
  if (!__maps_adjacent(x, y))
    return false;
  if (!__maps_fungible(x))
    return false;
  if (!__maps_fungible(y))
    return false;
  if (x->prot != y->prot)
    return false;
  if (__maps_funge_flags(x->flags) != __maps_funge_flags(y->flags))
    return false;
  return true;
}

void __maps_insert(struct Map *map) {
  struct Map *left, *right;
  MAPS_ASSERT(map->size);
  MAPS_ASSERT(!__tls_enabled || __maps_held());
  MAPS_ASSERT(!__maps_overlaps(map->addr, map->size));
  __maps.pages += (map->size + __pagesize - 1) / __pagesize;

  // find adjacent mappings
  if ((left = __maps_floor(map->addr))) {
    right = __maps_next(left);
  } else {
    right = __maps_first();
  }

  // avoid insert by making mapping on left bigger
  if (left)
    if (__maps_mergeable(left, map)) {
      left->size = PGUP(left->size);
      MAPS_ASSERT(left->size);
      left->size += map->size;
      MAPS_ASSERT(left->size);
      __maps_free(map);
      map = 0;
    }

  // avoid insert by making mapping on right bigger
  if (map && right)
    if (__maps_mergeable(map, right)) {
      map->size = PGUP(map->size);
      MAPS_ASSERT(map->size);
      right->addr -= map->size;
      right->size += map->size;
      MAPS_ASSERT(right->size);
      __maps_free(map);
      map = 0;
    }

  // check if we filled a hole
  if (!map && left && right)
    if (__maps_mergeable(left, right)) {
      left->size = PGUP(left->size);
      MAPS_ASSERT(left->size);
      left->size += right->size;
      MAPS_ASSERT(left->size);
      tree_remove(&__maps.maps, &right->tree);
      __maps_free(right);
      __maps.count -= 1;
    }

  // otherwise just insert
  if (map)
    __maps_add(map);

  // sanity check
  __maps_check();
}

// removes interval from rbtree (no sys_munmap)
int __maps_untrack(char *addr, size_t size) {
  struct Map *deleted = 0;
  int rc = __muntrack(addr, size, &deleted, 0, 0);
  __maps_free_all(deleted);
  __maps_unmark(addr, size);
  return rc;
}

// the MapViewOfFile() access that gives a view the page protection
// `prot` asks for. a private mapping writes copy-on-write
textwindows int __prot2ntview(int prot, int iscow, int shared) {
  int access = kNtFileMapRead;
  if (prot & PROT_WRITE)
    access = iscow ? kNtFileMapCopy : kNtFileMapWrite;
  (void)shared;
  return access;
}

// the page protection a view mapped with `access` starts out with
textwindows int __ntview2prot(int access) {
  int exec = access & kNtFileMapExecute;
  if (access & kNtFileMapCopy)
    return exec ? kNtPageExecuteWritecopy : kNtPageWritecopy;
  if (access & kNtFileMapWrite)
    return exec ? kNtPageExecuteReadwrite : kNtPageReadwrite;
  return exec ? kNtPageExecuteRead : kNtPageReadonly;
}

textwindows dontinline static struct DirectMap sys_mmap_nt(
    void *addr, size_t size, int prot, int flags, int fd, int64_t off) {
  struct DirectMap dm = {0};

  // it's 5x faster
  if (!MAP_ANONYMOUS ||
      ((flags & MAP_ANONYMOUS) && (flags & MAP_TYPE) != MAP_SHARED)) {
    // allocators reserve huge PROT_NONE spans and grow into them with
    // mprotect(), which commits the pages it's given (see mprotect.c).
    // MAP_NORESERVE memory is reserved too and committed a granule at a
    // time by __nt_commit_on_fault() as it's touched, which is what the
    // flag asks for: linux charges such pages only once they're used
    uint32_t alloc = kNtMemReserve;
    if ((prot != PROT_NONE && !(flags & MAP_NORESERVE)) || (flags & MAP_FIXED))
      alloc |= kNtMemCommit;
    if (!(dm.addr = VirtualAlloc(addr, size, alloc, __prot2nt(prot, false))))
      dm.addr = MAP_FAILED;
    dm.hand = MAPS_VIRTUAL;
    return dm;
  }

  int64_t file_handle;
  if (flags & MAP_ANONYMOUS) {
    file_handle = -1;
  } else {
    file_handle = __get_pib()->fds.p[fd].handle;
  }

  // mark map handle as inheritable if fork might need it
  const struct NtSecurityAttributes *mapsec;
  if ((flags & MAP_TYPE) == MAP_SHARED) {
    mapsec = &kNtIsInheritable;
  } else {
    mapsec = 0;
  }

  // the section is created with the most a view could ever want, since
  // a view can't be given more than its section allows. the view itself
  // is mapped with what `prot` asks for and no more, which lands it on
  // the right page protection without a VirtualProtect() call, a call
  // that costs about as much as the mapping did. the exception is a
  // private writable view, which is mapped with execute and then has it
  // taken away: mprotect() can't remap a view that may hold private
  // pages, so execute has to be there from the start (see mprotect.c
  // for the views it can remap). open-nt.c always requests an
  // kNtGenericExecute accessmask, so the section usually gets execute
  int iscow = 0;
  int page_flags;
  int file_flags;
  if (file_handle != -1) {
    if ((flags & MAP_TYPE) != MAP_SHARED) {
      // windows has cow pages but they can't propagate across fork()
      // that means we only get copy-on-write for the root process :(
      page_flags = kNtPageExecuteWritecopy;
      iscow = 1;
    } else {
      if ((__get_pib()->fds.p[fd].flags & O_ACCMODE) == O_RDONLY) {
        page_flags = kNtPageExecuteRead;
      } else {
        page_flags = kNtPageExecuteReadwrite;
      }
    }
  } else {
    page_flags = kNtPageExecuteReadwrite;
  }
  file_flags = __prot2ntview(prot, iscow, (flags & MAP_TYPE) == MAP_SHARED);
  if (prot & PROT_EXEC)
    file_flags |= kNtFileMapExecute;
  if (iscow && (prot & PROT_WRITE))
    file_flags |= kNtFileMapExecute;
  if (page_flags == kNtPageExecuteRead && (file_flags & kNtFileMapWrite))
    return (dm.hand = -1, dm.addr = (void *)eacces(), dm);

  // linux maps what the file has and faults on the rest. a section
  // only goes to the end of a file it may not grow, and the view stops
  // at the page that holds the end; nothing of the file in the range
  // leaves it reserved, so a touch faults
  size_t vsize = size;
  uint64_t maxsize = size + off;
  int64_t fsize;
  if (file_handle != -1 && GetFileSizeEx(file_handle, &fsize) &&
      (uint64_t)off + size > (uint64_t)fsize) {
    maxsize = 0;
    vsize = (uint64_t)off < (uint64_t)fsize ? PGUP(fsize - off) : 0;
    if (vsize > size)
      vsize = size;
    if (!vsize) {
      if (!(dm.addr = VirtualAlloc(addr, size, kNtMemReserve, kNtPageNoaccess)))
        dm.addr = MAP_FAILED;
      dm.hand = MAPS_VIRTUAL;
      if (dm.addr != MAP_FAILED)
        dm.file = __nt_keep_file(file_handle);
      return dm;
    }
  }

  // the section is made from a handle with execute access when the
  // file's lacks it, which a file created by this process does
  int64_t reopened = -1;
  int e = errno;
TryAgain:
  if ((dm.hand = CreateFileMapping(reopened != -1 ? reopened : file_handle,
                                   mapsec, page_flags, maxsize >> 32,
                                   maxsize, 0))) {
    if (reopened != -1) {
      CloseHandle(reopened);
      reopened = -1;
    }
    if ((dm.addr = MapViewOfFileEx(dm.hand, file_flags, off >> 32, off, vsize,
                                   addr)) ||
        (maxsize == 0 && (uint64_t)(fsize - off) < vsize &&
         (dm.addr = MapViewOfFileEx(dm.hand, file_flags, off >> 32, off,
                                    fsize - off, addr)))) {
      uint32_t oldprot;
      if (__ntview2prot(file_flags) == __prot2nt(prot, iscow) ||
          VirtualProtect(dm.addr, vsize, __prot2nt(prot, iscow), &oldprot)) {
        if (vsize < size) {
          dm.file = __nt_keep_file(file_handle);
          __nt_reserve_tail(dm.addr, vsize, size);
        }
        errno = e;
        return dm;
      }
      UnmapViewOfFile(dm.addr);
    }
    CloseHandle(dm.hand);
  } else if ((page_flags == kNtPageExecuteWritecopy ||     //
              page_flags == kNtPageExecuteReadwrite ||     //
              page_flags == kNtPageExecuteRead) &&         //
             GetLastError() == kNtErrorAccessDenied) {
    if (reopened == -1 && file_handle != -1) {
      uint32_t access = kNtGenericRead | kNtGenericExecute;
      if (page_flags == kNtPageExecuteReadwrite)
        access |= kNtGenericWrite;
      if ((reopened = ReOpenFile(file_handle, access,
                                 kNtFileShareRead | kNtFileShareWrite |
                                     kNtFileShareDelete,
                                 0)) != -1) {
        errno = e;
        goto TryAgain;
      }
    }
    if (prot & PROT_EXEC)
      goto Failed;
    // your file needs to have been O_CREAT'd with exec `mode` bits in
    // order to be mapped with executable permission. we always try to
    // get execute permission if the kernel will give it to us because
    // win32 would otherwise forbid mprotect() from elevating later on
    file_flags &= ~kNtFileMapExecute;
    switch (page_flags) {
      case kNtPageExecuteWritecopy:
        page_flags = kNtPageWritecopy;
        break;
      case kNtPageExecuteReadwrite:
        page_flags = kNtPageReadwrite;
        break;
      case kNtPageExecuteRead:
        page_flags = kNtPageReadonly;
        break;
      default:
        __builtin_unreachable();
    }
    errno = e;
    goto TryAgain;
  }

Failed:
  if (reopened != -1)
    CloseHandle(reopened);
  dm.hand = -1;
  dm.addr = (void *)(intptr_t)-1;
  return dm;
}

static struct DirectMap sys_mmap(void *addr, size_t size, int prot, int flags,
                                 int fd, int64_t off) {
  struct DirectMap d = {0};
  if (IsXnuSilicon()) {
    long p = _sysret(__syslib->__mmap(addr, size, prot, flags, fd, off));
    // apple silicon refuses a mapping that's writable and executable at
    // once (EACCES), where linux gives one. the mapping is made again
    // without PROT_EXEC
    if (p == -1 && errno == EACCES && (prot & PROT_WRITE) &&
        (prot & PROT_EXEC)) {
      errno = 0;
      p = _sysret(__syslib->__mmap(addr, size, prot & ~PROT_EXEC, flags, fd,
                                   off));
    }
    d.hand = -1;
    d.addr = (void *)p;
  } else if (IsWindows()) {
    d = sys_mmap_nt(addr, size, prot, flags, fd, off);
  } else if (IsMetal()) {
    d.addr = sys_mmap_metal(addr, size, prot, flags, fd, off);
    d.hand = -1;
  } else {
    d.addr = __sys_mmap(addr, size, prot, flags, fd, off, off);
    d.hand = -1;
  }
  return d;
}

static int __munmap(char *addr, size_t size) {

  // validate arguments
  if (((uintptr_t)addr & (__pagesize - 1)) ||  //
      !size || (uintptr_t)addr + size < size)
    return einval();

  // lock the memory manager
  __maps_lock();
  __maps_check();

  // on windows only whole allocations can be released. anything less
  // is decommitted and stays reserved as holes until the rest goes
  if (IsWindows())
    if (!__maps_envelops(addr, size)) {
      int rc;
      if (__maps_nt_punchable(addr, size, true, true)) {
        __maps_unmark(addr, size);
        rc = __maps_nt_punch(addr, size);
        rc |= __maps_nt_release_holes(addr, size);
      } else {
        rc = enotsup();
      }
      __maps_unlock();
      return rc;
    }

  // make this interval dangerous
  __maps_unmark(addr, size);

  // untrack mappings
  int rc;
  struct Map temp[2];
  struct Map *deleted = 0;
  struct Map *untracked = 0;
  rc = __muntrack(addr, size, &deleted, &untracked, temp);
  __maps_unlock();

  // ask operating system to remove mappings. the unix kernels take the
  // whole interval in one call, which also covers memory our table has
  // never seen, like pages from a raw mmap system call or a host library
  if (IsWindows()) {
    rc |= __maps_destroy_all(untracked);
    rc |= __maps_destroy_all(deleted);
  } else if (sys_munmap(addr, size)) {
    rc = -1;
  }
  __maps_free_all(deleted);

  return rc;
}

// on platforms without sys_mremap() our mremap() polyfill makes the
// assumption that mmap() will auto-assign sparse addresses, so that
// mappings can grow in place. this is essential for realloc() speed
static size_t __maps_sparse(size_t size) {
  MAPS_ASSERT(!__tls_enabled || __maps_held());
  size *= SPARSE_GROWTH;
  if (size < SPARSE_MINIMUM)
    size = SPARSE_MINIMUM;
  if (SPARSE_RANDPAD)
    size += __maps_rand() % SPARSE_RANDPAD;
  size &= -__gransize;
  return size;
}

static void *__maps_pickaddr(size_t size, bool query, char *limit) {
  MAPS_ASSERT(!__tls_enabled || __maps_held());
  char *addr = 0;
  struct Map *map, *prev;
  size = GRUP(size);
  if (!(map = __maps_last()))
    notpossible;
  // linux on arm64 puts the stack and the kernel's own picks in the
  // 48th bit, which is where pointers kept in 47 bits get cut off
  char *ceiling = IsLinux() && IsAarch64() ? (char *)(1ull << 47) : 0;
  // MAP_32BIT wants the low 2 GB, which the kernel does on linux
  if (limit && (!ceiling || limit < ceiling))
    ceiling = limit;
  // choose address beneath higher mapping
  for (; map; map = prev) {
    char *min = (char *)(intptr_t)__gransize;
    char *top = map->addr;
    if (ceiling && top > ceiling)
      top = ceiling;
    if ((prev = __maps_prev(map)))
      min = prev->addr + GRUP(prev->size);
    while (top > min && top - min >= size) {
      addr = top - size;
      if (query && IsWindows()) {
        for (char *p = addr; p < top;) {
          struct NtMemoryBasicInformation mbi;
          if (VirtualQuery(p, &mbi, sizeof(mbi)) != sizeof(mbi)) {
            // past what the host lets us map, keep looking lower down
            top = (char *)((uintptr_t)p & -__gransize);
            addr = 0;
            break;
          }
          if (mbi.State != kNtMemFree) {
            // skip the whole allocation, an image comes in many regions
            char *base = mbi.AllocationBase ? (char *)mbi.AllocationBase
                                            : (char *)mbi.BaseAddress;
            top = (char *)((uintptr_t)base & -__gransize);
            addr = 0;
            break;
          }
          char *end = (char *)mbi.BaseAddress + mbi.RegionSize;
          if (end <= p)
            return 0;
          p = end;
        }
      }
      if (addr)
        break;
    }
    if (addr)
      break;
  }
  // append if existing maps are too dense
  if (!addr) {
    map = __maps_last();
    addr = map->addr + GRUP(map->size);
    intptr_t end = (intptr_t)addr;
    if (ckd_add(&end, end, size))
      return 0;
    if (ceiling && (char *)end > ceiling)
      return 0;
  }
  return addr;
}

static void *__mmap_impl(char *addr, size_t size, int prot, int flags, int fd,
                         int64_t off) {
  size_t lead = 0;
  uint64_t fileshmid = 0;

  // /dev/zero on windows and xnu maps as anonymous memory, the way
  // linux does it; xnu refuses to map the device itself
  if ((IsWindows() || IsXnu()) && !(flags & MAP_ANONYMOUS) && fd >= 0 &&
      fd < __get_pib()->fds.n && __get_pib()->fds.p[fd].devzero &&
      (IsXnu() || __isfdkind(fd, kFdDevRandom)))
    flags |= MAP_ANONYMOUS;

  // a mapping is shared or private, never both or neither; linux
  // checks this itself
  if (!IsLinux()) {
    int type = flags & MAP_TYPE;
    if (type != MAP_SHARED && type != MAP_PRIVATE &&
        (type != (MAP_SHARED | MAP_PRIVATE) || (flags & MAP_ANONYMOUS)))
      return (void *)einval();
  }

  // validate file map args
  if (flags & MAP_ANONYMOUS) {
    // some operating systems will complain unless we do this
    fd = -1;
    off = 0;
  } else {
    // validate arguments for file mapping
    int64_t offend;
    if (off < 0 || ckd_add(&offend, off, (int64_t)size))
      return (void *)eoverflow();
    if (IsWindows()) {
      if (!__isfdopen(fd))
        return (void *)ebadf();
      if (!__isfdkind(fd, kFdFile))
        return (void *)enodev();
      if (__get_pib()->fds.p[fd].flags & _O_PATH)
        return (void *)ebadf();
      if ((__get_pib()->fds.p[fd].flags & O_ACCMODE) == O_WRONLY)
        return (void *)eacces();
      // pipes and directories have nothing to map
      int64_t fh = __get_pib()->fds.p[fd].handle;
      struct NtByHandleFileInformation fi;
      if (GetFileType(fh) != kNtFileTypeDisk ||
          !GetFileInformationByHandle(fh, &fi) ||
          (fi.dwFileAttributes & kNtFileAttributeDirectory))
        return (void *)enodev();
      if ((flags & MAP_TYPE) == MAP_SHARED) {
        uint64_t x = ((fi.nFileIndexHigh + 0ull) << 32 | fi.nFileIndexLow) ^
                     ((uint64_t)fi.dwVolumeSerialNumber * 0x9e3779b97f4a7c15ull);
        x ^= x >> 30;
        x *= 0xbf58476d1ce4e5b9ull;
        x ^= x >> 27;
        x *= 0x94d049bb133111ebull;
        x ^= x >> 31;
        fileshmid = x | (1ull << 63) | 1;
      }
      // a view wants an offset on the allocation granularity. a page
      // offset inside the file is mapped from the granule below it and
      // the pages before the offset are punched out, see the end of
      // this function. an offset past the end of the file needs no
      // view: nothing of the file goes in it, see sys_mmap_nt()
      if (off & (__gransize - 1)) {
        int64_t fsize = (fi.nFileSizeHigh + 0ull) << 32 | fi.nFileSizeLow;
        if (off & (__pagesize - 1))
          return (void *)einval();
        if (off < fsize) {
          if (flags & (MAP_FIXED | MAP_FIXED_NOREPLACE))
            return (void *)einval();
          lead = off & (__gransize - 1);
          off -= lead;
          size += lead;
          addr = 0;
        }
      }
    } else if (off & (__gransize - 1)) {
      return (void *)einval();
    } else if (IsXnu()) {
      // a descriptor opened for writing only can't be mapped (EACCES
      // first, as linux checks), and a pipe, a socket or a directory
      // has nothing to map: linux says ENODEV, xnu EINVAL
      struct stat st;
      int fl = _weaken(fcntl) ? _weaken(fcntl)(fd, F_GETFL) : -1;
      if (fl != -1 && (fl & _O_PATH))
        return (void *)ebadf();
      if (fl != -1 && (fl & O_ACCMODE) == O_WRONLY)
        return (void *)eacces();
      if (_weaken(fstat) && !_weaken(fstat)(fd, &st) &&
          (S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode) || S_ISDIR(st.st_mode)))
        return (void *)enodev();
      if (_weaken(__memfd_mmap) && _weaken(__memfd_mmap)(fd, prot, flags))
        return (void *)-1;
    }
  }

  // windows: fixed anonymous private memory that lands inside existing
  // VirtualAlloc() allocations is recommitted in place, see above. a
  // page address in free space gets the granules around it reserved
  if (IsWindows() && (flags & (MAP_FIXED | MAP_FIXED_NOREPLACE)) &&
      (flags & MAP_ANONYMOUS) && (flags & MAP_TYPE) != MAP_SHARED) {
    __maps_lock();
    if (!__maps_envelops(addr, size) &&
        __maps_nt_punchable(addr, size, false, false) &&
        (!(flags & MAP_FIXED_NOREPLACE) || __maps_nt_allholes(addr, size))) {
      void *res = __mmap_nt_inplace(addr, size, prot, flags);
      __maps_unlock();
      return res;
    }
    if ((uintptr_t)addr & (__gransize - 1)) {
      void *res = __mmap_nt_span(addr, size, prot, flags);
      __maps_unlock();
      return res;
    }
    __maps_unlock();
  }

  // allocate Map object
  struct Map *map;
  if (!(map = __maps_alloc()))
    return MAP_FAILED;

  // polyfill nuances of fixed mappings
  char *limit = (flags & MAP_32BIT) ? (char *)(1ull << 31) : 0;
  int sysflags = __mmap2host(flags & ~MAP_FIXED_NOREPLACE);
  bool hintmode = false;
  bool noreplace = false;
  bool fixedmode = false;
  if (flags & MAP_FIXED_NOREPLACE) {
    // with MAP_FIXED alongside, linux still refuses to replace
    sysflags = __mmap2host(flags & ~(MAP_FIXED_NOREPLACE | MAP_FIXED));
    if (IsLinux()) {
      sysflags |= MAP_FIXED_NOREPLACE_linux | (flags & MAP_FIXED);
    } else if (IsFreebsd()) {
      sysflags |= MAP_FIXED | MAP_EXCL_freebsd;
    }
    noreplace = true;
  } else if (flags & MAP_FIXED) {
    fixedmode = true;
  } else if (addr && IsFreebsd()) {
    // POSIX says addr is a hint when MAP_FIXED isn't used, but behavior
    // is implementation defined. In practice, every kernel will give us
    // addr if it's available. The only exception is FreeBSD, which goes
    // its own way. Cosmo believes mmap() should give you want you want.
    sysflags |= MAP_FIXED | MAP_EXCL_freebsd;
    hintmode = true;
  }

  // loop for memory
  int olderr = errno;
  int retries = 0;
  bool hostquery = false;
  struct DirectMap res;
  for (;;) {

    // transactionally find the mark on windows
    if (IsWindows()) {
      __maps_lock();
      if (!fixedmode) {
        // give user desired address if possible
        if (addr && __maps_overlaps(addr, size)) {
          if (noreplace) {
            __maps_unlock();
            __maps_free(map);
            return (void *)eexist();
          }
          addr = 0;
        }
        // choose suitable address then claim it in our rbtree
        if (!addr)
          addr = __maps_pickaddr(__maps_sparse(size), hostquery, limit);
        if (!addr && !(addr = __maps_pickaddr(size, hostquery, limit))) {
          __maps_unlock();
          __maps_free(map);
          return (void *)enomem();
        }
      } else {
        // remove existing mappings and their tracking objects
        if (!__maps_envelops(addr, size)) {
          __maps_unlock();
          __maps_free(map);
          return (void *)enotsup();
        }
        struct Map *deleted = 0;
        if (__muntrack(addr, size, &deleted, 0, 0)) {
          __maps_insert_all(deleted);
          __maps_unlock();
          __maps_free(map);
          return MAP_FAILED;
        }
        int rc = __maps_destroy_all(deleted);
        __maps_free_all(deleted);
        if (rc) {
          __maps_unlock();
          __maps_free(map);
          return (void *)eperm();
        }
      }
      // claims intended interval while still holding the lock
      map->addr = addr;
      map->size = size;
      MAPS_ASSERT(map->size);
      map->prot = 0;
      map->flags = 0;
      map->hand = MAPS_RESERVATION;
      map->file = 0;
      __maps_insert(map);
      __maps_unlock();
    } else if (MMAP_IS_SPARSE && !fixedmode && !addr) {
      __maps_lock();
      addr = __maps_pickaddr(__maps_sparse(size), false, limit);
      __maps_unlock();
    }

    // ask operating system for our memory
    // notice how we're not holding the lock
  TryAgain:
    res = sys_mmap(addr, size, prot, sysflags, fd, off);
    if (res.addr != MAP_FAILED)
      break;

    // handle failure
    if (IsWindows()) {
      // untrack reservation
      __maps_lock();
      tree_remove(&__maps.maps, &map->tree);
      __maps.pages -= (map->size + __pagesize - 1) / __pagesize;
      __maps.count -= 1;
      __maps_unlock();
      if (errno == EFAULT) {  // kNtErrorInvalidAddress
        // we've encountered mystery memory
        if (fixedmode) {
          // TODO(jart): Use VirtualQuery() to destroy mystery memory.
          errno = ENOMEM;
        } else if (noreplace) {
          // we can't try again with a different address in this case
          errno = EEXIST;
        } else if (++retries < 64) {
          hostquery = true;
          errno = olderr;
          addr = 0;
          continue;
        } else {
          errno = ENOMEM;
        }
      }
    }
    if (IsFreebsd() && (errno == EINVAL || errno == ENOMEM)) {
      // FreeBSD documents many reasons EINVAL can happen, e.g. size
      // being zero. We've already checked every single one of those
      // except for MAP_EXCL, which is the only possible reason now.
      // However, in practice, FreeBSD 14.1 seems to raise ENOMEM if
      // this fails instead. Wow MAP_EXCL is such total a trainwreck
      if (noreplace) {
        errno = EEXIST;
      } else if (hintmode) {
        errno = olderr;
        hintmode = false;
        sysflags &= ~(MAP_FIXED | MAP_EXCL_freebsd);
        goto TryAgain;
      }
    }
    __maps_free(map);
    return MAP_FAILED;
  }

  // polyfill map fixed noreplace
  if (noreplace && res.addr != addr) {
    MAPS_ASSERT(!IsWindows());
    sys_munmap(res.addr, size);
    __maps_free(map);
    return (void *)eexist();
  }

  // setup map object. on windows the reservation is in the tree
  // already, so the fields are set with the maps lock held
  if (IsWindows())
    __maps_lock();
  map->addr = res.addr;
  map->size = size;
  MAPS_ASSERT(map->size);
  map->off = off;
  map->prot = prot;
  map->flags = flags;
  map->hand = res.hand;
  map->file = res.file;
  if (IsWindows()) {
    if ((flags & MAP_ANONYMOUS) && (flags & MAP_TYPE) != MAP_SHARED &&
        (prot == PROT_NONE || (flags & MAP_NORESERVE)) && !fixedmode)
      map->flags |= MAP_NOCOMMIT;
    // a shared mapping is the same memory in whoever inherits it, and
    // this is the name a futex in it goes by across processes
    if ((flags & MAP_TYPE) == MAP_SHARED)
      map->shmid =
          fileshmid ? fileshmid : ((__maps_rand() & ~(1ull << 63)) | 1);
    map->iscow = (flags & MAP_TYPE) != MAP_SHARED && fd != -1;
    map->readonlyfile = (flags & MAP_TYPE) == MAP_SHARED && fd != -1 &&
                        (__get_pib()->fds.p[fd].flags & O_ACCMODE) == O_RDONLY;
  }

  // track map object
  if (!IsWindows()) {
    struct Map *deleted = 0;
    __maps_lock();
    if (fixedmode)
      if (__muntrack(res.addr, size, &deleted, 0, 0))
        STRACE("memtrack compromised by hole punch oom");
    __maps_insert(map);
    __maps_unlock();
    __maps_free_all(deleted);
  } else {
    __maps_unlock();
  }

  // the pages before a page offset aren't the caller's
  if (lead) {
    __maps_lock();
    __maps_nt_punch(res.addr, lead);
    __maps_unlock();
    return res.addr + lead;
  }

  return res.addr;
}

static void *__mmap(char *addr, size_t size, int prot, int flags, int fd,
                    int64_t off) {
  char *res;

  // validate arguments. on windows a fixed mapping may be page aligned
  // when it lands inside an allocation, since it's then done in place
  if ((uintptr_t)addr & (__gransize - 1))
    if (!IsWindows() || !(flags & (MAP_FIXED | MAP_FIXED_NOREPLACE)) ||
        ((uintptr_t)addr & (__pagesize - 1))) {
      // linux refuses a fixed mapping that isn't page aligned
      if (flags & (MAP_FIXED | MAP_FIXED_NOREPLACE))
        return (void *)einval();
      addr = NULL;
    }
  if (!addr && (flags & (MAP_FIXED | MAP_FIXED_NOREPLACE)))
    return (void *)eperm();
  if ((intptr_t)addr < 0)
    return (void *)enomem();
  if (!size || (uintptr_t)addr + size < size)
    return (void *)einval();
  if (size > MAX_SIZE)
    return (void *)enomem();
  if (__maps.count * __pagesize + size >
      ~__get_pib()->rlimit[RLIMIT_AS].rlim_cur)
    return (void *)enomem();
  // on xnu the limit is set against the task's virtual size, which is
  // what /proc/self/status shows, not the pages mapped here
  if (IsXnu() && ~__get_pib()->rlimit[RLIMIT_AS].rlim_cur != ~0ull &&
      _weaken(__xnu_vsize) &&
      _weaken(__xnu_vsize)() + size > ~__get_pib()->rlimit[RLIMIT_AS].rlim_cur)
    return (void *)enomem();

  // create memory mappping
  if (__isfdkind(fd, kFdProc)) {
    res = (void *)enodev();
  } else if (!__isfdkind(fd, kFdZip)) {
    res = __mmap_impl(addr, size, prot, flags, fd, off);
  } else {
    res = _weaken(__zipos_mmap)(
        addr, size, prot, flags,
        (struct ZiposHandle *)(uintptr_t)__get_pib()->fds.p[fd].handle, off);
  }

  // MAP_LOCKED and mlockall(MCL_FUTURE) on xnu, see calls/mlock.c
  if (res != MAP_FAILED && (IsXnu() || IsWindows()) &&
      _weaken(__mlock_mapped_xnu)) {
    int e = _weaken(__mlock_mapped_xnu)(res, size, flags);
    if (e) {
      __munmap((char *)res, size);
      errno = e;
      return MAP_FAILED;
    }
  }

  // the file behind a file mapping on xnu, see calls/mapfile-xnu.c
  if (res != MAP_FAILED && IsXnu() && !(flags & MAP_ANONYMOUS) && fd >= 0 &&
      !__isfdkind(fd, kFdZip) && _weaken(__mapfile_note_xnu))
    _weaken(__mapfile_note_xnu)(res, size, fd, off);

  // MAP_POPULATE on xnu, which has nothing for it: the pages are wired
  // and unwired, which leaves them resident
  if (res != MAP_FAILED && IsXnu() && (flags & MAP_POPULATE) &&
      (prot & (PROT_READ | PROT_WRITE)) && _weaken(__populate_xnu))
    _weaken(__populate_xnu)(res, size);

  // on windows the pages of fresh anonymous memory are touched once,
  // written when it's writable, as reading one gets it no page of its own
  if (res != MAP_FAILED && IsWindows() && (flags & MAP_POPULATE) &&
      (flags & MAP_ANONYMOUS) && (prot & (PROT_READ | PROT_WRITE))) {
    for (size_t i = 0; i < size; i += 4096) {
      if (prot & PROT_WRITE)
        *(volatile char *)((char *)res + i) = 0;
      else
        (void)*(volatile char *)((char *)res + i);
    }
  }

  return res;
}

// `whole` wants the old range to end where a mapping does, as growing
// in place needs; a move takes a range that ends inside one, which
// munmap() then splits
static long __mremap_polyfill_check(char *addr, size_t old_size, bool whole) {

  // we support anon maps
  struct Map *base, *map, *next;
  if (!(base = map = __maps_floor(addr)))
    return efault();
  if (!(map->addr <= addr && addr < map->addr + map->size))
    return efault();
  if (!(map->flags & MAP_ANONYMOUS) || (map->flags & MAP_TYPE) == MAP_SHARED)
    return einval();
  if (!__maps_isalloc(base))
    return efault();

  // make sure old range fully covers existing mappings
  int prot;
  int flags;
  char *end = addr + old_size;
  for (;; map = next) {
    prot = map->prot;
    flags = map->flags & MAP_TYPE;
    if (map->addr + PGUP(map->size) == end)
      break;
    if (map->addr + PGUP(map->size) > end) {
      if (whole)
        return enomem();
      break;
    }
    if (!(next = __maps_next(map)))
      return efault();
    if (map->addr + PGUP(map->size) != next->addr)
      return efault();
  }

  return (unsigned long)flags << 32 | prot;
}

// grows an anonymous mapping: in place when the range after it is free
// and granule sized, else by moving to a new one, which linux's
// MREMAP_MAYMOVE allows
int __mprotect(char *, size_t, int);

static void *__mremap_polyfill_impl(char *addr, size_t old_size,
                                    size_t new_size, int mflags) {

  __maps_lock();
  long rc = __mremap_polyfill_check(addr, old_size, true);
  __maps_unlock();
  if (rc == -1 && !(mflags & MREMAP_MAYMOVE))
    return MAP_FAILED;
  int flags = rc >> 32;
  int prot = rc;

  // request system memory and create entry
  if (rc != -1 && !((old_size | new_size) & (__gransize - 1)) &&
      __mmap_impl(addr + old_size, new_size - old_size, prot,
                  flags | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1,
                  0) != MAP_FAILED)
    return addr;

  if (!(mflags & MREMAP_MAYMOVE))
    return (void *)enomem();
  if (rc == -1) {
    __maps_lock();
    rc = __mremap_polyfill_check(addr, old_size, false);
    __maps_unlock();
    if (rc == -1)
      return MAP_FAILED;
    flags = rc >> 32;
    prot = rc;
  }
  // the copy needs the new pages writable, whatever the old ones were
  char *res = __mmap_impl(0, new_size, PROT_READ | PROT_WRITE,
                          flags | MAP_ANONYMOUS, -1, 0);
  if (res == MAP_FAILED)
    return MAP_FAILED;
  if (prot & PROT_READ) {
    memcpy(res, addr, old_size);
  } else {
    // unreadable pages carry nothing worth keeping
  }
  if (prot != (PROT_READ | PROT_WRITE))
    __mprotect(res, new_size, prot);
  __munmap(addr, old_size);
  return res;
}

static void *__mremap_polyfill(char *addr, size_t old_size, size_t new_size,
                               int flags) {

  // round up new size
  new_size = PGUP(new_size);

  if (flags & ~MREMAP_MAYMOVE)
    return (void *)einval();
  if (new_size < old_size) {
    // a tail windows can't carve out of its granule stays mapped
    int e = errno;
    if (__munmap(addr + new_size, old_size - new_size))
      errno = e;
    return addr;
  }

  return __mremap_polyfill_impl(addr, old_size, new_size, flags);
}

// windows: an anonymous mapping, private or shared, shrinks where it
// is, grows where it is when what follows it is holes of its own
// allocation (what munmap() leaves), and otherwise moves by copying to
// a new mapping, at new_addr with MREMAP_FIXED. a shared one that moves
// stops sharing with the processes forked off it

// the type and protection of the mapping at addr, as the polyfill's
// check gives them, if [addr,addr+size) is anonymous memory without
// holes. called with the lock held
textwindows static long __mremap_nt_check(char *addr, size_t size) {
  struct Map *map = __maps_floor(addr);
  if (!map || addr >= map->addr + PGUP(map->size))
    return efault();
  long res = (long)(map->flags & MAP_TYPE) << 32 | map->prot;
  for (char *p = addr; p < addr + size; map = __maps_next(map)) {
    if (!map || map->addr > p || (map->flags & MAP_HOLE))
      return efault();
    if (!(map->flags & MAP_ANONYMOUS))
      return einval();
    p = map->addr + PGUP(map->size);
  }
  return res;
}

// whether [addr,addr+size) is one mapping as linux counts them: the
// same protection and flags throughout. called with the lock held
textwindows static bool __mremap_nt_onevma(char *addr, size_t size) {
  struct Map *first = __maps_floor(addr), *map = first;
  for (char *p = addr; p < addr + size; map = __maps_next(map)) {
    if (!map || map->addr > p || map->prot != first->prot ||
        ((map->flags ^ first->flags) & (MAP_TYPE | MAP_ANONYMOUS | MAP_HOLE)))
      return false;
    p = map->addr + PGUP(map->size);
  }
  return true;
}

// grows [addr,addr+old_size) to new_size in place, if what follows is
// holes of its allocation. called with the lock held
textwindows static bool __mremap_nt_regrow(char *addr, size_t old_size,
                                           size_t new_size, int prot) {
  struct Map *last = __maps_floor(addr + old_size - 1);
  struct Map *map = last;
  char *p = addr + old_size, *end = addr + new_size;
  while (p < end) {
    map = __maps_next(map);
    if (!map || map->addr != p || __maps_isalloc(map) ||
        !(map->flags & MAP_HOLE))
      return false;
    p = map->addr + PGUP(map->size);
  }
  if (p > end && !__maps_split(map, end))
    return false;
  int flags = last->flags & ~(MAP_HOLE | MAP_NOCOMMIT);
  if (__maps_head(last)->hand == MAPS_VIRTUAL)
    return __mmap_nt_inplace(addr + old_size, new_size - old_size, prot,
                             flags) != MAP_FAILED;
  // a view's holes kept their pages, which come back as they were, as
  // a shared memory object's would on linux
  for (map = __maps_next(last); map && map->addr < end;
       map = __maps_next(map)) {
    uint32_t old;
    if (!VirtualProtect(map->addr, PGUP(map->size),
                        __prot2nt(prot, last->iscow), &old))
      return false;
    map->flags = flags;
    map->prot = prot;
    map->iscow = last->iscow;
    if (prot & (PROT_READ | PROT_WRITE))
      __maps_mark(map->addr, PGUP(map->size));
  }
  return true;
}

// copies what [from,from+n) holds to `to`, leaving out pages that were
// never committed, which hold zeroes
textwindows static void __mremap_nt_copy(char *to, char *from, size_t n) {
  for (char *p = from; p < from + n;) {
    __maps_lock();
    struct Map *map = __maps_floor(p);
    if (!map || p >= map->addr + PGUP(map->size)) {
      __maps_unlock();
      break;
    }
    char *end = MIN(from + n, map->addr + PGUP(map->size));
    bool skip = map->flags & MAP_NOCOMMIT;
    int prot = map->prot;
    bool iscow = map->iscow;
    __maps_unlock();
    if (!skip) {
      uint32_t old;
      if (!(prot & PROT_READ))
        VirtualProtect(p, end - p, kNtPageReadonly, &old);
      memcpy(to + (p - from), p, end - p);
      if (!(prot & PROT_READ))
        VirtualProtect(p, end - p, __prot2nt(prot, iscow), &old);
    }
    p = end;
  }
}

// mremap() with an old_size of 0: a second mapping of the shared memory
// at addr, which is a view of its section put where a fresh mapping of
// the size was made. a private mapping is EINVAL, as since linux 4.14
textwindows static void *__mremap_nt_dup(char *addr, size_t new_size,
                                         int flags, char *new_addr) {
  new_size = PGUP(new_size);
  __maps_lock();
  struct Map *map = __maps_floor(addr);
  if (!map || addr >= map->addr + PGUP(map->size) ||
      (map->flags & MAP_HOLE)) {
    __maps_unlock();
    return (void *)efault();
  }
  int type = map->flags & MAP_TYPE;
  struct Map *head = __maps_head(map);
  int64_t sec = head->hand, dup;
  uint64_t off = head->off + (addr - head->addr);
  int prot = map->prot;
  uint64_t shmid = map->shmid;
  bool shared = type == MAP_SHARED || type == MAP_SHARED_VALIDATE;
  bool ok = shared && sec > 0 && sec != MAPS_VIRTUAL &&
            !(off & (__gransize - 1)) &&
            DuplicateHandle(GetCurrentProcess(), sec, GetCurrentProcess(),
                            &dup, 0, true, kNtDuplicateSameAccess);
  __maps_unlock();
  if (!ok)
    return (void *)einval();
  if (!(flags & MREMAP_MAYMOVE)) {
    CloseHandle(dup);
    return (void *)enomem();
  }
  bool fixed = flags & MREMAP_FIXED;
  char *res = __mmap_impl(fixed ? new_addr : 0, new_size, prot,
                          MAP_SHARED | MAP_ANONYMOUS | (fixed ? MAP_FIXED : 0),
                          -1, 0);
  if (res == MAP_FAILED) {
    CloseHandle(dup);
    return MAP_FAILED;
  }
  uint32_t access = __prot2ntview(prot, false, true);
  if (prot & PROT_EXEC)
    access |= kNtFileMapExecute;
  __maps_lock();
  struct Map *m = __maps_floor(res);
  ok = m && m->addr == res && m->hand > 0 && m->hand != MAPS_VIRTUAL;
  if (ok) {
    UnmapViewOfFile(res);
    if (MapViewOfFileEx(dup, access, off >> 32, off, new_size, res)) {
      uint32_t op;
      if (__ntview2prot(access) != __prot2nt(prot, false))
        VirtualProtect(res, new_size, __prot2nt(prot, false), &op);
      CloseHandle(m->hand);
      m->hand = dup;
      m->off = off;
      m->shmid = shmid;
    } else {
      MapViewOfFileEx(m->hand, access, 0, 0, new_size, res);
      ok = false;
    }
  }
  __maps_unlock();
  if (!ok) {
    CloseHandle(dup);
    __munmap(res, new_size);
    return (void *)einval();
  }
  return res;
}

textwindows static void *__mremap_nt(char *addr, size_t old_size,
                                     size_t new_size, int flags,
                                     char *new_addr) {
  new_size = PGUP(new_size);
  __maps_lock();
  long rc = __mremap_nt_check(addr, old_size);
  // what grows or moves must be one mapping
  bool one = __mremap_nt_onevma(
      addr, (flags & MREMAP_FIXED) ? MIN(old_size, new_size) : old_size);
  __maps_unlock();
  if (rc == -1)
    return MAP_FAILED;
  if (!one && (new_size > old_size || (flags & MREMAP_FIXED)))
    return (void *)efault();
  int type = rc >> 32;
  int prot = rc;
  if (!(flags & MREMAP_FIXED)) {
    if (new_size <= old_size) {
      int e = errno;
      if (new_size < old_size && __munmap(addr + new_size, old_size - new_size))
        errno = e;
      return addr;
    }
    __maps_lock();
    bool ok = __mremap_nt_regrow(addr, old_size, new_size, prot);
    __maps_unlock();
    if (ok)
      return addr;
    if (!(flags & MREMAP_MAYMOVE))
      return (void *)enomem();
  } else if (__munmap(new_addr, new_size)) {
    return MAP_FAILED;
  }
  char *res = __mmap_impl((flags & MREMAP_FIXED) ? new_addr : 0, new_size,
                          PROT_READ | PROT_WRITE,
                          type | MAP_ANONYMOUS |
                              ((flags & MREMAP_FIXED) ? MAP_FIXED : 0),
                          -1, 0);
  if (res == MAP_FAILED)
    return MAP_FAILED;
  __mremap_nt_copy(res, addr, MIN(old_size, new_size));
  if (prot != (PROT_READ | PROT_WRITE))
    __mprotect(res, new_size, prot);
  __munmap(addr, old_size);
  return res;
}

// xnu moves pages between addresses with mach_vm_remap(), which takes
// a shared mapping's object, a file's pages and the private copies of
// them along. a range that grows gets the pages after it the way mmap()
// would give them: zeroes, or the file's next pages from its path
static struct {
  int (*remap)(uint32_t, uint64_t *, uint64_t, uint64_t, int, uint32_t,
               uint64_t, int, int *, int *, unsigned);
  uint32_t *task;
} g_vmremap;

static bool __vmremap_load(void) {
  void *h;
  if (g_vmremap.task)
    return true;
  if (!__syslib || !(h = __syslib->__dlopen("/usr/lib/libSystem.B.dylib", 2)))
    return false;
  if (!(g_vmremap.remap = __syslib->__dlsym(h, "mach_vm_remap")))
    return false;
  g_vmremap.task = __syslib->__dlsym(h, "mach_task_self_");
  return !!g_vmremap.task;
}

// puts the pages of [from,from+n) at to as well, over what's there
static bool __vmremap(char *to, char *from, size_t n, bool shared) {
  uint64_t a = (uintptr_t)to;
  int cur, max;
  return !g_vmremap.remap(*g_vmremap.task, &a, n, 0, 0x4000 /* OVERWRITE */,
                          *g_vmremap.task, (uintptr_t)from, 0, &cur, &max,
                          shared ? 0 /* VM_INHERIT_SHARE */
                                 : 1 /* VM_INHERIT_COPY */);
}

// the file under a mapping, opened again by its path
static int __mremap_reopen(char *addr, bool rw) {
  unsigned char b[1272];  // proc_regionwithpathinfo
  uint64_t start;
  if (sys_proc_info(2 /* PIDINFO */, __get_pib()->pid, 8 /* REGIONPATHINFO */,
                    (uintptr_t)addr, b, sizeof(b)) <= 0)
    return -1;
  memcpy(&start, b + 80, 8);
  b[sizeof(b) - 1] = 0;
  if (start > (uintptr_t)addr || !b[248])
    return enomem();
  return __sys_openat(-2 /* AT_FDCWD */, (char *)b + 248,
                      (rw ? 2 : 0) | 0x01000000 /* O_CLOEXEC */, 0);
}

static void *__mremap_xnu(char *old, size_t old_size, size_t new_size,
                          int flags, char *new_addr) {

  // the mapping old is in, and how far it goes on unchanged
  __maps_lock();
  struct Map *m = __maps_floor(old);
  if (!m || old >= m->addr + PGUP(m->size)) {
    __maps_unlock();
    return (void *)efault();
  }
  int prot = m->prot;
  int mflags = m->flags & (MAP_TYPE | MAP_ANONYMOUS);
  bool file = !(mflags & MAP_ANONYMOUS);
  bool shared = (mflags & MAP_TYPE) != MAP_PRIVATE;
  int64_t off = file ? m->off + (old - m->addr) : 0;
  char *end = m->addr + PGUP(m->size);
  for (struct Map *n = m, *x;
       (x = __maps_next(n)) && x->addr == end && x->prot == prot &&
       (x->flags & (MAP_TYPE | MAP_ANONYMOUS)) == mflags &&
       (!file || x->off == n->off + (x->addr - n->addr));
       n = x)
    end = x->addr + PGUP(x->size);
  __maps_unlock();

  // linux maps a shared mapping a second time for a zero old size
  if (!old_size) {
    if (!shared)
      return (void *)einval();
    if (!(flags & MREMAP_MAYMOVE))
      return (void *)enomem();
  } else if ((new_size > old_size || (flags & MREMAP_FIXED)) &&
             old + MIN(old_size, new_size) > end) {
    return (void *)efault();
  }

  // shrinking in place
  if (old_size && new_size <= old_size && !(flags & MREMAP_FIXED)) {
    if (__munmap(old + new_size, old_size - new_size))
      return MAP_FAILED;
    return old;
  }

  // growing in place, when nothing is after it
  int fd = -1;
  if (file && new_size > old_size &&
      (fd = __mremap_reopen(old, shared && (prot & PROT_WRITE))) == -1)
    return MAP_FAILED;
  if (old_size && !(flags & MREMAP_FIXED)) {
    int e = errno;
    char *r = __mmap_impl(old + old_size, new_size - old_size, prot,
                          mflags | MAP_FIXED_NOREPLACE, fd, off + old_size);
    if (r != MAP_FAILED || !(flags & MREMAP_MAYMOVE)) {
      if (fd != -1)
        sys_close(fd);
      return r != MAP_FAILED ? old : (void *)enomem();
    }
    errno = e;
  }

  // moving: the new range is mapped as mmap() would, then the old pages
  // are put over its start
  size_t n = old_size ? MIN(old_size, new_size) : MIN(new_size, end - old);
  char *res;
  if (fd != -1) {
    res = __mmap_impl(new_addr, new_size, prot,
                      mflags | (flags & MREMAP_FIXED ? MAP_FIXED : 0), fd, off);
    sys_close(fd);
  } else {
    res = __mmap_impl(new_addr, new_size, PROT_NONE,
                      mflags | MAP_ANONYMOUS |
                          (flags & MREMAP_FIXED ? MAP_FIXED : 0),
                      -1, 0);
  }
  if (res == MAP_FAILED)
    return MAP_FAILED;
  if (!__vmremap(res, old, n, shared)) {
    __munmap(res, new_size);
    return (void *)enomem();
  }
  if (!file && prot != PROT_NONE)
    __mprotect(res + n, new_size - n, prot);
  __maps_lock();
  struct Map *r = __maps_floor(res);
  if (r && r->addr == res)
    r->prot = prot;
  __maps_unlock();
  if (old_size)
    __munmap(old, old_size);
  return res;
}

static void *__mremap_impl(char *old_addr, size_t old_size, size_t new_size,
                           int flags, char *new_addr) {

  // allocate object for tracking new mapping
  struct Map *map;
  if (!(map = __maps_alloc()))
    return (void *)enomem();

  // check old interval is fully contained within one mapping
  __maps_lock();
  struct Map *old_map;
  if (!(old_map = __maps_floor(old_addr)) ||
      old_addr + PGUP(old_size) > old_map->addr + PGUP(old_map->size) ||
      old_addr < old_map->addr) {
    __maps_unlock();
    if (IsLinux()) {
      // memory mapped behind our back, by a raw system call or a host
      // library, which the kernel knows how to move; the result is
      // tracked as a plain private mapping
      char *res =
          sys_mremap(old_addr, old_size, new_size, flags, (uintptr_t)new_addr);
      if (res == MAP_FAILED) {
        __maps_free(map);
        return MAP_FAILED;
      }
      map->addr = res;
      map->size = new_size;
      map->off = 0;
      map->prot = PROT_READ | PROT_WRITE;
      map->flags = MAP_PRIVATE | MAP_ANONYMOUS;
      map->hand = -1;
      map->file = 0;
      __maps_lock();
      struct Map *deleted = 0;
      __muntrack(res, new_size, &deleted, 0, 0);
      __maps_free_all(deleted);
      __maps_insert(map);
      __maps_unlock();
      return res;
    }
    __maps_free(map);
    return (void *)efault();
  }

  // save old properties
  int old_off = old_map->off;
  int old_prot = old_map->prot;
  int old_flags = old_map->flags;
  __maps_unlock();

  // netbsd mremap fixed returns enoent rather than unmapping old pages
  if (IsNetbsd() && (flags & MREMAP_FIXED))
    if (__munmap(new_addr, new_size)) {
      __maps_free(map);
      return MAP_FAILED;
    }

  // the time has come
  char *res;
  if (IsNetbsd()) {
    int sysfl = (flags & MREMAP_FIXED) ? MAP_FIXED : 0;
    res = sys_mremap(old_addr, old_size, (uintptr_t)new_addr, new_size, sysfl);
  } else {
    res = sys_mremap(old_addr, old_size, new_size, flags, (uintptr_t)new_addr);
  }

  if (res == MAP_FAILED) {
    __maps_free(map);
    return MAP_FAILED;
  }

  if (!(flags & MREMAP_MAYMOVE))
    MAPS_ASSERT(res == old_addr);

  __maps_lock();

  // untrack old mapping
  if (!(flags & MREMAP_DONTUNMAP)) {
    struct Map *deleted = 0;
    __muntrack(old_addr, old_size, &deleted, 0, 0);
    __maps_free_all(deleted);
  }

  // track map object
  map->addr = res;
  map->size = new_size;
  MAPS_ASSERT(map->size);
  map->off = old_off;
  map->prot = old_prot;
  map->flags = old_flags;
  map->hand = -1;
  map->file = 0;
  __maps_insert(map);

  __maps_unlock();

  return res;
}

static void *__mremap(char *old_addr, size_t old_size, size_t new_size,
                      int flags, char *new_addr) {

  // sizes must not be zero; linux takes a zero old size for a shared
  // mapping, to map it a second time
  if (!old_size && !IsLinux() && !IsXnuSilicon() && !IsWindows())
    return (void *)einval();
  if (!new_size)
    return (void *)einval();

  // check for big size
  if (old_size > MAX_SIZE)
    return (void *)enomem();
  if (new_size > MAX_SIZE)
    return (void *)enomem();

  // round up old size
  old_size = PGUP(old_size);

  // it is not needed
  if (new_size <= old_size)
    if (!(flags & MREMAP_FIXED))
      if (flags & MREMAP_MAYMOVE)
        flags &= ~MREMAP_MAYMOVE;

  // we support these flags; linux also keeps the old pages mapped when
  // asked to, which only changes what the mapping tracker does
  if (flags & ~(MREMAP_MAYMOVE | MREMAP_FIXED |
                (IsLinux() ? MREMAP_DONTUNMAP : 0)))
    return (void *)einval();
  if ((flags & MREMAP_FIXED) && !(flags & MREMAP_MAYMOVE))
    return (void *)einval();

  // addresses must be granularity aligned
  if ((uintptr_t)old_addr & (__gransize - 1))
    return (void *)einval();
  if (flags & MREMAP_FIXED)
    if ((uintptr_t)new_addr & (__gransize - 1))
      return (void *)einval();

  // check for overflow
  if ((uintptr_t)old_addr + old_size < old_size)
    return (void *)enomem();
  if (flags & MREMAP_FIXED)
    if ((uintptr_t)new_addr + new_size < new_size)
      return (void *)enomem();

  // old and new intervals must not overlap
  if (flags & MREMAP_FIXED)
    if (MAX(old_addr, new_addr) <
        MIN(old_addr + old_size, new_addr + PGUP(new_size)))
      return (void *)einval();

  // handle no-op case
  if (PGUP(new_size) == old_size && !(flags & MREMAP_FIXED))
    return old_addr;

  // memory increase must not exceed RLIMIT_AS
  if (PGUP(new_size) > old_size)
    if (__maps.count * __pagesize - old_size + PGUP(new_size) >
        ~__get_pib()->rlimit[RLIMIT_AS].rlim_cur)
      return (void *)enomem();
  if (IsXnu() && PGUP(new_size) > old_size &&
      ~__get_pib()->rlimit[RLIMIT_AS].rlim_cur != ~0ull &&
      _weaken(__xnu_vsize) &&
      _weaken(__xnu_vsize)() - old_size + PGUP(new_size) >
          ~__get_pib()->rlimit[RLIMIT_AS].rlim_cur)
    return (void *)enomem();

  // a locked mapping grows under RLIMIT_MEMLOCK and stays locked where
  // it goes, see calls/mlock.c
  if ((IsXnu() || IsWindows()) && _weaken(__mlock_grow_xnu)) {
    int e = _weaken(__mlock_grow_xnu)(old_addr, old_size, PGUP(new_size));
    if (e) {
      errno = e;
      return MAP_FAILED;
    }
  }

  // use polyfill if needed
  if (IsNetbsd() && !(flags & MREMAP_MAYMOVE) && PGUP(new_size) > old_size)
    return __mremap_polyfill(old_addr, old_size, new_size, flags);
  if (IsXnuSilicon() && __vmremap_load()) {
    void *r = __mremap_xnu(old_addr, PGUP(old_size), PGUP(new_size), flags,
                           new_addr);
    if (r != MAP_FAILED && _weaken(__mlock_moved_xnu))
      _weaken(__mlock_moved_xnu)(old_addr, old_size, r, PGUP(new_size));
    if (r != MAP_FAILED && _weaken(__dontfork_moved_xnu))
      _weaken(__dontfork_moved_xnu)(old_addr, old_size, r, PGUP(new_size));
    if (r != MAP_FAILED && _weaken(__mapfile_moved_xnu))
      _weaken(__mapfile_moved_xnu)(old_addr, old_size, r, PGUP(new_size));
    return r;
  }
  if (!old_size && IsWindows())
    return __mremap_nt_dup(old_addr, new_size, flags, new_addr);
  if (!old_size && !IsLinux())
    return (void *)einval();
  if (!IsLinux() && !IsNetbsd()) {
    void *r = IsWindows()
                  ? __mremap_nt(old_addr, old_size, new_size, flags, new_addr)
                  : __mremap_polyfill(old_addr, old_size, new_size, flags);
    // the lock goes along, see calls/mlock.c
    if (IsWindows() && r != MAP_FAILED && _weaken(__mlock_moved_xnu))
      _weaken(__mlock_moved_xnu)(old_addr, old_size, r, PGUP(new_size));
    if (IsWindows() && r != MAP_FAILED && _weaken(__dontfork_moved_xnu))
      _weaken(__dontfork_moved_xnu)(old_addr, old_size, r, PGUP(new_size));
    return r;
  }

  // perform operation
  return __mremap_impl(old_addr, old_size, new_size, flags, new_addr);
}

static void __mmap_expand_memory_space(void) {
  // kludge to ensure address picking algorithm has plenty of room
  uintptr_t addr = 0x7e0000000000;
  for (;;) {
    if (__mmap((void *)addr, 1, PROT_NONE,
               MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1,
               0) != MAP_FAILED)
      break;
    addr >>= 1;
  }
}

/**
 * Creates memory mapping.
 *
 * The mmap() function is used by Cosmopolitan's malloc() implementation
 * to obtain new memory from the operating system. This function is also
 * useful for establishing a mapping between a file on disk and a memory
 * address, which avoids most need to call read() and write(). It is how
 * executables are loaded into memory, for instance, in which case pages
 * are loaded lazily from disk by the operating system.
 *
 * The `addr` parameter may be zero. This lets the implementation choose
 * an available address in memory. OSes normally pick something randomly
 * assigned, for security. Most OSes try to make sure subsequent mapping
 * requests will be adjacent to one another. More paranoid OSes may have
 * different mappings be sparse, with unmapped content between them. You
 * may not use the `MAP_FIXED` parameter to create a memory map at NULL.
 *
 * The `addr` parameter may be non-zero, in which case Cosmopolitan will
 * give you a mapping at that specific address if it's available. When a
 * mapping already exists at the requested address then another one will
 * be chosen automatically. On most OSes the newly selected address will
 * be as close-by as possible, but that's not guaranteed. If `MAP_FIXED`
 * is also supplied in `flags` then this hint is taken as mandatory, and
 * existing mappings at the requested interval will be auto-unmapped. If
 * the OS allows cheaply relocating pages via mremap() then the assigned
 * addresses will be dense. Otherwise assigned addresses will be sparse.
 *
 * The `size` parameter is implicitly rounded up to the system page size
 * reported by getpagesize() and sysconf(_SC_PAGESIZE). Your extra bytes
 * will be zero-initialized.
 *
 * The returned address will always be aligned, on the system allocation
 * granularity. This value may be obtained from getgransize() or calling
 * sysconf(_SC_GRANSIZE). Granularity is always greater than or equal to
 * the page size. On some platforms, i.e. Windows, it may be larger than
 * the page size.
 *
 * The `prot` value specifies the memory protection of the mapping. This
 * may be `PROT_NONE` to disallow all access otherwise it's a bitwise or
 * of the following constants:
 *
 * - `PROT_READ` allows read access
 * - `PROT_WRITE` allows write access
 * - `PROT_EXEC` allows execute access
 *
 * Some OSes (i.e. OpenBSD) will raise an error if both `PROT_WRITE` and
 * `PROT_EXEC` are requested. You may still modify executable memory but
 * you must use mprotect() to transition between the two states. On some
 * OSes like MacOS ARM64, you need to pass the `MAP_JIT` flag to get RWX
 * memory, which is considered zero on other OSes.
 *
 * The lower bits of the `flags` parameter specify the `MAP_TYPE`, which
 * may be:
 *
 * - `MAP_PRIVATE` for non-shared and copy-on-write mappings
 * - `MAP_SHARED` for memory that may be shared between processes
 *
 * Your `fd` argument specifies the file descriptor of the open file you
 * want to map. This parameter is ignored when `MAP_ANONYMOUS` is passed
 * via `flags`.
 *
 * Your `off` argument specifies the offset into a, file at which mapped
 * memory shall begin. It must be aligned to the allocation granularity,
 * which may be obtained from getgransize() or sysconf(_SC_GRANSIZE).
 *
 * The `MAP_FIXED_NOREPLACE` flag may be passed in `flags` which has the
 * same behavior as `MAP_FIXED` except it raises `EEXIST` when a mapping
 * already exists on the requested interval.
 *
 * The `MAP_CONCEAL` flag may be passed to prevent a memory mapping from
 * appearing in core dumps. This is currently supported on BSD OSes, and
 * is ignored on everything else.
 *
 * POSIX does not require mmap() to be asynchronous signal safe. But you
 * should be able to call this from a signal handler safely, if you know
 * that your signal will never interrupt the cosmopolitan memory manager
 * and the only way you can ensure that, is by blocking signals whenever
 * you call mmap(), munmap(), mprotect(), etc.
 *
 * @raise ENOMEM if `RUSAGE_AS` or similar limits are exceeded
 * @raise EEXIST if `flags` has `MAP_FIXED_NOREPLACE` and `addr` is used
 * @raise ENOTSUP if interval overlapped without enveloping win32 alloc
 * @raise EPERM if `addr` is null and `flags` has `MAP_FIXED`
 * @raise EINVAL if `addr` isn't granularity aligned with `MAP_FIXED`
 * @raise EINVAL if `size` is zero
 * @raise EINVAL if `flags` or `prot` hold invalid values
 * @raise EACCESS if `fd` isn't a regular file
 * @raise EACCESS if `fd` was opened in write-only mode
 * @raise EACCESS if `off` isn't getgransize() aligned
 */
void *mmap(void *addr, size_t size, int prot, int flags, int fd, int64_t off) {
  if (IsXnu() || IsFreebsd() || IsOpenbsd()) {
    __rarechange static atomic_uint once;
    cosmo_once(&once, __mmap_expand_memory_space);
  }
  void *res;
  BLOCK_SIGNALS;
  res = __mmap(addr, size, prot, flags, fd, off);
  ALLOW_SIGNALS;
  if (res != MAP_FAILED) {
    if (prot & (PROT_READ | PROT_WRITE)) {
      __maps_mark(res, size);
    } else {
      __maps_unmark(res, size);
    }
  }
  STRACE("mmap(%p, %'zu, %s, %s, %d, %'ld) → %p% m (%'zu bytes total)", addr,
         size, DescribeProtFlags(prot), DescribeMapFlags(flags), fd, off, res,
         __maps.pages * __pagesize);
  return res;
}

/**
 * Changes memory mapping.
 *
 * The `flags` parameter may have:
 *
 * - `MREMAP_MAYMOVE` to allow relocation
 *
 * - `MREMAP_FIXED` in which case, an additional parameter `new_addr` is
 *   taken. This flag is only supported on Linux and NetBSD. If you fail
 *   to also specify the `MREMAP_MAYMOVE` flag too, then EINVAL happens.
 *
 * This system call is intended to support the realloc() implementation.
 * As such, mremap() can be used to shrink mappings, grow mappings, then
 * finally if needed, relocate mappings. Cosmopolitan supports shrinking
 * and growing on every platform, however only Linux and NetBSD are able
 * to relocate memory without copying it. On other platforms, Cosmo will
 * try to auto-assign sparse addresses so that mappings may grow without
 * needing to be relocated. However this isn't guaranteed to work, based
 * on memory layout. So this function might return ENOMEM or EINVAL when
 * the system or process hasn't actually run out of memory. Callers need
 * to be prepared to ignore this, and fall back to another strategy like
 * explicit copying when this function fails. This function won't do any
 * work unless the operation can be fast.
 *
 * @return base address on success, or MAP_FAILED w/ errno
 * @raise EFAULT if pages in old address range didn't exist
 * @raise ENOMEM if the extra memory wasn't available
 * @raise ENOMEM if relocation was needed but not supported by system
 * @raise EINVAL if address isn't granularity aligned
 * @raise EINVAL if either size is zero
 * @raise EINVAL if flags has invalid or unsupported bits
 * @raise ENOTSUP if interval overlapped without enveloping win32 alloc
 */
void *cosmo_mremap(void *old_addr, size_t old_size, size_t new_size, int flags,
                   ...) {
  void *res;
  va_list ap;
  void *new_addr = 0;
  if (flags & MREMAP_FIXED) {
    va_start(ap, flags);
    new_addr = va_arg(ap, void *);
    va_end(ap);
  }
  BLOCK_SIGNALS;
  res = __mremap(old_addr, old_size, new_size, flags, new_addr);
  ALLOW_SIGNALS;
  if (res != MAP_FAILED) {
    if (old_addr != res)
      __maps_unmark(old_addr, old_size);
    __maps_mark(res, new_size);
  }
  STRACE("mremap(%p, %'zu, %'zu, %s, %p) → %p% m (%'zu bytes total)", old_addr,
         old_size, new_size, DescribeMremapFlags(flags), new_addr, res,
         __maps.pages * __pagesize);
  return res;
}

/**
 * Removes memory mapping.
 *
 * The `size` parameter is implicitly rounded up to the page size.
 *
 * @return 0 on success, or -1 w/ errno.
 * @raise ENOMEM if OOM happened when punching hole in existing mapping
 * @raise ENOTSUP if interval overlapped without enveloping win32 alloc
 * @raise EINVAL if `addr` isn't granularity aligned
 */
int munmap(void *addr, size_t size) {
  int rc;
  BLOCK_SIGNALS;
  rc = __munmap(addr, size);
  ALLOW_SIGNALS;
  if (!rc && (IsXnu() || IsWindows()) && _weaken(__dontfork_unmapped_xnu))
    _weaken(__dontfork_unmapped_xnu)(addr, size);
  if (!rc && IsXnu() && _weaken(__mapfile_unmapped_xnu))
    _weaken(__mapfile_unmapped_xnu)(addr, size);
  // an unmapped page isn't locked anymore, see calls/mlock.c
  if (!rc && (IsXnu() || IsWindows()) && _weaken(__mlock_count))
    _weaken(__mlock_count)(addr, size, false);
  STRACE("munmap(%p, %'zu) → %d% m (%'zu bytes total)", addr, size, rc,
         __maps.pages * __pagesize);
  return rc;
}

__weak_reference(mmap, mmap64);

// linux's name for it, which is the one code looks for
__weak_reference(cosmo_mremap, mremap);
