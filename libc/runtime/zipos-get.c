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
#include "libc/atomic.h"
#include "libc/calls/calls.h"
#include "libc/calls/metalfile.internal.h"
#include "libc/calls/struct/stat.h"
#include "libc/cosmo.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/fmt/conv.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/cmpxchg.h"
#include "libc/intrin/promises.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/weaken.h"
#include "libc/macros.h"
#include "libc/mem/alg.h"
#include "libc/runtime/runtime.h"
#include "libc/runtime/zipos.internal.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/auxv.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/consts/map.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/posix.h"
#include "libc/sysv/consts/prot.h"
#include "libc/thread/thread.h"
#include "libc/zip.h"

#ifdef __x86_64__
__static_yoink(APE_COM_NAME);
#endif

static struct Zipos __zipos;
static atomic_uint __zipos_once;
_Atomic(struct Zipos *) __zipos_cur;
atomic_int __zipos_readers;

// returns how many bytes at the front were unmapped
static size_t __zipos_dismiss(uint8_t *map, const uint8_t *cdir, long pg) {
  uint64_t i, n, c, ef, lf, mo, lo, hi;

  // determine the byte range of zip file content (excluding central dir)
  c = GetZipCdirOffset(cdir);
  n = GetZipCdirRecords(cdir);
  for (lo = c, hi = i = 0; i < n; ++i, c += ZIP_CFILE_HDRSIZE(map + c)) {
    lf = GetZipCfileOffset(map + c);
    if (lf < lo)
      lo = lf;
    ef = lf + ZIP_LFILE_HDRSIZE(map + lf) + GetZipLfileCompressedSize(map + lf);
    if (ef > hi)
      hi = ef;
  }

  // unmap the executable portion beneath the local files
  mo = ROUNDDOWN(lo, __gransize);
  if (mo && !IsWindows()) {
    munmap(map, mo);
    return mo;
  }
  return 0;
}

static int __zipos_compare_names(const void *a, const void *b, void *c) {
  const size_t *x = (const size_t *)a;
  const size_t *y = (const size_t *)b;
  struct Zipos *z = (struct Zipos *)c;
  int xn = ZIP_CFILE_NAMESIZE(z->map + *x);
  int yn = ZIP_CFILE_NAMESIZE(z->map + *y);
  int n = MIN(xn, yn);
  if (n) {
    int res =
        memcmp(ZIP_CFILE_NAME(z->map + *x), ZIP_CFILE_NAME(z->map + *y), n);
    if (res)
      return res;
  }
  return xn - yn;  // xn and yn are 16-bit
}

// creates binary searchable array of file offsets to cdir records
static void __zipos_generate_index(struct Zipos *zipos) {
  size_t c, i;
  zipos->records = GetZipCdirRecords(zipos->cdir);
  zipos->index = _mapanon(zipos->records * sizeof(size_t));
  for (i = 0, c = GetZipCdirOffset(zipos->cdir); i < zipos->records;
       ++i, c += ZIP_CFILE_HDRSIZE(zipos->map + c))
    zipos->index[i] = c;
  qsort_r(zipos->index, zipos->records, sizeof(size_t), __zipos_compare_names,
          zipos);
}

// maps the store of the executable open on `fd` and indexes it
int __zipos_attach(struct Zipos *z, int fd) {
  int err, msg;
  struct stat st;
  uint8_t *map, *cdir;
  if (!fstat(fd, &st) &&
      (map = mmap(0, st.st_size, PROT_READ, MAP_SHARED, fd, 0)) != MAP_FAILED) {
    if ((cdir = GetZipEocd(map, st.st_size, &err))) {
      long pagesz = __pagesize;
      z->mapsize = st.st_size;
      z->mapskip = __zipos_dismiss(map, cdir, pagesz);
      z->map = map;
      z->cdir = cdir;
      z->dev = st.st_ino;
      z->pagesz = pagesz;
      __zipos_generate_index(z);
      msg = kZipOk;
    } else {
      munmap(map, st.st_size);
      msg = !cdir ? err : kZipErrorRaceCondition;
    }
  } else {
    msg = kZipErrorMapFailed;
  }
  return msg;
}

static void __zipos_init(void) {
  char *endptr;
  const char *s;
  int x, fd, msg;
  const char *progpath;
  if (!(s = getenv("COSMOPOLITAN_DISABLE_ZIPOS"))) {
    // this environment variable may be a filename or file descriptor
    if ((progpath = secure_getenv("COSMOPOLITAN_INIT_ZIPOS")) &&
        (x = strtol(progpath, &endptr, 10)) >= 0 && !*endptr) {
      fd = x;
    } else {
      fd = -1;
    }
    if (fd != -1 || PLEDGED(RPATH)) {
      if (fd == -1) {
        if (!progpath)
          progpath = GetProgramExecutableName();
        fd = open(progpath, O_RDONLY);
        // windows: another process that writes to /zip has the
        // executable between two renames, see zipos-write.c
        for (int i = 0; fd == -1 && IsWindows() && errno == ENOENT &&
                        _weaken(__zipos_wopen) && i < 250;
             ++i) {
          usleep(2000);
          fd = open(progpath, O_RDONLY);
        }
      }
      if (fd != -1) {
        if ((msg = __zipos_attach(&__zipos, fd)) == kZipOk) {
          // the first store is never released
          atomic_store_explicit(&__zipos.refs, 2, memory_order_relaxed);
          atomic_store_explicit(&__zipos_cur, &__zipos, memory_order_release);
        }
        close(fd);
      } else {
        msg = kZipErrorOpenFailed;
      }
    } else {
      msg = -666;
    }
  } else {
    progpath = 0;
    msg = -777;
  }
  STRACE("__zipos_get(%#s) → %d% m", progpath, msg);
}

/**
 * Returns pointer to zip central directory of current executable.
 * @asyncsignalsafe
 */
struct Zipos *__zipos_get(void) {
  cosmo_once(&__zipos_once, __zipos_init);
  return atomic_load_explicit(&__zipos_cur, memory_order_seq_cst);
}

/**
 * Returns the store for a lookup that reads its index.
 *
 * The store stays mapped until __zipos_leave(), or for as long as a
 * handle made from it is open.
 */
struct Zipos *__zipos_enter(void) {
  atomic_fetch_add_explicit(&__zipos_readers, 1, memory_order_seq_cst);
  return __zipos_get();
}

void __zipos_leave(void) {
  atomic_fetch_sub_explicit(&__zipos_readers, 1, memory_order_seq_cst);
}

// whether __zipos_init() is running right now (cosmo_once's CALLING
// state); the path lookups it makes must not come back into zipos
bool __zipos_initializing(void) {
  return atomic_load_explicit(&__zipos_once, memory_order_acquire) == 2;
}
