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
#include "libc/calls/blockcancel.internal.h"
#include "libc/calls/internal.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/calls/syscall_support-sysv.internal.h"
#include "libc/errno.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/maps.h"
#include "libc/intrin/weaken.h"
#include "libc/runtime/internal.h"
#include "libc/runtime/runtime.h"
#include "libc/runtime/zipos.internal.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/at.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/consts/map.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/prot.h"
#include "libc/sysv/consts/s.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/zip.h"

struct ZiposHandle *__zipos_keep(struct ZiposHandle *h) {
  atomic_fetch_add_explicit(&h->refs, 1, memory_order_relaxed);
  return h;
}

void __zipos_drop(struct ZiposHandle *h) {
  if (atomic_fetch_sub_explicit(&h->refs, 1, memory_order_release))
    return;
  atomic_thread_fence(memory_order_acquire);
  struct Zipos *zipos = h->zipos;
  munmap((char *)h, h->mapsize);
  if (atomic_fetch_sub_explicit(&zipos->refs, 1, memory_order_acq_rel) == 1 &&
      _weaken(__zipos_release))
    _weaken(__zipos_release)(zipos);
}

static struct ZiposHandle *__zipos_alloc(struct Zipos *zipos, size_t size) {
  size_t mapsize;
  struct ZiposHandle *h;
  mapsize = sizeof(struct ZiposHandle) + size;
  if ((h = mmap(0, mapsize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS,
                -1, 0)) != MAP_FAILED) {
    h->size = size;
    h->zipos = zipos;
    h->mapsize = mapsize;
    atomic_fetch_add_explicit(&zipos->refs, 1, memory_order_relaxed);
  } else {
    h = 0;
  }
  return h;
}

static int __zipos_mkfd(int minfd) {
  int cmd;
  if (IsXnu()) {
    cmd = 67;
  } else if (IsFreebsd()) {
    cmd = 17;
  } else if (IsOpenbsd()) {
    cmd = 10;
  } else if (IsNetbsd()) {
    cmd = 12;
  } else {
    cmd = F_DUPFD_CLOEXEC;
  }
  // the kernel's number is taken by duplicating a descriptor that's
  // open, standard error unless the program was started without it
  int fd, src, tmp = -1, e = errno;
  for (src = 2; src >= 0; --src) {
    if ((fd = __sys_fcntl(src, cmd, minfd)) != -1)
      return fd;
    if (errno != EBADF)
      break;
  }
  if (src < 0) {
    if ((tmp = sys_openat(AT_FDCWD, "/dev/null", O_RDONLY, 0)) == -1)
      return -1;
    src = tmp;
    if ((fd = __sys_fcntl(src, cmd, minfd)) != -1) {
      sys_close(tmp);
      return fd;
    }
  }
  if (errno == EINVAL) {
    errno = e;
    fd = __fixupnewfd(__sys_fcntl(src, F_DUPFD, minfd), O_CLOEXEC);
  }
  if (tmp != -1)
    sys_close(tmp);
  return fd;
}

static int __zipos_setfd(int fd, struct ZiposHandle *h, unsigned flags,
                         size_t node) {
  int want = fd;
  atomic_compare_exchange_strong_explicit(&__get_pib()->fds.f, &want, fd + 1,
                                          memory_order_release,
                                          memory_order_relaxed);
  __get_pib()->fds.p[fd].kind = kFdZip;
  __get_pib()->fds.p[fd].handle = (intptr_t)h;
  __get_pib()->fds.p[fd].flags = flags | O_CLOEXEC;
  __get_pib()->fds.p[fd].zipdir = node + 1;
  __fds_unlock();
  return fd;
}

static int __zipos_load(struct Zipos *zipos, size_t cf, int flags,
                        struct ZiposUri *name) {
  size_t lf;
  size_t size;
  int fd, minfd;
  struct ZiposHandle *h;
  bool directory = cf == ZIPOS_SYNTHETIC_DIRECTORY ||
                   S_ISDIR(GetZipCfileMode(zipos->map + cf));
  size_t aliaslen = directory && name->alias ? strlen(name->alias) + 1 : 0;
  size_t aliaspos = 0;

  if (cf == ZIPOS_SYNTHETIC_DIRECTORY) {
    size = name->len;
    if (!(h = __zipos_alloc(zipos, size + 1 + aliaslen)))
      return -1;
    if (size)
      memcpy(h->data, name->path, size);
    h->data[size] = 0;
    h->mem = h->data;
    aliaspos = size + 1;
  } else {
    lf = GetZipCfileOffset(zipos->map + cf);
    size = GetZipLfileUncompressedSize(zipos->map + lf);
    switch (ZIP_LFILE_COMPRESSIONMETHOD(zipos->map + lf)) {
      case kZipCompressionNone:
        if (!(h = __zipos_alloc(zipos, aliaslen)))
          return -1;
        h->mem = ZIP_LFILE_CONTENT(zipos->map + lf);
        break;
      case kZipCompressionDeflate:
        aliaspos = size;
        if (!(h = __zipos_alloc(zipos, size + aliaslen)))
          return -1;
        if (!__inflate(h->data, size, ZIP_LFILE_CONTENT(zipos->map + lf),
                       GetZipLfileCompressedSize(zipos->map + lf))) {
          h->mem = h->data;
        } else {
          h->mem = 0;
          eio();
        }
        break;
      default:
        return eio();
    }
  }

  atomic_store_explicit(&h->pos, 0, memory_order_relaxed);
  h->cfile = cf;
  h->isvirtual = name->isvirtual;
  if (aliaslen) {
    h->aliasoff = aliaspos + 1;
    memcpy(h->data + aliaspos, name->alias, aliaslen);
  }
  h->size = size;
  if (h->mem) {
    minfd = 3;
    __fds_lock();
  TryAgain:
    if (IsWindows() || IsMetal()) {
      if ((fd = __reservefd_unlocked(-1)) != -1)
        return __zipos_setfd(fd, h, flags, name->node);
    } else if ((fd = __zipos_mkfd(minfd)) != -1) {
      if (__ensurefds_unlocked(fd) != -1) {
        if (__get_pib()->fds.p[fd].kind) {
          sys_close(fd);
          minfd = fd + 1;
          goto TryAgain;
        }
        return __zipos_setfd(fd, h, flags, name->node);
      }
      sys_close(fd);
    }
    __fds_unlock();
  }
  __zipos_drop(h);
  return -1;
}

int __zipos_postdup(int oldfd, int newfd) {
  int rc = newfd;
  if (__vforked || oldfd == newfd)
    return newfd;
  if (!__isfdkind(oldfd, kFdZip) && !__isfdkind(newfd, kFdZip) &&
      !((unsigned)oldfd < __get_pib()->fds.n && __get_pib()->fds.p[oldfd].zipdir) &&
      !((unsigned)newfd < __get_pib()->fds.n && __get_pib()->fds.p[newfd].zipdir))
    return newfd;
  BLOCK_SIGNALS;
  BLOCK_CANCELATION;
  __fds_lock();
  if (__ensurefds_unlocked(newfd) == -1) {
    int e = errno;
    __fds_unlock();
    sys_close(newfd);
    errno = e;
    rc = -1;
    goto Done;
  }
  if (__isfdkind(newfd, kFdZip)) {
    __zipos_drop(
        (struct ZiposHandle *)(intptr_t)__get_pib()->fds.p[newfd].handle);
    if (!__isfdkind(oldfd, kFdZip))
      bzero(__get_pib()->fds.p + newfd, sizeof(*__get_pib()->fds.p));
  }
  if (__isfdkind(oldfd, kFdZip)) {
    __zipos_keep(
        (struct ZiposHandle *)(intptr_t)__get_pib()->fds.p[oldfd].handle);
    __ensurefds_unlocked(newfd);
    __get_pib()->fds.p[newfd] = __get_pib()->fds.p[oldfd];
  }
  if (__ensurefds_unlocked(newfd) != -1)
    __get_pib()->fds.p[newfd].zipdir = (unsigned)oldfd < __get_pib()->fds.n ? __get_pib()->fds.p[oldfd].zipdir : 0;
  __fds_unlock();
Done:
  ALLOW_CANCELATION;
  ALLOW_SIGNALS;
  return rc;
}

/**
 * Loads compressed file from αcτµαlly pδrταblε εxεcµταblε object store.
 *
 * @param uri is obtained via __zipos_parseuri()
 * @asyncsignalsafe
 */
int __zipos_open(struct ZiposUri *name, int flags) {

  // check if this thread is cancelled
  int rc;
  if (_weaken(pthread_testcancel_np) &&
      (rc = _weaken(pthread_testcancel_np)())) {
    errno = rc;
    return -1;
  }

  // validate api usage
  if ((flags & O_CREAT) ||   //
      (flags & O_TRUNC) ||   //
      (flags & O_APPEND) ||  //
      (flags & O_ACCMODE) != O_RDONLY)
    return erofs();

  // a file the overlay directory has in front of the store
  if (_weaken(__zipos_ovl_open) &&
      (rc = _weaken(__zipos_ovl_open)(name, flags)) != -2)
    return rc;

  return __zipos_open_store(name, flags);
}

/**
 * Opens a directory of the given name whether or not the store has it.
 */
int __zipos_opendir(struct ZiposUri *name, int flags) {
  int rc;
  struct Zipos *zipos;
  if (!(zipos = __zipos_enter())) {
    __zipos_leave();
    return enoexec();
  }
  BLOCK_SIGNALS;
  BLOCK_CANCELATION;
  rc = __zipos_load(zipos, ZIPOS_SYNTHETIC_DIRECTORY, flags, name);
  ALLOW_CANCELATION;
  ALLOW_SIGNALS;
  __zipos_leave();
  return rc;
}

/**
 * Opens a member of the store itself.
 */
int __zipos_open_store(struct ZiposUri *name, int flags) {
  int rc;

  // get the zipos global singleton
  struct Zipos *zipos;
  if (!(zipos = __zipos_enter())) {
    __zipos_leave();
    return enoexec();
  }

  // most open() calls are due to languages path searching assets. the
  // majority of these calls will return ENOENT or ENOTDIR. we need to
  // perform two extremely costly sigprocmask() calls below. thanks to
  // zipos being a read-only filesystem, we can avoid it in many cases
  ssize_t cf;
  if ((cf = __zipos_find(zipos, name)) == -1) {
    rc = -1;
  } else if (flags & O_EXCL) {
    rc = eexist();
  } else if (cf != ZIPOS_SYNTHETIC_DIRECTORY &&
             (flags & O_DIRECTORY) &&
             !S_ISDIR(GetZipCfileMode(zipos->map + cf))) {
    rc = enotdir();
  } else if (cf != ZIPOS_SYNTHETIC_DIRECTORY &&
             !(GetZipCfileMode(zipos->map + cf) & 0444)) {
    rc = eacces();
  } else {
    rc = 0;
  }
  if (rc) {
    __zipos_leave();
    return rc;
  }

  // now do the heavy lifting
  BLOCK_SIGNALS;
  BLOCK_CANCELATION;
  rc = __zipos_load(zipos, cf, flags, name);
  ALLOW_CANCELATION;
  ALLOW_SIGNALS;
  __zipos_leave();
  return rc;
}
