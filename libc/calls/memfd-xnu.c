#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/runtime/runtime.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/consts/map.h"
#include "libc/sysv/consts/mfd.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/prot.h"
#include "libc/sysv/errfuns.h"

// memfd seals on xnu and windows. the seals live in an xattr of the
// memfd's file (on windows a record of xattr-nt.c's stream that
// listxattr() doesn't show), so dups and reopens see the same ones, the
// way linux keeps them on the inode; a file without the xattr isn't a
// memfd. writes, truncates and shared mappings are checked only once
// this process has sealed something. windows can't tell whether a
// shared mapping of the file is out, so F_SEAL_WRITE never says EBUSY
// there

#define F_ADD_SEALS        1033
#define F_GET_SEALS        1034
#define F_SEAL_SEAL        0x0001
#define F_SEAL_SHRINK      0x0002
#define F_SEAL_GROW        0x0004
#define F_SEAL_WRITE       0x0008
#define F_SEAL_FUTURE_WRITE 0x0010
#define F_SEAL_ALL         0x001f

ssize_t sys_fgetxattr(int, const char *, void *, size_t, uint32_t, int);
int sys_fsetxattr(int, const char *, const void *, size_t, long, int);

ssize_t __xattr_nt(int, const char *, int, bool, const char *, void *, size_t,
                   int);

static const char kSeals[] = "com.cosmo.memfd.seals";

bool __memfd_sealed;

static int GetSeals(int fd) {
  uint32_t v;
  ssize_t n = IsWindows()
                  ? __xattr_nt('g', 0, fd, false, kSeals, &v, sizeof(v), 0)
                  : sys_fgetxattr(fd, kSeals, &v, sizeof(v), 0, 0);
  if (n != sizeof(v))
    return -1;
  return v;
}

static int PutSeals(int fd, uint32_t v) {
  if (IsWindows())
    return __xattr_nt('s', 0, fd, false, kSeals, &v, sizeof(v), 0);
  return sys_fsetxattr(fd, kSeals, &v, sizeof(v), 0, 0);
}

void __memfd_created(int fd, unsigned flags) {
  PutSeals(fd, (flags & MFD_ALLOW_SEALING) ? 0 : F_SEAL_SEAL);
}

// whether a MAP_SHARED mapping of the file is in our address space:
// proc_info names each region's vnode, and xnu's mmap gives a shared
// mapping VM_INHERIT_SHARE, a private one VM_INHERIT_COPY
static bool SharedMapped(int fd) {
  if (IsWindows())
    return false;
  struct stat st;
  if (fstat(fd, &st))
    return false;
  unsigned char b[1272];  // proc_regionwithpathinfo
  uint64_t addr = 0;
  for (int guard = 0; guard < 100000; guard++) {
    if (sys_proc_info(2 /* PIDINFO */, getpid(), 8 /* REGIONPATHINFO */,
                      addr, b, sizeof(b)) <= 0)
      break;
    uint32_t inheritance;
    uint64_t start, size, ino;
    uint32_t dev;
    memcpy(&inheritance, b + 8, 4);
    memcpy(&start, b + 80, 8);
    memcpy(&size, b + 88, 8);
    memcpy(&dev, b + 96, 4);
    memcpy(&ino, b + 104, 8);
    if (!inheritance && dev == (uint32_t)st.st_dev && ino == st.st_ino)
      return true;
    if (start + size <= addr)
      break;
    addr = start + size;
  }
  return false;
}

int __memfd_fcntl(int fd, int cmd, unsigned arg) {
  int seals = GetSeals(fd);
  if (seals == -1)
    return einval();
  if (cmd == F_GET_SEALS)
    return seals;
  int fl = fcntl(fd, F_GETFL);
  if (fl == -1)
    return -1;
  if ((fl & O_ACCMODE) == O_RDONLY)
    return eperm();
  if (arg & ~F_SEAL_ALL)
    return einval();
  if (seals & F_SEAL_SEAL)
    return eperm();
  if ((arg & F_SEAL_WRITE) && !(seals & F_SEAL_WRITE) && SharedMapped(fd))
    return ebusy();
  if (PutSeals(fd, seals | arg) == -1)
    return -1;
  if (arg)
    __memfd_sealed = true;
  return 0;
}

// how much of a write of size bytes at off (-1 for the file position)
// the seals let through, as linux's shmem does it a page at a time: a
// page reaching past the end of a file sealed against growth stops it.
// 0 with EPERM if nothing goes
size_t __memfd_limit(int fd, int64_t off, size_t size) {
  int seals = GetSeals(fd);
  if (seals == -1)
    return size;
  if (seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE))
    return eperm(), 0;
  if (!(seals & F_SEAL_GROW))
    return size;
  struct stat st;
  if (fstat(fd, &st))
    return size;
  if (off == -1) {
    int fl = fcntl(fd, F_GETFL);
    off = fl != -1 && (fl & O_APPEND) ? st.st_size : lseek(fd, 0, SEEK_CUR);
    if (off == -1)
      return size;
  }
  int64_t pg = getpagesize(), end = off + size, pos = off;
  while (pos < end) {
    int64_t next = (pos / pg + 1) * pg;
    if (next > end)
      next = end;
    if (next > st.st_size)
      break;
    pos = next;
  }
  if (pos == off)
    return eperm(), 0;
  return pos - off;
}

int __memfd_truncate(int fd, int64_t length) {
  int seals = GetSeals(fd);
  struct stat st;
  if (seals == -1 || !(seals & (F_SEAL_SHRINK | F_SEAL_GROW)) || fstat(fd, &st))
    return 0;
  if ((seals & F_SEAL_SHRINK) && length < st.st_size)
    return eperm();
  if ((seals & F_SEAL_GROW) && length > st.st_size)
    return eperm();
  return 0;
}

// a writable shared mapping of a write-sealed memfd
int __memfd_mmap(int fd, int prot, int flags) {
  if (!__memfd_sealed || (flags & MAP_TYPE) != MAP_SHARED ||
      !(prot & PROT_WRITE))
    return 0;
  int seals = GetSeals(fd);
  if (seals != -1 && (seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE)))
    return eperm();
  return 0;
}
