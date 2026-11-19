#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/struct/timespec.h"
#include "libc/calls/struct/timespec.internal.h"
#include "libc/calls/struct/timeval.h"
#include "libc/calls/struct/timeval.internal.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/calls/syscall_support-sysv.internal.h"
#include "libc/errno.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/at.h"
#include "libc/sysv/consts/clock.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/s.h"
#include "libc/sysv/consts/utime.h"
#include "libc/sysv/errfuns.h"

#define ATTR_BIT_MAP_COUNT 5
#define ATTR_CMN_MODTIME   0x00000400
#define ATTR_CMN_ACCTIME   0x00001000
#define FSOPT_NOFOLLOW     0x00000001
#define F_GETPATH_XNU      50
#define MAXPATHLEN_XNU     1024

struct attrlist_xnu {
  uint16_t bitmapcount;
  uint16_t reserved;
  uint32_t commonattr;
  uint32_t volattr;
  uint32_t dirattr;
  uint32_t fileattr;
  uint32_t forkattr;
};

int sys_setattrlistat(int, const char *, struct attrlist_xnu *, void *, size_t,
                      uint32_t);
int sys_fsetattrlist(int, struct attrlist_xnu *, void *, size_t, uint32_t);

// the times to set: UTIME_NOW is now, UTIME_OMIT what the file has
static int utimens_times_xnu(const struct timespec ts[2],
                             const struct stat *st, struct timespec out[2]) {
  struct timespec now;
  if (!ts || ts[0].tv_nsec == UTIME_NOW || ts[1].tv_nsec == UTIME_NOW)
    clock_gettime(CLOCK_REALTIME, &now);
  for (int i = 0; i < 2; ++i) {
    if (!ts || ts[i].tv_nsec == UTIME_NOW)
      out[i] = now;
    else if (ts[i].tv_nsec == UTIME_OMIT)
      out[i] = i ? st->st_mtim : st->st_atim;
    else if (ts[i].tv_nsec < 0 || ts[i].tv_nsec >= 1000000000)
      return einval();
    else
      out[i] = ts[i];
  }
  return 0;
}

static bool utimens_omits(const struct timespec ts[2]) {
  return ts && (ts[0].tv_nsec == UTIME_OMIT || ts[1].tv_nsec == UTIME_OMIT);
}

static bool utimens_nanos(const struct timespec t[2]) {
  return t[0].tv_nsec % 1000 || t[1].tv_nsec % 1000;
}

// the setattrlist() values go in bit order, mtime first
static void utimens_attrs_xnu(const struct timespec t[2],
                              struct attrlist_xnu *al, struct timespec buf[2]) {
  al->bitmapcount = ATTR_BIT_MAP_COUNT;
  al->commonattr = ATTR_CMN_MODTIME | ATTR_CMN_ACCTIME;
  buf[0] = t[1];
  buf[1] = t[0];
}

// futimens() on xnu: futimes() moves the ctime along, as linux does,
// and rounds to microseconds; fsetattrlist() takes the nanoseconds but
// leaves the ctime alone, so it goes second and only when it's needed
static int sys_futimens_xnu(int fd, const struct timespec ts[2]) {
  struct stat st = {0};
  struct timespec t[2], buf[2];
  struct attrlist_xnu al = {0};
  if (ts && ts[0].tv_nsec == UTIME_OMIT && ts[1].tv_nsec == UTIME_OMIT)
    return 0;
  if (utimens_omits(ts) && fstat(fd, &st) == -1)
    return -1;
  if (utimens_times_xnu(ts, &st, t) == -1)
    return -1;
  struct timeval tv[2] = {{t[0].tv_sec, t[0].tv_nsec / 1000},
                          {t[1].tv_sec, t[1].tv_nsec / 1000}};
  if (sys_futimes(fd, tv) == -1)
    return -1;
  if (!utimens_nanos(t))
    return 0;
  utimens_attrs_xnu(t, &al, buf);
  int e = errno;
  int rc = sys_fsetattrlist(fd, &al, buf, sizeof(buf), 0);
  if (rc == -1 && errno == ENOSYS) {
    errno = e;
    rc = 0;
  }
  return rc;
}

// utimensat() for a path on xnu, see sys_futimens_xnu(); a link that
// isn't followed only has setattrlistat(), which takes FSOPT_NOFOLLOW
int sys_utimensat_xnu(int dirfd, const char *path, const struct timespec ts[2],
                      int flags) {
  if (!path)
    return sys_futimens_xnu(dirfd, ts);
  if (ts && ts[0].tv_nsec == UTIME_OMIT && ts[1].tv_nsec == UTIME_OMIT)
    return 0;
  struct stat st = {0};
  struct timespec t[2], buf[2];
  struct attrlist_xnu al = {0};
  bool nofollow = !!(flags & AT_SYMLINK_NOFOLLOW);
  if ((utimens_omits(ts) || nofollow) &&
      fstatat(dirfd, path, &st, nofollow ? AT_SYMLINK_NOFOLLOW : 0) == -1)
    return -1;
  if (utimens_times_xnu(ts, &st, t) == -1)
    return -1;
  bool link = nofollow && S_ISLNK(st.st_mode);
  if (!link) {
    struct timeval tv[2] = {{t[0].tv_sec, t[0].tv_nsec / 1000},
                            {t[1].tv_sec, t[1].tv_nsec / 1000}};
    int rc;
    if (path[0] == '/' || dirfd == AT_FDCWD) {
      rc = sys_utimes(path, tv);
    } else {
      char full[MAXPATHLEN_XNU];
      if (__sys_fcntl(dirfd, F_GETPATH_XNU, (uintptr_t)full) == -1)
        return -1;
      if (strlcat(full, "/", sizeof(full)) >= sizeof(full) ||
          strlcat(full, path, sizeof(full)) >= sizeof(full))
        return enametoolong();
      rc = sys_utimes(full, tv);
    }
    if (rc == -1)
      return -1;
    if (!utimens_nanos(t))
      return 0;
  }
  utimens_attrs_xnu(t, &al, buf);
  int e = errno;
  int rc = sys_setattrlistat(__dirfd2host(dirfd), path, &al, buf, sizeof(buf),
                             link ? FSOPT_NOFOLLOW : 0);
  if (rc == -1 && errno == ENOSYS) {
    errno = e;
    rc = link ? sys_utimensat_old(dirfd, path, ts, flags) : 0;
  }
  return rc;
}
