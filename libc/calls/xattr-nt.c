#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/calls/xattr.h"
#include "libc/dce.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/weaken.h"
#include "libc/limits.h"
#include "libc/mem/mem.h"
#include "libc/nt/createfile.h"
#include "libc/nt/enum/accessmask.h"
#include "libc/nt/enum/creationdisposition.h"
#include "libc/nt/enum/fileflagandattributes.h"
#include "libc/nt/enum/filesharemode.h"
#include "libc/nt/enum/status.h"
#include "libc/nt/files.h"
#include "libc/nt/enum/fileinfobyhandleclass.h"
#include "libc/nt/struct/filebasicinfo.h"
#include "libc/nt/nt/file.h"
#include "libc/nt/runtime.h"
#include "libc/nt/struct/filetime.h"
#include "libc/nt/struct/iostatusblock.h"
#include "libc/nt/struct/objectattributes.h"
#include "libc/nt/struct/unicodestring.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/at.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#if SupportsWindows()

// extended attributes on windows, kept in an alternate data stream of
// the file named cosmo.xattr: one record per attribute, a byte for the
// name's length and four for the value's, then the name and the value.
// the stream is opened relative to a handle of the file, so a rename
// meanwhile can't send it elsewhere, and read and written whole.
// writing it would move the file's modification time, which linux
// leaves alone, so that's put back. a volume without streams says
// ENOTSUP, as a linux file system without xattrs does

#define kNtStatusAccessDenied       0xC0000022u
#define kNtStatusObjectNameInvalid  0xC0000033u
#define kNtStatusObjectNameNotFound 0xC0000034u

#define FILE_OPEN                    1
#define FILE_OPEN_IF                 3
#define FILE_NON_DIRECTORY_FILE      0x40
#define FILE_SYNCHRONOUS_IO_NONALERT 0x20
#define FILE_OPEN_FOR_BACKUP_INTENT  0x4000

struct Attrs {
  char *p;
  size_t n;
};

// a handle of the file `path` names, or -1 w/ errno
textwindows dontinline static int64_t OpenPath(const char *path,
                                               bool nofollow) {
  char16_t path16[PATH_MAX];
  if (__mkntpathat(AT_FDCWD, path, path16) == -1)
    return -1;
  int64_t h = CreateFile(
      path16, kNtFileReadAttributes,
      kNtFileShareRead | kNtFileShareWrite | kNtFileShareDelete, 0,
      kNtOpenExisting,
      kNtFileFlagBackupSemantics | (nofollow ? kNtFileFlagOpenReparsePoint : 0),
      0);
  if (h == -1) {
    // stat tells ENOENT from ENOTDIR the way linux does
    struct stat st;
    if (fstatat(AT_FDCWD, path, &st, nofollow ? AT_SYMLINK_NOFOLLOW : 0) == -1)
      return -1;
    return __winerr();
  }
  return h;
}

// opens `name` relative to the file handle `h`: a stream of it, or the
// file again for an empty name
textwindows static uint32_t OpenRelative(int64_t h, const char16_t *name,
                                         uint32_t access, uint32_t disposition,
                                         uint32_t options, int64_t *out) {
  size_t n = strlen16(name) * 2;
  struct NtUnicodeString us = {n, n, (char16_t *)name};
  struct NtObjectAttributes oa = {sizeof(oa), h, &us, 0, 0, 0};
  struct NtIoStatusBlock iosb;
  return NtCreateFile(out, access | kNtSynchronize, &oa, &iosb, 0, 0,
                      kNtFileShareRead | kNtFileShareWrite | kNtFileShareDelete,
                      disposition,
                      options | FILE_SYNCHRONOUS_IO_NONALERT |
                          FILE_OPEN_FOR_BACKUP_INTENT,
                      0, 0);
}

textwindows static int StreamError(uint32_t status) {
  if (status == kNtStatusObjectNameInvalid ||
      status == kNtStatusInvalidParameter)
    return enotsup();
  if (status == kNtStatusAccessDenied)
    return eacces();
  return eio();
}

// the attributes of a file, none when it has no stream; -1 w/ errno
textwindows static int Load(int64_t file, struct Attrs *a) {
  a->p = 0;
  a->n = 0;
  int64_t h;
  uint32_t status = OpenRelative(file, u":cosmo.xattr", kNtGenericRead,
                                 FILE_OPEN, FILE_NON_DIRECTORY_FILE, &h);
  if (status == kNtStatusObjectNameNotFound)
    return 0;
  if (status)
    return StreamError(status);
  int64_t size;
  if (!GetFileSizeEx(h, &size)) {
    CloseHandle(h);
    return __winerr();
  }
  if (size && !(a->p = _weaken(malloc)(size))) {
    CloseHandle(h);
    return enomem();
  }
  uint32_t got = 0;
  if (size && (!ReadFile(h, a->p, size, &got, 0) || got != size)) {
    CloseHandle(h);
    _weaken(free)(a->p);
    a->p = 0;
    return eio();
  }
  CloseHandle(h);
  a->n = size;
  return 0;
}

// writes the attributes back, keeping the file's times
textwindows static int Store(int64_t file, struct Attrs *a) {
  struct NtFileTime atime, mtime;
  int64_t m;
  bool keep = !OpenRelative(file, u"",
                            kNtFileReadAttributes | kNtFileWriteAttributes,
                            FILE_OPEN, 0, &m);
  if (keep && !GetFileTime(m, 0, &atime, &mtime)) {
    CloseHandle(m);
    keep = false;
  }
  int rc = 0;
  int64_t h;
  uint32_t status =
      OpenRelative(file, u":cosmo.xattr", kNtGenericRead | kNtGenericWrite,
                   FILE_OPEN_IF, FILE_NON_DIRECTORY_FILE, &h);
  if (status) {
    rc = StreamError(status);
  } else {
    // the file's times aren't moved by the writes at all
    struct NtFileBasicInfo still = {.LastAccessTime = -1, .LastWriteTime = -1};
    SetFileInformationByHandle(h, kNtFileBasicInfo, &still, sizeof(still));
    uint32_t put = 0;
    if ((a->n && (!WriteFile(h, a->p, a->n, &put, 0) || put != a->n)) ||
        !SetEndOfFile(h))
      rc = __winerr();
    CloseHandle(h);
  }
  if (keep) {
    SetFileTime(m, 0, &atime, &mtime);
    CloseHandle(m);
  }
  return rc;
}

// the record of `name`, or -1
textwindows static ssize_t Find(struct Attrs *a, const char *name) {
  size_t len = strlen(name);
  for (size_t i = 0; i + 5 <= a->n;) {
    size_t nl = (unsigned char)a->p[i];
    uint32_t vl;
    memcpy(&vl, a->p + i + 1, 4);
    if (i + 5 + nl + vl > a->n)
      break;
    if (nl == len && !memcmp(a->p + i + 5, name, len))
      return i;
    i += 5 + nl + vl;
  }
  return -1;
}

textwindows static size_t RecordSize(struct Attrs *a, size_t i) {
  uint32_t vl;
  memcpy(&vl, a->p + i + 1, 4);
  return 5 + (unsigned char)a->p[i] + vl;
}

textwindows static ssize_t Op(int op, int64_t file, const char *name,
                              void *value, size_t size, int flags) {
  struct Attrs a;
  if (Load(file, &a) == -1)
    return -1;
  ssize_t rc = 0;
  ssize_t at = op == 'l' ? -1 : Find(&a, name);
  if (op == 'g') {
    if (at == -1) {
      rc = enodata();
    } else {
      uint32_t vl;
      memcpy(&vl, a.p + at + 1, 4);
      if (size && size < vl)
        rc = erange();
      else if (size)
        memcpy(value, a.p + at + 5 + (unsigned char)a.p[at], vl);
      if (!rc)
        rc = vl;
    }
  } else if (op == 'l') {
    size_t used = 0;
    for (size_t i = 0; i + 5 <= a.n; i += RecordSize(&a, i)) {
      size_t nl = (unsigned char)a.p[i];
      // memfd-xnu.c's seals, which aren't an attribute of linux's
      if (nl >= 10 && !memcmp(a.p + i + 5, "com.cosmo.", 10))
        continue;
      if (size && used + nl + 1 > size) {
        rc = erange();
        break;
      }
      if (size) {
        memcpy((char *)value + used, a.p + i + 5, nl);
        ((char *)value)[used + nl] = 0;
      }
      used += nl + 1;
    }
    if (!rc)
      rc = used;
  } else if (op == 'r' && at == -1) {
    rc = enodata();
  } else if (op == 's' && at != -1 && (flags & XATTR_CREATE)) {
    rc = eexist();
  } else if (op == 's' && at == -1 && (flags & XATTR_REPLACE)) {
    rc = enodata();
  } else {
    if (at != -1) {
      size_t k = RecordSize(&a, at);
      memmove(a.p + at, a.p + at + k, a.n - at - k);
      a.n -= k;
    }
    if (op == 's') {
      size_t nl = strlen(name);
      char *p = _weaken(realloc)(a.p, a.n + 5 + nl + size);
      if (!p) {
        rc = enomem();
      } else {
        a.p = p;
        uint32_t vl = size;
        p[a.n] = nl;
        memcpy(p + a.n + 1, &vl, 4);
        memcpy(p + a.n + 5, name, nl);
        if (size)
          memcpy(p + a.n + 5 + nl, value, size);
        a.n += 5 + nl + size;
      }
    }
    if (!rc)
      rc = Store(file, &a);
  }
  _weaken(free)(a.p);
  return rc;
}

/**
 * Does an xattr operation on windows, after xattr.c checked the name,
 * the flags and the kind of file: `op` is 'g' get, 's' set, 'l' list or
 * 'r' remove, on `path` or, when it isn't -1, on descriptor `fd`.
 */
textwindows ssize_t __xattr_nt(int op, const char *path, int fd, bool nofollow,
                               const char *name, void *value, size_t size,
                               int flags) {
  if (!_weaken(malloc) || !_weaken(realloc) || !_weaken(free))
    return enotsup();
  if (fd != -1)
    return Op(op, __get_pib()->fds.p[fd].handle, name, value, size, flags);
  int64_t h = OpenPath(path, nofollow);
  if (h == -1)
    return -1;
  ssize_t rc = Op(op, h, name, value, size, flags);
  CloseHandle(h);
  return rc;
}

#endif /* SupportsWindows() */
