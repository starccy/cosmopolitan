#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/struct/timespec.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/weaken.h"
#include "libc/limits.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/nexgen32e/crc32.h"
#include "libc/nt/enum/fileflagandattributes.h"
#include "libc/nt/files.h"
#include "libc/runtime/runtime.h"
#include "libc/runtime/zipos.internal.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/at.h"
#include "libc/sysv/consts/clock.h"
#include "libc/sysv/consts/lock.h"
#include "libc/sysv/consts/map.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/ok.h"
#include "libc/sysv/consts/prot.h"
#include "libc/sysv/consts/s.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/zip.h"

/**
 * @fileoverview Writes to /zip.
 *
 * A member opened for writing is a temporary host file. Closing it
 * writes a new copy of the executable with the member replaced, puts
 * that copy in the executable's place, and maps its store. unlink(),
 * mkdir(), rmdir() and rename() do the same in one step.
 *
 * Nothing links this file unless the program asks for it:
 *
 *     __static_yoink("__zipos_wopen");
 *
 * Without it those calls raise EROFS.
 */

#define kPut       kZiposPut
#define kDel       kZiposDel
#define kMkdir     kZiposMkdir
#define kRmdir     kZiposRmdir
#define kMove      kZiposMove
#define kDelTree   kZiposDelTree
#define kEnsureDir kZiposEnsureDir
#define Edit       ZiposEdit

// a record of the store being rewritten
struct Ent {
  size_t cf, lf, lfsize;
  const char *name;
  size_t len;
  bool drop, renamed;
  size_t off;
};

// a record the edit adds
struct Add {
  const char *name;
  size_t len;
  bool dir;
  const uint8_t *data;
  size_t size;
  unsigned mode;
  uint32_t crc;
  size_t off;
};

struct Out {
  int fd;
  bool failed;
  size_t n;
  uint64_t off;
  uint8_t *buf;
};

// a member that's open for writing
struct Writer {
  struct Writer *next;
  int fd, pid;
  int64_t dev, ino;
  unsigned mode;
  size_t len;
  char name[ZIPOS_PATH_MAX];
  char stage[PATH_MAX];
};

#define OUTCAP 65536

atomic_int __zipos_wcount;
static atomic_int g_lock, g_lockpid;
static atomic_uint g_seq;
static struct Writer *g_writers;
static struct Zipos *g_retired;
static uint32_t g_crctab[256];
static char g_exe[PATH_MAX], g_tmp[PATH_MAX], g_old[PATH_MAX];

static void Lock(void) {
  int pid = getpid();
  for (;;) {
    int z = 0;
    if (atomic_compare_exchange_strong(&g_lock, &z, 1)) {
      atomic_store(&g_lockpid, pid);
      return;
    }
    // a lock the parent held when it forked
    int owner = atomic_load(&g_lockpid);
    if (owner && owner != pid) {
      atomic_store(&g_lockpid, pid);
      return;
    }
    sched_yield();
  }
}

static void Unlock(void) {
  atomic_store(&g_lock, 0);
}

static uint32_t Crc(const uint8_t *p, size_t n) {
  if (!g_crctab[255])
    crc32init(g_crctab, 0xedb88320);
  uint32_t h = ~0u;
  for (size_t i = 0; i < n; ++i)
    h = h >> 8 ^ g_crctab[(h & 255) ^ p[i]];
  return ~h;
}

static bool IsZipSpelling(const char *p) {
  return p[0] == '/' && p[1] == 'z' && p[2] == 'i' && p[3] == 'p' &&
         (!p[4] || p[4] == '/');
}

static size_t Trim(const char *s, size_t n) {
  while (n && s[n - 1] == '/')
    --n;
  return n;
}

// the executable's own path with symlinks followed
static dontinline bool ResolveExe(char out[PATH_MAX]) {
  char link[PATH_MAX];
  const char *p = GetProgramExecutableName();
  if (!p || secure_getenv("COSMOPOLITAN_INIT_ZIPOS"))
    return false;
  if (strlcpy(out, p, PATH_MAX) >= PATH_MAX)
    return false;
  for (int i = 0; i < 8; ++i) {
    ssize_t n = readlink(out, link, sizeof(link) - 1);
    if (n <= 0)
      return true;
    link[n] = 0;
    if (link[0] == '/') {
      strlcpy(out, link, PATH_MAX);
    } else {
      char *slash = strrchr(out, '/');
      size_t dir = slash ? slash + 1 - out : 0;
      if (dir + n + 1 > PATH_MAX)
        return false;
      memcpy(out + dir, link, n + 1);
    }
  }
  return false;
}

// the same into g_exe, which the lock guards
static bool ExePath(void) {
  return ResolveExe(g_exe);
}

// whether the executable's directory takes new files
static dontinline bool Writable(void) {
  char dir[PATH_MAX];
  bool ok = false;
  int e = errno;
  Lock();
  if (ExePath()) {
    char *slash = strrchr(g_exe, '/');
    if (IsWindows()) {
      char *back = strrchr(g_exe, '\\');
      if (back > slash)
        slash = back;
    }
    size_t n = slash ? slash - g_exe : 0;
    if (n) {
      memcpy(dir, g_exe, n);
      dir[n] = 0;
    } else {
      strcpy(dir, slash ? "/" : ".");
    }
    ok = !faccessat(AT_FDCWD, dir, W_OK, 0);
  }
  Unlock();
  errno = e;
  return ok;
}

static void Flush(struct Out *o) {
  size_t i = 0;
  while (!o->failed && i < o->n) {
    ssize_t rc = write(o->fd, o->buf + i, o->n - i);
    if (rc == -1 && errno == EINTR)
      continue;
    if (rc <= 0) {
      o->failed = true;
    } else {
      i += rc;
    }
  }
  o->n = 0;
}

static void Emit(struct Out *o, const void *data, size_t n) {
  const uint8_t *p = data;
  o->off += n;
  if (n >= OUTCAP) {
    Flush(o);
    while (!o->failed && n) {
      ssize_t rc = write(o->fd, p, n);
      if (rc == -1 && errno == EINTR)
        continue;
      if (rc <= 0) {
        o->failed = true;
      } else {
        p += rc;
        n -= rc;
      }
    }
    return;
  }
  if (o->n + n > OUTCAP)
    Flush(o);
  memcpy(o->buf + o->n, p, n);
  o->n += n;
}

static bool HasPrefix(const char *s, size_t n, const char *dir, size_t len) {
  return n > len && s[len] == '/' && !memcmp(s, dir, len);
}

struct Store {
  const uint8_t *m;
  struct Ent *ents;
  size_t n;
  struct Add *adds;
  size_t nadds;
};

// 0 when nothing has the name, 1 for a file, 2 for a directory
static int Kind(struct Store *s, const char *name, size_t len) {
  int kind = 0;
  for (size_t i = 0; i < s->n; ++i) {
    struct Ent *e = s->ents + i;
    if (e->drop)
      continue;
    if (e->len == len && !memcmp(e->name, name, len))
      kind = kind ? kind : 1;
    else if (HasPrefix(e->name, e->len, name, len))
      return 2;
  }
  for (size_t i = 0; i < s->nadds; ++i) {
    struct Add *a = s->adds + i;
    if (a->len == len && !memcmp(a->name, name, len))
      kind = a->dir ? 2 : kind ? kind : 1;
    else if (HasPrefix(a->name, a->len, name, len))
      return 2;
  }
  return kind;
}

// the record that is exactly `name`, or `name` and a slash
static struct Ent *Find(struct Store *s, const char *name, size_t len,
                        bool dir) {
  for (size_t i = 0; i < s->n; ++i) {
    struct Ent *e = s->ents + i;
    if (e->drop)
      continue;
    if (!dir && e->len == len && !memcmp(e->name, name, len))
      return e;
    if (dir && e->len == len + 1 && e->name[len] == '/' &&
        !memcmp(e->name, name, len))
      return e;
  }
  return 0;
}

static bool HasChildren(struct Store *s, const char *name, size_t len) {
  for (size_t i = 0; i < s->n; ++i) {
    struct Ent *e = s->ents + i;
    if (!e->drop && e->len > len + 1 && HasPrefix(e->name, e->len, name, len))
      return true;
  }
  return false;
}

static size_t ParentLen(const char *name, size_t len) {
  const char *slash = memrchr(name, '/', len);
  return slash ? slash - name : 0;
}

static int CheckParent(struct Store *s, const char *name, size_t len) {
  size_t n = ParentLen(name, len);
  if (!n)
    return 0;
  switch (Kind(s, name, n)) {
    case 2:
      return 0;
    case 1:
      return enotdir();
    default:
      return enoent();
  }
}

static void AddDir(struct Store *s, const char *name, size_t len,
                   unsigned mode) {
  s->adds[s->nadds++] = (struct Add){
      .name = name, .len = len, .dir = true, .mode = S_IFDIR | (mode & 0777)};
}

// a directory that only its children implied stays once they're gone
static void KeepParent(struct Store *s, const char *name, size_t len) {
  size_t n = ParentLen(name, len);
  if (n && !Kind(s, name, n))
    AddDir(s, name, n, 0755);
}

static int Apply(struct Store *s, const struct Edit *e, char *pool,
                 bool *noop) {
  struct Ent *x;
  int kind = Kind(s, e->name, e->len);
  switch (e->op) {
    case kPut:
      if (kind == 2)
        return eisdir();
      if (CheckParent(s, e->name, e->len))
        return -1;
      unsigned mode = e->mode;
      uint32_t crc = Crc(e->data, e->size);
      if ((x = Find(s, e->name, e->len, false))) {
        const uint8_t *cf = s->m + x->cf;
        if (ZIP_CFILE_CRC32(cf) == crc &&
            GetZipCfileUncompressedSize(cf) == e->size) {
          *noop = true;
          return 0;
        }
        mode = GetZipCfileMode(cf);
        x->drop = true;
      }
      s->adds[s->nadds++] = (struct Add){.name = e->name,
                                         .len = e->len,
                                         .data = e->data,
                                         .size = e->size,
                                         .crc = crc,
                                         .mode = S_IFREG | (mode & 0777)};
      return 0;
    case kDel:
      if (!kind)
        return CheckParent(s, e->name, e->len) ? -1 : enoent();
      if (kind == 2)
        return eisdir();
      Find(s, e->name, e->len, false)->drop = true;
      KeepParent(s, e->name, e->len);
      return 0;
    case kMkdir:
      if (kind)
        return eexist();
      if (CheckParent(s, e->name, e->len))
        return -1;
      AddDir(s, e->name, e->len, e->mode);
      return 0;
    case kRmdir:
      if (!kind)
        return CheckParent(s, e->name, e->len) ? -1 : enoent();
      if (kind == 1)
        return enotdir();
      if (HasChildren(s, e->name, e->len))
        return enotempty();
      if ((x = Find(s, e->name, e->len, true)))
        x->drop = true;
      KeepParent(s, e->name, e->len);
      return 0;
    case kMove: {
      if (!kind)
        return CheckParent(s, e->name, e->len) ? -1 : enoent();
      if (e->len == e->tolen && !memcmp(e->name, e->to, e->len)) {
        *noop = true;
        return 0;
      }
      if (CheckParent(s, e->to, e->tolen))
        return -1;
      int tokind = Kind(s, e->to, e->tolen);
      if (kind == 1) {
        if (tokind == 2)
          return eisdir();
        if (tokind == 1)
          Find(s, e->to, e->tolen, false)->drop = true;
        x = Find(s, e->name, e->len, false);
        x->name = e->to;
        x->len = e->tolen;
        x->renamed = true;
      } else {
        if (tokind == 1)
          return enotdir();
        if (HasPrefix(e->to, e->tolen, e->name, e->len))
          return einval();
        if (tokind == 2) {
          if (HasChildren(s, e->to, e->tolen))
            return enotempty();
          if ((x = Find(s, e->to, e->tolen, true)))
            x->drop = true;
        }
        bool any = false;
        for (size_t i = 0; i < s->n; ++i) {
          x = s->ents + i;
          if (x->drop || !HasPrefix(x->name, x->len, e->name, e->len))
            continue;
          size_t tail = x->len - e->len;
          if (e->tolen + tail > 65535)
            return enametoolong();
          memcpy(pool, e->to, e->tolen);
          memcpy(pool + e->tolen, x->name + e->len, tail);
          x->name = pool;
          x->len = e->tolen + tail;
          x->renamed = true;
          pool += x->len;
          any = true;
        }
        if (!any)
          AddDir(s, e->to, e->tolen, 0755);
      }
      // the name is free now, so this asks about what's left beside it
      KeepParent(s, e->name, e->len);
      return 0;
    }
    case kDelTree: {
      for (size_t i = 0; i < s->n; ++i) {
        x = s->ents + i;
        if (!x->drop &&
            ((x->len == e->len && !memcmp(x->name, e->name, e->len)) ||
             HasPrefix(x->name, x->len, e->name, e->len)))
          x->drop = true;
      }
      // and what earlier edits of this commit added there
      size_t kept = 0;
      for (size_t i = 0; i < s->nadds; ++i) {
        struct Add *a = s->adds + i;
        if ((a->len == e->len && !memcmp(a->name, e->name, e->len)) ||
            HasPrefix(a->name, a->len, e->name, e->len))
          continue;
        s->adds[kept++] = *a;
      }
      s->nadds = kept;
      if (!kind)
        *noop = true;
      else
        KeepParent(s, e->name, e->len);
      return 0;
    }
    case kEnsureDir:
      if (kind == 1)
        return enotdir();
      if (kind == 2) {
        *noop = true;
        return 0;
      }
      if (CheckParent(s, e->name, e->len))
        return -1;
      AddDir(s, e->name, e->len, e->mode);
      return 0;
    default:
      return einval();
  }
}

static void DosTime(int64_t t, uint16_t *time, uint16_t *date) {
  int64_t days = t / 86400, rem = t % 86400;
  int64_t z = days + 719468, era = z / 146097, doe = z - era * 146097;
  int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  int64_t mp = (5 * doy + 2) / 153;
  int64_t d = doy - (153 * mp + 2) / 5 + 1;
  int64_t mo = mp < 10 ? mp + 3 : mp - 9;
  int64_t y = yoe + era * 400 + (mo <= 2);
  if (y < 1980)
    y = 1980, mo = 1, d = 1, rem = 0;
  *time = rem / 3600 << 11 | rem % 3600 / 60 << 5 | rem % 60 / 2;
  *date = (y - 1980) << 9 | mo << 5 | d;
}

static void EmitAdd(struct Out *o, struct Add *a, int64_t now, bool central) {
  uint8_t h[46 + 9];
  uint16_t time, date;
  DosTime(now, &time, &date);
  bzero(h, sizeof(h));
  uint8_t *p = h;
  if (central) {
    ZIP_WRITE32(p, kZipCfileHdrMagic);
    p[4] = kZipCosmopolitanVersion;
    p[5] = kZipOsUnix;
    p += 6;
  } else {
    a->off = o->off;
    ZIP_WRITE32(p, kZipLfileHdrMagic);
    p += 4;
  }
  ZIP_WRITE16(p, kZipEra1993);
  ZIP_WRITE16(p + 2, kZipGflagUtf8);
  ZIP_WRITE16(p + 4, kZipCompressionNone);
  ZIP_WRITE16(p + 6, time);
  ZIP_WRITE16(p + 8, date);
  ZIP_WRITE32(p + 10, a->crc);
  ZIP_WRITE32(p + 14, a->size);
  ZIP_WRITE32(p + 18, a->size);
  ZIP_WRITE16(p + 22, a->len + a->dir);
  if (!central) {
    Emit(o, h, kZipLfileHdrMinSize);
  } else {
    ZIP_WRITE16(h + 30, 9);
    ZIP_WRITE32(h + kZipCfileOffsetExternalattributes, (uint32_t)a->mode << 16);
    ZIP_WRITE32(h + kZipCfileOffsetOffset, a->off);
    Emit(o, h, kZipCfileHdrMinSize);
  }
  Emit(o, a->name, a->len);
  if (a->dir)
    Emit(o, "/", 1);
  if (central) {
    uint8_t x[9];
    ZIP_WRITE16(x, kZipExtraExtendedTimestamp);
    ZIP_WRITE16(x + 2, 5);
    x[4] = 1;
    ZIP_WRITE32(x + 5, now);
    Emit(o, x, 9);
  } else if (a->size) {
    Emit(o, a->data, a->size);
  }
}

static void EmitLocal(struct Out *o, const uint8_t *m, struct Ent *e) {
  const uint8_t *lf = m + e->lf;
  e->off = o->off;
  if (!e->renamed) {
    Emit(o, lf, e->lfsize);
    return;
  }
  uint8_t h[kZipLfileHdrMinSize];
  memcpy(h, lf, sizeof(h));
  ZIP_WRITE16(h + kZipLfileOffsetNamesize, e->len);
  Emit(o, h, sizeof(h));
  Emit(o, e->name, e->len);
  size_t skip = kZipLfileHdrMinSize + ZIP_LFILE_NAMESIZE(lf);
  Emit(o, lf + skip, e->lfsize - skip);
}

static void EmitCentral(struct Out *o, const uint8_t *m, struct Ent *e) {
  const uint8_t *cf = m + e->cf;
  uint8_t h[kZipCfileHdrMinSize];
  memcpy(h, cf, sizeof(h));
  ZIP_WRITE16(h + kZipCfileOffsetNamesize, e->len);
  ZIP_WRITE32(h + kZipCfileOffsetOffset, e->off);
  Emit(o, h, sizeof(h));
  Emit(o, e->name, e->len);
  size_t skip = kZipCfileHdrMinSize + ZIP_CFILE_NAMESIZE(cf);
  Emit(o, cf + skip, ZIP_CFILE_HDRSIZE(cf) - skip);
}

// maps the new executable's store in place of the current one
static int Remap(void) {
  struct Zipos *old = __zipos_get(), *z;
  if (!old || !(z = _mapanon(sizeof(*z))))
    return -1;
  int fd = open(g_exe, O_RDONLY | O_CLOEXEC);
  if (fd == -1 || __zipos_attach(z, fd) != kZipOk) {
    if (fd != -1)
      close(fd);
    munmap(z, sizeof(*z));
    return eio();
  }
  close(fd);
  z->dev = old->dev;
  atomic_store(&z->refs, 1);
  atomic_store(&__zipos_cur, z);
  // lookups that began on an old store finish first. the stores that
  // couldn't be let go this time wait for a later commit
  old->retired = g_retired;
  g_retired = old;
  for (int i = 0; i < 1000; ++i) {
    if (!atomic_load(&__zipos_readers)) {
      while ((old = g_retired)) {
        g_retired = old->retired;
        if (atomic_fetch_sub(&old->refs, 1) == 1)
          __zipos_release(old);
      }
      break;
    }
    sched_yield();
  }
  return 0;
}

void __zipos_release(struct Zipos *z) {
  munmap(z->map + z->mapskip, z->mapsize - z->mapskip);
  munmap(z->index, z->records * sizeof(size_t));
  munmap(z, sizeof(*z));
}

// windows: removes the copies earlier commits renamed out of the way.
// the image this process runs from stays until a later run
static void SweepOld(void) {
  int e = errno;
  for (int i = 0; i < 4; ++i) {
    ksnprintf(g_old, sizeof(g_old), "%s.old%d", g_exe, i);
    unlink(g_old);
  }
  errno = e;
}

static dontinline int Replace(void) {
  if (!IsWindows())
    return rename(g_tmp, g_exe);
  // a running image can't be replaced or deleted, but it can be renamed
  int i;
  for (i = 0; i < 4; ++i) {
    ksnprintf(g_old, sizeof(g_old), "%s.old%d", g_exe, i);
    unlink(g_old);
    if (!rename(g_exe, g_old))
      break;
  }
  if (i == 4)
    return -1;
  if (rename(g_tmp, g_exe)) {
    int e = errno;
    rename(g_old, g_exe);
    errno = e;
    return -1;
  }
  char16_t old16[PATH_MAX];
  if (__mkntpath(g_old, old16) != -1)
    SetFileAttributes(old16, kNtFileAttributeHidden);
  return 0;
}

// opens the executable and locks it against other processes' commits
static int LockExe(struct stat *st) {
  for (int i = 0; i < 1000; ++i) {
    struct stat now;
    int fd = open(g_exe, O_RDONLY | O_CLOEXEC);
    if (fd == -1) {
      // windows: another process is between its two renames
      if (IsWindows() && errno == ENOENT) {
        usleep(2000);
        continue;
      }
      return -1;
    }
    if (flock(fd, LOCK_EX) || fstat(fd, st)) {
      close(fd);
      return -1;
    }
    if (!stat(g_exe, &now) && now.st_ino == st->st_ino &&
        now.st_dev == st->st_dev)
      return fd;
    // another process replaced it while we waited
    close(fd);
  }
  return ebusy();
}

/**
 * Applies edits to the executable's store and puts the result in place.
 *
 * @param lockfd is the executable, open and locked exclusively by the
 *     caller, or -1 to lock it here
 */
dontinline int __zipos_commit(const struct ZiposEdit *e, size_t count,
                              int lockfd) {
  int rc = -1, fd = -1, out = -1;
  struct stat st;
  struct Store s = {0};
  struct Out o = {0};
  uint8_t *m = MAP_FAILED;
  size_t scratch = 0;
  bool made = false;
  size_t changed = 0, maxto = 0;

  Lock();
  if (!ExePath()) {
    erofs();
    goto Done;
  }
  if (lockfd != -1) {
    if (fstat(lockfd, &st))
      goto Done;
    fd = lockfd;
  } else if ((fd = LockExe(&st)) == -1) {
    goto Done;
  }
  if ((m = mmap(0, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0)) == MAP_FAILED)
    goto Done;
  const uint8_t *cdir = GetZipEocd(m, st.st_size, 0);
  if (!cdir) {
    enoexec();
    goto Done;
  }
  if (ZIP_CDIR_MAGIC(cdir) != kZipCdirHdrMagic) {
    enotsup();
    goto Done;
  }
  size_t cdoff = GetZipCdirOffset(cdir);
  size_t cdsize = GetZipCdirSize(cdir);
  s.m = m;
  s.n = GetZipCdirRecords(cdir);

  // the records, room for the names a directory rename makes, and the
  // output buffer
  for (size_t i = 0; i < count; ++i)
    if (e[i].tolen > maxto)
      maxto = e[i].tolen;
  size_t entsize = ROUNDUP((s.n + 1) * sizeof(struct Ent), 16);
  size_t addsize = ROUNDUP((2 * count + 2) * sizeof(struct Add), 16);
  size_t poolsize = cdsize + s.n * (maxto + 2) + 16;
  scratch = entsize + addsize + poolsize + OUTCAP;
  if (!(s.ents = _mapanon(scratch))) {
    scratch = 0;
    goto Done;
  }
  s.adds = (struct Add *)((char *)s.ents + entsize);
  char *pool = (char *)s.adds + addsize;
  o.buf = (uint8_t *)pool + poolsize;

  size_t lo = cdoff;
  size_t c = cdoff;
  for (size_t i = 0; i < s.n; ++i, c += ZIP_CFILE_HDRSIZE(m + c)) {
    struct Ent *x = s.ents + i;
    if (c + kZipCfileHdrMinSize > cdoff + cdsize ||
        ZIP_CFILE_MAGIC(m + c) != kZipCfileHdrMagic) {
      eio();
      goto Done;
    }
    x->cf = c;
    x->lf = ZIP_CFILE_OFFSET(m + c);
    // zip64 records and ones with trailing descriptors aren't rewritten
    if (x->lf == 0xffffffffu ||
        ZIP_CFILE_COMPRESSEDSIZE(m + c) == 0xffffffffu ||
        ZIP_CFILE_UNCOMPRESSEDSIZE(m + c) == 0xffffffffu ||
        (ZIP_CFILE_GENERALFLAG(m + c) & kZipGflagTrailingCrc)) {
      enotsup();
      goto Done;
    }
    if (x->lf + kZipLfileHdrMinSize > cdoff ||
        ZIP_LFILE_MAGIC(m + x->lf) != kZipLfileHdrMagic) {
      eio();
      goto Done;
    }
    x->lfsize = ZIP_LFILE_HDRSIZE(m + x->lf) + ZIP_CFILE_COMPRESSEDSIZE(m + c);
    if (x->lf + x->lfsize > cdoff) {
      eio();
      goto Done;
    }
    x->name = ZIP_CFILE_NAME(m + c);
    x->len = ZIP_CFILE_NAMESIZE(m + c);
    if (x->lf < lo)
      lo = x->lf;
  }

  for (size_t i = 0; i < count; ++i) {
    bool noop = false;
    if (Apply(&s, e + i, pool, &noop))
      goto Done;
    changed += !noop;
  }
  if (!changed) {
    rc = 0;
    goto Done;
  }

  ksnprintf(g_tmp, sizeof(g_tmp), "%s.%d.tmp", g_exe, getpid());
  // what a run with this pid left behind, if it died halfway
  unlink(g_tmp);
  if ((out = open(g_tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                  st.st_mode & 0777)) == -1) {
    if (errno == EACCES || errno == EPERM)
      erofs();
    goto Done;
  }
  made = true;
  o.fd = out;
  struct timespec ts = {0};
  clock_gettime(CLOCK_REALTIME, &ts);
  int64_t now = ts.tv_sec;
  size_t records = 0;
  Emit(&o, m, lo);
  for (size_t i = 0; i < s.n; ++i)
    if (!s.ents[i].drop)
      EmitLocal(&o, m, s.ents + i);
  for (size_t i = 0; i < s.nadds; ++i)
    EmitAdd(&o, s.adds + i, now, false);
  uint64_t newcd = o.off;
  for (size_t i = 0; i < s.n; ++i)
    if (!s.ents[i].drop)
      EmitCentral(&o, m, s.ents + i), ++records;
  for (size_t i = 0; i < s.nadds; ++i)
    EmitAdd(&o, s.adds + i, now, true), ++records;
  uint64_t newsize = o.off - newcd;
  if (o.off > 0xfffffffeu || records > 0xfffe) {
    efbig();
    goto Done;
  }
  uint8_t eocd[kZipCdirHdrMinSize] = {0};
  ZIP_WRITE32(eocd, kZipCdirHdrMagic);
  ZIP_WRITE16(eocd + kZipCdirRecordsOnDiskOffset, records);
  ZIP_WRITE16(eocd + kZipCdirRecordsOffset, records);
  ZIP_WRITE32(eocd + kZipCdirSizeOffset, newsize);
  ZIP_WRITE32(eocd + kZipCdirOffsetOffset, newcd);
  Emit(&o, eocd, sizeof(eocd));
  Flush(&o);
  if (o.failed || fsync(out))
    goto Done;
  close(out);
  out = -1;
  if (Replace())
    goto Done;
  made = false;
  rc = Remap();
  if (IsWindows())
    SweepOld();

Done:;
  int err = errno;
  if (out != -1)
    close(out);
  if (made)
    unlink(g_tmp);
  if (scratch)
    munmap(s.ents, scratch);
  if (m != MAP_FAILED)
    munmap(m, st.st_size);
  if (fd != -1 && fd != lockfd)
    close(fd);
  Unlock();
  errno = err;
  STRACE("zipos commit(%d, %#.*s, %zu) → %d% m", e->op, (int)e->len, e->name,
         count, rc);
  return rc;
}

static int Commit(const struct ZiposEdit *e) {
  return __zipos_commit(e, 1, -1);
}

/**
 * Copies the executable's own path, symlinks followed, into `out`.
 */
bool __zipos_exe(char out[PATH_MAX]) {
  return ResolveExe(out);
}

/**
 * Maps the store of the executable as it is on disk now.
 */
int __zipos_reload(void) {
  Lock();
  int rc = ExePath() ? Remap() : -1;
  Unlock();
  return rc;
}

// 1 when the path spells a /zip name, which `u` then holds
static dontinline int Name(int dirfd, const char *path, struct ZiposUri *u) {
  char buf[ZIPOS_PATH_MAX + 8];
  int r = __zipos_resolve_slow(&dirfd, &path, buf, sizeof(buf), u);
  if (r == -1)
    return -1;
  if (r != 1 || u->isvirtual || u->alias || !IsZipSpelling(path))
    return 0;
  u->len = Trim(u->path, u->len);
  return 1;
}

static dontinline int Stage(struct Writer *w, struct ZiposUri *name, int flags,
                            int mode, bool exists) {
  struct stat st;
  const char *tmp = __get_tmpdir();
  int fd = -1;
  for (int i = 0; i < 100 && fd == -1; ++i) {
    ksnprintf(w->stage, sizeof(w->stage), "%szipw.%d.%u", tmp, getpid(),
              atomic_fetch_add(&g_seq, 1));
    fd = open(w->stage, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, mode | 0600);
    if (fd == -1 && errno != EEXIST)
      return -1;
  }
  if (fd == -1)
    return -1;
  if (fstat(fd, &st))
    goto Fail;
  // the mode the caller asked for, less what the umask took
  w->mode = st.st_mode & mode;
  if (exists && !(flags & O_TRUNC)) {
    int src = __zipos_open(name, O_RDONLY);
    if (src == -1)
      goto Fail;
    struct ZiposHandle *h =
        (struct ZiposHandle *)(intptr_t)__get_pib()->fds.p[src].handle;
    size_t i = 0;
    while (i < h->size) {
      ssize_t rc = write(fd, h->mem + i, h->size - i);
      if (rc == -1 && errno == EINTR)
        continue;
      if (rc <= 0) {
        close(src);
        goto Fail;
      }
      i += rc;
    }
    close(src);
  }
  close(fd);
  fd = open(w->stage, flags & ~(O_CREAT | O_EXCL | O_TRUNC));
  if (fd == -1 || fstat(fd, &st))
    goto Fail;
  w->fd = fd;
  w->dev = st.st_dev;
  w->ino = st.st_ino;
  return fd;
Fail:;
  int e = errno;
  if (fd != -1)
    close(fd);
  unlink(w->stage);
  errno = e;
  return -1;
}

/**
 * Opens a /zip member for writing.
 *
 * @param path is what openat() was given, made absolute if it was
 *     relative to a zip directory
 */
int __zipos_wopen(struct ZiposUri *name, const char *path, int flags,
                  int mode) {
  if (name->isvirtual || name->alias || !IsZipSpelling(path))
    return erofs();
  name->len = Trim(name->path, name->len);
  name->path[name->len] = 0;
  if (!name->len)
    return eisdir();
  if (_weaken(__zipos_ovl_wopen))
    return _weaken(__zipos_ovl_wopen)(name, flags, mode);

  bool exists = false;
  struct Zipos *z;
  int rc = 0;
  if (!(z = __zipos_enter())) {
    __zipos_leave();
    return enoexec();
  }
  ssize_t cf = __zipos_scan(z, name);
  if (cf == ZIPOS_SYNTHETIC_DIRECTORY) {
    rc = eisdir();
  } else if (cf != -1) {
    int m = GetZipCfileMode(z->map + cf);
    if (S_ISDIR(m)) {
      rc = eisdir();
    } else if ((flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL)) {
      rc = eexist();
    } else if (!(m & 0222)) {
      rc = eacces();
    }
    exists = true;
  } else {
    size_t len = name->len, n = ParentLen(name->path, len);
    if (n) {
      name->len = n;
      ssize_t pcf = __zipos_scan(z, name);
      name->len = len;
      if (pcf == -1) {
        rc = enoent();
      } else if (pcf != ZIPOS_SYNTHETIC_DIRECTORY &&
                 !S_ISDIR(GetZipCfileMode(z->map + pcf))) {
        rc = enotdir();
      }
    }
    if (!rc && !(flags & O_CREAT))
      rc = enoent();
  }
  __zipos_leave();
  if (rc)
    return rc;
  if (!Writable())
    return erofs();

  struct Writer *w;
  if (!(w = _mapanon(sizeof(*w))))
    return -1;
  int fd = Stage(w, name, flags, flags & O_CREAT ? mode & 0777 : 0644, exists);
  if (fd == -1) {
    int e = errno;
    munmap(w, sizeof(*w));
    errno = e;
    return -1;
  }
  w->pid = getpid();
  w->len = name->len;
  memcpy(w->name, name->path, name->len);
  Lock();
  w->next = g_writers;
  g_writers = w;
  atomic_fetch_add(&__zipos_wcount, 1);
  Unlock();
  return fd;
}

static dontinline int Store(struct Writer *w) {
  struct stat st;
  uint8_t *data = MAP_FAILED;
  int rc = -1;
  int fd = open(w->stage, O_RDONLY | O_CLOEXEC);
  if (fd == -1)
    return -1;
  if (fstat(fd, &st))
    goto Done;
  if ((uint64_t)st.st_size > 0xfffffffeu) {
    efbig();
    goto Done;
  }
  if (st.st_size &&
      (data = mmap(0, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0)) == MAP_FAILED)
    goto Done;
  rc = Commit(&(struct Edit){.op = kPut,
                             .name = w->name,
                             .len = w->len,
                             .data = data == MAP_FAILED ? 0 : data,
                             .size = st.st_size,
                             .mode = w->mode});
Done:;
  int e = errno;
  if (data != MAP_FAILED)
    munmap(data, st.st_size);
  close(fd);
  errno = e;
  return rc;
}

/**
 * Closes a descriptor __zipos_wopen() made and stores what it wrote.
 *
 * @param closer closes the descriptor itself
 * @return -2 when `fd` isn't such a descriptor, and it's still open
 */
int __zipos_wclose(int fd, int (*closer)(int)) {
  struct Writer *w, **prev;
  Lock();
  for (prev = &g_writers; (w = *prev); prev = &w->next) {
    if (w->fd == fd) {
      *prev = w->next;
      atomic_fetch_sub(&__zipos_wcount, 1);
      break;
    }
  }
  Unlock();
  if (!w)
    return -2;
  struct stat st;
  int rc = -2, e = errno;
  bool ours = w->pid == getpid();
  if (ours && !fstat(fd, &st) && st.st_ino == w->ino && st.st_dev == w->dev) {
    rc = closer(fd);
    if (Store(w) == -1)
      rc = -1;
  } else {
    // the number went to something else, or this is a forked child
    errno = e;
  }
  if (ours) {
    e = errno;
    unlink(w->stage);
    errno = e;
  }
  e = errno;
  munmap(w, sizeof(*w));
  errno = e;
  return rc;
}

int __zipos_wunlink(int dirfd, const char *path, int flags) {
  struct ZiposUri u;
  int r = Name(dirfd, path, &u);
  if (r == -1)
    return -1;
  if (!r)
    return erofs();
  if (!u.len)
    return ebusy();
  if (_weaken(__zipos_ovl_unlink))
    return _weaken(__zipos_ovl_unlink)(&u, flags & AT_REMOVEDIR);
  return Commit(&(struct Edit){.op = flags & AT_REMOVEDIR ? kRmdir : kDel,
                               .name = u.path,
                               .len = u.len});
}

int __zipos_wmkdir(int dirfd, const char *path, unsigned mode) {
  struct ZiposUri u;
  int r = Name(dirfd, path, &u);
  if (r == -1)
    return -1;
  if (!r)
    return erofs();
  if (!u.len)
    return eexist();
  if (_weaken(__zipos_ovl_mkdir))
    return _weaken(__zipos_ovl_mkdir)(&u, mode);
  return Commit(&(struct Edit){
      .op = kMkdir, .name = u.path, .len = u.len, .mode = mode});
}

static dontinline int Rename(struct ZiposUri *from, int newdirfd,
                             const char *newpath) {
  struct ZiposUri to;
  int r = Name(newdirfd, newpath, &to);
  if (r == -1)
    return -1;
  if (!r)
    return __zipos_notat(newdirfd, newpath) ? erofs() : exdev();
  if (!from->len || !to.len)
    return ebusy();
  if (_weaken(__zipos_ovl_rename))
    return _weaken(__zipos_ovl_rename)(from, &to);
  return Commit(&(struct Edit){.op = kMove,
                               .name = from->path,
                               .len = from->len,
                               .to = to.path,
                               .tolen = to.len});
}

int __zipos_wrename(int olddirfd, const char *oldpath, int newdirfd,
                    const char *newpath) {
  struct ZiposUri from;
  int r = Name(olddirfd, oldpath, &from);
  if (r == -1)
    return -1;
  if (!r)
    return __zipos_notat(olddirfd, oldpath) ? erofs() : exdev();
  return Rename(&from, newdirfd, newpath);
}

// windows: what an earlier run's commit had to leave beside the executable
__attribute__((__constructor__)) static void Sweep(void) {
  if (!IsWindows())
    return;
  Lock();
  if (ExePath())
    SweepOld();
  Unlock();
}
