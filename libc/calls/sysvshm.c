// SysV shared memory where the host's can't serve: xnu's kernel allows
// 4 MB in all and 32 segments, and raising that takes root. these are
// linux's, with its limits, kept in files under /tmp: a table of every
// segment, and a file per segment that attaching maps. the table is
// the system's namespace, so its files are open to every user and the
// permission bits are checked here, which is no security boundary;
// only programs of ours see these segments. who is attached is kept
// per process in the table, so a process that dies attached is counted
// out the next time anyone looks
#include "libc/atomic.h"
#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/struct/timespec.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/calls/sysvipc.h"
#include "libc/cosmo.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/kprintf.h"
#include "libc/limits.h"
#include "libc/nt/enum/accessmask.h"
#include "libc/nt/process.h"
#include "libc/nt/runtime.h"
#include "libc/nt/synchronization.h"
#include "libc/runtime/runtime.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/clock.h"
#include "libc/sysv/consts/map.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/prot.h"
#include "libc/sysv/errfuns.h"
#include "libc/thread/thread.h"

#define SHM_RDONLY   010000
#define SHM_RND      020000
#define SHM_REMAP    040000
#define SHM_EXEC     0100000
#define SHM_DEST     01000
#define SHM_LOCK     11
#define SHM_UNLOCK   12
#define SHM_STAT     13
#define SHM_INFO     14
#define SHM_STAT_ANY 15

// linux's defaults
#define SHMMIN 1
#define SHMMAX 18446744073692774399ull
#define SHMALL 18446744073692774399ull
#define SHMMNI 4096
#define SHMSEG 4096
#define IPCMNI 32768

#define DIR   "/tmp/.ape-sysvshm"
#define SLOTS 32  // processes counted attached to one segment

struct Attach {
  int pid;
  int count;
};

struct Seg {
  atomic_int state;  // 0 free, 1 live, 2 removed while attached
  atomic_int lock;   // the pid holding it, 0 none
  int seq;           // the id is the index plus this times IPCMNI
  int key;
  int uid, gid, cuid, cgid, mode;
  int cpid, lpid;
  int64_t atime, dtime, ctime;
  uint64_t segsz;
  int extra;  // attachments of processes past the slots
  struct Attach at[SLOTS];
};

struct Table {
  atomic_int lock;  // for making and removing segments
  struct Seg s[SHMMNI];
};

// an attachment of this process
struct Map {
  char *addr;
  size_t len;
  int idx, seq;
};

#define MAPS 256  // attachments of this process

static struct Table *g_table;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static struct Map g_maps[MAPS];
static int g_nmaps;

static bool Alive(int pid) {
  int e = errno;
  bool r;
  if (IsWindows()) {
    int64_t h = OpenProcess(kNtSynchronize, false, pid);
    r = h && WaitForSingleObject(h, 0) != 0;
    if (h)
      CloseHandle(h);
  } else {
    r = sys_kill(pid, 0, 1) != -1 || errno == EPERM;
  }
  errno = e;
  return r;
}

static void Lock(atomic_int *l) {
  int me = getpid();
  for (;;) {
    int owner = 0;
    if (atomic_compare_exchange_weak_explicit(l, &owner, me,
                                              memory_order_acquire,
                                              memory_order_relaxed))
      return;
    if (owner && owner != me && !Alive(owner))
      atomic_compare_exchange_strong_explicit(l, &owner, 0,
                                              memory_order_relaxed,
                                              memory_order_relaxed);
    pthread_pause_np();
  }
}

static void Unlock(atomic_int *l) {
  atomic_store_explicit(l, 0, memory_order_release);
}

static void *MapFile(const char *path, size_t size, int oflags, int prot,
                     void *at, int mflags) {
  int fd = open(path, oflags | O_CLOEXEC, 0666);
  if (fd == -1)
    return 0;
  struct stat st;
  if (fstat(fd, &st) == -1 ||
      (st.st_size < (int64_t)size && ftruncate(fd, size) == -1)) {
    close(fd);
    return 0;
  }
  void *p = mmap(at, size, prot, mflags, fd, 0);
  close(fd);
  return p == MAP_FAILED ? 0 : p;
}

static struct Table *Table(void) {
  if (g_table)
    return g_table;
  pthread_mutex_lock(&g_lock);
  if (!g_table) {
    int e = errno;
    if (mkdir(DIR, 01777) != -1)
      chmod(DIR, 01777);
    errno = e;
    g_table = MapFile(DIR "/table", sizeof(struct Table), O_RDWR | O_CREAT,
                      PROT_READ | PROT_WRITE, 0, MAP_SHARED);
    if (g_table) {
      e = errno;
      chmod(DIR "/table", 0666);
      errno = e;
    }
  }
  pthread_mutex_unlock(&g_lock);
  if (!g_table)
    errno = ENOSPC;
  return g_table;
}

static void DataPath(char *buf, size_t n, int idx, int seq) {
  ksnprintf(buf, n, DIR "/%d.%d", idx, seq);
}

static bool Create(const char *path, size_t size) {
  int fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0666);
  if (fd == -1)
    return false;
  int e = errno;
  fchmod(fd, 0666);
  errno = e;
  if (ftruncate(fd, size) == -1) {
    close(fd);
    return false;
  }
  close(fd);
  return true;
}

static int64_t Now(void) {
  struct timespec ts;
  clock_gettime(CLOCK_REALTIME, &ts);
  return ts.tv_sec;
}

static bool InGroup(int gid) {
  if ((int)getegid() == gid)
    return true;
  uint32_t groups[64];
  int n = getgroups(64, groups);
  for (int i = 0; i < n; ++i)
    if ((int)groups[i] == gid)
      return true;
  return false;
}

// linux's ipcperms(): `want` of 4 to read, 2 to write
static bool Allowed(struct Seg *s, int want) {
  int uid = geteuid(), mode = s->mode;
  if (!uid)
    return true;
  if (uid == s->uid || uid == s->cuid)
    mode >>= 6;
  else if (InGroup(s->gid) || InGroup(s->cgid))
    mode >>= 3;
  return (mode & want) == want;
}

// the bits shmget() asked for, against the segment's mode
static bool Granted(struct Seg *s, int bits) {
  int uid = geteuid(), mode = s->mode;
  if (!uid)
    return true;
  if (uid == s->uid || uid == s->cuid) {
    mode >>= 6;
    bits >>= 6;
  } else if (InGroup(s->gid) || InGroup(s->cgid)) {
    mode >>= 3;
    bits >>= 3;
  }
  return (mode & bits & 7) == (bits & 7);
}

static bool Owner(struct Seg *s) {
  int uid = geteuid();
  return !uid || uid == s->uid || uid == s->cuid;
}

static int Id(struct Seg *s, int idx) {
  return idx + s->seq * IPCMNI;
}

static size_t Pages(struct Seg *s) {
  return (s->segsz + 4095) / 4096;
}

// how many are attached, the dead no longer counted
static int Attached(struct Seg *s) {
  int n = s->extra;
  for (int i = 0; i < SLOTS; ++i) {
    if (!s->at[i].pid)
      continue;
    if (!Alive(s->at[i].pid)) {
      s->at[i].pid = 0;
      s->at[i].count = 0;
      continue;
    }
    n += s->at[i].count;
  }
  return n;
}

static void Destroy(struct Seg *s, int idx) {
  char path[64];
  DataPath(path, sizeof(path), idx, s->seq);
  int e = errno;
  unlink(path);
  errno = e;
  atomic_store_explicit(&s->state, 0, memory_order_release);
}

// the segment `id` names, locked; one removed while attached is
// found when `gone` says so; 0 with errno EINVAL otherwise
static struct Seg *Get(int id, int *idx, bool gone) {
  struct Table *t = Table();
  if (!t)
    return 0;
  if (id < 0 || id % IPCMNI >= SHMMNI) {
    errno = EINVAL;
    return 0;
  }
  struct Seg *s = t->s + id % IPCMNI;
  Lock(&s->lock);
  int state = atomic_load_explicit(&s->state, memory_order_acquire);
  if (!state || (state == 2 && !gone) || s->seq != id / IPCMNI) {
    Unlock(&s->lock);
    errno = EINVAL;
    return 0;
  }
  *idx = id % IPCMNI;
  return s;
}

static void Stat(struct Seg *s, struct shmid_ds *ds) {
  memset(ds, 0, sizeof(*ds));
  ds->shm_perm.__key = s->key;
  ds->shm_perm.uid = s->uid;
  ds->shm_perm.gid = s->gid;
  ds->shm_perm.cuid = s->cuid;
  ds->shm_perm.cgid = s->cgid;
  ds->shm_perm.mode = s->mode;
  if (atomic_load_explicit(&s->state, memory_order_relaxed) == 2)
    ds->shm_perm.mode |= SHM_DEST;
  ds->shm_perm.__seq = s->seq;
  ds->shm_segsz = s->segsz;
  ds->shm_atime = s->atime;
  ds->shm_dtime = s->dtime;
  ds->shm_ctime = s->ctime;
  ds->shm_cpid = s->cpid;
  ds->shm_lpid = s->lpid;
  ds->shm_nattch = Attached(s);
}

int __shmget_emu(key_t key, size_t size, int flags) {
  struct Table *t = Table();
  if (!t)
    return -1;
  Lock(&t->lock);
  int free = -1;
  if (key != IPC_PRIVATE) {
    for (int i = 0; i < SHMMNI; ++i) {
      struct Seg *s = t->s + i;
      if (atomic_load_explicit(&s->state, memory_order_acquire) == 1 &&
          s->key == key) {
        int rc;
        if ((flags & (IPC_CREAT | IPC_EXCL)) == (IPC_CREAT | IPC_EXCL))
          rc = eexist();
        else if (size > s->segsz)
          rc = einval();
        else if (!Granted(s, flags & 0777))
          rc = eacces();
        else
          rc = Id(s, i);
        Unlock(&t->lock);
        return rc;
      }
    }
    if (!(flags & IPC_CREAT)) {
      Unlock(&t->lock);
      return enoent();
    }
  }
  if (size < SHMMIN || size > SHMMAX) {
    Unlock(&t->lock);
    return einval();
  }
  for (int i = 0; i < SHMMNI; ++i)
    if (!atomic_load_explicit(&t->s[i].state, memory_order_acquire)) {
      free = i;
      break;
    }
  if (free == -1) {
    Unlock(&t->lock);
    return enospc();
  }
  struct Seg *s = t->s + free;
  int seq = (s->seq + 1) % (INT_MAX / IPCMNI);
  if (!seq)
    seq = 1;
  char path[64];
  DataPath(path, sizeof(path), free, seq);
  unlink(path);
  if (!Create(path, Pages(&(struct Seg){.segsz = size}) * 4096)) {
    Unlock(&t->lock);
    return -1;
  }
  memset(s->at, 0, sizeof(s->at));
  s->extra = 0;
  s->seq = seq;
  s->key = key;
  s->uid = s->cuid = geteuid();
  s->gid = s->cgid = getegid();
  s->mode = flags & 0777;
  s->cpid = getpid();
  s->lpid = 0;
  s->atime = s->dtime = 0;
  s->ctime = Now();
  s->segsz = size;
  atomic_store_explicit(&s->lock, 0, memory_order_relaxed);
  atomic_store_explicit(&s->state, 1, memory_order_release);
  Unlock(&t->lock);
  return Id(s, free);
}

static void Count(struct Seg *s, int by) {
  int me = getpid();
  for (int i = 0; i < SLOTS; ++i)
    if (s->at[i].pid == me) {
      s->at[i].count += by;
      if (s->at[i].count <= 0) {
        s->at[i].pid = 0;
        s->at[i].count = 0;
      }
      return;
    }
  if (by < 0) {
    if (s->extra > 0)
      --s->extra;
    return;
  }
  for (int i = 0; i < SLOTS; ++i)
    if (!s->at[i].pid || !Alive(s->at[i].pid)) {
      s->at[i].pid = me;
      s->at[i].count = by;
      return;
    }
  s->extra += by;
}

void *__shmat_emu(int id, const void *addr, int flags) {
  int idx;
  struct Seg *s = Get(id, &idx, true);
  if (!s)
    return (void *)-1;
  if (!Allowed(s, flags & SHM_RDONLY ? 4 : 6)) {
    Unlock(&s->lock);
    return (void *)eacces();
  }
  if (addr) {
    if (flags & SHM_RND)
      addr = (void *)((uintptr_t)addr & -4096);
    else if ((uintptr_t)addr & 4095) {
      Unlock(&s->lock);
      return (void *)einval();
    }
  }
  size_t len = Pages(s) * 4096;
  char path[64];
  DataPath(path, sizeof(path), idx, s->seq);
  int prot = PROT_READ | (flags & SHM_RDONLY ? 0 : PROT_WRITE) |
             (flags & SHM_EXEC ? PROT_EXEC : 0);
  char *p = MapFile(path, len, flags & SHM_RDONLY ? O_RDONLY : O_RDWR, prot,
                    (void *)addr, MAP_SHARED | (addr ? MAP_FIXED : 0));
  if (!p) {
    Unlock(&s->lock);
    return (void *)-1;
  }
  pthread_mutex_lock(&g_lock);
  if (g_nmaps == MAPS) {
    pthread_mutex_unlock(&g_lock);
    munmap(p, len);
    Unlock(&s->lock);
    return (void *)emfile();
  }
  g_maps[g_nmaps++] = (struct Map){p, len, idx, s->seq};
  pthread_mutex_unlock(&g_lock);
  Count(s, 1);
  s->lpid = getpid();
  s->atime = Now();
  Unlock(&s->lock);
  return p;
}

int __shmdt_emu(const void *addr) {
  struct Map m;
  int found = -1;
  pthread_mutex_lock(&g_lock);
  for (int i = 0; i < g_nmaps; ++i)
    if (g_maps[i].addr == addr) {
      found = i;
      m = g_maps[i];
      g_maps[i] = g_maps[--g_nmaps];
      break;
    }
  pthread_mutex_unlock(&g_lock);
  if (found == -1)
    return einval();
  munmap(m.addr, m.len);
  int idx;
  int e = errno;
  struct Seg *s = Get(m.idx + m.seq * IPCMNI, &idx, true);
  if (!s) {
    errno = e;
    return 0;
  }
  Count(s, -1);
  s->lpid = getpid();
  s->dtime = Now();
  if (atomic_load_explicit(&s->state, memory_order_relaxed) == 2 &&
      !Attached(s))
    Destroy(s, idx);
  Unlock(&s->lock);
  return 0;
}

/**
 * The attachments a fork child inherited are its own now.
 */
void __shm_forked_xnu(void) {
  pthread_mutex_wipe_np(&g_lock);
  for (int i = 0; i < g_nmaps; ++i) {
    int idx;
    struct Seg *s = Get(g_maps[i].idx + g_maps[i].seq * IPCMNI, &idx, true);
    if (!s)
      continue;
    Count(s, 1);
    Unlock(&s->lock);
  }
}

static int MaxIndex(struct Table *t) {
  int m = 0;
  for (int i = 0; i < SHMMNI; ++i)
    if (atomic_load_explicit(&t->s[i].state, memory_order_acquire))
      m = i;
  return m;
}

int __shmctl_emu(int id, int cmd, struct shmid_ds *buf) {
  struct Table *t;
  int idx;
  struct Seg *s;
  switch (cmd) {
    case IPC_INFO: {
      if (!buf)
        return efault();
      struct shminfo *si = (struct shminfo *)buf;
      memset(si, 0, sizeof(*si));
      si->shmmax = SHMMAX;
      si->shmmin = SHMMIN;
      si->shmmni = SHMMNI;
      si->shmseg = SHMSEG;
      si->shmall = SHMALL;
      if (!(t = Table()))
        return -1;
      return MaxIndex(t);
    }
    case SHM_INFO: {
      if (!buf)
        return efault();
      struct shm_info *si = (struct shm_info *)buf;
      memset(si, 0, sizeof(*si));
      if (!(t = Table()))
        return -1;
      for (int i = 0; i < SHMMNI; ++i)
        if (atomic_load_explicit(&t->s[i].state, memory_order_acquire)) {
          ++si->used_ids;
          si->shm_tot += Pages(t->s + i);
        }
      si->shm_rss = si->shm_tot;
      return MaxIndex(t);
    }
    case SHM_STAT:
    case SHM_STAT_ANY: {
      if (!buf)
        return efault();
      if (!(t = Table()))
        return -1;
      if (id < 0 || id >= SHMMNI)
        return einval();
      s = t->s + id;
      Lock(&s->lock);
      if (!atomic_load_explicit(&s->state, memory_order_acquire)) {
        Unlock(&s->lock);
        return einval();
      }
      if (cmd == SHM_STAT && !Allowed(s, 4)) {
        Unlock(&s->lock);
        return eacces();
      }
      Stat(s, buf);
      int rc = Id(s, id);
      Unlock(&s->lock);
      return rc;
    }
    case IPC_STAT:
      if (!buf)
        return efault();
      if (!(s = Get(id, &idx, true)))
        return -1;
      if (!Allowed(s, 4)) {
        Unlock(&s->lock);
        return eacces();
      }
      Stat(s, buf);
      Unlock(&s->lock);
      return 0;
    case IPC_SET:
      if (!buf)
        return efault();
      if (!(s = Get(id, &idx, true)))
        return -1;
      if (!Owner(s)) {
        Unlock(&s->lock);
        return eperm();
      }
      s->uid = buf->shm_perm.uid;
      s->gid = buf->shm_perm.gid;
      s->mode = buf->shm_perm.mode & 0777;
      s->ctime = Now();
      Unlock(&s->lock);
      return 0;
    case IPC_RMID:
      if (!(s = Get(id, &idx, true)))
        return -1;
      if (!Owner(s)) {
        Unlock(&s->lock);
        return eperm();
      }
      if (!Attached(s))
        Destroy(s, idx);
      else
        atomic_store_explicit(&s->state, 2, memory_order_release);
      Unlock(&s->lock);
      return 0;
    case SHM_LOCK:
    case SHM_UNLOCK:
      if (!(s = Get(id, &idx, true)))
        return -1;
      Unlock(&s->lock);
      return 0;
    default:
      return einval();
  }
}
