// SysV semaphores on windows, which has none: linux's semantics and
// limits, kept in a shared file under /tmp the way sysvmsg.c keeps its
// queues. the file holds a table of every set, a pool their semaphores
// are cut from, who is waiting on what (for GETNCNT and GETZCNT), and
// the SEM_UNDO adjustments of each process, which are applied once the
// process is found dead. the table is the system's namespace, so the
// permission bits are checked here, which is no security boundary
#include "libc/atomic.h"
#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/struct/timespec.h"
#include "libc/calls/sysvipc.h"
#include "libc/cosmo.h"
#include "libc/cosmotime.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/weaken.h"
#include "libc/limits.h"
#include "libc/mem/mem.h"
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

#define GETPID       11
#define GETVAL       12
#define GETALL       13
#define GETNCNT      14
#define GETZCNT      15
#define SETVAL       16
#define SETALL       17
#define SEM_STAT     18
#define SEM_INFO     19
#define SEM_STAT_ANY 20
#define SEM_UNDO     0x1000

// linux's defaults
#define SEMMSL 32000
#define SEMMNI 32000
#define SEMMNS 1024000000
#define SEMOPM 500
#define SEMVMX 32767
#define SEMAEM 32767
#define SEMUME 500
#define SEMUSZ 20
#define SEMMAP SEMMNS
#define SEMMNU SEMMNS
#define IPCMNI 32768

#define DIR     "/tmp/.ape-sysvsem"
#define POOL    262144  // semaphores of every set together
#define WAITERS 4096
#define UNDOS   4096

struct Sem {
  int16_t val;
  int16_t pad;
  int pid;  // the last to change it
};

struct Set {
  atomic_int state;   // 0 free, 1 live
  atomic_int lock;    // the pid holding it, 0 none
  atomic_int change;  // bumped when values change or the set goes
  int seq;            // the id is the index plus this times IPCMNI
  int key;
  int uid, gid, cuid, cgid, mode;
  int64_t otime, ctime;
  int nsems;
  int base;  // where its semaphores are in the pool
};

// a thread blocked in semop(), on the first operation that blocked it
struct Waiter {
  atomic_int pid;  // 0 free
  int id;
  int num;
  bool zero;  // waiting for zero rather than to decrease
};

struct Undo {
  atomic_int pid;  // 0 free
  int id;
  int num;
  int adj;
};

struct Table {
  atomic_int lock;  // for making and removing sets, and the pool
  int hint;         // where to look for a free set first
  int poolnext;     // where the pool is free from, unless it wrapped
  struct Set s[SEMMNI];
  struct Waiter w[WAITERS];
  struct Undo u[UNDOS];
  struct Sem pool[POOL];
};

static struct Table *g_table;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;

static bool Alive(int pid) {
  int e = errno;
  int64_t h = OpenProcess(kNtSynchronize, false, pid);
  bool r = h && WaitForSingleObject(h, 0) != 0;
  if (h)
    CloseHandle(h);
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

static void *MapFile(const char *path, size_t size) {
  int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0666);
  if (fd == -1)
    return 0;
  fchmod(fd, 0666);
  struct stat st;
  if (fstat(fd, &st) == -1 || (st.st_size < (int64_t)size &&
                               ftruncate(fd, size) == -1)) {
    close(fd);
    return 0;
  }
  void *p = mmap(0, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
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
    g_table = MapFile(DIR "/table", sizeof(struct Table));
  }
  pthread_mutex_unlock(&g_lock);
  if (!g_table)
    errno = ENOSPC;
  return g_table;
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
static bool Allowed(struct Set *s, int want) {
  int uid = geteuid(), mode = s->mode;
  if (!uid)
    return true;
  if (uid == s->uid || uid == s->cuid)
    mode >>= 6;
  else if (InGroup(s->gid) || InGroup(s->cgid))
    mode >>= 3;
  return (mode & want) == want;
}

// the bits semget() asked for, against the set's mode
static bool Granted(struct Set *s, int bits) {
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

static bool Owner(struct Set *s) {
  int uid = geteuid();
  return !uid || uid == s->uid || uid == s->cuid;
}

static int Id(struct Set *s, int idx) {
  return idx + s->seq * IPCMNI;
}

static struct Sem *Sems(struct Set *s) {
  return g_table->pool + s->base;
}

static void Changed(struct Set *s) {
  atomic_fetch_add_explicit(&s->change, 1, memory_order_release);
  cosmo_futex_wake(&s->change, INT_MAX, PTHREAD_PROCESS_SHARED);
}

// the adjustments of the dead go back into the set, the way linux's
// exit_sem() puts them back as the process exits
static void Undead(struct Set *s, int id) {
  struct Undo *u = g_table->u;
  bool any = false;
  for (int i = 0; i < UNDOS; ++i) {
    int pid = atomic_load_explicit(&u[i].pid, memory_order_acquire);
    if (!pid || u[i].id != id || Alive(pid))
      continue;
    if (u[i].num < s->nsems) {
      struct Sem *m = Sems(s) + u[i].num;
      int v = m->val + u[i].adj;
      m->val = v < 0 ? 0 : v > SEMVMX ? SEMVMX : v;
      m->pid = pid;
      any = true;
    }
    atomic_store_explicit(&u[i].pid, 0, memory_order_release);
  }
  if (any)
    Changed(s);
}

// forgets the adjustments of a set, or of one semaphore (num >= 0)
static void Unadjust(int id, int num) {
  struct Undo *u = g_table->u;
  for (int i = 0; i < UNDOS; ++i)
    if (atomic_load_explicit(&u[i].pid, memory_order_acquire) &&
        u[i].id == id && (num < 0 || u[i].num == num))
      atomic_store_explicit(&u[i].pid, 0, memory_order_release);
}

// the live set `id` names, locked, or 0 with errno EINVAL
static struct Set *Get(int id, int *idx) {
  struct Table *t = Table();
  if (!t)
    return 0;
  if (id < 0 || id % IPCMNI >= SEMMNI) {
    errno = EINVAL;
    return 0;
  }
  struct Set *s = t->s + id % IPCMNI;
  Lock(&s->lock);
  if (atomic_load_explicit(&s->state, memory_order_acquire) != 1 ||
      s->seq != id / IPCMNI) {
    Unlock(&s->lock);
    errno = EINVAL;
    return 0;
  }
  *idx = id % IPCMNI;
  Undead(s, id);
  return s;
}

// a run of n free semaphores in the pool, with the table locked
static int Carve(struct Table *t, int n) {
  if (t->poolnext + n <= POOL) {
    int at = t->poolnext;
    t->poolnext += n;
    return at;
  }
  // wrapped: what the live sets don't hold, first fit
  static uint64_t used[POOL / 64];
  bzero(used, sizeof(used));
  for (int i = 0; i < SEMMNI; ++i)
    if (atomic_load_explicit(&t->s[i].state, memory_order_acquire))
      for (int j = 0; j < t->s[i].nsems; ++j) {
        int k = t->s[i].base + j;
        used[k / 64] |= 1ull << (k % 64);
      }
  for (int at = 0, run = 0; at < POOL; ++at) {
    if (used[at / 64] & (1ull << (at % 64))) {
      run = 0;
    } else if (++run == n) {
      t->poolnext = at + 1;
      return at + 1 - n;
    }
  }
  return -1;
}

int __semget_emu(key_t key, int nsems, int flags) {
  if (nsems < 0 || nsems > SEMMSL)
    return einval();
  struct Table *t = Table();
  if (!t)
    return -1;
  int rc;
  BLOCK_SIGNALS;
  Lock(&t->lock);
  int idx = -1, unused = -1;
  if (key != IPC_PRIVATE)
    for (int i = 0; i < SEMMNI; ++i)
      if (atomic_load_explicit(&t->s[i].state, memory_order_acquire) == 1 &&
          t->s[i].key == key) {
        idx = i;
        break;
      }
  if (idx != -1) {
    struct Set *s = t->s + idx;
    if ((flags & IPC_CREAT) && (flags & IPC_EXCL))
      rc = eexist();
    else if (!Granted(s, flags & 0777))
      rc = eacces();
    else if (nsems > s->nsems)
      rc = einval();
    else
      rc = Id(s, idx);
  } else if (key != IPC_PRIVATE && !(flags & IPC_CREAT)) {
    rc = enoent();
  } else if (!nsems) {
    rc = einval();
  } else {
    for (int j = 0; j < SEMMNI; ++j) {
      int i = (t->hint + j) % SEMMNI;
      if (!atomic_load_explicit(&t->s[i].state, memory_order_acquire)) {
        unused = i;
        break;
      }
    }
    int base;
    if (unused == -1 || (base = Carve(t, nsems)) == -1) {
      rc = enospc();
    } else {
      struct Set *s = t->s + unused;
      t->hint = unused + 1;
      s->seq = (s->seq + 1) % (INT_MAX / IPCMNI);
      s->key = key;
      s->uid = s->cuid = geteuid();
      s->gid = s->cgid = getegid();
      s->mode = flags & 0777;
      s->otime = 0;
      s->ctime = Now();
      s->nsems = nsems;
      s->base = base;
      bzero(Sems(s), nsems * sizeof(struct Sem));
      Unadjust(Id(s, unused), -1);
      atomic_store_explicit(&s->state, 1, memory_order_release);
      rc = Id(s, unused);
    }
  }
  Unlock(&t->lock);
  ALLOW_SIGNALS;
  return rc;
}

// whether every operation can be done at once, which they then are;
// 1 with the one that has to wait in *block, or -1 with errno ERANGE
static int Try(struct Set *s, const struct sembuf *ops, size_t n,
               int16_t *vals, int *block) {
  struct Sem *m = Sems(s);
  for (size_t i = 0; i < n; ++i)
    vals[i] = m[ops[i].sem_num].val;
  // the operations apply in order, a semaphore named twice seeing what
  // the first did, so they're tried on a copy of what they touch
  for (size_t i = 0; i < n; ++i) {
    int num = ops[i].sem_num, op = ops[i].sem_op;
    int v = m[num].val;
    for (size_t j = 0; j < i; ++j)
      if (ops[j].sem_num == num)
        v = vals[j];
    int r = v + op;
    if (op < 0 && r < 0) {
      *block = i;
      return 1;
    }
    if (!op && v) {
      *block = i;
      return 1;
    }
    if (r > SEMVMX) {
      errno = ERANGE;
      return -1;
    }
    vals[i] = r;
  }
  int me = getpid();
  for (size_t i = 0; i < n; ++i) {
    m[ops[i].sem_num].val = vals[i];
    m[ops[i].sem_num].pid = me;
  }
  return 0;
}

static int Adjust(int id, const struct sembuf *ops, size_t n) {
  struct Undo *u = g_table->u;
  int me = getpid();
  for (size_t i = 0; i < n; ++i) {
    if (!(ops[i].sem_flg & SEM_UNDO) || !ops[i].sem_op)
      continue;
    int slot = -1;
    for (int k = 0; k < UNDOS; ++k)
      if (atomic_load_explicit(&u[k].pid, memory_order_acquire) == me &&
          u[k].id == id && u[k].num == ops[i].sem_num) {
        slot = k;
        break;
      }
    if (slot == -1)
      for (int k = 0; k < UNDOS; ++k) {
        int zero = 0;
        if (atomic_compare_exchange_strong_explicit(
                &u[k].pid, &zero, me, memory_order_acquire,
                memory_order_relaxed)) {
          u[k].id = id;
          u[k].num = ops[i].sem_num;
          u[k].adj = 0;
          slot = k;
          break;
        }
      }
    if (slot == -1)
      return enomem();
    u[slot].adj -= ops[i].sem_op;
  }
  return 0;
}

static struct Waiter *Enlist(int id, int num, bool zero) {
  struct Waiter *w = g_table->w;
  int me = getpid();
  for (int k = 0; k < WAITERS; ++k) {
    int free = 0;
    if (atomic_compare_exchange_strong_explicit(&w[k].pid, &free, me,
                                                memory_order_acquire,
                                                memory_order_relaxed)) {
      w[k].id = id;
      w[k].num = num;
      w[k].zero = zero;
      return w + k;
    }
  }
  return 0;
}

static void Unlist(struct Waiter *w) {
  if (w)
    atomic_store_explicit(&w->pid, 0, memory_order_release);
}

// how many live threads wait on semaphore num of set id
static int Waiting(int id, int num, bool zero) {
  struct Waiter *w = g_table->w;
  int n = 0;
  for (int k = 0; k < WAITERS; ++k) {
    int pid = atomic_load_explicit(&w[k].pid, memory_order_acquire);
    if (!pid || w[k].id != id || w[k].num != num || w[k].zero != zero)
      continue;
    if (Alive(pid)) {
      ++n;
    } else {
      atomic_store_explicit(&w[k].pid, 0, memory_order_release);
    }
  }
  return n;
}

// gives up the lock until the set changes, a slice passes, or a signal
// comes; returns 0 locked to look again, or -1 unlocked with errno
// EIDRM or EINTR. semop() isn't restarted after a handler on linux
static int Wait(struct Set *s, int id, sigset_t m, struct timespec deadline) {
  int seen = atomic_load_explicit(&s->change, memory_order_acquire);
  Unlock(&s->lock);
  struct timespec until =
      timespec_add(timespec_mono(), timespec_frommillis(100));
  if (timespec_cmp(deadline, until) < 0)
    until = deadline;
  int rc = __sigcheck(m, false);
  if (!rc)
    cosmo_futex_wait(&s->change, seen, PTHREAD_PROCESS_SHARED,
                     CLOCK_MONOTONIC, &until);
  int idx;
  if (!Get(id, &idx))
    return eidrm();
  if (rc == -1) {
    Unlock(&s->lock);
    return -1;
  }
  return 0;
}

// the operations copied in, and room for what Try() works out
struct Scratch {
  struct sembuf ops[SEMOPM];
  int16_t vals[SEMOPM];
};

static int SemTimedOp(int id, struct sembuf *uops, size_t nops,
                      const struct timespec *timeout, struct Scratch *x);

int __semtimedop_emu(int id, struct sembuf *uops, size_t nops,
                     const struct timespec *timeout) {
  if (!nops)
    return einval();
  if (nops > SEMOPM)
    return e2big();
  if (kisdangerous(uops) || (timeout && kisdangerous(timeout)))
    return efault();
  struct Scratch *x;
  if (!_weaken(malloc) || !(x = _weaken(malloc)(sizeof(*x))))
    return enomem();
  int rc = SemTimedOp(id, uops, nops, timeout, x);
  _weaken(free)(x);
  return rc;
}

static int SemTimedOp(int id, struct sembuf *uops, size_t nops,
                      const struct timespec *timeout, struct Scratch *x) {
  struct sembuf *ops = x->ops;
  memcpy(ops, uops, nops * sizeof(*ops));
  struct timespec deadline = timespec_max;
  if (timeout) {
    if (timeout->tv_sec < 0 || timeout->tv_nsec < 0 ||
        timeout->tv_nsec >= 1000000000)
      return einval();
    deadline = timespec_add(timespec_mono(), *timeout);
  }
  int max = 0;
  bool alter = false;
  for (size_t i = 0; i < nops; ++i) {
    if (ops[i].sem_num > max)
      max = ops[i].sem_num;
    if (ops[i].sem_op)
      alter = true;
  }
  int idx, rc;
  struct Set *s;
  sigset_t m = __sig_block();
  if (!(s = Get(id, &idx))) {
    rc = -1;
    goto Done;
  }
  if (max >= s->nsems) {
    rc = efbig();
    goto DoneLocked;
  }
  if (!Allowed(s, alter ? 2 : 4)) {
    rc = eacces();
    goto DoneLocked;
  }
  for (;;) {
    int block;
    if ((rc = Try(s, ops, nops, x->vals, &block)) == -1)
      goto DoneLocked;
    if (!rc) {
      if ((rc = Adjust(id, ops, nops)) == -1)
        goto DoneLocked;
      s->otime = Now();
      Changed(s);
      goto DoneLocked;
    }
    if ((ops[block].sem_flg & IPC_NOWAIT) ||
        timespec_cmp(timespec_mono(), deadline) >= 0) {
      rc = eagain();
      goto DoneLocked;
    }
    struct Waiter *w = Enlist(id, ops[block].sem_num, !ops[block].sem_op);
    rc = Wait(s, id, m, deadline);
    Unlist(w);
    if (rc == -1)
      goto Done;
  }
DoneLocked:
  Unlock(&s->lock);
Done:
  __sig_unblock(m);
  return rc;
}

static void Stat(struct Set *s, int idx, struct semid_ds *ds) {
  bzero(ds, sizeof(*ds));
  ds->sem_perm.__key = s->key;
  ds->sem_perm.uid = s->uid;
  ds->sem_perm.gid = s->gid;
  ds->sem_perm.cuid = s->cuid;
  ds->sem_perm.cgid = s->cgid;
  ds->sem_perm.mode = s->mode;
  ds->sem_perm.__seq = s->seq;
  ds->sem_otime = s->otime;
  ds->sem_ctime = s->ctime;
  ds->sem_nsems = s->nsems;
}

static int Info(int cmd, struct seminfo *info) {
  struct Table *t = Table();
  if (!t)
    return -1;
  bzero(info, sizeof(*info));
  info->semmap = SEMMAP;
  info->semmni = SEMMNI;
  info->semmns = SEMMNS;
  info->semmnu = SEMMNU;
  info->semmsl = SEMMSL;
  info->semopm = SEMOPM;
  info->semume = SEMUME;
  info->semusz = SEMUSZ;
  info->semvmx = SEMVMX;
  info->semaem = SEMAEM;
  int top = 0, sets = 0, sems = 0;
  for (int i = 0; i < SEMMNI; ++i) {
    struct Set *s = t->s + i;
    if (atomic_load_explicit(&s->state, memory_order_acquire) != 1)
      continue;
    top = i;
    ++sets;
    sems += s->nsems;
  }
  if (cmd == SEM_INFO) {
    info->semusz = sets;
    info->semaem = sems;
  }
  return top;
}

int __semctl_emu(int id, int num, int cmd, unsigned long arg) {
  if (cmd == IPC_INFO || cmd == SEM_INFO) {
    if (kisdangerous((void *)arg))
      return efault();
    return Info(cmd, (struct seminfo *)arg);
  }
  struct Table *t = Table();
  if (!t)
    return -1;
  int idx, rc;
  struct Set *s;
  BLOCK_SIGNALS;
  if (cmd == SEM_STAT || cmd == SEM_STAT_ANY) {
    // by index, answered with the id
    if (id < 0 || id >= SEMMNI) {
      rc = einval();
    } else {
      s = t->s + id;
      Lock(&s->lock);
      if (atomic_load_explicit(&s->state, memory_order_acquire) != 1) {
        rc = einval();
      } else if (cmd == SEM_STAT && !Allowed(s, 4)) {
        rc = eacces();
      } else if (kisdangerous((void *)arg)) {
        rc = efault();
      } else {
        Stat(s, id, (struct semid_ds *)arg);
        rc = Id(s, id);
      }
      Unlock(&s->lock);
    }
  } else if (!(s = Get(id, &idx))) {
    rc = -1;
  } else {
    struct Sem *m = Sems(s);
    unsigned short *vals = (unsigned short *)arg;
    switch (cmd) {
      case IPC_STAT:
        if (!Allowed(s, 4)) {
          rc = eacces();
        } else if (kisdangerous((void *)arg)) {
          rc = efault();
        } else {
          Stat(s, idx, (struct semid_ds *)arg);
          rc = 0;
        }
        break;
      case IPC_SET:
        if (kisdangerous((void *)arg)) {
          rc = efault();
        } else if (!Owner(s)) {
          rc = eperm();
        } else {
          const struct semid_ds *ds = (const struct semid_ds *)arg;
          s->uid = ds->sem_perm.uid;
          s->gid = ds->sem_perm.gid;
          s->mode = ds->sem_perm.mode & 0777;
          s->ctime = Now();
          Changed(s);
          rc = 0;
        }
        break;
      case IPC_RMID:
        if (!Owner(s)) {
          rc = eperm();
        } else {
          Unadjust(id, -1);
          atomic_store_explicit(&s->state, 0, memory_order_release);
          Changed(s);
          rc = 0;
        }
        break;
      case GETVAL:
      case GETPID:
      case GETNCNT:
      case GETZCNT:
        if (num < 0 || num >= s->nsems) {
          rc = einval();
        } else if (!Allowed(s, 4)) {
          rc = eacces();
        } else if (cmd == GETVAL) {
          rc = m[num].val;
        } else if (cmd == GETPID) {
          rc = m[num].pid;
        } else {
          rc = Waiting(id, num, cmd == GETZCNT);
        }
        break;
      case GETALL:
        if (!Allowed(s, 4)) {
          rc = eacces();
        } else if (kisdangerous(vals)) {
          rc = efault();
        } else {
          for (int i = 0; i < s->nsems; ++i)
            vals[i] = m[i].val;
          rc = 0;
        }
        break;
      case SETVAL: {
        int v = (int)arg;
        if (num < 0 || num >= s->nsems) {
          rc = einval();
        } else if (!Allowed(s, 2)) {
          rc = eacces();
        } else if (v < 0 || v > SEMVMX) {
          rc = erange();
        } else {
          m[num].val = v;
          m[num].pid = getpid();
          Unadjust(id, num);
          s->ctime = Now();
          Changed(s);
          rc = 0;
        }
        break;
      }
      case SETALL:
        if (!Allowed(s, 2)) {
          rc = eacces();
        } else if (kisdangerous(vals)) {
          rc = efault();
        } else {
          rc = 0;
          for (int i = 0; i < s->nsems; ++i)
            if (vals[i] > SEMVMX)
              rc = erange();
          if (!rc) {
            int me = getpid();
            for (int i = 0; i < s->nsems; ++i) {
              m[i].val = vals[i];
              m[i].pid = me;
            }
            Unadjust(id, -1);
            s->ctime = Now();
            Changed(s);
          }
        }
        break;
      default:
        rc = einval();
        break;
    }
    Unlock(&s->lock);
  }
  ALLOW_SIGNALS;
  return rc;
}
