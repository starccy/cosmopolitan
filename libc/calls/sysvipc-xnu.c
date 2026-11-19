#include "libc/calls/calls.h"
#include "libc/calls/struct/timespec.h"
#include "libc/cosmotime.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/calls/sysvipc.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/atomic.h"
#include "libc/macros.h"
#include "libc/mem/alloca.h"
#include "libc/str/str.h"
#include "libc/calls/ipc.h"
#include "libc/sysv/errfuns.h"
#include "libc/thread/thread.h"

// System V semaphores on xnu, with linux's interface: the kernel has
// them with the same calls, keys and flags, but its own record
// layouts, semctl command numbers and limits, and no semtimedop().
// linux's limits are the ones a program sees (SEMMSL 32000 of a set,
// SEMMNI 32000 sets), its command numbers go to xnu's, its semid_ds is
// built from xnu's. shared memory is sysvshm.c's, in files

struct ipc_perm_xnu {
  uint32_t uid, gid, cuid, cgid;
  uint16_t mode, seq;
  int32_t key;
};

// the kernel's user64_semid_ds, which is packed to four bytes: 72 bytes,
// the times straddling eight-byte boundaries, so they're read in halves
struct semid_ds_xnu {
  struct ipc_perm_xnu perm;  // 0
  int32_t base;              // 24
  uint16_t nsems;            // 28
  uint16_t pad0;             // 30
  uint32_t otime_lo;         // 32
  int32_t otime_hi;          // 36
  int32_t pad1;              // 40
  uint32_t ctime_lo;         // 44
  int32_t ctime_hi;          // 48
  int32_t pad2;              // 52
  int32_t pad3[4];           // 56
};
_Static_assert(sizeof(struct semid_ds_xnu) == 72, "user64_semid_ds");

#define SEMMSL_LINUX 32000
#define SEMMNI_LINUX 32000

// xnu keeps its own state bits in the mode (SEM_ALLOC 0x1000), which
// linux never shows: the permission bits
static void perm2linux(struct ipc_perm *l, const struct ipc_perm_xnu *x) {
  memset(l, 0, sizeof(*l));
  l->__key = x->key;
  l->uid = x->uid;
  l->gid = x->gid;
  l->cuid = x->cuid;
  l->cgid = x->cgid;
  l->mode = x->mode & 0777;
  l->__seq = x->seq;
}

static void perm2xnu(struct ipc_perm_xnu *x, const struct ipc_perm *l) {
  memset(x, 0, sizeof(*x));
  x->uid = l->uid;
  x->gid = l->gid;
  x->mode = l->mode & 0777;
}

static void sem2linux(struct semid_ds *l, const struct semid_ds_xnu *x) {
  memset(l, 0, sizeof(*l));
  perm2linux(&l->sem_perm, &x->perm);
  l->sem_otime = (int64_t)((uint64_t)x->otime_lo | (uint64_t)x->otime_hi << 32);
  l->sem_ctime = (int64_t)((uint64_t)x->ctime_lo | (uint64_t)x->ctime_hi << 32);
  l->sem_nsems = x->nsems;
}

// the sets this process made, for linux's SEM_STAT by index (xnu's id
// is index | seq << 16) and the count IPC_INFO returns
static struct {
  pthread_mutex_t lock;
  int n;      // the ids kept, up to the table's size
  int total;  // the sets alive, however many
  int ids[1024];
} g_sems = {PTHREAD_MUTEX_INITIALIZER};

static void sem_made(int id) {
  pthread_mutex_lock(&g_sems.lock);
  g_sems.total++;
  if (g_sems.n < (int)ARRAYLEN(g_sems.ids))
    g_sems.ids[g_sems.n++] = id;
  pthread_mutex_unlock(&g_sems.lock);
}

static void sem_gone(int id) {
  pthread_mutex_lock(&g_sems.lock);
  if (g_sems.total > 0)
    g_sems.total--;
  for (int i = 0; i < g_sems.n; i++)
    if (g_sems.ids[i] == id) {
      g_sems.ids[i] = g_sems.ids[--g_sems.n];
      break;
    }
  pthread_mutex_unlock(&g_sems.lock);
}

static int sem_count(void) {
  pthread_mutex_lock(&g_sems.lock);
  int n = g_sems.total;
  pthread_mutex_unlock(&g_sems.lock);
  return n;
}

static int sem_max_index(void) {
  int m = 0;
  pthread_mutex_lock(&g_sems.lock);
  for (int i = 0; i < g_sems.n; i++)
    if ((g_sems.ids[i] & 0xffff) > m)
      m = g_sems.ids[i] & 0xffff;
  pthread_mutex_unlock(&g_sems.lock);
  return m;
}

static int sem_by_index(int index) {
  int id = -1;
  pthread_mutex_lock(&g_sems.lock);
  for (int i = 0; i < g_sems.n; i++)
    if ((g_sems.ids[i] & 0xffff) == index)
      id = g_sems.ids[i];
  pthread_mutex_unlock(&g_sems.lock);
  return id;
}

int __semget_xnu(key_t key, int nsems, int flags) {
  if (nsems < 0 || nsems > SEMMSL_LINUX)
    return einval();
  if (sem_count() >= SEMMNI_LINUX)
    return enospc();
  int rc = sys_semget(key, nsems, flags);
  if (rc != -1)
    sem_made(rc);
  return rc;
}

int __semctl_xnu(int id, int num, int cmd, unsigned long arg) {
  struct semid_ds_xnu x;
  int xcmd;
  switch (cmd) {
    case 0:  // IPC_RMID
      if (!sys_semctl(id, num, 0, 0)) {
        sem_gone(id);
        return 0;
      }
      return -1;
    case 2: {  // IPC_STAT
      struct semid_ds *l = (struct semid_ds *)arg;
      if (!l)
        return efault();
      if (sys_semctl(id, num, 2, (unsigned long)&x) == -1)
        return -1;
      sem2linux(l, &x);
      return 0;
    }
    case 1: {  // IPC_SET: xnu reads the owner and the mode, nothing else
      struct semid_ds *l = (struct semid_ds *)arg;
      if (!l)
        return efault();
      memset(&x, 0, sizeof(x));
      perm2xnu(&x.perm, &l->sem_perm);
      return sys_semctl(id, num, 1, (unsigned long)&x);
    }
    case 3:     // IPC_INFO
    case 19: {  // SEM_INFO: linux's limits; the highest index in use
      struct seminfo *si = (struct seminfo *)arg;
      if (!si)
        return efault();
      memset(si, 0, sizeof(*si));
      si->semmap = 1024000000;
      si->semmni = SEMMNI_LINUX;
      si->semmns = 1024000000;
      si->semmnu = 1024000000;
      si->semmsl = SEMMSL_LINUX;
      si->semopm = 500;
      si->semume = 500;
      si->semusz = cmd == 19 ? sem_count() : 20;
      si->semvmx = 32767;
      si->semaem = 32767;
      return sem_max_index();
    }
    case 20:  // SEM_STAT_ANY: the kernel reads a set only with permission
      return einval();
    case 18: {  // SEM_STAT: the set at an index, of the ones made here
      struct semid_ds *l = (struct semid_ds *)arg;
      int sid = sem_by_index(id);
      if (sid == -1)
        return einval();
      if (!l)
        return efault();
      if (sys_semctl(sid, 0, 2, (unsigned long)&x) == -1)
        return -1;
      sem2linux(l, &x);
      return sid;
    }
    case 11:  // GETPID
      xcmd = 4;
      break;
    case 12:  // GETVAL
      xcmd = 5;
      break;
    case 13:  // GETALL
      xcmd = 6;
      break;
    case 14:  // GETNCNT
      xcmd = 3;
      break;
    case 15:  // GETZCNT
      xcmd = 7;
      break;
    case 16:  // SETVAL
      xcmd = 8;
      break;
    case 17:  // SETALL
      xcmd = 9;
      break;
    default:
      return einval();
  }
  return sys_semctl(id, num, xcmd, arg);
}

/**
 * semop() on xnu, which takes an empty list where linux says EINVAL.
 */
int __semop_xnu(int id, struct sembuf *ops, size_t nops) {
  if (!nops)
    return einval();
  if (nops > 500)
    return e2big();
  // a wait for zero needs read permission on linux, which xnu doesn't
  // ask for; IPC_STAT asks for the same permission
  for (size_t i = 0; i < nops; i++)
    if (!ops[i].sem_op) {
      struct semid_ds_xnu x;
      int e = errno;
      if (sys_semctl(id, 0, 2, (unsigned long)&x) == -1 && errno == EACCES)
        return -1;
      errno = e;
      break;
    }
  return sys_semop(id, ops, nops);
}

/**
 * semtimedop() on xnu, which hasn't got it: the operation is tried
 * without waiting until the timeout is up, with the waits between
 * tries doubling from a millisecond.
 */
int __semtimedop_xnu(int id, struct sembuf *ops, size_t nops,
                     const struct timespec *timeout) {
  if (!nops)
    return einval();
  if (!timeout)
    return sys_semop(id, ops, nops);
  if (timeout->tv_sec < 0 || timeout->tv_nsec < 0 || timeout->tv_nsec > 999999999)
    return einval();
  if (nops > 500)
    return e2big();
  struct sembuf *copy = alloca(nops * sizeof(*copy));
  memcpy(copy, ops, nops * sizeof(*copy));
  for (size_t i = 0; i < nops; i++)
    copy[i].sem_flg |= IPC_NOWAIT;
  struct timespec deadline = timespec_add(timespec_real(), *timeout);
  long ms = 1;
  for (;;) {
    int rc = sys_semop(id, copy, nops);
    if (rc != -1 || errno != EAGAIN)
      return rc;
    struct timespec now = timespec_real();
    if (timespec_cmp(now, deadline) >= 0)
      return eagain();
    struct timespec left = timespec_sub(deadline, now);
    struct timespec nap = timespec_frommillis(ms);
    if (timespec_cmp(nap, left) > 0)
      nap = left;
    if (nanosleep(&nap, 0) == -1 && errno == EINTR)
      return -1;
    if (ms < 20)
      ms *= 2;
  }
}
