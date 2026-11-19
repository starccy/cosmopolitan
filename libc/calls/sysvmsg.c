// SysV message queues where the host has none we can use: xnu's hold
// 2048 bytes a queue, 40 queues in all, and none of that can be raised.
// these are linux's, with its limits, kept in shared files under /tmp:
// a table of every queue, and a file of messages per queue. the table
// is the system's namespace, so its files are open to every user and
// the permission bits are checked here, which is no security boundary;
// only programs of ours see these queues
#include "libc/atomic.h"
#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/struct/timespec.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/calls/sysvipc.h"
#include "libc/cosmo.h"
#include "libc/cosmotime.h"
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
#include "libc/thread/tls.h"

#define MSG_NOERROR  010000
#define MSG_EXCEPT   020000
#define MSG_COPY     040000
#define MSG_STAT     11
#define MSG_INFO     12
#define MSG_STAT_ANY 13

// linux's defaults
#define MSGMAX 8192
#define MSGMNB 16384
#define MSGMNI 32000
#define MSGSSZ 16
#define MSGTQL MSGMNB
#define MSGPOOL (MSGMNI * MSGMNB / 1024)
#define MSGMAP  MSGMNB
#define MSGSEG  0xffff
#define IPCMNI  32768

#define DIR "/tmp/.ape-sysvmsg"

struct Queue {
  atomic_int state;   // 0 free, 1 live
  atomic_int lock;    // the pid holding it, 0 none
  atomic_int change;  // bumped by whatever a waiter waits for
  int seq;            // the id is the index plus this times IPCMNI
  int key;
  int uid, gid, cuid, cgid, mode;
  int lspid, lrpid;
  int64_t stime, rtime, ctime;
  uint64_t cbytes, qnum, qbytes;
  uint32_t cap;   // size of the message file
  uint32_t used;  // its bytes taken
};

struct Table {
  atomic_int lock;  // for making and removing queues
  struct Queue q[MSGMNI];
};

// a message in the file: its header, then its text to the next 8 bytes
struct Rec {
  int64_t mtype;
  uint32_t len;
  uint32_t pad;
};

static struct Table *g_table;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;

// the message files this process has mapped
static struct {
  int idx, seq;
  uint32_t cap;
  char *p;
} g_maps[16];
static unsigned g_mapnext;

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

static void DataPath(char *buf, size_t n, int idx, int seq) {
  ksnprintf(buf, n, DIR "/%d.%d", idx, seq);
}

// the messages of queue `idx`, mapped for at least its current size
static char *Data(struct Queue *q, int idx) {
  pthread_mutex_lock(&g_lock);
  char *p = 0;
  int slot = -1;
  for (int i = 0; i < 16; ++i)
    if (g_maps[i].p && g_maps[i].idx == idx && g_maps[i].seq == q->seq) {
      if (g_maps[i].cap >= q->cap) {
        p = g_maps[i].p;
        goto Done;
      }
      slot = i;  // grown since
    }
  if (slot == -1)
    slot = g_mapnext++ % 16;
  if (g_maps[slot].p)
    munmap(g_maps[slot].p, g_maps[slot].cap);
  g_maps[slot].p = 0;
  char path[64];
  DataPath(path, sizeof(path), idx, q->seq);
  if ((p = MapFile(path, q->cap))) {
    g_maps[slot].idx = idx;
    g_maps[slot].seq = q->seq;
    g_maps[slot].cap = q->cap;
    g_maps[slot].p = p;
  }
Done:
  pthread_mutex_unlock(&g_lock);
  return p;
}

static uint32_t CapFor(uint64_t qbytes) {
  // as many empty messages as bytes, each a header and padding
  uint64_t n = qbytes * (sizeof(struct Rec) + 8) + qbytes + 4096;
  return n > UINT32_MAX ? UINT32_MAX : (n + 4095) & -4096;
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
static bool Allowed(struct Queue *q, int want) {
  int uid = geteuid(), mode = q->mode;
  if (!uid)
    return true;
  if (uid == q->uid || uid == q->cuid)
    mode >>= 6;
  else if (InGroup(q->gid) || InGroup(q->cgid))
    mode >>= 3;
  return (mode & want) == want;
}

static bool Owner(struct Queue *q) {
  int uid = geteuid();
  return !uid || uid == q->uid || uid == q->cuid;
}

// the live queue `id` names, locked, or 0 with errno EINVAL
static struct Queue *Get(int id, int *idx) {
  struct Table *t = Table();
  if (!t)
    return 0;
  if (id < 0 || id % IPCMNI >= MSGMNI) {
    errno = EINVAL;
    return 0;
  }
  struct Queue *q = t->q + id % IPCMNI;
  Lock(&q->lock);
  if (atomic_load_explicit(&q->state, memory_order_acquire) != 1 ||
      q->seq != id / IPCMNI) {
    Unlock(&q->lock);
    errno = EINVAL;
    return 0;
  }
  *idx = id % IPCMNI;
  return q;
}

static int Id(struct Queue *q, int idx) {
  return idx + q->seq * IPCMNI;
}

int __msgget_emu(key_t key, int flags) {
  struct Table *t = Table();
  if (!t)
    return -1;
  int rc;
  BLOCK_SIGNALS;
  Lock(&t->lock);
  int idx = -1, unused = -1;
  for (int i = 0; i < MSGMNI; ++i) {
    int state = atomic_load_explicit(&t->q[i].state, memory_order_acquire);
    if (state == 1 && key != IPC_PRIVATE && t->q[i].key == key) {
      idx = i;
      break;
    }
    if (!state && unused == -1)
      unused = i;
  }
  if (idx != -1) {
    struct Queue *q = t->q + idx;
    if ((flags & IPC_CREAT) && (flags & IPC_EXCL))
      rc = eexist();
    else if (!Allowed(q, (flags & 0444 ? 4 : 0) | (flags & 0222 ? 2 : 0)))
      rc = eacces();
    else
      rc = Id(q, idx);
  } else if (key != IPC_PRIVATE && !(flags & IPC_CREAT)) {
    rc = enoent();
  } else if (unused == -1) {
    rc = enospc();
  } else {
    struct Queue *q = t->q + unused;
    q->seq = (q->seq + 1) % (INT_MAX / IPCMNI);
    q->key = key;
    q->uid = q->cuid = geteuid();
    q->gid = q->cgid = getegid();
    q->mode = flags & 0777;
    q->lspid = q->lrpid = 0;
    q->stime = q->rtime = 0;
    q->ctime = Now();
    q->cbytes = q->qnum = 0;
    q->qbytes = MSGMNB;
    q->cap = CapFor(MSGMNB);
    q->used = 0;
    char path[64];
    DataPath(path, sizeof(path), unused, q->seq);
    unlink(path);  // a file left by a queue whose process died making it
    atomic_store_explicit(&q->state, 1, memory_order_release);
    rc = Id(q, unused);
  }
  Unlock(&t->lock);
  ALLOW_SIGNALS;
  return rc;
}

static void Changed(struct Queue *q) {
  atomic_fetch_add_explicit(&q->change, 1, memory_order_release);
  cosmo_futex_wake(&q->change, INT_MAX, PTHREAD_PROCESS_SHARED);
}

// waits for a change of queue `id`, unlocked and with the caller's
// signal mask `m` meanwhile. returns 0 locked to look again, or -1 with
// errno EIDRM or EINTR, unlocked
static int Wait(struct Queue *q, int id, sigset_t m) {
  int seen = atomic_load_explicit(&q->change, memory_order_acquire);
  Unlock(&q->lock);
  // a slice, for a waker that died before waking
  struct timespec until =
      timespec_add(timespec_mono(), timespec_frommillis(100));
  // a handler that runs as the mask opens is an interruption too; xnu's
  // signal entry counts them, see rtsig-xnu.c
  struct CosmoTib *tib = __get_tls();
  unsigned long ran =
      atomic_load_explicit(&tib->tib_sigpending, memory_order_relaxed);
  __sig_unblock(m);
  int rc = IsXnu() && atomic_load_explicit(&tib->tib_sigpending,
                                           memory_order_relaxed) != ran
               ? -EINTR
               : cosmo_futex_wait(&q->change, seen, PTHREAD_PROCESS_SHARED,
                                  CLOCK_MONOTONIC, &until);
  __sig_block();
  int idx;
  if (!Get(id, &idx))
    return eidrm();
  if (rc == -EINTR) {
    Unlock(&q->lock);
    return eintr();
  }
  return 0;
}

int __msgsnd_emu(int id, const void *msg, size_t size, int flags) {
  if ((ssize_t)size < 0 || size > MSGMAX)
    return einval();
  int64_t mtype;
  memcpy(&mtype, msg, sizeof(mtype));
  if (mtype <= 0)
    return einval();
  int idx;
  struct Queue *q;
  // signals stay blocked while the lock is held, see Wait()
  sigset_t m = __sig_block();
  if (!(q = Get(id, &idx)))
    goto Fail;
  if (!Allowed(q, 2)) {
    errno = EACCES;
    goto FailLocked;
  }
  while (size + q->cbytes > q->qbytes || 1 + q->qnum > q->qbytes) {
    if (flags & IPC_NOWAIT) {
      errno = EAGAIN;
      goto FailLocked;
    }
    if (Wait(q, id, m) == -1)
      goto Fail;
    if (!Allowed(q, 2)) {
      errno = EACCES;
      goto FailLocked;
    }
  }
  char *p = Data(q, idx);
  uint32_t need = sizeof(struct Rec) + ((size + 7) & -8);
  if (!p || q->used + need > q->cap) {
    errno = ENOMEM;
    goto FailLocked;
  }
  struct Rec r = {mtype, size};
  memcpy(p + q->used, &r, sizeof(r));
  memcpy(p + q->used + sizeof(r), (const char *)msg + sizeof(long), size);
  q->used += need;
  q->cbytes += size;
  q->qnum += 1;
  q->lspid = getpid();
  q->stime = Now();
  Changed(q);
  Unlock(&q->lock);
  __sig_unblock(m);
  return 0;
FailLocked:
  Unlock(&q->lock);
Fail:
  __sig_unblock(m);
  return -1;
}

// the offset of the message msgrcv() takes, or -1
static int64_t Find(char *p, uint32_t used, long type, int flags) {
  int64_t best = -1, at = 0, best_type = 0;
  for (long n = 0; at < used; ++n) {
    struct Rec r;
    memcpy(&r, p + at, sizeof(r));
    if (flags & MSG_COPY) {
      if (n == type)
        return at;
    } else if (!type) {
      return at;
    } else if (type > 0) {
      if ((flags & MSG_EXCEPT) ? r.mtype != type : r.mtype == type)
        return at;
    } else if (r.mtype <= -type && (best == -1 || r.mtype < best_type)) {
      best = at;
      best_type = r.mtype;
    }
    at += sizeof(r) + ((r.len + 7) & -8);
  }
  return best;
}

ssize_t __msgrcv_emu(int id, void *msg, size_t size, long type, int flags) {
  if ((ssize_t)size < 0)
    return einval();
  if ((flags & MSG_COPY) && ((flags & MSG_EXCEPT) || !(flags & IPC_NOWAIT)))
    return einval();
  int idx;
  struct Queue *q;
  char *p;
  int64_t at;
  sigset_t m = __sig_block();
  if (!(q = Get(id, &idx)))
    goto Fail;
  if (!Allowed(q, 4)) {
    errno = EACCES;
    goto FailLocked;
  }
  for (;;) {
    if (!(p = Data(q, idx))) {
      errno = ENOMEM;
      goto FailLocked;
    }
    if ((at = Find(p, q->used, type, flags)) != -1)
      break;
    if (flags & IPC_NOWAIT) {
      errno = ENOMSG;
      goto FailLocked;
    }
    if (Wait(q, id, m) == -1)
      goto Fail;
    if (!Allowed(q, 4)) {
      errno = EACCES;
      goto FailLocked;
    }
  }
  struct Rec r;
  memcpy(&r, p + at, sizeof(r));
  size_t len = r.len;
  if (len > size) {
    if (!(flags & MSG_NOERROR)) {
      errno = E2BIG;
      goto FailLocked;
    }
    if (flags & MSG_COPY) {
      errno = EINVAL;
      goto FailLocked;
    }
    len = size;
  }
  memcpy(msg, &r.mtype, sizeof(long));
  memcpy((char *)msg + sizeof(long), p + at + sizeof(r), len);
  if (!(flags & MSG_COPY)) {
    uint32_t span = sizeof(r) + ((r.len + 7) & -8);
    memmove(p + at, p + at + span, q->used - at - span);
    q->used -= span;
    q->cbytes -= r.len;
    q->qnum -= 1;
    q->lrpid = getpid();
    q->rtime = Now();
    Changed(q);
  }
  Unlock(&q->lock);
  __sig_unblock(m);
  return len;
FailLocked:
  Unlock(&q->lock);
Fail:
  __sig_unblock(m);
  return -1;
}

static void Stat(struct Queue *q, struct msqid_ds *ds) {
  bzero(ds, sizeof(*ds));
  ds->msg_perm.__key = q->key;
  ds->msg_perm.uid = q->uid;
  ds->msg_perm.gid = q->gid;
  ds->msg_perm.cuid = q->cuid;
  ds->msg_perm.cgid = q->cgid;
  ds->msg_perm.mode = q->mode;
  ds->msg_perm.__seq = q->seq;
  ds->msg_stime = q->stime;
  ds->msg_rtime = q->rtime;
  ds->msg_ctime = q->ctime;
  ds->msg_cbytes = q->cbytes;
  ds->msg_qnum = q->qnum;
  ds->msg_qbytes = q->qbytes;
  ds->msg_lspid = q->lspid;
  ds->msg_lrpid = q->lrpid;
}

static int Info(int cmd, struct msginfo *info) {
  struct Table *t = Table();
  if (!t)
    return -1;
  bzero(info, sizeof(*info));
  info->msgmax = MSGMAX;
  info->msgmnb = MSGMNB;
  info->msgmni = MSGMNI;
  info->msgssz = MSGSSZ;
  info->msgseg = MSGSEG;
  info->msgpool = MSGPOOL;
  info->msgmap = MSGMAP;
  info->msgtql = MSGTQL;
  int top = 0;
  long queues = 0, msgs = 0, bytes = 0;
  for (int i = 0; i < MSGMNI; ++i) {
    struct Queue *q = t->q + i;
    if (atomic_load_explicit(&q->state, memory_order_acquire) != 1)
      continue;
    top = i;
    ++queues;
    msgs += q->qnum;
    bytes += q->cbytes;
  }
  if (cmd == MSG_INFO) {
    info->msgpool = queues;
    info->msgmap = msgs;
    info->msgtql = bytes;
  }
  return top;
}

int __msgctl_emu(int id, int cmd, struct msqid_ds *buf) {
  if (cmd == IPC_INFO || cmd == MSG_INFO)
    return Info(cmd, (struct msginfo *)buf);
  struct Table *t = Table();
  if (!t)
    return -1;
  int idx, rc;
  struct Queue *q;
  BLOCK_SIGNALS;
  if (cmd == MSG_STAT || cmd == MSG_STAT_ANY) {
    // by index, answered with the id
    if (id < 0 || id >= MSGMNI) {
      rc = einval();
    } else {
      q = t->q + id;
      Lock(&q->lock);
      if (atomic_load_explicit(&q->state, memory_order_acquire) != 1) {
        rc = einval();
      } else if (cmd == MSG_STAT && !Allowed(q, 4)) {
        rc = eacces();
      } else {
        Stat(q, buf);
        rc = Id(q, id);
      }
      Unlock(&q->lock);
    }
  } else if (!(q = Get(id, &idx))) {
    rc = -1;
  } else {
    switch (cmd) {
      case IPC_STAT:
        if (!Allowed(q, 4)) {
          rc = eacces();
        } else {
          Stat(q, buf);
          rc = 0;
        }
        Unlock(&q->lock);
        break;
      case IPC_SET:
        if (!Owner(q)) {
          rc = eperm();
        } else if (buf->msg_qbytes > MSGMNB && geteuid()) {
          rc = eperm();  // CAP_SYS_RESOURCE
        } else {
          uint32_t cap = CapFor(buf->msg_qbytes);
          char path[64];
          DataPath(path, sizeof(path), idx, q->seq);
          if (cap > q->cap && truncate(path, cap) == -1) {
            rc = enomem();
          } else {
            if (cap > q->cap)
              q->cap = cap;
            q->uid = buf->msg_perm.uid;
            q->gid = buf->msg_perm.gid;
            q->mode = buf->msg_perm.mode & 0777;
            q->qbytes = buf->msg_qbytes;
            q->ctime = Now();
            Changed(q);
            rc = 0;
          }
        }
        Unlock(&q->lock);
        break;
      case IPC_RMID:
        if (!Owner(q)) {
          rc = eperm();
          Unlock(&q->lock);
        } else {
          char path[64];
          DataPath(path, sizeof(path), idx, q->seq);
          unlink(path);
          atomic_store_explicit(&q->state, 0, memory_order_release);
          Changed(q);
          Unlock(&q->lock);
          rc = 0;
        }
        break;
      default:
        Unlock(&q->lock);
        rc = einval();
        break;
    }
  }
  ALLOW_SIGNALS;
  return rc;
}
