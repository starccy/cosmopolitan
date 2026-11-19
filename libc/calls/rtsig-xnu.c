// realtime signals on xnu, which has 31 signals and queues none. linux's
// 33..64 are ours: an instance waits in a slot of sigvalue.c, for the
// process or for one thread, and xnu's SIGIO, which nothing else sends
// us, interrupts a thread that doesn't block it. that thread delivers
// from its signal context what it may take, lowest first, the way linux
// would. a thread blocking all of them has the kernel hold SIGIO back
// too (see __linux2mask), which keeps cosmo's own critical sections
// shut. another process's sends come through a mailbox per user in
// /tmp, a box per pid, which the receiver empties when SIGIO comes and
// whenever it looks for its signals.
#include "ape/sections.internal.h"
#include "libc/atomic.h"
#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/sig.internal.h"
#include "libc/calls/struct/sigaction.h"
#include "libc/calls/struct/siginfo.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/calls/struct/timespec.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/calls/syscall_support-sysv.internal.h"
#include "libc/calls/ucontext.h"
#include "libc/cosmo.h"
#include "libc/cosmotime.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/dll.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/weaken.h"
#include "libc/runtime/runtime.h"
#include "libc/runtime/syslib.internal.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/clock.h"
#include "libc/sysv/consts/sa.h"
#include "libc/sysv/consts/sicode.h"
#include "libc/sysv/consts/sig.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/thread/posixthread.internal.h"
#include "libc/thread/thread.h"
#include "libc/thread/tls.h"

#define XSIGIO   23
#define XSIGKILL 9
#define RT       0xffffffff00000000ull
#define PWR ((1ull << (30 - 1)) | (1ull << (16 - 1)))  // SIGPWR and SIGSTKFLT, kept in the word too
#define BIT(s)   (1ull << ((s) - 1))

void __rtsig_carrier_install_xnu(void);
void __signalfd_kick_xnu(int);
int sys_sigwait(const uint32_t *, int *);

// bumped for each instance queued; sigtimedwait() waits on it
static atomic_int g_seq;

////////////////////////////////////////////////////////////////////////
// the mailbox

#define kBoxes 256
#define kMail  64

struct Mail {
  int sig, tid, code, pid, uid;
  union sigval val;
};

struct Box {
  atomic_int pid;    // whose box, 0 free
  atomic_int lock;   // the pid holding it
  atomic_int count;  // letters in it
  int deathsig;      // the realtime signal its process died of
  struct Mail mail[kMail];
};

static struct {
  atomic_int uid;  // the mailbox mapped below is this user's, plus one
  struct Box *boxes;
} g_mine;

static bool Alive(int pid) {
  int e = errno;
  bool r = sys_kill(pid, 0, 1) != -1 || errno == EPERM;
  errno = e;
  return r;
}

// the mailbox of user `uid`, made if need be; raw system calls only,
// since a signal handler may be the one asking
static struct Box *MapBoxes(int uid) {
  char path[40];
  ksnprintf(path, sizeof(path), "/tmp/.ape-rtsig.%d", uid);
  int fd = __sys_openat(-2 /* AT_FDCWD */, path,
                        0x2 | 0x200 | 0x01000000 /* RDWR|CREAT|CLOEXEC */,
                        0600);
  if (fd == -1)
    return 0;
  size_t size = sizeof(struct Box) * kBoxes;
  if (!sys_getuid() && uid)
    sys_fchown(fd, uid, -1);
  sys_ftruncate(fd, size, size);  // never shrinks: same size each time
  void *p = __sys_mmap(0, size, 3 /* READ|WRITE */, 1 /* MAP_SHARED */, fd,
                       0, 0);
  sys_close(fd);
  return p == (void *)-1 ? 0 : p;
}

static struct Box *Boxes(int uid) {
  if (atomic_load_explicit(&g_mine.uid, memory_order_acquire) == uid + 1)
    return g_mine.boxes;
  struct Box *b = MapBoxes(uid);
  if (b && uid == (int)sys_geteuid()) {
    g_mine.boxes = b;
    atomic_store_explicit(&g_mine.uid, uid + 1, memory_order_release);
  }
  return b;
}

// the box of `pid`; made (or a dead process's taken over) for `claim`
static struct Box *FindBox(struct Box *boxes, int pid, bool claim) {
  for (int i = 0; i < kBoxes; ++i)
    if (atomic_load_explicit(&boxes[i].pid, memory_order_acquire) == pid)
      return boxes + i;
  if (!claim)
    return 0;
  for (int i = 0; i < kBoxes; ++i) {
    struct Box *b = boxes + i;
    int old = atomic_load_explicit(&b->pid, memory_order_acquire);
    if (old && Alive(old))
      continue;
    if (atomic_compare_exchange_strong_explicit(&b->pid, &old, -1,
                                                memory_order_acq_rel,
                                                memory_order_relaxed)) {
      atomic_store_explicit(&b->count, 0, memory_order_relaxed);
      atomic_store_explicit(&b->lock, 0, memory_order_relaxed);
      b->deathsig = 0;
      atomic_store_explicit(&b->pid, pid, memory_order_release);
      return b;
    }
  }
  return 0;
}

static void LockBox(struct Box *b) {
  int me = __get_pib()->pid;
  for (;;) {
    int owner = 0;
    if (atomic_compare_exchange_weak_explicit(&b->lock, &owner, me,
                                              memory_order_acquire,
                                              memory_order_relaxed))
      return;
    // a process that died holding it
    if (owner && owner != me && !Alive(owner))
      atomic_compare_exchange_strong_explicit(&b->lock, &owner, 0,
                                              memory_order_relaxed,
                                              memory_order_relaxed);
    pthread_pause_np();
  }
}

static void UnlockBox(struct Box *b) {
  atomic_store_explicit(&b->lock, 0, memory_order_release);
}

////////////////////////////////////////////////////////////////////////
// queueing and waking

static int MyTid(void) {
  return atomic_load_explicit(&__get_tls()->tib_ptid, memory_order_relaxed);
}

static sigset_t MaskOf(struct CosmoTib *tib) {
  return atomic_load_explicit(&tib->tib_sigmask, memory_order_relaxed) & RT;
}

static void Woken(int sig) {
  atomic_fetch_add_explicit(&g_seq, 1, memory_order_release);
  cosmo_futex_wake(&g_seq, INT_MAX, PTHREAD_PROCESS_PRIVATE);
  if (_weaken(__signalfd_kick_xnu))
    _weaken(__signalfd_kick_xnu)(sig);
}

// brings what other processes sent into the process's queue
static void Drain(void) {
  struct Box *boxes = Boxes(sys_geteuid());
  if (!boxes)
    return;
  struct Box *b = FindBox(boxes, __get_pib()->pid, false);
  if (!b || !atomic_load_explicit(&b->count, memory_order_acquire))
    return;
  LockBox(b);
  int n = atomic_load_explicit(&b->count, memory_order_relaxed);
  for (int i = 0; i < n; ++i) {
    struct Mail *m = b->mail + i;
    if (__sig_queue_rt(m->sig, 0, m->val, m->code, m->pid, m->uid,
                       m->code == SI_TIMER))
      Woken(m->sig);
  }
  atomic_store_explicit(&b->count, 0, memory_order_relaxed);
  UnlockBox(b);
}

// has a thread that doesn't block `sig` deliver what's queued: thread
// `tid` for one sent to it, otherwise this one or the first other that
// will take it. with all of them blocking, it waits for an unblocking
static void Carry(int sig, int tid) {
  struct CosmoTib *me = __get_tls();
  if ((!tid || tid == MyTid()) && !(MaskOf(me) & BIT(sig))) {
    __syslib->__pthread_kill(_pthread_syshand(_pthread_self()), XSIGIO);
    return;
  }
  if (tid == MyTid())
    return;
  _pthread_lock();
  for (struct Dll *e = dll_first(_pthread_list); e;
       e = dll_next(_pthread_list, e)) {
    struct PosixThread *pt = POSIXTHREAD_CONTAINER(e);
    if (atomic_load_explicit(&pt->pt_status, memory_order_acquire) >=
        kPosixThreadTerminated)
      continue;
    if (tid ? _pthread_tid(pt) != tid : (MaskOf(pt->tib) & BIT(sig)))
      continue;
    if (!tid || !(MaskOf(pt->tib) & BIT(sig)))
      __syslib->__pthread_kill(_pthread_syshand(pt), XSIGIO);
    break;
  }
  _pthread_unlock();
}

static bool Ignored(int sig) {
  return __get_pib()->sighandrvas[sig - 1] == (unsigned)(intptr_t)SIG_IGN;
}

static int SendOther(int pid, int sig, int code, int a, int b,
                     union sigval val) {
  if (sys_kill(pid, 0, 1) == -1)
    return -1;
  int uid = sys_geteuid();
  if (!uid) {
    // root writes to the box of whoever it's sending to
    char info[136];
    if (sys_proc_info(2 /* PIDINFO */, pid, 3 /* PIDTBSDINFO */, 0, info,
                      sizeof(info)) >= 24)
      memcpy(&uid, info + 20, sizeof(uid));  // pbi_uid
  }
  struct Box *boxes = Boxes(uid);
  if (!boxes)
    return eagain();
  int rc = 0;
  struct Box *bx;
  BLOCK_SIGNALS;
  bx = FindBox(boxes, pid, true);
  if (!bx) {
    rc = eagain();
  } else {
    LockBox(bx);
    int n = atomic_load_explicit(&bx->count, memory_order_relaxed);
    if (n == kMail) {
      rc = eagain();
    } else {
      bx->mail[n] = (struct Mail){sig, 0, code, a, b, val};
      atomic_store_explicit(&bx->count, n + 1, memory_order_release);
    }
    UnlockBox(bx);
  }
  ALLOW_SIGNALS;
  if (!rc)
    sys_kill(pid, XSIGIO, 1);
  return rc;
}

static int SendSelf(int tid, int sig, int code, int a, int b,
                    union sigval val) {
  // linux drops a signal its target ignores, unless blocked there
  if (Ignored(sig) && !(MaskOf(__get_tls()) & BIT(sig)))
    return 0;
  if (!__sig_queue_rt(sig, tid, val, code, a, b, code == SI_TIMER))
    return eagain();
  Woken(sig);
  Carry(sig, tid);
  return 0;
}

// the members of process group `pgid`, or every process for 0
static int GroupPids(int pgid, int *pids, int max) {
  int n = sys_proc_info(1 /* LISTPIDS */, pgid ? 2 /* PGRP_ONLY */ : 1, pgid,
                        0, pids, max * sizeof(int));
  return n < 0 ? -1 : n / (int)sizeof(int);
}

/**
 * Sends realtime signal `sig` the way kill(), sigqueue(), tgkill() or a
 * timer would on linux: to process `pid` (0 and negative numbers being
 * groups), or to its thread `tid` when that's not 0. `a` and `b` are the
 * siginfo's sender pid and uid, or timer id and overrun for SI_TIMER.
 */
int __rtsig_send_xnu(int pid, int tid, int sig, int code, int a, int b,
                     union sigval val) {
  int me = __get_pib()->pid;
  if (pid == me)
    return SendSelf(tid, sig, code, a, b, val);
  if (pid > 0)
    return SendOther(pid, sig, code, a, b, val);
  // a group, or everyone we may signal
  static int pids[4096];
  static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
  int pgid = pid == -1 ? 0 : pid ? -pid : getpgrp();
  pthread_mutex_lock(&lock);
  int n = GroupPids(pgid, pids, 4096), sent = 0, err = ESRCH;
  for (int i = 0; i < n; ++i) {
    if (!pids[i] || (pid == -1 && (pids[i] == 1 || pids[i] == me)))
      continue;
    int e = errno;
    if ((pids[i] == me ? SendSelf(0, sig, code, a, b, val)
                       : SendOther(pids[i], sig, code, a, b, val)) != -1)
      ++sent;
    else
      err = errno;
    errno = e;
  }
  if (pid == -1 && n >= 0) {
    if (SendSelf(0, sig, code, a, b, val) != -1)
      ++sent;
  }
  pthread_mutex_unlock(&lock);
  if (!sent) {
    errno = err;
    return -1;
  }
  return 0;
}

/**
 * rt_sigqueueinfo(): a siginfo of the caller's choosing, which another
 * process may only be sent with a negative si_code other than SI_TKILL.
 */
int __rt_sigqueueinfo_xnu(int pid, int sig, const siginfo_t *info) {
  if (sig < 1 || sig > 64)
    return einval();
  if (pid <= 0)
    return esrch();
  int me = __get_pib()->pid;
  if (pid != me && (info->si_code >= 0 || info->si_code == SI_TKILL))
    return eperm();
  if (sig >= 33)
    return __rtsig_send_xnu(pid, 0, sig, info->si_code, info->si_pid,
                            info->si_uid, info->si_value);
  // a standard signal: the siginfo rides along to a handler of ours
  unsigned rva = __get_pib()->sighandrvas[sig - 1];
  if (pid == me && rva != (unsigned)(intptr_t)SIG_DFL &&
      rva != (unsigned)(intptr_t)SIG_IGN &&
      !__sig_queue_err(sig, 0, info->si_value, info->si_code, info->si_pid,
                       info->si_uid, info->si_errno, 0))
    return eagain();
  return sys_kill(pid, __linux2sig(sig), 1);
}

////////////////////////////////////////////////////////////////////////
// delivery

// counts the handlers a thread ran, so a wait woken by a SIGIO that had
// nothing for it can go back to waiting; tib_sigpending is unused here
static void Ran(struct CosmoTib *tib) {
  atomic_store_explicit(
      &tib->tib_sigpending,
      atomic_load_explicit(&tib->tib_sigpending, memory_order_relaxed) + 1,
      memory_order_relaxed);
}

static unsigned long RanCount(void) {
  return atomic_load_explicit(&__get_tls()->tib_sigpending,
                              memory_order_relaxed);
}

static void Die(int sig) {
  struct Box *boxes = Boxes(sys_geteuid());
  struct Box *b = boxes ? FindBox(boxes, __get_pib()->pid, true) : 0;
  if (b)
    b->deathsig = sig;
  sys_kill(__get_pib()->pid, XSIGKILL, 1);
  for (;;)
    pthread_pause_np();
}

static void SetHostMask(sigset_t linux) {
  uint32_t m = __linux2mask(linux);
  __syslib->__pthread_sigmask(3 /* xnu SIG_SETMASK */, &m, 0);
}

// called by __sigenter_xnu for SIGIO with everything blocked, `uc` the
// interrupted context with the mask it had, realtime half included.
// linux makes a frame for each signal it may deliver on the way back to
// user space, lowest first, each blocking what the one before it does,
// and the last made runs first; the same order comes out of taking them
// that way and calling the handlers backwards, each with its mask
static void Carrier(ucontext_t *uc) {
  int e = errno;
  struct CosmoTib *tib = __get_tls();
  struct CosmoPib *pib = __get_pib();
  int tid = MyTid();
  Drain();
  for (;;) {
    struct {
      int sig;
      unsigned rva, flags;
      sigset_t during;
      siginfo_t si;
    } frame[16];
    int n = 0;
    sigset_t mask = uc->uc_sigmask;
    while (n < 16) {
      int sig = __sig_take_rt(~mask & RT, tid, &frame[n].si);
      if (!sig)
        break;
      unsigned rva = pib->sighandrvas[sig - 1];
      if (rva == (unsigned)(intptr_t)SIG_IGN)
        continue;
      if (rva == (unsigned)(intptr_t)SIG_DFL)
        Die(sig);
      unsigned flags = pib->sighandflags[sig - 1];
      mask |= pib->sighandmask[sig - 1];
      if (!(flags & SA_NODEFER))
        mask |= BIT(sig);
      if (flags & SA_RESETHAND) {
        pib->sighandrvas[sig - 1] = (unsigned)(intptr_t)SIG_DFL;
        pib->sighandflags[sig - 1] = 0;
      }
      frame[n].sig = sig;
      frame[n].rva = rva;
      frame[n].flags = flags;
      frame[n].during = mask;
      ++n;
    }
    if (!n)
      break;
    while (n--) {
      // other signals the handler doesn't block may come meanwhile
      atomic_store_explicit(&tib->tib_sigmask, frame[n].during & (RT | PWR),
                            memory_order_relaxed);
      SetHostMask(frame[n].during);
      Ran(tib);
      errno = e;
      if (frame[n].flags & SA_SIGINFO)
        ((sigaction_f)(__executable_start + frame[n].rva))(
            frame[n].sig, &frame[n].si, uc);
      else
        ((void (*)(int))(__executable_start + frame[n].rva))(frame[n].sig);
      e = errno;
      SetHostMask(-1);
    }
    atomic_store_explicit(&tib->tib_sigmask, uc->uc_sigmask & (RT | PWR),
                          memory_order_relaxed);
  }
  errno = e;
}

// sys_sigprocmask() let realtime signals through: those queued go now
void __rtsig_unblocked_xnu(void) {
  if (__sig_rt_pending(MyTid()) & ~MaskOf(__get_tls()) & RT)
    __syslib->__pthread_kill(_pthread_syshand(_pthread_self()), XSIGIO);
}

/**
 * The realtime signals pending for the calling thread or the process.
 */
sigset_t __rtsig_pending_xnu(void) {
  BLOCK_SIGNALS;
  Drain();
  ALLOW_SIGNALS;
  return __sig_rt_pending(MyTid());
}

/**
 * sigaction() of realtime signal `sig` happened: an ignored one goes
 * from the queue, as on linux.
 */
void __rtsig_sigaction_xnu(int sig) {
  if (Ignored(sig))
    __sig_rt_flush(sig);
}

/**
 * The realtime signal process `pid` died of, which wait() reports for
 * the SIGKILL xnu says; the box goes with the answer, unless `keep`.
 */
int __rtsig_deathsig_xnu(int pid, bool keep) {
  struct Box *boxes = Boxes(sys_geteuid());
  struct Box *b = boxes ? FindBox(boxes, pid, false) : 0;
  if (!b || !b->deathsig)
    return 0;
  int sig = b->deathsig;
  if (!keep) {
    b->deathsig = 0;
    atomic_store_explicit(&b->pid, 0, memory_order_release);
  }
  return sig;
}

/**
 * sigtimedwait() for a set with realtime signals in it. A standard
 * signal comes back as xnu's number, like sys_sigtimedwait_xnu() has it.
 */
int __rtsig_timedwait_xnu(const sigset_t *set, siginfo_t *info,
                          const struct timespec *timeout) {
  sigset_t want = *set & ~BIT(SIGKILL) & ~BIT(SIGSTOP);
  uint32_t low = __linux2mask(want & ~RT);
  struct timespec deadline = {0};
  if (timeout)
    deadline = timespec_add(timespec_mono(), *timeout);
  int tid = MyTid();
  for (;;) {
    siginfo_t si;
    int sig;
    BLOCK_SIGNALS;
    Drain();
    sig = __sig_take_rt(want & RT, tid, &si);
    ALLOW_SIGNALS;
    if (sig) {
      if (info)
        *info = si;
      return sig;
    }
    if (low) {
      uint64_t pending[2] = {0};
      if (sys_sigpending(pending, 8) != -1 && ((uint32_t)pending[0] & low)) {
        int xsig;
        uint32_t take = (uint32_t)pending[0] & low;
        if (sys_sigwait(&take, &xsig) == -1)
          return -1;
        if (info) {
          bzero(info, sizeof(*info));
          info->si_signo = __sig2linux(xsig);
          info->si_code = SI_USER;
          info->si_pid = getpid();
          info->si_uid = getuid();
        }
        return xsig;  // sigtimedwait() translates it
      }
    }
    struct timespec now = timespec_mono();
    if (timeout && timespec_cmp(now, deadline) >= 0)
      return eagain();
    struct timespec until = timespec_add(now, timespec_frommillis(10));
    if (timeout && timespec_cmp(until, deadline) > 0)
      until = deadline;
    int seq = atomic_load_explicit(&g_seq, memory_order_acquire);
    unsigned long ran = RanCount();
    int rc = cosmo_futex_wait(&g_seq, seq, PTHREAD_PROCESS_PRIVATE,
                              CLOCK_MONOTONIC, &until);
    if (rc == -EINTR && RanCount() != ran)
      return eintr();
  }
}

/**
 * sigsuspend() on xnu: the realtime half of `mask` is ours, and a wake
 * by a SIGIO that had nothing to deliver doesn't count.
 */
int __rtsig_suspend_xnu(const sigset_t *mask) {
  struct CosmoTib *tib = __get_tls();
  sigset_t rt0 = MaskOf(tib);
  unsigned long ran = RanCount();
  atomic_store_explicit(&tib->tib_sigmask, *mask & (RT | PWR), memory_order_relaxed);
  if (__sig_rt_pending(MyTid()) & ~*mask & RT)
    __syslib->__pthread_kill(_pthread_syshand(_pthread_self()), XSIGIO);
  int rc;
  // what was pending may have been delivered already, right there
  if (RanCount() != ran) {
    atomic_store_explicit(&tib->tib_sigmask, rt0, memory_order_relaxed);
    return eintr();
  }
  do {
    rc = sys_sigsuspend((void *)(intptr_t)(uint32_t)__linux2mask(*mask), 8);
  } while (rc == -1 && errno == EINTR && RanCount() == ran);
  atomic_store_explicit(&tib->tib_sigmask, rt0, memory_order_relaxed);
  return rc;
}

__attribute__((__constructor__(71))) static void rtsig_init(void) {
  if (!IsXnuSilicon() || !__syslib)
    return;
  // a mask kept across execve(): with all of them blocked the kernel
  // still holds SIGIO back
  uint32_t host = 0;
  __syslib->__pthread_sigmask(3 /* SIG_SETMASK */, 0, &host);
  if (host & (1u << (XSIGIO - 1)))
    atomic_store_explicit(&__get_tls()->tib_sigmask, RT,
                          memory_order_relaxed);
  __rtsig_carrier_xnu = Carrier;
  __rtsig_carrier_install_xnu();
}
