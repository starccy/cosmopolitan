#include "libc/atomic.h"
#include "libc/calls/sig.internal.h"
#include "libc/calls/struct/siginfo.h"
#include "libc/calls/struct/sigval.h"
#include "libc/sysv/consts/sicode.h"
#include "libc/str/str.h"

// values that sigqueue() to the calling process carries on hosts whose
// kernel doesn't do that for us (windows signals are delivered by us,
// xnu has no sigqueue at all). A slot holds one queued value; delivery
// takes the oldest one for the signal and fills the siginfo with it.
// Both sides are lock free since the taker runs in signal context.

// xnu's realtime signals live here whole, see rtsig-xnu.c: a slot per
// instance queued, process-wide or for one thread
#define kSigValueSlots 512

enum { kSlotFree, kSlotFilling, kSlotReady, kSlotTaking };

struct SigValue {
  atomic_int state;
  unsigned seq;
  int sig;
  int code;
  char kind;  // 0 a value, 1 a timer, 2 a poll event
  int pid;    // the timer id for SI_TIMER, the fd for a poll event
  int uid;    // the overrun count for SI_TIMER, the band for a poll event
  int tid;    // a realtime signal sent to this thread, 0 the process
  int err;    // si_errno, which rt_sigqueueinfo() may give
  union sigval val;
};

static struct SigValue g_slots[kSigValueSlots];
static atomic_uint g_seq;

bool __sig_value_queued(int sig) {
  for (int i = 0; i < kSigValueSlots; ++i)
    if (atomic_load_explicit(&g_slots[i].state, memory_order_acquire) ==
            kSlotReady &&
        g_slots[i].sig == sig)
      return true;
  return false;
}

// whether this timer's signal is queued and waiting; a realtime signal
// is queued once per timer, however many timers share it
bool __sig_timer_queued(int sig, int timerid) {
  for (int i = 0; i < kSigValueSlots; ++i)
    if (atomic_load_explicit(&g_slots[i].state, memory_order_acquire) ==
            kSlotReady &&
        g_slots[i].sig == sig && g_slots[i].code == SI_TIMER &&
        g_slots[i].pid == timerid)
      return true;
  return false;
}

void __sig_value_bump(int sig, int timerid, int expirations) {
  for (int i = 0; i < kSigValueSlots; ++i)
    if (atomic_load_explicit(&g_slots[i].state, memory_order_acquire) ==
            kSlotReady &&
        g_slots[i].sig == sig && g_slots[i].code == SI_TIMER &&
        g_slots[i].pid == timerid)
      g_slots[i].uid += expirations;
}

static bool __sig_queue_slot(int sig, union sigval val, int code, int pid,
                             int uid, char kind) {
  // a standard signal is pending once; linux drops the later ones
  if (sig < 32 && __sig_value_queued(sig))
    return true;
  return __sig_queue_rt(sig, 0, val, code, pid, uid, kind);
}

bool __sig_queue_rt(int sig, int tid, union sigval val, int code, int pid,
                    int uid, char kind) {
  return __sig_queue_err(sig, tid, val, code, pid, uid, 0, kind);
}

bool __sig_queue_err(int sig, int tid, union sigval val, int code, int pid,
                     int uid, int err, char kind) {
  for (int i = 0; i < kSigValueSlots; ++i) {
    struct SigValue *s = g_slots + i;
    int want = kSlotFree;
    if (!atomic_compare_exchange_strong_explicit(&s->state, &want,
                                                 kSlotFilling,
                                                 memory_order_acquire,
                                                 memory_order_relaxed))
      continue;
    s->seq = atomic_fetch_add_explicit(&g_seq, 1, memory_order_relaxed);
    s->sig = sig;
    s->code = code;
    s->pid = pid;
    s->uid = uid;
    s->val = val;
    s->kind = kind;
    s->tid = tid;
    s->err = err;
    atomic_store_explicit(&s->state, kSlotReady, memory_order_release);
    return true;
  }
  return false;
}

bool __sig_queue_value(int sig, union sigval val, int code, int pid,
                       int uid) {
  return __sig_queue_slot(sig, val, code, pid, uid, code == SI_TIMER ? 1 : 0);
}

bool __sig_queue_poll(int sig, int code, int fd, int band) {
  return __sig_queue_slot(sig, (union sigval){0}, code, fd, band, 2);
}

__privileged void __sig_take_value(int sig, siginfo_t *si) {
  for (;;) {
    struct SigValue *best = 0;
    for (int i = 0; i < kSigValueSlots; ++i) {
      struct SigValue *s = g_slots + i;
      if (atomic_load_explicit(&s->state, memory_order_acquire) ==
              kSlotReady &&
          s->sig == sig && (!best || (int)(s->seq - best->seq) < 0))
        best = s;
    }
    if (!best)
      return;
    int want = kSlotReady;
    if (!atomic_compare_exchange_strong_explicit(&best->state, &want,
                                                 kSlotTaking,
                                                 memory_order_acquire,
                                                 memory_order_relaxed))
      continue;
    si->si_code = best->code;
    si->si_errno = best->err;
    if (best->kind == 2) {
      // si_band and si_fd share their bytes with si_pid and si_value
      si->si_band = best->uid;
      si->si_fd = best->pid;
    } else if (best->code == SI_TIMER) {
      si->si_timerid = best->pid;
      si->si_overrun = best->uid;
      si->si_value = best->val;
    } else {
      si->si_pid = best->pid;
      si->si_uid = best->uid;
      si->si_value = best->val;
    }
    atomic_store_explicit(&best->state, kSlotFree, memory_order_release);
    return;
  }
}

// the realtime signals queued for thread `tid` or for the process
sigset_t __sig_rt_pending(int tid) {
  sigset_t r = 0;
  for (int i = 0; i < kSigValueSlots; ++i) {
    struct SigValue *s = g_slots + i;
    if (atomic_load_explicit(&s->state, memory_order_acquire) == kSlotReady &&
        s->sig >= 33 && (!s->tid || s->tid == tid))
      r |= 1ull << (s->sig - 1);
  }
  return r;
}

// takes the instance of the lowest realtime signal of `want` that's
// queued for `tid` or the process, the thread's own first, the oldest
// of those first; returns its number with `si` filled, or 0
int __sig_take_rt(sigset_t want, int tid, siginfo_t *si) {
  for (;;) {
    struct SigValue *best = 0;
    for (int i = 0; i < kSigValueSlots; ++i) {
      struct SigValue *s = g_slots + i;
      if (atomic_load_explicit(&s->state, memory_order_acquire) !=
              kSlotReady ||
          s->sig < 33 || !(want & (1ull << (s->sig - 1))) ||
          (s->tid && s->tid != tid))
        continue;
      if (!best || s->sig < best->sig ||
          (s->sig == best->sig &&
           (!!s->tid > !!best->tid ||
            (!!s->tid == !!best->tid && (int)(s->seq - best->seq) < 0))))
        best = s;
    }
    if (!best)
      return 0;
    int want2 = kSlotReady;
    if (!atomic_compare_exchange_strong_explicit(&best->state, &want2,
                                                 kSlotTaking,
                                                 memory_order_acquire,
                                                 memory_order_relaxed))
      continue;
    int sig = best->sig;
    if (si) {
      memset(si, 0, sizeof(*si));
      si->si_signo = sig;
      si->si_code = best->code;
      si->si_errno = best->err;
      if (best->code == SI_TIMER) {
        si->si_timerid = best->pid;
        si->si_overrun = best->uid;
      } else {
        si->si_pid = best->pid;
        si->si_uid = best->uid;
      }
      si->si_value = best->val;
    }
    atomic_store_explicit(&best->state, kSlotFree, memory_order_release);
    return sig;
  }
}

// forgets the queued instances of realtime signal `sig`, or all of them
// and every value for 0 (the child of a fork starts with none pending)
void __sig_rt_flush(int sig) {
  for (int i = 0; i < kSigValueSlots; ++i) {
    struct SigValue *s = g_slots + i;
    int want = kSlotReady;
    if ((!sig || s->sig == sig) &&
        atomic_compare_exchange_strong_explicit(&s->state, &want, kSlotTaking,
                                                memory_order_acquire,
                                                memory_order_relaxed))
      atomic_store_explicit(&s->state, kSlotFree, memory_order_release);
  }
}
