#include "libc/calls/sig.internal.h"
#include "libc/calls/struct/itimerval.h"
#include "libc/calls/struct/itimerval.internal.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/calls/struct/timeval.h"
#include "libc/cosmotime.h"
#include "libc/dce.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/dll.h"
#include "libc/intrin/maps.h"
#include "libc/nt/accounting.h"
#include "libc/nt/dll.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/nt/enum/processcreationflags.h"
#include "libc/nt/events.h"
#include "libc/nt/ntdll.h"
#include "libc/nt/runtime.h"
#include "libc/nt/struct/filetime.h"
#include "libc/nt/synchronization.h"
#include "libc/nt/thread.h"
#include "libc/runtime/runtime.h"
#include "libc/sysv/consts/itimer.h"
#include "libc/sysv/consts/map.h"
#include "libc/sysv/consts/prot.h"
#include "libc/sysv/consts/sicode.h"
#include "libc/sysv/consts/sig.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/thread/posixthread.internal.h"
#include "libc/thread/thread.h"
#include "libc/thread/tls.h"
#ifdef __x86_64__

// ITIMER_VIRTUAL and ITIMER_PROF on windows. a thread of ours reads the
// process's cpu time every few milliseconds while either is armed, and
// when one is due its signal goes to the thread that used the most cpu
// since the last one went off, the thread linux would have found
// running, and waits there while the thread masks it, as it does for
// the length of most of our calls

#define STACK_SIZE 65536
#define TICK_MS    5
#define MAXTHREADS 128

struct CpuTimer {
  int64_t due;  // process cpu micros it goes off at, 0 for disarmed
  int64_t interval;
};

static struct {
  atomic_int lock;
  int owner;  // pid the worker runs in, as a fork child has none
  int64_t wake;
  struct CpuTimer t[2];  // ITIMER_VIRTUAL, ITIMER_PROF
} g_cpu;

static struct {
  int tid;
  int64_t last, used;
} g_seen[MAXTHREADS];
static int g_nseen;

static void Lock(void) {
  while (atomic_exchange_explicit(&g_cpu.lock, 1, memory_order_acquire))
    NtYieldExecution();
}

static void Unlock(void) {
  atomic_store_explicit(&g_cpu.lock, 0, memory_order_release);
}

static int64_t Micros(struct NtFileTime ft) {
  return ((uint64_t)ft.dwHighDateTime << 32 | ft.dwLowDateTime) / 10;
}

// user time for ITIMER_VIRTUAL, user and system for ITIMER_PROF
static textwindows void CpuNow(int64_t now[2]) {
  struct NtFileTime c, e, k, u;
  now[0] = now[1] = 0;
  if (GetProcessTimes(GetCurrentProcess(), &c, &e, &k, &u)) {
    now[0] = Micros(u);
    now[1] = Micros(u) + Micros(k);
  }
}

typedef bool32 __msabi (*QueryThreadCycleTimeF)(int64_t, uint64_t *);

// a thread's cpu in cycles, which unlike its times isn't counted in
// whole clock ticks
static textwindows bool ThreadCpu(int64_t h, int64_t *out) {
  static QueryThreadCycleTimeF q;
  static bool looked;
  if (!looked) {
    q = (QueryThreadCycleTimeF)GetProcAddress(GetModuleHandleW(u"kernel32.dll"),
                                              "QueryThreadCycleTime");
    looked = true;
  }
  uint64_t c;
  if (q && q(h, &c)) {
    *out = c;
    return true;
  }
  struct NtFileTime t, x, k, u;
  if (!GetThreadTimes(h, &t, &x, &k, &u))
    return false;
  *out = Micros(u) + Micros(k);
  return true;
}

// adds what each thread used since the last tick to its share
static textwindows void Account(void) {
  int64_t cpu[MAXTHREADS];
  int tids[MAXTHREADS], n = 0;
  _pthread_lock();
  for (struct Dll *e = dll_first(_pthread_list); e && n < MAXTHREADS;
       e = dll_next(_pthread_list, e)) {
    struct PosixThread *pt = POSIXTHREAD_CONTAINER(e);
    if (atomic_load_explicit(&pt->pt_status, memory_order_acquire) >=
        kPosixThreadTerminated)
      continue;
    if (!ThreadCpu(_pthread_syshand(pt), &cpu[n]))
      continue;
    tids[n++] = _pthread_tid(pt);
  }
  _pthread_unlock();
  static int nexttid[MAXTHREADS];
  static int64_t nextlast[MAXTHREADS], nextused[MAXTHREADS];
  for (int i = 0; i < n; i++) {
    int64_t last = cpu[i], used = 0;
    for (int j = 0; j < g_nseen; j++)
      if (g_seen[j].tid == tids[i]) {
        last = g_seen[j].last;
        used = g_seen[j].used;
        break;
      }
    nexttid[i] = tids[i];
    nextlast[i] = cpu[i];
    nextused[i] = used + (cpu[i] > last ? cpu[i] - last : 0);
  }
  for (int i = 0; i < n; i++) {
    g_seen[i].tid = nexttid[i];
    g_seen[i].last = nextlast[i];
    g_seen[i].used = nextused[i];
  }
  g_nseen = n;
}

// the thread that used the most since the last signal, which starts a
// new count
static textwindows int Busiest(void) {
  int tid = 0;
  int64_t most = 0;
  for (int i = 0; i < g_nseen; i++) {
    if (g_seen[i].used > most) {
      most = g_seen[i].used;
      tid = g_seen[i].tid;
    }
    g_seen[i].used = 0;
  }
  return tid;
}

static textwindows void Deliver(int sig) {
  int tid = Busiest();
  if (tid) {
    _pthread_lock();
    for (struct Dll *e = dll_first(_pthread_list); e;
         e = dll_next(_pthread_list, e)) {
      struct PosixThread *pt = POSIXTHREAD_CONTAINER(e);
      if (_pthread_tid(pt) != tid)
        continue;
      if (atomic_load_explicit(&pt->pt_status, memory_order_acquire) >=
          kPosixThreadTerminated)
        break;
      _pthread_ref(pt);
      _pthread_unlock();
      __sig_kill(pt, sig, SI_KERNEL);
      _pthread_unref(pt);
      return;
    }
    _pthread_unlock();
  }
  __sig_generate(sig, SI_KERNEL);
}

textwindows dontinstrument static uint32_t Worker(void *arg) {
  struct CosmoTib tls;
  char *sp = __builtin_frame_address(0);
  __bootstrap_tls(&tls, sp);
  __maps_lock();
  __maps_track(
      (char *)(((uintptr_t)sp + __pagesize - 1) & -__pagesize) - STACK_SIZE,
      STACK_SIZE, PROT_READ | PROT_WRITE,
      MAP_PRIVATE | MAP_ANONYMOUS | MAP_NOFORK);
  __maps_unlock();
  for (;;) {
    Lock();
    bool armed = g_cpu.t[0].due || g_cpu.t[1].due;
    Unlock();
    WaitForSingleObject(g_cpu.wake, armed ? TICK_MS : -1u);
    Account();
    int64_t now[2];
    CpuNow(now);
    bool fire[2] = {0};
    Lock();
    for (int i = 0; i < 2; i++) {
      struct CpuTimer *t = &g_cpu.t[i];
      if (!t->due || now[i] < t->due)
        continue;
      fire[i] = true;
      if (t->interval) {
        do
          t->due += t->interval;
        while (t->due <= now[i]);
      } else {
        t->due = 0;
      }
    }
    Unlock();
    if (fire[1])
      Deliver(SIGPROF);
    if (fire[0])
      Deliver(SIGVTALRM);
  }
  return 0;
}

/**
 * Sets or reads ITIMER_VIRTUAL or ITIMER_PROF on windows.
 */
textwindows int __itimer_cpu_nt(int which, const struct itimerval *neu,
                                struct itimerval *old) {
  if (neu && (!timeval_isvalid(neu->it_value) ||
              !timeval_isvalid(neu->it_interval)))
    return einval();
  int i = which == ITIMER_PROF;
  int64_t now[2];
  CpuNow(now);
  BLOCK_SIGNALS;
  Lock();
  if (g_cpu.owner != __get_pib()->pid && neu) {
    g_cpu.owner = __get_pib()->pid;
    g_cpu.t[0].due = g_cpu.t[1].due = 0;
    g_nseen = 0;
    g_cpu.wake = CreateEvent(0, false, false, 0);
    CreateThread(0, STACK_SIZE, Worker, 0, kNtStackSizeParamIsAReservation,
                 0);
  } else if (g_cpu.owner != __get_pib()->pid) {
    g_cpu.t[0].due = g_cpu.t[1].due = 0;
  }
  struct CpuTimer *t = &g_cpu.t[i];
  if (old) {
    int64_t left = t->due ? t->due - now[i] : 0;
    if (t->due && left < 1)
      left = 1;
    old->it_value = timeval_frommicros(left);
    old->it_interval = timeval_frommicros(t->interval);
  }
  if (neu) {
    int64_t v = timeval_tomicros(neu->it_value);
    t->due = v ? now[i] + v : 0;
    t->interval = timeval_tomicros(neu->it_interval);
  }
  Unlock();
  if (neu && g_cpu.wake)
    SetEvent(g_cpu.wake);
  ALLOW_SIGNALS;
  return 0;
}

#endif /* __x86_64__ */
