#include "libc/calls/calls.h"
#include "libc/calls/struct/timespec.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/calls/syscall_support-sysv.internal.h"
#include "libc/intrin/atomic.h"
#include "libc/runtime/syslib.internal.h"
#include "libc/sysv/consts/f.h"

// linux's parent death signal on xnu: a thread sleeps on a kqueue for
// the parent's exit and sends the signal when it comes. the signal can
// be changed or cleared while it sleeps. the thread isn't inherited by
// a child of fork(), where linux clears the setting anyway

#define XEVFILT_PROC (-5)
#define XEV_ADD      0x0001
#define XEV_ENABLE   0x0004
#define XNOTE_EXIT   0x80000000u

struct KeventXnu {
  uint64_t ident;
  int16_t filter;
  uint16_t flags;
  uint32_t fflags;
  int64_t data;
  uint64_t udata;
};

static int g_kq = -1;
static int g_pid;
static atomic_int g_sig;

dontinstrument static void *Watcher(void *arg) {
  int kq = (int)(intptr_t)arg;
  struct KeventXnu ev;
  if (sys_kevent(kq, 0, 0, &ev, 1, 0) == 1) {
    int sig = atomic_load_explicit(&g_sig, memory_order_relaxed);
    if (sig && g_pid == getpid())
      sys_kill(getpid(), __linux2sig(sig), 1);
  }
  sys_close(kq);
  return 0;
}

/**
 * Arranges for `sig` to be sent when the parent exits, 0 for none.
 */
void __pdeath_xnu(int sig) {
  atomic_store_explicit(&g_sig, sig, memory_order_relaxed);
  if (!sig || !__syslib)
    return;
  if (g_kq != -1 && g_pid == getpid())
    return;
  int ppid = sys_getppid();
  if (ppid <= 1)
    return;
  int kq = sys_kqueue();
  if (kq == -1)
    return;
  __sys_fcntl(kq, F_SETFD, FD_CLOEXEC);
  struct KeventXnu ev = {ppid, XEVFILT_PROC, XEV_ADD | XEV_ENABLE, XNOTE_EXIT};
  struct timespec zero = {0};
  uintptr_t t;
  if (sys_kevent(kq, &ev, 1, 0, 0, &zero) == -1 ||
      __syslib->__pthread_create(&t, 0, Watcher, (void *)(intptr_t)kq)) {
    sys_close(kq);
    return;
  }
  g_kq = kq;
  g_pid = getpid();
}
