#include "libc/atomic.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/dce.h"
#include "libc/intrin/atomic.h"
#include "libc/macros.h"
#include "libc/nt/ntdll.h"
#if SupportsWindows()

// timeBeginPeriod(1) gets the scheduler tick down to 1ms, and a waitable
// timer only fires on a tick. The kernel can tick twice as fast when
// asked through ntdll. That is asked for while somebody sleeps, and
// given back when nobody does.
static atomic_int g_sleepers;

textwindows void __nt_fast_tick(bool enter) {
  uint32_t coarsest, finest, current;
  if (enter) {
    atomic_fetch_add(&g_sleepers, 1);
    if (!NtQueryTimerResolution(&coarsest, &finest, &current))
      NtSetTimerResolution(MIN(coarsest, finest), true, &current);
  } else if (atomic_fetch_sub(&g_sleepers, 1) == 1) {
    NtSetTimerResolution(0, false, &current);
  }
}

#endif /* __x86_64__ */
