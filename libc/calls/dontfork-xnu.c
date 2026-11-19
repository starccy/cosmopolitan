#include "libc/calls/calls.h"
#include "libc/calls/syscall_support-sysv.internal.h"
#include "libc/errno.h"
#include "libc/runtime/runtime.h"
#include "libc/sysv/errfuns.h"
#include "libc/thread/thread.h"

// madvise(MADV_DONTFORK) on xnu, which has no such advice, and on
// windows: the ranges are kept here, and a child of fork() unmaps them
// before anything else runs (proc/fork.c)

static struct {
  pthread_mutex_t lock;
  int n;
  struct {
    uintptr_t beg, end;
  } v[64];
} g_df = {PTHREAD_MUTEX_INITIALIZER};

// takes [beg, end) out of the table; false when a split finds no room
static bool Cut(uintptr_t beg, uintptr_t end) {
  for (int i = 0; i < g_df.n; ++i) {
    uintptr_t a = g_df.v[i].beg, b = g_df.v[i].end;
    if (end <= a || beg >= b)
      continue;
    if (beg <= a && end >= b) {
      g_df.v[i] = g_df.v[--g_df.n];
      --i;
    } else if (beg <= a) {
      g_df.v[i].beg = end;
    } else if (end >= b) {
      g_df.v[i].end = beg;
    } else {
      if (g_df.n >= (int)(sizeof(g_df.v) / sizeof(g_df.v[0])))
        return false;
      g_df.v[g_df.n].beg = end;
      g_df.v[g_df.n].end = b;
      g_df.n++;
      g_df.v[i].end = beg;
    }
  }
  return true;
}

/**
 * Marks a range as MADV_DONTFORK (`on`) or MADV_DOFORK.
 */
int __dontfork_xnu(void *addr, size_t len, bool on) {
  uintptr_t beg = (uintptr_t)addr;
  uintptr_t end = (beg + len + __pagesize - 1) & -(uintptr_t)__pagesize;
  int rc = 0;
  pthread_mutex_lock(&g_df.lock);
  if (!Cut(beg, end)) {
    rc = enomem();
  } else if (on) {
    if (g_df.n >= (int)(sizeof(g_df.v) / sizeof(g_df.v[0]))) {
      rc = enomem();
    } else {
      g_df.v[g_df.n].beg = beg;
      g_df.v[g_df.n].end = end;
      g_df.n++;
    }
  }
  pthread_mutex_unlock(&g_df.lock);
  return rc;
}

/**
 * Forgets a range munmap() took away.
 */
void __dontfork_unmapped_xnu(void *addr, size_t len) {
  if (!g_df.n)
    return;
  uintptr_t beg = (uintptr_t)addr;
  uintptr_t end = (beg + len + __pagesize - 1) & -(uintptr_t)__pagesize;
  pthread_mutex_lock(&g_df.lock);
  Cut(beg, end);
  pthread_mutex_unlock(&g_df.lock);
}

/**
 * Unmaps the marked ranges in a child of fork().
 */
void __dontfork_forked_xnu(void) {
  for (int i = 0; i < g_df.n; ++i)
    munmap((void *)g_df.v[i].beg, g_df.v[i].end - g_df.v[i].beg);
  g_df.n = 0;
}

/**
 * Follows a mapping mremap() moved: the marked part of the old range
 * is marked in the new one, up to its size.
 */
void __dontfork_moved_xnu(void *old, size_t oldsz, void *new, size_t newsz) {
  if (!g_df.n || old == new)
    return;
  uintptr_t beg = (uintptr_t)old, end = beg + oldsz;
  uintptr_t nbeg = (uintptr_t)new, nend = nbeg + newsz;
  pthread_mutex_lock(&g_df.lock);
  int n = g_df.n;
  for (int i = 0; i < n; ++i) {
    uintptr_t a = g_df.v[i].beg, b = g_df.v[i].end;
    if (end <= a || beg >= b)
      continue;
    uintptr_t ma = (a > beg ? a : beg) - beg + nbeg;
    uintptr_t mb = (b < end ? b : end) - beg + nbeg;
    if (mb > nend)
      mb = nend;
    if (ma < mb && g_df.n < (int)(sizeof(g_df.v) / sizeof(g_df.v[0]))) {
      g_df.v[g_df.n].beg = ma;
      g_df.v[g_df.n].end = mb;
      g_df.n++;
    }
  }
  Cut(beg, end);
  pthread_mutex_unlock(&g_df.lock);
}
