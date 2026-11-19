#include "libc/calls/calls.h"
#include "libc/calls/rawsyscall.internal.h"
#include "libc/calls/struct/rlimit.h"
#include "libc/sysv/pib.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/strace.h"
#include "libc/isystem/sys/syscall.h"
#include "libc/runtime/runtime.h"
#include "libc/sysv/consts/map.h"
#include "libc/sysv/consts/prot.h"
#include "libc/sysv/errfuns.h"
#include "libc/thread/thread.h"

// the program break. linux keeps it in the kernel. the other systems
// get a reserved arena whose pages are made writable as the break
// moves up, and inaccessible again as it moves down
#define ARENA (256 * 1024 * 1024)

static struct {
  pthread_mutex_t lock;
  char *base;
  char *cur;
} g_brk = {PTHREAD_MUTEX_INITIALIZER};

static char *brk_page(char *p) {
  return (char *)(((uintptr_t)p + __pagesize - 1) & -__pagesize);
}

// -errno, with the break in *out
static int brk_move(char *want, char **out) {
  if (IsLinux()) {
    char *got = (char *)__raw_syscall_linux(SYS_brk, (long)want, 0, 0, 0, 0, 0);
    if (want && got < want)
      return -ENOMEM;
    *out = got;
    return 0;
  }
  if (!g_brk.base) {
    char *p = mmap(0, ARENA, PROT_NONE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (p == MAP_FAILED)
      return -errno;
    g_brk.base = g_brk.cur = p;
  }
  if (want) {
    if (want < g_brk.base || want > g_brk.base + ARENA)
      return -ENOMEM;
    if ((size_t)(want - g_brk.base) >
        ~__get_pib()->rlimit[RLIMIT_DATA].rlim_cur)
      return -ENOMEM;
    char *old_end = brk_page(g_brk.cur), *new_end = brk_page(want);
    if (new_end > old_end) {
      if (mprotect(old_end, new_end - old_end, PROT_READ | PROT_WRITE))
        return -ENOMEM;
    } else if (new_end < old_end) {
      mprotect(new_end, old_end - new_end, PROT_NONE);
    }
    g_brk.cur = want;
  }
  *out = g_brk.cur;
  return 0;
}

/**
 * Sets the end of the data segment.
 *
 * @return 0 on success, or -1 w/ errno
 * @raise ENOMEM if the break can't be put there
 */
int brk(void *addr) {
  char *cur = 0;
  int rc, err;
  pthread_mutex_lock(&g_brk.lock);
  err = brk_move(addr, &cur);
  pthread_mutex_unlock(&g_brk.lock);
  if (err) {
    errno = -err;
    rc = -1;
  } else {
    rc = 0;
  }
  STRACE("brk(%p) → %d% m", addr, rc);
  return rc;
}

/**
 * Moves the end of the data segment.
 *
 * @param increment is added to the break, and may be negative
 * @return the previous break, or -1 w/ errno
 * @raise ENOMEM if the break can't move that far
 */
void *sbrk(intptr_t increment) {
  char *cur = 0, *res;
  int err;
  pthread_mutex_lock(&g_brk.lock);
  err = brk_move(0, &cur);
  if (!err && increment)
    err = brk_move(cur + increment, &res);
  pthread_mutex_unlock(&g_brk.lock);
  if (err) {
    errno = -err;
    res = (void *)-1;
  } else {
    res = cur;
  }
  STRACE("sbrk(%ld) → %p% m", increment, res);
  return res;
}
