#include "libc/calls/calls.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/calls/syscall_support-sysv.internal.h"
#include "libc/runtime/runtime.h"
#include "libc/str/str.h"
#include "libc/thread/thread.h"

// the files behind this process's file mappings on xnu, by the path the
// descriptor had when mmap() ran: madvise(MADV_DONTNEED) over a private
// file mapping maps the file's pages back, and the kernel won't name the
// file of a copy-on-write region (proc_regionfilename answers nothing)

#define XNU_F_GETPATH 50

static struct {
  pthread_mutex_t lock;
  int n;
  struct {
    uintptr_t beg, end;
    int64_t off;
    char path[512];
  } v[32];
} g_mf = {PTHREAD_MUTEX_INITIALIZER};

static void Drop(int i) {
  g_mf.v[i] = g_mf.v[--g_mf.n];
}

/**
 * Notes a file mapping mmap() made.
 */
void __mapfile_note_xnu(void *addr, size_t len, int fd, int64_t off) {
  char path[1024];
  if (__sys_fcntl(fd, XNU_F_GETPATH, (uintptr_t)path) == -1)
    return;
  if (strlen(path) >= sizeof g_mf.v[0].path)
    return;
  uintptr_t beg = (uintptr_t)addr;
  uintptr_t end = (beg + len + __pagesize - 1) & -(uintptr_t)__pagesize;
  pthread_mutex_lock(&g_mf.lock);
  for (int i = 0; i < g_mf.n; ++i)
    if (beg < g_mf.v[i].end && end > g_mf.v[i].beg)
      Drop(i--);
  if (g_mf.n < (int)(sizeof(g_mf.v) / sizeof(g_mf.v[0]))) {
    g_mf.v[g_mf.n].beg = beg;
    g_mf.v[g_mf.n].end = end;
    g_mf.v[g_mf.n].off = off;
    strcpy(g_mf.v[g_mf.n].path, path);
    g_mf.n++;
  }
  pthread_mutex_unlock(&g_mf.lock);
}

/**
 * Forgets what munmap() took away: a range cut out of a mapping keeps
 * the parts still mapped.
 */
void __mapfile_unmapped_xnu(void *addr, size_t len) {
  if (!g_mf.n)
    return;
  uintptr_t beg = (uintptr_t)addr;
  uintptr_t end = (beg + len + __pagesize - 1) & -(uintptr_t)__pagesize;
  pthread_mutex_lock(&g_mf.lock);
  for (int i = 0; i < g_mf.n; ++i) {
    uintptr_t a = g_mf.v[i].beg, b = g_mf.v[i].end;
    if (end <= a || beg >= b)
      continue;
    if (beg <= a && end >= b) {
      Drop(i--);
    } else if (beg <= a) {
      g_mf.v[i].off += end - a;
      g_mf.v[i].beg = end;
    } else {
      // the part past a hole is forgotten with it
      g_mf.v[i].end = beg;
    }
  }
  pthread_mutex_unlock(&g_mf.lock);
}

/**
 * The file and offset behind address `addr`, or false.
 */
bool __mapfile_at_xnu(const void *addr, char *path, size_t n, int64_t *off) {
  bool ok = false;
  uintptr_t a = (uintptr_t)addr;
  pthread_mutex_lock(&g_mf.lock);
  for (int i = 0; i < g_mf.n; ++i)
    if (a >= g_mf.v[i].beg && a < g_mf.v[i].end) {
      if (strlen(g_mf.v[i].path) < n) {
        strcpy(path, g_mf.v[i].path);
        *off = g_mf.v[i].off + (int64_t)(a - g_mf.v[i].beg);
        ok = true;
      }
      break;
    }
  pthread_mutex_unlock(&g_mf.lock);
  return ok;
}

/**
 * Follows a mapping mremap() moved, the file offset moving with it.
 */
void __mapfile_moved_xnu(void *old, size_t oldsz, void *new, size_t newsz) {
  if (!g_mf.n || old == new)
    return;
  uintptr_t beg = (uintptr_t)old, end = beg + oldsz;
  uintptr_t nbeg = (uintptr_t)new;
  pthread_mutex_lock(&g_mf.lock);
  for (int i = 0; i < g_mf.n; ++i) {
    uintptr_t a = g_mf.v[i].beg, b = g_mf.v[i].end;
    if (end <= a || beg >= b)
      continue;
    if (a < beg || b > end) {
      // a mapping moved in part: forgotten
      Drop(i--);
      continue;
    }
    g_mf.v[i].beg = a - beg + nbeg;
    g_mf.v[i].end = g_mf.v[i].beg + (b - a);
    if (g_mf.v[i].end > nbeg + newsz)
      g_mf.v[i].end = nbeg + newsz;
  }
  pthread_mutex_unlock(&g_mf.lock);
}
