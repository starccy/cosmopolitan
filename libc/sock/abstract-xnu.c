#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/fds.h"
#include "libc/calls/state.internal.h"
#include "libc/macros.h"
#include "libc/sock/internal.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/sock/struct/sockaddr.internal.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/at.h"
#include "libc/sysv/consts/sock.h"
#include "libc/thread/thread.h"

// abstract AF_UNIX names on xnu, which has none: each is a file in a
// directory of its own, named by the hex of the name's bytes, so that
// the name reads back from the path. a name too long for xnu's 104
// byte sun_path is a hash instead, and only reads back as the path.
// linux drops a name with the socket that bound it; here the file is
// unlinked when the binding process closes the socket, and a file left
// behind by a crash is found dead and reused when the name is bound
// again

#define ABSTRACT_DIR "/tmp/.ape-abstract"
#define ABSTRACT_DIRLEN (sizeof(ABSTRACT_DIR) - 1)
#define XNU_SUN_PATH 104

static const char kHex[] = "0123456789abcdef";

// the names that were hashed, so they read back in this process
#define LONGNAMES 64
static struct {
  char path[XNU_SUN_PATH];
  char name[108];
  unsigned char len;
} longnames[LONGNAMES];
static int longnext;
static pthread_mutex_t longlock = PTHREAD_MUTEX_INITIALIZER;

static void LongRemember(const char *path, const char *name, size_t len) {
  pthread_mutex_lock(&longlock);
  for (int i = 0; i < LONGNAMES; ++i)
    if (!strcmp(longnames[i].path, path)) {
      pthread_mutex_unlock(&longlock);
      return;
    }
  int i = longnext++ % LONGNAMES;
  strcpy(longnames[i].path, path);
  memcpy(longnames[i].name, name, len);
  longnames[i].len = len;
  pthread_mutex_unlock(&longlock);
}

static bool LongRecall(const char *path, size_t pathlen, char *name,
                       size_t *len) {
  bool found = false;
  pthread_mutex_lock(&longlock);
  for (int i = 0; i < LONGNAMES && !found; ++i)
    if (strlen(longnames[i].path) == pathlen &&
        !memcmp(longnames[i].path, path, pathlen)) {
      memcpy(name, longnames[i].name, longnames[i].len);
      *len = longnames[i].len;
      found = true;
    }
  pthread_mutex_unlock(&longlock);
  return found;
}

/**
 * Says whether a linux AF_UNIX address names an abstract socket, and
 * where its bytes are.
 */
bool __abstract_name(const void *addr, uint32_t addrsize, const char **name,
                     size_t *len) {
  const struct sockaddr_un *sun = addr;
  uint32_t off = offsetof(struct sockaddr_un, sun_path);
  if (addrsize <= off || sun->sun_family != AF_UNIX || sun->sun_path[0])
    return false;
  *name = sun->sun_path + 1;
  *len = MIN(addrsize - off - 1, sizeof(sun->sun_path) - 1);
  return true;
}

/**
 * Writes the path that stands for an abstract name, and returns its
 * length. `path` holds at least XNU_SUN_PATH bytes.
 */
size_t __abstract_path(const char *name, size_t len, char *path) {
  size_t n = ABSTRACT_DIRLEN;
  memcpy(path, ABSTRACT_DIR, n);
  path[n++] = '/';
  if (!len) {
    path[n++] = '-';
  } else if (n + 2 * len < XNU_SUN_PATH) {
    for (size_t i = 0; i < len; ++i) {
      path[n++] = kHex[(name[i] >> 4) & 15];
      path[n++] = kHex[name[i] & 15];
    }
  } else {
    uint64_t a = __fnv(name, len);
    uint64_t b = __fnv(name + len / 2, len - len / 2) ^ __fnv(&a, sizeof(a));
    path[n++] = '~';
    for (int i = 60; i >= 0; i -= 4)
      path[n++] = kHex[(a >> i) & 15];
    for (int i = 60; i >= 0; i -= 4)
      path[n++] = kHex[(b >> i) & 15];
    path[n] = 0;
    LongRemember(path, name, len);
  }
  path[n] = 0;
  return n;
}

static int Unhex(char c) {
  if ('0' <= c && c <= '9')
    return c - '0';
  if ('a' <= c && c <= 'f')
    return c - 'a' + 10;
  return -1;
}

/**
 * Turns a path of ours back into the abstract name it stands for, which
 * a hashed one can't be. `name` holds at least 107 bytes.
 */
bool __abstract_unpath(const char *path, size_t pathlen, char *name,
                       size_t *len) {
  if (pathlen <= ABSTRACT_DIRLEN + 1 ||
      memcmp(path, ABSTRACT_DIR "/", ABSTRACT_DIRLEN + 1))
    return false;
  const char *h = path + ABSTRACT_DIRLEN + 1;
  size_t hl = pathlen - ABSTRACT_DIRLEN - 1;
  if (hl == 1 && h[0] == '-') {
    *len = 0;
    return true;
  }
  if (h[0] == '~')
    return LongRecall(path, pathlen, name, len);
  if ((hl & 1) || hl / 2 > 107)
    return false;
  for (size_t i = 0; i < hl; i += 2) {
    int hi = Unhex(h[i]), lo = Unhex(h[i + 1]);
    if (hi < 0 || lo < 0)
      return false;
    name[i / 2] = hi << 4 | lo;
  }
  *len = hl / 2;
  return true;
}

/**
 * Makes the directory the names live in, once.
 */
void __abstract_dir(void) {
  static bool made;
  if (made)
    return;
  made = true;
  int e = errno;
  if (!mkdir(ABSTRACT_DIR, 01777))
    chmod(ABSTRACT_DIR, 01777);
  errno = e;
}

/**
 * Says whether the socket file an abstract name stands for is dead, by
 * connecting a datagram socket to it: a live datagram socket takes the
 * connection and a live stream one says EPROTOTYPE, where nothing says
 * ECONNREFUSED.
 */
bool __abstract_stale(const void *bsdaddr, uint32_t bsdsize) {
  int e = errno;
  int s = __sys_socket(AF_UNIX, SOCK_DGRAM, 0);
  if (s == -1) {
    errno = e;
    return false;
  }
  bool stale = __sys_connect(s, bsdaddr, bsdsize) == -1 && errno == ECONNREFUSED;
  sys_close(s);
  errno = e;
  return stale;
}

/**
 * Remembers that `fd` bound an abstract name, for close().
 */
void __abstract_bound(int fd) {
  __fds_lock();
  if (__ensurefds_unlocked(fd) != -1) {
    __get_pib()->fds.p[fd].xnuabstract = true;
    __get_pib()->fds.p[fd].xnubinder = getpid();
  }
  __fds_unlock();
}

/**
 * Called by close() on xnu for a socket that bound an abstract name: the
 * file goes with it, when it's the process that bound it closing.
 */
void __abstract_closing(int fd, struct Fd *f) {
  f->xnuabstract = false;
  if (f->xnubinder != getpid())
    return;
  union sockaddr_storage_bsd ss;
  uint32_t len = sizeof(ss);
  int e = errno;
  if (__sys_getsockname(fd, &ss, &len) != -1 && ss.sa.sa_family == AF_UNIX &&
      len > 2) {
    size_t n = strnlen(ss.sun.sun_path, sizeof(ss.sun.sun_path));
    if (n > ABSTRACT_DIRLEN + 1 &&
        !memcmp(ss.sun.sun_path, ABSTRACT_DIR "/", ABSTRACT_DIRLEN + 1)) {
      char path[sizeof(ss.sun.sun_path) + 1];
      memcpy(path, ss.sun.sun_path, n);
      path[n] = 0;
      sys_unlinkat(AT_FDCWD, path, 0);
    }
  }
  errno = e;
}
