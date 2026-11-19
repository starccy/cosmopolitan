#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/struct/timespec.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/fmt/itoa.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/fds.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/at.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/s.h"
#include "libc/sysv/pib.h"

// a pidfd over SCM_RIGHTS on xnu, where it's a kqueue and the kernel
// won't pass one: an unlinked file that says which process goes in its
// place, and the receiver makes a kqueue of its own at the number it
// was handed

#define XEVFILT_PROC  (-5)
#define XEVFILT_USER  (-10)
#define XEV_ADD       0x0001
#define XEV_ENABLE    0x0004
#define XNOTE_EXIT    0x80000000u
#define XNOTE_TRIGGER 0x01000000u

struct KeventXnu {
  uint64_t ident;
  int16_t filter;
  uint16_t flags;
  uint32_t fflags;
  int64_t data;
  uint64_t udata;
};

struct Note {
  char magic[16];
  int32_t pid;
  int32_t flags;
  int32_t evflags;
};

static const char kMagic[16] = "ape pidfd note\n";

/**
 * Returns a kqueue that turns readable when `pid` exits, readable at
 * once when the process can't be watched (it's gone, or a zombie).
 */
int __pidfd_kqueue_xnu(int pid) {
  int kq = sys_kqueue();
  if (kq == -1)
    return -1;
  struct KeventXnu ev = {pid, XEVFILT_PROC, XEV_ADD | XEV_ENABLE, XNOTE_EXIT};
  struct timespec zero = {0};
  if (sys_kevent(kq, &ev, 1, 0, 0, &zero) == -1) {
    struct KeventXnu u[2] = {{1, XEVFILT_USER, XEV_ADD | XEV_ENABLE},
                             {1, XEVFILT_USER, 0, XNOTE_TRIGGER}};
    sys_kevent(kq, u, 2, 0, 0, &zero);
  }
  return kq;
}

/**
 * Returns a descriptor to send in place of pidfd `fd`, which the caller
 * closes after the send, or -1 when `fd` isn't a pidfd or the note
 * can't be made.
 */
int __pidfd_standin_xnu(int fd) {
  static atomic_int seq;
  struct Fds *fds = &__get_pib()->fds;
  if (!IsXnu() || fd < 0 || fd >= fds->n || !fds->p[fd].xnupidfd)
    return -1;
  struct Note note = {.pid = fds->p[fd].xnupidfd,
                      .flags = fds->p[fd].flags,
                      .evflags = fds->p[fd].evflags};
  memcpy(note.magic, kMagic, sizeof(kMagic));
  int e = errno;
  char path[64], *p;
  p = stpcpy(path, "/tmp/.ape-pidfd.");
  p = FormatInt32(p, getpid());
  *p++ = '.';
  FormatInt32(p, atomic_fetch_add(&seq, 1));
  int tmp = openat(AT_FDCWD, path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (tmp == -1) {
    errno = e;
    return -1;
  }
  unlink(path);
  if (pwrite(tmp, &note, sizeof(note), 0) != sizeof(note)) {
    close(tmp);
    tmp = -1;
  }
  errno = e;
  return tmp;
}

/**
 * Turns `fd`, which recvmsg() was just handed, into a pidfd when it's
 * the note of one.
 */
void __pidfd_adopt_xnu(int fd) {
  struct stat st;
  struct Note note;
  int e = errno;
  if (!fstat(fd, &st) && S_ISREG(st.st_mode) && !st.st_nlink &&
      st.st_size == sizeof(note) &&
      pread(fd, &note, sizeof(note), 0) == sizeof(note) &&
      !memcmp(note.magic, kMagic, sizeof(kMagic))) {
    int cloexec = __sys_fcntl(fd, F_GETFD, 0);
    int kq = __pidfd_kqueue_xnu(note.pid);
    if (kq != -1) {
      // the note's file is closed by the kqueue taking its number
      if (sys_dup2(kq, fd, 0) != -1) {
        if (cloexec > 0)
          __sys_fcntl(fd, F_SETFD, FD_CLOEXEC);
        __fds_lock();
        if (__ensurefds_unlocked(fd) != -1) {
          struct Fd *f = __get_pib()->fds.p + fd;
          f->xnupidfd = note.pid;
          f->flags = note.flags;
          f->evflags = note.evflags;
        }
        __fds_unlock();
      }
      sys_close(kq);
    }
  }
  errno = e;
}
