#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/calls/syscall_support-sysv.internal.h"
#include "libc/calls/termios.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/fmt/itoa.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/at.h"
#include "libc/sysv/consts/baud.internal.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/termios.h"

#define TIOCPTYGRANT 0x20007454
#define TIOCPTYUNLK  0x20007452
#define TIOCPTYGNAME 0x40807453

// xnu's ptsopen() gives a slave nobody has open its TTYDEF termios each
// time; a slave found that way gets linux's tty_std_termios instead
static void __pts_defaults_xnu(int fd) {
  struct termios t;
  if (tcgetattr(fd, &t) || t.c_iflag != (BRKINT | ICRNL | IXON | IXANY | IMAXBEL) ||
      t.c_oflag != (OPOST | ONLCR) || t.c_cflag != (B9600 | CS8 | CREAD | HUPCL) ||
      t.c_lflag != (ISIG | ICANON | ECHO | ECHOE | ECHOCTL | ECHOKE | IEXTEN))
    return;
  t.c_iflag = ICRNL | IXON;
  t.c_cflag = B38400 | CS8 | CREAD;
  t.c_lflag = ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHOCTL | ECHOKE | IEXTEN;
  t._c_ispeed = t._c_ospeed = 38400;
  memset(t.c_cc, 0, sizeof(t.c_cc));
  t.c_cc[VINTR] = 'C' - 64;
  t.c_cc[VQUIT] = '\\' - 64;
  t.c_cc[VERASE] = 0177;
  t.c_cc[VKILL] = 'U' - 64;
  t.c_cc[VEOF] = 'D' - 64;
  t.c_cc[VMIN] = 1;
  t.c_cc[VSTART] = 'Q' - 64;
  t.c_cc[VSTOP] = 'S' - 64;
  t.c_cc[VSUSP] = 'Z' - 64;
  t.c_cc[VREPRINT] = 'R' - 64;
  t.c_cc[VDISCARD] = 'O' - 64;
  t.c_cc[VWERASE] = 'W' - 64;
  t.c_cc[VLNEXT] = 'V' - 64;
  tcsetattr(fd, TCSANOW, &t);
}

/**
 * Called by open() on xnu for a slave just opened.
 */
void __pts_opened_xnu(int fd, const char *path) {
  if (strncmp(path, "/dev/ttys", 9) || path[9] < '0' || path[9] > '9')
    return;
  int e = errno;
  __pts_defaults_xnu(fd);
  errno = e;
}

/**
 * Makes a pty master just opened on xnu behave like linux's /dev/ptmx,
 * whose slave the opener owns from the start. Programs written for
 * linux skip grantpt(), and the unlock here spares the ones that skip
 * unlockpt() as well. The descriptor is marked, since what xnu does at
 * the end of a pty differs from linux and read() and epoll() go by the
 * mark to paper over it.
 */
void __ptmx_opened_xnu(int fd) {
  int e = errno;
  sys_ioctl(fd, TIOCPTYGRANT, 0);
  sys_ioctl(fd, TIOCPTYUNLK, 0);
  __fds_lock();
  if (__ensurefds_unlocked(fd) != -1)
    __get_pib()->fds.p[fd].ptymaster = true;
  __fds_unlock();
  errno = e;
}

/**
 * Carries the pty master, pidfd, signalfd and O_PATH marks to a descriptor
 * dup()ed from one, and off a number a dup landed on. The mark is all a master has in the table
 * off windows, and the kernel knows nothing of it.
 */
int __ptmx_postdup_xnu(int oldfd, int newfd) {
  if (!IsXnu() || __vforked || newfd < 0 || oldfd == newfd)
    return newfd;
  struct Fds *fds = &__get_pib()->fds;
  bool mark = oldfd < fds->n && fds->p[oldfd].ptymaster;
  int pidfd = oldfd < fds->n ? fds->p[oldfd].xnupidfd : 0;
  bool sigfd = oldfd < fds->n && fds->p[oldfd].xnusigfd;
  int opath = oldfd < fds->n ? fds->p[oldfd].xnuopath : 0;
  if (!mark && !pidfd && !sigfd && !opath &&
      !(newfd < fds->n && (fds->p[newfd].ptymaster || fds->p[newfd].xnupidfd ||
                           fds->p[newfd].xnusigfd ||
                           fds->p[newfd].xnuopath)))
    return newfd;
  int e = errno;
  __fds_lock();
  if (__ensurefds_unlocked(newfd) != -1) {
    fds->p[newfd].ptymaster = mark;
    fds->p[newfd].xnupidfd = pidfd;
    fds->p[newfd].xnusigfd = sigfd;
    fds->p[newfd].xnuopath = opath;
    if (sigfd)
      fds->p[newfd].evsigs = fds->p[oldfd].evsigs;
    if (sigfd || pidfd)
      fds->p[newfd].flags = fds->p[oldfd].flags;
  }
  __fds_unlock();
  errno = e;
  return newfd;
}

/**
 * Opens the slave of a pty master on xnu, never as the controlling
 * terminal.
 *
 * @return fd of the slave, or -1 w/ errno (ENOTTY if fd isn't a master)
 */
int __ptm_slave_xnu(int fd, int flags) {
  char name[128];
  if (sys_ioctl(fd, TIOCPTYGNAME, name) == -1)
    return -1;
  int s = sys_openat(AT_FDCWD, name, flags | O_NOCTTY, 0);
  if (s != -1)
    __pts_defaults_xnu(s);
  return s;
}

/**
 * Makes a terminal the session's controlling one, as linux does.
 *
 * Linux hands the terminal to a session leader that has none the moment
 * it opens one without O_NOCTTY, and keeps it until the session ends.
 * Xnu assigns it on open too but drops it again when that descriptor
 * closes, where the ioctl's assignment stays, so we do the ioctl.
 */
void __pts_ctty_xnu(int fd, const char *path) {
  int e = errno;
  if (strncmp(path, "/dev/tty", 8) && strncmp(path, "/dev/pts/", 9) &&
      strcmp(path, "/dev/console"))
    return;
  if (sys_getsid(0) == getpid()) {
    int tty = sys_openat(AT_FDCWD, "/dev/tty", O_RDWR | O_NOCTTY, 0);
    if (tty == -1)
      sys_ioctl(fd, __ioctl2host(TIOCSCTTY), 0);
    else
      sys_close(tty);
  }
  errno = e;
}

/**
 * Turns linux's /dev/pts/N into the xnu slave name /dev/ttysNNN.
 *
 * @return true if `out` was filled in
 */
bool __ptsname_xnu(const char *path, char out[64]) {
  if (strncmp(path, "/dev/pts/", 9) || !path[9])
    return false;
  const char *p = path + 9;
  int n = 0;
  for (; *p; ++p) {
    if (*p < '0' || *p > '9' || n >= 100000)
      return false;
    n = n * 10 + (*p - '0');
  }
  char *q = stpcpy(out, "/dev/ttys");
  if (n < 100)
    *q++ = '0';
  if (n < 10)
    *q++ = '0';
  FormatInt32(q, n);
  return true;
}

/**
 * Turns the xnu slave name /dev/ttysNNN into linux's /dev/pts/N.
 *
 * open() takes either spelling.
 *
 * @return true if `path` was rewritten in place
 */
bool __ptsname_linux_xnu(char *path) {
  if (strncmp(path, "/dev/ttys", 9) || !path[9])
    return false;
  int n = 0;
  for (const char *p = path + 9; *p; ++p) {
    if (*p < '0' || *p > '9' || n >= 100000)
      return false;
    n = n * 10 + (*p - '0');
  }
  FormatInt32(stpcpy(path, "/dev/pts/"), n);
  return true;
}

/**
 * Does a terminal ioctl, on the slave when xnu's pty master refuses it.
 *
 * Linux's master answers termios and window size requests for its
 * slave, where xnu's says ENOTTY; the slave is opened for the call and
 * closed again.
 */
int __ioctl_tty_xnu(int fd, unsigned long request, void *arg) {
  int rc = sys_ioctl(fd, request, arg);
  if (rc == -1 && errno == ENOTTY && IsXnu()) {
    int e = errno;
    int s = __ptm_slave_xnu(fd, O_RDWR);
    if (s == -1) {
      errno = e;
      return -1;
    }
    rc = sys_ioctl(s, request, arg);
    e = errno;
    sys_close(s);
    errno = e;
  }
  return rc;
}
