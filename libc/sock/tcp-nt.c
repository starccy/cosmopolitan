#include "libc/calls/internal.h"
#include "libc/calls/sig.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/fds.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/nt/winsock.h"
#include "libc/sock/internal.h"
#include "libc/sock/tcpinfo.internal.h"
#include "libc/sysv/consts/poll.h"
#include "libc/sysv/consts/sicode.h"
#include "libc/sysv/consts/sig.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/pib.h"
#if SupportsWindows()

// linux's tcp where winsock differs, once a connection is up:
//
// - poll() says POLLHUP once both directions are down or the connection
//   is gone; winsock says it as soon as the peer's fin is in, which
//   linux reports as POLLIN and POLLRDHUP alone
// - a reset is an error reported once, to SO_ERROR, poll() or the next
//   send or receive; after that a receive reads end of file and a send
//   is EPIPE. winsock says the reset on every call and never to
//   SO_ERROR
// - a reset after the peer's fin, which winsock says as
//   WSAECONNABORTED, leaves a receive reading end of file and makes the
//   error EPIPE

// winsock's poll bits
#define POLLERR_    0x0001
#define POLLRDNORM_ 0x0100

textwindows static int tcp_state(struct Fd *f) {
  struct tcp_info_linux ti;
  int e = errno;
  int rc = __tcpinfo_nt(f, &ti);
  errno = e;
  return rc ? TCPI_CLOSE : ti.tcpi_state;
}

textwindows static bool tcp_connected(struct Fd *f) {
  return f->kind == kFdSocket && __inet_stream_nt(f) &&
         f->connecting == kSockConnected && !f->listening;
}

textwindows static void tcp_reset_seen(struct Fd *f, int err) {
  if (f->tcpreset)
    return;
  f->tcpreset = true;
  if (!f->soerror)
    f->soerror = err;
}

/**
 * Finds out whether the peer reset a connected tcp socket, for
 * SO_ERROR, which winsock answers with 0 after a reset.
 */
textwindows void __tcp_reset_check_nt(struct Fd *f) {
  if (!tcp_connected(f) || f->tcpreset)
    return;
  struct sys_pollfd_nt p = {f->handle, POLLRDNORM_};
  if (WSAPoll(&p, 1, 0) == 1 && (p.revents & POLLERR_))
    tcp_reset_seen(f, ECONNRESET);
}

/**
 * Makes what winsock's poll() said of a connected tcp socket linux's,
 * when it said POLLHUP or POLLERR. Takes and returns linux's bits.
 */
textwindows int __tcp_poll_nt(int fd, int events, int revents) {
  struct Fd *f = __get_pib()->fds.p + fd;
  if (!(revents & (POLLHUP | POLLERR)) || !tcp_connected(f))
    return revents;
  int state = tcp_state(f);
  int rd = events & (POLLIN | POLLRDNORM | POLLRDHUP);
  int wr = events & (POLLOUT | POLLWRNORM);
  if (state == TCPI_CLOSE) {
    if (revents & POLLERR)
      tcp_reset_seen(f, ECONNRESET);
    return POLLHUP | rd | wr | (f->soerror ? POLLERR : 0);
  }
  bool gotfin = state == TCPI_CLOSE_WAIT || state == TCPI_CLOSING ||
                state == TCPI_LAST_ACK || state == TCPI_TIME_WAIT ||
                (f->shut & 1);
  bool sentfin = state == TCPI_FIN_WAIT1 || state == TCPI_FIN_WAIT2 ||
                 state == TCPI_CLOSING || state == TCPI_LAST_ACK ||
                 state == TCPI_TIME_WAIT || (f->shut & 2);
  revents &= ~(POLLHUP | POLLRDHUP);
  if (gotfin)
    revents |= rd;
  if (gotfin && sentfin)
    revents |= POLLHUP;
  return revents;
}

/**
 * Makes a failed receive of a connected tcp socket say a reset the way
 * linux does.
 */
textwindows ssize_t __tcp_recv_rc_nt(struct Fd *f, ssize_t rc, int e) {
  // a connection accept() handed out already reset, see accept-nt.c
  if (rc == -1 && errno == ENOTCONN && f->tcpreset)
    errno = ECONNRESET;
  if (rc != -1 || (errno != ECONNRESET && errno != ECONNABORTED) ||
      !tcp_connected(f))
    return rc;
  if (errno == ECONNABORTED) {
    tcp_reset_seen(f, EPIPE);
    errno = e;
    return 0;
  }
  tcp_reset_seen(f, ECONNRESET);
  int err = __sock_take_error_nt(f);
  if (!err) {
    errno = e;
    return 0;
  }
  errno = err;
  return -1;
}

/**
 * Makes a failed send of a connected tcp socket say a reset the way
 * linux does. A send that's EPIPE raises SIGPIPE unless `nosignal`.
 */
textwindows ssize_t __tcp_send_rc_nt(struct Fd *f, ssize_t rc, bool nosignal) {
  // a connection accept() handed out already reset, see accept-nt.c
  if (rc == -1 && errno == ENOTCONN && f->tcpreset)
    errno = ECONNRESET;
  if (rc != -1 || !tcp_connected(f))
    return rc;
  if (errno == ECONNABORTED) {
    // the caller makes it EPIPE and raises SIGPIPE
    tcp_reset_seen(f, EPIPE);
    __sock_take_error_nt(f);
    return rc;
  }
  if (errno != ECONNRESET)
    return rc;
  tcp_reset_seen(f, ECONNRESET);
  int err = __sock_take_error_nt(f);
  if (err) {
    errno = err;
    return -1;
  }
  errno = EPIPE;
  if (!nosignal)
    __sig_raise(SIGPIPE, SI_KERNEL);
  return -1;
}

/**
 * Says ENOTCONN for a tcp socket whose peer reset the connection, as
 * linux's getpeername() does.
 */
textwindows bool __tcp_was_reset_nt(struct Fd *f) {
  if (!tcp_connected(f))
    return false;
  __tcp_reset_check_nt(f);
  return f->tcpreset;
}

#endif /* SupportsWindows() */
