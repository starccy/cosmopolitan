/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2020 Justine Alexandra Roberts Tunney                              │
│                                                                              │
│ Permission to use, copy, modify, and/or distribute this software for         │
│ any purpose with or without fee is hereby granted, provided that the         │
│ above copyright notice and this permission notice appear in all copies.      │
│                                                                              │
│ THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL                │
│ WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED                │
│ WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE             │
│ AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL         │
│ DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR        │
│ PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER               │
│ TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR             │
│ PERFORMANCE OF THIS SOFTWARE.                                                │
╚─────────────────────────────────────────────────────────────────────────────*/
#include "libc/calls/calls.h"
#include "libc/calls/flocks.h"
#include "libc/calls/fifo.internal.h"
#include "libc/calls/fasync.internal.h"
#include "libc/calls/internal.h"
#include "libc/calls/pipesz.internal.h"
#include "libc/calls/pty.internal.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/dce.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/hostlibc.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/peer.internal.h"
#include "libc/intrin/weaken.h"

void __getdents_forget_xnu(int);
void __xnu_unix_peer_closing(int);
void __xnu_tcp_closing(int);
void __xnu_udp_close(int);
#include "libc/nt/runtime.h"
#include "libc/runtime/zipos.internal.h"
#include "libc/sock/syscall_fd.internal.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/procfs/procfs.internal.h"
#include "libc/sysv/consts/in.h"

static int close_impl(int fd) {

  // handle obvious case
  if (fd < 0)
    return ebadf();

  // give kprintf() the opportunity to dup() stderr
  if (fd == 2 && !__vforked && _weaken(kloghandle))
    _weaken(kloghandle)();

  // unix isn't required to track fds. a vforked child (posix_spawn's
  // too) skips the kqueue bookkeeping: its lock may be held by a thread
  // of the parent
  if (fd >= __get_pib()->fds.n) {
    if (IsWindows() || IsMetal())
      return ebadf();
    if (IsXnu() && !__vforked && _weaken(__epoll_forget_kq))
      _weaken(__epoll_forget_kq)(fd);
    if (IsXnu() && !__vforked && _weaken(__fasync_close_xnu))
      _weaken(__fasync_close_xnu)(fd);
    return sys_close(fd);
  }

  // if we're vforked on unix then we can't even modify f->kind
  if (__vforked && !(IsWindows() || IsMetal()))
    return sys_close(fd);

  // a plain unix descriptor keeps no state in the table. the kernel may
  // hand its number to another thread the moment it is closed, and an
  // inotify close can take a while in there, so the slot must not be
  // marked reserved meanwhile: that thread's close of the same number
  // would then come back EBADF without ever reaching the kernel
  int rc = 0;
  struct Fd *f = __get_pib()->fds.p + fd;
  f->zipdir = 0;
  // windows reads it when it closes the socket, see closesocket-nt.c
  if (!IsWindows())
    f->listening = false;
  if (IsXnu() && _weaken(__epoll_forget_kq))
    _weaken(__epoll_forget_kq)(fd);
  if (f->xnuseq && _weaken(__xnu_unix_seq_closing))
    _weaken(__xnu_unix_seq_closing)(fd);
  f->xnuseq = false;
  if ((f->xnupeer || f->ncredseg) && _weaken(__xnu_unix_peer_closing))
    _weaken(__xnu_unix_peer_closing)(fd);
  if (f->xnupeeked && _weaken(__xnu_peek_drop))
    _weaken(__xnu_peek_drop)(fd);
  f->xnupeeked = false;
  f->xnusndbuf = 0;
  f->xnusnddeficit = false;
  if (f->xnuabstract && _weaken(__abstract_closing))
    _weaken(__abstract_closing)(fd, f);
  if (IsXnu() && _weaken(__getdents_forget_xnu))
    _weaken(__getdents_forget_xnu)(fd);
  if (IsXnu() && _weaken(__fasync_close_xnu))
    _weaken(__fasync_close_xnu)(fd);
  if (IsXnu() && f->pipelock && _weaken(__flockpipe_close_xnu))
    _weaken(__flockpipe_close_xnu)(fd);
  if (f->xnuown && _weaken(__xnu_tcp_closing))
    _weaken(__xnu_tcp_closing)(fd);
  f->xnuabstract = false;
  f->shut = 0;
  if (IsXnu()) {
    f->devzero = false;
    f->devfull = false;
    f->devnull = false;
  }
  // off windows the mark is all a pty master has in the table, and the
  // number can be handed out again for anything
  if (!(IsWindows() || IsMetal())) {
    f->ptymaster = false;
    f->xnupidfd = 0;
    f->xnusigfd = false;
    f->xnuopath = 0;
    f->xnudgram6 = false;
  }
  if (f->inowatch) {
    if (_weaken(__ino_fd))
      _weaken(__ino_fd)(fd, IN_CLOSE);
    f->inowatch = false;
  }
  if (f->xnuudp) {
    if (_weaken(__xnu_udp_close))
      _weaken(__xnu_udp_close)(fd);
    f->xnuudp = false;
    f->xnuicmp = 0;
    f->xnudisc = 0;
    f->xnuladdrset = 0;
    f->xnumloop = 0;
    f->soerror = 0;
    f->portlocked = false;
    f->reuseport = false;
    f->reuseaddr = false;
    f->bound6 = 0;
    f->mcbind = 0;
    f->nticmp = 0;
    f->icmpconn = false;
    f->sndbuf = f->rcvbuf = 0;
    f->recvopts = 0;
    f->sotimestamp = false;
    f->stamp = 0;
  }
  if (!(IsWindows() || IsMetal()) &&
      atomic_load_explicit(&f->kind, memory_order_acquire) == kFdEmpty)
    return sys_close(fd);
  // atomically close file descriptor table entry
  if (IsWindows() && _weaken(__epoll_forget))
    _weaken(__epoll_forget)(fd);
  // host C runtimes let go of their stdin, stdout or stderr as well
  if (IsWindows() && fd <= 2 && !__vforked && _weaken(__host_std_closing))
    _weaken(__host_std_closing)(fd);
  switch (atomic_exchange(&f->kind, kFdReserved)) {
    case kFdEmpty:
      if (IsWindows() || IsMetal()) {
        rc = ebadf();
      } else {
        rc = sys_close(fd);
      }
      break;
    case kFdReserved:
      return ebadf();
    case kFdZip:
      if (!(IsWindows() || IsMetal())) {
        // as with an eventfd below: the kernel can hand the number to
        // another thread as soon as it's closed, so the slot goes first
        struct ZiposHandle *h = (struct ZiposHandle *)(intptr_t)f->handle;
        __releasefd(fd);
        rc = sys_close(fd);
        if (_weaken(__zipos_drop))
          _weaken(__zipos_drop)(h);
        return rc;
      }
      if (_weaken(__zipos_close))
        rc = _weaken(__zipos_close)(fd);
      break;
    case kFdProc:
      if (_weaken(__procfs_close))
        rc = _weaken(__procfs_close)(fd);
      break;
    case kFdEvent:
      if (!__vforked) {
        if ((f->evflags & __EFD_TIMERFD) && _weaken(__timerfd_close))
          _weaken(__timerfd_close)(f);
        if ((f->evflags & __EFD_INOTIFY) && _weaken(__inotify_close))
          _weaken(__inotify_close)(f);
        if ((f->evflags & __EFD_MQUEUE) && _weaken(__mq_close_xnu))
          _weaken(__mq_close_xnu)(f);
      }
      if (IsWindows()) {
        if (!__vforked || f->was_created_during_vfork)
          if (!CloseHandle(f->handle))
            rc = __winerr();
      } else {
        // the kernel hands the number to another thread the moment it's
        // closed, and that thread's eventfd then owns this slot: so the
        // slot is given back before the close, and the peer taken out
        // of it first
        int peer = f->evpeer;
        __releasefd(fd);
        if (peer >= 0)
          sys_close(peer);
        return sys_close(fd);
      }
      break;
#if SupportsMetal()
    case kFdSerial:
      break;
#endif
#if SupportsWindows()
    case kFdDevRandom:
      break;
    case kFdEpoll:
      if (!__vforked || f->was_created_during_vfork)
        if (_weaken(__epoll_close))
          rc = _weaken(__epoll_close)(f);
      break;
    case kFdFile:
      if (!__vforked)
        if (_weaken(__flocks_close))
          _weaken(__flocks_close)(f);
      if (f->pty && _weaken(__pty_close_nt)) {
        if (!__vforked || f->was_created_during_vfork)
          rc = _weaken(__pty_close_nt)(f);
        break;
      }
      if (!__vforked || f->was_created_during_vfork) {
        if (f->type == kFifoMark && _weaken(__fifo_close_nt))
          _weaken(__fifo_close_nt)(f);
        else if (f->fifow)
          CloseHandle(f->fifow);
        if (f->cursor)
          __cursor_unref(f->cursor);
        __peer_unref_nt(f);  // a socketpair message end
        if (atomic_load_explicit(&f->inflight, memory_order_acquire) &&
            _weaken(__defer_close_nt) && _weaken(__defer_close_nt)(f->handle)) {
          // another thread's read or write of the pipe finishes first
        } else if (!CloseHandle(f->handle)) {
          rc = __winerr();
        }
        // a writer waiting for room learns the readers went
        if ((f->pipeid || f->type == kFifoMark) && _weaken(__pipe_room_freed_nt))
          _weaken(__pipe_room_freed_nt)();
      }
      break;
    case kFdDevNull:
    case kFdConsole:
      if (!__vforked || f->was_created_during_vfork)
        if (!CloseHandle(f->handle))
          rc = __winerr();
      break;
    case kFdSocket:
      if (f->scm && _weaken(__scm_forget_nt))
        _weaken(__scm_forget_nt)(f);
      if (f->udg && _weaken(__udg_close_nt))
        _weaken(__udg_close_nt)(f);
      if (!__vforked || f->was_created_during_vfork) {
        if (_weaken(__unix_close_unread_nt))
          _weaken(__unix_close_unread_nt)(f);
        if (_weaken(__unix_abstract_release_nt))
          _weaken(__unix_abstract_release_nt)(fd);
        __peer_unref_nt(f);
        if (_weaken(sys_closesocket_nt))
          rc = _weaken(sys_closesocket_nt)(f);
      }
      break;
#endif
    default:
      rc = ebadf();
      break;
  }

  // wipe fd and update lowest file descriptor number
  // we do this even if there was an underlying os error
  if (IsWindows() && _weaken(__fasync_close))
    _weaken(__fasync_close)(fd);
  if (IsWindows() && f->pipelock && _weaken(__flockpipe_close))
    _weaken(__flockpipe_close)(f);
  f->listening = false;
  __releasefd(fd);

  return rc;
}

/**
 * Closes file descriptor.
 *
 * This function releases resources returned by functions such as:
 *
 * - openat()
 * - socket()
 * - accept()
 * - pipe()
 * - socketpair()
 * - landlock_create_ruleset()
 *
 * This function should never be reattempted if an error is returned;
 * however, that doesn't mean the error should be ignored. This goes
 * against the conventional wisdom of looping on `EINTR`.
 *
 * @return 0 on success, or -1 w/ errno
 * @raise EINTR if signal was delivered; do *not* retry
 * @raise EBADF if `fd` is negative or not open
 * @raise EIO if a low-level i/o error occurred
 * @asyncsignalsafe
 * @vforksafe
 */
int close(int fd) {
  bool gate = IsWindows() && !__vforked;
  if (gate)
    __fds_close_enter();
  int rc;
  if (__vforked || !_weaken(__zipos_wcount) ||
      !atomic_load_explicit(_weaken(__zipos_wcount), memory_order_relaxed) ||
      (rc = _weaken(__zipos_wclose)(fd, close_impl)) == -2)
    rc = close_impl(fd);
  if (gate)
    atomic_fetch_sub_explicit(&__fds_closing, 1, memory_order_release);
  STRACE("close(%d) → %d% m", fd, rc);
  return rc;
}
