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
#include "libc/assert.h"
#include "libc/calls/internal.h"
#include "libc/calls/pipesz.internal.h"
#include "libc/calls/pty.internal.h"
#include "libc/intrin/peer.internal.h"
#include "libc/calls/sig.internal.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/struct/sigset.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/calls/struct/timespec.h"
#include "libc/calls/struct/timespec.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/cosmotime.h"
#include "libc/dce.h"
#include "libc/sysv/consts/af.h"
#include "libc/errno.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/getenv.h"
#include "libc/intrin/nomultics.h"
#include "libc/intrin/weaken.h"
#include "libc/macros.h"
#include "libc/intrin/strace.h"
#include "libc/limits.h"
#include "libc/nt/console.h"
#include "libc/nt/enum/accessmask.h"
#include "libc/nt/enum/afd.h"
#include "libc/nt/enum/filesharemode.h"
#include "libc/nt/enum/filetype.h"
#include "libc/nt/enum/ioctl.h"
#include "libc/nt/enum/sio.h"
#include "libc/nt/enum/status.h"
#include "libc/nt/enum/wait.h"
#include "libc/nt/errors.h"
#include "libc/nt/events.h"
#include "libc/nt/files.h"
#include "libc/nt/ipc.h"
#include "libc/nt/thread.h"
#include "libc/nt/memory.h"
#include "libc/nt/nt/file.h"
#include "libc/nt/ntdll.h"
#include "libc/nt/process.h"
#include "libc/nt/runtime.h"
#include "libc/nt/enum/fileinformationclass.h"
#include "libc/nt/struct/afd.h"
#include "libc/nt/struct/filepipelocalinformation.h"
#include "libc/nt/struct/iostatusblock.h"
#include "libc/nt/struct/overlapped.h"
#include "libc/str/str.h"
#include "libc/nt/struct/objectattributes.h"
#include "libc/nt/struct/pollfd.h"
#include "libc/nt/struct/unicodestring.h"
#include "libc/nt/synchronization.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/nt/time.h"
#include "libc/nt/winsock.h"
#include "libc/runtime/runtime.h"
#include "libc/sock/internal.h"
#include "libc/sock/struct/pollfd.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/poll.h"
#include "libc/sysv/consts/sicode.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/thread/posixthread.internal.h"
#if SupportsWindows()

// <sync libc/sysv/consts.sh>
#define POLLERR_    0x0001  // implied in events
#define POLLHUP_    0x0002  // implied in events
#define POLLNVAL_   0x0004  // implied in events
#define POLLIN_     0x0300
#define POLLRDNORM_ 0x0100
#define POLLRDBAND_ 0x0200
#define POLLOUT_    0x0010
#define POLLWRNORM_ 0x0010
#define POLLWRBAND_ 0x0020  // MSDN undocumented
#define POLLPRI_    0x0400

// a pty answers in linux's bits, see ptyio-nt.c
textwindows static short sys_poll_nt_ptyevents(short nt) {
  short ev = 0;
  if (nt & POLLRDNORM_)
    ev |= POLLIN;
  if (nt & POLLPRI_)
    ev |= POLLPRI;
  if (nt & POLLWRNORM_)
    ev |= POLLOUT;
  return ev;
}

textwindows static short sys_poll_nt_ptyrevents(short lx) {
  short nt = 0;
  if (lx & POLLIN)
    nt |= POLLRDNORM_;
  if (lx & POLLPRI)
    nt |= POLLPRI_;
  if (lx & POLLOUT)
    nt |= POLLWRNORM_;
  if (lx & POLLERR)
    nt |= POLLERR_;
  if (lx & POLLHUP)
    nt |= POLLHUP_;
  if (lx & POLLNVAL)
    nt |= POLLNVAL_;
  return nt;
}

textwindows static short sys_poll_nt_pty(struct Fd *f, short events) {
  return sys_poll_nt_ptyrevents(
      __pty_poll_nt(f, sys_poll_nt_ptyevents(events)));
}
#define POLLPRI_    0x0400  // MSDN unsupported

#define POLL_PIPE_MS 10
// </sync libc/sysv/consts.sh>

#define kNtObjInherit 0x00000002u
#define kNtFileOpen   1

// Pipes signal nothing, so the wait between looks at them decides how
// soon a byte written by another thread shows up. It's 1ms for the first
// POLL_BUDGET_MS of a call, which covers a round trip between threads,
// and POLL_PIPE_MS once the call has been quiet for longer than that.
// COSMOPOLITAN_POLL_MS moves the boundary; 0 turns the fast phase off.
// A set with sockets in it gets an afd poll request per socket, whose
// event then waits next to the signal event and the console and eventfd
// handles in one call; see sys_poll_nt_arm(). A set too big for that
// (64 handles) sleeps in WSAPoll(), which no signal can wake, so that
// sleep is cut into POLL_INTERVAL_MS pieces and any handles next to
// the sockets are looked at on the pipe schedule.
#define POLL_BUDGET_MS 250

// a wait that ends on the caller's deadline gets the fine scheduler tick
// for its last POLL_COARSE_MS only
#define POLL_COARSE_MS 32

textwindows static int sys_poll_nt_budget(void) {
  static int budget = -1;
  if (budget == -1) {
    int ms = POLL_BUDGET_MS;
    const char *s = __getenv(environ, "COSMOPOLITAN_POLL_MS").s;
    if (s) {
      ms = 0;
      for (; '0' <= *s && *s <= '9' && ms < 60000; ++s)
        ms = ms * 10 + (*s - '0');
    }
    budget = ms;
  }
  return budget;
}

textwindows static uint32_t sys_poll_nt_pipems(struct timespec started) {
  int budget = sys_poll_nt_budget();
  if (budget > 0) {
    struct timespec now = sys_clock_gettime_monotonic_nt();
    if (timespec_tomillis(timespec_subz(now, started)) < budget)
      return 1;
  }
  return POLL_PIPE_MS;
}

__msabi extern typeof(WaitForMultipleObjects)
    *const __imp_WaitForMultipleObjects;

// a wait in WSAPoll() can't be woken by a signal, so it's cut into
// POLL_INTERVAL_MS pieces. one that has the signal event in its set
// doesn't need that.
textwindows static uint32_t sys_poll_nt_waitms(struct timespec deadline,
                                               bool sliced) {
  struct timespec now = sys_clock_gettime_monotonic_nt();
  if (timespec_cmp(now, deadline) < 0) {
    struct timespec remain = timespec_sub(deadline, now);
    int64_t millis = timespec_tomillis(remain);
    uint32_t waitfor = MIN(millis, 0xfffffffeu);
    return sliced ? MIN(waitfor, POLL_INTERVAL_MS) : waitfor;
  } else {
    return 0;  // we timed out
  }
}

// a socket's readiness as a handle: an afd poll request completes
// when the socket is in a state it asked about, and the event it's
// issued with then waits in WaitForMultipleObjects() next to consoles
// and eventfds. the request is cancelled once the wait returns, and
// WSAPoll() does the reporting as before.
struct PollArm {
  int64_t event;
  struct NtIoStatusBlock iosb;
  struct NtAfdPollInfo info;
};

textwindows static int64_t sys_poll_nt_afd(void) {
  static _Atomic(int64_t) afd;
  int64_t h = atomic_load_explicit(&afd, memory_order_acquire);
  if (h)
    return h;
  static const char16_t name[] = u"\\Device\\Afd\\Cosmo";
  struct NtUnicodeString us = {sizeof(name) - sizeof(name[0]), sizeof(name),
                               (char16_t *)name};
  struct NtObjectAttributes oa = {sizeof(oa), 0, &us, kNtObjInherit, 0, 0};
  struct NtIoStatusBlock iosb;
  NtStatus st = NtCreateFile(&h, kNtSynchronize, &oa, &iosb, 0, 0,
                             kNtFileShareRead | kNtFileShareWrite, kNtFileOpen,
                             0, 0, 0);
  if (!NtSuccess(st)) {
    STRACE("open \\Device\\Afd failed %#x", st);
    h = -1;
  }
  int64_t old = 0;
  if (!atomic_compare_exchange_strong_explicit(
          &afd, &old, h, memory_order_release, memory_order_acquire)) {
    if (h != -1)
      CloseHandle(h);
    h = old;
  }
  return h;
}

textwindows static uint32_t sys_poll_nt_afdmask(short ev) {
  uint32_t a = kNtAfdPollLocalClose | kNtAfdPollAbort | kNtAfdPollConnectFail |
               kNtAfdPollDisconnect;
  if (ev & POLLRDNORM_)
    a |= kNtAfdPollReceive | kNtAfdPollAccept;
  if (ev & POLLRDBAND_)
    a |= kNtAfdPollReceiveExpedited;
  if (ev & POLLWRNORM_)
    a |= kNtAfdPollSend;
  return a;
}

textwindows static void sys_poll_nt_disarm(struct PollArm *arms, int n) {
  int64_t afd = sys_poll_nt_afd();
  for (int i = 0; i < n; ++i) {
    struct NtIoStatusBlock iosb;
    NtCancelIoFileEx(afd, &arms[i].iosb, &iosb);
    // the request writes into arms[] when it completes, so it has to
    // be over before this frame goes away. the event is manual reset
    // so a completion the wait already consumed is still visible here
    WaitForSingleObject(arms[i].event, -1u);
    CloseHandle(arms[i].event);
  }
}

// returns false with nothing left in flight if a socket can't be armed
textwindows static bool sys_poll_nt_arm(struct sys_pollfd_nt *sockfds, int sn,
                                        struct PollArm *arms, int64_t *hands) {
  int i;
  int64_t afd = sys_poll_nt_afd();
  if (afd == -1)
    return false;
  for (i = 0; i < sn; ++i) {
    struct PollArm *a = arms + i;
    int64_t base;
    uint32_t bytes;
    if (WSAIoctl(sockfds[i].handle, kNtSioBaseHandle, 0, 0, &base,
                 sizeof(base), &bytes, 0, 0) == -1)
      base = sockfds[i].handle;
    if (!(a->event = CreateEvent(0, true, false, 0)))
      break;
    a->info.Timeout = INT64_MAX;
    a->info.NumberOfHandles = 1;
    a->info.Exclusive = 0;
    a->info.Handles[0].Handle = base;
    a->info.Handles[0].Events = sys_poll_nt_afdmask(sockfds[i].events);
    a->info.Handles[0].Status = 0;
    a->iosb.Status = kNtStatusPending;
    NtStatus st = NtDeviceIoControlFile(afd, a->event, 0, 0, &a->iosb,
                                        kNtIoctlAfdPoll, &a->info,
                                        sizeof(a->info), &a->info,
                                        sizeof(a->info));
    if (st == kNtStatusSuccess) {
      SetEvent(a->event);
    } else if (st != kNtStatusPending) {
      STRACE("afd poll on socket %ld failed %#x", sockfds[i].handle, st);
      CloseHandle(a->event);
      break;
    }
    hands[i] = a->event;
  }
  if (i < sn) {
    sys_poll_nt_disarm(arms, i);
    return false;
  }
  return true;
}

// a descriptor another thread closed while the call was in flight:
// linux reports POLLNVAL for it, and the rest of the array goes on.
// returns how many entries were marked, 0 if the handles are all
// still the ones the fd table has.
textwindows static int sys_poll_nt_stale(struct pollfd *fds, int *indices,
                                         int64_t *handles, size_t stride,
                                         int n) {
  int found = 0;
  __fds_lock();
  for (int i = 0; i < n; ++i) {
    int fi = indices[i];
    int64_t h = *(int64_t *)((char *)handles + i * stride);
    if (fds[fi].revents)
      continue;
    if (!__isfdopen(fds[fi].fd) ||
        __get_pib()->fds.p[fds[fi].fd].handle != h) {
      fds[fi].revents = POLLNVAL_;
      ++found;
    }
  }
  __fds_unlock();
  return found;
}

// WSAPoll() fails the whole call if any one socket handle upsets it
// (ENOTSOCK for a handle winsock doesn't own, EINVAL for some shared
// duplicates). linux instead marks that pollfd POLLNVAL and lets the
// rest of the set report. this polls each socket on its own so one bad
// descriptor can't blind the others. returns how many entries got
// revents, marking the ones winsock still rejects POLLNVAL.
textwindows static int sys_poll_nt_probe(struct pollfd *fds, int *indices,
                                         struct sys_pollfd_nt *sockfds, int n) {
  int found = 0;
  for (int i = 0; i < n; ++i) {
    int fi = indices[i];
    if (fds[fi].revents)
      continue;
    struct sys_pollfd_nt one = {sockfds[i].handle, sockfds[i].events, 0};
    int r = WSAPoll(&one, 1, 0);
    if (r > 0 && one.revents) {
      fds[fi].revents |= one.revents;
      ++found;
    } else if (r == -1) {
      fds[fi].revents = POLLNVAL_;
      ++found;
    }
  }
  return found;
}

// Polls on the New Technology.
//
// This function is used to implement poll() and select(). You may poll
// on sockets, files and the console at the same time. We also poll for
// both signals and posix thread cancelation, while the poll is polling
// a SOCK_DGRAM or SOCK_SEQPACKET socketpair end, answered the way linux
// does: writable while the pipe has room or the peer is gone, and a gone
// peer hangs up SOCK_SEQPACKET, which then reads end of file
// a pipe whose other end is closed
textwindows static bool sys_poll_nt_pipegone(int64_t h) {
  struct NtFilePipeLocalInformation pi;
  struct NtIoStatusBlock io;
  return !NtQueryInformationFile(h, &io, &pi, sizeof(pi),
                                 kNtFilePipeLocalInformation) &&
         pi.NamedPipeState == 4;  // FILE_PIPE_CLOSING_STATE
}

textwindows static short sys_poll_nt_msgpipe(struct Fd *f, int64_t h,
                                             short ev) {
  struct NtFilePipeLocalInformation pi;
  struct NtIoStatusBlock io;
  bool gone;
  if (NtQueryInformationFile(h, &io, &pi, sizeof(pi),
                             kNtFilePipeLocalInformation)) {
    // a disconnected pipe answers no questions: the peer is gone, which
    // a SOCK_SEQPACKET end reads as end of file, not an error
    if (f->type == SOCK_DGRAM)
      return POLLERR_;
    memset(&pi, 0, sizeof(pi));
    gone = true;
  } else {
    gone = pi.NamedPipeState == 4;  // FILE_PIPE_CLOSING_STATE
  }
  short r = 0;
  if (pi.ReadDataAvailable)
    r |= POLLRDNORM_;
  if (gone && f->type != SOCK_DGRAM)
    r |= POLLRDNORM_ | POLLHUP_;
  // a shut read side reads end of file; so does the peer's shut write
  // side, which a SOCK_SEQPACKET end sees as linux's read hangup
  if (f->shut & 1)
    r |= POLLRDNORM_;
  if (f->type != SOCK_DGRAM && (__peer_shut_other_nt(f) & 2))
    r |= POLLRDNORM_ | POLLHUP_;
  // writable the way linux's datagram socket is: while what's in flight
  // is no more than a quarter of SO_SNDBUF, which the pipe's quota
  // stands in for; a gone peer is writable so the write can fail
  uint32_t used, limit;
  if (gone || (_weaken(__scm_msgpipe_inflight_nt) &&
               _weaken(__scm_msgpipe_inflight_nt)(f, &used, &limit) &&
               used * 4 <= limit))
    r |= POLLWRNORM_;
  return (r & ev) | (r & POLLHUP_);
}

// what a pipe in the set is waited on with: 0 the pipe schedule, 1 a
// zero byte read of its own that completes once a byte or a hangup
// arrives, 2 a room slot that reads in this process set, see pipesz-nt.c
enum { kPollPipeSliced, kPollPipeRead, kPollPipeRoom };

struct PollPipe {
  char how;
  int64_t room;   // the room slot's event, held until poll() returns
  int64_t saved;  // the handle the slot's wait object stands in for
  struct NtOverlapped ov;
};

struct PollPipes {
  int cap;  // slots, one per handle in the set
  struct PollPipe *p;
};

static char g_poll_dummy;

// whether a pipe handle does overlapped i/o, which an inherited one
// made by CreatePipe() doesn't
textwindows static bool sys_poll_nt_async(int64_t h) {
  struct NtIoStatusBlock iosb;
  uint32_t mode = 0;
  return !NtQueryInformationFile(h, &iosb, &mode, sizeof(mode),
                                 kNtFileModeInformation) &&
         !(mode & 0x30);  // FILE_SYNCHRONOUS_IO_ALERT | _NONALERT
}

// puts the pipes' own wait objects in their slots. false when one of
// them is ready already, or a room slot was just taken: either way the
// set is looked at again before anything waits
textwindows static bool sys_poll_nt_pipes_arm(struct PollPipes *pp,
                                              int64_t *filehands, int pn,
                                              uint32_t *waitfor) {
  bool again = false;
  pn = MIN(pn, pp->cap);
  for (int i = 0; i < pn; ++i) {
    pp->p[i].saved = 0;
    if (pp->p[i].how == kPollPipeRead) {
      int64_t ev;
      if (!(ev = CreateEventTls())) {
        pp->p[i].how = kPollPipeSliced;
        *waitfor = MIN(*waitfor, POLL_PIPE_MS);
        continue;
      }
      pp->p[i].ov = (struct NtOverlapped){.hEvent = ev};
      if (ReadFile(filehands[i], &g_poll_dummy, 0, 0, &pp->p[i].ov) ||
          GetLastError() != kNtErrorIoPending) {
        CloseEventTls(ev);
        pp->p[i].how = kPollPipeSliced;
        again = true;
        continue;
      }
      pp->p[i].saved = filehands[i];
      filehands[i] = ev;
    } else if (pp->p[i].how == kPollPipeRoom) {
      if (!pp->p[i].room) {
        if (!(pp->p[i].room = __pipe_room_watch_nt())) {
          pp->p[i].how = kPollPipeSliced;
          *waitfor = MIN(*waitfor, POLL_PIPE_MS);
          continue;
        }
        again = true;
      }
      pp->p[i].saved = filehands[i];
      filehands[i] = pp->p[i].room;
    }
  }
  return !again;
}

// takes the pipes' wait objects out of their slots again. the read
// that was put in flight is called off, and a room slot that woke the
// wait is reset before the pipe is looked at
textwindows static void sys_poll_nt_pipes_disarm(struct PollPipes *pp,
                                                 int64_t *filehands, int pn,
                                                 uint32_t wi) {
  pn = MIN(pn, pp->cap);
  for (int i = 0; i < pn; ++i) {
    if (!pp->p[i].saved)
      continue;
    if (pp->p[i].how == kPollPipeRead) {
      uint32_t got;
      CancelIoEx(pp->p[i].saved, &pp->p[i].ov);
      GetOverlappedResult(pp->p[i].saved, &pp->p[i].ov, &got, true);
      CloseEventTls(filehands[i]);
    } else if (wi == i) {
      ResetEvent(pp->p[i].room);
    }
    filehands[i] = pp->p[i].saved;
    pp->p[i].saved = 0;
  }
}

textwindows static int sys_poll_nt_actual_impl(
    struct pollfd *fds, uint64_t nfds, struct timespec deadline,
    struct timespec started, sigset_t waitmask, struct sys_pollfd_nt *sockfds,
    int *sockindices, size_t sockcap, struct PollArm *arms, int armcap,
    struct PeerHold *held, int *nheld, struct PollPipes *pp) {
  int fileindices[64];
  int64_t filehands[64];
  int i, rc, ev, kind, gotsocks, armed;
  bool gotpipe = false;
  bool gotevent = false;
  bool gotconsole = false;
  bool canarm;
  bool sockwoke = false;
  bool shutwake;
  bool fast, atdeadline;
  bool timed = timespec_cmp(deadline, timespec_max) < 0;
  uint32_t cm, fi, sn, pn, nh, avail, waitfor, pipems, already_slept;

  // ensure revents is cleared
  for (i = 0; i < nfds; ++i)
    fds[i].revents = 0;

  // divide files from sockets
  // check for invalid file descriptors
  __fds_lock();
  for (rc = sn = pn = i = 0; i < nfds; ++i) {
    if (fds[i].fd < 0)
      continue;
    if (__isfdopen(fds[i].fd)) {
      kind = __get_pib()->fds.p[fds[i].fd].kind;
      if (kind == kFdSocket) {
        struct Fd *f = __get_pib()->fds.p + fds[i].fd;
        // an inet socket's failed connect or ICMP error is ours to
        // report, see inetsock-nt.c; a connect under way or an ICMP
        // error that may come means asking WSAPoll() for more than
        // the caller did, which is masked out of the answer
        short extra = 0;
        short pre = _weaken(__inet_poll_nt)
                        ? _weaken(__inet_poll_nt)(f, fds[i].events, &extra)
                        : 0;
        if (pre) {
          fds[i].revents = pre;
          rc += 1;
          continue;
        }
        // we can use WSAPoll() for these fds
        // WSAPoll whines if we pass POLLNVAL, POLLHUP, or POLLERR.
        sockindices[sn] = i;
        sockfds[sn].handle = f->handle;
        sockfds[sn].events =
            (fds[i].events & (POLLRDNORM_ | POLLRDBAND_ | POLLWRNORM_)) |
            extra;
        sockfds[sn].revents = 0;
        ++sn;
        // a packet socket's ipv6 capture is watched along with it, when
        // the array has room left for the fds still to come
        if (f->family == AF_PACKET && f->pkthandle6 &&
            sn + (nfds - i - 1) < sockcap) {
          sockindices[sn] = i;
          sockfds[sn].handle = f->pkthandle6;
          sockfds[sn].events = sockfds[sn - 1].events;
          sockfds[sn].revents = 0;
          ++sn;
        }
      } else if (kind == kFdFile && __get_pib()->fds.p[fds[i].fd].pty) {
        // a pty end waits on its readiness events, one per direction
        int64_t ph[2];
        int np = __pty_poll_handles_nt(__get_pib()->fds.p + fds[i].fd,
                                       sys_poll_nt_ptyevents(fds[i].events),
                                       ph, held + *nheld);
        if (held[*nheld].p)
          ++*nheld;
        if (pn + np >= ARRAYLEN(fileindices) - 1) {
          rc = einval();
          break;
        }
        gotevent = true;
        for (int k = 0; k < np; ++k) {
          fileindices[pn] = i;
          filehands[pn] = ph[k];
          ++pn;
        }
      } else if (kind == kFdFile || kind == kFdConsole || kind == kFdEvent ||
                 kind == kFdEpoll) {
        // we can use WaitForMultipleObjects() for these fds
        gotconsole |= kind == kFdConsole;
        gotevent |= kind == kFdEvent || kind == kFdEpoll;
        if (pn == ARRAYLEN(fileindices) - 1) {  // last slot for signal event
          rc = einval();
          break;
        }
        fileindices[pn] = i;
        filehands[pn] = __get_pib()->fds.p[fds[i].fd].handle;
        ++pn;
      } else if (kind == kFdDevNull || kind == kFdDevRandom || kind == kFdZip ||
                 kind == kFdProc) {
        // we can't wait on these kinds via win32
        if (fds[i].events & (POLLRDNORM_ | POLLWRNORM_)) {
          // the linux kernel does this irrespective of oflags
          fds[i].revents = fds[i].events & (POLLRDNORM_ | POLLWRNORM_);
        }
      } else {
        // unsupported file type
        fds[i].revents = POLLNVAL_;
      }
    } else {
      // file not open
      fds[i].revents = POLLNVAL_;
    }
    rc += !!fds[i].revents;
  }
  __fds_unlock();
  if (rc == -1)
    return rc;

  // another process on this console may have changed the mouse bit
  if (gotconsole && (__ttyconf.magic & kTtyUncanon))
    sys_console_sync_nt();

  // the socket events go after the signal event in filehands[]
  canarm = sn && sn <= armcap && pn + 1 + sn <= ARRAYLEN(filehands);

  // perform poll operation
  for (;;) {

    // check input status of pipes / consoles without blocking
    // this ensures any socket fds won't starve them of events
    // we can't poll file handles, so we just mark those ready
    // pipes are waited on by objects of their own unless the sockets
    // sleep in WSAPoll(), which sees nothing else
    bool pipewait = !sn || canarm;
    for (i = 0; i < pn; ++i) {
      fi = fileindices[i];
      if (i < pp->cap)
        pp->p[i].how = kPollPipeSliced;
      // a pty's second handle belongs to the same entry
      if (i && fileindices[i - 1] == fi)
        continue;
      ev = fds[fi].events;
      ev &= POLLRDNORM_ | POLLWRNORM_;
      if ((__get_pib()->fds.p[fds[fi].fd].flags & O_ACCMODE) == O_RDONLY)
        ev &= ~POLLWRNORM_;
      if ((__get_pib()->fds.p[fds[fi].fd].flags & O_ACCMODE) == O_WRONLY)
        ev &= ~POLLRDNORM_;
      kind = __get_pib()->fds.p[fds[fi].fd].kind;
      if (kind == kFdFile && __get_pib()->fds.p[fds[fi].fd].pty) {
        fds[fi].revents =
            sys_poll_nt_pty(__get_pib()->fds.p + fds[fi].fd, fds[fi].events);
      } else if (kind == kFdEvent || kind == kFdEpoll) {
        // an eventfd is readable while its counter is nonzero and
        // writable until it's at its maximum, a message queue while it
        // has room; an epoll fd is readable while its port holds a
        // completion, and never writable
        struct Fd *ef = __get_pib()->fds.p + fds[fi].fd;
        bool full =
            (ef->evflags & __EFD_MQUEUE)
                ? _weaken(__mq_full) && _weaken(__mq_full)(ef)
                : __atomic_load_n(&ef->evcount, __ATOMIC_RELAXED) >=
                      0xfffffffffffffffeull;
        // a pidfd only ever reads
        fds[fi].revents = kind == kFdEvent && !full &&
                                  !(ef->evflags & __EFD_PIDFD)
                              ? fds[fi].events & POLLWRNORM_
                              : 0;
        // a signalfd is readable while a signal is there for this thread
        if ((fds[fi].events & POLLRDNORM_) &&
            !WaitForSingleObject(filehands[i], 0) &&
            (kind != kFdEvent || !(ef->evflags & __EFD_SIGNALFD) ||
             !_weaken(__signalfd_ready) || _weaken(__signalfd_ready)(ef)))
          fds[fi].revents |= POLLRDNORM_;
      } else if (kind == kFdFile &&
                 (__get_pib()->fds.p[fds[fi].fd].mode & 0170000) == 0140000) {
        gotpipe = true;
        fds[fi].revents = sys_poll_nt_msgpipe(__get_pib()->fds.p + fds[fi].fd,
                                              filehands[i], ev);
      } else if ((ev & POLLWRNORM_) && !(ev & POLLRDNORM_)) {
        fds[fi].revents = fds[fi].events & (POLLRDNORM_ | POLLWRNORM_);
        // linux errors a pipe writer with no readers left, and has it
        // wait while less than a page of its capacity is free
        if (GetFileType(filehands[i]) == kNtFileTypePipe) {
          if (sys_poll_nt_pipegone(filehands[i])) {
            fds[fi].revents |= POLLERR_;
          } else if (!__get_pib()->fds.p[fds[fi].fd].pty &&
                     !__pipe_writable_nt(__get_pib()->fds.p + fds[fi].fd,
                                         filehands[i])) {
            fds[fi].revents &= ~POLLWRNORM_;
            if (pipewait && i < pp->cap &&
                __pipe_reader_here_nt(__get_pib()->fds.p + fds[fi].fd,
                                      filehands[i]))
              pp->p[i].how = kPollPipeRoom;
            else
              gotpipe = true;
          }
        }
      } else if ((__get_pib()->fds.p[fds[fi].fd].flags & O_ACCMODE) ==
                     O_WRONLY &&
                 GetFileType(filehands[i]) == kNtFileTypePipe) {
        // a write end asked about input has only its readers' absence
        // to report
        fds[fi].revents = sys_poll_nt_pipegone(filehands[i]) ? POLLERR_ : 0;
      } else if (GetFileType(filehands[i]) == kNtFileTypePipe) {
        if (pipewait && i < pp->cap && !__get_pib()->fds.p[fds[fi].fd].fifow &&
            sys_poll_nt_async(filehands[i]))
          pp->p[i].how = kPollPipeRead;
        else
          gotpipe = true;
        if (PeekNamedPipe(filehands[i], 0, 0, 0, &avail, 0)) {
          if (avail) {
            fds[fi].revents = POLLRDNORM_;
            // and hangs up a reader whose writers are gone
            if (sys_poll_nt_pipegone(filehands[i]))
              fds[fi].revents |= POLLHUP_;
          }
          // a fifo opened O_RDWR writes through its second handle
          if (__get_pib()->fds.p[fds[fi].fd].fifow &&
              __pipe_writable_nt(__get_pib()->fds.p + fds[fi].fd,
                                 __get_pib()->fds.p[fds[fi].fd].fifow))
            fds[fi].revents |= ev & POLLWRNORM_;
        } else if (GetLastError() == kNtErrorHandleEof ||
                   GetLastError() == kNtErrorBrokenPipe) {
          fds[fi].revents = POLLHUP_;
        } else {
          fds[fi].revents = POLLERR_;
        }
      } else if (GetConsoleMode(filehands[i], &cm)) {
        switch (CountConsoleInputBytes()) {
          case 0:
            fds[fi].revents = fds[fi].events & POLLWRNORM_;
            break;
          case -1:
            fds[fi].revents = POLLHUP_;
            break;
          default:
            fds[fi].revents = fds[fi].events & (POLLRDNORM_ | POLLWRNORM_);
            break;
        }
      } else {
        fds[fi].revents = fds[fi].events & (POLLRDNORM_ | POLLWRNORM_);
      }
      fds[fi].revents &= fds[fi].events | POLLERR_ | POLLHUP_ | POLLNVAL_;
      rc += !!fds[fi].revents;
    }

    // determine how long to wait. a set that can't be armed sleeps in
    // WSAPoll(), which sees nothing else, so a console next to the
    // sockets is then looked at in slices too, the way a pipe is
    waitfor = sys_poll_nt_waitms(deadline, !canarm);
    pipems = 0;
    if (gotpipe || ((gotevent || gotconsole) && sn && !canarm)) {
      pipems = sys_poll_nt_pipems(started);
      if (waitfor > pipems)
        waitfor = pipems;
    }
    // a set that sleeps in WSAPoll() keeps the fine tick throughout,
    // since it can only be given whole milliseconds
    atdeadline =
        timed && waitfor && waitfor == sys_poll_nt_waitms(deadline, false);
    if (atdeadline && waitfor > POLL_COARSE_MS && (canarm || !sn)) {
      waitfor -= POLL_COARSE_MS;
      atdeadline = false;
    }
    fast = (timed && sn && !canarm) || atdeadline || pipems == 1;

    // check for events and/or readiness on sockets
    // we always do this due to issues with POLLOUT
    if (sn) {
      // if we need to wait, then we prefer to wait inside WSAPoll()
      // this ensures network events are received in ~10µs not ~10ms
      if (!rc && waitfor && !canarm) {
        if (__sigcheck(waitmask, false))
          return -1;
        already_slept = waitfor;
      } else {
        already_slept = 0;
      }
      if (fast && already_slept)
        __nt_fast_tick(true);
      gotsocks = WSAPoll(sockfds, sn, already_slept);
      if (fast && already_slept)
        __nt_fast_tick(false);
      if (gotsocks == -1) {
        if ((gotsocks = sys_poll_nt_probe(fds, sockindices, sockfds, sn))) {
          rc += gotsocks;
          break;
        }
        return __winsockerr();
      }
      // a wakeup the driver gave that winsock won't report would come
      // straight back, so the call sleeps in slices from here on
      if (sockwoke) {
        sockwoke = false;
        if (!gotsocks)
          canarm = false;
      }
      if (gotsocks) {
        bool spin = false;
        for (i = 0; i < sn; ++i)
          if (sockfds[i].revents) {
            fi = sockindices[i];
            struct Fd *f = __get_pib()->fds.p + fds[fi].fd;
            short r = sockfds[i].revents;
            // a connect that WSAPoll() says is over, an ICMP error it
            // says is readable: asked about again now that it's known
            short extra = 0;
            short pre = _weaken(__inet_poll_nt)
                            ? _weaken(__inet_poll_nt)(f, fds[fi].events, &extra)
                            : 0;
            if (pre) {
              r = pre;
            } else {
              r &= fds[fi].events | POLLERR_ | POLLHUP_ | POLLNVAL_;
              // readable with a datagram the caller didn't ask about,
              // which WSAPoll() would keep saying at once
              if (!r && extra)
                spin = true;
            }
            if (r) {
              if (!fds[fi].revents)
                ++rc;
              fds[fi].revents |= r;
            }
          }
        if (!rc && spin && waitfor) {
          if (__sigcheck(waitmask, false))
            return -1;
          SleepEx(1, false);
        }
      } else if (already_slept) {
        if (__sigcheck(waitmask, false))
          return -1;
      }
    } else {
      already_slept = 0;
    }

    // a socket shut down on this side reports that in ppoll(), which
    // winsock won't tell us about, so the wait ends when there's
    // something for it to report: both sides shut is a hangup, a shut
    // read side answers a poller asking about input or a read hangup
    shutwake = false;
    for (i = 0; i < sn; ++i) {
      char shut = __get_pib()->fds.p[fds[sockindices[i]].fd].shut;
      if (shut == 3 || ((shut & 1) && (fds[sockindices[i]].events &
                                       (POLLRDNORM_ | POLLHUP_))))
        shutwake = true;
    }

    // return if we observed events
    if (rc || !waitfor || shutwake)
      break;

    // if nothing has happened and we haven't already waited in poll()
    // then we can wait on consoles, pipes, and signals simultaneously
    // this ensures low latency for apps like emacs which with no sock
    // here we shall actually report that something can be written too
    if (!already_slept) {
      if (!sys_poll_nt_pipes_arm(pp, filehands, pn, &waitfor)) {
        sys_poll_nt_pipes_disarm(pp, filehands, pn, -1u);
        continue;
      }
      nh = pn + 1;
      armed = 0;
      if (canarm) {
        if (sys_poll_nt_arm(sockfds, sn, arms, filehands + nh)) {
          armed = sn;
          nh += sn;
        } else {
          canarm = false;
          sys_poll_nt_pipes_disarm(pp, filehands, pn, -1u);
          continue;
        }
      }
      if (!(filehands[pn] = __interruptible_start(waitmask))) {
        sys_poll_nt_disarm(arms, armed);
        sys_poll_nt_pipes_disarm(pp, filehands, pn, -1u);
        return __winerr();
      }
      //!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!//
      // a poller is also woken by shutdown(), and just looks again
      atomic_store(&_pthread_self()->pt_blocker, PT_BLOCKER_POLL);
      int sig = 0;
      uint32_t wi = pn;
      if (!_is_canceled() &&
          !(_weaken(__sig_get) && (sig = _weaken(__sig_get)(waitmask)))) {
        if (atdeadline) {
          // in 100ns units from the deadline, since a millisecond count
          // would be rounded up after a coarse wait
          struct timespec left =
              timespec_subz(deadline, sys_clock_gettime_monotonic_nt());
          int64_t due = -(int64_t)((timespec_tonanos(left) + 99) / 100);
          __nt_fast_tick(true);
          wi = NtWaitForMultipleObjects(nh, filehands, kNtWaitAny, false,
                                        &due);
          __nt_fast_tick(false);
          if (wi >= 0xc0000000u) {
            SetLastError(RtlNtStatusToDosError(wi));
            wi = -1u;
          }
        } else {
          if (fast)
            __nt_fast_tick(true);
          wi = __imp_WaitForMultipleObjects(nh, filehands, 0, waitfor);
          if (fast)
            __nt_fast_tick(false);
        }
      }
      //!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!/!//
      __interruptible_end();
      sys_poll_nt_disarm(arms, armed);
      sys_poll_nt_pipes_disarm(pp, filehands, pn, wi);
      if (wi > pn && wi < nh) {
        // a socket woke us; the next pass reports it through WSAPoll()
        sockwoke = true;
        continue;
      }
      if (wi == -1u) {
        // win32 wait failure
        if (GetLastError() == kNtErrorInvalidHandle &&
            (rc = sys_poll_nt_stale(fds, fileindices, filehands,
                                    sizeof(*filehands), pn))) {
          break;
        }
        return __winerr();
      }
      if (wi == pn) {
        // our signal event was signalled
        int handler_was_called = 0;
        if (sig)
          handler_was_called = _weaken(__sig_relay)(sig, SI_KERNEL, waitmask);
        if (_check_cancel() == -1)
          return -1;
        if (handler_was_called)
          return eintr();
      } else if ((wi ^ kNtWaitAbandoned) < pn) {
        // this is possibly because a process or thread was killed
        fds[fileindices[wi ^ kNtWaitAbandoned]].revents = POLLERR_;
        ++rc;
      } else if (wi < pn) {
        fi = fileindices[wi];
        // one of the handles we polled is ready for fi/o
        if (__get_pib()->fds.p[fds[fi].fd].pty) {
          fds[fi].revents = sys_poll_nt_pty(__get_pib()->fds.p + fds[fi].fd,
                                            fds[fi].events);
        } else if (GetConsoleMode(filehands[wi], &cm)) {
          switch (CountConsoleInputBytes()) {
            case 0:
              // it's possible there was input and it was handled by the
              // ICANON reader, and therefore should not be reported yet
              if (fds[fi].events & POLLWRNORM_)
                fds[fi].revents = POLLWRNORM_;
              break;
            case -1:
              fds[fi].revents = POLLHUP_;
              break;
            default:
              fds[fi].revents = fds[fi].events & (POLLRDNORM_ | POLLWRNORM_);
              break;
          }
        } else if ((__get_pib()->fds.p[fds[fi].fd].mode & 0170000) ==
                       0140000 &&
                   __get_pib()->fds.p[fds[fi].fd].kind == kFdFile) {
          fds[fi].revents = sys_poll_nt_msgpipe(
              __get_pib()->fds.p + fds[fi].fd, filehands[wi], fds[fi].events);
        } else if (GetFileType(filehands[wi]) == kNtFileTypePipe) {
          struct Fd *pf = __get_pib()->fds.p + fds[fi].fd;
          // a pipe is writable while a page of its capacity is free
          short wr = fds[fi].events & POLLWRNORM_;
          if (wr && !pf->pty && !__pipe_writable_nt(pf, filehands[wi]))
            wr = 0;
          if ((fds[fi].events & POLLRDNORM_) &&
              (pf->flags & O_ACCMODE) != O_WRONLY) {
            if (PeekNamedPipe(filehands[wi], 0, 0, 0, &avail, 0)) {
              fds[fi].revents = (fds[fi].events & POLLRDNORM_) | wr;
            } else if (GetLastError() == kNtErrorHandleEof ||
                       GetLastError() == kNtErrorBrokenPipe) {
              fds[fi].revents = POLLHUP_;
            } else {
              fds[fi].revents = POLLERR_;
            }
          } else {
            // a write end has nothing to say about input
            fds[fi].revents = wr;
          }
        } else {
          fds[fi].revents = fds[fi].events & (POLLRDNORM_ | POLLWRNORM_);
        }
        fds[fi].revents &=
            fds[fi].events | POLLERR_ | POLLHUP_ | POLLNVAL_;
        rc += !!fds[fi].revents;
      } else {
        // should only be possible on kNtWaitTimeout or semaphore abandoned
        // keep looping for events and we'll catch timeout when appropriate
      }
    }

    // once again, return if we observed events
    if (rc)
      break;
  }

  return rc;
}

// the arms for sets that don't fit the small array come from the heap;
// without them the sockets sleep in WSAPoll()
textwindows static int sys_poll_nt_actual(struct pollfd *fds, uint64_t nfds,
                                          struct timespec deadline,
                                          struct timespec started,
                                          sigset_t waitmask,
                                          struct sys_pollfd_nt *sockfds,
                                          int *sockindices, size_t sockcap) {
  int rc;
  struct PollArm small[8];
  struct PollArm *arms = small;
  int armcap = MIN(nfds, 63);
  if (armcap > ARRAYLEN(small)) {
    if (!(arms = HeapAlloc(GetProcessHeap(), 0, armcap * sizeof(*arms)))) {
      arms = small;
      armcap = ARRAYLEN(small);
    }
  }
  // the ptys whose events are waited on, kept open by another thread's
  // close() until the wait is over
  struct PeerHold held[64];
  int nheld = 0;
  // a pty takes two handles, the rest one
  struct PollPipe smallpp[16];
  struct PollPipes pp = {ARRAYLEN(smallpp), smallpp};
  if (nfds > ARRAYLEN(smallpp)) {
    int cap = MIN(nfds * 2, 64);
    struct PollPipe *p;
    if ((p = HeapAlloc(GetProcessHeap(), 0, cap * sizeof(*p))))
      pp = (struct PollPipes){cap, p};
  }
  for (int i = 0; i < pp.cap; ++i)
    pp.p[i].room = pp.p[i].saved = 0, pp.p[i].how = 0;
  rc = sys_poll_nt_actual_impl(fds, nfds, deadline, started, waitmask, sockfds,
                               sockindices, sockcap, arms, armcap, held, &nheld,
                               &pp);
  while (nheld)
    __peer_unhold_nt(held + --nheld);
  for (int i = 0; i < pp.cap; ++i)
    if (pp.p[i].room)
      __pipe_room_unwatch_nt(pp.p[i].room);
  if (pp.p != smallpp)
    HeapFree(GetProcessHeap(), 0, pp.p);
  if (arms != small)
    HeapFree(GetProcessHeap(), 0, arms);
  return rc;
}

textwindows static int sys_poll_nt_impl(struct pollfd *fds, uint64_t nfds,
                                        struct timespec deadline,
                                        struct timespec started,
                                        const sigset_t waitmask) {
  int sockindices[64];
  int i, n, rc, files, got = 0;
  struct sys_pollfd_nt sockfds[64];
  struct timespec now, next, target, wall;

  // we normally don't check for signals until we decide to wait, since
  // it's nice to have functions like write() be unlikely to EINTR, but
  // ppoll is a function where users are surely thinking about signals,
  // since ppoll actually allows them to block signals everywhere else.
  if (__sigcheck(waitmask, false))
    return -1;

  // fast path
  if (nfds <= 63)
    return sys_poll_nt_actual(fds, nfds, deadline, started, waitmask, sockfds,
                              sockindices, 64);

  __fds_lock();
  for (files = i = 0; i < nfds; ++i) {
    if (fds[i].fd >= 0 && __isfdopen(fds[i].fd)) {
      int kind = __get_pib()->fds.p[fds[i].fd].kind;
      files += kind == kFdFile || kind == kFdConsole;
    }
  }
  __fds_unlock();
  if (files <= 63) {
    void *mem;
    size_t cap = nfds + 8;
    size_t each = sizeof(struct sys_pollfd_nt) + sizeof(int);
    if ((mem = HeapAlloc(GetProcessHeap(), 0, cap * each))) {
      rc = sys_poll_nt_actual(
          fds, nfds, deadline, started, waitmask, mem,
          (int *)((char *)mem + cap * sizeof(struct sys_pollfd_nt)), cap);
      HeapFree(GetProcessHeap(), 0, mem);
      // a descriptor can turn into a file between the count and the call
      if (rc != -1 || errno != EINVAL)
        return rc;
    }
  }

  // clumsy path
  for (;;) {
    for (i = 0; i < nfds; i += 63) {
      n = nfds - i;
      n = n > 63 ? 63 : n;
      rc = sys_poll_nt_actual(fds + i, n, timespec_zero, started, waitmask,
                              sockfds, sockindices, 64);
      if (rc == -1)
        return -1;
      got += rc;
    }
    if (got)
      return got;
    now = sys_clock_gettime_monotonic_nt();
    if (timespec_cmp(now, deadline) >= 0)
      return 0;
    // what's here is mostly pipes, or it would have fit in one call
    uint32_t pipems = sys_poll_nt_pipems(started);
    next = timespec_add(now, timespec_frommillis(pipems));
    bool fast = pipems == 1;
    if (timespec_cmp(next, deadline) >= 0) {
      target = deadline;
      struct timespec coarse =
          timespec_sub(deadline, timespec_frommillis(POLL_COARSE_MS));
      if (timespec_cmp(now, coarse) < 0) {
        target = coarse;
      } else {
        fast = true;
      }
    } else {
      target = next;
    }
    // _park_norestart() wants its deadline on the wall clock
    sys_clock_gettime_nt(0, &wall);
    wall = timespec_add(wall, timespec_sub(target, now));
    if (fast)
      __nt_fast_tick(true);
    rc = _park_norestart(wall, waitmask);
    if (fast)
      __nt_fast_tick(false);
    if (rc == -1)
      return -1;
  }
}

textwindows int sys_poll_nt(struct pollfd *fds, uint64_t nfds,
                            const struct timespec *relative,
                            const sigset_t *sigmask) {
  int rc;
  struct timespec now, timeout, deadline;
  BLOCK_SIGNALS;
  now = sys_clock_gettime_monotonic_nt();
  timeout = relative ? *relative : timespec_max;
  deadline = relative ? timespec_add(now, timeout) : timespec_max;
  rc = sys_poll_nt_impl(fds, nfds, deadline, now,
                        sigmask ? *sigmask : _SigMask);
  ALLOW_SIGNALS;
  return rc;
}

#endif /* __x86_64__ */
