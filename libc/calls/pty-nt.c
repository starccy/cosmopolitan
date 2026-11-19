#include "libc/atomic.h"
#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/makedev.h"
#include "libc/calls/pty.internal.h"
#include "libc/calls/sig.internal.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/struct/termios.h"
#include "libc/calls/struct/winsize.h"
#include "libc/calls/syscall-nt.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/fmt/itoa.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/peer.internal.h"
#include "libc/intrin/pgrp.h"
#include "libc/intrin/weaken.h"
#include "libc/proc/proc.h"
#include "libc/nt/accounting.h"
#include "libc/nt/enum/accessmask.h"
#include "libc/nt/enum/filemapflags.h"
#include "libc/nt/enum/pageflags.h"
#include "libc/nt/enum/processaccess.h"
#include "libc/nt/enum/wait.h"
#include "libc/nt/events.h"
#include "libc/nt/files.h"
#include "libc/nt/memory.h"
#include "libc/nt/process.h"
#include "libc/nt/runtime.h"
#include "libc/nt/struct/filetime.h"
#include "libc/nt/synchronization.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/runtime/runtime.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/baud.internal.h"
#include "libc/sysv/consts/fio.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/pty.h"
#include "libc/sysv/consts/s.h"
#include "libc/sysv/consts/sig.h"
#include "libc/sysv/consts/termios.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#if SupportsWindows()

/**
 * @fileoverview pseudo terminals on Windows.
 *
 * A pty is a section of shared memory holding a line discipline and
 * its queues, see pty.internal.h. The section is a peer page, so the
 * same counting that tells a unix stream its other end has gone tells
 * a master when the last slave closed and a slave when the master did,
 * across every process holding a descriptor. Four named events say
 * when each end can read or write, which is what poll() and blocked
 * readers and writers wait on.
 *
 * The slave numbers come out of one table shared by every process on
 * the machine, Local\cosmo-pts, so /dev/pts/N names the same pty in all
 * of them. A number goes back when the last master closes.
 *
 * A native program spawned onto a slave can't map any of this, so
 * execve() builds it a ConPTY and copies between the two, see
 * ptybridge-nt.c.
 */

#define PTS_MAX 1024

// set while execve() is handing a slave to a native child through a
// ConPTY, so the descriptor isn't also passed as itself
bool __pty_bridging;

// execve() reaches these weakly, and a pty is the only reason to have
// them, so this is what puts them in the link
__attribute__((__used__)) static void *const kPtyBridge[] = {
    (void *)__pty_exec_prepare,
    (void *)__pty_bridge_wait,
};

__msabi extern typeof(CloseHandle) *const __imp_CloseHandle;
__msabi extern typeof(CreateEvent) *const __imp_CreateEventW;
__msabi extern typeof(CreateFileMapping) *const __imp_CreateFileMappingW;
__msabi extern typeof(GetCurrentProcessId) *const __imp_GetCurrentProcessId;
__msabi extern typeof(MapViewOfFileEx) *const __imp_MapViewOfFileEx;
__msabi extern typeof(SetEvent) *const __imp_SetEvent;
__msabi extern typeof(ResetEvent) *const __imp_ResetEvent;
__msabi extern typeof(DuplicateHandle) *const __imp_DuplicateHandle;

static struct {
  atomic_int lock;
  struct PtyNt *free;
  int64_t ptsect;
  atomic_ullong *pts;
  uint32_t ptspid;
} g_pty;

textwindows static void pty_glock(void) {
  while (atomic_exchange_explicit(&g_pty.lock, 1, memory_order_acquire))
    SleepEx(0, false);
}

textwindows static void pty_gunlock(void) {
  atomic_store_explicit(&g_pty.lock, 0, memory_order_release);
}

textwindows void __pty_lock(struct PtyShared *s) {
  while (atomic_exchange_explicit(&s->lock, 1, memory_order_acquire))
    SleepEx(0, false);
}

// signals the line discipline raised under the lock go out once it's
// dropped, since kill() takes locks of its own
textwindows void __pty_unlock(struct PtyShared *s) {
  unsigned sigs = s->pending;
  s->pending = 0;
  atomic_store_explicit(&s->lock, 0, memory_order_release);
  for (int sig = 1; sigs && sig < 32; ++sig)
    if (sigs & (1u << sig)) {
      sigs &= ~(1u << sig);
      __pty_kill_fg(s, sig);
    }
}

textwindows static struct PtyNt *pty_alloc(void) {
  struct PtyNt *l;
  pty_glock();
  if (!g_pty.free) {
    char *page = _mapanon(4096);
    if (page) {
      for (size_t i = 0; i + sizeof(*l) <= 4096; i += sizeof(*l)) {
        l = (struct PtyNt *)(page + i);
        l->bridge = g_pty.free;
        g_pty.free = l;
      }
    }
  }
  if ((l = g_pty.free))
    g_pty.free = l->bridge;
  pty_gunlock();
  if (l)
    bzero(l, sizeof(*l));
  return l;
}

textwindows static void pty_free(struct PtyNt *l) {
  pty_glock();
  l->bridge = g_pty.free;
  g_pty.free = l;
  pty_gunlock();
}

// Local\cosmo-pty-<id>-<k>
textwindows static char16_t *PtyEventName(char16_t name[48], uint64_t id,
                                          int k) {
  static const char16_t prefix[] = u"Local\\cosmo-pty-";
  size_t n = sizeof(prefix) / sizeof(prefix[0]) - 1;
  for (size_t i = 0; i < n; ++i)
    name[i] = prefix[i];
  for (int i = 15; i >= 0; --i) {
    name[n + i] = u"0123456789abcdef"[id & 15];
    id >>= 4;
  }
  name[n + 16] = '-';
  name[n + 17] = '0' + k;
  name[n + 18] = 0;
  return name;
}

textwindows static bool PtyOpenEvents(struct PtyNt *l, uint64_t id) {
  char16_t name[48];
  for (int k = 0; k < 4; ++k) {
    l->ev[k] = __imp_CreateEventW(&kNtIsInheritable, true, false,
                                  PtyEventName(name, id, k));
    if (!l->ev[k]) {
      while (k--)
        __imp_CloseHandle(l->ev[k]);
      return false;
    }
  }
  l->evpid = __imp_GetCurrentProcessId();
  return true;
}

// the per-process state, made the first time it's asked for. a caller
// that read the descriptor's peer once to check it and again to come
// here can see another thread's close() in between, which clears it
textwindows struct PtyNt *__pty_local_nt(struct Peer *p) {
  struct PtyNt *l;
  if (!p)
    return 0;
  if ((l = p->aux))
    return l;
  if (!(l = pty_alloc()))
    return 0;
  if (!PtyOpenEvents(l, p->id)) {
    pty_free(l);
    return 0;
  }
  pty_glock();
  if (p->aux) {
    pty_gunlock();
    for (int k = 0; k < 4; ++k)
      __imp_CloseHandle(l->ev[k]);
    pty_free(l);
    return p->aux;
  }
  p->aux = l;
  pty_gunlock();
  return l;
}

textwindows void __pty_release_nt(struct Peer *p) {
  struct PtyNt *l = p->aux;
  if (!l)
    return;
  p->aux = 0;
  for (int k = 0; k < 4; ++k)
    __imp_CloseHandle(l->ev[k]);
  pty_free(l);
}

textwindows struct PtyShared *__pty_shared_nt(struct Fd *f) {
  if (!f->pty)
    return 0;
  return (struct PtyShared *)__peer_shared_nt(f->pty);
}

textwindows bool __pty_masters_gone(struct PtyShared *s) {
  return atomic_load_explicit(&s->peer.attached[0], memory_order_acquire) &&
         atomic_load_explicit(&s->peer.refs[0], memory_order_acquire) <= 0;
}

textwindows bool __pty_slaves_gone(struct PtyShared *s) {
  return atomic_load_explicit(&s->peer.attached[1], memory_order_acquire) &&
         atomic_load_explicit(&s->peer.refs[1], memory_order_acquire) <= 0;
}

// moves what's been written into the queues, then sets or clears the
// four events to match them
textwindows void __pty_update(struct PtyShared *s, struct PtyNt *l) {
  unsigned bits = 0;
  __pty_pump_nt(s);
  bool mg = __pty_masters_gone(s);
  bool sg = __pty_slaves_gone(s);
  bool canon = s->tio.c_lflag & ICANON;
  uint32_t amt = !s->tio.c_cc[VTIME] && s->tio.c_cc[VMIN] ? s->tio.c_cc[VMIN] : 1;
  if (mg || (canon ? s->in.canon_head != s->in.tail
                   : s->in.head - s->in.tail >= amt))
    bits |= 1 << PTY_EV_SRD;
  if (mg || (!s->stopped && s->out.flip.head - s->out.flip.tail < PTY_FLIP))
    bits |= 1 << PTY_EV_SWR;
  if (sg || s->out.head != s->out.tail || (s->packet && s->pktstatus))
    bits |= 1 << PTY_EV_MRD;
  if (sg || s->in.flip.head - s->in.flip.tail < PTY_FLIP)
    bits |= 1 << PTY_EV_MWR;
  unsigned diff = bits ^ s->evbits;
  if (!diff || !l)
    return;
  for (int k = 0; k < 4; ++k)
    if (diff & (1 << k)) {
      if (bits & (1 << k))
        __imp_SetEvent(l->ev[k]);
      else
        __imp_ResetEvent(l->ev[k]);
    }
  s->evbits = bits;
}

////////////////////////////////////////////////////////////////////////////////
// the number table

textwindows static atomic_ullong *PtsTable(void) {
  uint32_t me = __imp_GetCurrentProcessId();
  if (g_pty.pts && g_pty.ptspid == me)
    return g_pty.pts;
  pty_glock();
  if (!g_pty.pts || g_pty.ptspid != me) {
    if (!g_pty.ptsect)
      g_pty.ptsect = __imp_CreateFileMappingW(
          -1, &kNtIsInheritable, kNtPageReadwrite, 0,
          PTS_MAX * sizeof(atomic_ullong), u"Local\\cosmo-pts");
    if (g_pty.ptsect) {
      void *m = __imp_MapViewOfFileEx(g_pty.ptsect, kNtFileMapWrite, 0, 0, 0,
                                      0);
      if (m) {
        g_pty.pts = m;
        g_pty.ptspid = me;
      }
    }
  }
  pty_gunlock();
  return g_pty.ptspid == me ? g_pty.pts : 0;
}

// 0 when no page has that id any more, 1 when it has a master, 2 when
// its masters are gone
textwindows static int PtyPageState(uint64_t id) {
  struct Peer *p;
  int st;
  if (!(p = __peer_lookup_nt(id)))
    return 0;
  st = p->shared->magic == PTY_MAGIC &&
               !__pty_masters_gone((struct PtyShared *)p->shared)
           ? 1
           : 2;
  __peer_release_nt(p);
  return st;
}

textwindows static int PtsAlloc(uint64_t id) {
  atomic_ullong *t;
  if (!(t = PtsTable()))
    return -1;
  for (int pass = 0; pass < 2; ++pass)
    for (int i = 0; i < PTS_MAX; ++i) {
      uint64_t old = atomic_load_explicit(t + i, memory_order_relaxed);
      if (pass == 0 ? old != 0 : (old == 0 || PtyPageState(old) == 1))
        continue;
      if (atomic_compare_exchange_strong_explicit(t + i, &old, id,
                                                  memory_order_acq_rel,
                                                  memory_order_relaxed))
        return i;
    }
  return -1;
}

textwindows static void PtsFree(int num, uint64_t id) {
  atomic_ullong *t;
  if (num < 0 || num >= PTS_MAX || !(t = PtsTable()))
    return;
  uint64_t old = id;
  atomic_compare_exchange_strong_explicit(t + num, &old, 0,
                                          memory_order_acq_rel,
                                          memory_order_relaxed);
}

textwindows static uint64_t PtsId(int num) {
  atomic_ullong *t;
  if (num < 0 || num >= PTS_MAX || !(t = PtsTable()))
    return 0;
  return atomic_load_explicit(t + num, memory_order_acquire);
}

/**
 * Whether /dev/pts/N names a pty with a master.
 */
textwindows bool __pty_exists_nt(int num) {
  uint64_t id = PtsId(num);
  if (!id)
    return false;
  int st = PtyPageState(id);
  if (!st)
    PtsFree(num, id);
  return st == 1;
}

/**
 * Lists the pty numbers that exist, lowest first; returns how many
 * there are, which may exceed max.
 */
textwindows int __pty_list_nt(int *nums, int max) {
  int n = 0;
  for (int i = 0; i < PTS_MAX; ++i)
    if (__pty_exists_nt(i)) {
      if (n < max)
        nums[n] = i;
      ++n;
    }
  return n;
}

////////////////////////////////////////////////////////////////////////////////
// descriptors

// what a fresh linux pty reports
textwindows void __pty_termios(struct termios *tio) {
  bzero(tio, sizeof(*tio));
  tio->c_iflag = ICRNL | IXON;
  tio->c_oflag = OPOST | ONLCR;
  tio->c_cflag = CS8 | CREAD | B38400;
  tio->c_lflag =
      ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHOCTL | ECHOKE | IEXTEN;
  tio->c_cc[VINTR] = 3;
  tio->c_cc[VQUIT] = 28;
  tio->c_cc[VERASE] = 127;
  tio->c_cc[VKILL] = 21;
  tio->c_cc[VEOF] = 4;
  tio->c_cc[VSTART] = 17;
  tio->c_cc[VSTOP] = 19;
  tio->c_cc[VSUSP] = 26;
  tio->c_cc[VMIN] = 1;
  tio->c_cc[VTIME] = 0;
  tio->c_cc[VREPRINT] = 18;
  tio->c_cc[VDISCARD] = 15;
  tio->c_cc[VWERASE] = 23;
  tio->c_cc[VLNEXT] = 22;
  tio->_c_ispeed = 38400;
  tio->_c_ospeed = 38400;
}

// a handle of this process on the end's readable event, for the
// descriptor to own
textwindows static int64_t PtyHandle(struct PtyNt *l, int end) {
  int64_t h;
  if (!__imp_DuplicateHandle(GetCurrentProcess(),
                             l->ev[end ? PTY_EV_SRD : PTY_EV_MRD],
                             GetCurrentProcess(), &h, 0, true,
                             kNtDuplicateSameAccess))
    return -1;
  return h;
}

textwindows static void PtyInitFd(struct Fd *f, struct Peer *p, int64_t h,
                                  int end, int flags) {
  f->kind = kFdFile;
  f->handle = h;
  f->flags = O_RDWR | (flags & (O_CLOEXEC | O_NONBLOCK));
  f->mode = S_IFCHR | 0620;
  f->pty = p;
  f->ptymaster = !end;
  f->type = 0;
  f->cursor = 0;
}

// a new pty with its master in fd
textwindows static int PtyNewMaster(int fd, int flags) {
  struct Peer *p;
  struct PtyNt *l;
  int64_t h;
  if (!(p = __peer_create_nt(0, PTY_SHARED_SIZE, PTY_MAGIC)))
    return enomem();
  struct PtyShared *s = (struct PtyShared *)p->shared;
  int num = PtsAlloc(p->id);
  if (num == -1) {
    __peer_release_nt(p);
    return enospc();
  }
  s->num = num;
  s->locked = true;
  __pty_termios(&s->tio);
  if (!(l = __pty_local_nt(p)) || (h = PtyHandle(l, 0)) == -1) {
    PtsFree(num, p->id);
    __peer_release_nt(p);
    return enomem();
  }
  __fds_lock();
  PtyInitFd(__get_pib()->fds.p + fd, p, h, 0, flags);
  __peer_attach_nt(__get_pib()->fds.p + fd, p, 0);
  __fds_unlock();
  return fd;
}

textwindows static uint64_t Born(int64_t hProcess) {
  struct NtFileTime c, e, k, u;
  if (!GetProcessTimes(hProcess, &c, &e, &k, &u))
    return 0;
  return (uint64_t)c.dwHighDateTime << 32 | c.dwLowDateTime;
}

textwindows static int MySid(void) {
  struct CosmoPib *pib = __get_pib();
  return pib->sid ? pib->sid : pib->pid;
}

textwindows static bool IsLeader(void) {
  return MySid() == __get_pib()->pid;
}

// the session the pty controls, 0 once its leader is gone
textwindows static int PtySid(struct PtyShared *s) {
  int sid = s->sid;
  if (!sid)
    return 0;
  if (s->leaderwin == __imp_GetCurrentProcessId())
    return sid;
  int64_t h = OpenProcess(kNtProcessQueryLimitedInformation | kNtSynchronize,
                          false, s->leaderwin);
  bool alive = h && WaitForSingleObject(h, 0) == kNtWaitTimeout &&
               Born(h) == s->leaderborn;
  if (h)
    CloseHandle(h);
  if (!alive) {
    s->sid = 0;
    s->fgpgrp = 0;
    return 0;
  }
  return sid;
}

textwindows static void PtySetSession(struct PtyShared *s) {
  s->sid = MySid();
  s->fgpgrp = _weaken(__pgrp_self) ? _weaken(__pgrp_self)()
                                   : __get_pib()->pgid;
  if (!s->fgpgrp)
    s->fgpgrp = __get_pib()->pid;
  s->leaderwin = __imp_GetCurrentProcessId();
  s->leaderborn = Born(GetCurrentProcess());
}

textwindows static bool PtyIsCtty(struct PtyShared *s) {
  return _weaken(__ctty_get) && _weaken(__ctty_get)() == (int)s->num + 1;
}

// a session leader without a terminal takes a free one it opens
textwindows static void PtyMaybeCtty(struct PtyShared *s, int flags) {
  if (flags & O_NOCTTY)
    return;
  if (!IsLeader() || !_weaken(__ctty_get) || _weaken(__ctty_get)() >= 0)
    return;
  __pty_lock(s);
  if (!PtySid(s)) {
    PtySetSession(s);
    _weaken(__ctty_set)((int)s->num + 1);
  }
  __pty_unlock(s);
}

/**
 * Opens a new pty's master into descriptor fd, for open("/dev/ptmx").
 */
textwindows int __pty_open_master_nt(int fd, int flags) {
  return PtyNewMaster(fd, flags);
}

textwindows int __pty_posix_openpt_nt(int flags) {
  int fd;
  if ((fd = __reservefd(-1)) == -1)
    return -1;
  if (PtyNewMaster(fd, flags) == -1) {
    __releasefd(fd);
    return -1;
  }
  return fd;
}

// a slave of the page p, which this process may or may not already
// hold through another descriptor
textwindows static int PtyOpenSlave(int fd, struct Peer *p, int flags,
                                    bool shared) {
  struct PtyNt *l;
  int64_t h;
  struct PtyShared *s = (struct PtyShared *)p->shared;
  if (!(l = __pty_local_nt(p)) || (h = PtyHandle(l, 1)) == -1) {
    if (!shared)
      __peer_release_nt(p);
    return enomem();
  }
  __fds_lock();
  struct Fd *f = __get_pib()->fds.p + fd;
  PtyInitFd(f, p, h, 1, flags);
  __peer_attach_nt(f, p, 1);
  if (shared) {
    __peer_ref_nt(f);
  } else {
    atomic_fetch_add_explicit(&s->peer.refs[1], 1, memory_order_relaxed);
    atomic_store_explicit(&s->peer.attached[1], 1, memory_order_release);
  }
  __fds_unlock();
  __pty_lock(s);
  __pty_update(s, l);
  __pty_unlock(s);
  PtyMaybeCtty(s, flags);
  return fd;
}

/**
 * Opens slave number num into descriptor fd, for open("/dev/pts/N").
 */
textwindows int __pty_open_slave_nt(int fd, int num, int flags, int mode) {
  struct Peer *p;
  uint64_t id;
  if (!(id = PtsId(num)) || !(p = __peer_lookup_nt(id)))
    return enoent();
  struct PtyShared *s = (struct PtyShared *)p->shared;
  if (p->shared->magic != PTY_MAGIC || __pty_masters_gone(s)) {
    __peer_release_nt(p);
    return enoent();
  }
  if (s->locked) {
    __peer_release_nt(p);
    return eio();
  }
  return PtyOpenSlave(fd, p, flags, false);
}

/**
 * Opens the slave of master f into a new descriptor, for TIOCGPTPEER.
 */
textwindows static int PtyOpenPeerHeld(struct Fd *f, int flags) {
  int fd;
  struct Peer *p = f->pty;
  struct PtyShared *s = (struct PtyShared *)__peer_shared_nt(p);
  if (!s)
    return eio();
  if (s->locked)
    return eio();
  if ((fd = __reservefd(-1)) == -1)
    return -1;
  if (PtyOpenSlave(fd, p, flags, true) == -1) {
    __releasefd(fd);
    return -1;
  }
  return fd;
}

textwindows int __pty_open_peer_nt(struct Fd *f, int flags) {
  struct PeerHold h;
  if (!__peer_hold_nt(f, &h))
    return ebadf();
  int rc = PtyOpenPeerHeld(f, flags);
  __peer_unhold_nt(&h);
  return rc;
}

textwindows int sys_openpty_nt(int *mfd, int *sfd, const struct winsize *wsz) {
  int m, s;
  if ((m = __reservefd(-1)) == -1)
    return -1;
  if ((s = __reservefd(-1)) == -1) {
    __releasefd(m);
    return -1;
  }
  if (PtyNewMaster(m, 0) == -1) {
    __releasefd(m);
    __releasefd(s);
    return -1;
  }
  struct Fd *f = __get_pib()->fds.p + m;
  struct PtyShared *sh = __pty_shared_nt(f);
  sh->locked = false;
  if (wsz)
    sh->ws = *wsz;
  if (PtyOpenSlave(s, f->pty, O_NOCTTY, true) == -1) {
    int e = errno;
    __releasefd(s);
    close(m);
    errno = e;
    return -1;
  }
  *mfd = m;
  *sfd = s;
  return 0;
}

// a descriptor execve() or SCM_RIGHTS handed over
textwindows void __pty_adopt_nt(struct Fd *f, struct Peer *p) {
  f->pty = p;
  f->ptymaster = !(f->peerend & 1);
  f->mode = S_IFCHR | 0620;
  __pty_local_nt(p);
}

textwindows int __pty_close_nt(struct Fd *f) {
  if (f->handle && f->handle != -1)
    __imp_CloseHandle(f->handle);
  __peer_unref_nt(f);
  f->pty = 0;
  f->ptymaster = false;
  return 0;
}

// the last descriptor of one end went, in whichever process held it
textwindows void __pty_lastref_nt(struct Peer *p, int end) {
  struct PtyShared *s = (struct PtyShared *)__peer_shared_nt(p);
  struct PtyNt *l = __pty_local_nt(p);
  if (!s)
    return;
  int sid = 0, fg = 0;
  __pty_lock(s);
  if (!end && !s->numfreed) {
    s->numfreed = true;
    sid = s->sid;
    fg = s->fgpgrp;
  }
  __pty_update(s, l);
  __pty_unlock(s);
  if (!end) {
    PtsFree(s->num, p->id);
    if (_weaken(kill)) {
      if (sid) {
        _weaken(kill)(sid, SIGHUP);
        _weaken(kill)(sid, SIGCONT);
      }
      if (fg) {
        _weaken(kill)(-fg, SIGHUP);
        _weaken(kill)(-fg, SIGCONT);
      }
    }
  }
}

// a session leader going away hangs up the terminal it controls
textwindows void __pty_exit_nt(void) {
  int ctty, fg = 0;
  uint64_t id;
  struct Peer *p;
  if (!_weaken(__ctty_get) || (ctty = _weaken(__ctty_get)()) <= 0)
    return;
  if (!IsLeader())
    return;
  // the hangup goes to our own group too, and linux never delivers it
  // to the process on its way out
  __sig_block();
  if (!(id = PtsId(ctty - 1)) || !(p = __peer_lookup_nt(id)))
    return;
  struct PtyShared *s = (struct PtyShared *)p->shared;
  if (p->shared->magic == PTY_MAGIC) {
    __pty_lock(s);
    if (s->sid == __get_pib()->pid) {
      fg = s->fgpgrp;
      s->sid = 0;
      s->fgpgrp = 0;
    }
    __pty_unlock(s);
  }
  __peer_release_nt(p);
  if (fg && _weaken(kill))
    _weaken(kill)(-fg, SIGHUP);
}

/**
 * Writes the /dev/pts/N name of f's pty; -1 w/ errno
 */
textwindows static int PtyNameHeld(struct Fd *f, char *buf, size_t size) {
  struct PtyShared *s;
  if (!(s = __pty_shared_nt(f)))
    return enotty();
  char tmp[32], *p = tmp;
  p = stpcpy(p, "/dev/pts/");
  p = FormatInt32(p, s->num);
  if ((size_t)(p - tmp) >= size)
    return erange();
  memcpy(buf, tmp, p - tmp + 1);
  return 0;
}

textwindows int __pty_name_nt(struct Fd *f, char *buf, size_t size) {
  struct PeerHold h;
  if (!__peer_hold_nt(f, &h))
    return ebadf();
  int rc = PtyNameHeld(f, buf, size);
  __peer_unhold_nt(&h);
  return rc;
}

// /dev/ptmx for num -1, else /dev/pts/num
textwindows int __pty_stat_node_nt(int num, struct stat *st) {
  bzero(st, sizeof(*st));
  st->st_mode = S_IFCHR | (num < 0 ? 0666 : 0620);
  st->st_rdev = num < 0 ? makedev(5, 2) : makedev(136, num);
  st->st_dev = 0x16;
  st->st_ino = num < 0 ? 2 : 3 + num;
  st->st_nlink = 1;
  st->st_blksize = 1024;
  return 0;
}

textwindows static int PtyFstatHeld(struct Fd *f, struct stat *st) {
  struct PtyShared *s;
  if (!(s = __pty_shared_nt(f)))
    return eio();
  return __pty_stat_node_nt(f->ptymaster ? -1 : (int)s->num, st);
}

textwindows int __pty_fstat_nt(struct Fd *f, struct stat *st) {
  struct PeerHold h;
  if (!__peer_hold_nt(f, &h))
    return ebadf();
  int rc = PtyFstatHeld(f, st);
  __peer_unhold_nt(&h);
  return rc;
}

////////////////////////////////////////////////////////////////////////////////
// window size and termios

textwindows static int PtyGetwinsizeHeld(struct Fd *f, struct winsize *ws) {
  struct PtyShared *s;
  if (!(s = __pty_shared_nt(f)))
    return eio();
  __pty_lock(s);
  *ws = s->ws;
  __pty_unlock(s);
  return 0;
}

textwindows int __pty_getwinsize(struct Fd *f, struct winsize *ws) {
  struct PeerHold h;
  if (!__peer_hold_nt(f, &h))
    return ebadf();
  int rc = PtyGetwinsizeHeld(f, ws);
  __peer_unhold_nt(&h);
  return rc;
}

// a change goes to the foreground group as SIGWINCH
textwindows static int PtySetwinsizeHeld(struct Fd *f, const struct winsize *ws) {
  struct PtyShared *s;
  if (!(s = __pty_shared_nt(f)))
    return eio();
  bool changed;
  int fg;
  __pty_lock(s);
  changed = memcmp(&s->ws, ws, sizeof(*ws)) != 0;
  s->ws = *ws;
  fg = s->fgpgrp;
  __pty_unlock(s);
  if (changed && fg && _weaken(kill))
    _weaken(kill)(-fg, SIGWINCH);
  return 0;
}

textwindows int __pty_setwinsize(struct Fd *f, const struct winsize *ws) {
  struct PeerHold h;
  if (!__peer_hold_nt(f, &h))
    return ebadf();
  int rc = PtySetwinsizeHeld(f, ws);
  __peer_unhold_nt(&h);
  return rc;
}

textwindows static int PtyTcgetattrHeld(struct Fd *f, struct termios *tio) {
  struct PtyShared *s;
  if (!(s = __pty_shared_nt(f)))
    return eio();
  __pty_lock(s);
  *tio = s->tio;
  __pty_unlock(s);
  return 0;
}

textwindows int __pty_tcgetattr(struct Fd *f, struct termios *tio) {
  struct PeerHold h;
  if (!__peer_hold_nt(f, &h))
    return ebadf();
  int rc = PtyTcgetattrHeld(f, tio);
  __peer_unhold_nt(&h);
  return rc;
}

// either end sets the slave's termios; the master's own stays raw
textwindows static int PtyTcsetattrHeld(struct Fd *f, int opt,
                                const struct termios *tio) {
  struct PtyShared *s;
  struct PtyNt *l;
  if (!(s = __pty_shared_nt(f)) || !(l = __pty_local_nt(f->pty)))
    return eio();
  sigset_t m = __sig_block();
  int rc = __pty_jobctl_nt(f, SIGTTOU, m);
  __sig_unblock(m);
  if (rc == -1)
    return -1;
  __pty_lock(s);
  if (opt == TCSAFLUSH)
    __pty_flush_nt(s, l, true, TCIFLUSH);
  __pty_set_termios_nt(s, l, tio);
  __pty_update(s, l);
  __pty_unlock(s);
  return 0;
}

textwindows int __pty_tcsetattr(struct Fd *f, int opt, const struct termios *tio) {
  struct PeerHold h;
  if (!__peer_hold_nt(f, &h))
    return ebadf();
  int rc = PtyTcsetattrHeld(f, opt, tio);
  __peer_unhold_nt(&h);
  return rc;
}

////////////////////////////////////////////////////////////////////////////////
// job control

// what a background process gets for touching its terminal: the group
// is stopped by `sig` and the caller goes on once it's continued and in
// the foreground. a read that can't stop fails with EIO, anything else
// goes ahead. -1 w/ EINTR when a handler without SA_RESTART ran
textwindows static int PtyJobctlHeld(struct Fd *f, int sig, sigset_t waitmask) {
  struct PtyShared *s;
  if (!(s = __pty_shared_nt(f)) || !PtyIsCtty(s))
    return 0;
  for (;;) {
    int me = _weaken(__pgrp_self) ? _weaken(__pgrp_self)()
                                  : __get_pib()->pgid;
    __pty_lock(s);
    int sid = PtySid(s);
    int fg = s->fgpgrp;
    __pty_unlock(s);
    if (!sid || sid != MySid() || !fg || fg == me)
      return 0;
    if (__sig_ignored(sig) || (waitmask & (1ull << (sig - 1))))
      return sig == SIGTTIN ? eio() : 0;
    if (_weaken(__pgrp_post))
      _weaken(__pgrp_post)(me, sig);
    atomic_fetch_or_explicit(__get_pib()->sigpending, 1ull << (sig - 1),
                             memory_order_release);
    if (__sigcheck(waitmask, true) == -1)
      return -1;
  }
}

textwindows int __pty_jobctl_nt(struct Fd *f, int sig, sigset_t waitmask) {
  struct PeerHold h;
  if (!__peer_hold_nt(f, &h))
    return ebadf();
  int rc = PtyJobctlHeld(f, sig, waitmask);
  __peer_unhold_nt(&h);
  return rc;
}

textwindows void __pty_kill_fg(struct PtyShared *s, int sig) {
  int fg = s->fgpgrp;
  if (fg && _weaken(kill))
    _weaken(kill)(-fg, sig);
}

textwindows static int PtyTcgetpgrpHeld(struct Fd *f) {
  struct PtyShared *s;
  if (!(s = __pty_shared_nt(f)))
    return eio();
  if (!f->ptymaster && !PtyIsCtty(s))
    return enotty();
  __pty_lock(s);
  int fg = PtySid(s) ? s->fgpgrp : 0;
  __pty_unlock(s);
  return fg;
}

textwindows int __pty_tcgetpgrp_nt(struct Fd *f) {
  struct PeerHold h;
  if (!__peer_hold_nt(f, &h))
    return ebadf();
  int rc = PtyTcgetpgrpHeld(f);
  __peer_unhold_nt(&h);
  return rc;
}

textwindows static int PtyTcsetpgrpHeld(struct Fd *f, int pgrp) {
  struct PtyShared *s;
  if (!(s = __pty_shared_nt(f)))
    return eio();
  sigset_t m = __sig_block();
  int rc = __pty_jobctl_nt(f, SIGTTOU, m);
  __sig_unblock(m);
  if (rc == -1)
    return -1;
  if (!PtyIsCtty(s))
    return enotty();
  __pty_lock(s);
  int sid = PtySid(s);
  __pty_unlock(s);
  if (!sid || sid != MySid())
    return enotty();
  if (pgrp < 0)
    return einval();
  // the group has to exist and belong to this session
  int me = _weaken(__pgrp_self) ? _weaken(__pgrp_self)() : __get_pib()->pgid;
  int gsid = -1;
  if (pgrp == me) {
    gsid = MySid();
  } else {
    int pids[16];
    int n = 0;
    if (_weaken(__pgrp_members)) {
      struct PgrpMember mem[16];
      n = _weaken(__pgrp_members)(pgrp, mem, 16);
      for (int i = 0; i < n; ++i)
        pids[i] = mem[i].cosmo ? mem[i].pid : 0;
    }
    if (!n && _weaken(__proc_group_pids))
      n = _weaken(__proc_group_pids)(pgrp, pids, 16);
    for (int i = 0; i < n && gsid == -1; ++i)
      if (pids[i] && _weaken(__sid_of))
        gsid = _weaken(__sid_of)(pids[i]);
    if (n && gsid == -1)
      gsid = 0;
  }
  if (gsid == -1)
    return esrch();
  if (gsid != MySid())
    return eperm();
  __pty_lock(s);
  s->fgpgrp = pgrp;
  __pty_unlock(s);
  return 0;
}

textwindows int __pty_tcsetpgrp_nt(struct Fd *f, int pgrp) {
  struct PeerHold h;
  if (!__peer_hold_nt(f, &h))
    return ebadf();
  int rc = PtyTcsetpgrpHeld(f, pgrp);
  __peer_unhold_nt(&h);
  return rc;
}

textwindows static int PtyTcgetsidHeld(struct Fd *f) {
  struct PtyShared *s;
  if (!(s = __pty_shared_nt(f)))
    return eio();
  if (!f->ptymaster && !PtyIsCtty(s))
    return enotty();
  __pty_lock(s);
  int sid = PtySid(s);
  __pty_unlock(s);
  if (!sid)
    return enotty();
  return sid;
}

textwindows int __pty_tcgetsid_nt(struct Fd *f) {
  struct PeerHold h;
  if (!__peer_hold_nt(f, &h))
    return ebadf();
  int rc = PtyTcgetsidHeld(f);
  __peer_unhold_nt(&h);
  return rc;
}

textwindows static int PtySetCtty(struct Fd *f, struct PtyShared *s, int arg) {
  if (!IsLeader())
    return eperm();
  int ctty = _weaken(__ctty_get) ? _weaken(__ctty_get)() : 0;
  if (ctty == (int)s->num + 1)
    return 0;
  if (ctty != -1)
    return eperm();
  int rc = 0;
  __pty_lock(s);
  int sid = PtySid(s);
  if (sid && sid != MySid()) {
    rc = eperm();
  } else {
    PtySetSession(s);
  }
  __pty_unlock(s);
  if (!rc && _weaken(__ctty_set))
    _weaken(__ctty_set)((int)s->num + 1);
  return rc;
}

// the terminal is ours no more. a session leader letting go of it hangs
// up the foreground process group, which then gets a SIGCONT too
textwindows static int PtyReleaseCtty(struct Fd *f, struct PtyShared *s) {
  if (f->ptymaster || !PtyIsCtty(s))
    return enotty();
  int fg = 0;
  if (_weaken(__ctty_set))
    _weaken(__ctty_set)(-1);
  if (IsLeader()) {
    __pty_lock(s);
    if (s->sid == MySid()) {
      fg = s->fgpgrp;
      s->sid = 0;
      s->fgpgrp = 0;
    }
    __pty_unlock(s);
  }
  if (fg && _weaken(kill)) {
    _weaken(kill)(-fg, SIGHUP);
    _weaken(kill)(-fg, SIGCONT);
  }
  return 0;
}

////////////////////////////////////////////////////////////////////////////////
// ioctls

#define TIOCGPTN    0x80045430
#define TIOCSPTLCK  0x40045431
#define TIOCGPTPEER 0x5441
#define TIOCGPKT    0x80045438
#define TIOCSBRK    0x5427
#define TIOCCBRK    0x5428
#define TCFLSH      0x540b
#define TIOCSTI_    0x5412

/**
 * The tty ioctls a pty answers itself; -2 for one it doesn't
 */
textwindows static int PtyIoctlHeld(int fd, struct Fd *f, unsigned long request,
                               void *arg) {
  struct PtyShared *s;
  struct PtyNt *l;
  int rc = 0;
  if (!(s = __pty_shared_nt(f)) || !(l = __pty_local_nt(f->pty)))
    return eio();
  switch (request) {
    case TIOCGPTN:
      if (!f->ptymaster)
        return enotty();
      *(int *)arg = s->num;
      return 0;
    case TIOCSPTLCK:
      if (!f->ptymaster)
        return enotty();
      s->locked = !!*(int *)arg;
      return 0;
    case TIOCGPTLCK:
      if (!f->ptymaster)
        return enotty();
      *(int *)arg = s->locked;
      return 0;
    case TIOCGPTPEER:
      if (!f->ptymaster)
        return enotty();
      return __pty_open_peer_nt(f, (int)(intptr_t)arg);
    case TIOCPKT:
      if (!f->ptymaster)
        return enotty();
      __pty_lock(s);
      if (*(int *)arg) {
        if (!s->packet) {
          s->packet = true;
          s->pktstatus = 0;
        }
      } else {
        s->packet = false;
      }
      __pty_update(s, l);
      __pty_unlock(s);
      return 0;
    case TIOCGPKT:
      if (!f->ptymaster)
        return enotty();
      *(int *)arg = s->packet;
      return 0;
    case TCFLSH: {
      int which = (int)(intptr_t)arg;
      if (which != TCIFLUSH && which != TCOFLUSH && which != TCIOFLUSH)
        return einval();
      __pty_lock(s);
      __pty_flush_nt(s, l, !f->ptymaster, which);
      __pty_update(s, l);
      __pty_unlock(s);
      return 0;
    }
    case TCSBRK:
    case TCSBRKP:
    case TIOCSBRK:
    case TIOCCBRK:
      return 0;
    case TCXONC: {
      int what = (int)(intptr_t)arg;
      if (what < TCOOFF || what > TCION)
        return einval();
      __pty_lock(s);
      if (what == TCOOFF)
        s->stopped = true;
      if (what == TCOON)
        s->stopped = false;
      __pty_update(s, l);
      __pty_unlock(s);
      return 0;
    }
    case FIONREAD:
      __pty_lock(s);
      *(int *)arg = __pty_inq_nt(s, f->ptymaster);
      __pty_unlock(s);
      return 0;
    case TIOCOUTQ:
      *(int *)arg = 0;
      return 0;
    case TIOCSTI_:
      if (kisdangerous(arg))
        return efault();
      __pty_lock(s);
      __pty_feed_nt(s, l, arg, 1);
      __pty_unlock(s);
      return 0;
    case TIOCSIG: {
      int sig = (int)(intptr_t)arg;
      if (!f->ptymaster)
        return enotty();
      if (sig < 1 || sig > 64)
        return einval();
      __pty_lock(s);
      int fg = PtySid(s) ? s->fgpgrp : 0;
      __pty_unlock(s);
      if (fg && _weaken(kill))
        _weaken(kill)(-fg, sig);
      return 0;
    }
    case TIOCSCTTY:
      return PtySetCtty(f, s, (int)(intptr_t)arg);
    case TIOCNOTTY:
      return PtyReleaseCtty(f, s);
    case TIOCEXCL:
    case TIOCNXCL:
      return 0;
    case TIOCGEXCL:
      *(int *)arg = 0;
      return 0;
    default:
      return -2;
  }
  return rc;
}

textwindows int __pty_ioctl_nt(int fd, struct Fd *f, unsigned long request, void *arg) {
  struct PeerHold h;
  if (!__peer_hold_nt(f, &h))
    return ebadf();
  int rc = PtyIoctlHeld(fd, f, request, arg);
  __peer_unhold_nt(&h);
  return rc;
}

#endif /* SupportsWindows() */
