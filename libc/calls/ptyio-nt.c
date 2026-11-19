#include "libc/atomic.h"
#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/pty.internal.h"
#include "libc/intrin/peer.internal.h"
#include "libc/calls/sig.internal.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/calls/struct/termios.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/ctype.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/weaken.h"
#include "libc/nt/enum/memflags.h"
#include "libc/nt/enum/pageflags.h"
#include "libc/nt/enum/wait.h"
#include "libc/nt/memory.h"
#include "libc/nt/runtime.h"
#include "libc/nt/struct/memorybasicinformation.h"
#include "libc/nt/synchronization.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/poll.h"
#include "libc/sysv/consts/pty.h"
#include "libc/sysv/consts/sicode.h"
#include "libc/sysv/consts/sig.h"
#include "libc/sysv/consts/termios.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/thread/posixthread.internal.h"
#if SupportsWindows()

/**
 * @fileoverview the pty line discipline on Windows, after linux's n_tty.
 *
 * Each side has a flip buffer the other side writes into and a queue
 * the line discipline fills from it, as the queue has room. The slave's
 * queue is where canonical input is edited and read in lines; the
 * master's is raw. Output from the slave goes through the output flags
 * on its way into the master's flip buffer, and so does the echo.
 */

#define QMASK(i) ((i) & (PTY_QUEUE - 1))
#define FMASK(i) ((i) & (PTY_FLIP - 1))

#define DISABLED_CHAR 0

textwindows static uint32_t FlipCount(const struct PtyFlip *f) {
  return f->head - f->tail;
}

textwindows static uint32_t FlipSpace(const struct PtyFlip *f) {
  return PTY_FLIP - FlipCount(f);
}

textwindows static void FlipPut(struct PtyFlip *f, uint8_t c) {
  f->buf[FMASK(f->head)] = c;
  ++f->head;
}

textwindows static uint8_t FlipGet(struct PtyFlip *f) {
  return f->buf[FMASK(f->tail++)];
}

textwindows static size_t FlipWrite(struct PtyFlip *f, const uint8_t *p,
                                    size_t n) {
  size_t space = FlipSpace(f);
  if (n > space)
    n = space;
  for (size_t i = 0; i < n; ++i)
    FlipPut(f, p[i]);
  return n;
}

textwindows static void QueueReset(struct PtyQueue *q) {
  q->head = q->tail = q->canon_head = 0;
  bzero(q->eol, sizeof(q->eol));
}

textwindows static void QueuePut(struct PtyQueue *q, uint8_t c, uint8_t eol) {
  q->buf[QMASK(q->head)] = c;
  q->eol[QMASK(q->head)] = eol;
  ++q->head;
}

////////////////////////////////////////////////////////////////////////////////
// output from the slave, and the echo, with the output flags applied

textwindows static bool IsContinuation(struct PtyShared *s, uint8_t c) {
  return (s->tio.c_iflag & IUTF8) && (c & 0xc0) == 0x80;
}

textwindows static void OutRaw(struct PtyShared *s, uint8_t c) {
  if (FlipSpace(&s->out.flip))
    FlipPut(&s->out.flip, c);
}

// false when the flip buffer lacks room for what c becomes
textwindows static bool OutputChar(struct PtyShared *s, uint8_t c) {
  struct PtyFlip *f = &s->out.flip;
  uint32_t o = s->tio.c_oflag;
  uint32_t space = FlipSpace(f);
  if (s->bridged || !(o & OPOST)) {
    if (!space)
      return false;
    FlipPut(f, c);
    return true;
  }
  switch (c) {
    case '\n':
      if (o & ONLRET)
        s->column = 0;
      if (o & ONLCR) {
        if (space < 2)
          return false;
        s->canon_column = s->column = 0;
        FlipPut(f, '\r');
        FlipPut(f, '\n');
        return true;
      }
      s->canon_column = s->column;
      break;
    case '\r':
      if ((o & ONOCR) && !s->column)
        return true;
      if (o & OCRNL) {
        c = '\n';
        if (o & ONLRET)
          s->canon_column = s->column = 0;
        break;
      }
      s->canon_column = s->column = 0;
      break;
    case '\t': {
      unsigned spaces = 8 - (s->column & 7);
      if ((o & TABDLY) == XTABS) {
        if (space < spaces)
          return false;
        s->column += spaces;
        while (spaces--)
          FlipPut(f, ' ');
        return true;
      }
      s->column += spaces;
      break;
    }
    case '\b':
      if (s->column > 0)
        s->column--;
      break;
    default:
      if (!iscntrl(c)) {
        if (o & OLCUC)
          c = toupper(c);
        if (!IsContinuation(s, c))
          s->column++;
      }
      break;
  }
  if (!space)
    return false;
  FlipPut(f, c);
  return true;
}

// a control character echoes as ^X under ECHOCTL
textwindows static void Echo(struct PtyShared *s, uint8_t c) {
  if ((s->tio.c_lflag & ECHOCTL) && iscntrl(c) && c != '\t') {
    OutRaw(s, '^');
    OutRaw(s, c ^ 0100);
    s->column += 2;
  } else {
    OutputChar(s, c);
  }
}

textwindows static void EchoErase(struct PtyShared *s) {
  OutRaw(s, '\b');
  OutRaw(s, ' ');
  OutRaw(s, '\b');
  if (s->column > 0)
    s->column--;
}

////////////////////////////////////////////////////////////////////////////////
// input to the slave

#define KILL_ERASE  0
#define KILL_WERASE 1
#define KILL_KILL   2

textwindows static void Eraser(struct PtyShared *s, uint8_t c) {
  struct PtyQueue *q = &s->in;
  uint32_t lflag = s->tio.c_lflag;
  int kill_type;
  if (q->head == q->canon_head)
    return;
  if (c == s->tio.c_cc[VERASE]) {
    kill_type = KILL_ERASE;
  } else if (c == s->tio.c_cc[VWERASE]) {
    kill_type = KILL_WERASE;
  } else {
    if (!(lflag & ECHO)) {
      q->head = q->canon_head;
      return;
    }
    if (!(lflag & ECHOK) || !(lflag & ECHOKE) || !(lflag & ECHOE)) {
      q->head = q->canon_head;
      Echo(s, s->tio.c_cc[VKILL]);
      if (lflag & ECHOK)
        OutputChar(s, '\n');
      return;
    }
    kill_type = KILL_KILL;
  }
  int seen_alnums = 0;
  while (q->head != q->canon_head) {
    uint32_t head = q->head;
    uint8_t ch;
    do {
      --head;
      ch = q->buf[QMASK(head)];
    } while (IsContinuation(s, ch) && head != q->canon_head);
    if (IsContinuation(s, ch))
      break;
    if (kill_type == KILL_WERASE) {
      if (isalnum(ch) || ch == '_')
        seen_alnums++;
      else if (seen_alnums)
        break;
    }
    q->head = head;
    if (lflag & ECHO) {
      if (kill_type == KILL_ERASE && !(lflag & ECHOE)) {
        Echo(s, s->tio.c_cc[VERASE]);
      } else {
        if (iscntrl(ch) && (lflag & ECHOCTL))
          EchoErase(s);
        if (!iscntrl(ch) || (lflag & ECHOCTL))
          EchoErase(s);
      }
    }
    if (kill_type == KILL_ERASE)
      break;
  }
}

// a character typed on the master, as n_tty_receive_char_special takes
// it. signals to raise are collected in *sigs for after the lock
textwindows static void Receive(struct PtyShared *s, uint8_t c,
                                unsigned *sigs) {
  struct PtyQueue *q = &s->in;
  if (s->bridged) {
    QueuePut(q, c, 0);
    return;
  }
  const struct termios *t = &s->tio;
  uint32_t iflag = t->c_iflag, lflag = t->c_lflag;
  bool canon = lflag & ICANON;
  if (s->lnext) {
    s->lnext = 0;
    if (iflag & ISTRIP)
      c &= 0x7f;
    if ((iflag & IUCLC) && (lflag & IEXTEN))
      c = tolower(c);
    goto Normal;
  }
  if (iflag & ISTRIP)
    c &= 0x7f;
  if ((iflag & IUCLC) && (lflag & IEXTEN))
    c = tolower(c);
  // a special character that's disabled is 0, and a 0 is never special
  if (c) {
    if (iflag & IXON) {
      if (c == t->c_cc[VSTOP]) {
        s->stopped = true;
        return;
      }
      if (c == t->c_cc[VSTART]) {
        s->stopped = false;
        return;
      }
      if (s->stopped && (iflag & IXANY))
        s->stopped = false;
    }
    if (lflag & ISIG) {
      int sig = 0;
      if (c == t->c_cc[VINTR])
        sig = SIGINT;
      else if (c == t->c_cc[VQUIT])
        sig = SIGQUIT;
      else if (c == t->c_cc[VSUSP])
        sig = SIGTSTP;
      if (sig) {
        *sigs |= 1u << sig;
        if (!(lflag & NOFLSH)) {
          QueueReset(&s->out);
          s->out.flip.head = s->out.flip.tail = 0;
          QueueReset(&s->in);
          if (s->packet)
            s->pktstatus |= TIOCPKT_FLUSHREAD | TIOCPKT_FLUSHWRITE;
        }
        if (iflag & IXON)
          s->stopped = false;
        if (lflag & ECHO)
          Echo(s, c);
        return;
      }
    }
  }
  if (c == '\r') {
    if (iflag & IGNCR)
      return;
    if (iflag & ICRNL)
      c = '\n';
  } else if (c == '\n' && (iflag & INLCR)) {
    c = '\r';
  }
  if (canon && c) {
    if (c == t->c_cc[VERASE] || c == t->c_cc[VKILL] ||
        (c == t->c_cc[VWERASE] && (lflag & IEXTEN))) {
      Eraser(s, c);
      return;
    }
    if (c == t->c_cc[VLNEXT] && (lflag & IEXTEN)) {
      s->lnext = 1;
      if ((lflag & ECHO) && (lflag & ECHOCTL)) {
        OutRaw(s, '^');
        OutRaw(s, '\b');
      }
      return;
    }
    if (c == t->c_cc[VREPRINT] && (lflag & ECHO) && (lflag & IEXTEN)) {
      Echo(s, c);
      OutputChar(s, '\n');
      for (uint32_t i = q->canon_head; i != q->head; ++i)
        Echo(s, q->buf[QMASK(i)]);
      return;
    }
    if (c == '\n') {
      if (lflag & (ECHO | ECHONL))
        OutputChar(s, '\n');
      QueuePut(q, c, PTY_EOL);
      q->canon_head = q->head;
      return;
    }
    if (c == t->c_cc[VEOF]) {
      QueuePut(q, DISABLED_CHAR, PTY_EOL_EOF);
      q->canon_head = q->head;
      return;
    }
    if (c == t->c_cc[VEOL] || (c == t->c_cc[VEOL2] && (lflag & IEXTEN))) {
      if (lflag & ECHO)
        Echo(s, c);
      QueuePut(q, c, PTY_EOL);
      q->canon_head = q->head;
      return;
    }
  }
Normal:
  if (lflag & ECHO) {
    if (c == '\n')
      OutputChar(s, '\n');
    else
      Echo(s, c);
  }
  QueuePut(q, c, 0);
}

// moves what the master wrote into the slave's queue, as far as the
// queue has room. a full canonical queue holding one unfinished line
// still takes a character, over the last one, so the line can end
textwindows static void Drain(struct PtyShared *s, unsigned *sigs) {
  struct PtyQueue *q = &s->in;
  while (FlipCount(&q->flip)) {
    int room = PTY_QUEUE - (q->head - q->tail) - 1;
    if (room <= 0) {
      bool overflow = (s->tio.c_lflag & ICANON) && q->canon_head == q->tail;
      if (overflow && room < 0)
        --q->head;
      if (!overflow)
        break;
    }
    Receive(s, FlipGet(&q->flip), sigs);
  }
}

// the master's queue takes bytes as they are
textwindows static void DrainRaw(struct PtyShared *s) {
  struct PtyQueue *q = &s->out;
  while (FlipCount(&q->flip) && q->head - q->tail < PTY_QUEUE - 1)
    QueuePut(q, FlipGet(&q->flip), 0);
}

// the console's output, which the master reads as the slave's; how
// much of it was taken
textwindows size_t __pty_bridge_out_nt(struct PtyShared *s, const char *p,
                                       size_t n) {
  return FlipWrite(&s->out.flip, (const uint8_t *)p, n);
}

// what the master typed, for the console to take as keystrokes
textwindows size_t __pty_bridge_in_nt(struct PtyShared *s, char *p,
                                      size_t n) {
  struct PtyQueue *q = &s->in;
  uint32_t avail = q->head - q->tail;
  if (avail > n)
    avail = n;
  for (uint32_t i = 0; i < avail; ++i)
    p[i] = q->buf[QMASK(q->tail + i)];
  q->tail += avail;
  return avail;
}

// takes both sides' flip buffers as far as their queues allow
textwindows void __pty_pump_nt(struct PtyShared *s) {
  unsigned sigs = 0;
  Drain(s, &sigs);
  DrainRaw(s);
  s->pending |= sigs;
}

// bytes typed on the master, under the lock
textwindows void __pty_feed_nt(struct PtyShared *s, struct PtyNt *l,
                               const char *p, size_t n) {
  unsigned sigs = 0;
  FlipWrite(&s->in.flip, (const uint8_t *)p, n);
  Drain(s, &sigs);
  __pty_update(s, l);
  s->pending |= sigs;
}

////////////////////////////////////////////////////////////////////////////////
// flushing, termios changes, and what FIONREAD counts

// `slave` says the slave side asked, which the master hears about in
// packet mode. TCIFLUSH is the asking side's input, TCOFLUSH its output
textwindows void __pty_flush_nt(struct PtyShared *s, struct PtyNt *l,
                                bool slave, int which) {
  bool in = which == TCIFLUSH || which == TCIOFLUSH;
  bool out = which == TCOFLUSH || which == TCIOFLUSH;
  unsigned sigs = 0;
  if (slave) {
    if (in) {
      QueueReset(&s->in);
      s->lnext = 0;
      Drain(s, &sigs);
      if (s->packet)
        s->pktstatus |= TIOCPKT_FLUSHREAD;
    }
    if (out) {
      QueueReset(&s->out);
      s->out.flip.head = s->out.flip.tail = 0;
      if (s->packet)
        s->pktstatus |= TIOCPKT_FLUSHWRITE;
    }
  } else {
    if (in) {
      QueueReset(&s->out);
      DrainRaw(s);
    }
    if (out) {
      QueueReset(&s->in);
      s->in.flip.head = s->in.flip.tail = 0;
      s->lnext = 0;
    }
  }
  s->pending |= sigs;
}

// what n_tty_set_termios does when ICANON changes: input already in the
// queue becomes one line, or stops being lines
textwindows void __pty_set_termios_nt(struct PtyShared *s, struct PtyNt *l,
                                      const struct termios *tio) {
  struct PtyQueue *q = &s->in;
  bool canon_change = (s->tio.c_lflag ^ tio->c_lflag) & ICANON;
  bool had_ixon = s->tio.c_iflag & IXON;
  s->tio = *tio;
  if (canon_change) {
    bzero(q->eol, sizeof(q->eol));
    if (!(tio->c_lflag & ICANON) || q->head == q->tail) {
      q->canon_head = q->tail;
    } else {
      q->eol[QMASK(q->head - 1)] = PTY_EOL;
      q->canon_head = q->head;
    }
    s->erasing = 0;
    s->lnext = 0;
  }
  if (had_ixon && !(tio->c_iflag & IXON))
    s->stopped = false;
  unsigned sigs = 0;
  Drain(s, &sigs);
  s->pending |= sigs;
}

textwindows int __pty_inq_nt(struct PtyShared *s, bool master) {
  if (master)
    return s->out.head - s->out.tail;
  struct PtyQueue *q = &s->in;
  if (!(s->tio.c_lflag & ICANON))
    return q->head - q->tail;
  int nr = 0;
  for (uint32_t i = q->tail; i != q->canon_head; ++i)
    if (q->eol[QMASK(i)] != PTY_EOL_EOF)
      ++nr;
  return nr;
}

////////////////////////////////////////////////////////////////////////////////
// waiting

// 0 when the event fired, 1 on timeout, -1 w/ errno
textwindows static int PtyWait(int64_t h, uint32_t ms, sigset_t waitmask) {
  intptr_t sev;
  if (!(sev = __interruptible_start(waitmask)))
    return __winerr();
  int sig = 0;
  uint32_t wi = 1;
  if (!_is_canceled() &&
      !(_weaken(__sig_get) && (sig = _weaken(__sig_get)(waitmask)))) {
    intptr_t hands[2] = {h, sev};
    wi = WaitForMultipleObjects(2, hands, 0, ms);
  }
  __interruptible_end();
  if (wi == -1u)
    return __winerr();
  if (wi == kNtWaitTimeout)
    return 1;
  if (wi == 1) {
    int handler_was_called = 0;
    if (sig)
      handler_was_called = _weaken(__sig_relay)(sig, SI_KERNEL, waitmask);
    if (_check_cancel() == -1)
      return -1;
    if (handler_was_called & SIG_HANDLED_NO_RESTART)
      return eintr();
  }
  return 0;
}

// a buffer a read is about to fill has to be writable all the way
textwindows static bool IsWritableMemory(const void *p, size_t n) {
  struct NtMemoryBasicInformation mbi;
  const char *b = p, *e = b + n;
  while (b < e) {
    if (VirtualQuery(b, &mbi, sizeof(mbi)) != sizeof(mbi) ||
        mbi.State != kNtMemCommit ||
        !(mbi.Protect & (kNtPageReadwrite | kNtPageWritecopy |
                         kNtPageExecuteReadwrite | kNtPageExecuteWritecopy)))
      return false;
    b = (const char *)mbi.BaseAddress + mbi.RegionSize;
  }
  return true;
}

////////////////////////////////////////////////////////////////////////////////
// read and write

textwindows static ssize_t MasterWrite(struct Fd *f, struct PtyShared *s,
                                       struct PtyNt *l, const uint8_t *p,
                                       size_t n, sigset_t waitmask) {
  size_t done = 0;
  for (;;) {
    __pty_lock(s);
    if (atomic_load_explicit(&s->peer.refs[1], memory_order_acquire) <= 0) {
      __pty_unlock(s);
      return done ? done : eio();
    }
    size_t took = FlipWrite(&s->in.flip, p + done, n - done);
    unsigned sigs = 0;
    Drain(s, &sigs);
    s->pending |= sigs;
    __pty_update(s, l);
    __pty_unlock(s);
    done += took;
    if (done == n)
      return done;
    if (took)
      continue;
    if (f->flags & O_NONBLOCK)
      return done ? done : eagain();
    if (PtyWait(l->ev[PTY_EV_MWR], -1u, waitmask) == -1)
      return done ? done : -1;
  }
}

textwindows static ssize_t SlaveWrite(struct Fd *f, struct PtyShared *s,
                                      struct PtyNt *l, const uint8_t *p,
                                      size_t n, sigset_t waitmask) {
  size_t done = 0;
  if (s->tio.c_lflag & TOSTOP)
    if (__pty_jobctl_nt(f, SIGTTOU, waitmask) == -1)
      return -1;
  for (;;) {
    __pty_lock(s);
    if (__pty_masters_gone(s)) {
      __pty_unlock(s);
      return done ? done : eio();
    }
    size_t took = 0;
    if (!s->stopped)
      while (done + took < n && OutputChar(s, p[done + took]))
        ++took;
    DrainRaw(s);
    __pty_update(s, l);
    __pty_unlock(s);
    done += took;
    if (done == n)
      return done;
    if (took)
      continue;
    if (f->flags & O_NONBLOCK)
      return done ? done : eagain();
    if (PtyWait(l->ev[PTY_EV_SWR], -1u, waitmask) == -1)
      return done ? done : -1;
  }
}

textwindows static ssize_t PtyWriteHeld(struct Fd *f, const void *buf, size_t n,
                                   sigset_t waitmask) {
  struct PtyShared *s;
  struct PtyNt *l;
  if (!(s = __pty_shared_nt(f)) || !(l = __pty_local_nt(f->pty)))
    return eio();
  if (f->ptymaster)
    return MasterWrite(f, s, l, buf, n, waitmask);
  return SlaveWrite(f, s, l, buf, n, waitmask);
}

textwindows ssize_t __pty_write_nt(struct Fd *f, const void *buf, size_t n, sigset_t waitmask) {
  struct PeerHold h;
  if (!__peer_hold_nt(f, &h))
    return ebadf();
  // the descriptor as it was, which a close() by another thread wipes
  struct Fd snap = *f;
  ssize_t rc = PtyWriteHeld(&snap, buf, n, waitmask);
  __peer_unhold_nt(&h);
  return rc;
}

textwindows static ssize_t MasterRead(struct Fd *f, struct PtyShared *s,
                                      struct PtyNt *l, uint8_t *p, size_t n,
                                      sigset_t waitmask) {
  for (;;) {
    __pty_lock(s);
    if (s->packet && s->pktstatus) {
      p[0] = s->pktstatus;
      s->pktstatus = 0;
      __pty_update(s, l);
      __pty_unlock(s);
      return 1;
    }
    struct PtyQueue *q = &s->out;
    uint32_t avail = q->head - q->tail;
    if (avail) {
      size_t room = n;
      size_t pre = 0;
      if (s->packet) {
        p[0] = TIOCPKT_DATA;
        pre = 1;
        --room;
      }
      if (avail > room)
        avail = room;
      for (uint32_t i = 0; i < avail; ++i)
        p[pre + i] = q->buf[QMASK(q->tail + i)];
      q->tail += avail;
      DrainRaw(s);
      __pty_update(s, l);
      __pty_unlock(s);
      return pre + avail;
    }
    if (__pty_slaves_gone(s)) {
      __pty_unlock(s);
      return eio();
    }
    __pty_unlock(s);
    if (f->flags & O_NONBLOCK)
      return eagain();
    if (PtyWait(l->ev[PTY_EV_MRD], -1u, waitmask) == -1)
      return -1;
  }
}

// one line or part of one; -1 when there's no line yet. a byte past
// what was asked for is looked at, so a line ending in end of file
// takes that marker away even when the read stopped before it
textwindows static ssize_t CanonRead(struct PtyShared *s, uint8_t *p,
                                     size_t n) {
  struct PtyQueue *q = &s->in;
  uint32_t avail = q->canon_head - q->tail;
  if (!avail)
    return -1;
  size_t scan = n + 1 < avail ? n + 1 : avail;
  size_t i;
  uint8_t eol = 0;
  for (i = 0; i < scan; ++i)
    if ((eol = q->eol[QMASK(q->tail + i)]))
      break;
  size_t give, take;
  if (i < scan) {
    if (eol == PTY_EOL_EOF) {
      give = i;
      take = i + 1;
    } else {
      give = take = i + 1 < n ? i + 1 : n;
    }
  } else {
    give = take = scan < n ? scan : n;
  }
  for (i = 0; i < give; ++i)
    p[i] = q->buf[QMASK(q->tail + i)];
  for (i = 0; i < take; ++i)
    q->eol[QMASK(q->tail + i)] = 0;
  q->tail += take;
  return give;
}

textwindows static ssize_t SlaveRead(struct Fd *f, struct PtyShared *s,
                                     struct PtyNt *l, uint8_t *p, size_t n,
                                     sigset_t waitmask) {
  if (__pty_jobctl_nt(f, SIGTTIN, waitmask) == -1)
    return -1;
  size_t done = 0;
  uint32_t ms = -1u;
  for (;;) {
    __pty_lock(s);
    // the master going away hangs the slave up, which linux reports as
    // an error rather than end of file
    if (__pty_masters_gone(s)) {
      __pty_unlock(s);
      return done ? done : eio();
    }
    bool canon = s->tio.c_lflag & ICANON;
    unsigned vmin = s->tio.c_cc[VMIN], vtime = s->tio.c_cc[VTIME];
    ssize_t got;
    unsigned sigs = 0;
    if (canon) {
      got = CanonRead(s, p, n);
      if (got >= 0) {
        Drain(s, &sigs);
        s->pending |= sigs;
        __pty_update(s, l);
        __pty_unlock(s);
        return got;
      }
    } else {
      struct PtyQueue *q = &s->in;
      uint32_t avail = q->head - q->tail;
      if (avail > n - done)
        avail = n - done;
      for (uint32_t i = 0; i < avail; ++i)
        p[done + i] = q->buf[QMASK(q->tail + i)];
      q->tail += avail;
      done += avail;
      if (avail) {
        Drain(s, &sigs);
        s->pending |= sigs;
        __pty_update(s, l);
      }
      // what's wanted: VMIN bytes, or one within VTIME, or whatever
      // there is right now. the first byte is waited for without end
      // when VMIN is set, later ones for VTIME tenths of a second
      unsigned want = vmin ? vmin : 1;
      if (want > n)
        want = n;
      if (done >= want || (!vmin && !vtime) || done == n) {
        __pty_unlock(s);
        return done;
      }
      ms = vtime && (done || !vmin) ? vtime * 100 : -1u;
    }
    __pty_unlock(s);
    if (f->flags & O_NONBLOCK)
      return done ? done : eagain();
    int rc = PtyWait(l->ev[PTY_EV_SRD], ms, waitmask);
    if (rc == -1)
      return done ? done : -1;
    if (rc == 1)
      return done;
  }
}

textwindows static ssize_t PtyReadHeld(struct Fd *f, void *buf, size_t n,
                                  sigset_t waitmask) {
  struct PtyShared *s;
  struct PtyNt *l;
  if (!(s = __pty_shared_nt(f)) || !(l = __pty_local_nt(f->pty)))
    return eio();
  if (!n)
    return 0;
  if (!IsWritableMemory(buf, n))
    return efault();
  if (f->ptymaster)
    return MasterRead(f, s, l, buf, n, waitmask);
  return SlaveRead(f, s, l, buf, n, waitmask);
}

textwindows ssize_t __pty_read_nt(struct Fd *f, void *buf, size_t n, sigset_t waitmask) {
  struct PeerHold h;
  if (!__peer_hold_nt(f, &h))
    return ebadf();
  // the descriptor as it was, which a close() by another thread wipes
  struct Fd snap = *f;
  ssize_t rc = PtyReadHeld(&snap, buf, n, waitmask);
  __peer_unhold_nt(&h);
  return rc;
}

////////////////////////////////////////////////////////////////////////////////
// polling

/**
 * What poll() reports for a pty right now, in linux's bits
 */
textwindows static short PtyPollHeld(struct Fd *f, short events) {
  struct PtyShared *s;
  short re = 0;
  struct PtyNt *l;
  if (!(s = __pty_shared_nt(f)) || !(l = __pty_local_nt(f->pty)))
    return POLLNVAL;
  __pty_lock(s);
  __pty_update(s, l);
  unsigned bits = s->evbits;
  bool mg = __pty_masters_gone(s);
  bool sg = __pty_slaves_gone(s);
  bool pri = s->packet && s->pktstatus;
  bool mdata = s->out.head != s->out.tail;
  __pty_unlock(s);
  if (f->ptymaster) {
    if (sg)
      re |= POLLHUP;
    if (mdata || pri)
      re |= POLLIN | POLLRDNORM;
    if (pri)
      re |= POLLPRI;
    if (bits & (1 << PTY_EV_MWR))
      re |= POLLOUT | POLLWRNORM;
  } else {
    if (mg) {
      re |= POLLHUP | POLLERR | POLLIN | POLLRDNORM | POLLOUT | POLLWRNORM;
    } else {
      if (bits & (1 << PTY_EV_SRD))
        re |= POLLIN | POLLRDNORM;
      if (bits & (1 << PTY_EV_SWR))
        re |= POLLOUT | POLLWRNORM;
    }
  }
  return re & (events | POLLHUP | POLLERR);
}

textwindows short __pty_poll_nt(struct Fd *f, short events) {
  struct PeerHold h;
  if (!__peer_hold_nt(f, &h))
    return POLLNVAL;
  short rc = PtyPollHeld(f, events);
  __peer_unhold_nt(&h);
  return rc;
}

/**
 * The events a poll() of a pty waits on; returns how many. They stay
 * open while the hold put in `*held` lasts, which the caller drops with
 * __peer_unhold_nt() once it's done waiting
 */
textwindows int __pty_poll_handles_nt(struct Fd *f, short events,
                                      int64_t h[2], struct PeerHold *held) {
  struct PtyNt *l;
  int n = 0;
  if (!__peer_hold_nt(f, held))
    return 0;
  if (!(l = __pty_local_nt(held->p))) {
    __peer_unhold_nt(held);
    return 0;
  }
  if (events & (POLLIN | POLLRDNORM | POLLPRI))
    h[n++] = l->ev[f->ptymaster ? PTY_EV_MRD : PTY_EV_SRD];
  if (events & (POLLOUT | POLLWRNORM))
    h[n++] = l->ev[f->ptymaster ? PTY_EV_MWR : PTY_EV_SWR];
  if (!n)
    h[n++] = l->ev[f->ptymaster ? PTY_EV_MRD : PTY_EV_SRD];
  return n;
}

#endif /* SupportsWindows() */
