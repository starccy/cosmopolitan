#include "libc/calls/calls.h"
#include "libc/calls/fifo.internal.h"
#include "libc/calls/struct/sigset.h"
#include "libc/calls/syscall-nt.internal.h"
#include "libc/nt/errors.h"
#include "libc/nt/runtime.h"
#include "libc/nt/events.h"
#include "libc/nt/synchronization.h"
#include "libc/intrin/atomic.h"
#include "libc/nt/process.h"
#include "libc/sock/struct/pollfd.h"
#include "libc/sock/struct/pollfd.internal.h"
#include "libc/sysv/consts/poll.h"
#include "libc/calls/internal.h"
#include "libc/calls/pipesz.internal.h"
#include "libc/calls/state.internal.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/weaken.h"
#include "libc/nt/enum/fileinformationclass.h"
#include "libc/nt/enum/filetype.h"
#include "libc/nt/files.h"
#include "libc/nt/nt/file.h"
#include "libc/nt/struct/filepipelocalinformation.h"
#include "libc/nt/struct/iostatusblock.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"

// sys_poll_nt() takes and gives windows event bits, see poll-nt.c
#define POLLERR_    0x0001
#define POLLWRNORM_ 0x0010

// a pipe's capacity on linux is a count of pages, 16 by default and
// 256 at most for a process without CAP_SYS_RESOURCE. the pipes made
// here have the most as their quota, which costs nothing until data
// sits in them, and the capacity a program sees is kept separately

// bytes a pipe holds, as its write end sees them
textwindows static int64_t pipesz_used(int64_t handle, bool writer) {
  struct NtFilePipeLocalInformation pi;
  struct NtIoStatusBlock io;
  if (NtQueryInformationFile(handle, &io, &pi, sizeof(pi),
                             kNtFilePipeLocalInformation))
    return -1;
  if (writer) {
    if (pi.WriteQuotaAvailable >= pi.OutboundQuota)
      return 0;
    return pi.OutboundQuota - pi.WriteQuotaAvailable;
  }
  return pi.ReadDataAvailable;
}

textwindows int64_t __pipe_write_handle_nt(struct Fd *f) {
  if (f->type == kFifoMark && _weaken(__fifo_write_handle_nt))
    return _weaken(__fifo_write_handle_nt)(f);
  return f->fifow ? f->fifow : f->handle;
}

textwindows int __pipe_getsz_nt(struct Fd *f) {
  int n;
  if (f->type == kFifoMark && _weaken(__fifo_pipesz_nt) &&
      (n = _weaken(__fifo_pipesz_nt)(f, 0)) > 0)
    return n;
  return f->pipesz ? f->pipesz : PIPE_DEFAULT_SZ;
}

// whether the pipe's read end has been closed
textwindows static bool pipesz_gone(int64_t handle) {
  struct NtFilePipeLocalInformation pi;
  struct NtIoStatusBlock io;
  return !NtQueryInformationFile(handle, &io, &pi, sizeof(pi),
                                 kNtFilePipeLocalInformation) &&
         pi.NamedPipeState == 4;  // FILE_PIPE_CLOSING_STATE
}

// bytes the read end of the pipe whose write end is `f` holds, if this
// process has it, -1 if it hasn't, and -2 if it can't be asked, as when
// it's being closed
textwindows static int64_t pipesz_reader(struct Fd *f, int64_t handle) {
  if (f->fifow && handle == f->fifow) {
    int64_t used = pipesz_used(f->handle, false);
    return used < 0 ? -2 : used;
  }
  if (f->type == kFifoMark) {
    int64_t r = _weaken(__fifo_reader_nt) ? _weaken(__fifo_reader_nt)(f, handle)
                                          : 0;
    if (!r)
      return -1;
    int64_t used = r == -1 ? -1 : pipesz_used(r, false);
    return used < 0 ? -2 : used;
  }
  if (!f->pipeid || (f->mode & 0170000) != 0010000)
    return -1;
  // looked through without the lock, which epoll holds its own under:
  // the table grows in place, and an entry closed meanwhile only fails
  // the question
  int64_t used = -1;
  struct Fds *fds = &__get_pib()->fds;
  for (unsigned i = 0; i < fds->n; ++i) {
    struct Fd *g = fds->p + i;
    if (g->pipeid != f->pipeid || g->pipeend == f->pipeend ||
        (g->mode & 0170000) != 0010000)
      continue;
    // close() marks the entry reserved before it lets go of the handle
    int kind = atomic_load_explicit(&g->kind, memory_order_acquire);
    if (kind == kFdReserved) {
      used = -2;
      break;
    }
    if (kind == kFdFile) {
      if ((used = pipesz_used(g->handle, false)) < 0)
        used = -2;
      break;
    }
  }
  return used;
}

// bytes the pipe holds, or -1 when that can't be told. a read waiting
// on an empty pipe takes its size out of the write end's quota as well,
// so a quota that leaves less than `room` free is checked against the
// read end. with the read end in another process nothing is known,
// unless it's closed or closing, when the quota's figure stands so the
// wait for room finds the readers gone
textwindows static int64_t pipesz_held(struct Fd *f, int64_t handle,
                                       int64_t room) {
  int64_t used = pipesz_used(handle, true);
  if (used <= 0 || used + room <= __pipe_getsz_nt(f))
    return used;
  int64_t held = pipesz_reader(f, handle);
  if (held == -2 || (held == -1 && pipesz_gone(handle)))
    return used;
  return held;
}

// whether the read end of the pipe `f` writes into is in this process,
// where its reads tell the waiters for room, see __pipe_room_freed_nt()
textwindows bool __pipe_reader_here_nt(struct Fd *f, int64_t handle) {
  return pipesz_reader(f, handle) != -1;
}

// waiters for room in a pipe whose read end is in this process. each
// holds a slot whose event it waits on, and every read of a pipe here
// sets the events of the slots in use. the events are made once and
// never closed, so a reader that sets one a waiter just let go of only
// wakes its next holder, who resets it before looking at the pipe
#define ROOM_SLOTS 64
static struct {
  atomic_int used;
  atomic_uchar busy[ROOM_SLOTS];
  int64_t event[ROOM_SLOTS];
  atomic_int made;
} g_room;

// takes a slot and returns its event, reset, or 0 when they're all in
// use. the caller looks at the pipe again before it waits
textwindows int64_t __pipe_room_watch_nt(void) {
  for (int i = 0; i < ROOM_SLOTS; ++i) {
    unsigned char want = 0;
    if (!atomic_compare_exchange_strong(&g_room.busy[i], &want, 1))
      continue;
    int64_t ev = atomic_load_explicit((atomic_long *)&g_room.event[i],
                                      memory_order_acquire);
    if (!ev) {
      if (!(ev = CreateEvent(0, true, false, 0))) {
        atomic_store(&g_room.busy[i], 0);
        return 0;
      }
      atomic_store_explicit((atomic_long *)&g_room.event[i], ev,
                            memory_order_release);
    }
    ResetEvent(ev);
    atomic_fetch_add(&g_room.used, 1);
    return ev;
  }
  return 0;
}

textwindows void __pipe_room_unwatch_nt(int64_t ev) {
  for (int i = 0; i < ROOM_SLOTS; ++i)
    if (g_room.event[i] == ev && atomic_load(&g_room.busy[i])) {
      atomic_store(&g_room.busy[i], 0);
      atomic_fetch_sub(&g_room.used, 1);
      return;
    }
}

// a read took bytes out of a pipe
textwindows void __pipe_room_freed_nt(void) {
  if (!atomic_load_explicit(&g_room.used, memory_order_acquire))
    return;
  for (int i = 0; i < ROOM_SLOTS; ++i)
    if (atomic_load_explicit(&g_room.busy[i], memory_order_acquire))
      SetEvent(g_room.event[i]);
}

textwindows ssize_t __pipe_room_nt(struct Fd *f, int64_t handle) {
  int64_t used = pipesz_held(f, handle, PIPE_BUF_LINUX);
  if (used < 0)
    return -1;
  int64_t cap = __pipe_getsz_nt(f);
  return used >= cap ? 0 : cap - used;
}

textwindows size_t __pipe_fit_nt(size_t n, ssize_t room) {
  if (room < 0 || n <= (size_t)room)
    return n;
  if (room >= PIPE_BUF_LINUX)
    return room;
  return 0;
}

textwindows bool __pipe_writable_nt(struct Fd *f, int64_t handle) {
  ssize_t room = __pipe_room_nt(f, handle);
  return room < 0 || room >= PIPE_BUF_LINUX;
}

// how much of a write of `n` bytes goes now: what fits, once there's
// room for it. a descriptor that won't wait gets EAGAIN instead, and a
// wait ends with -1 for a signal or -2 for readers gone, the way
// sys_readwrite_nt() reports it. the wait yields a few times before
// it goes to poll()'s slices
textwindows ssize_t __pipe_take_nt(int fd, struct Fd *f, int64_t handle,
                                   size_t n, sigset_t waitmask) {
  for (int spins = 0;; ++spins) {
    ssize_t room = __pipe_room_nt(f, handle);
    if (room < 0)
      return n;
    size_t fit = __pipe_fit_nt(n, room);
    if (fit)
      return fit;
    if (f->flags & O_NONBLOCK)
      return eagain();
    if (spins < 64) {
      sched_yield();
      continue;
    }
    struct pollfd p = {fd, POLLWRNORM_};
    if (!_weaken(sys_poll_nt))
      return n;
    if (_weaken(sys_poll_nt)(&p, 1, 0, &waitmask) == -1)
      return -1;
    if (p.revents & POLLERR_) {
      SetLastError(kNtErrorNoData);
      return -2;
    }
  }
}

textwindows int __pipe_fionread_nt(struct Fd *f, int64_t handle) {
  int64_t used = pipesz_held(f, handle, __pipe_getsz_nt(f));
  if (used < 0)
    used = pipesz_used(handle, true);
  return used < 0 ? 0 : used;
}

textwindows int __pipe_fcntl_sz_nt(int fd, int cmd, uintptr_t arg) {
  if (!__isfdopen(fd))
    return ebadf();
  struct Fd *f = __get_pib()->fds.p + fd;
  if (f->kind != kFdFile || f->pty || (f->mode & 0170000) == 0140000 ||
      GetFileType(f->handle) != kNtFileTypePipe)
    return ebadf();
  if (cmd == F_GETPIPE_SZ)
    return __pipe_getsz_nt(f);
  // the low 32 bits are what linux takes, rounded up to a power of two
  // pages
  uint32_t size = arg;
  if (size > (1u << 31))
    return einval();
  if (size < PIPE_BUF_LINUX) {
    size = PIPE_BUF_LINUX;
  } else {
    size = 1u << (32 - __builtin_clz(size - 1));
  }
  if (size > PIPE_MAX_SZ)
    return eperm();
  int64_t used;
  if ((f->flags & O_ACCMODE) == O_RDONLY) {
    used = pipesz_used(f->handle, false);
  } else {
    int64_t h = __pipe_write_handle_nt(f);
    if ((used = pipesz_held(f, h, f->pipesz ? f->pipesz : PIPE_DEFAULT_SZ)) < 0)
      used = pipesz_used(h, true);
  }
  if (used > size)
    return ebusy();
  if (f->type == kFifoMark && _weaken(__fifo_pipesz_nt)) {
    if (_weaken(__fifo_pipesz_nt)(f, size) > 0)
      return size;
  }
  f->pipesz = size;
  if (f->pipeid) {
    __fds_lock();
    for (int i = 0; i < __get_pib()->fds.n; ++i) {
      struct Fd *g = __get_pib()->fds.p + i;
      if (g->kind == kFdFile && g->pipeid == f->pipeid)
        g->pipesz = size;
    }
    __fds_unlock();
  }
  return size;
}
