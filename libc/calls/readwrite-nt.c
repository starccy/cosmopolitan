/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2023 Justine Alexandra Roberts Tunney                              │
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
#include "libc/calls/flocks.h"
#include "libc/calls/internal.h"
#include "libc/calls/pipesz.internal.h"
#include "libc/calls/sig.internal.h"
#include "libc/calls/struct/rlimit.h"
#include "libc/calls/struct/sigset.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/intrin/maps.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/weaken.h"
#include "libc/macros.h"
#include "libc/nt/enum/filetype.h"
#include "libc/nt/errors.h"
#include "libc/nt/events.h"
#include "libc/nt/enum/fileinformationclass.h"
#include "libc/nt/enum/filemovemethod.h"
#include "libc/nt/files.h"
#include "libc/nt/nt/file.h"
#include "libc/nt/struct/filepipelocalinformation.h"
#include "libc/nt/struct/filestandardinformation.h"
#include "libc/nt/struct/iostatusblock.h"
#include "libc/nt/process.h"
#include "libc/nt/runtime.h"
#include "libc/nt/struct/byhandlefileinformation.h"
#include "libc/nt/struct/overlapped.h"
#include "libc/nt/synchronization.h"
#include "libc/nt/thread.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/sock/internal.h"
#include "libc/stdio/sysparam.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/sicode.h"
#include "libc/sysv/consts/sig.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/errno.h"
#include "libc/sysv/pib.h"
#include "libc/thread/tls.h"
#if SupportsWindows()

__msabi extern typeof(WaitForMultipleObjects)
    *const __imp_WaitForMultipleObjects;

// linux sends the size limit signal as if the process did kill()
static inline void RaiseSignal(int sig) {
  if (_weaken(__sig_raise)) {
    __sig_queue_value(sig, (union sigval){0}, SI_USER, getpid(), getuid());
    _weaken(__sig_raise)(sig, SI_KERNEL);
  } else {
    TerminateThisProcess(sig);
  }
}

/**
 * Returns true if `f` is a file handle opened for synchronous i/o.
 *
 * Cosmo keeps its own file pointer for the files it opens, overlapped
 * or not, and passes it with each read and write. A synchronous handle
 * that came from elsewhere, one a shell redirected output to for
 * instance, has win32's, which every holder of the handle moves: a host
 * library or child process writing to the same file. Using it, rather
 * than cosmo's, keeps our writes from landing on top of theirs. A file
 * cosmo opened says so on its cursor, which execve() carries along.
 */
textwindows bool __nt_syncio(struct Fd *f) {
  if (!f->syncio) {
    uint32_t mode = 0;
    struct NtIoStatusBlock io;
    if (f->cursor && f->cursor->shared->cursorio) {
      f->syncio = 2;
    } else if (!NtQueryInformationFile(f->handle, &io, &mode, sizeof(mode),
                                kNtFileModeInformation) &&
        (mode & 0x30)) {  // FILE_SYNCHRONOUS_IO_ALERT or _NONALERT
      f->syncio = 1;
    } else {
      f->syncio = 2;
    }
  }
  return f->syncio == 1;
}

/**
 * Runs code that's common to read/write/pread/pwrite/etc on Windows.
 *
 * @return bytes exchanged, or -1 w/ errno, or -2 if operation failed
 *     and caller needs to do more work, examining the GetLastError()
 */
textwindows ssize_t
sys_readwrite_nt(int fd, void *data, size_t size, ssize_t offset,
                 int64_t handle, sigset_t waitmask,
                 bool32 ReadOrWriteFile(int64_t, void *, uint32_t, uint32_t *,
                                        struct NtOverlapped *)) {
  return sys_readwrite_nt_dontwait(fd, data, size, offset, handle, waitmask,
                                   ReadOrWriteFile, false);
}

/**
 * Same as sys_readwrite_nt(), but `dontwait` makes this one call
 * non-blocking whatever O_NONBLOCK says, like MSG_DONTWAIT.
 */
// pipe handles whose close() came while a read or write of theirs was
// under way. closing then would end the operation, where linux lets it
// finish on the file the operation holds, so the operation's thread
// closes the handle once it's done
#define kDeferredMax 16
static atomic_long g_deferred[kDeferredMax];

textwindows bool __defer_close_nt(int64_t handle) {
  for (int i = 0; i < kDeferredMax; ++i) {
    long want = 0;
    if (atomic_compare_exchange_strong_explicit(&g_deferred[i], &want, handle,
                                                memory_order_acq_rel,
                                                memory_order_relaxed))
      return true;
  }
  return false;
}

textwindows static void __finish_deferred_close(int64_t handle) {
  for (int i = 0; i < kDeferredMax; ++i) {
    long want = handle;
    if (atomic_compare_exchange_strong_explicit(&g_deferred[i], &want, 0,
                                                memory_order_acq_rel,
                                                memory_order_relaxed)) {
      CloseHandle(handle);
      return;
    }
  }
}

static ssize_t sys_readwrite_nt_io(int fd, void *data, size_t size,
                                   ssize_t offset, int64_t handle,
                                   sigset_t waitmask,
                                   bool32 ReadOrWriteFile(int64_t, void *,
                                                          uint32_t, uint32_t *,
                                                          struct NtOverlapped *),
                                   bool dontwait);

textwindows ssize_t sys_readwrite_nt_dontwait(
    int fd, void *data, size_t size, ssize_t offset, int64_t handle,
    sigset_t waitmask,
    bool32 ReadOrWriteFile(int64_t, void *, uint32_t, uint32_t *,
                           struct NtOverlapped *),
    bool dontwait) {
  struct Fd *f = __get_pib()->fds.p + fd;
  bool pipe = f->kind == kFdFile && handle == f->handle &&
              (f->disk == 2 ||
               (!f->disk && GetFileType(handle) == kNtFileTypePipe));
  if (pipe)
    atomic_fetch_add_explicit(&f->inflight, 1, memory_order_acq_rel);
  ssize_t rc = sys_readwrite_nt_io(fd, data, size, offset, handle, waitmask,
                                   ReadOrWriteFile, dontwait);
  if (pipe) {
    if (f->handle == handle)
      atomic_fetch_sub_explicit(&f->inflight, 1, memory_order_acq_rel);
    else
      __finish_deferred_close(handle);
    if (rc > 0 && ReadOrWriteFile == ReadFile)
      __pipe_room_freed_nt();
  }
  return rc;
}

static textwindows ssize_t sys_readwrite_nt_io(
    int fd, void *data, size_t size, ssize_t offset, int64_t handle,
    sigset_t waitmask,
    bool32 ReadOrWriteFile(int64_t, void *, uint32_t, uint32_t *,
                           struct NtOverlapped *),
    bool dontwait) {

  // note: caller is responsible for size not exceeding 0x7ffff000
  struct Fd *f = __get_pib()->fds.p + fd;

  // pread() and pwrite() perform an implicit lseek() operation, so
  // similar to the lseek() system call, they too raise ESPIPE when
  // operating on a non-seekable file.
  bool isdisk = f->kind == kFdFile;
  if (isdisk) {
    // the type of the descriptor's own handle is asked once
    if (handle != f->handle) {
      isdisk = GetFileType(handle) == kNtFileTypeDisk;
    } else {
      if (!f->disk)
        f->disk = GetFileType(handle) == kNtFileTypeDisk ? 1 : 2;
      isdisk = f->disk == 1;
    }
  }
  // a zero byte read of a pipe would sit there until a byte arrives,
  // where linux answers at once
  if (!size && !isdisk)
    return 0;
  bool appending = isdisk && ReadOrWriteFile == (void *)WriteFile &&
                   (f->flags & O_APPEND) && f->cursor;
  bool pwriting = offset != -1;
  bool seekable = isdisk || f->kind == kFdDevNull || f->kind == kFdDevRandom;
  if (pwriting && !seekable)
    return espipe();

  // determine if we need to lock file descriptor
  bool locked = isdisk && !pwriting && f->cursor;
  bool syncio = isdisk && __nt_syncio(f);
  intptr_t tried = 0;

  for (;;) {
    int got_sig = 0;
    bool got_eagain = false;
    uint32_t other_error = 0;

    // create event handle for overlapped i/o
    intptr_t event;
    if (!(event = CreateEventTls()))
      return __winerr();

    // ensure iops are ordered across threads and processes if seeking
    if (locked)
      __cursor_lock(f->cursor);

    // "If the O_APPEND flag of the file status flags is set, the file
    //  offset shall be set to the end of the file prior to each write
    //  and no intervening file modification operation shall occur
    //  between changing the file offset and the write operation."
    //                             ──Quoth POSIX.1-2024
    if (appending && !pwriting) {
      struct NtFileStandardInformation fsi;
      struct NtIoStatusBlock iosb;
      if (!NtQueryInformationFile(f->handle, &iosb, &fsi, sizeof(fsi),
                                  kNtFileStandardInformation))
        offset = fsi.EndOfFile;
    }

    // when a file is opened in overlapped mode win32 requires that we
    // take over full responsibility for managing our own file pointer
    // which is fine, because the one win32 has was never very good in
    // the sense that it behaves so differently from linux, that using
    // win32 i/o required more compatibilty toil than doing it by hand
    // a synchronous handle's own pointer is shared with whoever else
    // has the handle, and positioned i/o moves it, so pread/pwrite put
    // it back afterwards
    int64_t syncpos = -1;
    if (syncio)
      SetFilePointerEx(handle, 0, &syncpos, kNtFileCurrent);
    if (!pwriting && !appending) {
      if (syncio && syncpos != -1) {
        offset = syncpos;
      } else if (seekable && f->cursor) {
        offset = f->cursor->shared->pointer;
      } else {
        offset = 0;
      }
    }

    // check file size limit: a write across it is cut short, one
    // starting at or past it is refused
    if (isdisk && ReadOrWriteFile == (void *)WriteFile) {
      uint64_t limit = ~__get_pib()->rlimit[RLIMIT_FSIZE].rlim_cur;
      if ((uint64_t)offset >= limit) {
        if (locked)
          __cursor_unlock(f->cursor);
        CloseEventTls(event);
        RaiseSignal(SIGXFSZ);
        return efbig();
      }
      if (offset + size > limit)
        size = limit - offset;
    }

    // initiate asynchronous i/o operation with win32
    struct NtOverlapped overlap = {.hEvent = event, .Pointer = offset};
    bool waited = false;
    bool32 ok = ReadOrWriteFile(handle, data, size, 0, &overlap);
    if (!ok && GetLastError() == kNtErrorIoPending) {
      waited = true;
      if (dontwait || (f->flags & O_NONBLOCK)) {
        // immediately back out of blocking i/o if non-blocking
        CancelIoEx(handle, &overlap);
        got_eagain = true;
      } else {
        // atomic block on i/o completion, signal, or cancel
        // it's not safe to acknowledge cancelation from here
        // it's not safe to call any signal handlers from here
        intptr_t sigev;
        if ((sigev = __interruptible_start(waitmask))) {
          if (_is_canceled()) {
            CancelIoEx(handle, &overlap);
          } else if (_weaken(__sig_get) &&
                     (got_sig = _weaken(__sig_get)(waitmask))) {
            CancelIoEx(handle, &overlap);
          } else {
            intptr_t hands[] = {event, sigev};
            uint32_t wi = __imp_WaitForMultipleObjects(2, hands, 0, -1u);
            if (wi == 1) {  // event was signaled by signal enqueue
              CancelIoEx(handle, &overlap);
              if (_weaken(__sig_get))
                got_sig = _weaken(__sig_get)(waitmask);
            } else if (wi == -1u) {
              other_error = GetLastError();
              CancelIoEx(handle, &overlap);
            }
          }
          __interruptible_end();
        } else {
          other_error = GetLastError();
          CancelIoEx(handle, &overlap);
        }
      }
      ok = true;
    }
    // a synchronous completion already filled in the status block,
    // which is all GetOverlappedResult() would read
    uint32_t exchanged = 0;
    if (ok && !waited) {
      exchanged = overlap.InternalHigh;
    } else if (ok) {
      ok = GetOverlappedResult(handle, &overlap, &exchanged, true);
    }
    uint32_t io_error = GetLastError();
    if (syncio && syncpos != -1 && pwriting)
      SetFilePointerEx(handle, syncpos, 0, kNtFileBegin);
    CloseEventTls(event);

    // check if i/o completed
    // this could forseeably happen even if CancelIoEx was called
    if (ok) {
      // a write that had to wait for room in a pipe is completed by the
      // reader going away, its bytes thrown out with the buffer, which
      // linux reports as a broken pipe
      if (waited && !isdisk && ReadOrWriteFile == (void *)WriteFile &&
          GetFileType(handle) == kNtFileTypePipe) {
        struct NtIoStatusBlock iosb;
        struct NtFilePipeLocalInformation pi;
        if (!NtQueryInformationFile(handle, &iosb, &pi, sizeof(pi),
                                    kNtFilePipeLocalInformation) &&
            pi.NamedPipeState == 4 /* FILE_PIPE_CLOSING_STATE */) {
          if (locked)
            __cursor_unlock(f->cursor);
          if (got_sig)
            _weaken(__sig_relay)(got_sig, SI_KERNEL, waitmask);
          SetLastError(kNtErrorNoData);
          return -2;
        }
      }
      // "The pwrite() function shall be equivalent to write(), except
      //  that it writes into a given position and does not change the
      //  file offset (regardless of whether O_APPEND is set). The first
      //  three arguments to pwrite() are the same as write() with the
      //  addition of a fourth argument offset for the desired position
      //  inside the file. An attempt to perform a pwrite() on a file
      //  that is incapable of seeking shall result in an error."
      //                             ──Quoth POSIX.1-2018
      if (locked && seekable)
        f->cursor->shared->pointer = offset + exchanged;
      if (locked)
        __cursor_unlock(f->cursor);
      if (got_sig)  // swallow dequeued signal
        _weaken(__sig_relay)(got_sig, SI_KERNEL, waitmask);
      return exchanged;
    }

    // it's now safe to unlock cursor
    if (locked)
      __cursor_unlock(f->cursor);

    // a buffer in memory that's only reserved so far (MAP_NORESERVE, or
    // pages madvise gave back) fails the call rather than faulting in
    if (io_error == kNtErrorNoaccess && __nt_commit_range(data, size)) {
      if (got_sig)
        _weaken(__sig_relay)(got_sig, SI_KERNEL, waitmask);
      continue;
    }

    // a buffer that goes bad partway: what's before the bad page moves,
    // the way linux stops at the fault, and only an empty prefix faults
    if (io_error == kNtErrorNoaccess ||
        io_error == kNtErrorInvalidUserBuffer) {
      size_t ok = __nt_accessible_range(
          data, size, ReadOrWriteFile != (void *)WriteFile);
      if (ok && ok < size) {
        size = ok;
        if (got_sig)
          _weaken(__sig_relay)(got_sig, SI_KERNEL, waitmask);
        continue;
      }
    }

    // a byte this process locked through another descriptor of the
    // file is read and written through that descriptor's handle
    if (io_error == kNtErrorLockViolation && isdisk && _weaken(__flocks_owner)) {
      intptr_t owner = _weaken(__flocks_owner)(f, handle, offset, size);
      if (owner && owner != tried) {
        tried = handle = owner;
        if (got_sig)
          _weaken(__sig_relay)(got_sig, SI_KERNEL, waitmask);
        continue;
      }
    }

    // check if i/o failed
    if (io_error != kNtErrorOperationAborted) {
      if (got_sig)  // swallow dequeued signal
        _weaken(__sig_relay)(got_sig, SI_KERNEL, waitmask);
      // read() and write() have different error paths
      SetLastError(io_error);
      return -2;
    }

    // the i/o operation was successfully canceled
    if (got_eagain)
      return eagain();

    // it's now reasonable to report semaphore creation error
    if (other_error) {
      errno = __winerrno(other_error);
      return -1;
    }

    // check for thread cancelation and acknowledge
    if (_check_cancel() == -1)
      return -1;

    // if signal module has been linked, then
    if (_weaken(__sig_get)) {

      // gobble up all unmasked pending signals
      // it's now safe to recurse into signal handlers
      int handler_was_called = 0;
      do {
        if (got_sig)
          handler_was_called |=
              _weaken(__sig_relay)(got_sig, SI_KERNEL, waitmask);
      } while ((got_sig = _weaken(__sig_get)(waitmask)));

      // check if SIGTHR handler was called
      if (_check_cancel() == -1)
        return -1;

      // check if signal handler without SA_RESTART was called
      if (handler_was_called & SIG_HANDLED_NO_RESTART)
        return eintr();
    }

    // otherwise try the i/o operation again
  }
}

#endif /* __x86_64__ */
