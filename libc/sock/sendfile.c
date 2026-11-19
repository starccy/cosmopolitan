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
#include "libc/atomic.h"
#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/cosmo.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/describeflags.h"
#include "libc/intrin/strace.h"
#include "libc/nt/struct/iostatusblock.h"
#include "libc/nt/runtime.h"
#include "libc/nt/nt/file.h"
#include "libc/nt/enum/filesharemode.h"
#include "libc/nt/enum/filemovemethod.h"
#include "libc/nt/enum/fileinformationclass.h"
#include "libc/nt/enum/fileflagandattributes.h"
#include "libc/nt/enum/accessmask.h"
#include "libc/nt/enum/wsaid.h"
#include "libc/nt/errors.h"
#include "libc/nt/events.h"
#include "libc/nt/files.h"
#include "libc/nt/struct/byhandlefileinformation.h"
#include "libc/nt/struct/guid.h"
#include "libc/nt/struct/overlapped.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/nt/winsock.h"
#include "libc/sock/internal.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/msg.h"
#include "libc/sysv/consts/so.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/consts/sol.h"
#include "libc/sock/sendfile.internal.h"
#include "libc/sock/syscall_fd.internal.h"
#include "libc/sock/wsaid.internal.h"
#include "libc/stdio/sysparam.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/calls/struct/stat.h"
#include "libc/sysv/consts/s.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/f.h"

static struct {
  atomic_uint once;
  errno_t err;
  bool32 (*__msabi lpTransmitFile)(
      int64_t hSocket, int64_t hFile, uint32_t opt_nNumberOfBytesToWrite,
      uint32_t opt_nNumberOfBytesPerSend,
      struct NtOverlapped *opt_inout_lpOverlapped,
      const struct NtTransmitFileBuffers *opt_lpTransmitBuffers,
      uint32_t dwReserved);
} g_transmitfile;

static void transmitfile_init(void) {
  static struct NtGuid TransmitfileGuid = WSAID_TRANSMITFILE;
  g_transmitfile.lpTransmitFile = __get_wsaid(&TransmitfileGuid);
}

textwindows dontinline static ssize_t sys_sendfile_nt(
    int outfd, int infd, int64_t *opt_in_out_inoffset, uint32_t uptobytes) {
  ssize_t rc;
  uint32_t flags = 0;
  bool locked = false;
  int64_t ih, oh, eof, offset;
  struct NtByHandleFileInformation wst;
  if (!__isfdkind(infd, kFdFile) || !__get_pib()->fds.p[infd].cursor)
    return ebadf();
  if (!__isfdkind(outfd, kFdSocket))
    return ebadf();
  ih = __get_pib()->fds.p[infd].handle;
  oh = __get_pib()->fds.p[outfd].handle;
  if (opt_in_out_inoffset) {
    offset = *opt_in_out_inoffset;
  } else {
    locked = true;
    __cursor_lock(__get_pib()->fds.p[infd].cursor);
    offset = __get_pib()->fds.p[infd].cursor->shared->pointer;
  }
  if (GetFileInformationByHandle(ih, &wst)) {
    // TransmitFile() returns EINVAL if `uptobytes` goes past EOF.
    eof = (uint64_t)wst.nFileSizeHigh << 32 | wst.nFileSizeLow;
    if (offset + uptobytes > eof) {
      uptobytes = eof - offset;
    }
  } else {
    if (locked)
      __cursor_unlock(__get_pib()->fds.p[infd].cursor);
    return ebadf();
  }
  // TransmitFile() reads a synchronous handle from win32's own file
  // position, whatever the overlapped offset says, and files on local
  // drives are opened that way. such a file is read through an
  // overlapped handle of its own; one that can't be opened again, an
  // unlinked file, has its position set instead
  int64_t twin = -1;
  uint32_t fmode = 0;
  struct NtIoStatusBlock io;
  if (!NtQueryInformationFile(ih, &io, &fmode, sizeof(fmode),
                              kNtFileModeInformation) &&
      (fmode & 0x30)) {
    twin = ReOpenFile(ih, kNtFileGenericRead,
                      kNtFileShareRead | kNtFileShareWrite |
                          kNtFileShareDelete,
                      kNtFileFlagOverlapped);
    if (twin != -1)
      ih = twin;
    else
      SetFilePointerEx(ih, offset, 0, kNtFileBegin);
  }
  struct NtOverlapped ov = {.hEvent = WSACreateEvent(), .Pointer = offset};
  cosmo_once(&g_transmitfile.once, transmitfile_init);
  if (ov.hEvent &&
      (g_transmitfile.lpTransmitFile(oh, ih, uptobytes, 0, &ov, 0, 0) ||
       WSAGetLastError() == kNtErrorIoPending ||
       WSAGetLastError() == WSAEINPROGRESS)) {
    if (WSAGetOverlappedResult(oh, &ov, &uptobytes, true, &flags)) {
      rc = uptobytes;
      if (opt_in_out_inoffset) {
        *opt_in_out_inoffset = offset + rc;
      } else {
        __get_pib()->fds.p[infd].cursor->shared->pointer = offset + rc;
      }
    } else {
      rc = __winsockerr();
    }
  } else {
    rc = __winsockerr();
  }
  if (locked)
    __cursor_unlock(__get_pib()->fds.p[infd].cursor);
  WSACloseEvent(ov.hEvent);
  if (twin != -1)
    CloseHandle(twin);
  return rc;
}

static ssize_t sys_sendfile_bsd(int outfd, int infd,
                                int64_t *opt_in_out_inoffset,
                                size_t uptobytes) {
  ssize_t rc;
  int64_t offset, sbytes;
  if (opt_in_out_inoffset) {
    offset = *opt_in_out_inoffset;
  } else if ((offset = lseek(infd, 0, SEEK_CUR)) == -1) {
    return -1;
  }
  if (IsFreebsd()) {
    rc = sys_sendfile_freebsd(infd, outfd, offset, uptobytes, 0, &sbytes, 0);
    if (rc == -1 && errno == ENOBUFS)
      errno = ENOMEM;
  } else {
    sbytes = uptobytes;
    rc = sys_sendfile_xnu(infd, outfd, offset, &sbytes, 0, 0);
  }
  if (rc == -1 && errno == ENOTSOCK)
    return __copy_fd_range(infd, opt_in_out_inoffset, outfd, 0, uptobytes);
  if (rc != -1) {
    if (opt_in_out_inoffset) {
      *opt_in_out_inoffset += sbytes;
    } else {
      unassert(sys_lseek(infd, offset + sbytes, SEEK_SET, 0) ==
               offset + sbytes);
    }
    return sbytes;
  } else {
    return -1;
  }
}

static bool DatagramSocket(int fd) {
  int type = 0;
  uint32_t n = sizeof(type);
  int e = errno;
  bool r = !getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &n) &&
           type != SOCK_STREAM;
  errno = e;
  return r;
}

// linux's refusals, in its order: an output that can't be written,
// then one opened for appending, then an input that isn't a file
static int SendErr(int outfd, int infd) {
  struct stat st;
  int e = errno;
  int fl = fcntl(outfd, F_GETFL);
  int err = 0;
  if (fl != -1 && (fl & O_ACCMODE) == O_RDONLY)
    err = EBADF;
  else if (fl != -1 && (fl & O_APPEND))
    err = EINVAL;
  else if (!fstat(infd, &st) && S_ISDIR(st.st_mode))
    err = EINVAL;
  errno = e;
  return err;
}

/**
 * Transfers data from file to network.
 *
 * Linux sends to any descriptor. The other kernels only know how to
 * feed a socket (TransmitFile on Windows, sendfile on FreeBSD and
 * MacOS), so a file, pipe or other non-socket `outfd` there, and every
 * transfer on NetBSD and OpenBSD, goes through a read()/write() loop
 * with the same offset semantics.
 *
 * @param outfd is usually a socket, but may be any writable descriptor
 * @param infd needs to be a file
 * @param opt_in_out_inoffset may be specified for pread()-like behavior
 *     in which case the file position won't be changed; otherwise, this
 *     shall read from the file pointer which is advanced accordingly
 * @param uptobytes is the maximum number of bytes to send; some platforms
 *     block until everything's sent, whereas others won't; the behavior of
 *     zero is undefined; this value may overlap the end of file in which
 *     case what remains is sent; this is silently reduced to `0x7ffff000`
 * @return number of bytes transmitted which may be fewer than requested in
 *     which case caller must be prepared to call sendfile() again
 * @raise ESPIPE on Linux RHEL7+ if offset is used but `infd` isn't seekable,
 *     otherwise this could be EINVAL
 * @raise EPIPE on most systems if socket has been shutdown for reading or
 *     the remote end closed the connection, otherwise this could be EINVAL
 * @raise EBADF if `outfd` isn't a valid writeable stream sock descriptor
 * @raise EAGAIN if `O_NONBLOCK` is in play and it would have blocked
 * @raise EBADF if `infd` isn't a valid readable file descriptor
 * @raise EFAULT if `opt_in_out_inoffset` is a bad pointer
 * @raise EINVAL if `*opt_in_out_inoffset` is negative
 * @raise EOVERFLOW is documented as possible on Linux
 * @raise EIO if `infd` had a low-level i/o error
 * @raise ENOMEM if we require more vespene gas
 * @raise ENOTCONN if `outfd` isn't connected
 * @see copy_file_range() for file ↔ file
 * @see splice() for fd ↔ pipe
 */
ssize_t sendfile(int outfd, int infd, int64_t *opt_in_out_inoffset,
                 size_t uptobytes) {
  ssize_t rc;

  // We must reduce this due to the uint32_t type conversion on Windows
  // which has a maximum of 0x7ffffffe. It also makes sendfile(..., -1)
  // less error prone, since Linux may EINVAL if greater than INT64_MAX
  if ((ssize_t)uptobytes < 0)
    return einval();
  uptobytes = MIN(uptobytes, 0x7ffff000);

  if (IsLinux()) {
    rc = sys_sendfile(outfd, infd, opt_in_out_inoffset, uptobytes);
  } else if (IsXnu() && opt_in_out_inoffset && *opt_in_out_inoffset < 0) {
    rc = einval();
  } else if (IsXnu() && (rc = SendErr(outfd, infd))) {
    errno = rc;
    rc = -1;
  } else if (IsXnu() && DatagramSocket(outfd)) {
    // xnu's sendfile takes stream sockets alone; linux sends datagrams
    rc = __copy_fd_range(infd, opt_in_out_inoffset, outfd, 0, uptobytes);
  } else if (IsFreebsd() || IsXnu()) {
    rc = sys_sendfile_bsd(outfd, infd, opt_in_out_inoffset, uptobytes);
    // a stream whose peer is gone is ENOTCONN to xnu's sendfile, where
    // linux says what a write would: EPIPE, or ECONNRESET. a peek tells
    // one apart from a socket never connected, which is ENOTCONN to
    // both: the gone peer reads as end of file or a reset
    if (rc == -1 && errno == ENOTCONN && IsXnu()) {
      int type = 0;
      uint32_t n = sizeof(type);
      if (!getsockopt(outfd, SOL_SOCKET, SO_TYPE, &type, &n) &&
          type == SOCK_STREAM) {
        char c;
        errno = 0;
        ssize_t r = recv(outfd, &c, 1, MSG_PEEK | MSG_DONTWAIT);
        if (r == 0 || (r == -1 && errno == ECONNRESET))
          errno = r ? ECONNRESET : EPIPE;
        else
          errno = ENOTCONN;
      }
    }
  } else if (IsWindows() && __isfdkind(outfd, kFdSocket)) {
    BLOCK_SIGNALS;
    rc = sys_sendfile_nt(outfd, infd, opt_in_out_inoffset, uptobytes);
    ALLOW_SIGNALS;
  } else {
    rc = __copy_fd_range(infd, opt_in_out_inoffset, outfd, 0, uptobytes);
  }

  STRACE("sendfile(%d, %d, %p, %'zu) → %ld% m", outfd, infd,
         DescribeInOutInt64(rc, opt_in_out_inoffset), uptobytes, rc);
  return rc;
}

__weak_reference(sendfile, sendfile64);
