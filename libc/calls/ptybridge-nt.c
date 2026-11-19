#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/pty.internal.h"
#include "libc/calls/struct/winsize.h"
#include "libc/calls/syscall-nt.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/weaken.h"
#include "libc/nt/console.h"
#include "libc/nt/createfile.h"
#include "libc/nt/enum/accessmask.h"
#include "libc/nt/enum/creationdisposition.h"
#include "libc/nt/enum/fileflagandattributes.h"
#include "libc/nt/enum/filesharemode.h"
#include "libc/nt/enum/processcreationflags.h"
#include "libc/nt/enum/wait.h"
#include "libc/nt/files.h"
#include "libc/nt/ipc.h"
#include "libc/nt/runtime.h"
#include "libc/nt/struct/coord.h"
#include "libc/nt/synchronization.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#if SupportsWindows()

/**
 * @fileoverview a pty for a program that isn't one of ours.
 *
 * A native program can't read the shared page a pty lives in, so one
 * gets a pseudoconsole instead, and the process that called execve()
 * stays behind to carry bytes between the two. It holds the slave
 * descriptor meanwhile, so the master sees the terminal hang up when
 * the child is finally gone, and it passes the child's exit status on
 * the way a lingering execve() always does.
 *
 * Conhost is the line discipline for such a child: it echoes and edits
 * on its own, and repaints the screen rather than passing the child's
 * bytes through. The page is put in raw mode while this is going on so
 * nothing is done twice.
 */

static struct {
  int64_t hpc;
  int64_t in_w;    // what we type at the console
  int64_t out_r;   // what it paints
  struct Fd *slave;
  struct winsize ws;
} g_bridge;

// a program that doesn't start like an ape, which takes the loader's
// view: a script's interpreter is native too
textwindows static bool PtyExecNative(const char *program) {
  char16_t path16[PATH_MAX];
  if (__mkntpath(program, path16) == -1)
    return false;
  int64_t h = CreateFile(path16, kNtGenericRead,
                         kNtFileShareRead | kNtFileShareWrite |
                             kNtFileShareDelete,
                         0, kNtOpenExisting, kNtFileAttributeNormal, 0);
  if (h == -1)
    return false;
  char buf[8] = {0};
  uint32_t got = 0;
  bool32 ok = ReadFile(h, buf, 8, &got, 0);
  CloseHandle(h);
  if (!ok || got < 8)
    return false;
  return memcmp(buf, "MZqFpD='", 8) && memcmp(buf, "jartsr='", 8);
}

textwindows static int64_t PtyBridgeStart(struct Fd *slave) {
  int inp[2], outp[2];
  struct PtyShared *s;
  struct PtyNt *l;
  if (!(s = __pty_shared_nt(slave)) || !(l = __pty_local_nt(slave->pty)))
    return -1;
  if (sys_pipe_nt(inp, 0) == -1)
    return -1;
  if (sys_pipe_nt(outp, 0) == -1) {
    close(inp[0]);
    close(inp[1]);
    return -1;
  }
  struct Fd *p = __get_pib()->fds.p;
  __pty_lock(s);
  struct NtCoord size = {s->ws.ws_col ? s->ws.ws_col : 80,
                         s->ws.ws_row ? s->ws.ws_row : 24};
  g_bridge.ws = s->ws;
  int rc = CreatePseudoConsole(size, p[inp[0]].handle, p[outp[1]].handle, 0,
                               &g_bridge.hpc);
  if (!rc) {
    s->bridged = true;
    __pty_update(s, l);
  }
  __pty_unlock(s);
  if (rc) {
    close(inp[0]);
    close(inp[1]);
    close(outp[0]);
    close(outp[1]);
    return -1;
  }
  // conhost holds its own references to the two ends it was given
  g_bridge.in_w = p[inp[1]].handle;
  g_bridge.out_r = p[outp[0]].handle;
  __releasefd(inp[1]);
  __releasefd(outp[0]);
  close(inp[0]);
  close(outp[1]);
  g_bridge.slave = slave;
  return g_bridge.hpc;
}

/**
 * Gets a child about to be spawned onto its pty.
 *
 * Called by execve() on Windows with the fd table locked. A child of
 * ours reaches the pty through the page it inherits, so there is
 * nothing to do; a native one gets a pseudoconsole, and `attached`
 * then asks execve() to stay behind as the bridge rather than hand the
 * new process to its parent.
 *
 * @return the HPCON to spawn the child with, 0 when it doesn't need
 *     one, or -1 w/ errno
 */
textwindows int64_t __pty_exec_prepare(const char *program, uint32_t *clear,
                                       bool *attached, int64_t *live) {
  struct Fd *p = __get_pib()->fds.p;
  struct Fd *slave = 0;
  for (int fd = 0; fd < 3; ++fd)
    if (__isfdopen(fd) && __pty_isslave(p + fd) && !(p[fd].flags & O_CLOEXEC))
      slave = p + fd;
  if (!slave || !PtyExecNative(program))
    return 0;
  int64_t hpc = PtyBridgeStart(slave);
  if (hpc == -1)
    return eio();
  *clear = kNtDetachedProcess | kNtCreateNoWindow | kNtCreateNewConsole;
  *attached = true;
  __pty_bridging = true;
  return hpc;
}

// what the console painted, as the slave's output; waits for room
textwindows static void BridgeOut(struct PtyShared *s, struct PtyNt *l,
                                  const char *buf, size_t n) {
  size_t done = 0;
  while (done < n) {
    __pty_lock(s);
    done += __pty_bridge_out_nt(s, buf + done, n - done);
    __pty_update(s, l);
    __pty_unlock(s);
    if (done < n)
      SleepEx(1, false);
  }
}

/**
 * Carries bytes between the pty and the console until the child exits.
 */
textwindows void __pty_bridge_wait(int64_t hChild) {
  char buf[2048];
  struct PtyShared *s;
  struct PtyNt *l;
  if (!g_bridge.hpc || !(s = __pty_shared_nt(g_bridge.slave)) ||
      !(l = __pty_local_nt(g_bridge.slave->pty))) {
    WaitForSingleObject(hChild, -1u);
    return;
  }
  bool done = false;
  for (;;) {
    bool busy = false;
    uint32_t avail, got, wrote;
    // the console's output, which the master reads
    while (PeekNamedPipe(g_bridge.out_r, 0, 0, 0, &avail, 0) && avail) {
      uint32_t want = avail < sizeof(buf) ? avail : sizeof(buf);
      if (!ReadFile(g_bridge.out_r, buf, want, &got, 0) || !got)
        break;
      BridgeOut(s, l, buf, got);
      busy = true;
    }
    if (done)
      break;
    // what the master typed, which the console takes as keystrokes
    __pty_lock(s);
    size_t n = __pty_bridge_in_nt(s, buf, sizeof(buf));
    if (n)
      __pty_update(s, l);
    bool resize = memcmp(&g_bridge.ws, &s->ws, sizeof(s->ws)) != 0;
    if (resize)
      g_bridge.ws = s->ws;
    __pty_unlock(s);
    if (n) {
      WriteFile(g_bridge.in_w, buf, n, &wrote, 0);
      busy = true;
    }
    if (resize && g_bridge.ws.ws_col && g_bridge.ws.ws_row) {
      struct NtCoord size = {g_bridge.ws.ws_col, g_bridge.ws.ws_row};
      ResizePseudoConsole(g_bridge.hpc, size);
    }
    if (!WaitForSingleObject(hChild, busy ? 0 : 5))
      done = true;  // one more pass for what it left behind
  }
  ClosePseudoConsole(g_bridge.hpc);
  CloseHandle(g_bridge.in_w);
  CloseHandle(g_bridge.out_r);
}

#endif /* SupportsWindows() */
