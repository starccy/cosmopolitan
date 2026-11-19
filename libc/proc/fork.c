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
#include "libc/calls/fifo.internal.h"
#include "libc/calls/internal.h"
#include "libc/calls/sig.internal.h"
#include "libc/calls/state.internal.h"
#include "libc/calls/struct/metasigaltstack.h"
#include "libc/calls/struct/sigset.internal.h"
#include "libc/calls/struct/timespec.h"
#include "libc/calls/syscall-nt.internal.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/calls/syscall_support-sysv.internal.h"
#include "libc/dce.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/cxaatexit.h"
#include "libc/intrin/dll.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/futexnt.internal.h"
#include "libc/intrin/peer.internal.h"
#include "libc/intrin/hostlibc.h"
#include "libc/intrin/maps.h"
#include "libc/intrin/rlimit.h"
#include "libc/intrin/stack.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/weaken.h"
#include "libc/macros.h"
#include "libc/nt/files.h"
#include "libc/nt/process.h"
#include "libc/nt/runtime.h"
#include "libc/nt/thread.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/proc/proc.h"
#include "libc/runtime/internal.h"
#include "libc/runtime/runtime.h"
#include "libc/runtime/syslib.internal.h"
#include "libc/stdio/internal.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/ss.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/thread/itimer.h"
#include "libc/thread/posixthread.internal.h"
#include "libc/thread/thread.h"
#include "libc/thread/tls.h"
#include "third_party/dlmalloc/dlmalloc.h"
#include "third_party/tz/lock.h"

__msabi extern typeof(GetCurrentProcessId) *const __imp_GetCurrentProcessId;

extern atomic_int __sig_worker_state;
extern pthread_mutex_t __cxa_lock_obj;
extern pthread_mutex_t __pthread_lock_obj;

void __rand64_lock(void);
void __rand64_unlock(void);
void __rand64_wipe(void);

void __arc4random_fork_prepare(void);
void __arc4random_fork_parent(void);
void __mlock_wipe(void);
void __shm_forked_xnu(void);
void __xnu_tcp_forked(void);
void __arc4random_fork_child(void);

void __dlopen_lock(void);
void __dlopen_unlock(void);
void __dlopen_wipe(void);

// first and last and always
// it is the lord of all locks
// subordinate to no other lock
static pthread_mutex_t supreme_lock = PTHREAD_MUTEX_INITIALIZER;

static void fork_prepare_stdio(void) {
  struct Dll *e;
  // we acquire the following locks, in order
  //
  //   1. FILE objects created by the user
  //   2. stdin, stdout, and stderr
  //   3. __stdio.lock
  //
StartOver:
  __stdio_lock();
  for (e = dll_last(__stdio.files); e; e = dll_prev(__stdio.files, e)) {
    FILE *f = FILE_CONTAINER(e);
    if (f->forking)
      continue;
    f->forking = 1;
    __stdio_ref(f);
    __stdio_unlock();
    pthread_mutex_lock(&f->lock);
    __stdio_unref(f);
    goto StartOver;
  }
}

static void fork_parent_stdio(void) {
  struct Dll *e;
  for (e = dll_first(__stdio.files); e; e = dll_next(__stdio.files, e)) {
    FILE_CONTAINER(e)->forking = 0;
    pthread_mutex_unlock(&FILE_CONTAINER(e)->lock);
  }
  __stdio_unlock();
}

static void fork_child_stdio(void) {
  struct Dll *e;
  for (e = dll_first(__stdio.files); e; e = dll_next(__stdio.files, e)) {
    pthread_mutex_wipe_np(&FILE_CONTAINER(e)->lock);
    FILE_CONTAINER(e)->forking = 0;
  }
  pthread_mutex_wipe_np(&__stdio.lock);
}

void nsync_waiter_fork_lock_(void);
void nsync_waiter_fork_unlock_(void);

static void fork_prepare(void) {
  pthread_mutex_lock(&supreme_lock);
  if (IsWindows()) {
    // no handle is closed from here until the child has its table
    pthread_mutex_lock(&__fds_gate_obj);
    atomic_store_explicit(&__fds_forking, gettid(), memory_order_release);
    while (atomic_load_explicit(&__fds_closing, memory_order_acquire))
      pthread_yield_np();
  }
  if (_weaken(_pthread_onfork_prepare))
    _weaken(_pthread_onfork_prepare)();
  if (_weaken(__tls_adopt_onfork_prepare))
    _weaken(__tls_adopt_onfork_prepare)();
  fork_prepare_stdio();
  if (_weaken(__localtime_lock))
    _weaken(__localtime_lock)();
  if (_weaken(__dlopen_lock))
    _weaken(__dlopen_lock)();
  if (IsWindows()) {
    __sig_generate_lock();
    __sig_worker_lock();
    __proc_lock();
  }
  if (_weaken(cosmo_stack_lock))
    _weaken(cosmo_stack_lock)();
  __cxa_lock();
  _pthread_lock();
  if (_weaken(__epoll_kq_fork_prepare))
    _weaken(__epoll_kq_fork_prepare)();
  if (_weaken(dlmalloc_pre_fork))
    _weaken(dlmalloc_pre_fork)();
  __fds_lock();
  if (_weaken(__epoll_nt_fork_prepare))
    _weaken(__epoll_nt_fork_prepare)();
  if (_weaken(__arc4random_fork_prepare))
    _weaken(__arc4random_fork_prepare)();
  if (_weaken(__rand64_lock))
    _weaken(__rand64_lock)();
  __maps_lock();
  if (_weaken(nsync_waiter_fork_lock_))
    _weaken(nsync_waiter_fork_lock_)();
  LOCKTRACE("READY TO LOCK AND ROLL");
}

static void fork_parent(void) {
  if (_weaken(nsync_waiter_fork_unlock_))
    _weaken(nsync_waiter_fork_unlock_)();
  if (!IsLinux() && _weaken(__procfs_spawned))
    _weaken(__procfs_spawned)();
  __maps_unlock();
  if (_weaken(__rand64_unlock))
    _weaken(__rand64_unlock)();
  if (_weaken(__arc4random_fork_parent))
    _weaken(__arc4random_fork_parent)();
  if (_weaken(__epoll_nt_fork_parent))
    _weaken(__epoll_nt_fork_parent)();
  __fds_unlock();
  if (IsWindows()) {
    // clear cursor cache which belongs to parent
    struct Cursor *c = __get_pib()->fds.freed_cursors;
    __get_pib()->fds.freed_cursors = 0;
    while (c) {
      struct Cursor *c2 = c->next_free_cursor;
      __cursor_destroy(c);
      c = c2;
    }
  }
  if (_weaken(dlmalloc_post_fork_parent))
    _weaken(dlmalloc_post_fork_parent)();
  if (_weaken(__epoll_kq_fork_parent))
    _weaken(__epoll_kq_fork_parent)();
  if (IsXnu() && _weaken(__xnu_tcp_forked))
    _weaken(__xnu_tcp_forked)();
  _pthread_unlock();
  __cxa_unlock();
  if (_weaken(cosmo_stack_unlock))
    _weaken(cosmo_stack_unlock)();
  if (IsWindows()) {
    __proc_unlock();
    __sig_worker_unlock();
    __sig_generate_unlock();
  }
  if (_weaken(__dlopen_unlock))
    _weaken(__dlopen_unlock)();
  if (_weaken(__localtime_unlock))
    _weaken(__localtime_unlock)();
  fork_parent_stdio();
  if (_weaken(_pthread_onfork_parent))
    _weaken(_pthread_onfork_parent)();
  if (_weaken(__tls_adopt_onfork_parent))
    _weaken(__tls_adopt_onfork_parent)();
  if (IsWindows()) {
    atomic_store_explicit(&__fds_forking, 0, memory_order_release);
    pthread_mutex_unlock(&__fds_gate_obj);
  }
  pthread_mutex_unlock(&supreme_lock);
}

static void fork_child(int ppid_win32, int ppid_cosmo) {
  if (IsWindows())
    __futex_wipe_nt();
  __maps_wipe();
  if (_weaken(__rand64_wipe))
    _weaken(__rand64_wipe)();
  if (_weaken(__arc4random_fork_child))
    _weaken(__arc4random_fork_child)();
  pthread_mutex_wipe_np(&__fds_lock_obj);
  pthread_mutex_wipe_np(&__fds_gate_obj);
  atomic_store_explicit(&__fds_forking, 0, memory_order_release);
  atomic_store_explicit(&__fds_closing, 0, memory_order_release);
  if (_weaken(__epoll_nt_fork_child))
    _weaken(__epoll_nt_fork_child)();
  dlmalloc_post_fork_child();
  if (_weaken(__epoll_kq_fork_child))
    _weaken(__epoll_kq_fork_child)();
  if (IsXnu() && _weaken(__xnu_tcp_forked))
    _weaken(__xnu_tcp_forked)();
  fork_child_stdio();
  pthread_mutex_wipe_np(&__pthread_lock_obj);
  pthread_mutex_wipe_np(&__cxa_lock_obj);
  if (_weaken(cosmo_stack_wipe))
    _weaken(cosmo_stack_wipe)();
  if (_weaken(__dlopen_wipe))
    _weaken(__dlopen_wipe)();
  if (_weaken(__localtime_wipe))
    _weaken(__localtime_wipe)();
  if (IsWindows()) {
    // we don't bother locking the proc/itimer/sig locks above since
    // their state is reset in the forked child. nothing to protect.
    sys_read_nt_wipe_keystrokes();
    __proc_wipe_and_reset();
    __sig_generate_wipe();
    __sig_worker_wipe();
    __itimer_wipe_and_reset();
    __rlimit_fork();
    if (_weaken(__sig_init))
      _weaken(__sig_init)();
    // what _exit() encodes the status for hinges on these
    __get_pib()->ppid_win32 = ppid_win32;
    __get_pib()->ppid_cosmo = ppid_cosmo;
  }
  if (_weaken(_pthread_onfork_child))
    _weaken(_pthread_onfork_child)();
  if (_weaken(__tls_adopt_onfork_child))
    _weaken(__tls_adopt_onfork_child)();
  if (IsWindows() && _weaken(__fifo_fork_child_nt))
    _weaken(__fifo_fork_child_nt)();
  // a child starts with no signals pending
  if (IsXnuSilicon())
    __sig_rt_flush(0);
  pthread_mutex_wipe_np(&supreme_lock);
}

// everything the child does after the fork itself, with every lock
// fork_prepare() took still held
static void fork_child_fixup(int ppid_win32, int ppid_cosmo) {
  struct Dll *e;
  struct CosmoPib *pib = __get_pib();
  int tid;
  // get new process id
  if (!IsWindows())
    pib->pid = sys_getpid().ax;
  // the thread keeping RLIMIT_CPU died with the fork; a child under a
  // limit starts its own, under its own pid
  if (IsXnu()) {
    __rlimit_cpu_launch_xnu();
    __kids_wipe_xnu();
  }
  // a fork child starts with nothing locked, see calls/mlock.c
  if ((IsXnu() || IsWindows()) && _weaken(__mlock_wipe))
    _weaken(__mlock_wipe)();
  // the sysv segments a fork child inherited count it as attached
  if ((IsXnu() || IsWindows()) && _weaken(__shm_forked_xnu))
    _weaken(__shm_forked_xnu)();

  // get new thread id
  struct CosmoTib *tib = __get_tls();
  struct PosixThread *me = (struct PosixThread *)tib->tib_pthread;
  tid = IsLinux() || IsXnuSilicon() || IsWindows() ? pib->pid : sys_gettid();
  atomic_init(&tib->tib_ctid, tid);
  atomic_init(&tib->tib_ptid, tid);

  /*
   * it's now safe to call normal functions again
   */

  // this wipe must happen fast
  void nsync_waiter_wipe_(void);
  if (_weaken(nsync_waiter_wipe_))
    _weaken(nsync_waiter_wipe_)();

  // turn other threads into zombies
  // we can't free() them since we're monopolizing all locks
  // we assume the operating system already reclaimed system handles
  dll_remove(&_pthread_list, &me->list);
  struct Dll *old_threads = _pthread_list;
  _pthread_list = 0;
  dll_make_first(&_pthread_list, &me->list);
  atomic_init(&_pthread_count, 1);

  // cached win32 events aren't inheritable
  if (IsWindows())
    for (int i = 0; i < ARRAYLEN(tib->tib_events); ++i)
      tib->tib_events[i] = 0;

  // get new system thread handle
  intptr_t syshand = 0;
  if (IsXnuSilicon()) {
    syshand = __syslib->__pthread_self();
  } else if (IsWindows()) {
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(),
                    GetCurrentProcess(), &syshand, 0, false,
                    kNtDuplicateSameAccess);
  }
  atomic_init(&tib->tib_syshand, syshand);

  // we can't be canceled if the canceler no longer exists
  atomic_init(&me->pt_canceled, false);

  // forget locks
  bzero(tib->tib_locks, sizeof(tib->tib_locks));

  // xnu fork() doesn't preserve sigaltstack()
  if (IsXnu() && me->tib->tib_sigstack_addr) {
    struct sigaltstack_bsd ss;
    ss.ss_sp = me->tib->tib_sigstack_addr;
    ss.ss_size = me->tib->tib_sigstack_size;
    ss.ss_flags = me->tib->tib_sigstack_flags;
    if (IsXnuSilicon()) {
      __syslib->__sigaltstack(&ss, 0);
    } else {
      sys_sigaltstack(&ss, 0);
    }
  }

  // turn this optimization back on, unless a host library could start
  // a thread of its own, which cosmo only hears about once it runs
  __isthreaded = __hostlibc.loaded ? 2 : 0;

  // run user fork callbacks
  fork_child(ppid_win32, ppid_cosmo);

  // the ranges madvise(MADV_DONTFORK) named, now that the map lock is
  // the child's
  if ((IsXnu() || IsWindows()) && _weaken(__dontfork_forked_xnu))
    _weaken(__dontfork_forked_xnu)();

  // free threads
  if (_weaken(_pthread_free)) {
    while ((e = dll_first(old_threads))) {
      struct PosixThread *pt = POSIXTHREAD_CONTAINER(e);
      atomic_init(&pt->tib->tib_syshand, 0);
      dll_remove(&old_threads, e);
      _weaken(_pthread_free)(pt);
    }
  }

  // reactivate ftrace
  /* if (ftrace_stackdigs) */
  /*   if (_weaken(ftrace_install)) */
  /*     _weaken(ftrace_install)(); */

}

// once cosmo_dlopen() has loaded the host glibc, fork() goes through
// glibc's, and these run as the first fork handlers registered there,
// so the host's own handlers run while our locks are still free

static int fork_host_ppid;

void __fork_prepare_host(void) {
  fork_host_ppid = __get_pib()->pid;
  fork_prepare();
}

void __fork_parent_host(void) {
  fork_parent();
}

void __fork_child_host(void) {
  fork_child_fixup(0, fork_host_ppid);
}

/**
 * Creates new process.
 *
 * @return 0 to child, child pid to parent, or -1 w/ errno
 * @raise EAGAIN if `RLIMIT_NPROC` was exceeded or system lacked resources
 * @raise ENOMEM if we require more vespene gas
 * @asyncsignalsafe
 */
int fork(void) {
  struct CosmoPib *pib = __get_pib();
  int ax, ppid_win32, ppid_cosmo;
  ppid_win32 = IsWindows() ? GetCurrentProcessId() : 0;
  ppid_cosmo = pib->pid;
  BLOCK_SIGNALS;
  if (!IsWindows() && __hostlibc.dual && _weaken(__host_fork)) {
    ax = _weaken(__host_fork)();
  } else {
    fork_prepare();
    if (!IsWindows()) {
      ax = sys_fork();
    } else {
      __peer_fork_nt(1);
      ax = sys_fork_nt();
      if (ax == -1)
        __peer_fork_nt(-1);
    }
    if (!ax) {
      fork_child_fixup(ppid_win32, ppid_cosmo);
    } else {
      fork_parent();
    }
  }
  if (!ax) {
    STRACE("fork() → 0 (child of %d)", ppid_cosmo);
  } else {
    if (ax > 0 && IsXnu())
      __kids_born_xnu(ax);
    STRACE("fork() → %d% m", ax);
  }
  ALLOW_SIGNALS;
  return ax;
}
