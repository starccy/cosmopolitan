#ifndef COSMOPOLITAN_LIBC_CALLS_INTERNAL_H_
#define COSMOPOLITAN_LIBC_CALLS_INTERNAL_H_
#include "libc/atomic.h"
#include "libc/calls/struct/sigset.h"
#include "libc/calls/struct/sigval.h"
#include "libc/calls/struct/timespec.h"
#include "libc/dce.h"
#include "libc/intrin/fds.h"
#include "libc/macros.h"
#include "libc/sysv/pib.h"

#define kSigactionMinRva 8 /* >SIG_{ERR,DFL,IGN,...} */

COSMOPOLITAN_C_START_

extern int __fgpgrp;

#define kIoMotion ((const int8_t[3]){1, 0, 0})

extern const struct Fd kEmptyFd;

struct Fd;
struct iovec;
void __scm_forget_nt(struct Fd *);
void __udg_close_nt(struct Fd *);
struct msghdr;
struct pollfd;
// what a read or write for __xnu_unix_recv() or __xnu_unix_send()
// moves: iovecs, with a host address for recvfrom() and sendto(), or a
// host msghdr for recvmsg() and sendmsg()
ssize_t __xnu_read_prefix(int, const struct iovec *, int, int64_t);

struct shmid_ds;
struct sembuf;
int __semget_xnu(int, int, int);
int __semop_xnu(int, struct sembuf *, size_t);
int __semctl_xnu(int, int, int, unsigned long);
int __semtimedop_xnu(int, struct sembuf *, size_t, const struct timespec *);

struct XnuIo {
  int fd;
  const struct iovec *iov;
  int iovlen;
  void *addr;
  uint32_t *addrsize;
  void *msg;
  size_t consumed;  // what a framed receive took off the socket
};
ssize_t __xnu_unix_recv(int, int, ssize_t (*)(struct XnuIo *, int),
                        struct XnuIo *);
ssize_t __xnu_unix_send(int, int, ssize_t (*)(struct XnuIo *, int),
                        struct XnuIo *);
int __xnu_unix_poll(struct pollfd *, size_t, bool);
bool __xnu_peek_pending(int);
int __xnu_peek_bytes(int);
void __xnu_peek_drop(int);
bool __xnu_peek_rights(const void *, uint32_t);
ssize_t __xnu_peek_take(int, int, struct XnuIo *);
ssize_t __xnu_peek_serve(int, int, struct XnuIo *);
void __xnu_peek_strip(struct msghdr *);
bool __xnu_unix_peer_wrshut(int);
int __xnu_unix_dgram_peer(int);
void __xnu_unix_sndbuf(int, int);
int __xnu_unix_poll_strip(struct pollfd *, size_t);
bool __xnu_unix_poll_sliced(const struct pollfd *, size_t);
int __msgpipe_gone_nt(struct Fd *);
bool __scm_msgpipe_epipe_nt(struct Fd *, int);
bool __scm_msgpipe_inflight_nt(struct Fd *, uint32_t *, uint32_t *);
void __unix_close_unread_nt(struct Fd *);
void __unix_abstract_release_nt(int);
ssize_t __scm_msgpipe_send_nt(int, const struct msghdr *, int);
ssize_t __scm_msgpipe_recv_nt(int, const struct iovec *, size_t, int,
                              struct msghdr *, bool, uint64_t);
int __reservefd(int);
int __reservefd_unlocked(int);
void __releasefd(int);
const char *__devname(const char *, char[32]);
uint32_t sys_getuid_nt(void);
int __ensurefds_unlocked(int);
void __printfds(struct Fd *, size_t);
int __sigcheck(sigset_t, bool);
int __ttystop_nt(int, sigset_t);
struct Fd;
struct iovec;
#define __EFD_TIMERFD 0x10000  // evflags: the eventfd is a timerfd
#define __EFD_INOTIFY 0x20000  // evflags: the eventfd is an inotify
#define __EFD_SIGNALFD 0x40000  // evflags: the eventfd is a signalfd
#define __EFD_FULL 0x80000      // evflags: the counter is at its maximum, see eventfd.c
#define __EFD_MQUEUE 0x100000   // evflags: a posix message queue, see mqueue-xnu.c
#define __EFD_PIDFD 0x200000    // evflags: a pidfd on windows, see pidfd-nt.c
#define __EFD_PIDTHREAD 0x400000  // evflags: that pidfd names a thread
uint64_t __eventfd_take(struct Fd *);
int __eventfd_post(int, uint64_t);
int __eventfd_drain(int);
void __timerfd_close(struct Fd *);
int __eventfd_emu(unsigned, int);
int __eventfd_postdup(int, int);
int __ptmx_postdup_xnu(int, int);
int __eventfd_wait_nt(int64_t, sigset_t);
ssize_t __inotify_read(int, struct Fd *, void *, size_t);
int __inotify_fionread(int, struct Fd *, uint32_t *);
ssize_t __signalfd_read(int, struct Fd *, void *, size_t);
bool __signalfd_ready(struct Fd *);
int sys_signalfd_nt(int, const sigset_t *, int);
void __inotify_ref(struct Fd *);
void __inotify_close(struct Fd *);
void __mq_ref_xnu(struct Fd *);
void __mq_close_xnu(struct Fd *);
ssize_t __mq_read_xnu(int, struct Fd *, void *, size_t);
bool __mq_full(struct Fd *);
bool __eventfd_add(struct Fd *, uint64_t, bool *);
ssize_t __eventfd_read(int, void *, size_t);
ssize_t __eventfd_write(int, const void *, size_t);
int sys_eventfd_nt(unsigned, int);
ssize_t sys_read_eventfd_nt(struct Fd *, void *);
ssize_t sys_write_eventfd_nt(struct Fd *, uint64_t);
void __epoll_rearm_in(int, ssize_t);
void __epoll_rearm_out(int);
void __epoll_forget(int);
void __epoll_forget_kq(int);
int __xnu_ifhwaddr(const char *, unsigned short *, unsigned char *, int *);
void __epoll_kq_fork_prepare(void);
void __epoll_kq_fork_parent(void);
void __epoll_kq_fork_child(void);
void __epoll_nt_fork_prepare(void);
void __epoll_nt_fork_parent(void);
void __epoll_nt_fork_child(void);
void __xnu_unix_seq_closing(int);
void __abstract_closing(int, struct Fd *);
void __procfs_spawned(void);
void __procfs_reaped(uint32_t);
void __epoll_shutdown(int);
void __epoll_twin(int);
void __epoll_ref(struct Fd *);
int __epoll_close(struct Fd *);
int CountConsoleInputBytes(void);
int FlushConsoleInputBytes(void);
int64_t GetConsoleInputHandle(void);
int64_t GetConsoleOutputHandle(void);
void EchoConsoleNt(const char *, size_t, bool);
int IsWindowsExecutable(int64_t, const char16_t *);
int IsWindowsExecutableHandle(int64_t, const char16_t *, bool);
int IsWindowsExecutableName(const char16_t *);
void InterceptTerminalCommands(const char *, size_t);
void AnswerCursorPositionQuery(void);
void sys_console_sync_nt(void);
void sys_read_nt_wipe_keystrokes(void);
int __generate_pid(atomic_ulong **);

forceinline bool __isfdopen(int fd) {
  if (fd < __get_pib()->fds.n) {
    char kind = __get_pib()->fds.p[fd].kind;
    return kind != kFdEmpty && kind != kFdReserved;
  } else {
    return false;
  }
}

forceinline bool __isfdkind(int fd, int kind) {
  return fd < __get_pib()->fds.n && __get_pib()->fds.p[fd].kind == kind;
}

ssize_t __copy_fd_range(int, int64_t *, int, int64_t *, size_t);
int _check_signal(bool);
int _check_cancel(void);
bool _is_canceled(void);
int sys_close_nt(int, int);
int _park_norestart(struct timespec, uint64_t);
int _park_restartable(struct timespec, uint64_t);
int sys_openat_metal(int, const char *, int, unsigned);

#ifdef __x86_64__
bool __iswsl1(void);
#else
#define __iswsl1() false
#endif

struct dirent;
size_t __dirent_pack(void *, size_t, size_t, const struct dirent *);

bool __is_own_exe_link(const char *);
bool __is_own_proc_file(const char *, const char *);
int __open_own_cmdline(const char *, int);

extern bool __memfd_sealed;
void __memfd_created(int, unsigned);
int __memfd_fcntl(int, int, unsigned);
size_t __memfd_limit(int, int64_t, size_t);
int __memfd_truncate(int, int64_t);
int __memfd_mmap(int, int, int);

int __pidfd_open_xnu(int, unsigned);
int __pidfd_open_nt(int, unsigned);
int __pidfd_pid_xnu(int);
int __pidfd_kqueue_xnu(int);
int __pidfd_standin_xnu(int);
void __pidfd_adopt_xnu(int);
int __pidfd_send_signal_xnu(int, int, const void *, unsigned);
int __pidfd_getfd_xnu(int, int, unsigned);
int __clone3_xnu(const void *, size_t);
bool __clone3_forklike(const void *, size_t);
int __sched_setattr_xnu(int, void *, unsigned);
int __sched_getattr_xnu(int, void *, unsigned, unsigned);
int __ioprio_get_xnu(int, int);
int __ioprio_set_xnu(int, int, int);
int __xnu_shorten_path(int, const char *, bool, char *);
const char *__xnu_devshm(const char *, char *, size_t);
int __mknod_socket_xnu(const char *, uint32_t);
bool __pidfd_reaped_xnu(int);
struct Fd *__kqfd_xnu(int);
int __opath_xnu(int);
bool __noaccess_xnu(int);
extern _Thread_local unsigned __sig_norestart_xnu;
void __pdeath_xnu(int);
void __sig_hold_xnu(uint32_t, uint32_t);
struct stat;
extern bool __inotify_watching;
extern _Thread_local bool __inotify_busy;
extern atomic_int __ino_going;
void __inotify_self(const struct stat *, int64_t, int64_t, const char *, uint64_t, uint32_t);
void __inotify_closed(uint64_t);
uint64_t __ino_hash(const char *);
// a mask bit for __ino_fd(): the operation is on the inode (truncate, the
// attributes), which linux reports for an unlinked file under
// IN_EXCL_UNLINK too, where what goes through the path isn't
#define __INO_INODE_LEVEL 0x10000000u
void __ino_open(int, int, const char *, int, bool);
void __ino_fd(int, uint32_t);
void __ino_path(int, const char *, uint32_t, bool);
bool __ino_before(int, const char *, struct stat *);
void __ino_gone(int, const char *, const struct stat *);
void __ino_linked(int, const char *, int, const char *);
struct timespec;
void __ino_utimes(int, const char *, const struct timespec *, bool);
void __ino_dup(int, int);
void __rdonly_dup_xnu(int, int);
bool __rdonly_xnu(int);
void __ioacct(bool, ssize_t);
bool __ino_held(int64_t, int64_t, int);
void __sigchld_restore_xnu(void);
extern bool __nnp_inherited;
void __espipe_xnu(int);
int __signalfd_xnu(int, const sigset_t *, int);
int __openat2(int, const char *, const void *, size_t);
bool __signalfd_read_xnu(int, void *, size_t, ssize_t *);
void __signalfd_kick_xnu(int);
COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_CALLS_INTERNAL_H_ */
