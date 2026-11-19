#ifndef COSMOPOLITAN_LIBC_CALLS_PTY_INTERNAL_H_
#define COSMOPOLITAN_LIBC_CALLS_PTY_INTERNAL_H_
#include "libc/atomic.h"
#include "libc/calls/struct/sigset.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/struct/termios.h"
#include "libc/calls/struct/winsize.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/peer.internal.h"
COSMOPOLITAN_C_START_

// A pseudo terminal on Windows: a page every process with a descriptor
// on it shares, holding the line discipline's state and its queues. End
// 0 of the page is the master, end 1 the slave.

#define PTY_FLIP  65536  // what a writer can leave for the other side
#define PTY_QUEUE 4096   // what the line discipline keeps for a reader

// the readiness events, Local\cosmo-pty-<id>-<k>
#define PTY_EV_SRD 0  // the slave can read
#define PTY_EV_SWR 1  // the slave can write
#define PTY_EV_MRD 2  // the master can read
#define PTY_EV_MWR 3  // the master can write

#define PTY_EOL     1  // the byte ends a line and is read with it
#define PTY_EOL_EOF 2  // the byte ends a line and is not

// bytes a writer put in, which the other side's line discipline takes
// out as its queue has room
struct PtyFlip {
  uint32_t head;
  uint32_t tail;
  uint8_t buf[PTY_FLIP];
};

// one side's input: what the line discipline has accepted, read in
// lines when it is the slave's and canonical
struct PtyQueue {
  struct PtyFlip flip;
  uint32_t head;
  uint32_t tail;
  uint32_t canon_head;  // up to here the input is complete lines
  uint8_t buf[PTY_QUEUE];
  uint8_t eol[PTY_QUEUE];
};

struct PtyShared {
  struct PeerShared peer;  // refs[0] are masters, refs[1] slaves
  atomic_int lock;
  uint32_t num;      // N of /dev/pts/N
  uint8_t evbits;    // which of the four events are set
  uint8_t packet;    // TIOCPKT on the master
  uint8_t pktstatus; // TIOCPKT_* bits the master has yet to read
  uint8_t stopped;   // output held by the stop character
  uint8_t lnext;     // the next input byte is taken literally
  uint8_t locked;    // TIOCSPTLCK
  uint8_t erasing;
  uint8_t numfreed;  // the number went back to the table
  uint32_t pending;  // signals a drain under the lock has to raise
  uint8_t bridged;   // a pseudoconsole is the line discipline, see
                     // ptybridge-nt.c
  uint32_t column;   // of the slave's output
  uint32_t canon_column;
  struct termios tio;  // the slave's; the master's is always raw
  struct winsize ws;
  int sid;            // session it controls, 0 for none
  int fgpgrp;         // foreground process group
  uint32_t leaderwin; // win32 pid of the session leader
  uint64_t leaderborn;
  struct PtyQueue in;   // master → slave
  struct PtyQueue out;  // slave → master
};

#define PTY_SHARED_SIZE ((sizeof(struct PtyShared) + 65535) & ~65535)

// what a process keeps of a pty, off struct Peer::aux
struct PtyNt {
  int64_t ev[4];
  uint32_t evpid;  // win32 process the handles belong to
  void *bridge;    // the ConPTY for native children, see ptybridge-nt.c
};

#define __pty_isslave(f) ((f)->pty && !(f)->ptymaster)

// whether fd is a pty master opened by this process, which is tracked
// off windows too so that reads and kqueue events on one can be given
// the shape linux gives them
#define __pty_ismaster(fd) \
  ((fd) >= 0 && (fd) < __get_pib()->fds.n && __get_pib()->fds.p[fd].ptymaster)

int sys_openpty_nt(int *, int *, const struct winsize *);
int __pty_posix_openpt_nt(int);
int __pty_open_master_nt(int, int);
int __pty_open_slave_nt(int, int, int, int);
int __pty_open_peer_nt(struct Fd *, int);
int __pty_name_nt(struct Fd *, char *, size_t);
bool __pty_exists_nt(int);
int __pty_list_nt(int *, int);
int __pty_close_nt(struct Fd *);
int __pty_fstat_nt(struct Fd *, struct stat *);
int __pty_stat_node_nt(int, struct stat *);
int __pty_getwinsize(struct Fd *, struct winsize *);
int __pty_setwinsize(struct Fd *, const struct winsize *);
void __pty_termios(struct termios *);
int __pty_tcgetattr(struct Fd *, struct termios *);
int __pty_tcsetattr(struct Fd *, int, const struct termios *);
int __pty_tcgetpgrp_nt(struct Fd *);
int __pty_tcsetpgrp_nt(struct Fd *, int);
int __pty_tcgetsid_nt(struct Fd *);
int __pty_ioctl_nt(int, struct Fd *, unsigned long, void *);
ssize_t __pty_read_nt(struct Fd *, void *, size_t, sigset_t);
ssize_t __pty_write_nt(struct Fd *, const void *, size_t, sigset_t);
short __pty_poll_nt(struct Fd *, short);
int __pty_poll_handles_nt(struct Fd *, short, int64_t[2], struct PeerHold *);
void __pty_exit_nt(void);
int64_t __pty_exec_prepare(const char *, uint32_t *, bool *, int64_t *);
void __pty_bridge_wait(int64_t);
size_t __pty_bridge_out_nt(struct PtyShared *, const char *, size_t);
size_t __pty_bridge_in_nt(struct PtyShared *, char *, size_t);
extern bool __pty_bridging;
void __pty_adopt_nt(struct Fd *, struct Peer *);
void __pty_lastref_nt(struct Peer *, int);
void __pty_release_nt(struct Peer *);

// shared between pty-nt.c and ptyio-nt.c
struct PtyShared *__pty_shared_nt(struct Fd *);
struct PtyNt *__pty_local_nt(struct Peer *);
void __pty_lock(struct PtyShared *);
void __pty_unlock(struct PtyShared *);
void __pty_update(struct PtyShared *, struct PtyNt *);
bool __pty_masters_gone(struct PtyShared *);
bool __pty_slaves_gone(struct PtyShared *);
int __pty_jobctl_nt(struct Fd *, int, sigset_t);
void __pty_kill_fg(struct PtyShared *, int);
void __pty_flush_nt(struct PtyShared *, struct PtyNt *, bool, int);
void __pty_set_termios_nt(struct PtyShared *, struct PtyNt *,
                          const struct termios *);
int __pty_inq_nt(struct PtyShared *, bool);
void __pty_feed_nt(struct PtyShared *, struct PtyNt *, const char *, size_t);
void __pty_pump_nt(struct PtyShared *);

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_CALLS_PTY_INTERNAL_H_ */
