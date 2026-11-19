#ifndef COSMOPOLITAN_LIBC_INTRIN_PEER_INTERNAL_H_
#define COSMOPOLITAN_LIBC_INTRIN_PEER_INTERNAL_H_
#include "libc/atomic.h"
#include "libc/intrin/fds.h"
COSMOPOLITAN_C_START_

// windows: a page every process holding either end of a connection
// shares, so a writer can tell without asking the kernel whether the
// other end still has a descriptor open
#define PEER_MAGIC 0x72656570u  // a unix stream connection
#define PTY_MAGIC  0x79747070u  // a pty, see libc/calls/pty.internal.h

struct PeerShared {
  uint32_t magic;
  uint32_t size;
  atomic_int refs[2];       // descriptors on each end, in every process
  atomic_uchar attached[2]; // the end has set its count at least once
  atomic_uchar shut[2];     // 1 SHUT_RD, 2 SHUT_WR, as done by that end
  uint32_t pid[2];          // the process that made each end, SO_PEERCRED
  uint8_t namelen[2];       // a name bound after the connect, see bind-nt.c
  unsigned char name[2][110];
};

struct Peer {
  uint64_t id;      // the section is Local\cosmo-peer-<id>
  int64_t sect;     // inheritable section handle
  struct PeerShared *shared;
  uint32_t pid;     // win32 process the view belongs to
  atomic_int refs;  // descriptors in this process
  int pend;         // connect registry slot plus one, 0 for none
  void *aux;        // a pty's per-process state
  struct Peer *next;
};

struct PeerHold {
  struct Peer *p;
  int end;
  bool shared;  // the end's count in the page was taken too
};

#define PEER_END_OTHER(end) (!(end))

struct Peer *__peer_new_nt(int end);
struct Peer *__peer_create_nt(int end, uint32_t size, uint32_t magic);
struct Peer *__peer_open_nt(uint64_t id, int end);
struct Peer *__peer_lookup_nt(uint64_t id);
bool __peer_hold_nt(struct Fd *, struct PeerHold *);
void __peer_unhold_nt(struct PeerHold *);
void __peer_release_nt(struct Peer *);
void __peer_adopt_nt(struct Fd *, uint64_t id, int64_t sect, int end);
struct PeerShared *__peer_shared_nt(struct Peer *);
void __peer_attach_nt(struct Fd *, struct Peer *, int end);
void __peer_ref_nt(struct Fd *);
void __peer_unref_nt(struct Fd *);
void __peer_shut_nt(struct Fd *, int how);
int __peer_shut_other_nt(struct Fd *);
void __peer_mark_nt(struct Fd *, int bits);
void __peer_unmark_nt(struct Fd *, int bits);
int __peer_clear_other_nt(struct Fd *, int bits);
bool __peer_last_nt(struct Fd *);
bool __peer_gone_nt(struct Fd *);
void __peer_fork_nt(int delta);
void __peer_exec_nt(int phase);
void __peer_exit_nt(void);
struct Peer *__peer_of_nt(struct Fd *);

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_INTRIN_PEER_INTERNAL_H_ */
