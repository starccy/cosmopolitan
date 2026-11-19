#include "libc/calls/pty.internal.h"
#include "libc/intrin/peer.internal.h"
#include "libc/calls/state.internal.h"
#include "libc/dce.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/maps.h"
#include "libc/intrin/weaken.h"
#include "libc/nt/enum/filemapflags.h"
#include "libc/nt/enum/pageflags.h"
#include "libc/nt/errors.h"
#include "libc/nt/memory.h"
#include "libc/nt/process.h"
#include "libc/nt/runtime.h"
#include "libc/nt/struct/securityattributes.h"
#include "libc/nt/synchronization.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/runtime/runtime.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/shut.h"
#include "libc/sysv/pib.h"
#include "libc/thread/tls.h"
#ifdef __x86_64__

#define PEER_SIZE 4096

__msabi extern typeof(CloseHandle) *const __imp_CloseHandle;
__msabi extern typeof(MapViewOfFileEx) *const __imp_MapViewOfFileEx;
__msabi extern typeof(UnmapViewOfFile) *const __imp_UnmapViewOfFile;
__msabi extern typeof(GetCurrentProcessId) *const __imp_GetCurrentProcessId;
__msabi extern int64_t (*const __imp_OpenFileMappingW)(uint32_t, bool32,
                                                       const char16_t *);

void __peer_pend_free_nt(struct Peer *, bool);
void __pty_adopt_nt(struct Fd *, struct Peer *);
void __pty_lastref_nt(struct Peer *, int);
void __pty_release_nt(struct Peer *);

textwindows static bool peer_magic_ok(uint32_t magic) {
  return magic == PEER_MAGIC || magic == PTY_MAGIC;
}

// the count of one end dropping, and the last one going told to a pty
textwindows static void peer_drop(struct Peer *p, struct PeerShared *s,
                                  int end) {
  if (atomic_fetch_sub_explicit(&s->refs[end], 1, memory_order_release) ==
          1 &&
      s->magic == PTY_MAGIC && _weaken(__pty_lastref_nt))
    _weaken(__pty_lastref_nt)(p, end);
}

static struct {
  atomic_int lock;
  struct Peer *free;
} g_peer;

textwindows static void peer_lock(void) {
  while (atomic_exchange_explicit(&g_peer.lock, 1, memory_order_acquire))
    SleepEx(0, false);
}

textwindows static void peer_unlock(void) {
  atomic_store_explicit(&g_peer.lock, 0, memory_order_release);
}

textwindows static struct Peer *peer_alloc(void) {
  struct Peer *p;
  peer_lock();
  if (!g_peer.free) {
    char *page = _mapanon(PEER_SIZE);
    if (page) {
      for (size_t i = 0; i + sizeof(*p) <= PEER_SIZE; i += sizeof(*p)) {
        p = (struct Peer *)(page + i);
        p->next = g_peer.free;
        g_peer.free = p;
      }
    }
  }
  if ((p = g_peer.free))
    g_peer.free = p->next;
  peer_unlock();
  if (p)
    bzero(p, sizeof(*p));
  return p;
}

textwindows static void peer_free(struct Peer *p) {
  peer_lock();
  p->next = g_peer.free;
  g_peer.free = p;
  peer_unlock();
}

textwindows static char16_t *peer_name(char16_t name[40], uint64_t id) {
  static const char16_t prefix[] = u"Local\\cosmo-peer-";
  size_t n = sizeof(prefix) / sizeof(prefix[0]) - 1;
  for (size_t i = 0; i < n; ++i)
    name[i] = prefix[i];
  for (int i = 15; i >= 0; --i) {
    name[n + i] = u"0123456789abcdef"[id & 15];
    id >>= 4;
  }
  name[n + 16] = 0;
  return name;
}

// the view of the page in this process, mapped again in a child that
// inherited the section handle but not the parent's view
textwindows struct PeerShared *__peer_shared_nt(struct Peer *p) {
  uint32_t me = __imp_GetCurrentProcessId();
  if (p->pid == me)
    return p->shared;
  peer_lock();
  if (p->pid != me) {
    void *m = __imp_MapViewOfFileEx(p->sect, kNtFileMapWrite, 0, 0, 0, 0);
    if (m) {
      p->shared = m;
      p->pid = me;
    }
  }
  peer_unlock();
  return p->pid == me ? p->shared : 0;
}

textwindows struct Peer *__peer_new_nt(int end) {
  return __peer_create_nt(end, PEER_SIZE, PEER_MAGIC);
}

textwindows struct Peer *__peer_create_nt(int end, uint32_t size,
                                          uint32_t magic) {
  struct Peer *p;
  char16_t name[40];
  if (!(p = peer_alloc()))
    return 0;
  for (;;) {
    p->id = __maps_rand() >> 1;
    if (!p->id)
      continue;
    p->sect = CreateFileMapping(-1, &kNtIsInheritable, kNtPageReadwrite, 0,
                                size, peer_name(name, p->id));
    if (!p->sect) {
      peer_free(p);
      return 0;
    }
    if (GetLastError() != kNtErrorAlreadyExists)
      break;
    __imp_CloseHandle(p->sect);
  }
  if (!(p->shared = __imp_MapViewOfFileEx(p->sect, kNtFileMapWrite, 0, 0, 0,
                                           0))) {
    __imp_CloseHandle(p->sect);
    peer_free(p);
    return 0;
  }
  p->pid = __imp_GetCurrentProcessId();
  p->shared->magic = magic;
  p->shared->size = size;
  atomic_store_explicit(&p->shared->refs[end], 1, memory_order_relaxed);
  atomic_store_explicit(&p->shared->attached[end], 1, memory_order_release);
  atomic_store_explicit(&p->refs, 1, memory_order_relaxed);
  return p;
}

textwindows struct Peer *__peer_open_nt(uint64_t id, int end) {
  struct Peer *p;
  if (!(p = __peer_lookup_nt(id)))
    return 0;
  atomic_fetch_add_explicit(&p->shared->refs[end], 1, memory_order_relaxed);
  atomic_store_explicit(&p->shared->attached[end], 1, memory_order_release);
  return p;
}

// the page by name, holding no count on either end
textwindows struct Peer *__peer_lookup_nt(uint64_t id) {
  struct Peer *p;
  char16_t name[40];
  if (!(p = peer_alloc()))
    return 0;
  p->id = id;
  p->sect = __imp_OpenFileMappingW(kNtFileMapWrite, true, peer_name(name, id));
  if (!p->sect) {
    peer_free(p);
    return 0;
  }
  p->shared = __imp_MapViewOfFileEx(p->sect, kNtFileMapWrite, 0, 0, 0, 0);
  if (!p->shared || !peer_magic_ok(p->shared->magic)) {
    if (p->shared)
      __imp_UnmapViewOfFile(p->shared);
    __imp_CloseHandle(p->sect);
    peer_free(p);
    return 0;
  }
  p->pid = __imp_GetCurrentProcessId();
  atomic_store_explicit(&p->refs, 1, memory_order_relaxed);
  return p;
}

// a descriptor execve() handed over, whose count was never dropped
textwindows void __peer_adopt_nt(struct Fd *f, uint64_t id, int64_t sect,
                                 int end) {
  struct Peer *p;
  if (!(p = peer_alloc()))
    return;
  p->id = id;
  p->sect = sect;
  p->shared = __imp_MapViewOfFileEx(sect, kNtFileMapWrite, 0, 0, 0, 0);
  if (!p->shared || !peer_magic_ok(p->shared->magic)) {
    if (p->shared)
      __imp_UnmapViewOfFile(p->shared);
    peer_free(p);
    return;
  }
  p->pid = __imp_GetCurrentProcessId();
  atomic_store_explicit(&p->refs, 1, memory_order_relaxed);
  atomic_store_explicit(&f->peer, (uintptr_t)p, memory_order_release);
  f->peerend = end;
  if (p->shared->magic == PTY_MAGIC && _weaken(__pty_adopt_nt))
    _weaken(__pty_adopt_nt)(f, p);
}

textwindows struct Peer *__peer_of_nt(struct Fd *f) {
  return (struct Peer *)atomic_load_explicit(&f->peer, memory_order_acquire);
}

textwindows void __peer_attach_nt(struct Fd *f, struct Peer *p, int end) {
  struct PeerShared *s;
  f->peerend = end;
  atomic_store_explicit(&f->peer, (uintptr_t)p, memory_order_release);
  // the end's maker, which stays its SO_PEERCRED wherever it travels
  if ((s = __peer_shared_nt(p)) && !s->pid[end & 1])
    s->pid[end & 1] = __get_pib()->pid;
}

textwindows void __peer_ref_nt(struct Fd *f) {
  struct Peer *p;
  struct PeerShared *s;
  if (!(p = __peer_of_nt(f)))
    return;
  atomic_fetch_add_explicit(&p->refs, 1, memory_order_relaxed);
  if ((s = __peer_shared_nt(p))) {
    atomic_fetch_add_explicit(&s->refs[f->peerend & 1], 1,
                              memory_order_relaxed);
    atomic_store_explicit(&s->attached[f->peerend & 1], 1,
                          memory_order_release);
  }
}

static void peer_release(struct Peer *);

// a reference for the length of an operation on f, the way linux's
// file reference keeps a file: another thread's close() of f neither
// frees the peer under it nor lets the other end see this one gone
// before the operation is over. false once f's close() has taken it
textwindows bool __peer_hold_nt(struct Fd *f, struct PeerHold *h) {
  struct Peer *p;
  h->shared = false;
  peer_lock();
  if ((p = __peer_of_nt(f))) {
    atomic_fetch_add_explicit(&p->refs, 1, memory_order_relaxed);
    h->end = f->peerend & 1;
    if (p->shared && p->pid == __imp_GetCurrentProcessId()) {
      atomic_fetch_add_explicit(&p->shared->refs[h->end], 1,
                                memory_order_relaxed);
      h->shared = true;
    }
  }
  peer_unlock();
  h->p = p;
  return !!p;
}

textwindows void __peer_unhold_nt(struct PeerHold *h) {
  if (!h->p)
    return;
  if (h->shared)
    peer_drop(h->p, h->p->shared, h->end);
  peer_release(h->p);
  h->p = 0;
}

// drops a reference a lookup or a hold took
textwindows void __peer_release_nt(struct Peer *p) {
  peer_release(p);
}

textwindows static void peer_release(struct Peer *p) {
  if (atomic_fetch_sub_explicit(&p->refs, 1, memory_order_acq_rel) != 1)
    return;
  if (p->aux && _weaken(__pty_release_nt))
    _weaken(__pty_release_nt)(p);
  if (p->shared && p->pid == __imp_GetCurrentProcessId())
    __imp_UnmapViewOfFile(p->shared);
  __imp_CloseHandle(p->sect);
  peer_free(p);
}

textwindows void __peer_unref_nt(struct Fd *f) {
  struct Peer *p;
  struct PeerShared *s;
  peer_lock();
  p = (struct Peer *)atomic_exchange_explicit(&f->peer, 0,
                                              memory_order_acq_rel);
  peer_unlock();
  if (!p)
    return;
  if ((s = __peer_shared_nt(p)))
    peer_drop(p, s, f->peerend & 1);
  if (p->pend && atomic_load_explicit(&p->refs, memory_order_relaxed) == 1 &&
      _weaken(__peer_pend_free_nt))
    _weaken(__peer_pend_free_nt)(p, f->connecting == 2);
  peer_release(p);
}

textwindows void __peer_shut_nt(struct Fd *f, int how) {
  struct Peer *p;
  struct PeerShared *s;
  if (!(p = __peer_of_nt(f)) || !(s = __peer_shared_nt(p)))
    return;
  int bits = how == SHUT_RD ? 1 : how == SHUT_WR ? 2 : 3;
  atomic_fetch_or_explicit(&s->shut[f->peerend & 1], bits,
                           memory_order_release);
}

// marks this end's word in the page: 4 is a close with unread data,
// which resets the other end's reads once, as linux does
textwindows void __peer_mark_nt(struct Fd *f, int bits) {
  struct Peer *p;
  struct PeerShared *s;
  if (!(p = __peer_of_nt(f)) || !(s = __peer_shared_nt(p)))
    return;
  atomic_fetch_or_explicit(&s->shut[f->peerend & 1], bits,
                           memory_order_release);
}

// takes bits out of this end's word
textwindows void __peer_unmark_nt(struct Fd *f, int bits) {
  struct Peer *p;
  struct PeerShared *s;
  if (!(p = __peer_of_nt(f)) || !(s = __peer_shared_nt(p)))
    return;
  atomic_fetch_and_explicit(&s->shut[f->peerend & 1], ~bits,
                            memory_order_release);
}

// takes bits out of the other end's word, returning what was there
textwindows int __peer_clear_other_nt(struct Fd *f, int bits) {
  struct Peer *p;
  struct PeerShared *s;
  if (!(p = __peer_of_nt(f)) || !(s = __peer_shared_nt(p)))
    return 0;
  return atomic_fetch_and_explicit(&s->shut[PEER_END_OTHER(f->peerend & 1)],
                                   ~bits, memory_order_acq_rel);
}

// whether this descriptor is the last one of its end anywhere
textwindows bool __peer_last_nt(struct Fd *f) {
  struct Peer *p;
  struct PeerShared *s;
  if (!(p = __peer_of_nt(f)) || !(s = __peer_shared_nt(p)))
    return false;
  return atomic_load_explicit(&s->refs[f->peerend & 1],
                              memory_order_acquire) <= 1;
}

// what the other end shut down: 1 its read side, 2 its write side
textwindows int __peer_shut_other_nt(struct Fd *f) {
  struct Peer *p;
  struct PeerShared *s;
  if (!(p = __peer_of_nt(f)) || !(s = __peer_shared_nt(p)))
    return 0;
  return atomic_load_explicit(&s->shut[PEER_END_OTHER(f->peerend & 1)],
                              memory_order_acquire);
}

// whether the other end can't take what's written: it closed its last
// descriptor or shut down its reading side
textwindows bool __peer_gone_nt(struct Fd *f) {
  struct Peer *p;
  struct PeerShared *s;
  if (!(p = __peer_of_nt(f)) || !(s = __peer_shared_nt(p)))
    return false;
  int other = PEER_END_OTHER(f->peerend & 1);
  if (atomic_load_explicit(&s->shut[other], memory_order_acquire) & 1)
    return true;
  return atomic_load_explicit(&s->attached[other], memory_order_acquire) &&
         atomic_load_explicit(&s->refs[other], memory_order_acquire) <= 0;
}

// the descriptors fork() is about to copy into a child, counted before
// the child exists; delta -1 takes them back when the fork fails
textwindows void __peer_fork_nt(int delta) {
  struct Fds *fds = &__get_pib()->fds;
  for (int fd = 0; fd < fds->n; ++fd) {
    struct Fd *f = fds->p + fd;
    struct Peer *p;
    struct PeerShared *s;
    if (f->kind == kFdEmpty || !(p = __peer_of_nt(f)))
      continue;
    if ((s = __peer_shared_nt(p)))
      atomic_fetch_add_explicit(&s->refs[f->peerend & 1], delta,
                                memory_order_relaxed);
  }
}

// phase 0 runs before execve() spawns, 1 after the spawn failed, 2
// after it went through. a vfork()ed child counts what the new process
// gets, since its own table is a copy the parent never counted; a
// process replacing itself hands its descriptors over as they are and
// drops only the close-on-exec ones
textwindows void __peer_exec_nt(int phase) {
  struct Fds *fds = &__get_pib()->fds;
  bool vforked = __vforked;
  for (int fd = 0; fd < fds->n; ++fd) {
    struct Fd *f = fds->p + fd;
    struct Peer *p;
    struct PeerShared *s;
    if (f->kind == kFdEmpty || !(p = __peer_of_nt(f)))
      continue;
    bool cloexec = f->flags & O_CLOEXEC;
    if (vforked) {
      if (cloexec || phase == 2)
        continue;
      if ((s = __peer_shared_nt(p)))
        atomic_fetch_add_explicit(&s->refs[f->peerend & 1],
                                  phase == 0 ? 1 : -1, memory_order_relaxed);
    } else if (phase == 2) {
      // a pty slave a pseudoconsole stands in for isn't handed over;
      // this process stays behind holding it, see ptybridge-nt.c
      if (f->pty && !f->ptymaster && _weaken(__pty_bridging) &&
          *_weaken(__pty_bridging))
        continue;
      if (cloexec) {
        __peer_unref_nt(f);
      } else {
        atomic_store_explicit(&f->peer, 0, memory_order_release);
      }
    }
  }
}

// the process is going away without closing what it holds
textwindows void __peer_exit_nt(void) {
  struct Fds *fds = &__get_pib()->fds;
  for (int fd = 0; fd < fds->n; ++fd) {
    struct Fd *f = fds->p + fd;
    struct Peer *p;
    struct PeerShared *s;
    if (!(p = (struct Peer *)atomic_exchange_explicit(&f->peer, 0,
                                                      memory_order_acq_rel)))
      continue;
    if ((s = __peer_shared_nt(p)))
      peer_drop(p, s, f->peerend & 1);
  }
}

#else

struct PeerShared *__peer_shared_nt(struct Peer *p) {
  return 0;
}
struct Peer *__peer_new_nt(int end) {
  return 0;
}
struct Peer *__peer_create_nt(int end, uint32_t size, uint32_t magic) {
  return 0;
}
struct Peer *__peer_open_nt(uint64_t id, int end) {
  return 0;
}
struct Peer *__peer_lookup_nt(uint64_t id) {
  return 0;
}
bool __peer_hold_nt(struct Fd *f, struct PeerHold *h) {
  h->p = 0;
  return false;
}
void __peer_unhold_nt(struct PeerHold *h) {
}
void __peer_adopt_nt(struct Fd *f, uint64_t id, int64_t sect, int end) {
}
struct Peer *__peer_of_nt(struct Fd *f) {
  return 0;
}
void __peer_attach_nt(struct Fd *f, struct Peer *p, int end) {
}
void __peer_ref_nt(struct Fd *f) {
}
void __peer_unref_nt(struct Fd *f) {
}
void __peer_shut_nt(struct Fd *f, int how) {
}
bool __peer_gone_nt(struct Fd *f) {
  return false;
}
void __peer_fork_nt(int delta) {
}
void __peer_exec_nt(int phase) {
}
void __peer_exit_nt(void) {
}
void __peer_release_nt(struct Peer *p) {
}

#endif /* __x86_64__ */
