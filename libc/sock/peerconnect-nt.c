#include "libc/calls/state.internal.h"
#include "libc/dce.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/peer.internal.h"
#include "libc/nt/enum/accessmask.h"
#include "libc/nt/enum/filemapflags.h"
#include "libc/nt/enum/pageflags.h"
#include "libc/nt/enum/status.h"
#include "libc/nt/memory.h"
#include "libc/nt/process.h"
#include "libc/nt/runtime.h"
#include "libc/nt/synchronization.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/nt/winsock.h"
#include "libc/sock/internal.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/pib.h"
#if SupportsWindows()

// Connect() and accept() land in two processes that have nothing in
// common but the socket, which winsock gives no name to. So a client
// puts a note in a registry every cosmo process can open, keyed by the
// path, its pid and a running number, before it connects; the server
// asks the kernel who connected, takes the oldest note of that pid for
// its path, and opens the page named in it. A client connects to one
// path at a time under a lock, so the order of the notes is the order
// the kernel queued the connections in.

#define PP_SLOTS  512
#define PP_FREE   0
#define PP_BUSY   1
#define PP_WAIT   2
#define PP_GONE   3  // closed before its accept, which still takes it
#define PL_SLOTS  128
#define PL_FREE   0
#define PL_BUSY   1
#define PL_LIVE   2
#define SIO_AF_UNIX_GETPEERPID_ 0x58000100u

struct PeerPending {
  atomic_uint state;
  uint32_t pid;
  uint64_t key;
  uint64_t seq;
  uint64_t id;
};

// a unix stream or seqpacket socket listening on a path: linux refuses
// a connect of the other type
struct PeerListener {
  atomic_uint state;
  uint32_t pid;
  uint64_t key;
  int type;
};

struct PeerReg {
  atomic_ulong seq;
  struct PeerPending slot[PP_SLOTS];
  struct PeerListener listener[PL_SLOTS];
};

static struct {
  atomic_int lock;
  atomic_int connecting;
  int64_t sect;
  uint32_t pid;
  struct PeerReg *reg;
} g_pp;

__msabi extern typeof(GetCurrentProcessId) *const __imp_GetCurrentProcessId;
__msabi extern typeof(__sys_getsockname_nt) *const __imp_getsockname;

textwindows static void pp_lock(atomic_int *lock) {
  while (atomic_exchange_explicit(lock, 1, memory_order_acquire))
    SleepEx(0, false);
}

textwindows static void pp_unlock(atomic_int *lock) {
  atomic_store_explicit(lock, 0, memory_order_release);
}

textwindows static struct PeerReg *pp_reg(void) {
  uint32_t me = __imp_GetCurrentProcessId();
  if (g_pp.pid == me)
    return g_pp.reg;
  pp_lock(&g_pp.lock);
  if (g_pp.pid != me) {
    int64_t sect = CreateFileMapping(-1, 0, kNtPageReadwrite, 0,
                                     sizeof(struct PeerReg),
                                     u"Local\\cosmo-peer-v2");
    void *reg = 0;
    if (sect && !(reg = MapViewOfFileEx(sect, kNtFileMapWrite, 0, 0, 0, 0)))
      CloseHandle(sect);
    if (reg) {
      g_pp.sect = sect;
      g_pp.reg = reg;
      g_pp.pid = me;
    }
  }
  pp_unlock(&g_pp.lock);
  return g_pp.pid == me ? g_pp.reg : 0;
}

textwindows static uint64_t pp_key(const void *addr, uint32_t addrsize) {
  const unsigned char *p = addr;
  uint64_t h = 0xcbf29ce484222325;
  if (addrsize < sizeof(uint16_t) || *(const uint16_t *)addr != 1)
    return 0;
  for (uint32_t i = sizeof(uint16_t); i < addrsize && p[i]; ++i) {
    unsigned c = p[i];
    if (c >= 'A' && c <= 'Z')
      c += 'a' - 'A';
    if (c == '\\')
      c = '/';
    h = (h ^ c) * 0x100000001b3;
  }
  return h | 1;
}

textwindows static bool pp_alive(uint32_t pid) {
  int64_t h = OpenProcess(kNtSynchronize, false, pid);
  if (!h)
    return false;
  bool alive = WaitForSingleObject(h, 0) != 0;
  CloseHandle(h);
  return alive;
}

textwindows static int pp_claim(struct PeerReg *reg, uint32_t state) {
  for (int i = 0; i < PP_SLOTS; ++i) {
    uint32_t want = state;
    if (atomic_compare_exchange_strong_explicit(&reg->slot[i].state, &want,
                                                PP_BUSY, memory_order_acquire,
                                                memory_order_relaxed))
      return i;
  }
  return -1;
}

// a note nobody took back: its process is gone
textwindows static void pp_sweep(struct PeerReg *reg) {
  for (int i = 0; i < PP_SLOTS; ++i) {
    uint32_t want = atomic_load_explicit(&reg->slot[i].state,
                                         memory_order_acquire);
    uint32_t was = want;
    if ((want != PP_WAIT && want != PP_GONE) ||
        !atomic_compare_exchange_strong_explicit(&reg->slot[i].state, &want,
                                                 PP_BUSY, memory_order_acquire,
                                                 memory_order_relaxed))
      continue;
    atomic_store_explicit(&reg->slot[i].state,
                          pp_alive(reg->slot[i].pid) ? was : PP_FREE,
                          memory_order_release);
  }
}

textwindows void __peer_connect_lock_nt(void) {
  pp_lock(&g_pp.connecting);
}

textwindows void __peer_connect_unlock_nt(void) {
  pp_unlock(&g_pp.connecting);
}

// called with the connect lock held, before the connect is issued
textwindows void __peer_connect_nt(struct Fd *f, const void *addr,
                                   uint32_t addrsize) {
  struct PeerReg *reg;
  struct Peer *p;
  uint64_t key;
  if (!__scm_stream_nt(f) || __peer_of_nt(f))
    return;
  if (!(key = pp_key(addr, addrsize)) || !(reg = pp_reg()))
    return;
  if (!(p = __peer_new_nt(0)))
    return;
  int i = pp_claim(reg, PP_FREE);
  if (i == -1) {
    pp_sweep(reg);
    i = pp_claim(reg, PP_FREE);
  }
  if (i == -1) {
    __peer_attach_nt(f, p, 0);
    __peer_unref_nt(f);
    return;
  }
  reg->slot[i].pid = __imp_GetCurrentProcessId();
  reg->slot[i].key = key;
  reg->slot[i].seq = atomic_fetch_add_explicit(&reg->seq, 1,
                                               memory_order_relaxed);
  reg->slot[i].id = p->id;
  p->pend = i + 1;
  atomic_store_explicit(&reg->slot[i].state, PP_WAIT, memory_order_release);
  __peer_attach_nt(f, p, 0);
}

// the note of a connection that failed or was closed before being taken.
// one that was made stays in the line, so the accept that gets the
// connection takes this note and not the next connection's
textwindows void __peer_pend_free_nt(struct Peer *p, bool connected) {
  struct PeerReg *reg;
  int i = p->pend - 1;
  p->pend = 0;
  if (i < 0 || !(reg = pp_reg()))
    return;
  uint32_t want = PP_WAIT;
  if (!atomic_compare_exchange_strong_explicit(&reg->slot[i].state, &want,
                                               PP_BUSY, memory_order_acquire,
                                               memory_order_relaxed))
    return;
  atomic_store_explicit(&reg->slot[i].state,
                        reg->slot[i].id != p->id ? PP_WAIT
                        : connected              ? PP_GONE
                                                 : PP_FREE,
                        memory_order_release);
}

textwindows static bool pl_take(struct PeerListener *s, uint32_t from) {
  uint32_t want = from;
  return atomic_compare_exchange_strong_explicit(
      &s->state, &want, PL_BUSY, memory_order_acquire, memory_order_relaxed);
}

textwindows static uint64_t pl_key(struct Fd *f) {
  struct sockaddr_un sun;
  uint32_t len = sizeof(sun);
  if (__imp_getsockname(f->handle, &sun, &len) == -1)
    return 0;
  return pp_key(&sun, len);
}

// called once listen() succeeded on a unix stream or seqpacket socket
textwindows void __peer_listen_nt(struct Fd *f) {
  struct PeerReg *reg;
  uint64_t key;
  if (!__scm_stream_nt(f) || !(reg = pp_reg()) || !(key = pl_key(f)))
    return;
  uint32_t me = __imp_GetCurrentProcessId();
  int spare;
  // a free slot another process takes first is looked for again
  do {
    spare = -1;
    for (int i = 0; i < PL_SLOTS; ++i) {
      struct PeerListener *s = reg->listener + i;
      uint32_t st = atomic_load_explicit(&s->state, memory_order_acquire);
      if (st == PL_LIVE && s->key == key &&
          (s->pid == me || !pp_alive(s->pid))) {
        // the name's earlier listener, ours or dead
        if (!pl_take(s, PL_LIVE))
          continue;
        s->pid = me;
        s->type = f->type;
        atomic_store_explicit(&s->state, PL_LIVE, memory_order_release);
        return;
      }
      if (st == PL_FREE && spare == -1)
        spare = i;
    }
  } while (spare != -1 && !pl_take(reg->listener + spare, PL_FREE));
  // none free: one whose process died without closing its listener
  for (int i = 0; spare == -1 && i < PL_SLOTS; ++i) {
    struct PeerListener *s = reg->listener + i;
    if (atomic_load_explicit(&s->state, memory_order_acquire) == PL_LIVE &&
        !pp_alive(s->pid) && pl_take(s, PL_LIVE))
      spare = i;
  }
  if (spare == -1)
    return;
  reg->listener[spare].pid = me;
  reg->listener[spare].key = key;
  reg->listener[spare].type = f->type;
  atomic_store_explicit(&reg->listener[spare].state, PL_LIVE,
                        memory_order_release);
}

// called when a listening unix socket closes, by which time close() has
// taken the entry's kind away
textwindows void __peer_unlisten_nt(struct Fd *f) {
  struct PeerReg *reg;
  uint64_t key;
  if ((f->type != SOCK_STREAM && f->type != SOCK_SEQPACKET) ||
      !(reg = pp_reg()) || !(key = pl_key(f)))
    return;
  uint32_t me = __imp_GetCurrentProcessId();
  for (int i = 0; i < PP_SLOTS; ++i) {
    uint32_t want = PP_GONE;
    if (reg->slot[i].key == key)
      atomic_compare_exchange_strong_explicit(&reg->slot[i].state, &want,
                                              PP_FREE, memory_order_release,
                                              memory_order_relaxed);
  }
  for (int i = 0; i < PL_SLOTS; ++i) {
    struct PeerListener *s = reg->listener + i;
    if (atomic_load_explicit(&s->state, memory_order_acquire) != PL_LIVE ||
        s->pid != me || s->key != key || !pl_take(s, PL_LIVE))
      continue;
    atomic_store_explicit(&s->state, PL_FREE, memory_order_release);
    return;
  }
}

// the socket type listening on an address, 0 when nothing known is
textwindows int __peer_listener_type_nt(const void *addr, uint32_t addrsize) {
  struct PeerReg *reg;
  uint64_t key;
  if (!(key = pp_key(addr, addrsize)) || !(reg = pp_reg()))
    return 0;
  for (int i = 0; i < PL_SLOTS; ++i) {
    struct PeerListener *s = reg->listener + i;
    if (atomic_load_explicit(&s->state, memory_order_acquire) != PL_LIVE ||
        s->key != key)
      continue;
    if (pp_alive(s->pid))
      return s->type;
    if (pl_take(s, PL_LIVE))
      atomic_store_explicit(&s->state, PL_FREE, memory_order_release);
  }
  return 0;
}

textwindows void __peer_accept_nt(struct Fd *listener, struct Fd *client) {
  struct PeerReg *reg;
  struct sockaddr_un sun;
  uint32_t pid, br, len = sizeof(sun);
  uint64_t key;
  if (!__scm_stream_nt(client) || !(reg = pp_reg()))
    return;
  if (WSAIoctl(client->handle, SIO_AF_UNIX_GETPEERPID_, 0, 0, &pid,
               sizeof(pid), &br, 0, 0) == -1 ||
      !pid)
    return;
  if (__imp_getsockname(listener->handle, &sun, &len) == -1)
    return;
  if (!(key = pp_key(&sun, len)))
    return;
  for (;;) {
    int best = -1;
    uint64_t bestseq = 0;
    for (int i = 0; i < PP_SLOTS; ++i) {
      struct PeerPending *s = reg->slot + i;
      uint32_t st = atomic_load_explicit(&s->state, memory_order_acquire);
      if (st != PP_WAIT && st != PP_GONE)
        continue;
      if (s->pid != pid || s->key != key)
        continue;
      if (best == -1 || (int64_t)(s->seq - bestseq) < 0) {
        best = i;
        bestseq = s->seq;
      }
    }
    if (best == -1)
      return;
    uint32_t want = atomic_load_explicit(&reg->slot[best].state,
                                         memory_order_acquire);
    bool gone = want == PP_GONE;
    if ((want != PP_WAIT && !gone) ||
        !atomic_compare_exchange_strong_explicit(&reg->slot[best].state,
                                                 &want, PP_BUSY,
                                                 memory_order_acquire,
                                                 memory_order_relaxed))
      continue;
    uint64_t id = reg->slot[best].id;
    atomic_store_explicit(&reg->slot[best].state, PP_FREE,
                          memory_order_release);
    if (gone)
      return;
    struct Peer *p = __peer_open_nt(id, 1);
    if (p)
      __peer_attach_nt(client, p, 1);
    return;
  }
}

#endif /* __x86_64__ */
