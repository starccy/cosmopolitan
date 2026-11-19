#include "libc/calls/internal.h"
#include "libc/dce.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/fds.h"
#include "libc/mem/mem.h"
#include "libc/nt/dll.h"
#include "libc/nt/synchronization.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/nt/winsock.h"
#include "libc/sock/internal.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/sock/struct/sockaddr6.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/sock.h"
#if SupportsWindows()

// linux refuses to bind a tcp socket to a port that another socket
// still holds, a connection in TIME_WAIT or FIN_WAIT2 included, unless
// both have SO_REUSEADDR. winsock lets the bind through, so the system's
// connection table is asked. who held a port in TIME_WAIT can't be
// known, so a socket with SO_REUSEADDR is let through

#define TCP_TABLE_OWNER_PID_LISTENER 3
#define TCP_TABLE_OWNER_PID_ALL      5
#define LISTENING_SLOTS              8
#define LISTENING_FRESH_MS           100
#define NT_AF_INET                   2
#define NT_AF_INET6                  23
#define NT_TCP_CLOSED                1
#define NT_TCP_LISTEN                2
#define NT_TCP_DELETE_TCB            12
#define kNtSoExclusiveaddruse        (~0x0004)

struct NtTcpRow4 {
  uint32_t state, laddr, lport, raddr, rport, pid;
};

struct NtTcpRow6 {
  uint8_t laddr[16];
  uint32_t lscope, lport;
  uint8_t raddr[16];
  uint32_t rscope, rport, state, pid;
};

typedef uint32_t __msabi (*GetExtendedTcpTableF)(void *, uint32_t *, int32_t,
                                                 uint32_t, uint32_t, uint32_t);

__msabi extern typeof(__sys_getsockopt_nt) *const __imp_getsockopt;

static textwindows GetExtendedTcpTableF tcptable(void) {
  static GetExtendedTcpTableF f;
  if (!f) {
    int64_t h = LoadLibrary(u"iphlpapi.dll");
    if (h)
      f = (GetExtendedTcpTableF)GetProcAddress(h, "GetExtendedTcpTable");
  }
  return f;
}

// the size the table had last time is tried first, so the usual fetch
// is one call
static textwindows void *fetch(uint32_t af, int cls) {
  static _Atomic(uint32_t) g_size[2][2];
  GetExtendedTcpTableF f = tcptable();
  if (!f)
    return 0;
  _Atomic(uint32_t) *hint =
      &g_size[af == NT_AF_INET6][cls == TCP_TABLE_OWNER_PID_ALL];
  uint32_t size = atomic_load_explicit(hint, memory_order_relaxed);
  if (!size)
    size = 2048;
  for (int tries = 0; size && tries < 4; ++tries) {
    size += size / 4;
    void *buf = malloc(size);
    if (!buf)
      return 0;
    uint32_t rc = f(buf, &size, 0, af, cls, 0);
    if (!rc) {
      atomic_store_explicit(hint, size, memory_order_relaxed);
      return buf;
    }
    free(buf);
    if (rc != 122)  // ERROR_INSUFFICIENT_BUFFER
      return 0;
  }
  return 0;
}

static _Atomic(uint64_t) g_listening[LISTENING_SLOTS];

static textwindows bool held(uint32_t state) {
  return state != NT_TCP_CLOSED && state != NT_TCP_LISTEN &&
         state != NT_TCP_DELETE_TCB;
}

/**
 * Says whether linux would refuse to bind tcp socket `f` to `addr`
 * because a connection still holds the port.
 */
textwindows bool __tcp_port_taken_nt(struct Fd *f, const void *addr,
                                     uint32_t addrsize) {
  if (!__inet_stream_nt(f) || addrsize < sizeof(struct sockaddr_in))
    return false;
  const struct sockaddr_in *in = addr;
  const struct sockaddr_in6 *in6 = addr;
  if (!in->sin_port)
    return false;
  int reuse = 0;
  uint32_t len = sizeof(reuse);
  if (!__imp_getsockopt(f->handle, 0xffff, kNtSoExclusiveaddruse, &reuse,
                        &len) &&
      reuse)
    return false;
  static const uint8_t any6[16];
  static const uint8_t mapped[12] = {[10] = 0xff, [11] = 0xff};
  bool v6 = in->sin_family == AF_INET6;
  if (v6 && addrsize < sizeof(struct sockaddr_in6))
    return false;
  // the ipv4 address asked for, 0 for any, -1 for none at all
  int64_t want4 = -1;
  if (!v6)
    want4 = in->sin_addr.s_addr;
  else if (!memcmp(in6->sin6_addr.s6_addr, any6, 16))
    want4 = 0;
  else if (!memcmp(in6->sin6_addr.s6_addr, mapped, 12)) {
    uint32_t a;
    memcpy(&a, in6->sin6_addr.s6_addr + 12, 4);
    want4 = a;
  }
  bool taken = false;
  void *b;
  if (want4 != -1 && (b = fetch(NT_AF_INET, TCP_TABLE_OWNER_PID_ALL))) {
    uint32_t n = *(uint32_t *)b;
    struct NtTcpRow4 *r = (struct NtTcpRow4 *)((char *)b + 4);
    for (uint32_t i = 0; i < n && !taken; ++i)
      taken = held(r[i].state) && (uint16_t)r[i].lport == in->sin_port &&
              (!want4 || !r[i].laddr || r[i].laddr == want4);
    free(b);
  }
  if (!taken && v6 && (b = fetch(NT_AF_INET6, TCP_TABLE_OWNER_PID_ALL))) {
    uint32_t n = *(uint32_t *)b;
    struct NtTcpRow6 *r = (struct NtTcpRow6 *)((char *)b + 4);
    for (uint32_t i = 0; i < n && !taken; ++i)
      taken = held(r[i].state) && (uint16_t)r[i].lport == in6->sin6_port &&
              (!memcmp(in6->sin6_addr.s6_addr, any6, 16) ||
               !memcmp(r[i].laddr, any6, 16) ||
               !memcmp(r[i].laddr, in6->sin6_addr.s6_addr, 16));
    free(b);
  }
  return taken;
}

/**
 * Says whether a tcp socket listens on `port` (network order) on a
 * loopback or unspecified address, of ipv4 or ipv6 as `v6` says.
 */
textwindows bool __tcp_listening_nt(uint16_t port, bool v6) {
  // a port seen with a listener a moment ago isn't looked up again
  uint64_t key = (uint64_t)port << 1 | v6;
  _Atomic(uint64_t) *slot = &g_listening[port % LISTENING_SLOTS];
  uint64_t now = GetTickCount64();
  uint64_t seen = atomic_load_explicit(slot, memory_order_relaxed);
  if ((seen & 0x1ffff) == key && seen >> 17 &&
      now - (seen >> 17) < LISTENING_FRESH_MS)
    return true;
  bool found = false;
  void *b;
  if (!v6 && (b = fetch(NT_AF_INET, TCP_TABLE_OWNER_PID_LISTENER))) {
    uint32_t n = *(uint32_t *)b;
    struct NtTcpRow4 *r = (struct NtTcpRow4 *)((char *)b + 4);
    for (uint32_t i = 0; i < n && !found; ++i)
      found = r[i].state == NT_TCP_LISTEN && (uint16_t)r[i].lport == port &&
              (!r[i].laddr || (ntohl(r[i].laddr) >> 24) == 127);
    free(b);
  }
  if (v6 && (b = fetch(NT_AF_INET6, TCP_TABLE_OWNER_PID_LISTENER))) {
    static const uint8_t any6[16], lo6[16] = {[15] = 1};
    uint32_t n = *(uint32_t *)b;
    struct NtTcpRow6 *r = (struct NtTcpRow6 *)((char *)b + 4);
    for (uint32_t i = 0; i < n && !found; ++i)
      found = r[i].state == NT_TCP_LISTEN && (uint16_t)r[i].lport == port &&
              (!memcmp(r[i].laddr, any6, 16) || !memcmp(r[i].laddr, lo6, 16));
    free(b);
  }
  if (found)
    atomic_store_explicit(slot, now << 17 | key, memory_order_relaxed);
  return found;
}

/**
 * Drops what __tcp_listening_nt() remembers, for a listener that closed.
 */
textwindows void __tcp_listening_forget_nt(void) {
  for (int i = 0; i < LISTENING_SLOTS; ++i)
    atomic_store_explicit(&g_listening[i], 0, memory_order_relaxed);
}

#endif /* SupportsWindows() */
