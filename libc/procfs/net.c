#include "libc/nt/iphlpapi.h"
#include "libc/nt/struct/ipadapteraddresses.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/procfs/internal.h"
#include "libc/procfs/xnu.internal.h"
#include "libc/calls/struct/stat.h"
#include "libc/sock/internal.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/sock/struct/sockaddr6.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/pib.h"

// /proc/net/{tcp,tcp6,udp,udp6}, and the socket-ownership facts behind
// /proc/<pid>/fd. NT keeps both in GetExtendedTcpTable/GetExtendedUdpTable,
// which pair every socket with its owning pid; this file reads them into one
// row snapshot and emits the kernel's text format from it.
//
// Inodes are a hash of what identifies the socket, not a counter, so the
// number a caller read from /proc/<pid>/fd/<n> still joins up with the one
// in /proc/net/tcp even when a refresh lands between the two reads.

#define NET_REFRESH_MS 250

// TCP_TABLE_OWNER_PID_ALL / UDP_TABLE_OWNER_PID, and the two address
// families as Winsock numbers them.
#define TCP_TABLE_OWNER_PID_ALL 5
#define UDP_TABLE_OWNER_PID     1
#define NT_AF_INET              2
#define NT_AF_INET6             23

typedef uint32_t(__msabi *GetExtTableF)(void *, uint32_t *, int32_t, uint32_t,
                                        uint32_t, uint32_t);

const char *const pfs_net_files[] = {"tcp",  "tcp6",  "udp", "udp6", "dev",
                                     "unix", "route", "arp", "snmp", 0};

struct row {
  uint8_t proto;   // 0 tcp, 1 udp
  uint8_t family;  // 4 or 6
  uint8_t state;   // already Linux-coded
  uint32_t pid;
  uint16_t lport, rport;         // host order
  uint8_t laddr[16], raddr[16];  // network order
  uint64_t inode;
};

static pthread_mutex_t g_net_lock = PTHREAD_MUTEX_INITIALIZER;
static struct row *g_rows;
static int g_nrows, g_caprows;
static int64_t g_net_ms;

static uint64_t fnv(const void *p, size_t n, uint64_t h) {
  const uint8_t *b = p;
  for (size_t i = 0; i < n; i++) {
    h ^= b[i];
    h *= 0x100000001b3ull;
  }
  return h;
}

// MIB_TCP_STATE is its own numbering; these are the kernel's.
static uint8_t tcp_state_to_linux(uint32_t nt) {
  switch (nt) {
    case 2:
      return 0x0a;  // LISTEN
    case 3:
      return 0x02;  // SYN_SENT
    case 4:
      return 0x03;  // SYN_RCVD
    case 5:
      return 0x01;  // ESTAB
    case 6:
      return 0x04;  // FIN_WAIT1
    case 7:
      return 0x05;  // FIN_WAIT2
    case 8:
      return 0x08;  // CLOSE_WAIT
    case 9:
      return 0x0b;  // CLOSING
    case 10:
      return 0x09;  // LAST_ACK
    case 11:
      return 0x06;  // TIME_WAIT
    default:
      return 0x07;  // CLOSED, DELETE_TCB, anything new
  }
}

static uint16_t nt_port(uint32_t p) {
  return (uint16_t)(((p & 0xff) << 8) | ((p >> 8) & 0xff));
}

static void add_row(uint8_t proto, uint8_t family, uint8_t state, uint32_t pid,
                    const void *laddr, uint16_t lport, const void *raddr,
                    uint16_t rport) {
  if (g_nrows == g_caprows) {
    int cap = g_caprows ? g_caprows * 2 : 1024;
    struct row *grown = realloc(g_rows, cap * sizeof *grown);
    if (!grown)
      return;
    g_rows = grown;
    g_caprows = cap;
  }
  struct row *r = &g_rows[g_nrows];
  memset(r, 0, sizeof *r);
  r->proto = proto;
  r->family = family;
  r->state = state;
  r->pid = pid;
  r->lport = lport;
  r->rport = rport;
  memcpy(r->laddr, laddr, family == 4 ? 4 : 16);
  if (raddr)
    memcpy(r->raddr, raddr, family == 4 ? 4 : 16);
  r->inode =
      pfs_net_inode(proto, family, pid, lport, rport, r->laddr, r->raddr);
  g_nrows++;
}

// A socket's identity as its inode number. The remote end is in it too: one
// listening process can hold many connections from the same local port, and
// they are different sockets. Shared with the fd machinery so a descriptor
// in our own fd table joins up with the row the tables report for it.
uint64_t pfs_net_inode(uint8_t proto, uint8_t family, uint32_t pid,
                       uint16_t lport, uint16_t rport, const uint8_t laddr[16],
                       const uint8_t raddr[16]) {
  uint64_t h = fnv(&proto, 1, 0xcbf29ce484222325ull);
  h = fnv(&family, 1, h);
  h = fnv(&pid, 4, h);
  h = fnv(&lport, 2, h);
  h = fnv(&rport, 2, h);
  h = fnv(laddr, 16, h);
  h = fnv(raddr, 16, h);
  h &= 0x7fffffffffffull;  // stays inside what a u64 parse takes
  return h ? h : 1;
}

struct nt_tcp4 {
  uint32_t state, laddr, lport, raddr, rport, pid;
};
struct nt_tcp6 {
  uint8_t laddr[16];
  uint32_t lscope, lport;
  uint8_t raddr[16];
  uint32_t rscope, rport, state, pid;
};
struct nt_udp4 {
  uint32_t laddr, lport, pid;
};
struct nt_udp6 {
  uint8_t laddr[16];
  uint32_t lscope, lport, pid;
};

static void *fetch(GetExtTableF f, uint32_t af, uint32_t cls) {
  if (!f)
    return 0;
  uint32_t size = 0;
  f(0, &size, 0, af, cls, 0);
  for (int tries = 0; size && tries < 4; tries++) {
    size += size / 4;
    void *buf = malloc(size);
    if (!buf)
      return 0;
    uint32_t rc = f(buf, &size, 0, af, cls, 0);
    if (!rc)
      return buf;
    free(buf);
    if (rc != 122)
      return 0;  // ERROR_INSUFFICIENT_BUFFER
  }
  return 0;
}

static void own_udp(void);

static void net_refresh_locked(bool force) {
  int64_t t = pfs_now_ms();
  if (!force && g_net_ms && t - g_net_ms < NET_REFRESH_MS)
    return;

  GetExtTableF tcp =
      (GetExtTableF)pfs_sym(u"iphlpapi.dll", "GetExtendedTcpTable");
  GetExtTableF udp =
      (GetExtTableF)pfs_sym(u"iphlpapi.dll", "GetExtendedUdpTable");
  void *b;
  static const uint8_t zero[16] = {0};

  g_nrows = 0;
  if ((b = fetch(tcp, NT_AF_INET, TCP_TABLE_OWNER_PID_ALL))) {
    uint32_t n = *(uint32_t *)b;
    struct nt_tcp4 *r = (struct nt_tcp4 *)((char *)b + 4);
    for (uint32_t i = 0; i < n; i++)
      add_row(0, 4, tcp_state_to_linux(r[i].state), r[i].pid, &r[i].laddr,
              nt_port(r[i].lport), &r[i].raddr, nt_port(r[i].rport));
    free(b);
  }
  if ((b = fetch(tcp, NT_AF_INET6, TCP_TABLE_OWNER_PID_ALL))) {
    uint32_t n = *(uint32_t *)b;
    struct nt_tcp6 *r = (struct nt_tcp6 *)((char *)b + 4);
    for (uint32_t i = 0; i < n; i++)
      add_row(0, 6, tcp_state_to_linux(r[i].state), r[i].pid, r[i].laddr,
              nt_port(r[i].lport), r[i].raddr, nt_port(r[i].rport));
    free(b);
  }
  if ((b = fetch(udp, NT_AF_INET, UDP_TABLE_OWNER_PID))) {
    uint32_t n = *(uint32_t *)b;
    struct nt_udp4 *r = (struct nt_udp4 *)((char *)b + 4);
    for (uint32_t i = 0; i < n; i++)
      add_row(1, 4, 0x07, r[i].pid, &r[i].laddr, nt_port(r[i].lport), zero, 0);
    free(b);
  }
  if ((b = fetch(udp, NT_AF_INET6, UDP_TABLE_OWNER_PID))) {
    uint32_t n = *(uint32_t *)b;
    struct nt_udp6 *r = (struct nt_udp6 *)((char *)b + 4);
    for (uint32_t i = 0; i < n; i++)
      add_row(1, 6, 0x07, r[i].pid, r[i].laddr, nt_port(r[i].lport), zero, 0);
    free(b);
  }
  own_udp();
  g_net_ms = pfs_now_ms();
}

// an inet socket's two ends, as getsockname() and getpeername() say
static void sock_ends(int fd, uint8_t laddr[16], uint16_t *lport,
                      uint8_t raddr[16], uint16_t *rport) {
  struct sockaddr_storage ss;
  uint32_t sl;
  memset(laddr, 0, 16);
  memset(raddr, 0, 16);
  *lport = *rport = 0;
  for (int peer = 0; peer < 2; peer++) {
    sl = sizeof ss;
    if ((peer ? getpeername : getsockname)(fd, (struct sockaddr *)&ss, &sl))
      continue;
    uint8_t *a = peer ? raddr : laddr;
    uint16_t *port = peer ? rport : lport;
    if (ss.ss_family == AF_INET) {
      struct sockaddr_in *in = (struct sockaddr_in *)&ss;
      memcpy(a, &in->sin_addr, 4);
      *port = ntohs(in->sin_port);
    } else if (ss.ss_family == AF_INET6) {
      struct sockaddr_in6 *in = (struct sockaddr_in6 *)&ss;
      memcpy(a, &in->sin6_addr, 16);
      *port = ntohs(in->sin6_port);
    }
  }
}

// the udp table has no remote end: this process's own sockets get theirs
// from the descriptor, and a connected one shows established, as on linux
static void own_udp(void) {
  int e = errno;
  uint32_t me = pfs_self_pid();
  int n = __get_pib()->fds.n;
  for (int fd = 0; fd < n; fd++) {
    struct Fd *f = __get_pib()->fds.p + fd;
    if (f->kind != kFdSocket || f->type != SOCK_DGRAM ||
        (f->family != AF_INET && f->family != AF_INET6))
      continue;
    uint8_t family = f->family == AF_INET6 ? 6 : 4;
    uint8_t laddr[16], raddr[16];
    uint16_t lport, rport;
    sock_ends(fd, laddr, &lport, raddr, &rport);
    for (int i = 0; i < g_nrows; i++) {
      struct row *r = &g_rows[i];
      if (r->proto != 1 || r->family != family || r->pid != me ||
          r->lport != lport || memcmp(r->laddr, laddr, family == 4 ? 4 : 16))
        continue;
      memcpy(r->raddr, raddr, 16);
      r->rport = rport;
      if (rport)
        r->state = 0x01;
      r->inode = pfs_net_inode(1, family, me, lport, rport, r->laddr, r->raddr);
      break;
    }
  }
  errno = e;
}

// linux pads the ipv4 lines of these files to a fixed width
static void line_pad(struct pfs_buf *b, size_t start, size_t width) {
  while (b->n - start < width)
    pfs_put(b, " ", 1);
}

// /proc/net/unix: the unix sockets of this process, which is what the
// descriptor table can see. linux's state is connected (it has a peer)
// or not, whatever the type
static void net_unix(struct pfs_buf *b) {
  pfs_printf(b, "Num       RefCount Protocol Flags    Type St Inode Path\n");
  int e = errno;
  int n = __get_pib()->fds.n;
  for (int fd = 0; fd < n; fd++) {
    struct Fd *f = __get_pib()->fds.p + fd;
    if (!((f->kind == kFdSocket && f->family == AF_UNIX) || __sockpair_nt(f)))
      continue;
    int type = f->type & 0xff;
    struct sockaddr_un un;
    uint32_t ul = sizeof(un);
    bool named = !getsockname(fd, (struct sockaddr *)&un, &ul) &&
                 ul > offsetof(struct sockaddr_un, sun_path);
    struct sockaddr_storage peer;
    uint32_t pl = sizeof(peer);
    bool conn = __sockpair_nt(f) || !getpeername(fd, (struct sockaddr *)&peer, &pl);
    bool listening = f->listening;
    int st = conn && !listening ? 3 : 1;
    struct stat s;
    unsigned long long ino = !fstat(fd, &s) ? s.st_ino : 0;
    pfs_printf(b, "%016llx: %08X %08X %08X %04X %02X %llu", ino,
               listening ? 2 : 1, 0, listening ? 0x10000 : 0, type, st, ino);
    if (named) {
      size_t plen = ul - offsetof(struct sockaddr_un, sun_path);
      if (un.sun_path[0]) {
        pfs_printf(b, " %s", un.sun_path);
      } else if (plen > 1) {
        pfs_put(b, " @", 2);
        pfs_put(b, un.sun_path + 1, strnlen(un.sun_path + 1, plen - 1));
      }
    }
    pfs_put(b, "\n", 1);
  }
  errno = e;
}

// Linux prints an address as the %08X of each 4-byte group read in host
// order, which on a little-endian machine reverses each group.
static void emit_addr(struct pfs_buf *b, const uint8_t *a, int family) {
  int groups = family == 4 ? 1 : 4;
  for (int g = 0; g < groups; g++)
    for (int i = 3; i >= 0; i--)
      pfs_printf(b, "%02X", a[g * 4 + i]);
}

static bool gen_net_dev(struct pfs_buf *b);
static void gen_net_route(struct pfs_buf *b);
static void gen_net_arp(struct pfs_buf *b);
static void gen_net_snmp(struct pfs_buf *b);

bool pfs_gen_net_file(struct pfs_buf *b, const char *name) {
  if (IsXnuSilicon())
    return pfs_xnu_gen_net_file(b, name);
  uint8_t proto, family;
  if (!strcmp(name, "dev"))
    return gen_net_dev(b);
  if (!strcmp(name, "route"))
    return gen_net_route(b), true;
  if (!strcmp(name, "arp"))
    return gen_net_arp(b), true;
  if (!strcmp(name, "snmp"))
    return gen_net_snmp(b), true;
  if (!strcmp(name, "unix"))
    return net_unix(b), true;
  if (!strcmp(name, "tcp"))
    proto = 0, family = 4;
  else if (!strcmp(name, "tcp6"))
    proto = 0, family = 6;
  else if (!strcmp(name, "udp"))
    proto = 1, family = 4;
  else if (!strcmp(name, "udp6"))
    proto = 1, family = 6;
  else
    return false;

  // what this process just did is in the table: it's read again
  pthread_mutex_lock(&g_net_lock);
  net_refresh_locked(true);
  struct pfs_buf text = {0}, *t = &text;
  bool tcp = !proto, v6 = family == 6;
  size_t start = t->n;
  if (v6)
    pfs_printf(t, "  sl  local_address                         remote_address"
                  "                        st tx_queue rx_queue tr tm->when "
                  "retrnsmt   uid  timeout inode%s",
               tcp ? "" : " ref pointer drops");
  else if (tcp)
    pfs_printf(t, "  sl  local_address rem_address   st tx_queue rx_queue "
                  "tr tm->when retrnsmt   uid  timeout inode");
  else
    pfs_printf(t, "   sl  local_address rem_address   st tx_queue rx_queue "
                  "tr tm->when retrnsmt   uid  timeout inode ref pointer "
                  "drops");
  if (!v6)
    line_pad(t, start, tcp ? 149 : 127);
  pfs_put(t, "\n", 1);
  uint32_t me = pfs_self_pid();
  unsigned uid = geteuid();
  int sl = 0;
  // linux lists the listeners first
  for (int pass = 0; pass < (tcp ? 2 : 1); pass++)
    for (int i = 0; i < g_nrows; i++) {
      struct row *r = &g_rows[i];
      if (r->proto != proto || r->family != family)
        continue;
      if (tcp && (pass == 0) != (r->state == 0x0a))
        continue;
      start = t->n;
      pfs_printf(t, tcp ? "%4d: " : "%5d: ", sl++);
      emit_addr(t, r->laddr, family);
      pfs_printf(t, ":%04X ", r->lport);
      emit_addr(t, r->raddr, family);
      pfs_printf(t,
                 ":%04X %02X 00000000:00000000 00:00000000 00000000 %5u"
                 "        0 %llu 1 0000000000000000 0 0 0 0 0",
                 r->rport, r->state, r->pid == me ? uid : 0,
                 (unsigned long long)r->inode);
      if (!v6)
        line_pad(t, start, tcp ? 149 : 127);
      pfs_put(t, "\n", 1);
    }
  bool ok = !t->oom;
  if (ok)
    pfs_put(b, t->p, t->n);
  pfs_buf_free(t);
  pthread_mutex_unlock(&g_net_lock);
  return ok;
}

int pfs_net_fds_of(uint32_t pid, uint64_t **out) {
  *out = 0;
  if (IsXnuSilicon())
    return 0;  // no socket table source wired up yet
  pthread_mutex_lock(&g_net_lock);
  net_refresh_locked(false);
  int n = 0;
  for (int i = 0; i < g_nrows; i++)
    if (g_rows[i].pid == pid)
      n++;
  uint64_t *inodes = n ? malloc(n * sizeof *inodes) : 0;
  if (inodes) {
    int k = 0;
    for (int i = 0; i < g_nrows; i++)
      if (g_rows[i].pid == pid)
        inodes[k++] = g_rows[i].inode;
  } else {
    n = 0;
  }
  pthread_mutex_unlock(&g_net_lock);
  *out = inodes;
  return n;
}

// ---------------------------------------------------------------------------
// /proc/net/dev. Two sources joined on the interface index: the adapter list
// (GetAdaptersAddresses) says which interfaces are real -- the raw interface
// table is padded with one shadow row per NDIS filter driver -- and carries
// the FriendlyName cosmo's interface naming is based on; the interface table
// (GetIfTable2) carries the 64-bit counters. Row layout facts are from a
// probe, not headers: rows are 1352 bytes, and the trailing block is 18
// 64-bit counters preceded by the two link speeds, so InOctets sits at
// row+1208. Byte and packet counters are real; the merge/fifo/frame columns
// have no NT equivalent and read 0.

#define IF_ROW2_SIZE      1352
#define IF_ROW2_INDEX     8     // InterfaceIndex (u32)
#define IF_ROW2_INOCTETS  1208  // then 8 more u64s of In-counters
#define IF_ROW2_OUTOCTETS 1280

typedef uint32_t(__msabi *GetIfTable2F)(void **);
typedef void(__msabi *FreeMibTableF)(void *);

static const char *if_row_of(const char *tab, uint32_t index) {
  uint32_t n = *(const uint32_t *)tab;
  for (uint32_t i = 0; i < n; i++) {
    const char *row = tab + 8 + (size_t)i * IF_ROW2_SIZE;
    if (*(const uint32_t *)(row + IF_ROW2_INDEX) == index)
      return row;
  }
  return 0;
}

// cosmo's spelling of an NT interface name: FriendlyName with non-name
// characters replaced, cut to IFNAMSIZ-2 (see shim/ifname.c)
static void if_name(char *out, const uint16_t *friendly) {
  int i = 0;
  for (; i < 14 && friendly && friendly[i]; i++) {
    unsigned c = friendly[i];
    out[i] = ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '.')
                 ? (char)c
                 : '_';
  }
  out[i] = 0;
}

static int ifstats_fetch(struct pfs_ifstat *out, int cap) {
  static GetIfTable2F table2;
  static FreeMibTableF freetab;
  if (!table2) {
    table2 = (GetIfTable2F)pfs_sym(u"iphlpapi.dll", "GetIfTable2");
    freetab = (FreeMibTableF)pfs_sym(u"iphlpapi.dll", "FreeMibTable");
  }
  if (!table2 || !freetab)
    return 0;

  uint32_t size = 0;
  GetAdaptersAddresses(0 /* AF_UNSPEC */, 0x8f /* skip everything */, 0, 0,
                       &size);
  if (!size)
    return 0;
  struct NtIpAdapterAddresses *aa = malloc(size);
  if (!aa)
    return 0;
  if (GetAdaptersAddresses(0, 0x8f, 0, aa, &size)) {
    free(aa);
    return 0;
  }
  void *tab = 0;
  if (table2(&tab) || !tab) {
    free(aa);
    return 0;
  }

  int n = 0;
  for (struct NtIpAdapterAddresses *p = aa; p && n < cap; p = p->Next) {
    const char *row = if_row_of(tab, p->IfIndex);
    if (!row)
      continue;
    const uint64_t *in = (const uint64_t *)(row + IF_ROW2_INOCTETS);
    const uint64_t *outc = (const uint64_t *)(row + IF_ROW2_OUTOCTETS);
    // [0] octets [1] ucast pkts [2] nucast pkts [3] discards [4] errors
    struct pfs_ifstat *s = &out[n++];
    if_name(s->name, p->FriendlyName);
    s->index = p->IfIndex;
    s->rx_bytes = in[0];
    s->rx_pkts = in[1] + in[2];
    s->rx_drop = in[3];
    s->rx_errs = in[4];
    s->tx_bytes = outc[0];
    s->tx_pkts = outc[1] + outc[2];
    s->tx_drop = outc[3];
    s->tx_errs = outc[4];
    s->mtu = p->Mtu;
    s->up = p->OperStatus == 1;  // kNtIfOperStatusUp
    s->maclen = p->PhysicalAddressLength > 8 ? 8 : p->PhysicalAddressLength;
    memcpy(s->mac, p->PhysicalAddress, sizeof s->mac);
    s->speed_mbps = p->TransmitLinkSpeed / 1000000;
  }
  freetab(tab);
  free(aa);
  return n;
}

// the counters as of the last NET_REFRESH_MS window; GetIfTable2 plus
// GetAdaptersAddresses is most of a millisecond, and /proc/net/dev and
// the /sys/class/net statistics files are read per interface per refresh
int pfs_net_ifstats(struct pfs_ifstat *out, int cap) {
  if (IsXnuSilicon())
    return pfs_xnu_ifstats(out, cap);
  static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
  static struct pfs_ifstat ifs[32];
  static int nifs;
  static int64_t ms;
  pthread_mutex_lock(&lock);
  int64_t t = pfs_now_ms();
  if (!ms || t - ms >= NET_REFRESH_MS) {
    nifs = ifstats_fetch(ifs, 32);
    ms = t;
  }
  int n = nifs < cap ? nifs : cap;
  memcpy(out, ifs, n * sizeof(*out));
  pthread_mutex_unlock(&lock);
  return n;
}

static bool gen_net_dev(struct pfs_buf *b) {
  struct pfs_ifstat ifs[32];
  int n = pfs_net_ifstats(ifs, 32);
  if (!n)
    return false;
  pfs_printf(b, "Inter-|   Receive                                       "
                "         |  Transmit\n"
                " face |bytes    packets errs drop fifo frame compressed "
                "multicast|bytes    packets errs drop fifo colls carrier "
                "compressed\n");
  for (int i = 0; i < n; i++) {
    struct pfs_ifstat *s = &ifs[i];
    pfs_printf(b,
               "%6s: %7llu %7llu %4llu %4llu    0     0          0     "
               "    0 %8llu %7llu %4llu %4llu    0     0       0        "
               "  0\n",
               s->name, (unsigned long long)s->rx_bytes,
               (unsigned long long)s->rx_pkts, (unsigned long long)s->rx_errs,
               (unsigned long long)s->rx_drop, (unsigned long long)s->tx_bytes,
               (unsigned long long)s->tx_pkts, (unsigned long long)s->tx_errs,
               (unsigned long long)s->tx_drop);
  }
  return true;
}

// ---------------------------------------------------------------------------
// /proc/net/route, arp and snmp, out of the IPv4 tables and counters (the
// Linux files are IPv4 only as well). The legacy table calls are used
// since their rows are plain arrays of u32: MIB_IPFORWARDROW is 14 of
// them, MIB_IPNETROW is index, address length, 8 address bytes, address
// and type; a table is a u32 count followed by its rows.

typedef uint32_t(__msabi *GetTableF)(void *, uint32_t *, int32_t);
typedef uint32_t(__msabi *GetStatsExF)(void *, uint32_t);

static void *fetch_table(const char *name) {
  GetTableF f = (GetTableF)pfs_sym(u"iphlpapi.dll", name);
  if (!f)
    return 0;
  uint32_t size = 0;
  f(0, &size, 0);
  for (int tries = 0; size && tries < 4; tries++) {
    size += size / 4 + 64;
    void *buf = malloc(size);
    if (!buf)
      return 0;
    uint32_t rc = f(buf, &size, 1);
    if (!rc)
      return buf;
    free(buf);
    if (rc != 122)
      return 0;  // ERROR_INSUFFICIENT_BUFFER
  }
  return 0;
}

// cosmo's name of the interface the host numbers `index`
static void if_name_of(uint32_t index, char *out, size_t n) {
  struct pfs_ifstat ifs[32];
  int k = pfs_net_ifstats(ifs, 32);
  for (int i = 0; i < k; i++) {
    if (ifs[i].index == index) {
      snprintf(out, n, "%s", ifs[i].name);
      return;
    }
  }
  snprintf(out, n, "if%u", index);
}

// the kernel pads every line of this file to 127 columns
static void pad_line(struct pfs_buf *b, size_t from) {
  size_t len = b->n - from;
  while (len++ < 127)
    pfs_put(b, " ", 1);
  pfs_put(b, "\n", 1);
}

// Addresses print as the %08X of the network-order bytes read as one
// host-order word, which is how NT stores them in the row already.
static void gen_net_route(struct pfs_buf *b) {
  size_t from = b->n;
  pfs_printf(b, "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\t"
                "Mask\t\tMTU\tWindow\tIRTT");
  pad_line(b, from);
  uint32_t *t = fetch_table("GetIpForwardTable");
  if (!t)
    return;
  uint32_t n = t[0];
  for (uint32_t i = 0; i < n; i++) {
    const uint32_t *r = t + 1 + i * 14;
    uint32_t dest = r[0], mask = r[1], nexthop = r[3], ifindex = r[4];
    uint32_t type = r[5], metric = r[9];
    unsigned flags = 1;  // RTF_UP
    if (type == 4)       // MIB_IPROUTE_TYPE_INDIRECT: through a gateway
      flags |= 2;
    if (mask == 0xffffffffu)
      flags |= 4;  // RTF_HOST
    char name[16];
    if_name_of(ifindex, name, sizeof name);
    from = b->n;
    pfs_printf(b, "%s\t%08X\t%08X\t%04X\t0\t0\t%u\t%08X\t0\t0\t0", name, dest,
               type == 4 ? nexthop : 0, flags, metric, mask);
    pad_line(b, from);
  }
  free(t);
}

// Resolved unicast neighbors only: Linux's table has no multicast or
// broadcast rows, which NT lists as static entries.
static void gen_net_arp(struct pfs_buf *b) {
  pfs_printf(b, "IP address       HW type     Flags       HW address       "
                "     Mask     Device\n");
  uint32_t *t = fetch_table("GetIpNetTable");
  if (!t)
    return;
  uint32_t n = t[0];
  for (uint32_t i = 0; i < n; i++) {
    const uint8_t *r = (const uint8_t *)(t + 1) + i * 24;
    uint32_t ifindex, physlen, addr, type;
    memcpy(&ifindex, r, 4);
    memcpy(&physlen, r + 4, 4);
    memcpy(&addr, r + 16, 4);
    memcpy(&type, r + 20, 4);
    const uint8_t *mac = r + 8;
    const uint8_t *ip = (const uint8_t *)&addr;
    if (type == 2)  // MIB_IPNET_TYPE_INVALID
      continue;
    if ((ip[0] & 0xf0) == 0xe0 || addr == 0xffffffffu)
      continue;
    if (physlen == 6 && mac[0] == 0xff && mac[1] == 0xff && mac[2] == 0xff &&
        mac[3] == 0xff && mac[4] == 0xff && mac[5] == 0xff)
      continue;
    unsigned flags = physlen ? 0x2 : 0;  // ATF_COM
    if (type == 4)                       // MIB_IPNET_TYPE_STATIC
      flags |= 0x4;                      // ATF_PERM
    char ipstr[16], hw[18], name[16];
    snprintf(ipstr, sizeof ipstr, "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
    snprintf(hw, sizeof hw, "%02x:%02x:%02x:%02x:%02x:%02x",
             physlen > 0 ? mac[0] : 0, physlen > 1 ? mac[1] : 0,
             physlen > 2 ? mac[2] : 0, physlen > 3 ? mac[3] : 0,
             physlen > 4 ? mac[4] : 0, physlen > 5 ? mac[5] : 0);
    if_name_of(ifindex, name, sizeof name);
    pfs_printf(b, "%-16s 0x%-10x0x%-10x%s     *        %s\n", ipstr, 1, flags,
               hw, name);
  }
  free(t);
}

// The four protocol counter blocks, each a run of u32s in MIB order:
// MIB_IPSTATS has 23, MIB_TCPSTATS 15, MIB_UDPSTATS 5, and MIB_ICMP_EX is
// two of {messages, errors, 256 per-type counts}, in then out.
static void gen_net_snmp(struct pfs_buf *b) {
  uint32_t ip[32] = {0}, tcp[32] = {0}, udp[32] = {0};
  static uint32_t icmp[2 * 258];  // under pc_lock
  memset(icmp, 0, sizeof icmp);
  GetStatsExF f;
  if ((f = (GetStatsExF)pfs_sym(u"iphlpapi.dll", "GetIpStatisticsEx")))
    f(ip, 2 /* AF_INET */);
  if ((f = (GetStatsExF)pfs_sym(u"iphlpapi.dll", "GetTcpStatisticsEx")))
    f(tcp, 2);
  if ((f = (GetStatsExF)pfs_sym(u"iphlpapi.dll", "GetUdpStatisticsEx")))
    f(udp, 2);
  if ((f = (GetStatsExF)pfs_sym(u"iphlpapi.dll", "GetIcmpStatisticsEx")))
    f(icmp, 2);
  const uint32_t *in = icmp, *out = icmp + 258;

  pfs_printf(b, "Ip: Forwarding DefaultTTL InReceives InHdrErrors "
                "InAddrErrors ForwDatagrams InUnknownProtos InDiscards "
                "InDelivers OutRequests OutDiscards OutNoRoutes ReasmTimeout "
                "ReasmReqds ReasmOKs ReasmFails FragOKs FragFails FragCreates "
                "OutTransmits\n");
  pfs_printf(b, "Ip: %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u "
                "%u\n",
             ip[0], ip[1], ip[2], ip[3], ip[4], ip[5], ip[6], ip[7], ip[8],
             ip[9], ip[11], ip[12], ip[13], ip[14], ip[15], ip[16], ip[17],
             ip[18], ip[19], ip[9] + ip[5]);
  pfs_printf(b, "Icmp: InMsgs InErrors InCsumErrors InDestUnreachs "
                "InTimeExcds InParmProbs InSrcQuenchs InRedirects InEchos "
                "InEchoReps InTimestamps InTimestampReps InAddrMasks "
                "InAddrMaskReps OutMsgs OutErrors OutRateLimitGlobal "
                "OutRateLimitHost OutDestUnreachs OutTimeExcds OutParmProbs "
                "OutSrcQuenchs OutRedirects OutEchos OutEchoReps OutTimestamps "
                "OutTimestampReps OutAddrMasks OutAddrMaskReps\n");
  pfs_printf(b, "Icmp: %u %u 0 %u %u %u %u %u %u %u %u %u %u %u %u %u 0 0 %u "
                "%u %u %u %u %u %u %u %u %u %u\n",
             in[0], in[1], in[2 + 3], in[2 + 11], in[2 + 12], in[2 + 4],
             in[2 + 5], in[2 + 8], in[2 + 0], in[2 + 13], in[2 + 14],
             in[2 + 17], in[2 + 18], out[0], out[1], out[2 + 3], out[2 + 11],
             out[2 + 12], out[2 + 4], out[2 + 5], out[2 + 8], out[2 + 0],
             out[2 + 13], out[2 + 14], out[2 + 17], out[2 + 18]);
  bool any = false;
  for (int t = 0; t < 256; t++)
    any |= in[2 + t] || out[2 + t];
  if (any) {
    pfs_printf(b, "IcmpMsg:");
    for (int t = 0; t < 256; t++) {
      if (in[2 + t])
        pfs_printf(b, " InType%d", t);
      if (out[2 + t])
        pfs_printf(b, " OutType%d", t);
    }
    pfs_printf(b, "\nIcmpMsg:");
    for (int t = 0; t < 256; t++) {
      if (in[2 + t])
        pfs_printf(b, " %u", in[2 + t]);
      if (out[2 + t])
        pfs_printf(b, " %u", out[2 + t]);
    }
    pfs_printf(b, "\n");
  }
  pfs_printf(b, "Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens "
                "PassiveOpens AttemptFails EstabResets CurrEstab InSegs "
                "OutSegs RetransSegs InErrs OutRsts InCsumErrors\n");
  pfs_printf(b, "Tcp: %u %u %u %d %u %u %u %u %u %u %u %u %u %u 0\n", tcp[0],
             tcp[1], tcp[2], (int)tcp[3], tcp[4], tcp[5], tcp[6], tcp[7],
             tcp[8], tcp[9], tcp[10], tcp[11], tcp[12], tcp[13]);
  pfs_printf(b, "Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors "
                "SndbufErrors InCsumErrors IgnoredMulti MemErrors\n");
  pfs_printf(b, "Udp: %u %u %u %u 0 0 0 0 0\n", udp[0], udp[1], udp[2],
             udp[3]);
  pfs_printf(b, "UdpLite: InDatagrams NoPorts InErrors OutDatagrams "
                "RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti "
                "MemErrors\nUdpLite: 0 0 0 0 0 0 0 0 0\n");
}
