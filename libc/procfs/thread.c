#include "libc/intrin/weaken.h"
#include "libc/intrin/dll.h"
#include "libc/procfs/internal.h"
#include "libc/runtime/runtime.h"
#include "libc/thread/posixthread.internal.h"
#include "libc/sock/ifaddrs.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/sock/struct/sockaddr6.h"
#include "libc/sock/ifaddrs.h"
#include "libc/sock/sock.h"
#include "libc/sock/ifname.h"
#include "libc/sysv/consts/af.h"
#include "libc/dce.h"
#include "libc/calls/calls.h"
#include "libc/intrin/atomic.h"
#include "libc/calls/internal.h"

__static_yoink("__ioacct");

// What the runtime itself knows for the tree: this process's threads
// by the ids gettid() gives them, their names as task/<tid>/comm shows
// and sets them, the auxiliary vector the program started with, and
// the few files whose text is the same on every host.

// This process's thread ids, the main thread's (the pid) first, malloc'd
// into *out; the caller frees them.
int pfs_self_tids(uint32_t **out) {
  int n = 0, cap = 16;
  uint32_t *tids = malloc(cap * sizeof *tids);
  if (!tids) {
    *out = 0;
    return 0;
  }
  tids[n++] = (uint32_t)getpid();
  _pthread_lock();
  for (struct Dll *e = dll_first(_pthread_list); e;
       e = dll_next(_pthread_list, e)) {
    struct PosixThread *pt = POSIXTHREAD_CONTAINER(e);
    uint32_t tid = (uint32_t)_pthread_tid(pt);
    if (!tid || tid == tids[0])
      continue;
    // a thread on its way out is gone from the task directory
    if (atomic_load_explicit(&pt->pt_status, memory_order_acquire) >=
        kPosixThreadTerminated)
      continue;
    bool dup = false;
    for (int i = 1; i < n && !dup; i++)
      dup = tids[i] == tid;
    if (dup)
      continue;
    if (n == cap) {
      uint32_t *grown = realloc(tids, cap * 2 * sizeof *tids);
      if (!grown)
        break;
      tids = grown;
      cap *= 2;
    }
    tids[n++] = tid;
  }
  _pthread_unlock();
  *out = tids;
  return n;
}

// the PosixThread of one of our threads; tid 0 is the main thread. the
// pthread lock is held by the caller
static struct PosixThread *thread_of(uint32_t tid) {
  if (!tid)
    return &_pthread_static;
  for (struct Dll *e = dll_first(_pthread_list); e;
       e = dll_next(_pthread_list, e)) {
    struct PosixThread *pt = POSIXTHREAD_CONTAINER(e);
    if ((uint32_t)_pthread_tid(pt) == tid)
      return pt;
  }
  return 0;
}

// The name a thread of ours was given with pthread_setname_np(),
// prctl(PR_SET_NAME) or a write to its comm; false when it has none
// yet, in which case linux shows the process's.
bool pfs_thread_name(uint32_t tid, char *buf, size_t n) {
  bool ok = false;
  _pthread_lock();
  struct PosixThread *pt = thread_of(tid);
  if (pt && pt->pt_name[0]) {
    strlcpy(buf, pt->pt_name, n);
    ok = true;
  }
  _pthread_unlock();
  return ok;
}

// a thread's own facts for its status and io files: the signals
// tgkill() sent it, of which the pending ones are its SigPnd (on windows
// the ones pending for it alone), its no_new_privs, and what it read and
// wrote
bool pfs_thread_facts(uint32_t tid, uint64_t *selfpnd, uint64_t io[4],
                      bool *nnp) {
  bool ok = false;
  _pthread_lock();
  struct PosixThread *pt = thread_of(tid);
  if (pt) {
    *selfpnd = IsWindows() && pt->tib ? atomic_load(&pt->tib->tib_sigpending)
                                      : pt->pt_selfpnd;
    *nnp = pt->pt_nnp || (_weaken(__nnp_inherited) && *_weaken(__nnp_inherited));
    for (int i = 0; i < 4; ++i)
      io[i] = pt->pt_io[i];
    ok = true;
  }
  _pthread_unlock();
  return ok;
}

// the process's io counts: its threads' and what exited ones left
void pfs_self_io(uint64_t io[4]) {
  for (int i = 0; i < 4; ++i)
    io[i] = atomic_load_explicit(&_pthread_io_retired[i], memory_order_relaxed);
  _pthread_lock();
  for (struct Dll *e = dll_first(_pthread_list); e;
       e = dll_next(_pthread_list, e)) {
    struct PosixThread *pt = POSIXTHREAD_CONTAINER(e);
    for (int i = 0; i < 4; ++i)
      io[i] += pt->pt_io[i];
  }
  _pthread_unlock();
}

// A write to /proc/<pid>/task/<tid>/comm (tid 0 for /proc/<pid>/comm):
// linux keeps 15 bytes of it, and lets a process name only its own
// threads (EINVAL otherwise). 0 or -errno.
int pfs_comm_write(uint32_t pid, uint32_t tid, const char *text, size_t n) {
  if (pid != pfs_self_pid())
    return -EINVAL;
  char name[16];
  if (n > 15)
    n = 15;
  memcpy(name, text, n);
  name[n] = 0;
  _pthread_lock();
  struct PosixThread *pt = thread_of(tid);
  if (!pt) {
    _pthread_unlock();
    return -ESRCH;
  }
  bool self = pt == _pthread_self();
  if (!self)
    strlcpy(pt->pt_name, name, sizeof pt->pt_name);
  _pthread_unlock();
  // the kernel's copy follows for the calling thread, which is the
  // only one it will name
  if (self)
    pthread_setname_np(pthread_self(), name);
  return 0;
}

// /proc/<pid>/auxv: the vector as the loader left it, up to AT_NULL
void pfs_gen_auxv(struct pfs_buf *b) {
  unsigned long *p = __auxv;
  for (; p && p[0]; p += 2)
    pfs_put(b, p, 2 * sizeof *p);
  unsigned long end[2] = {0, 0};
  pfs_put(b, end, sizeof end);
}

// /proc/devices: the character and block majors a linux box has
void pfs_gen_devices(struct pfs_buf *b) {
  pfs_printf(b,
             "Character devices:\n"
             "  1 mem\n"
             "  4 /dev/vc/0\n"
             "  4 tty\n"
             "  5 /dev/tty\n"
             "  5 /dev/console\n"
             "  5 /dev/ptmx\n"
             "  7 vcs\n"
             " 10 misc\n"
             " 13 input\n"
             "128 ptm\n"
             "136 pts\n"
             "\n"
             "Block devices:\n"
             "  7 loop\n"
             "  8 sd\n"
             "259 blkext\n");
}

// /proc/<pid>/ns: every process is in the one set of namespaces, so
// the links name the inodes linux gives its initial ones
static const struct {
  const char *name;
  unsigned long ino;
  int flag;  // its CLONE_NEW*
} kNs[] = {
    {"cgroup", 4026531835, 0x02000000},
    {"ipc", 4026531839, 0x08000000},
    {"mnt", 4026531841, 0x00020000},
    {"net", 4026531840, 0x40000000},
    {"pid", 4026531836, 0x20000000},
    {"pid_for_children", 4026531836, 0x20000000},
    {"time", 4026531834, 0x00000080},
    {"time_for_children", 4026531834, 0x00000080},
    {"user", 4026531837, 0x10000000},
    {"uts", 4026531838, 0x04000000},
};

const char *pfs_ns_name(int i) {
  return i >= 0 && i < (int)ARRAYLEN(kNs) ? kNs[i].name : 0;
}

long pfs_ns_link(const char *name, char *buf, size_t n) {
  for (size_t i = 0; i < ARRAYLEN(kNs); i++) {
    if (strcmp(kNs[i].name, name))
      continue;
    const char *base = name;
    if (!strcmp(name, "pid_for_children"))
      base = "pid";
    if (!strcmp(name, "time_for_children"))
      base = "time";
    int len = snprintf(buf, n, "%s:[%lu]", base, kNs[i].ino);
    return len < (int)n ? len : (long)n;
  }
  return -1;
}

// the CLONE_NEW* of the namespace file of the tree `fd` has open, or 0
int __procfs_nstype(int fd) {
  char vpath[PC_PATH_MAX];
  if (!pc_fd_vpath(fd, vpath, sizeof vpath))
    return 0;
  char *slash = strrchr(vpath, '/');
  if (!slash || slash - vpath < 3 || memcmp(slash - 3, "/ns", 3))
    return 0;
  for (size_t i = 0; i < ARRAYLEN(kNs); i++)
    if (!strcmp(kNs[i].name, slash + 1))
      return kNs[i].flag;
  return 0;
}

// the children this process reaped lately: linux answers ESRCH, not
// ENOENT, for a path under their directory while the dentry lingers
static struct {
  pthread_mutex_t lock;
  uint32_t pids[64];
  int at;
} g_gone = {PTHREAD_MUTEX_INITIALIZER};

void pfs_note_gone(uint32_t pid) {
  pthread_mutex_lock(&g_gone.lock);
  g_gone.pids[g_gone.at++ % ARRAYLEN(g_gone.pids)] = pid;
  pthread_mutex_unlock(&g_gone.lock);
}

bool pfs_recently_gone(uint32_t pid) {
  bool r = false;
  if (!pid)
    return false;
  pthread_mutex_lock(&g_gone.lock);
  for (size_t i = 0; i < ARRAYLEN(g_gone.pids) && !r; i++)
    r = g_gone.pids[i] == pid;
  pthread_mutex_unlock(&g_gone.lock);
  return r;
}

// /proc/net/if_inet6: one line per ipv6 address, the address as 32 hex
// digits, then the interface index, the prefix length, the scope and
// the flags as two each, then the name
static unsigned Prefix6(const uint8_t *mask) {
  unsigned n = 0;
  for (int i = 0; i < 16; i++)
    for (int b = 7; b >= 0; b--)
      if (mask[i] & (1 << b))
        n++;
      else
        return n;
  return n;
}

static void gen_if_inet6(struct pfs_buf *b) {
  struct ifaddrs *ifa, *p;
  if (getifaddrs(&ifa))
    return;
  for (p = ifa; p; p = p->ifa_next) {
    if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET6)
      continue;
    const uint8_t *a = ((struct sockaddr_in6 *)p->ifa_addr)->sin6_addr.s6_addr;
    unsigned plen = p->ifa_netmask
                        ? Prefix6(((struct sockaddr_in6 *)p->ifa_netmask)
                                      ->sin6_addr.s6_addr)
                        : 64;
    unsigned scope = 0;
    static const uint8_t lo[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    if (!memcmp(a, lo, 16))
      scope = 0x10;
    else if (a[0] == 0xfe && (a[1] & 0xc0) == 0x80)
      scope = 0x20;
    else if (a[0] == 0xfe && (a[1] & 0xc0) == 0xc0)
      scope = 0x40;
    for (int i = 0; i < 16; i++)
      pfs_printf(b, "%02x", a[i]);
    pfs_printf(b, " %02x %02x %02x %02x %8s\n", if_nametoindex(p->ifa_name),
               plen, scope, 0x80, p->ifa_name);
  }
  freeifaddrs(ifa);
}

// /proc/net/netstat: the extended counters, all zero here
static void gen_netstat(struct pfs_buf *b) {
  pfs_printf(b,
             "TcpExt: SyncookiesSent SyncookiesRecv SyncookiesFailed "
             "EmbryonicRsts PruneCalled RcvPruned OfoPruned OutOfWindowIcmps "
             "LockDroppedIcmps ArpFilter TW TWRecycled TWKilled PAWSActive "
             "PAWSEstab DelayedACKs DelayedACKLocked DelayedACKLost "
             "ListenOverflows ListenDrops TCPHPHits TCPPureAcks TCPHPAcks "
             "TCPRenoRecovery TCPSackRecovery TCPSACKReneging TCPSACKReorder "
             "TCPRenoReorder TCPTSReorder TCPFullUndo TCPPartialUndo "
             "TCPDSACKUndo TCPLossUndo TCPLostRetransmit TCPRenoFailures "
             "TCPSackFailures TCPLossFailures TCPFastRetrans "
             "TCPSlowStartRetrans TCPTimeouts TCPLossProbes "
             "TCPLossProbeRecovery TCPRenoRecoveryFail TCPSackRecoveryFail "
             "TCPRcvCollapsed TCPDSACKOldSent TCPDSACKOfoSent TCPDSACKRecv "
             "TCPDSACKOfoRecv TCPAbortOnData TCPAbortOnClose TCPAbortOnMemory "
             "TCPAbortOnTimeout TCPAbortOnLinger TCPAbortFailed "
             "TCPMemoryPressures TCPMemoryPressuresChrono TCPSACKDiscard "
             "TCPDSACKIgnoredOld TCPDSACKIgnoredNoUndo TCPSpuriousRTOs "
             "TCPMD5NotFound TCPMD5Unexpected TCPMD5Failure TCPSackShifted "
             "TCPSackMerged TCPSackShiftFallback TCPBacklogDrop "
             "PFMemallocDrop TCPMinTTLDrop TCPDeferAcceptDrop "
             "IPReversePathFilter TCPTimeWaitOverflow TCPReqQFullDoCookies "
             "TCPReqQFullDrop TCPRetransFail TCPRcvCoalesce TCPOFOQueue "
             "TCPOFODrop TCPOFOMerge TCPChallengeACK TCPSYNChallenge "
             "TCPFastOpenActive TCPFastOpenActiveFail TCPFastOpenPassive "
             "TCPFastOpenPassiveFail TCPFastOpenListenOverflow "
             "TCPFastOpenCookieReqd TCPFastOpenBlackhole TCPSpuriousRtxHostQueues "
             "BusyPollRxPackets TCPAutoCorking TCPFromZeroWindowAdv "
             "TCPToZeroWindowAdv TCPWantZeroWindowAdv TCPSynRetrans "
             "TCPOrigDataSent TCPHystartTrainDetect TCPHystartTrainCwnd "
             "TCPHystartDelayDetect TCPHystartDelayCwnd TCPACKSkippedSynRecv "
             "TCPACKSkippedPAWS TCPACKSkippedSeq TCPACKSkippedFinWait2 "
             "TCPACKSkippedTimeWait TCPACKSkippedChallenge TCPWinProbe "
             "TCPKeepAlive TCPMTUPFail TCPMTUPSuccess TCPDelivered "
             "TCPDeliveredCE TCPAckCompressed TCPZeroWindowDrop "
             "TCPRcvQDrop TCPWqueueTooBig TCPFastOpenPassiveAltKey "
             "TcpTimeoutRehash TcpDuplicateDataRehash TCPDSACKRecvSegs "
             "TCPDSACKIgnoredDubious TCPMigrateReqSuccess "
             "TCPMigrateReqFailure\n"
             "TcpExt:");
  for (int i = 0; i < 124; i++)
    pfs_printf(b, " 0");
  pfs_printf(b,
             "\nIpExt: InNoRoutes InTruncatedPkts InMcastPkts OutMcastPkts "
             "InBcastPkts OutBcastPkts InOctets OutOctets InMcastOctets "
             "OutMcastOctets InBcastOctets OutBcastOctets InCsumErrors "
             "InNoECTPkts InECT1Pkts InECT0Pkts InCEPkts ReasmOverlaps\n"
             "IpExt:");
  for (int i = 0; i < 18; i++)
    pfs_printf(b, " 0");
  pfs_printf(b, "\n");
}

bool pfs_gen_net_extra(struct pfs_buf *b, const char *name) {
  if (!strcmp(name, "if_inet6"))
    return gen_if_inet6(b), true;
  if (!strcmp(name, "netstat"))
    return gen_netstat(b), true;
  return false;
}
