#ifndef COSMOPOLITAN_LIBC_PROCFS_INTERNAL_H_
#define COSMOPOLITAN_LIBC_PROCFS_INTERNAL_H_
#include "libc/atomic.h"
#include "libc/calls/calls.h"
#include "libc/calls/internal.h"
#include "libc/calls/struct/dirent.h"
#include "libc/calls/struct/iovec.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/struct/timespec.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/fmt/conv.h"
#include "libc/intrin/fds.h"
#include "libc/limits.h"
#include "libc/mem/alg.h"
#include "libc/mem/mem.h"
#include "libc/nt/struct/iocounters.h"
#include "libc/procfs/procfs.internal.h"
#include "libc/runtime/runtime.h"
#include "libc/runtime/sysconf.h"
#include "libc/stdio/stdio.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/at.h"
#include "libc/sysv/consts/clock.h"
#include "libc/sysv/consts/dt.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/s.h"
#include "libc/sysv/errfuns.h"
#include "libc/sysv/pib.h"
#include "libc/thread/thread.h"
COSMOPOLITAN_C_START_

// The /proc emulation, in two halves. The generators (pid.c, net.c,
// sysinfo.c, sysctl.c, sysfs.c and the XNU counterparts in xnu.c) read the
// host and emit Linux-formatted text into a pfs_buf, knowing nothing about
// descriptors. The carrier (open.c, stat.c, readlink.c, handle.c, list.c,
// cache.c, path.c) decides when a generator runs and serves the result
// behind a kFdProc descriptor. Everything is in memory: nothing is ever
// written to disk, and the tree exists only for the process that looks.

// The hosts served. Everywhere else the real /proc, or its absence, is
// left alone.
#define PC_HOSTED() (IsWindows() || IsXnuSilicon())

#define PC_PATH_MAX 256  // a virtual path
#define PID_DIR_MS  100  // one process's volatile files
#define NET_MS      250  // the interface counters

// ---------------------------------------------------------------------------
// Growable text buffer the generators emit into. On allocation failure `oom`
// latches and further writes are dropped; the carrier turns that into ENOMEM.

struct pfs_buf {
  char *p;
  size_t n, cap;
  int oom;
};

void pfs_printf(struct pfs_buf *b, const char *fmt, ...) printfesque(2);
void pfs_put(struct pfs_buf *b, const void *data, size_t n);
void pfs_buf_free(struct pfs_buf *b);

// ---------------------------------------------------------------------------
// ntapi.c. NT plumbing shared by the generators.

// GetProcAddress with the DLL cached, for the handful of APIs that live in
// DLLs cosmo does not import (loading those at every process start would
// cost more than the emulation is used).
void *pfs_sym(const char16_t *dll, const char *name);

// OpenProcess with query rights (limited first, full as fallback); 0 on
// failure. Callers CloseHandle what they get.
int64_t pfs_open_process(uint32_t pid);

// The pid this process has in the emulated tree, the Win32 one. cosmo's
// getpid() is not it after fork+exec on NT, where execve spawns the
// program as a new process, hands it the forker's pid through _COSMO_PID
// and terminates the forker, so getpid() then names a dead process. The
// self entry and identity tests use this; the parser maps a bare
// /proc/<getpid()> onto it as well.
uint32_t pfs_self_pid(void);

// The kernel identity, aligned with what cosmo's uname() says on this host
// (sysname and cosmopolitan's version).
// major.minor.patch parsers get three components.
const char *pfs_kernel_sysname(void);
const char *pfs_kernel_release(void);
const char *pfs_kernel_version(void);
bool nt_version_dword(const char16_t *, uint32_t *);

// One toolhelp snapshot, refreshed at most every PFS_SNAP_MS, answering
// every question about which processes exist.
struct pfs_proc {
  uint32_t pid, ppid;
  uint32_t threads;
  bool zombie;    // our own exited child nobody has waited for yet
  char comm[64];  // printable, no space/parens; never empty
  // The per-process counters when the snapshot came from
  // NtQuerySystemInformation, which reports them for every process in
  // one call and without a handle. Times are 100ns units.
  bool facts;
  uint64_t utime, stime, create;
  uint64_t vsize, rss, peak_vsize, peak_rss;
  uint64_t private;  // committed private bytes, what VmData reports
  uint64_t csw;      // context switches, summed over the threads
  uint32_t minflt;
  struct NtIoCounters io;
};
int pfs_procs(const struct pfs_proc **out);  // returns count
void pfs_note_reaped(uint32_t pid);
const struct pfs_proc *pfs_proc_find(uint32_t pid);

// Thread ids of one process, via the process snapshot on NT and the
// libproc listing on XNU, whose ids need the full 64 bits. The array is
// malloc'd into *out and the caller frees it; 0 when the host cannot say
// (caller then pretends one thread, the pid).
int pfs_threads_of(uint32_t pid, uint64_t **out);
bool pfs_tid_is_ours(uint32_t tid);

// What the runtime knows about this process for /proc/self/status: the
// main thread's stack and the text in bytes, and the blocked, ignored and
// caught signal sets as Linux prints them (bit 0 = signal 1). selfvm.c
void pfs_gen_limits(struct pfs_buf *, uint32_t);
void __procfs_spawned(void);
uint64_t pfs_self_stack(void);
uint64_t pfs_self_locked(uint32_t);
uint64_t pfs_self_text(void);
void pfs_self_sigs(uint64_t *blk, uint64_t *ign, uint64_t *cgt);

// Time. Jiffies run at sysconf(_SC_CLK_TCK), see pfs_filetime_jiffies.
uint64_t pfs_filetime_jiffies(uint64_t ft100ns);
uint64_t pfs_boot_filetime(void);  // boot instant as a filetime
uint64_t pfs_now_filetime(void);
int64_t pfs_now_ms(void);  // CLOCK_MONOTONIC

// ---------------------------------------------------------------------------
// pid.c. /proc/<pid>/*.

// Emit one content file ("stat", "status", ...). False means no such file.
bool pfs_gen_pid_file(struct pfs_buf *b, uint32_t pid, const char *name);

// The volatile four move while a process runs and come out of one
// OpenProcess pass; the stable rest never changes for a process's lifetime.
// starttime identifies the incarnation, so a recycled pid is recognized as
// a new process.
extern const char *const pfs_pid_volatile[];
extern const char *const pfs_pid_stable[];
bool pfs_gen_pid_volatile(uint32_t pid, struct pfs_buf out[4],
                          uint64_t *starttime);

// Link text of /proc/<pid>/{exe,cwd}; -1 when absent for this pid.
long pfs_pid_link(uint32_t pid, const char *name, char *buf, size_t n);

// ---------------------------------------------------------------------------
// net.c. /proc/net/* plus socket ownership, shared with the fd machinery.

extern const char *const pfs_net_files[];
bool pfs_gen_net_file(struct pfs_buf *b, const char *name);

// Socket inodes held by one pid, for /proc/<pid>/fd, malloc'd into *out
// (the caller frees it). Refreshes the tables if stale.
int pfs_net_fds_of(uint32_t pid, uint64_t **out);

// One interface's counters and state, joined from the adapter list (which
// filters out NDIS shadow rows and carries the name) and the interface
// table (which carries 64-bit counters). Shared by /proc/net/dev and the
// /sys/class/net emulation.
struct pfs_ifstat {
  char name[16];   // cosmo's spelling of the FriendlyName
  uint32_t index;  // the host's interface index, what route rows name
  uint64_t rx_bytes, tx_bytes, rx_pkts, tx_pkts;
  uint64_t rx_errs, tx_errs, rx_drop, tx_drop;
  uint32_t mtu;
  bool up;
  uint8_t mac[8];
  uint32_t maclen;      // 0 on interfaces with no hardware address
  uint64_t speed_mbps;  // negotiated link speed; 0 when NT will not say
};
int pfs_net_ifstats(struct pfs_ifstat *out, int cap);

// A socket's inode from its identity, shared between the table rows and the
// descriptors in our own fd table so the two views join up.
uint64_t pfs_net_inode(uint8_t proto, uint8_t family, uint32_t pid,
                       uint16_t lport, uint16_t rport, const uint8_t laddr[16],
                       const uint8_t raddr[16]);

// ---------------------------------------------------------------------------
// fd.c. Our own process's full descriptor table, read out of the fd table.
// Entry names are the real fd numbers, unlike other processes' directories,
// which only know sockets and number them densely.

struct pfs_fdent {
  int fd;
  char text[512];  // the link target
};
// The entries are malloc'd into *out and the caller frees them.
int pfs_self_fds(struct pfs_fdent **out);

// Another process's descriptors, real fd numbers and link texts, on hosts
// whose kernel enumerates them (XNU); -1 where none will (NT), and the
// caller falls back to the socket tables' dense numbering.
int pfs_other_fds(uint32_t pid, struct pfs_fdent **out);

// What /proc/<pid>/fdinfo/<fd> says about one descriptor. False when the
// process has no such descriptor. flags are Linux-coded (an O_CLOEXEC
// descriptor carries it, as the kernel prints).
struct pfs_fdinfo {
  int64_t pos;
  unsigned flags;
  uint64_t ino;
};
bool pfs_fd_info(uint32_t pid, int fd, struct pfs_fdinfo *out);
bool pfs_gen_fdinfo(struct pfs_buf *b, uint32_t pid, int fd);

// ---------------------------------------------------------------------------
// sysinfo.c. The top-level files (/proc/meminfo, uptime, stat, ...).

extern const char *const pfs_top_files[];
bool pfs_gen_top_file(struct pfs_buf *b, const char *name);

// ---------------------------------------------------------------------------
// sysctl.c. /proc/sys/**. `rest` is the path after the /proc/sys/ prefix.

bool pfs_gen_sys_file(struct pfs_buf *b, const char *rest);
// Directories the subtree needs, relative to /proc/sys, NULL-ended.
extern const char *const pfs_sys_dirs[];
// Files in the subtree, relative to /proc/sys, NULL-ended.
extern const char *const pfs_sys_files[];

// ---------------------------------------------------------------------------
// power.c. CallNtPowerInformation, for /sys/class/power_supply and the
// per-core frequencies in /sys/devices/system/cpu and /proc/cpuinfo.
// On XNU the same facts come out of IOKit (xnuiokit.c).

struct pfs_batt {
  bool present, ac, charging, discharging;
  uint32_t max_mwh, rem_mwh;  // capacities in milliwatt-hours
  int32_t rate_mw;            // drain/charge rate, absolute value
  uint32_t design_mwh;        // 0 when the battery device will not say
  uint32_t cycles;
  uint32_t volt_mv;  // 0 when the host will not say
  char chem[5];      // chemistry tag ("LION"); empty when unknown
};
bool pfs_battery(struct pfs_batt *out);
int pfs_cpu_mhz(uint32_t *cur, uint32_t *max, int cap);  // per-cpu, MHz

// Core and package of each logical cpu, from the processor relationship
// records; 0 when the host cannot answer (callers then assume every cpu
// is its own core on package 0, which is also what /proc says on machines
// Linux cannot read).
int pfs_cpu_topology(uint8_t *coreid, uint8_t *pkgid, int cap);

// ---------------------------------------------------------------------------
// dmi.c. The SMBIOS identity behind /sys/class/dmi/id. Each have_* says
// whether that structure exists in the table; a missing one leaves its
// files out, the way the kernel does. XNU answers from IOKit's platform
// device, with the firmware version standing in for the BIOS.

struct pfs_dmi {
  bool have_bios, have_sys, have_board, have_chassis;
  char bios_vendor[64], bios_version[64], bios_date[32];
  char sys_vendor[64], product_name[64], product_version[64];
  char product_sku[64], product_family[64];
  char board_vendor[64], board_name[64], board_version[64];
  char board_asset_tag[64];
  char chassis_vendor[64], chassis_version[64];
  int chassis_type;
};
bool pfs_dmi(struct pfs_dmi *out);

// ---------------------------------------------------------------------------
// The carrier.

// A listing served from memory.
struct pfs_virtent {
  char name[32];
  unsigned char type;  // DT_*
};

struct pc_list {
  struct pfs_virtent *p;
  int n, cap;
  bool oom;
};
void pc_list_add(struct pc_list *l, const char *name, unsigned char type);

// path.c. The path model. `sub` is what follows "/proc": "" or "/...".
// Parsing resolves the self alias, so every node names the real pid.
enum kind {
  K_OTHER,  // unknown: mapped, found absent
  K_ROOT,
  K_TOP,      // /proc/<name>
  K_PID_DIR,  // /proc/<pid>
  K_PID_SUB,  // /proc/<pid>/... (name = first component, rest = deeper)
  K_NET_DIR,
  K_NET_FILE,
  K_SYS,  // /proc/sys[/rest]
};

struct node {
  enum kind kind;
  bool was_self;  // the pid came from the "self" alias
  uint32_t pid;
  uint32_t tid;  // the thread when the path went through task/<tid> or
                 // /proc/<tid>; 0 for the process (or its main thread)
  bool thread;   // the path went through task/<tid>/
  char name[64];
  char rest[200];
};

void pc_parse(const char *sub, struct node *n);
bool pc_is_proc(const char *path);  // "/proc" or "/proc/..."
bool pc_is_sys(const char *path);   // "/sys" or "/sys/..."
bool pc_spelled_self(const char *sub);
bool pc_spelled_thread_self(const char *sub);
uint32_t pc_vpath_pid(const char *vpath);  // the pid a path is under, or 0

// thread.c. This process's threads and startup, see there.
int pfs_self_tids(uint32_t **out);
bool pfs_thread_name(uint32_t tid, char *buf, size_t n);
bool pfs_thread_facts(uint32_t tid, uint64_t *selfpnd, uint64_t io[4],
                      bool *nnp);
void pfs_self_io(uint64_t io[4]);
extern int __oom_score_adj;
extern unsigned __coredump_filter;
int pfs_pidval_write(const char *name, const char *text, size_t n);
int pfs_comm_write(uint32_t pid, uint32_t tid, const char *text, size_t n);
void pfs_gen_auxv(struct pfs_buf *b);
void pfs_gen_devices(struct pfs_buf *b);
bool pfs_gen_net_extra(struct pfs_buf *b, const char *name);  // if_inet6, netstat
int pfs_sys_write(const char *rest, const char *text, size_t n);  // 0 or -errno
const char *pfs_ns_name(int i);
long pfs_ns_link(const char *name, char *buf, size_t n);
void pfs_note_gone(uint32_t pid);
bool pfs_recently_gone(uint32_t pid);
// xnuapi.c: this process's own memory, for /proc/self/mem
long pfs_xnu_mem_read(uint64_t addr, void *buf, size_t n);
long pfs_xnu_mem_write(uint64_t addr, const void *buf, size_t n);
const char *pc_link_name(const struct node *n);  // exe, cwd, root or 0
unsigned pc_link_mode(const char *vpath);        // 0 unless vpath is a symlink
bool pc_is_dir_node(const struct node *n);
int pc_fd_number(const char *s);  // -1 unless s spells a descriptor
bool pc_content_exists(const struct node *n);
bool pc_is_mem_node(const struct node *n);
uint64_t pc_fnv64(const void *data, size_t n, uint64_t h);
uint64_t pc_inode(const char *vpath);
// The virtual path a caller's spelling names: absolute, or relative to a
// kFdProc directory. 1 with the normalized path in out, 2 when the path
// resolved out of the tree (a real path in out, for the host), 0 when it
// is not ours, -1 with errno.
int pc_resolve(int dirfd, const char *path, char *out, size_t outsz);
// The link a path goes through when its name is exe, cwd or root of a
// process followed by more: 1 with the real path in out, 0 otherwise, -1
// with errno.
int pc_through_link(const struct node *n, const char *vpath, char *out,
                    size_t outsz);

// cache.c. The one lock every generation runs under, the re-entrancy
// guard, and the per-process cache of the volatile files.
extern pthread_mutex_t pc_lock;
extern _Thread_local int pc_busy;
void pc_enter(void);
void pc_leave(void);
bool pc_pid_content(uint32_t pid, const char *name, struct pfs_buf *out);
int64_t pc_content_gen(const char *vpath);
bool pc_gen_node(const struct node *n, struct pfs_buf *b);
bool pc_gen_vpath(const char *vpath, struct pfs_buf *b);

// list.c. Entries of a directory of the tree: count, -1 when vpath is not
// a directory here, -2 when it is one but absent (a dead pid). The caller
// frees the entries.
int pc_list_dir(const char *vpath, struct pfs_virtent **out);

// sysfs.c. The emulated slices of /sys. kind: -1 absent, 0 a file, 1 a
// directory.
int pc_sysfs_kind(const char *path);
bool pc_sysfs_gen(const char *path, struct pfs_buf *out);
int pc_sysfs_list(const char *path, struct pc_list *l);

// handle.c. What sits behind a kFdProc descriptor.
struct ProcfsHandle {
  atomic_int refs;
  pthread_mutex_t lock;
  char *p;  // the text, or a link's target
  size_t n;
  size_t pos;
  int64_t gen;  // slot generation the content came from, 0 if not a slot
  bool dir;
  bool link;  // opened with O_PATH|O_NOFOLLOW: names the link itself
  bool fixed;  // made once, not regenerated on a rewind (user-dirs.dirs)
  bool gone;   // a pid file whose process ended since: reads say ESRCH
  bool selfmem;  // xnu: /proc/self/mem, this process's own memory
  uint32_t mempid;  // xnu: whose memory it was opened on; a fork child's reads fail
  bool comm;     // a comm file opened for writing, see pfs_comm_write
  bool sysw;     // a /proc/sys file opened for writing, see pfs_sys_write
  bool pidval;   // oom_score_adj or coredump_filter opened for writing
  uint32_t commpid, commtid;
  int64_t process;  // windows: the process /proc/<pid>/mem reads
  struct pfs_virtent *ents;
  int nents;
  char vpath[PC_PATH_MAX];
};
struct ProcfsHandle *pc_handle_new(const char *vpath);
int pc_handle_fd(struct ProcfsHandle *h, int flags, unsigned mode);
bool pc_fd_vpath(int fd, char *out, size_t n);
int pc_open_dir(const char *vpath, int flags);
int pc_open_content(const char *vpath, int flags);
int pc_userdirs_open(int dirfd, const char *path, int flags);
int pc_etc_open(int dirfd, const char *path, int flags);
int pc_etc_stat(int dirfd, const char *path, struct stat *st, int flags);
ssize_t pc_etc_readlink(int dirfd, const char *path, char *buf, size_t bufsiz);
int pc_etc_access(int dirfd, const char *path, int amode);
char *__nt_ca_bundle(size_t *n);
ssize_t __nt_ca_bundle_size(void);
char *__xnu_ca_bundle(size_t *n);
ssize_t __xnu_ca_bundle_size(void);
size_t __pem_size(size_t n);
char *__pem_append(char *p, const unsigned char *der, size_t n);
int pc_userdirs_stat(int dirfd, const char *path, struct stat *st);
int pc_userdirs_access(int dirfd, const char *path, int amode);

COSMOPOLITAN_C_END_
int __inotify_watches(int, int (*)(void *, int, uint32_t, const char *),
                      void *);

#endif /* COSMOPOLITAN_LIBC_PROCFS_INTERNAL_H_ */
