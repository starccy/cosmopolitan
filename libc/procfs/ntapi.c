#include "libc/calls/struct/utsname.h"
#include "libc/nt/dll.h"
#include "libc/nt/enum/processaccess.h"
#include "libc/nt/enum/systeminformationclass.h"
#include "libc/nt/enum/th32cs.h"
#include "libc/nt/ntdll.h"
#include "libc/nt/process.h"
#include "libc/nt/runtime.h"
#include "libc/nt/struct/processentry32.h"
#include "libc/nt/struct/systemprocessinformation.h"
#include "libc/nt/struct/systemthreads.h"
#include "libc/nt/synchronization.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/intrin/weaken.h"
#include "libc/nt/accounting.h"
#include "libc/nt/struct/filetime.h"
#include "libc/proc/proc.h"
#include "libc/procfs/internal.h"
#include "libc/procfs/xnu.internal.h"
#include "libc/runtime/clktck.h"

// NT plumbing shared by the /proc generators. It covers dynamic symbol
// resolution for the handful of APIs cosmo doesn't import, one cached
// toolhelp snapshot (processes and threads together) answering every
// question about what exists, and the time base. Nothing here writes
// files or knows about paths.

#define PFS_SNAP_MS 100

// ---------------------------------------------------------------------------
// Dynamic symbols. A tiny cache keyed by DLL name; misses stay cached as
// loaded modules, lookups themselves are cheap enough to repeat.

void *pfs_sym(const char16_t *dll, const char *name) {
  static struct {
    const char16_t *dll;
    int64_t mod;
  } cache[8];
  int64_t mod = 0;
  bool hit = false;
  for (int i = 0; i < 8; i++) {
    if (!cache[i].dll) {
      cache[i].dll = dll;
      cache[i].mod = LoadLibrary(dll);
    }
    if (cache[i].dll == dll || !strcmp16(cache[i].dll, dll)) {
      mod = cache[i].mod;
      hit = true;
      break;
    }
  }
  // A full cache must not turn into a missing symbol. A repeat load of
  // an already mapped module only bumps its reference count.
  if (!hit)
    mod = LoadLibrary(dll);
  if (!mod)
    return 0;
  return GetProcAddress(mod, name);
}

struct rtl_osversioninfo {
  uint32_t size, major, minor, build, platform;
  char16_t csd[128];
};
typedef int32_t(__msabi *RtlGetVersionF)(struct rtl_osversioninfo *);

static struct utsname g_uts;
static char g_release[160];

static void kernel_identity(void) {
  if (g_release[0])
    return;
  if (uname(&g_uts))
    memset(&g_uts, 0, sizeof g_uts);
  // RtlGetVersion answers the truth whatever the PE header's version
  // fields claim (cosmo's uname() hardcodes "10.0" for fear of the
  // GetVersionEx compatibility lie; verified 2026-08-25: RtlGetVersion,
  // the PEB, the registry and `cmd /c ver` all agree on 10.0.26200).
  struct rtl_osversioninfo vi = {.size = sizeof vi};
  RtlGetVersionF get = (RtlGetVersionF)pfs_sym(u"ntdll.dll", "RtlGetVersion");
  if (get && !get(&vi))
    snprintf(g_release, sizeof g_release, "%u.%u.%u", vi.major, vi.minor,
             vi.build);
  else
    snprintf(g_release, sizeof g_release, "%s.0", g_uts.release);
}

const char *pfs_kernel_sysname(void) {
  if (IsXnuSilicon())
    return pfs_xnu_kernel_sysname();
  kernel_identity();
  return g_uts.sysname[0] ? g_uts.sysname : "Windows";
}
const char *pfs_kernel_release(void) {
  if (IsXnuSilicon())
    return pfs_xnu_kernel_release();
  kernel_identity();
  return g_release;
}
const char *pfs_kernel_version(void) {
  if (IsXnuSilicon())
    return pfs_xnu_kernel_version();
  kernel_identity();
  return g_uts.version;
}

uint32_t pfs_self_pid(void) {
  // the NT identity trouble does not exist here, getpid is the truth
  if (IsXnuSilicon())
    return (uint32_t)getpid();
  return GetCurrentProcessId();
}

int64_t pfs_open_process(uint32_t pid) {
  int64_t h = OpenProcess(kNtProcessQueryLimitedInformation, false, pid);
  if (!h)
    h = OpenProcess(kNtProcessQueryInformation, false, pid);
  return h;
}

// ---------------------------------------------------------------------------
// The snapshot. Processes and threads come from the same walk so a caller
// asking both sees one instant.

struct threadent {
  uint32_t tid, pid;
};

struct nt_threadentry32 {  // cosmo has no header for this one
  uint32_t dwSize, cntUsage, th32ThreadID, th32OwnerProcessID;
  int32_t tpBasePri, tpDeltaPri;
  uint32_t dwFlags;
};

typedef bool32(__msabi *Thread32F)(int64_t, struct nt_threadentry32 *);

static pthread_mutex_t g_snap_lock = PTHREAD_MUTEX_INITIALIZER;
static struct pfs_proc *g_procs;
static int g_nprocs, g_capprocs;
static struct threadent *g_threads;
static int g_nthreads, g_capthreads;
// cleared by fork() without g_snap_lock, see pfs_xnu_snap_dirty()
static _Atomic(int64_t) g_snap_ms;

static struct pfs_proc *next_proc(void) {
  if (g_nprocs == g_capprocs) {
    int cap = g_capprocs ? g_capprocs * 2 : 1024;
    struct pfs_proc *grown = malloc(cap * sizeof *grown);
    if (!grown)
      return 0;
    if (g_nprocs)
      memcpy(grown, g_procs, g_nprocs * sizeof *grown);
    g_procs = grown;
    g_capprocs = cap;
  }
  return &g_procs[g_nprocs++];
}

// Only ever read under g_snap_lock.
static void add_thread(uint32_t tid, uint32_t pid) {
  if (g_nthreads == g_capthreads) {
    int cap = g_capthreads ? g_capthreads * 2 : 8192;
    struct threadent *grown = realloc(g_threads, cap * sizeof *grown);
    if (!grown)
      return;
    g_threads = grown;
    g_capthreads = cap;
  }
  g_threads[g_nthreads].tid = tid;
  g_threads[g_nthreads].pid = pid;
  g_nthreads++;
}

int64_t pfs_now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

// comm lives inside parentheses and stat is split on spaces, so neither
// may appear in it
static void set_comm(struct pfs_proc *p, const char16_t *name, int len) {
  int j = 0;
  for (; j < len && name[j] && j < (int)sizeof p->comm - 1; j++) {
    char16_t c = name[j];
    p->comm[j] =
        (c < 32 || c > 126 || c == '(' || c == ')' || c == ' ') ? '_' : (char)c;
  }
  p->comm[j] = 0;
  if (!j)
    snprintf(p->comm, sizeof p->comm, "%u", p->pid);
}

// Children reaped in the last moment. NT goes on listing a process,
// threads and all, for a few milliseconds after its handle signals,
// where linux drops it at the wait. `at` is the time of the wait as a
// filetime: a process made after it is a new one with the same pid
static struct {
  uint32_t pid;
  int64_t ms;
  uint64_t at;
} g_reaped[16];
static int g_reaped_at;

void pfs_note_reaped(uint32_t pid) {
  pthread_mutex_lock(&g_snap_lock);
  g_reaped[g_reaped_at].pid = pid;
  g_reaped[g_reaped_at].ms = pfs_now_ms();
  struct NtFileTime ft;
  GetSystemTimeAsFileTime(&ft);
  g_reaped[g_reaped_at].at = (uint64_t)ft.dwHighDateTime << 32 | ft.dwLowDateTime;
  g_reaped_at = (g_reaped_at + 1) % (int)(sizeof g_reaped / sizeof g_reaped[0]);
  pthread_mutex_unlock(&g_snap_lock);
}

// under g_snap_lock
// `created` is the listed process's creation filetime, 0 if not known
static bool just_reaped(uint32_t pid, uint64_t created) {
  int64_t now = pfs_now_ms();
  for (int i = 0; i < (int)(sizeof g_reaped / sizeof g_reaped[0]); i++)
    if (g_reaped[i].pid == pid && now - g_reaped[i].ms < 2000 &&
        created <= g_reaped[i].at)
      return true;
  return false;
}

// whether pid is such a child: the record moves to the zombie list the
// moment the process goes, so this is fresher than any snapshot
static bool is_zombie_child(uint32_t pid) {
  if (!_weaken(__proc_lock) || !_weaken(__proc))
    return false;
  struct Procs *ps = _weaken(__proc);
  bool r = false;
  _weaken(__proc_lock)();
  for (struct Dll *e = dll_first(ps->zombies); e && !r;
       e = dll_next(ps->zombies, e))
    r = DLL_CONTAINER(struct Proc, elem, e)->pid == pid;
  _weaken(__proc_unlock)();
  return r;
}

// The whole process table in one kernel call: ids, names, thread ids and
// the counters that otherwise need an OpenProcess plus three queries per
// process, and it answers for protected processes that refuse a handle.
_Static_assert(sizeof(struct NtSystemProcessInformation) == 256,
               "SYSTEM_PROCESS_INFORMATION layout");
_Static_assert(sizeof(struct NtSystemThreads) == 80,
               "SYSTEM_THREAD_INFORMATION layout");

static bool snap_query_locked(void) {
  static char *buf;
  static uint32_t cap;
  for (int tries = 0;; tries++) {
    if (!buf) {
      if (!cap)
        cap = 512 * 1024;
      if (!(buf = malloc(cap)))
        return false;
    }
    uint32_t need = 0;
    NtStatus st =
        NtQuerySystemInformation(kNtSystemProcessInformation, buf, cap, &need);
    if (!st)
      break;
    free(buf);
    buf = 0;
    // STATUS_INFO_LENGTH_MISMATCH / STATUS_BUFFER_TOO_SMALL
    if ((uint32_t)st != 0xC0000004u && (uint32_t)st != 0xC0000023u)
      return false;
    if (tries == 3)
      return false;
    cap = (need > cap ? need : cap) + 256 * 1024;
  }

  g_nprocs = 0;
  g_nthreads = 0;
  for (char *q = buf;;) {
    struct NtSystemProcessInformation *e = (void *)q;
    uint32_t pid = (uint32_t)e->UniqueProcessId;
    // a process with no threads has exited; it's listed as long as a
    // handle keeps the object. linux shows only our zombie children
    bool zombie = false;
    struct pfs_proc *p = 0;
    if (!just_reaped(pid, (uint64_t)e->CreateTime) &&
        (e->NumberOfThreads || !pid || (zombie = is_zombie_child(pid))))
      p = next_proc();
    if (p) {
      memset(p, 0, sizeof *p);
      p->pid = pid;
      p->ppid = (uint32_t)e->InheritedFromUniqueProcessId;
      p->threads = zombie ? 1 : e->NumberOfThreads;
      p->zombie = zombie;
      if (e->ImageName.Length && e->ImageName.Data) {
        set_comm(p, e->ImageName.Data, e->ImageName.Length / 2);
      } else {
        // what Toolhelp calls the idle process
        set_comm(p, pid ? u"" : u"[System Process]", pid ? 0 : 16);
      }
      p->facts = true;
      p->utime = (uint64_t)e->UserTime;
      p->stime = (uint64_t)e->KernelTime;
      p->create = (uint64_t)e->CreateTime;
      const struct NtVmCounters *vm = &e->VirtualMemoryCounters;
      p->vsize = vm->PagefileUsage ? vm->PagefileUsage : e->PrivatePageCount;
      p->rss = vm->WorkingSetSize;
      p->peak_vsize = vm->PeakPagefileUsage;
      p->peak_rss = vm->PeakWorkingSetSize;
      p->minflt = vm->PageFaultCount;
      p->private = e->PrivatePageCount;
      p->io = e->IoCounters;
    }
    const struct NtSystemThreads *th = (void *)(q + sizeof *e);
    for (uint32_t i = 0; i < e->NumberOfThreads; i++) {
      add_thread((uint32_t)(uintptr_t)th[i].ClientId.UniqueThread, pid);
      if (p)
        p->csw += th[i].ContextSwitchCount;
    }
    if (!e->NextEntryOffset)
      break;
    q += e->NextEntryOffset;
  }
  return true;
}

// Children that exited and haven't been waited for. NT drops a process
// from its list the moment it's gone, linux keeps it as a zombie until
// the parent reaps it, so our own records of them go back into the
// snapshot: name from the handle we hold, times from it too, no threads.
// K32GetProcessImageFileNameW: QueryFullProcessImageName refuses a
// process that has exited, this one still answers (an nt device path)
typedef uint32_t(__msabi *ImageFileNameF)(int64_t, char16_t *, uint32_t);

static void add_zombies(void) {
  if (!_weaken(__proc_lock) || !_weaken(__proc))
    return;
  static ImageFileNameF qi;
  if (!qi)
    qi = (ImageFileNameF)pfs_sym(u"kernel32.dll", "K32GetProcessImageFileNameW");
  struct Procs *ps = _weaken(__proc);
  _weaken(__proc_lock)();
  for (struct Dll *e = dll_first(ps->zombies); e;
       e = dll_next(ps->zombies, e)) {
    struct Proc *pr = DLL_CONTAINER(struct Proc, elem, e);
    uint32_t pid = pr->pid;
    bool seen = false;
    for (int i = 0; i < g_nprocs && !seen; i++)
      if ((seen = g_procs[i].pid == pid)) {
        // listed still, gone by now
        g_procs[i].zombie = true;
        g_procs[i].threads = 1;
      }
    if (seen)
      continue;
    struct pfs_proc *p = next_proc();
    if (!p)
      break;
    memset(p, 0, sizeof *p);
    p->pid = pid;
    p->ppid = GetCurrentProcessId();
    p->zombie = true;
    p->threads = 1;
    char16_t w[260];
    uint32_t n;
    if (qi && pr->hProcess &&
        (n = qi(pr->hProcess, w, sizeof(w) / sizeof(w[0])))) {
      int b = n;
      while (b > 0 && w[b - 1] != '\\' && w[b - 1] != '/')
        b--;
      set_comm(p, w + b, (int)(n - b));
    } else {
      set_comm(p, u"", 0);
    }
    struct NtFileTime tc, tx, tk, tu;
    if (pr->hProcess && GetProcessTimes(pr->hProcess, &tc, &tx, &tk, &tu)) {
      p->facts = true;
      p->create = (uint64_t)tc.dwHighDateTime << 32 | tc.dwLowDateTime;
      p->utime = (uint64_t)tu.dwHighDateTime << 32 | tu.dwLowDateTime;
      p->stime = (uint64_t)tk.dwHighDateTime << 32 | tk.dwLowDateTime;
    }
  }
  _weaken(__proc_unlock)();
}

static void snap_refresh_locked(void) {
  // a fork child starts with its parent's, which doesn't have it
  static uint32_t taker;
  int64_t t = pfs_now_ms();
  if (g_snap_ms && t - g_snap_ms < PFS_SNAP_MS &&
      taker == GetCurrentProcessId())
    return;
  taker = GetCurrentProcessId();

  if (snap_query_locked()) {
    add_zombies();
    g_snap_ms = pfs_now_ms();
    return;
  }

  // Toolhelp, when the query is refused: no counters, so the pid files
  // fall back to per-process handles
  int64_t snap =
      CreateToolhelp32Snapshot(kNtTh32csSnapprocess | kNtTh32csSnapthread, 0);
  if (snap == -1)
    return;

  g_nprocs = 0;
  struct NtProcessEntry32 e;
  e.dwSize = sizeof e;
  for (bool32 ok = Process32First(snap, &e); ok; ok = Process32Next(snap, &e)) {
    bool zombie = false;
    if (just_reaped(e.th32ProcessID, 0) ||
        (!e.cntThreads && e.th32ProcessID &&
         !(zombie = is_zombie_child(e.th32ProcessID))))
      continue;  // exited, see above
    struct pfs_proc *p = next_proc();
    if (!p)
      break;
    memset(p, 0, sizeof *p);
    p->pid = e.th32ProcessID;
    p->ppid = e.th32ParentProcessID;
    p->threads = zombie ? 1 : e.cntThreads;
    p->zombie = zombie;
    set_comm(p, e.szExeFile, (int)(sizeof e.szExeFile / sizeof e.szExeFile[0]));
  }

  g_nthreads = 0;
  static Thread32F t32first, t32next;
  if (!t32first) {
    t32first = (Thread32F)pfs_sym(u"kernel32.dll", "Thread32First");
    t32next = (Thread32F)pfs_sym(u"kernel32.dll", "Thread32Next");
  }
  if (t32first && t32next) {
    struct nt_threadentry32 te;
    te.dwSize = sizeof te;
    for (bool32 ok = t32first(snap, &te); ok; ok = t32next(snap, &te))
      add_thread(te.th32ThreadID, te.th32OwnerProcessID);
  }

  CloseHandle(snap);
  add_zombies();
  g_snap_ms = pfs_now_ms();
}

/**
 * Drops the process snapshot: a child this process just made is in
 * the next one.
 */
void __procfs_spawned(void) {
  if (IsXnuSilicon()) {
    pfs_xnu_snap_dirty();
    return;
  }
  g_snap_ms = 0;
}

int pfs_procs(const struct pfs_proc **out) {
  if (IsXnuSilicon())
    return pfs_xnu_procs(out);
  pthread_mutex_lock(&g_snap_lock);
  snap_refresh_locked();
  pthread_mutex_unlock(&g_snap_lock);
  *out = g_procs;
  return g_nprocs;
}

const struct pfs_proc *pfs_proc_find(uint32_t pid) {
  if (IsXnuSilicon())
    return pfs_xnu_proc_find(pid);
  const struct pfs_proc *p;
  int n = pfs_procs(&p);
  for (int i = 0; i < n; i++)
    if (p[i].pid == pid) {
      // a child that went since the snapshot was taken
      if (!p[i].zombie && p[i].ppid == GetCurrentProcessId() &&
          is_zombie_child(pid)) {
        struct pfs_proc *w = (struct pfs_proc *)&p[i];
        w->zombie = true;
        w->threads = 1;
      }
      return &p[i];
    }
  return 0;
}

int pfs_threads_of(uint32_t pid, uint64_t **out) {
  if (IsXnuSilicon())
    return pfs_xnu_threads(pid, out);
  pthread_mutex_lock(&g_snap_lock);
  snap_refresh_locked();
  int n = 0;
  for (int i = 0; i < g_nthreads; i++)
    if (g_threads[i].pid == pid)
      n++;
  uint64_t *tids = n ? malloc(n * sizeof *tids) : 0;
  if (tids) {
    int k = 0;
    for (int i = 0; i < g_nthreads; i++)
      if (g_threads[i].pid == pid)
        tids[k++] = g_threads[i].tid;
  } else {
    n = 0;
  }
  pthread_mutex_unlock(&g_snap_lock);
  *out = tids;
  return n;
}

// ---------------------------------------------------------------------------
// Time

// Jiffies must agree with sysconf(_SC_CLK_TCK), which cosmo sets to 30 on
// NT rather than the 100 Linux uses. Readers divide by the sysconf value,
// so a fixed 100 here would inflate every tick count by 3.3x.
uint64_t pfs_filetime_jiffies(uint64_t ft100ns) {
  static uint64_t hz;
  if (!hz)
    hz = __clk_tck();
  return ft100ns * hz / 10000000;
}

uint64_t pfs_now_filetime(void) {
  struct NtFileTime ft;
  GetSystemTimeAsFileTime(&ft);
  return (uint64_t)ft.dwHighDateTime << 32 | ft.dwLowDateTime;
}

uint64_t pfs_boot_filetime(void) {
  // the epoch-shifted spelling keeps the shared consumers oblivious
  if (IsXnuSilicon())
    return (pfs_xnu_boottime() + 11644473600ull) * 10000000;
  static uint64_t boot;
  if (!boot)
    boot = pfs_now_filetime() - GetTickCount64() * 10000;
  return boot;
}
