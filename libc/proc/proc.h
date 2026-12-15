#ifndef COSMOPOLITAN_LIBC_PROC_H_
#define COSMOPOLITAN_LIBC_PROC_H_
#include "libc/atomic.h"
#include "libc/calls/struct/rusage.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/dll.h"
#include "libc/thread/thread.h"
COSMOPOLITAN_C_START_

#define PROC_ALIVE   0
#define PROC_STOPPED 1
#define PROC_ZOMBIE  2
#define PROC_UNDEAD  3

#define PROC_CONTAINER(e)      DLL_CONTAINER(struct Proc, elem, e)
#define STOP_PROC_CONTAINER(e) DLL_CONTAINER(struct Proc, stopelem, e)

struct Proc {
  int pid;
  int pgid;
  int status;
  int waiters;
  int stopwaiters;
  uint32_t dwExitCode;
  bool isvfork;
  bool stopped;    // last known to be stopped, by itself or by our kill()
  bool continued;  // a continue waitpid(WCONTINUED) hasn't reported yet
  bool suspended;  // NtSuspendProcess() by our kill(), see kill-nt.c
  int killsig;
  int exitsig;  // what the exit sends the parent, SIGCHLD unless clone() said
  int tid;      // the thread that created it, for __WNOTHREAD
  intptr_t hProcess;
  intptr_t hProcess2;
  intptr_t hRetired;  // what hProcess was before, see __proc_rehandle()
  intptr_t hStopEvent;
  intptr_t hSigGuard;
  intptr_t hPgrp;
  struct PgrpEntry *pgrp;
  int pgrppid;
  struct Dll elem;
  struct Dll stopelem;
  struct rusage ru;
};

struct ProcExport {
  int pid;
  int pgid;
  int exitsig;
};

struct Procs {
  int waiters;
  int stopwaiters;
  atomic_uint once;
  intptr_t thread;
  intptr_t hLifeChurn;
  intptr_t hStopChurn;
  intptr_t haszombies;
  intptr_t hasstopped;
  struct Dll *list;
  struct Dll *free;
  struct Dll *undead;
  struct Dll *stopped;
  struct Dll *zombies;
  struct rusage ruchlds;
  atomic_uint deaths;  // children gone so far, zombie or reaped
};

extern struct Procs __proc;

void __proc_lock(void);
void __proc_unlock(void);
void __proc_killed(int, int);
void __proc_set_exitsig(int, int);
void __kids_born_xnu(int);
void __kids_exitsig_xnu(int, int);
void __kids_reaped_xnu(int);
void __kids_wipe_xnu(void);
int __kids_list_xnu(int, int *, int);
bool __kids_filter_xnu(int);
int __kids_pick_xnu(int, int, int *, int);
int __kids_block_xnu(const int *, int, int);
int __wait4_kids_xnu(int, int *, int, struct rusage *);
bool __proc_native_stop(int, int);
void __proc_continued(int);
void __proc_guard_spawned(struct Proc *, int64_t, int);
void __proc_resumed(struct Proc *);
void __proc_set_suspended(int, bool);
bool __proc_take_suspended(int);
bool __proc_zombie(int, bool);
bool __proc_reaped(int);
int64_t __proc_handle(int);
int64_t __proc_search(int);
struct Proc *__proc_new(void);
void __proc_add(struct Proc *);
int __proc_export_handles(long *, size_t, size_t, struct ProcExport *, int);
char *__proc_export_var(const long *, size_t, const struct ProcExport *, int);
void __proc_wipe_and_reset(void);
intptr_t __proc_worker_handle(void);
int __proc_harvest(struct Proc *, bool);
uint32_t __proc_exit_wstatus(int64_t, uint32_t);
int sys_wait4_nt(int, int *, int, struct rusage *);
int __proc_setpgid(int, int);
int __proc_getpgid(int);
int __proc_group_pids(int, int *, int);
void __jobctl_foreground(int);
void __jobctl_wipe(void);
int sys_waitid_nt(int, int, int *, int);

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_PROC_H_ */
