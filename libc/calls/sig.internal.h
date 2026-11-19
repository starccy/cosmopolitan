#ifndef COSMOPOLITAN_LIBC_CALLS_SIGNALS_INTERNAL_H_
#define COSMOPOLITAN_LIBC_CALLS_SIGNALS_INTERNAL_H_
#include "libc/atomic.h"
#include "libc/calls/struct/sigset.h"
#include "libc/calls/struct/sigval.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/thread/posixthread.internal.h"

#define SIG_HANDLED_NO_RESTART 1
#define SIG_HANDLED_SA_RESTART 2

COSMOPOLITAN_C_START_
struct siginfo;

struct Signals {
  atomic_ulong count;
  atomic_bool stopped;
};

extern struct Signals __sig;

void __sig_wipe(void);
void __sig_lock(void);
void __sig_unlock(void);
void __sig_worker_wipe(void);
void __sig_worker_lock(void);
void __sig_worker_unlock(void);
void __sig_generate_wipe(void);
void __sig_generate_lock(void);
void __sig_generate_unlock(void);
bool __sig_ignored(int);
int __sig_check(void);
int __sig_crash_sig(unsigned, int *);
int __sig_get(sigset_t);
void __signalfd_pended(int);
int __sig_kill(struct PosixThread *, int, int);
int __sig_mask(int, const sigset_t *, sigset_t *);
int __sig_raise(int, int);
bool __sig_queue_value(int, union sigval, int, int, int);
bool __sig_queue_poll(int, int, int, int);
bool __sig_value_queued(int);
bool __sig_timer_queued(int, int);
void __sig_value_bump(int, int, int);
void __sig_take_value(int, struct siginfo *);
bool __sig_queue_rt(int, int, union sigval, int, int, int, char);
bool __sig_queue_err(int, int, union sigval, int, int, int, int, char);
sigset_t __sig_rt_pending(int);
int __sig_take_rt(sigset_t, int, struct siginfo *);
void __sig_rt_flush(int);
struct ucontext;
struct timespec;
void __rtsig_unblocked_xnu(void);
extern void (*volatile __rtsig_carrier_xnu)(struct ucontext *);
int __rtsig_send_xnu(int, int, int, int, int, int, union sigval);
int __rtsig_timedwait_xnu(const sigset_t *, struct siginfo *,
                          const struct timespec *);
sigset_t __rtsig_pending_xnu(void);
int __rtsig_suspend_xnu(const sigset_t *);
void __rtsig_sigaction_xnu(int);
int __rtsig_deathsig_xnu(int, bool);
int __rt_sigqueueinfo_xnu(int, int, const struct siginfo *);
int __rt_sigqueueinfo_nt(int, int, const struct siginfo *);
int __sig_relay(int, int, sigset_t);
void __sig_delete(int);
void __sig_generate(int, int);
void __sig_init(void);
int __sig_stop(int);
char16_t *__sig_process_path(char16_t *, uint32_t);
atomic_ulong *__sig_map_process(int, int);
atomic_ulong *__sig_map_target(int, bool *);
atomic_ulong *__sig_own_process(int);
void __sig_disown_process(void);
void __sig_wake_process(int);
void __sig_wake_pollers(void);
void __sig_pause(void);
intptr_t __sig_guard_process(int, bool);
bool __sig_cant_be_ignored(int);

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_CALLS_SIGNALS_INTERNAL_H_ */
