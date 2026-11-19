#ifndef COSMOPOLITAN_LIBC_INTRIN_FUTEXNT_INTERNAL_H_
#define COSMOPOLITAN_LIBC_INTRIN_FUTEXNT_INTERNAL_H_
#include "libc/atomic.h"
#include "libc/calls/struct/sigset.h"
#include "libc/calls/struct/timespec.h"
COSMOPOLITAN_C_START_

struct PosixThread;

int __futex_wait_nt(atomic_int *, int, bool, uint32_t, int,
                    const struct timespec *, struct PosixThread *, sigset_t);
int __futex_wake_nt(atomic_int *, int, bool, uint32_t);
void __futex_wipe_nt(void);

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_INTRIN_FUTEXNT_INTERNAL_H_ */
