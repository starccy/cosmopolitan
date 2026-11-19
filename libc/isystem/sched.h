#ifndef LIBC_ISYSTEM_SCHED_H_
#define LIBC_ISYSTEM_SCHED_H_
#include "libc/calls/calls.h"
#include "libc/calls/struct/cpuset.h"
#include "libc/calls/struct/sched_param.h"
#include "libc/calls/weirdtypes.h"
#include "libc/sysv/consts/clone.h"
#include "libc/sysv/consts/sched.h"
COSMOPOLITAN_C_START_
int clone(int (*)(void *), void *, int, void *, ...);
COSMOPOLITAN_C_END_
#endif
