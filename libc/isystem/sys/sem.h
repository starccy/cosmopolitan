#ifndef COSMOPOLITAN_LIBC_ISYSTEM_SYS_SEM_H_
#define COSMOPOLITAN_LIBC_ISYSTEM_SYS_SEM_H_
#include "libc/calls/sysvipc.h"
#include "libc/calls/weirdtypes.h"

#define SEM_UNDO     0x1000
#define GETPID       11
#define GETVAL       12
#define GETALL       13
#define GETNCNT      14
#define GETZCNT      15
#define SETVAL       16
#define SETALL       17
#define SEM_STAT     18
#define SEM_INFO     19
#define SEM_STAT_ANY 20

#define _SEM_SEMUN_UNDEFINED 1

#endif /* COSMOPOLITAN_LIBC_ISYSTEM_SYS_SEM_H_ */
