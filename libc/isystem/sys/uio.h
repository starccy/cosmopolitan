#ifndef COSMOPOLITAN_LIBC_ISYSTEM_SYS_UIO_H_
#define COSMOPOLITAN_LIBC_ISYSTEM_SYS_UIO_H_
#include "libc/calls/calls.h"
#include "libc/calls/struct/iovec.h"
#ifndef RWF_HIPRI
#define RWF_HIPRI     0x00000001
#define RWF_DSYNC     0x00000002
#define RWF_SYNC      0x00000004
#define RWF_NOWAIT    0x00000008
#define RWF_APPEND    0x00000010
#define RWF_NOAPPEND  0x00000020
#define RWF_ATOMIC    0x00000040
#define RWF_DONTCACHE 0x00000080
#endif
#ifndef UIO_MAXIOV
#define UIO_MAXIOV 1024
#endif
#endif /* COSMOPOLITAN_LIBC_ISYSTEM_SYS_UIO_H_ */
