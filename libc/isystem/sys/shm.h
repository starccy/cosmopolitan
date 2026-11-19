#ifndef COSMOPOLITAN_LIBC_ISYSTEM_SYS_SHM_H_
#define COSMOPOLITAN_LIBC_ISYSTEM_SYS_SHM_H_
#include "libc/calls/sysvipc.h"
#include "libc/calls/weirdtypes.h"
#include "libc/sysv/consts/shm.h"

#define SHMLBA         4096
#define SHM_STAT_ANY   15
#define SHM_HUGE_SHIFT 26
#define SHM_HUGE_MASK  0x3f
#define SHM_HUGE_64KB  (16 << 26)
#define SHM_HUGE_512KB (19 << 26)
#define SHM_HUGE_1MB   (20 << 26)
#define SHM_HUGE_2MB   (21 << 26)
#define SHM_HUGE_8MB   (23 << 26)
#define SHM_HUGE_16MB  (24 << 26)
#define SHM_HUGE_32MB  (25 << 26)
#define SHM_HUGE_256MB (28 << 26)
#define SHM_HUGE_512MB (29 << 26)
#define SHM_HUGE_1GB   (30 << 26)
#define SHM_HUGE_2GB   (31 << 26)
#define SHM_HUGE_16GB  (34U << 26)

#endif /* COSMOPOLITAN_LIBC_ISYSTEM_SYS_SHM_H_ */
