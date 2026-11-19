#ifndef COSMOPOLITAN_LIBC_ISYSTEM_LINUX_FS_H_
#define COSMOPOLITAN_LIBC_ISYSTEM_LINUX_FS_H_
/* what programs take from linux/fs.h; the ioctls fail with ENOTTY elsewhere */
#include "libc/isystem/linux/types.h"
#include "libc/sysv/consts/fs.h"
#include "libc/sysv/consts/seek.h"
#define BLKROSET     0x125d
#define BLKROGET     0x125e
#define BLKGETSIZE   0x1260
#define BLKFLSBUF    0x1261
#define BLKSSZGET    0x1268
#define BLKGETSIZE64 0x80081272
#define BLKDISCARD   0x1277
#define FIBMAP       1
#define FIGETBSZ     2
#define FS_NOCOW_FL       0x00800000
#define FS_PROJINHERIT_FL 0x20000000
#ifndef RWF_HIPRI
#define RWF_HIPRI  0x00000001
#define RWF_DSYNC  0x00000002
#define RWF_SYNC   0x00000004
#define RWF_NOWAIT 0x00000008
#define RWF_APPEND 0x00000010
#endif
#endif /* COSMOPOLITAN_LIBC_ISYSTEM_LINUX_FS_H_ */
