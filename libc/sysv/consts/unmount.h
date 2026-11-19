#ifndef COSMOPOLITAN_LIBC_SYSV_CONSTS_UNMOUNT_H_
#define COSMOPOLITAN_LIBC_SYSV_CONSTS_UNMOUNT_H_
COSMOPOLITAN_C_START_

extern const int MNT_BYFSID;

COSMOPOLITAN_C_END_

/* linux's umount2() flags; umount2() translates them for the bsds */
#define MNT_FORCE       1
#define MNT_DETACH      2
#define MNT_EXPIRE      4
#define UMOUNT_NOFOLLOW 8
#define MNT_BYFSID      MNT_BYFSID

#endif /* COSMOPOLITAN_LIBC_SYSV_CONSTS_UNMOUNT_H_ */
