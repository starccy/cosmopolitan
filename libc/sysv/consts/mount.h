#ifndef COSMOPOLITAN_LIBC_SYSV_CONSTS_MOUNT_H_
#define COSMOPOLITAN_LIBC_SYSV_CONSTS_MOUNT_H_

/* linux's mount flags; mount() translates them for the bsds */
#define MS_RDONLY       0x00000001
#define MS_NOSUID       0x00000002
#define MS_NODEV        0x00000004
#define MS_NOEXEC       0x00000008
#define MS_SYNCHRONOUS  0x00000010
#define MS_REMOUNT      0x00000020
#define MS_MANDLOCK     0x00000040
#define MS_DIRSYNC      0x00000080
#define MS_NOSYMFOLLOW  0x00000100
#define MS_NOATIME      0x00000400
#define MS_NODIRATIME   0x00000800
#define MS_BIND         0x00001000
#define MS_MOVE         0x00002000
#define MS_REC          0x00004000
#define MS_SILENT       0x00008000
#define MS_POSIXACL     0x00010000
#define MS_UNBINDABLE   0x00020000
#define MS_PRIVATE      0x00040000
#define MS_SLAVE        0x00080000
#define MS_SHARED       0x00100000
#define MS_RELATIME     0x00200000
#define MS_KERNMOUNT    0x00400000
#define MS_I_VERSION    0x00800000
#define MS_STRICTATIME  0x01000000
#define MS_LAZYTIME     0x02000000
#define MS_ACTIVE       0x40000000
#define MS_NOUSER       0x80000000
#define MS_RMT_MASK     0x02800051
#define MS_MGC_VAL      0xc0ed0000
#define MS_MGC_MSK      0xffff0000

/* the bsd spellings of the same flags */
#define MNT_RDONLY      MS_RDONLY
#define MNT_NOSUID      MS_NOSUID
#define MNT_NODEV       MS_NODEV
#define MNT_NOEXEC      MS_NOEXEC
#define MNT_SYNCHRONOUS MS_SYNCHRONOUS
#define MNT_UPDATE      MS_REMOUNT
#define MNT_NOATIME     MS_NOATIME
#define MNT_RELATIME    MS_RELATIME
#define MNT_STRICTATIME MS_STRICTATIME

/* bsd flags linux doesn't have, above its bits */
#define MNT_ASYNC       0x100000000ul
#define MNT_RELOAD      0x200000000ul
#define MNT_SUIDDIR     0x400000000ul
#define MNT_NOCLUSTERR  0x800000000ul
#define MNT_NOCLUSTERW  0x1000000000ul
#define MNT_SNAPSHOT    0x2000000000ul

#endif /* COSMOPOLITAN_LIBC_SYSV_CONSTS_MOUNT_H_ */
