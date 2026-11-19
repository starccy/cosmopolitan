#ifndef COSMOPOLITAN_LIBC_SYSV_CONSTS_MSG_H_
#define COSMOPOLITAN_LIBC_SYSV_CONSTS_MSG_H_

#define MSG_OOB       1
#define MSG_PEEK      2
#define MSG_DONTROUTE 4
#define MSG_CTRUNC    8
#define MSG_TRUNC     0x20
#define MSG_DONTWAIT  0x40
#define MSG_WAITALL   0x100
#define MSG_NOSIGNAL  0x4000
#ifndef MSG_ERRQUEUE
#define MSG_ERRQUEUE  0x2000
#endif
#define MSG_FASTOPEN  0x20000000 /* linux only */
#define MSG_WAITFORONE 0x10000 /* recvmmsg */
#define MSG_CMSG_CLOEXEC 0x40000000 /* linux only */

#endif /* COSMOPOLITAN_LIBC_SYSV_CONSTS_MSG_H_ */
