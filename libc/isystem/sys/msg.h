#ifndef COSMOPOLITAN_LIBC_ISYSTEM_SYS_MSG_H_
#define COSMOPOLITAN_LIBC_ISYSTEM_SYS_MSG_H_
#include "libc/calls/sysvipc.h"
#include "libc/calls/weirdtypes.h"
#include "libc/sysv/consts/msg.h"

#define MSG_NOERROR  010000
#define MSG_EXCEPT   020000
#define MSG_COPY     040000
#define MSG_STAT     11
#define MSG_INFO     12
#define MSG_STAT_ANY 13

#endif /* COSMOPOLITAN_LIBC_ISYSTEM_SYS_MSG_H_ */
