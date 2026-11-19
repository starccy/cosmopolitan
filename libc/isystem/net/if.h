#ifndef COSMOPOLITAN_LIBC_ISYSTEM_NET_IF_H_
#define COSMOPOLITAN_LIBC_ISYSTEM_NET_IF_H_
#include "libc/sock/ifname.h"
#include "libc/sock/struct/ifconf.h"
#include "libc/sock/struct/ifreq.h"
#include "libc/sysv/consts/iff.h"

/* the kernel's <linux/if.h> skips what's defined here */
#define __UAPI_DEF_IF_IFCONF                                  0
#define __UAPI_DEF_IF_IFMAP                                   0
#define __UAPI_DEF_IF_IFNAMSIZ                                0
#define __UAPI_DEF_IF_IFREQ                                   0
#define __UAPI_DEF_IF_NET_DEVICE_FLAGS                        0
#define __UAPI_DEF_IF_NET_DEVICE_FLAGS_LOWER_UP_DORMANT_ECHO 0

#endif /* COSMOPOLITAN_LIBC_ISYSTEM_NET_IF_H_ */
