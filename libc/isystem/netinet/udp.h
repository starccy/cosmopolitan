#ifndef COSMOPOLITAN_LIBC_ISYSTEM_NETINET_UDP_H_
#define COSMOPOLITAN_LIBC_ISYSTEM_NETINET_UDP_H_
#include "libc/sysv/consts/sol.h"
#include "libc/sysv/consts/udp.h"
COSMOPOLITAN_C_START_

struct udphdr {
  union {
    struct {
      uint16_t uh_sport;
      uint16_t uh_dport;
      uint16_t uh_ulen;
      uint16_t uh_sum;
    };
    struct {
      uint16_t source;
      uint16_t dest;
      uint16_t len;
      uint16_t check;
    };
  };
};

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_ISYSTEM_NETINET_UDP_H_ */
