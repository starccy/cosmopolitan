#ifndef COSMOPOLITAN_LIBC_CALLS_NTTIMEZONE_INTERNAL_H_
#define COSMOPOLITAN_LIBC_CALLS_NTTIMEZONE_INTERNAL_H_
#include "libc/nt/struct/dynamictimezoneinformation.h"
COSMOPOLITAN_C_START_

// the iana name of the zone windows is set to, or null when it's not
// one the table knows
const char *__nt_zone_name(void);

// the zone as a posix TZ string made from its current rules, e.g.
// "<-08>8<-07>7,M3.2.0,M11.1.0"; buf holds 64 bytes
char *__nt_zone_posix(char *buf);
char *__nt_zone_posix_of(const struct NtDynamicTimeZoneInformation *,
                         char *buf);

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_CALLS_NTTIMEZONE_INTERNAL_H_ */
