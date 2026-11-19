#ifndef COSMOPOLITAN_LIBC_CALLS_EXESUFFIX_INTERNAL_H_
#define COSMOPOLITAN_LIBC_CALLS_EXESUFFIX_INTERNAL_H_
#include "libc/calls/struct/stat.h"
COSMOPOLITAN_C_START_

#define kExeDirUnknown 0
#define kExeDirThere   1
#define kExeDirMissing 2

int __exe_miss_dir_nt(void);
int __exe_suffix_nt(int, const char *, char *, int);
int __fstatat_plain(int, const char *, struct stat *, int);
int __faccessat_plain(int, const char *, int, int);

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_CALLS_EXESUFFIX_INTERNAL_H_ */
