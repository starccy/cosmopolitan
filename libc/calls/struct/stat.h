#ifndef COSMOPOLITAN_LIBC_CALLS_STRUCT_STAT_H_
#define COSMOPOLITAN_LIBC_CALLS_STRUCT_STAT_H_
#include "libc/calls/struct/timespec.h"
COSMOPOLITAN_C_START_

#ifdef __aarch64__
struct stat {
  uint64_t st_dev;           /* 0: id of device with file */
  uint64_t st_ino;           /* 8: inode number in disk b-tree */
  uint32_t st_mode;          /* 16: octal file mask thing */
  uint32_t st_nlink;         /* 20: hard link count */
  uint32_t st_uid;           /* 24: user id of owner */
  uint32_t st_gid;           /* 28: group id of owning group */
  uint64_t st_rdev;          /* 32: id of device if a special file */
  int64_t st_birthtime;      /* 40: seconds, where linux has padding */
  int64_t st_size;           /* 48: bytes in file */
  int32_t st_blksize;        /* 56: preferred chunking */
  uint32_t st_birthtimensec; /* 60: where linux has padding */
  int64_t st_blocks;         /* 64: number of 512-byte pages allocated */
  struct timespec st_atim;   /* 72: access time */
  struct timespec st_mtim;   /* 88: modified time */
  struct timespec st_ctim;   /* 104: complicated time */
  uint32_t st_flags;         /* 120: xnu/bsd only */
  uint32_t st_gen;           /* 124: xnu/bsd only */
};
#else
struct stat {
  uint64_t st_dev;         /* 0: id of device with file */
  uint64_t st_ino;         /* 8: inode number in disk b-tree */
  uint64_t st_nlink;       /* 16: hard link count */
  uint32_t st_mode;        /* 24: octal file mask thing */
  uint32_t st_uid;         /* 28: user id of owner */
  uint32_t st_gid;         /* group id of owning group */
  uint32_t st_flags;       /* nt/xnu/bsd-only */
  uint64_t st_rdev;        /* id of device if a special file */
  int64_t st_size;         /* bytes in file */
  int64_t st_blksize;      /* preferred chunking for underlying filesystem */
  int64_t st_blocks;       /* number of 512-byte pages allocated to file */
  struct timespec st_atim; /* access time */
  struct timespec st_mtim; /* modified time */
  struct timespec st_ctim; /* complicated time */
  struct timespec st_birthtim;
  uint64_t st_gen; /* xnu/bsd only */
};
#define st_birthtime     st_birthtim.tv_sec
#define st_birthtimensec st_birthtim.tv_nsec
#endif

int stat(const char *, struct stat *);
int lstat(const char *, struct stat *);
int fstat(int, struct stat *);
int fstatat(int, const char *, struct stat *, int);

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_CALLS_STRUCT_STAT_H_ */
