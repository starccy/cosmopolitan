#ifndef COSMOPOLITAN_LIBC_ZIPOS_ZIPOS_H_
#define COSMOPOLITAN_LIBC_ZIPOS_ZIPOS_H_
COSMOPOLITAN_C_START_

#include "libc/calls/internal.h"
#include "libc/intrin/weaken.h"
#include "libc/sysv/consts/at.h"

#define ZIPOS_PATH_MAX 1024

#define ZIPOS_SYNTHETIC_DIRECTORY 0

#ifndef __cplusplus
#define _ZIPOS_ATOMIC(x) _Atomic(x)
#else
#define _ZIPOS_ATOMIC(x) x
#endif

struct stat;
struct iovec;
struct dirent;
struct Zipos;

struct ZiposUri {
  bool isvirtual;
  uint32_t len;
  char path[ZIPOS_PATH_MAX];
  const char *alias;  // public spelling of a mapped directory, the caller's string
  size_t node;        // the index node the public path is, or zero
};

struct ZiposHandle {
  struct ZiposHandle *next;
  struct Zipos *zipos;
  size_t size;
  size_t mapsize;
  size_t cfile;
  bool isvirtual;
  size_t aliasoff;
  _ZIPOS_ATOMIC(size_t) refs;
  _ZIPOS_ATOMIC(size_t) pos;
  uint8_t *mem;
  uint8_t data[];
};

struct Zipos {
  long pagesz;
  uint8_t *map;
  uint8_t *cdir;
  uint64_t dev;
  size_t *index;
  size_t records;
  size_t mapsize;
  size_t mapskip;  // bytes at the front of the map that were unmapped
  _ZIPOS_ATOMIC(size_t) refs;  // open handles, and one while it's current
  struct Zipos *retired;  // the next store waiting to be released
};

int __zipos_close(int);
void __zipos_drop(struct ZiposHandle *);
struct ZiposHandle *__zipos_keep(struct ZiposHandle *);
struct Zipos *__zipos_get(void);
struct Zipos *__zipos_enter(void);
void __zipos_leave(void);
int __zipos_attach(struct Zipos *, int);
void __zipos_release(struct Zipos *);
extern _ZIPOS_ATOMIC(struct Zipos *) __zipos_cur;
extern _ZIPOS_ATOMIC(int) __zipos_readers;
bool __zipos_initializing(void);
size_t __zipos_normpath(char *, const char *, size_t);
const char *__zipos_remap(const char *, char *, size_t);
bool __zipos_remap_active(void);
int __zipos_lookup(const char *, struct ZiposUri *);
const char *__zipos_dirpath(size_t, char *, size_t);
bool __zipos_present(size_t);
bool __zipos_ischild(size_t, const char *);
size_t __zipos_child(size_t, size_t, struct dirent *);
size_t __zipos_fdnode(int);
void __zipos_setfdnode(int, int, const char *);
int __zipos_resolve_slow(int *, const char **, char *, size_t,
                         struct ZiposUri *);
extern int __zipos_bundle_state;  // 0 not loaded, 1 no mappings, 2 otherwise
extern bool __zipos_incwd;        // the working directory is in the zip
// room for "_COSMO_CWD=", a length, the host's directory and the virtual one
#define ZIPOS_CWDVAR_MAX (11 + 21 + 1 + PATH_MAX + ZIPOS_PATH_MAX)
int __zipos_chdir(const char **, char *, size_t);
int __zipos_fchdir(int);
int __zipos_getcwd(char *, size_t);
int __zipos_setcwd(const char *);
bool __zipos_exportcwd(char *, size_t);
extern const char *__zipos_cwdvar;
const char *__zipos_cwdjoin(const char *, char *, size_t);

// resolves a path for openat() and friends; see __zipos_resolve_slow().
// with no mappings, only an explicit /zip path or a zip directory
// descriptor needs the index
forceinline int __zipos_resolve(int *dirfd, const char **path, char *buf,
                                size_t cap, struct ZiposUri *out) {
  const char *p = *path;
  if (!_weaken(__zipos_resolve_slow))
    return 0;
  if (*_weaken(__zipos_bundle_state) == 1 &&
      (p[0] == '/' ? !(p[1] == 'z' && p[2] == 'i' && p[3] == 'p' &&
                       (!p[4] || p[4] == '/'))
                   : !__isfdkind(*dirfd, kFdZip) &&
                         !(*dirfd == AT_FDCWD && *_weaken(__zipos_incwd))))
    return 0;
  return _weaken(__zipos_resolve_slow)(dirfd, path, buf, cap, out);
}
ssize_t __zipos_find(struct Zipos *, struct ZiposUri *);
ssize_t __zipos_scan(struct Zipos *, struct ZiposUri *);
ssize_t __zipos_parseuri(const char *, struct ZiposUri *);
uint64_t __zipos_inode(struct Zipos *, int64_t, const void *, size_t);
int __zipos_open(struct ZiposUri *, int);
int __zipos_open_store(struct ZiposUri *, int);
enum {
  kZiposPut = 1,
  kZiposDel,
  kZiposMkdir,
  kZiposRmdir,
  kZiposMove,
  kZiposDelTree,    // the name and all below it, whether or not it's there
  kZiposEnsureDir,  // mkdir that takes a directory that exists
};

// a change to the store, see zipos-write.c
struct ZiposEdit {
  int op;
  const char *name;
  size_t len;
  const char *to;
  size_t tolen;
  const uint8_t *data;
  size_t size;
  unsigned mode;
};

int __zipos_commit(const struct ZiposEdit *, size_t, int);
bool __zipos_exe(char[1024]);
int __zipos_reload(void);
int __zipos_opendir(struct ZiposUri *, int);
int __zipos_merge(void);
int __zipos_ovl_open(struct ZiposUri *, int);
int __zipos_ovl_stat(struct ZiposUri *, struct stat *);
int __zipos_ovl_access(struct ZiposUri *, int);
int __zipos_ovl_wopen(struct ZiposUri *, int, int);
int __zipos_ovl_unlink(struct ZiposUri *, bool);
int __zipos_ovl_mkdir(struct ZiposUri *, unsigned);
int __zipos_ovl_rename(struct ZiposUri *, struct ZiposUri *);
int __zipos_ovl_merge(void);
void *__zipos_ovl_opendir(const char *, size_t);
bool __zipos_ovl_hidden(const char *, size_t, const char *);
bool __zipos_ovl_internal(const char *, size_t, const char *);
int __zipos_wopen(struct ZiposUri *, const char *, int, int);
int __zipos_wclose(int, int (*)(int));
int __zipos_wunlink(int, const char *, int);
int __zipos_wmkdir(int, const char *, unsigned);
int __zipos_wrename(int, const char *, int, const char *);
extern _ZIPOS_ATOMIC(int) __zipos_wcount;
int __zipos_postdup(int, int);
int __zipos_access(struct ZiposUri *, int);
int __zipos_stat(struct ZiposUri *, struct stat *);
int __zipos_fstat(struct ZiposHandle *, struct stat *);
int __zipos_stat_impl(struct Zipos *, size_t, struct stat *);
ssize_t __zipos_read(struct ZiposHandle *, const struct iovec *, size_t,
                     ssize_t);
int64_t __zipos_seek(struct ZiposHandle *, int64_t, unsigned);
int __zipos_notat(int, const char *);
void *__zipos_mmap(void *, uint64_t, int32_t, int32_t, struct ZiposHandle *,
                   int64_t);

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_ZIPOS_ZIPOS_H_ */
