#ifndef COSMOPOLITAN_LIBC_CALLS_FLOCKS_H_
#define COSMOPOLITAN_LIBC_CALLS_FLOCKS_H_
#include "libc/calls/struct/sigset.h"
#include "libc/intrin/dll.h"
#include "libc/intrin/fds.h"
COSMOPOLITAN_C_START_

#define FILELOCK_CONTAINER(e) DLL_CONTAINER(struct FileLock, elem, e)

struct FileLock {
  struct Dll elem;
  intptr_t handle;
  int64_t dev;
  int64_t ino;
  int64_t off;
  int64_t len;
  int type;
  bool ofd;  // belongs to the open file description `handle`, not the process
};

struct flock;
void __flocks_publish(int64_t, int64_t, struct Dll *);
bool __flocks_holder(int64_t, int64_t, int64_t, int64_t, int, struct flock *);

int __flocks_fcntl(struct Fd *, int, int, uintptr_t, sigset_t);
int __flocks_lockfile(int64_t, uint32_t, int64_t, int64_t, sigset_t);
void __flocks_close(struct Fd *);
intptr_t __flocks_owner(struct Fd *, intptr_t, int64_t, int64_t);
void __flocks_wipe(void);

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_CALLS_FLOCKS_H_ */
