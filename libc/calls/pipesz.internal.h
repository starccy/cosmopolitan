#ifndef COSMOPOLITAN_LIBC_CALLS_PIPESZ_INTERNAL_H_
#define COSMOPOLITAN_LIBC_CALLS_PIPESZ_INTERNAL_H_
#include "libc/calls/struct/sigset.h"
#include "libc/intrin/fds.h"
COSMOPOLITAN_C_START_

#define PIPE_DEFAULT_SZ 65536
#define PIPE_MAX_SZ     1048576
#define PIPE_BUF_LINUX  4096

int64_t __pipe_write_handle_nt(struct Fd *);
int __pipe_getsz_nt(struct Fd *);
ssize_t __pipe_room_nt(struct Fd *, int64_t);
size_t __pipe_fit_nt(size_t, ssize_t);
bool __pipe_writable_nt(struct Fd *, int64_t);
bool __pipe_reader_here_nt(struct Fd *, int64_t);
int64_t __pipe_room_watch_nt(void);
void __pipe_room_unwatch_nt(int64_t);
void __pipe_room_freed_nt(void);
int __pipe_fionread_nt(struct Fd *, int64_t);
ssize_t __pipe_take_nt(int, struct Fd *, int64_t, size_t, sigset_t);
int __pipe_fcntl_sz_nt(int, int, uintptr_t);
int __fifo_pipesz_nt(struct Fd *, int);

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_CALLS_PIPESZ_INTERNAL_H_ */
