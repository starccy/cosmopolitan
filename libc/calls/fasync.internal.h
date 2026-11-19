#ifndef COSMOPOLITAN_LIBC_CALLS_FASYNC_INTERNAL_H_
#define COSMOPOLITAN_LIBC_CALLS_FASYNC_INTERNAL_H_
COSMOPOLITAN_C_START_

struct Fd;

int __fasync_fcntl(int, int, uintptr_t);
int __fasync_ioctl(int, unsigned long, void *);
void __fasync_toggle(int, bool);
void __fasync_close(int);
void __fasync_wrote(int);
int __fasync_fcntl_xnu(int, int, uintptr_t);
void __fasync_toggle_xnu(int, bool);
void __fasync_close_xnu(int);
int __fd_newpipeid(void);
int __flockpipe_nt(struct Fd *, int);
void __flockpipe_close(struct Fd *);
struct stat;
int __flockpipe_xnu(int, const struct stat *, int);
void __flockpipe_close_xnu(int);

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_CALLS_FASYNC_INTERNAL_H_ */
