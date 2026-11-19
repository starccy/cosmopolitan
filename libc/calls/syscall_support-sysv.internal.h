#ifndef COSMOPOLITAN_LIBC_CALLS_SYSCALL_SUPPORT_SYSV_INTERNAL_H_
#define COSMOPOLITAN_LIBC_CALLS_SYSCALL_SUPPORT_SYSV_INTERNAL_H_
COSMOPOLITAN_C_START_

struct iovec;
/*───────────────────────────────────────────────────────────────────────────│─╗
│ cosmopolitan § syscalls » system five » structless support               ─╬─│┼
╚────────────────────────────────────────────────────────────────────────────│*/

long __syscall2(long, long, int);
int __syscall2i(long, long, int) asm("__syscall2");
long __syscall3(long, long, long, int);
int __syscall3i(long, long, long, int) asm("__syscall3");
long __syscall4(long, long, long, long, int);
int __syscall4i(long, long, long, long, int) asm("__syscall4");

bool __is_evil_path(const char *);
bool __path_ends_in_dot(const char *);
bool __is_linux_2_6_23(void);
bool __is_linux_2_6_39(void);
bool __is_linux_3_17(void);
bool32 sys_isatty_metal(int);
int __fixupnewfd(int, int);
int __linux2sig(int);
int __notziposat(int, const char *);
int __sig2linux(int);
int __tkill(int, int, void *);
int __xoflags(int);
int _isptmaster(int);
int _ptsname(int, char *, size_t);
int getdomainname_linux(char *, size_t);
int gethostname_bsd(char *, size_t, int);
int gethostname_linux(char *, size_t);
int gethostname_nt(char *, size_t, int);
int sys_msyscall(void *, size_t);
long sys_bogus(void);
ssize_t __getrandom(void *, size_t, unsigned);
void *__vdsosym(const char *, const char *);
void __onfork(void);
void __restore_rt();
void __restore_rt_netbsd(void);
void cosmo2flock(uintptr_t);
void flock2cosmo(uintptr_t);
int __resids_xnu(uint32_t[6]);
void __mlock_count(const void *, size_t, bool);
bool __mlock_overlaps(const void *, size_t);
void __mlock_wipe(void);
int __mlock_mapped_xnu(void *, size_t, int);
void __populate_xnu(void *, size_t);
size_t __readable_prefix_xnu(const struct iovec *, int);
ssize_t __pwritev_partial_xnu(int, const struct iovec *, int, int64_t);
int __dontfork_xnu(void *, size_t, bool);
void __dontfork_unmapped_xnu(void *, size_t);
void __dontfork_forked_xnu(void);
void __dontfork_moved_xnu(void *, size_t, void *, size_t);
void __mapfile_moved_xnu(void *, size_t, void *, size_t);
void __mapfile_note_xnu(void *, size_t, int, int64_t);
void __mapfile_unmapped_xnu(void *, size_t);
bool __mapfile_at_xnu(const void *, char *, size_t, int64_t *);
int __mlock_grow_xnu(void *, size_t, size_t);
void __mlock_moved_xnu(void *, size_t, void *, size_t);
int __munlock_ranges(void);
void __ptmx_opened_xnu(int);
int __ptm_slave_xnu(int, int);
bool __ptsname_xnu(const char *, char[64]);
bool __ptsname_linux_xnu(char *);
void __pts_ctty_xnu(int, const char *);
void __pts_opened_xnu(int, const char *);
int __ioctl_tty_xnu(int, unsigned long, void *);

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_CALLS_SYSCALL_SUPPORT_SYSV_INTERNAL_H_ */
