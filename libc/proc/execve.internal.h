#ifndef COSMOPOLITAN_LIBC_CALLS_EXECVE_SYSV_H_
#define COSMOPOLITAN_LIBC_CALLS_EXECVE_SYSV_H_
COSMOPOLITAN_C_START_

bool IsApeLoadable(char[8]);
bool IsApeMagic(const char[8]);
int __execve_script(const char *, char *const[], char *const[]);
extern const char *__ape_loader_xnu;

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_CALLS_EXECVE_SYSV_H_ */
