#ifndef COSMOPOLITAN_LIBC_STACK_H_
#define COSMOPOLITAN_LIBC_STACK_H_
#include "libc/thread/thread.h"
COSMOPOLITAN_C_START_

void cosmo_stack_lock(void);
void cosmo_stack_unlock(void);
void cosmo_stack_wipe(void);
errno_t __cosmo_stack_alloc(size_t *, size_t *, void **, bool);
errno_t __cosmo_stack_free(void *, size_t, size_t, bool);

bool TellOpenbsdThisIsStackMemory(void *, size_t);
bool FixupCustomStackOnOpenbsd(pthread_attr_t *);

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_STACK_H_ */
