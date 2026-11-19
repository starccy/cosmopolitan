#include "libc/proc/execve.internal.h"

// the loader this program was started by on xnu, which cosmo2.c finds
// in the auxv and execve-sysv.c starts the next program with
const char *__ape_loader_xnu;
