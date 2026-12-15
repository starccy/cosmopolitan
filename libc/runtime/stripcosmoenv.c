#include "libc/dce.h"
#include "libc/runtime/runtime.h"
#include "libc/str/str.h"
#include "libc/intrin/weaken.h"
#include "libc/runtime/zipos.internal.h"
#include "libc/calls/internal.h"
#include "libc/proc/execve.internal.h"

// whether `name` is in the comma separated list `list`
static bool listed(const char *list, const char *name, size_t len) {
  while (*list) {
    const char *end = strchrnul(list, ',');
    if ((size_t)(end - list) == len && !memcmp(list, name, len))
      return true;
    list = *end ? end + 1 : end;
  }
  return false;
}

// what a cosmo parent hands its child through the win32 environment
// (pid, parent, fds, signal state, temp dir) is read at startup and
// isn't the program's environment: a program linux gives an empty
// environment sees none here either. the win32 block keeps them for
// a native child in between, which passes them on as they are.
// $__COSMO_ADDED names the ordinary variables the parent put into the
// block for win32's sake (SYSTEMROOT, COSMOSDRIVE), which go too
// linux: the loader's AT_EXECFN gives way to the path the parent's
// execve() was given, and is kept for the next one, see execve-sysv.c
static textstartup void PutExecfn(const char *execfn) {
  for (unsigned long *p = __auxv; p && p[0]; p += 2)
    if (p[0] == 31 /* AT_EXECFN */) {
      __ape_loader_xnu = (const char *)p[1];
      p[1] = (unsigned long)execfn;
      return;
    }
}

// the value of $_COSMO_CWD, which __zipos_importcwd() reads once the
// runtime is up
const char *__zipos_cwdvar;

__attribute__((__constructor__(20))) textstartup void __strip_cosmo_env(void) {
  if ((IsXnu() || IsLinux()) && environ) {
    // the no_new_privs bit a cosmo parent's execve() passed, see prctl.c
    char **r = environ, **w = environ;
    for (; *r; ++r) {
      if (!strncmp(*r, "_NNP=", 5)) {
        if (_weaken(__nnp_inherited))
          *_weaken(__nnp_inherited) = true;
        continue;
      }
      // the virtual working directory a cosmo parent was in
      if (!strncmp(*r, "_COSMO_CWD=", 11)) {
        __zipos_cwdvar = *r + 11;
        continue;
      }
      // the parent's execve() path, read by cosmo2.c on xnu
      if (!strncmp(*r, "_EXECFN=", 8)) {
        if (IsLinux())
          PutExecfn(*r + 8);
        continue;
      }
      *w++ = *r;
    }
    *w = 0;
    return;
  }
  if (!IsWindows() || !environ)
    return;
  const char *added = "", *noeq = "";
  for (char **r = environ; *r; ++r) {
    if (!strncmp(*r, "__COSMO_ADDED=", 14))
      added = *r + 14;
    if (!strncmp(*r, "__COSMO_NOEQ=", 13))
      noeq = *r + 13;
    if (!strncmp(*r, "_COSMO_CWD=", 11))
      __zipos_cwdvar = *r + 11;
  }
  char **r = environ, **w = environ;
  for (; *r; ++r) {
    char *s = *r;
    // an entry the parent gave no "=" loses the one win32 wanted
    char *end = strchr(s, '=');
    if (end && !end[1] && listed(noeq, s, end - s))
      *end = 0;
    if (s[0] == '_' && (!strncmp(s, "_COSMO_", 7) || !strncmp(s, "__COSMO_", 8) ||
                        !strncmp(s, "_SIGS=", 6) || !strncmp(s, "_MASK=", 6) ||
                        !strncmp(s, "_IGNS=", 6)))
      continue;
    if (end && listed(added, s, end - s))
      continue;
    *w++ = *r;
  }
  *w = 0;
}
