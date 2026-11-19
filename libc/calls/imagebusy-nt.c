#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/dce.h"
#include "libc/nt/createfile.h"
#include "libc/nt/enum/accessmask.h"
#include "libc/nt/enum/creationdisposition.h"
#include "libc/nt/enum/fileflagandattributes.h"
#include "libc/nt/enum/filesharemode.h"
#include "libc/nt/files.h"
#include "libc/nt/runtime.h"

// whether the file at path16 is a windows image. the system holds a
// running image open without write sharing, which is the open for
// writing linux refuses with ETXTBSY
textwindows bool __nt_image_busy(const char16_t *path16) {
  int64_t h = CreateFile(
      path16, kNtGenericRead,
      kNtFileShareRead | kNtFileShareWrite | kNtFileShareDelete, 0,
      kNtOpenExisting, kNtFileAttributeNormal, 0);
  if (h == -1)
    return false;
  char mz[2];
  uint32_t got = 0;
  bool ok = ReadFile(h, mz, 2, &got, 0) && got == 2 && mz[0] == 'M' &&
            mz[1] == 'Z';
  CloseHandle(h);
  return ok;
}
