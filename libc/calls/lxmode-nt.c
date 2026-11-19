#include "libc/calls/internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/dce.h"
#include "libc/nt/enum/accessmask.h"
#include "libc/nt/createfile.h"
#include "libc/nt/enum/creationdisposition.h"
#include "libc/nt/enum/filesharemode.h"
#include "libc/nt/nt/file.h"
#include "libc/nt/enum/fileinfobyhandleclass.h"
#include "libc/nt/enum/fileflagandattributes.h"
#include "libc/nt/files.h"
#include "libc/nt/memory.h"
#include "libc/nt/ntdll.h"
#include "libc/nt/runtime.h"
#include "libc/nt/struct/filebasicinformation.h"
#include "libc/nt/struct/filetime.h"
#include "libc/nt/synchronization.h"
#include "libc/nt/struct/iostatusblock.h"
#include "libc/nt/struct/objectattributes.h"
#include "libc/nt/struct/unicodestring.h"
#include "libc/str/str.h"

// the mode linux keeps, on windows: the $LXMOD extended attribute wsl
// keeps it in, file type bits included. FileStatLxInformation reads it
// back, given a handle that may read extended attributes. a file that
// has none gets what fstat-nt.c makes of its windows attributes


#define FILE_OPEN                    1
#define FILE_CREATE                  2
#define FILE_WRITE_THROUGH           2
#define FILE_SYNCHRONOUS_IO_NONALERT 0x20
#define FILE_NON_DIRECTORY_FILE      0x40
#define FILE_DELETE_ON_CLOSE         0x1000
#define FILE_OPEN_FOR_BACKUP_INTENT  0x4000
#define FILE_OPEN_REPARSE_POINT      0x200000

#define OBJ_INHERIT          2
#define OBJ_CASE_INSENSITIVE 0x40


// FILE_FULL_EA_INFORMATION with the one attribute
struct LxModEa {
  uint32_t NextEntryOffset;
  uint8_t Flags;
  uint8_t EaNameLength;
  uint16_t EaValueLength;
  char EaName[7];
  char EaValue[4];
} forcealign(4);

/**
 * Reads the mode stored for the file `h` is open on.
 *
 * @return true and the mode at `*mode`, or false if there's none or
 *     the handle may not read it
 */
textwindows bool __lxmode_get_nt(int64_t h, uint32_t *mode) {
  int64_t ctime;
  return __lxinfo_get_nt(h, mode, &ctime) == 3;
}

/**
 * Asks FileStatLxInformation of the file `h` is open on: what
 * GetFileInformationByHandle() gives less the volume serial, plus the
 * time of the last status change and the stored mode, in one call. It
 * wants a handle that may read attributes and extended attributes, and
 * a file system that has it (ntfs)
 */
textwindows bool __statlx_nt(int64_t h, struct NtFileStatLx *lx) {
  struct NtIoStatusBlock iosb;
  return !NtQueryInformationFile(h, &iosb, lx, sizeof(*lx),
                                 kNtFileStatLxInformation);
}

/**
 * Reads what one query of the file `h` is open on says: the time of
 * its last status change, and the mode stored for it.
 *
 * @return 0 if the query failed, 1 with `*ctime` set, or 3 with
 *     `*ctime` and `*mode` set
 */
textwindows int __lxinfo_get_nt(int64_t h, uint32_t *mode, int64_t *ctime) {
  struct NtFileStatLx lx;
  if (!__statlx_nt(h, &lx))
    return 0;
  *ctime = lx.ChangeTime;
  if (!(lx.LxFlags & LX_FILE_METADATA_HAS_MODE))
    return 1;
  *mode = lx.LxMode;
  return 3;
}

/**
 * Stores `mode` for the file `h` is open on, opening it again if `h`
 * may not write extended attributes.
 */
// another handle on what `h` is open on, with `access`
static textwindows int64_t Again(int64_t h, uint32_t access) {
  struct NtIoStatusBlock iosb;
  struct NtUnicodeString us = {0, 0, u""};
  struct NtObjectAttributes oa = {sizeof(oa), h, &us, 0, 0, 0};
  int64_t w;
  if (NtCreateFile(&w, access | kNtSynchronize, &oa, &iosb, 0, 0,
                   kNtFileShareRead | kNtFileShareWrite | kNtFileShareDelete,
                   FILE_OPEN,
                   FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT |
                       FILE_OPEN_REPARSE_POINT,
                   0, 0))
    return -1;
  return w;
}

// a status change, which ntfs doesn't count an extended attribute as
static textwindows void Changed(int64_t h) {
  struct NtFileTime ft;
  GetSystemTimePreciseAsFileTime(&ft);
  struct NtFileBasicInformation bi = {0};
  bi.ChangeTime = (uint64_t)ft.dwHighDateTime << 32 | ft.dwLowDateTime;
  if (SetFileInformationByHandle(h, kNtFileBasicInfo, &bi, sizeof(bi)))
    return;
  int64_t w;
  if ((w = Again(h, kNtFileWriteAttributes)) != -1) {
    SetFileInformationByHandle(w, kNtFileBasicInfo, &bi, sizeof(bi));
    CloseHandle(w);
  }
}

/**
 * Creates the file `path16` names with `mode` stored on it from the
 * start, which saves the two calls storing it afterwards takes. The
 * other arguments are CreateFile()'s. The file must not exist.
 *
 * @return its handle, or -1 for the caller to go the long way round,
 *     which is also where the error comes from
 */
textwindows int64_t __lxmode_create_nt(const char16_t *path16, uint32_t access,
                                       uint32_t share, uint32_t flagsattr,
                                       uint32_t mode) {
  // only the flags whose translation is certain
  if (flagsattr &
      ~(0x7fb7 | kNtFileFlagOverlapped | kNtFileFlagWriteThrough |
        kNtFileFlagDeleteOnClose | kNtFileFlagBackupSemantics |
        kNtFileFlagOpenReparsePoint))
    return -1;
  uint32_t options = 0;
  if (!(flagsattr & kNtFileFlagOverlapped))
    options |= FILE_SYNCHRONOUS_IO_NONALERT;
  if (flagsattr & kNtFileFlagWriteThrough)
    options |= FILE_WRITE_THROUGH;
  if (flagsattr & kNtFileFlagDeleteOnClose) {
    options |= FILE_DELETE_ON_CLOSE;
    access |= kNtDelete;
  }
  if (flagsattr & kNtFileFlagBackupSemantics)
    options |= FILE_OPEN_FOR_BACKUP_INTENT;
  else
    options |= FILE_NON_DIRECTORY_FILE;
  if (flagsattr & kNtFileFlagOpenReparsePoint)
    options |= FILE_OPEN_REPARSE_POINT;
  struct NtUnicodeString name;
  if (RtlDosPathNameToNtPathName_U_WithStatus(path16, &name, 0, 0))
    return -1;
  struct LxModEa ea = {0, 0, 6, 4, "$LXMOD"};
  memcpy(ea.EaValue, &mode, 4);
  struct NtIoStatusBlock iosb;
  struct NtObjectAttributes oa = {sizeof(oa), 0, &name,
                                  OBJ_CASE_INSENSITIVE | OBJ_INHERIT, 0, 0};
  int64_t h;
  NtStatus st = NtCreateFile(
      &h, access | kNtSynchronize | kNtFileReadAttributes, &oa, &iosb, 0,
      flagsattr & 0x7fb7 & ~kNtFileAttributeDirectory, share, FILE_CREATE,
      options, &ea, sizeof(ea));
  RtlFreeHeap(GetProcessHeap(), 0, name.Data);
  return st ? -1 : h;
}

textwindows bool __lxmode_put_nt(int64_t h, uint32_t mode) {
  struct LxModEa ea = {0, 0, 6, 4, "$LXMOD"};
  memcpy(ea.EaValue, &mode, 4);
  struct NtIoStatusBlock iosb;
  if (!NtSetEaFile(h, &iosb, &ea, sizeof(ea))) {
    Changed(h);
    return true;
  }
  int64_t w;
  if ((w = Again(h, kNtFileWriteEa | kNtFileWriteAttributes)) == -1 &&
      (w = Again(h, kNtFileWriteEa)) == -1)
    return false;
  bool ok = !NtSetEaFile(w, &iosb, &ea, sizeof(ea));
  if (ok)
    Changed(w);
  CloseHandle(w);
  return ok;
}

// whether chmod() took the write bit off the directory at `path16`.
// the read-only attribute alone doesn't say so: explorer puts it on
// the folders it customized, Desktop and Documents among them, where
// it keeps nothing from being created or deleted
textwindows bool __dir_readonly_nt(const char16_t *path16) {
  uint32_t attr = GetFileAttributes(path16);
  if (attr == -1u || !(attr & kNtFileAttributeReadonly))
    return false;
  int64_t h = CreateFile(
      path16, kNtFileReadAttributes | kNtFileReadEa,
      kNtFileShareRead | kNtFileShareWrite | kNtFileShareDelete, 0,
      kNtOpenExisting, kNtFileFlagBackupSemantics, 0);
  if (h == -1)
    return false;
  uint32_t mode;
  bool readonly = __lxmode_get_nt(h, &mode) && !(mode & 0200);
  CloseHandle(h);
  return readonly;
}
