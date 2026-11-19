#ifndef COSMOPOLITAN_LIBC_CALLS_SYSCALL_SUPPORT_NT_INTERNAL_H_
#define COSMOPOLITAN_LIBC_CALLS_SYSCALL_SUPPORT_NT_INTERNAL_H_
#include "libc/intrin/fds.h"
#include "libc/limits.h"
#include "libc/nt/struct/overlapped.h"
COSMOPOLITAN_C_START_

#define POLL_INTERVAL_MS 33

void __nt_fast_tick(bool);

bool __nt_image_busy(const char16_t *);
bool isdirectory_nt(const char *) libcesque;
bool isregularfile_nt(const char *) libcesque;
bool issymlink_nt(const char *) libcesque;
bool32 sys_fchmod_nt_handle(intptr_t, uint32_t) libcesque;
#define kNtFileStatLxInformation  70
#define LX_FILE_METADATA_HAS_MODE 4
struct NtFileStatLx {
  int64_t FileId;
  int64_t CreationTime;
  int64_t LastAccessTime;
  int64_t LastWriteTime;
  int64_t ChangeTime;
  int64_t AllocationSize;
  int64_t EndOfFile;
  uint32_t FileAttributes;
  uint32_t ReparseTag;
  uint32_t NumberOfLinks;
  uint32_t EffectiveAccess;
  uint32_t LxFlags;
  uint32_t LxUid;
  uint32_t LxGid;
  uint32_t LxMode;
  uint32_t LxDeviceIdMajor;
  uint32_t LxDeviceIdMinor;
};
bool __statlx_nt(int64_t, struct NtFileStatLx *);
bool __lxmode_get_nt(int64_t, uint32_t *);
int __lxinfo_get_nt(int64_t, uint32_t *, int64_t *);
bool __lxmode_put_nt(int64_t, uint32_t);
bool __dir_readonly_nt(const char16_t *);
int64_t __lxmode_create_nt(const char16_t *, uint32_t, uint32_t, uint32_t,
                           uint32_t);
char16_t *__create_pipe_name(char16_t *) libcesque;
int __unixtodospath(const char *, char *, size_t) libcesque;
const char *__rewriteunixpath(const char *, char *) libcesque;
int __mkntpath(const char *, char16_t[static PATH_MAX]) libcesque;
int __mkntpathat(int, const char *, char16_t[static 1024]) libcesque;
int __follow_link_nt(int, const char *, bool, char[static 1024]);
int __follow_link(int, const char *, bool, char[static 1024]);
extern _Thread_local int __follow_link_depth;
int __mkunixpath(const char16_t *, char[static PATH_MAX]) libcesque;
int __mkunixpath_raw(const char16_t *, char[static PATH_MAX]) libcesque;
void __ntname_map(char16_t *, int, int) libcesque;
int __ntname_unmap(char *, int) libcesque;
int __tmpunfixpath(char[static PATH_MAX], int) libcesque;
const char16_t *__tmpdirpath_nt(void) libcesque;
int __realpath_nt(const char *, char[static PATH_MAX]) libcesque;
bool __nt_issymlink(const char16_t *) libcesque;
int __unc_fixpath(const char *, char *, size_t);
int __unc_cwd(char *, size_t);
int __unc_collapsed(const char *);
int __readntsym(intptr_t, char[static PATH_MAX], uint32_t *) libcesque;
int sys_fcntl_nt_setfl(struct Fd *, unsigned) libcesque;
int sys_pause_nt(void) libcesque;
char __getcosmosdrive(void) libcesque pureconst;
bool __hasregularparent(char16_t *) libcesque;
bool __ntdriveexists(int) libcesque;
int64_t __fix_enotdir(int64_t, char16_t *) libcesque;
int64_t __fix_enotdir2(int64_t, char16_t *, char16_t *) libcesque;
int64_t __winerr(void) libcesque;
int __winerrno(uint32_t) libcesque;
int64_t ntreturn(uint32_t) libcesque;
intptr_t __interruptible_start(uint64_t);
bool __defer_close_nt(int64_t);
void __interruptible_end(void);
void *GetProcAddressModule(const char *, const char *) libcesque;
bool32 RestrictFileWin32(intptr_t, uint32_t);

int __mkntpathath(int64_t, const char *, char16_t[static PATH_MAX],
                  bool) libcesque;

struct Fd;
bool __nt_syncio(struct Fd *) libcesque;
ssize_t sys_readwrite_nt(int, void *, size_t, ssize_t, int64_t, uint64_t,
                         bool32 (*)(int64_t, void *, uint32_t, uint32_t *,
                                    struct NtOverlapped *));
ssize_t sys_readwrite_nt_dontwait(int, void *, size_t, ssize_t, int64_t,
                                  uint64_t,
                                  bool32 (*)(int64_t, void *, uint32_t,
                                             uint32_t *, struct NtOverlapped *),
                                  bool);

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_CALLS_SYSCALL_SUPPORT_NT_INTERNAL_H_ */
