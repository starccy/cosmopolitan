#include "libc/calls/calls.h"
#include "libc/calls/nttimezone.internal.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/struct/utsname.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/fmt/conv.h"
#include "libc/mem/mem.h"
#include "libc/nt/enum/reggetvalueflags.h"
#include "libc/nt/registry.h"
#include "libc/procfs/internal.h"
#include "libc/procfs/xnu.internal.h"
#include "libc/str/str.h"
#include "libc/stdio/stdio.h"
#include "libc/sysv/consts/at.h"
#include "libc/sysv/consts/dt.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/ok.h"
#include "libc/sysv/consts/s.h"
#include "libc/sysv/errfuns.h"
#include "libc/time.h"
#include "third_party/musl/passwd.h"

// /etc/passwd and /etc/group on windows, the same text getpwent() and
// getgrent() read there, for programs that parse the files themselves;
// /etc/os-release on windows and macos, which name the host system the
// way a linux distribution's file does; and the system trust store under
// the names the linux distributions give it, which is where a program
// built for linux looks for it (openssl-probe, go, curl and python all
// carry this list): on windows every name serves the ROOT certificate
// store (certs-nt.c), on macos the roots the keychain trusts for TLS
// (certs-xnu.c), or /etc/ssl/cert.pem where those can't be read. The
// directories those names live in can
// be stat'ed and listed. A real file or directory at the path wins.
// /etc/localtime on windows is a link to the host's zone under
// /usr/share/zoneinfo, and that directory, which windows doesn't have,
// is the copy of the database in /zip.
// On macos the link's text is respelled under /usr/share/zoneinfo.

static const char *const kCertFiles[] = {
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/ssl/cert.pem",
    "/etc/ssl/certs/cacert.pem",
    0,
};

#define XNU_CERTS "/etc/ssl/cert.pem"

enum { ETC_NONE, ETC_FILE, ETC_CERT, ETC_CERT_DIR, ETC_LOCALTIME, ETC_ZONEINFO };

#define ZONEINFO "/usr/share/zoneinfo"

static bool on_disk(const char *path) {
  struct stat st;
  int e = errno;
  pc_busy = 1;
  bool found = !fstatat(AT_FDCWD, path, &st, 0) || errno != ENOENT;
  pc_busy = 0;
  errno = e;
  return found;
}

// whether path names a directory on the way to one of the trust store
// files, /etc itself excluded
static bool is_cert_dir(const char *path) {
  size_t n = strlen(path);
  if (n < 6)
    return false;
  for (int i = 0; kCertFiles[i]; ++i)
    if (!strncmp(kCertFiles[i], path, n) && kCertFiles[i][n] == '/')
      return true;
  return false;
}

static bool is_cert_file(const char *path) {
  for (int i = 0; kCertFiles[i]; ++i)
    if (!strcmp(kCertFiles[i], path))
      return true;
  return false;
}

static int etc_kind(const char *path) {
  if (pc_busy || !path)
    return ETC_NONE;
  if (IsWindows() && !strncmp(path, ZONEINFO, sizeof ZONEINFO - 1) &&
      (!path[sizeof ZONEINFO - 1] || path[sizeof ZONEINFO - 1] == '/'))
    return on_disk(path) ? ETC_NONE : ETC_ZONEINFO;
  if (strncmp(path, "/etc/", 5))
    return ETC_NONE;
  int kind;
  if (!strcmp(path, "/etc/os-release")) {
    if (!IsWindows() && !IsXnu())
      return ETC_NONE;
    kind = ETC_FILE;
  } else if (!strcmp(path, "/etc/passwd") || !strcmp(path, "/etc/group")) {
    if (!IsWindows())
      return ETC_NONE;
    kind = ETC_FILE;
  } else if (!strcmp(path, "/etc/localtime")) {
    if (!IsWindows() || !__nt_zone_name())
      return ETC_NONE;
    kind = ETC_LOCALTIME;
  } else if (is_cert_file(path)) {
    kind = ETC_CERT;
  } else if (is_cert_dir(path)) {
    kind = ETC_CERT_DIR;
  } else {
    return ETC_NONE;
  }
  if (kind != ETC_FILE) {
    if (IsWindows()) {
    } else if (IsXnu()) {
      if (!on_disk(XNU_CERTS))
        return ETC_NONE;
    } else {
      return ETC_NONE;
    }
  }
  // the one file macos does have is served too, it's the stale bundle
  if (IsXnu() && kind == ETC_CERT && !strcmp(path, XNU_CERTS))
    return kind;
  return on_disk(path) ? ETC_NONE : kind;
}

// the same path under /zip
static void zip_path(char *buf, size_t n, const char *path) {
  strlcpy(buf, "/zip", n);
  strlcat(buf, path, n);
}

// where the localtime link points, and the file that answers for it
static void localtime_path(char *buf, size_t n, bool zip) {
  strlcpy(buf, zip ? "/zip/usr/share/zoneinfo/" : "/usr/share/zoneinfo/", n);
  strlcat(buf, __nt_zone_name(), n);
}

#define NT_VERSION_KEY u"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"

static textwindows bool nt_version_str(const char16_t *name, char *out,
                                       size_t n) {
  char16_t w[128];
  uint32_t cb = sizeof(w);
  if (RegGetValue(kNtHkeyLocalMachine, NT_VERSION_KEY, name, kNtRrfRtRegSz, 0,
                  w, &cb))
    return false;
  tprecode16to8(out, n, w);
  return true;
}

textwindows bool nt_version_dword(const char16_t *name, uint32_t *out) {
  uint32_t cb = sizeof(*out);
  return !RegGetValue(kNtHkeyLocalMachine, NT_VERSION_KEY, name,
                      kNtRrfRtRegDword, 0, out, &cb);
}

// the windows release from the registry: the build and its update
// revision, the feature update (24H2), the edition, and the marketing
// version, which is 11 from build 22000 on (ProductName still says 10
// there) and the year out of ProductName on a server
static textwindows char *nt_os_release_text(void) {
  char build[32], display[64], edition[64], type[64], product[128];
  char version[16], variant_id[64];
  uint32_t ubr;
  if (!nt_version_str(u"CurrentBuild", build, sizeof(build)))
    return 0;
  if (!nt_version_dword(u"UBR", &ubr))
    ubr = 0;
  if (!nt_version_str(u"DisplayVersion", display, sizeof(display)) &&
      !nt_version_str(u"ReleaseId", display, sizeof(display)))
    display[0] = 0;
  if (!nt_version_str(u"EditionID", edition, sizeof(edition)))
    edition[0] = 0;
  if (!nt_version_str(u"InstallationType", type, sizeof(type)))
    type[0] = 0;
  const char *name = "Windows";
  version[0] = 0;
  if (!strncmp(type, "Server", 6) &&
      nt_version_str(u"ProductName", product, sizeof(product))) {
    const char *p = strstr(product, "Server ");
    if (p) {
      p += 7;
      size_t i = 0;
      while (i < sizeof(version) - 1 && p[i] >= '0' && p[i] <= '9')
        version[i] = p[i], i++;
      version[i] = 0;
    }
    name = "Windows Server";
  }
  if (!version[0])
    strcpy(version, atoi(build) >= 22000 ? "11" : "10");
  for (size_t i = 0; i < sizeof(variant_id); ++i)
    if (!(variant_id[i] = edition[i] >= 'A' && edition[i] <= 'Z'
                              ? edition[i] + 32
                              : edition[i]))
      break;
  variant_id[sizeof(variant_id) - 1] = 0;
  char *s;
  if (asprintf(&s,
               "NAME=\"%s\"\n"
               "VERSION=\"%s%s%s (build %s.%u)\"\n"
               "ID=windows\n"
               "VERSION_ID=\"%s\"\n"
               "BUILD_ID=\"%s.%u\"\n"
               "VARIANT=\"%s\"\n"
               "VARIANT_ID=%s\n"
               "PRETTY_NAME=\"%s %s%s%s%s%s\"\n",
               name, version, *display ? " " : "", display, build, ubr, version,
               build, ubr, edition, variant_id, name, version,
               *edition ? " " : "", edition, *display ? " " : "", display) == -1)
    return 0;
  return s;
}

// NAME, VERSION and ID as uname() reports them, with macos named after
// its product rather than the darwin kernel
static char *os_release_text(void) {
  struct utsname u;
  char name[64], version[64], id[64];
  if (IsWindows()) {
    char *s = nt_os_release_text();
    if (s)
      return s;
  }
  if (uname(&u))
    return 0;
  strlcpy(name, u.sysname, sizeof(name));
  strlcpy(version, u.release, sizeof(version));
  if (IsXnu()) {
    size_t len = sizeof(version);
    strcpy(name, "macOS");
    if (pfs_xnu_sysctl("kern.osproductversion", version, &len) < 0)
      strlcpy(version, u.release, sizeof(version));
  }
  for (size_t i = 0; i < sizeof(id); ++i)
    if (!(id[i] = name[i] >= 'A' && name[i] <= 'Z' ? name[i] + 32 : name[i]))
      break;
  id[sizeof(id) - 1] = 0;
  char *s;
  if (asprintf(&s,
               "NAME=\"%s\"\nVERSION=\"%s\"\nID=%s\nVERSION_ID=\"%s\"\n"
               "PRETTY_NAME=\"%s %s\"\n",
               name, version, id, version, name, version) == -1)
    return 0;
  return s;
}

static char *etc_text(const char *path, size_t *n) {
  char *s = path[5] == 'o'   ? os_release_text()
            : path[5] == 'p' ? __create_synthetic_passwd_file()
                             : __create_synthetic_group_file();
  if (!s && !(s = strdup("")))
    return 0;
  *n = strlen(s);
  return s;
}

// the whole of the macos cert.pem
static char *xnu_certs_text(size_t *n) {
  struct stat st;
  char *s = 0;
  int e = errno;
  pc_busy = 1;
  int fd = openat(AT_FDCWD, XNU_CERTS, O_RDONLY | O_CLOEXEC);
  if (fd != -1) {
    if (!fstat(fd, &st) && (s = malloc(st.st_size + 1))) {
      ssize_t got = pread(fd, s, st.st_size, 0);
      if (got < 0) {
        free(s);
        s = 0;
      } else {
        s[got] = 0;
        *n = got;
      }
    }
    close(fd);
  }
  pc_busy = 0;
  errno = e;
  return s;
}

static char *certs_text(size_t *n) {
  char *s = IsWindows() ? __nt_ca_bundle(n) : __xnu_ca_bundle(n);
  if (!s && !IsWindows())
    s = xnu_certs_text(n);
  if (!s && (s = strdup("")))
    *n = 0;
  return s;
}

// the size without the text, which a bundle asks for from a priority 10
// constructor where malloc isn't up yet
static size_t certs_size(void) {
  if (IsWindows()) {
    ssize_t len = __nt_ca_bundle_size();
    return len > 0 ? len : 0;
  }
  ssize_t len = __xnu_ca_bundle_size();
  if (len > 0)
    return len;
  struct stat st;
  int e = errno;
  pc_busy = 1;
  int rc = fstatat(AT_FDCWD, XNU_CERTS, &st, 0);
  pc_busy = 0;
  errno = e;
  return rc ? 0 : st.st_size;
}

// the entries of a directory on the way to the trust store files: dots,
// then the next path component of every file below it
static int cert_dir_list(const char *path, struct pfs_virtent **out) {
  struct pc_list l = {0};
  size_t n = strlen(path);
  pc_list_add(&l, ".", DT_DIR);
  pc_list_add(&l, "..", DT_DIR);
  for (int i = 0; kCertFiles[i]; ++i) {
    const char *f = kCertFiles[i];
    if (strncmp(f, path, n) || f[n] != '/')
      continue;
    const char *leaf = f + n + 1;
    const char *slash = strchr(leaf, '/');
    char name[32];
    size_t len = slash ? (size_t)(slash - leaf) : strlen(leaf);
    if (len >= sizeof name)
      continue;
    memcpy(name, leaf, len);
    name[len] = 0;
    bool seen = false;
    for (int j = 0; j < l.n && !seen; ++j)
      seen = !strcmp(l.p[j].name, name);
    if (!seen)
      pc_list_add(&l, name, slash ? DT_DIR : DT_REG);
  }
  if (l.oom) {
    free(l.p);
    return -1;
  }
  *out = l.p;
  return l.n;
}

int pc_etc_open(int dirfd, const char *path, int flags) {
  int kind = etc_kind(path);
  if (kind == ETC_NONE)
    return -2;
  if (kind == ETC_ZONEINFO) {
    char file[PATH_MAX];
    zip_path(file, sizeof file, path);
    return openat(AT_FDCWD, file, flags, 0);
  }
  if (kind == ETC_LOCALTIME) {
    char file[PATH_MAX];
    if (flags & O_NOFOLLOW) {
      if (!(flags & _O_PATH))
        return eloop();
      localtime_path(file, sizeof file, false);
      struct ProcfsHandle *h = pc_handle_new(path);
      if (!h)
        return enomem();
      h->link = true;
      h->p = strdup(file);
      h->n = strlen(file);
      return pc_handle_fd(h, flags, S_IFLNK | 0777);
    }
    localtime_path(file, sizeof file, true);
    return openat(AT_FDCWD, file, flags, 0);
  }
  if (kind == ETC_CERT_DIR) {
    if ((flags & O_ACCMODE) != O_RDONLY || (flags & (O_CREAT | O_TRUNC)))
      return eisdir();
    struct pfs_virtent *ents;
    int n = cert_dir_list(path, &ents);
    if (n < 0)
      return enomem();
    struct ProcfsHandle *h = pc_handle_new(path);
    if (!h) {
      free(ents);
      return enomem();
    }
    h->dir = true;
    h->ents = ents;
    h->nents = n;
    return pc_handle_fd(h, flags, S_IFDIR | 0555);
  }
  if ((flags & O_ACCMODE) != O_RDONLY || (flags & (O_CREAT | O_TRUNC)))
    return -2;
  if (flags & O_DIRECTORY)
    return enotdir();
  size_t n;
  char *text;
  struct ProcfsHandle *h;
  text = kind == ETC_CERT ? certs_text(&n) : etc_text(path, &n);
  if (!text || !(h = pc_handle_new(path))) {
    free(text);
    return enomem();
  }
  h->p = text;
  h->n = n;
  h->fixed = true;
  return pc_handle_fd(h, flags, S_IFREG | 0444);
}

int pc_etc_stat(int dirfd, const char *path, struct stat *st, int flags) {
  size_t n = 0;
  char file[PATH_MAX];
  int kind = etc_kind(path);
  if (kind == ETC_NONE)
    return -2;
  if (kind == ETC_ZONEINFO) {
    zip_path(file, sizeof file, path);
    return fstatat(AT_FDCWD, file, st, flags);
  }
  if (kind == ETC_LOCALTIME && !(flags & AT_SYMLINK_NOFOLLOW)) {
    localtime_path(file, sizeof file, true);
    return fstatat(AT_FDCWD, file, st, 0);
  }
  memset(st, 0, sizeof *st);
  if (kind == ETC_CERT_DIR) {
    st->st_mode = S_IFDIR | 0555;
    st->st_nlink = 2;
  } else if (kind == ETC_LOCALTIME) {
    localtime_path(file, sizeof file, false);
    st->st_mode = S_IFLNK | 0777;
    st->st_nlink = 1;
    st->st_size = strlen(file);
  } else {
    if (kind == ETC_CERT)
      n = certs_size();
    else
      free(etc_text(path, &n));
    st->st_mode = S_IFREG | 0444;
    st->st_nlink = 1;
    st->st_size = n;
  }
  st->st_blksize = 4096;
  st->st_ino = pc_inode(path);
  struct timespec now;
  clock_gettime(CLOCK_REALTIME, &now);
  st->st_atim = st->st_mtim = st->st_ctim = now;
  return 0;
}

int pc_etc_access(int dirfd, const char *path, int amode) {
  int kind = etc_kind(path);
  if (kind == ETC_NONE)
    return -2;
  if (kind == ETC_ZONEINFO) {
    char file[PATH_MAX];
    zip_path(file, sizeof file, path);
    return faccessat(AT_FDCWD, file, amode, 0);
  }
  if (amode & W_OK)
    return eacces();
  if ((amode & X_OK) && kind != ETC_CERT_DIR)
    return eacces();
  return 0;
}

// macos keeps the zone files in /var/db/timezone/zoneinfo and points
// /etc/localtime there; /usr/share/zoneinfo is a link to the same place
static ssize_t xnu_localtime_link(char *buf, size_t bufsiz) {
  char target[PATH_MAX];
  ssize_t n;
  int e = errno;
  pc_busy = 1;
  n = readlinkat(AT_FDCWD, "/etc/localtime", target, sizeof target - 1);
  pc_busy = 0;
  if (n < 0)
    return -2;
  errno = e;
  target[n] = 0;
  const char *old = "/var/db/timezone/zoneinfo/";
  if (strncmp(target, old, strlen(old)))
    return -2;
  char link[PATH_MAX];
  strlcpy(link, ZONEINFO "/", sizeof link);
  strlcat(link, target + strlen(old), sizeof link);
  size_t len = strlen(link);
  if (len > bufsiz)
    len = bufsiz;
  memcpy(buf, link, len);
  return len;
}

ssize_t pc_etc_readlink(int dirfd, const char *path, char *buf, size_t bufsiz) {
  char file[PATH_MAX];
  if (IsXnu() && !pc_busy && path && !strcmp(path, "/etc/localtime"))
    return xnu_localtime_link(buf, bufsiz);
  int kind = etc_kind(path);
  if (kind == ETC_NONE)
    return -2;
  if (kind == ETC_ZONEINFO) {
    struct stat st;
    zip_path(file, sizeof file, path);
    return fstatat(AT_FDCWD, file, &st, AT_SYMLINK_NOFOLLOW) ? -1 : einval();
  }
  if (kind != ETC_LOCALTIME)
    return einval();
  localtime_path(file, sizeof file, false);
  size_t n = strlen(file);
  if (n > bufsiz)
    n = bufsiz;
  memcpy(buf, file, n);
  return n;
}
