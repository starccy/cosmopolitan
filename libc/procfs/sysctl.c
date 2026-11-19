#include "libc/calls/struct/utsname.h"
#include "libc/procfs/internal.h"
#include "libc/stdio/rand.h"
#include "libc/str/str.h"

// /proc/sys/**. Nearly all of it is constants: the point of these files is
// that a reader finds a parseable value, not that the value steers anything,
// since there is no kernel behind them to steer. The exceptions are hostname,
// which is real, and kernel/random/{uuid,boot_id}, which carry the Linux
// semantics of fresh per read and fixed per boot.
//
// Writes are not modeled: opening one of these files for writing fails
// with EACCES (open.c), the answer an unprivileged process gets on Linux.

const char *const pfs_sys_dirs[] = {"kernel", "kernel/random", "kernel/keys",
                                    "vm",     "fs",            "user",
                                    "net",    "net/core",      "net/ipv4",
                                    "net/ipv6", 0};

// the local port range, which a write changes
static char g_port_range[32] = "32768\t60999";
static int g_port_lo, g_port_hi;

/**
 * The ephemeral port range a write to ip_local_port_range set, which
 * bind() picks from on the hosts whose kernels keep their own, see
 * bind.c. False when nothing was written.
 */
bool __procfs_port_range(int *lo, int *hi) {
  if (!g_port_lo)
    return false;
  *lo = g_port_lo;
  *hi = g_port_hi;
  return true;
}

int pfs_sys_write(const char *rest, const char *text, size_t n) {
  if (strcmp(rest, "net/ipv4/ip_local_port_range"))
    return -EACCES;
  if (!text)
    return 0;
  char tmp[64];
  if (n >= sizeof tmp)
    return -EINVAL;
  memcpy(tmp, text, n);
  tmp[n] = 0;
  char *end;
  long lo = strtol(tmp, &end, 10);
  if (end == tmp)
    return -EINVAL;
  long hi = strtol(end, &end, 10);
  if (lo < 1 || hi > 65535 || lo > hi)
    return -EINVAL;
  snprintf(g_port_range, sizeof g_port_range, "%d\t%d", (int)lo, (int)hi);
  g_port_lo = lo;
  g_port_hi = hi;
  return 0;
}

const char *const pfs_sys_files[] = {"kernel/ostype",
                                     "kernel/osrelease",
                                     "kernel/version",
                                     "kernel/hostname",
                                     "kernel/domainname",
                                     "kernel/pid_max",
                                     "kernel/threads-max",
                                     "kernel/cap_last_cap",
                                     "kernel/overflowuid",
                                     "kernel/overflowgid",
                                     "kernel/randomize_va_space",
                                     "kernel/shmmax",
                                     "kernel/shmall",
                                     "kernel/shmmni",
                                     "kernel/sem",
                                     "kernel/msgmni",
                                     "kernel/msgmax",
                                     "kernel/msgmnb",
                                     "kernel/random/uuid",
                                     "kernel/random/boot_id",
                                     "kernel/keys/maxkeys",
                                     "kernel/keys/maxbytes",
                                     "vm/overcommit_memory",
                                     "vm/max_map_count",
                                     "vm/mmap_min_addr",
                                     "fs/file-max",
                                     "fs/file-nr",
                                     "fs/nr_open",
                                     "user/max_user_namespaces",
                                     "net/core/somaxconn",
                                     "net/core/rmem_max",
                                     "net/core/wmem_max",
                                     "net/core/rmem_default",
                                     "net/core/wmem_default",
                                     "net/ipv4/ip_forward",
                                     "net/ipv4/ip_local_port_range",
                                     "net/ipv4/tcp_sack",
                                     "net/ipv4/tcp_recovery",
                                     "net/ipv4/tcp_rmem",
                                     "net/ipv4/tcp_wmem",
                                     "net/ipv4/tcp_fin_timeout",
                                     "net/ipv4/tcp_keepalive_time",
                                     "net/ipv4/tcp_keepalive_intvl",
                                     "net/ipv4/tcp_keepalive_probes",
                                     "net/ipv4/tcp_syncookies",
                                     "net/ipv4/ip_default_ttl",
                                     "net/ipv6/auto_flowlabels",
                                     "net/ipv6/bindv6only",
                                     "net/ipv6/ip6frag_time",
                                     "net/ipv6/ip_nonlocal_bind",
                                     0};

static void emit_uuid(struct pfs_buf *b, const uint8_t r[16]) {
  pfs_printf(b,
             "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-"
             "%02x%02x%02x%02x%02x%02x\n",
             r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[8], r[9], r[10],
             r[11], r[12], r[13], r[14], r[15]);
}

bool pfs_gen_sys_file(struct pfs_buf *b, const char *rest) {
  if (!strcmp(rest, "kernel/ostype"))
    return pfs_printf(b, "%s\n", pfs_kernel_sysname()), true;
  if (!strcmp(rest, "kernel/osrelease"))
    return pfs_printf(b, "%s\n", pfs_kernel_release()), true;
  if (!strcmp(rest, "kernel/version")) {
    if (IsWindows()) {
      // linux's shape, "#<build number> SMP <the rest>"
      uint32_t ubr = 0;
      nt_version_dword(u"UBR", &ubr);
      return pfs_printf(b, "#%u SMP %s\n", ubr, pfs_kernel_version()), true;
    }
    if (IsXnuSilicon()) {
      // the build is the number in the "xnu-NNNN" of the kernel's string
      const char *v = pfs_kernel_version(), *x = strstr(v, "xnu-");
      unsigned n = 0;
      for (x = x ? x + 4 : ""; *x >= '0' && *x <= '9'; ++x)
        n = n * 10 + (*x - '0');
      return pfs_printf(b, "#%u SMP %s\n", n ? n : 1, v), true;
    }
    return pfs_printf(b, "%s\n", pfs_kernel_version()), true;
  }
  if (!strcmp(rest, "kernel/hostname")) {
    // uname()'s nodename, which is cut to linux's limit for a host name
    struct utsname u;
    if (uname(&u))
      strcpy(u.nodename, "localhost");
    return pfs_printf(b, "%s\n", u.nodename), true;
  }
  if (!strcmp(rest, "kernel/domainname")) {
    struct utsname u;
    const char *d = uname(&u) ? "(none)" : u.domainname;
    return pfs_printf(b, "%s\n", *d ? d : "(none)"), true;
  }
  if (!strcmp(rest, "kernel/cap_last_cap"))
    return pfs_printf(b, "40\n"), true;
  if (!strcmp(rest, "kernel/overflowuid") ||
      !strcmp(rest, "kernel/overflowgid"))
    return pfs_printf(b, "65534\n"), true;
  if (!strcmp(rest, "kernel/randomize_va_space"))
    return pfs_printf(b, "2\n"), true;
  if (!strcmp(rest, "kernel/keys/maxkeys"))
    return pfs_printf(b, "200\n"), true;
  if (!strcmp(rest, "kernel/keys/maxbytes"))
    return pfs_printf(b, "20000\n"), true;
  if (!strcmp(rest, "vm/max_map_count"))
    return pfs_printf(b, "65530\n"), true;
  if (!strcmp(rest, "vm/mmap_min_addr"))
    return pfs_printf(b, "65536\n"), true;
  if (!strcmp(rest, "user/max_user_namespaces"))
    return pfs_printf(b, "15076\n"), true;
  // the network knobs, linux's defaults
  if (!strncmp(rest, "net/", 4)) {
    static const struct {
      const char *name, *value;
    } kNet[] = {
        {"core/somaxconn", "4096"},        {"core/rmem_max", "212992"},
        {"core/wmem_max", "212992"},       {"core/rmem_default", "212992"},
        {"core/wmem_default", "212992"},   {"ipv4/ip_forward", "0"},
        {"ipv4/tcp_sack", "1"},            {"ipv4/tcp_recovery", "1"},
        {"ipv4/tcp_rmem", "4096\t131072\t6291456"},
        {"ipv4/tcp_wmem", "4096\t16384\t4194304"},
        {"ipv4/tcp_fin_timeout", "60"},    {"ipv4/tcp_keepalive_time", "7200"},
        {"ipv4/tcp_keepalive_intvl", "75"}, {"ipv4/tcp_keepalive_probes", "9"},
        {"ipv4/tcp_syncookies", "1"},      {"ipv4/ip_default_ttl", "64"},
        {"ipv6/auto_flowlabels", "1"},     {"ipv6/bindv6only", "0"},
        {"ipv6/ip6frag_time", "60"},       {"ipv6/ip_nonlocal_bind", "0"},
    };
    if (!strcmp(rest + 4, "ipv4/ip_local_port_range"))
      return pfs_printf(b, "%s\n", g_port_range), true;
    for (size_t i = 0; i < ARRAYLEN(kNet); i++)
      if (!strcmp(rest + 4, kNet[i].name))
        return pfs_printf(b, "%s\n", kNet[i].value), true;
  }
  // the sysv ipc limits as linux ships them
  static const struct {
    const char *name, *value;
  } kIpc[] = {
      {"kernel/shmmax", "18446744073692774399"},
      {"kernel/shmall", "18446744073692774399"},
      {"kernel/shmmni", "4096"},
      {"kernel/sem", "32000\t1024000000\t500\t32000"},
      {"kernel/msgmni", "32000"},
      {"kernel/msgmax", "8192"},
      {"kernel/msgmnb", "16384"},
  };
  for (size_t i = 0; i < ARRAYLEN(kIpc); i++)
    if (!strcmp(rest, kIpc[i].name))
      return pfs_printf(b, "%s\n", kIpc[i].value), true;
  if (!strcmp(rest, "kernel/pid_max"))
    return pfs_printf(b, "4194304\n"), true;
  if (!strcmp(rest, "kernel/threads-max"))
    return pfs_printf(b, "65536\n"), true;
  if (!strcmp(rest, "kernel/random/uuid")) {
    uint8_t r[16] = {0};
    getentropy(r, sizeof r);
    r[6] = (r[6] & 0x0f) | 0x40;  // version 4
    r[8] = (r[8] & 0x3f) | 0x80;  // variant 1
    return emit_uuid(b, r), true;
  }
  if (!strcmp(rest, "kernel/random/boot_id")) {
    // fixed for as long as the machine is up: hashed from the boot time
    uint64_t boot = pfs_boot_filetime();
    uint8_t r[16];
    uint64_t h = 0xcbf29ce484222325ull;
    for (int i = 0; i < 16; i++) {
      h ^= (boot >> (i * 4 % 64)) & 0xff;
      h *= 0x100000001b3ull;
      r[i] = (uint8_t)(h >> 32);
    }
    r[6] = (r[6] & 0x0f) | 0x40;
    r[8] = (r[8] & 0x3f) | 0x80;
    return emit_uuid(b, r), true;
  }
  // nt charges commit for every writable page it hands out, so it's a
  // kernel that never overcommits; allocators that ask (jemalloc,
  // mimalloc) then reserve first and commit what they touch, rather
  // than mapping their arenas read-write and charging it all at once
  if (!strcmp(rest, "vm/overcommit_memory"))
    return pfs_printf(b, IsWindows() ? "2\n" : "0\n"), true;
  if (!strcmp(rest, "fs/file-max"))
    return pfs_printf(b, "1048576\n"), true;
  // the open files, none spare, and the file-max; linux counts the whole
  // system, this is the files this process has open
  if (!strcmp(rest, "fs/file-nr")) {
    int n = 0;
    for (int fd = 0; fd < __get_pib()->fds.n; ++fd)
      if (__get_pib()->fds.p[fd].kind != kFdEmpty)
        ++n;
    return pfs_printf(b, "%d\t0\t1048576\n", n), true;
  }
  if (!strcmp(rest, "fs/nr_open"))
    return pfs_printf(b, "1048576\n"), true;
  return false;
}
