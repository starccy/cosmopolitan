#include "libc/calls/calls.h"
#include "libc/dce.h"
#include "libc/mem/mem.h"
#include "libc/procfs/internal.h"
#include "libc/runtime/syslib.internal.h"
#include "libc/str/str.h"
#include "libc/thread/thread.h"

// the trust store files on macos: the roots the system trusts for TLS
// as a PEM bundle, out of Security.framework. The system, admin and
// user trust settings are gone through in that order, a later one
// overriding an earlier one for the same certificate, and what ends up
// trusted as a root is kept. /etc/ssl/cert.pem, which etc.c falls back
// to, is a separate file that isn't kept in step with the keychain.
//
// The frameworks are loaded on first use. CoreFoundation is not usable
// in a forked child, which gets the fallback. Like certs-nt.c this is
// asked for a size before malloc works, so the certificates of a walk
// are held as CFData in a static table and nothing calls the str*
// family.

#ifdef __aarch64__

#define XNU_RTLD_LAZY  1
#define XNU_RTLD_LOCAL 4
#define CF_UTF8        0x08000100
#define CF_SINT32      3
#define SSL_POLICY_OID "1.2.840.113635.100.1.3"

// SecTrustSettingsResult
#define TRUST_ROOT    1
#define TRUST_AS_ROOT 2
#define TRUST_DENY    3

static struct {
  bool tried, ok;
  int pid;
  int (*SecTrustSettingsCopyCertificates)(int, void **);
  int (*SecTrustSettingsCopyTrustSettings)(void *, int, void **);
  void *(*SecCertificateCopyData)(void *);
  void *(*SecPolicyCopyProperties)(void *);
  long (*CFArrayGetCount)(void *);
  void *(*CFArrayGetValueAtIndex)(void *, long);
  void *(*CFStringCreateWithCString)(void *, const char *, uint32_t);
  unsigned char (*CFStringGetCString)(void *, char *, long, uint32_t);
  void *(*CFDictionaryGetValue)(void *, void *);
  unsigned char (*CFNumberGetValue)(void *, long, void *);
  const uint8_t *(*CFDataGetBytePtr)(void *);
  long (*CFDataGetLength)(void *);
  void (*CFRelease)(void *);
  void *kPolicy, *kResult, *kOid;
} g;

static struct {
  void *der;  // CFData
  int trust;
} g_certs[1024];
static int g_count;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;

static bool Load(void) {
  if (!g.tried) {
    g.tried = true;
    void *sec, *cf;
    if (IsXnuSilicon() && __syslib && __syslib->__version >= 6 &&
        (cf = __syslib->__dlopen("/System/Library/Frameworks/"
                                 "CoreFoundation.framework/CoreFoundation",
                                 XNU_RTLD_LAZY | XNU_RTLD_LOCAL)) &&
        (sec = __syslib->__dlopen(
             "/System/Library/Frameworks/Security.framework/Security",
             XNU_RTLD_LAZY | XNU_RTLD_LOCAL))) {
      bool ok = true;
#define SYM(lib, name) \
  ok &= !!(*(void **)&g.name = __syslib->__dlsym(lib, #name))
      SYM(sec, SecTrustSettingsCopyCertificates);
      SYM(sec, SecTrustSettingsCopyTrustSettings);
      SYM(sec, SecCertificateCopyData);
      SYM(sec, SecPolicyCopyProperties);
      SYM(cf, CFArrayGetCount);
      SYM(cf, CFArrayGetValueAtIndex);
      SYM(cf, CFStringCreateWithCString);
      SYM(cf, CFStringGetCString);
      SYM(cf, CFDictionaryGetValue);
      SYM(cf, CFNumberGetValue);
      SYM(cf, CFDataGetBytePtr);
      SYM(cf, CFDataGetLength);
      SYM(cf, CFRelease);
#undef SYM
      if (ok) {
        g.kPolicy =
            g.CFStringCreateWithCString(0, "kSecTrustSettingsPolicy", CF_UTF8);
        g.kResult =
            g.CFStringCreateWithCString(0, "kSecTrustSettingsResult", CF_UTF8);
        g.kOid = g.CFStringCreateWithCString(0, "SecPolicyOid", CF_UTF8);
        g.pid = getpid();
        g.ok = g.kPolicy && g.kResult && g.kOid;
      }
    }
  }
  return g.ok && g.pid == getpid();
}

// whether a trust setting's policy is the TLS one
static bool IsSslPolicy(void *policy) {
  static const char kWant[] = SSL_POLICY_OID;
  bool yes = false;
  void *props = g.SecPolicyCopyProperties(policy);
  if (props) {
    char oid[64];
    void *v = g.CFDictionaryGetValue(props, g.kOid);
    if (v && g.CFStringGetCString(v, oid, sizeof(oid), CF_UTF8)) {
      size_t i = 0;
      while (kWant[i] && oid[i] == kWant[i])
        ++i;
      yes = !kWant[i] && !oid[i];
    }
    g.CFRelease(props);
  }
  return yes;
}

// what a domain's settings say of a certificate for TLS, or 0 when
// they say nothing that decides it
static int TrustOf(void *cert, int domain) {
  void *settings = 0;
  if (g.SecTrustSettingsCopyTrustSettings(cert, domain, &settings) ||
      !settings)
    return TRUST_ROOT;
  int trust = 0;
  long n = g.CFArrayGetCount(settings);
  // no constraints at all: trusted for everything
  if (!n)
    trust = TRUST_ROOT;
  for (long i = 0; i < n && !trust; ++i) {
    void *d = g.CFArrayGetValueAtIndex(settings, i);
    void *policy = g.CFDictionaryGetValue(d, g.kPolicy);
    if (policy && !IsSslPolicy(policy))
      continue;
    int32_t result = TRUST_ROOT;
    void *num = g.CFDictionaryGetValue(d, g.kResult);
    if (num)
      g.CFNumberGetValue(num, CF_SINT32, &result);
    if (result == TRUST_ROOT || result == TRUST_AS_ROOT ||
        result == TRUST_DENY)
      trust = result;
  }
  g.CFRelease(settings);
  return trust ? trust : TRUST_ROOT;
}

static bool SameDer(void *a, void *b) {
  long n = g.CFDataGetLength(a);
  if (n != g.CFDataGetLength(b))
    return false;
  const uint8_t *p = g.CFDataGetBytePtr(a), *q = g.CFDataGetBytePtr(b);
  for (long i = 0; i < n; ++i)
    if (p[i] != q[i])
      return false;
  return true;
}

static void Drop(void) {
  for (int i = 0; i < g_count; ++i)
    g.CFRelease(g_certs[i].der);
  g_count = 0;
}

// what the last read in this process came to, as PEM
static char *g_kept;
static size_t g_keptlen;

// whether this is a child of the process that loaded the frameworks,
// with that process's last read to go by
static bool Forked(void) {
  return g.ok && g.pid != getpid() && g_kept;
}

// fills g_certs with every certificate the three domains mention
static bool Collect(void) {
  bool any = false;
  // system, admin, user
  for (int domain = 2; domain >= 0; --domain) {
    void *certs = 0;
    if (g.SecTrustSettingsCopyCertificates(domain, &certs) || !certs)
      continue;
    any = true;
    long n = g.CFArrayGetCount(certs);
    for (long i = 0; i < n; ++i) {
      void *cert = g.CFArrayGetValueAtIndex(certs, i);
      void *der = g.SecCertificateCopyData(cert);
      if (!der)
        continue;
      int trust = TrustOf(cert, domain);
      int at = 0;
      while (at < g_count && !SameDer(g_certs[at].der, der))
        ++at;
      if (at < g_count) {
        g_certs[at].trust = trust;
        g.CFRelease(der);
      } else if (g_count < (int)(sizeof(g_certs) / sizeof(*g_certs))) {
        g_certs[g_count].der = der;
        g_certs[g_count++].trust = trust;
      } else {
        g.CFRelease(der);
      }
    }
    g.CFRelease(certs);
  }
  return any;
}

// the PEM length of the trusted roots, written when out is given; -1
// when the store can't be read
static ssize_t Emit(char *out) {
  size_t len = 0;
  for (int i = 0; i < g_count; ++i) {
    if (g_certs[i].trust != TRUST_ROOT && g_certs[i].trust != TRUST_AS_ROOT)
      continue;
    size_t n = g.CFDataGetLength(g_certs[i].der);
    if (out)
      __pem_append(out + len, g.CFDataGetBytePtr(g_certs[i].der), n);
    len += __pem_size(n);
  }
  return len ? (ssize_t)len : -1;
}
#endif

ssize_t __xnu_ca_bundle_size(void) {
#ifdef __aarch64__
  ssize_t len = -1;
  pthread_mutex_lock(&g_lock);
  if (Load() && Collect())
    len = Emit(0);
  else if (Forked())
    len = g_keptlen;
  if (g.ok)
    Drop();
  pthread_mutex_unlock(&g_lock);
  return len;
#else
  return -1;
#endif
}

char *__xnu_ca_bundle(size_t *n) {
#ifdef __aarch64__
  ssize_t len;
  char *s = 0;
  pthread_mutex_lock(&g_lock);
  if (Load() && Collect() && (len = Emit(0)) > 0 && (s = malloc(len + 1))) {
    Emit(s);
    s[len] = 0;
    *n = len;
    // a copy stays for the children fork() makes, which can't ask again
    char *kept = realloc(g_kept, len);
    if (kept) {
      memcpy(kept, s, len);
      g_kept = kept;
      g_keptlen = len;
    }
  } else if (Forked() && (s = malloc(g_keptlen + 1))) {
    memcpy(s, g_kept, g_keptlen);
    s[g_keptlen] = 0;
    *n = g_keptlen;
  }
  if (g.ok)
    Drop();
  pthread_mutex_unlock(&g_lock);
  return s;
#else
  return 0;
#endif
}
