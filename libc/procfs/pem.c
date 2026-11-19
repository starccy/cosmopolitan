#include "libc/procfs/internal.h"

// PEM text for the trust store files. Nothing here calls the str* family,
// see certs-nt.c

static const char kBase64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// bytes a PEM block for n DER bytes takes: 4 chars per 3 bytes, a
// newline per 64 chars, and the two armour lines
size_t __pem_size(size_t n) {
  size_t b64 = (n + 2) / 3 * 4;
  return 28 + b64 + (b64 + 63) / 64 + 26;
}

static char *Put(char *p, const char *s) {
  while ((*p = *s++))
    ++p;
  return p;
}

char *__pem_append(char *p, const unsigned char *der, size_t n) {
  size_t col = 0;
  p = Put(p, "-----BEGIN CERTIFICATE-----\n");
  for (size_t i = 0; i < n; i += 3) {
    unsigned v = der[i] << 16;
    if (i + 1 < n)
      v |= der[i + 1] << 8;
    if (i + 2 < n)
      v |= der[i + 2];
    *p++ = kBase64[v >> 18 & 63];
    *p++ = kBase64[v >> 12 & 63];
    *p++ = i + 1 < n ? kBase64[v >> 6 & 63] : '=';
    *p++ = i + 2 < n ? kBase64[v & 63] : '=';
    if ((col += 4) == 64) {
      *p++ = '\n';
      col = 0;
    }
  }
  if (col)
    *p++ = '\n';
  return Put(p, "-----END CERTIFICATE-----\n");
}
