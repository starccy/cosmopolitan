#include "libc/calls/struct/iovec.h"
#include "libc/sock/internal.h"

// copies `iov` into `out` with its first `skip` bytes left out, for a
// receive that goes on where the last one stopped
size_t __iovec_skip(struct iovec *out, const struct iovec *iov, size_t iovlen,
                    size_t skip) {
  size_t n = 0;
  for (size_t i = 0; i < iovlen; ++i) {
    if (skip >= iov[i].iov_len) {
      skip -= iov[i].iov_len;
      continue;
    }
    out[n].iov_base = (char *)iov[i].iov_base + skip;
    out[n].iov_len = iov[i].iov_len - skip;
    skip = 0;
    ++n;
  }
  return n;
}

size_t __iovec_total(const struct iovec *iov, size_t iovlen) {
  size_t total = 0;
  for (size_t i = 0; i < iovlen; ++i)
    total += iov[i].iov_len;
  return total;
}
