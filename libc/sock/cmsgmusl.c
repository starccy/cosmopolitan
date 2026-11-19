#include "libc/sock/internal.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sock/struct/cmsghdr.h"

/**
 * Finds control message lengths written through musl's cmsghdr.
 *
 * musl spells cmsg_len as a 32-bit length followed by padding, where
 * the kernel and this libc have a 64-bit length; a program that writes
 * the field that way leaves whatever the buffer held before in the
 * upper half, and the kernel refuses the message. A length whose low
 * half fits where its high half can't is taken as such a program's,
 * and with `fix` set is rewritten as the low half.
 *
 * @return true if any length had to be read that way
 */
bool __cmsg_musl_lengths(void *control, size_t n, bool fix) {
  unsigned char *p = control;
  size_t off = 0;
  bool found = false;
  while (off + sizeof(struct cmsghdr) <= n) {
    struct cmsghdr *c = (struct cmsghdr *)(p + off);
    size_t len = c->cmsg_len, low = (uint32_t)len;
    if ((len >> 32) && low >= sizeof(struct cmsghdr) && low <= n - off) {
      found = true;
      if (fix)
        c->cmsg_len = low;
      len = low;
    }
    if (len < sizeof(struct cmsghdr) || len > n - off)
      break;
    off += CMSG_ALIGN(len);
  }
  return found;
}
