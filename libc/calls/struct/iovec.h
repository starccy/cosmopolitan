#ifndef COSMOPOLITAN_LIBC_CALLS_STRUCT_IOVEC_H_
#define COSMOPOLITAN_LIBC_CALLS_STRUCT_IOVEC_H_
COSMOPOLITAN_C_START_

struct iovec {
  void *iov_base;
  size_t iov_len;
};

ssize_t preadv(int, struct iovec *, int, int64_t) libcesque;
ssize_t process_vm_readv(int, const struct iovec *, unsigned long,
                         const struct iovec *, unsigned long,
                         unsigned long) libcesque;
ssize_t process_vm_writev(int, const struct iovec *, unsigned long,
                          const struct iovec *, unsigned long,
                          unsigned long) libcesque;
ssize_t pwritev(int, const struct iovec *, int, int64_t) libcesque;
ssize_t preadv2(int, const struct iovec *, int, int64_t, int) libcesque;
ssize_t pwritev2(int, const struct iovec *, int, int64_t, int) libcesque;
ssize_t readv(int, const struct iovec *, int) libcesque;
ssize_t vmsplice(int, const struct iovec *, int64_t, uint32_t) libcesque;
ssize_t writev(int, const struct iovec *, int) libcesque;

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_CALLS_STRUCT_IOVEC_H_ */
