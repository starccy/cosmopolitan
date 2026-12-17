/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2021 Justine Alexandra Roberts Tunney                              │
│                                                                              │
│ Permission to use, copy, modify, and/or distribute this software for         │
│ any purpose with or without fee is hereby granted, provided that the         │
│ above copyright notice and this permission notice appear in all copies.      │
│                                                                              │
│ THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL                │
│ WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED                │
│ WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE             │
│ AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL         │
│ DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR        │
│ PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER               │
│ TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR             │
│ PERFORMANCE OF THIS SOFTWARE.                                                │
╚─────────────────────────────────────────────────────────────────────────────*/
// the large copies, compiled once for sse2 and once more for avx by
// memmove.c

// copies n > 256 bytes, 128 at a time with stores aligned on the
// destination. the first and last vectors are read before anything is
// written, and the loop runs away from the end it shares with the
// source, so the buffers may overlap either way
MEMMOVE_TARGET static void __memmove_loop(char *d, const char *s, size_t n) {
  ymm_t h0, h1, h2, h3, t0, t1, t2, t3;
  // a destination a little past the source modulo the page size makes
  // the loads going forward wait on the stores (4k aliasing); when the
  // buffers don't overlap, going backward avoids that
  bool apart = d >= s + n || d + n <= s;
  if (d <= s ? !apart || (((uintptr_t)d - (uintptr_t)s) & 4095) >= 256
             : apart && (((uintptr_t)d - (uintptr_t)s) & 4095) >= 256) {
    h0 = *(const ymm_t *)s;
    t0 = *(const ymm_t *)(s + n - 128);
    t1 = *(const ymm_t *)(s + n - 96);
    t2 = *(const ymm_t *)(s + n - 64);
    t3 = *(const ymm_t *)(s + n - 32);
    size_t i = 32 - ((uintptr_t)d & 31);
    for (; i + 128 < n; i += 128) {
      ymm_t a = *(const ymm_t *)(s + i);
      ymm_t b = *(const ymm_t *)(s + i + 32);
      ymm_t c = *(const ymm_t *)(s + i + 64);
      ymm_t e = *(const ymm_t *)(s + i + 96);
      *(ymm_a *)(d + i) = a;
      *(ymm_a *)(d + i + 32) = b;
      *(ymm_a *)(d + i + 64) = c;
      *(ymm_a *)(d + i + 96) = e;
    }
    *(ymm_t *)(d + n - 128) = t0;
    *(ymm_t *)(d + n - 96) = t1;
    *(ymm_t *)(d + n - 64) = t2;
    *(ymm_t *)(d + n - 32) = t3;
    *(ymm_t *)d = h0;
  } else {
    h0 = *(const ymm_t *)s;
    h1 = *(const ymm_t *)(s + 32);
    h2 = *(const ymm_t *)(s + 64);
    h3 = *(const ymm_t *)(s + 96);
    t0 = *(const ymm_t *)(s + n - 32);
    size_t i = (n - ((uintptr_t)(d + n) & 31)) - 128;
    for (;; i -= 128) {
      ymm_t a = *(const ymm_t *)(s + i + 96);
      ymm_t b = *(const ymm_t *)(s + i + 64);
      ymm_t c = *(const ymm_t *)(s + i + 32);
      ymm_t e = *(const ymm_t *)(s + i);
      *(ymm_a *)(d + i + 96) = a;
      *(ymm_a *)(d + i + 64) = b;
      *(ymm_a *)(d + i + 32) = c;
      *(ymm_a *)(d + i) = e;
      if (i <= 128)
        break;
    }
    *(ymm_t *)(d + n - 32) = t0;
    *(ymm_t *)d = h0;
    *(ymm_t *)(d + 32) = h1;
    *(ymm_t *)(d + 64) = h2;
    *(ymm_t *)(d + 96) = h3;
  }
}

MEMMOVE_TARGET static void *__memmove(void *dst, const void *src, size_t n) {
  char *d;
  size_t i;
  const char *s;
  uint64_t a, b;
  xmm_t v, w, x, y, V, W, X, Y;
  d = dst;
  s = src;

#if defined(__x86_64__) && !defined(__chibicc__)
  if (IsTiny()) {
    uint16_t w1, w2;
    uint32_t l1, l2;
    uint64_t q1, q2;
    if (n <= 16) {
      if (n >= 8) {
        __builtin_memcpy(&q1, s, 8);
        __builtin_memcpy(&q2, s + n - 8, 8);
        __builtin_memcpy(d, &q1, 8);
        __builtin_memcpy(d + n - 8, &q2, 8);
      } else if (n >= 4) {
        __builtin_memcpy(&l1, s, 4);
        __builtin_memcpy(&l2, s + n - 4, 4);
        __builtin_memcpy(d, &l1, 4);
        __builtin_memcpy(d + n - 4, &l2, 4);
      } else if (n >= 2) {
        __builtin_memcpy(&w1, s, 2);
        __builtin_memcpy(&w2, s + n - 2, 2);
        __builtin_memcpy(d, &w1, 2);
        __builtin_memcpy(d + n - 2, &w2, 2);
      } else if (n) {
        *d = *s;
      }
    } else {
      if (d <= s) {
        asm("rep movsb"
            : "+D"(d), "+S"(s), "+c"(n), "=m"(*(char(*)[n])dst)
            : "m"(*(char(*)[n])src));
      } else {
        d += n - 1;
        s += n - 1;
        asm("std\n\t"
            "rep movsb\n\t"
            "cld"
            : "+D"(d), "+S"(s), "+c"(n), "=m"(*(char(*)[n])dst)
            : "m"(*(char(*)[n])src));
      }
    }
    return dst;
  }
#endif

  switch (n) {
    case 0:
      return d;
    case 1:
      *d = *s;
      return d;
    case 2:
      __builtin_memcpy(&a, s, 2);
      __builtin_memcpy(d, &a, 2);
      return d;
    case 3:
      __builtin_memcpy(&a, s, 2);
      __builtin_memcpy(&b, s + 1, 2);
      __builtin_memcpy(d, &a, 2);
      __builtin_memcpy(d + 1, &b, 2);
      return d;
    case 4:
      __builtin_memcpy(&a, s, 4);
      __builtin_memcpy(d, &a, 4);
      return d;
    case 5 ... 7:
      __builtin_memcpy(&a, s, 4);
      __builtin_memcpy(&b, s + n - 4, 4);
      __builtin_memcpy(d, &a, 4);
      __builtin_memcpy(d + n - 4, &b, 4);
      return d;
    case 8:
      __builtin_memcpy(&a, s, 8);
      __builtin_memcpy(d, &a, 8);
      return d;
    case 9 ... 15:
      __builtin_memcpy(&a, s, 8);
      __builtin_memcpy(&b, s + n - 8, 8);
      __builtin_memcpy(d, &a, 8);
      __builtin_memcpy(d + n - 8, &b, 8);
      return d;
    case 16:
      *(xmm_t *)d = *(xmm_t *)s;
      return d;
    case 17 ... 32:
      v = *(xmm_t *)s;
      w = *(xmm_t *)(s + n - 16);
      *(xmm_t *)d = v;
      *(xmm_t *)(d + n - 16) = w;
      return d;
    case 33 ... 64:
      v = *(xmm_t *)s;
      w = *(xmm_t *)(s + 16);
      x = *(xmm_t *)(s + n - 32);
      y = *(xmm_t *)(s + n - 16);
      *(xmm_t *)d = v;
      *(xmm_t *)(d + 16) = w;
      *(xmm_t *)(d + n - 32) = x;
      *(xmm_t *)(d + n - 16) = y;
      return d;
    case 65 ... 127:
      v = *(xmm_t *)s;
      w = *(xmm_t *)(s + 16);
      x = *(xmm_t *)(s + 32);
      y = *(xmm_t *)(s + 48);
      V = *(xmm_t *)(s + n - 64);
      W = *(xmm_t *)(s + n - 48);
      X = *(xmm_t *)(s + n - 32);
      Y = *(xmm_t *)(s + n - 16);
      *(xmm_t *)d = v;
      *(xmm_t *)(d + 16) = w;
      *(xmm_t *)(d + 32) = x;
      *(xmm_t *)(d + 48) = y;
      *(xmm_t *)(d + n - 64) = V;
      *(xmm_t *)(d + n - 48) = W;
      *(xmm_t *)(d + n - 32) = X;
      *(xmm_t *)(d + n - 16) = Y;
      return d;
    case 128 ... 256: {
      ymm_t a0 = *(const ymm_t *)s;
      ymm_t a1 = *(const ymm_t *)(s + 32);
      ymm_t a2 = *(const ymm_t *)(s + 64);
      ymm_t a3 = *(const ymm_t *)(s + 96);
      ymm_t b0 = *(const ymm_t *)(s + n - 128);
      ymm_t b1 = *(const ymm_t *)(s + n - 96);
      ymm_t b2 = *(const ymm_t *)(s + n - 64);
      ymm_t b3 = *(const ymm_t *)(s + n - 32);
      *(ymm_t *)d = a0;
      *(ymm_t *)(d + 32) = a1;
      *(ymm_t *)(d + 64) = a2;
      *(ymm_t *)(d + 96) = a3;
      *(ymm_t *)(d + n - 128) = b0;
      *(ymm_t *)(d + n - 96) = b1;
      *(ymm_t *)(d + n - 64) = b2;
      *(ymm_t *)(d + n - 32) = b3;
      return d;
    }
    default:
      if (d == s)
        return d;

#if defined(__x86_64__) && !defined(__chibicc__)
      // forward copies of a few kilobytes and up go at full speed with
      // rep movsb on cpus with fast strings, which is what glibc does,
      // except when the destination trails the source by under a cache
      // line, where it drops to a crawl
      if (n > 4096 && (n < kHalfCache3 || !kHalfCache3) &&
          (d < s ? s - d >= 64 : d >= s + n) && X86_HAVE(ERMS)) {
        asm("rep movsb"
            : "+D"(d), "+S"(s), "+c"(n), "=m"(*(char(*)[n])dst)
            : "m"(*(char(*)[n])src));
        return dst;
      }
      if (n < kHalfCache3 || !kHalfCache3) {
        __memmove_loop(d, s, n);
        return dst;
      } else {
        if (d > s) {
          while ((uintptr_t)(d + n) & 15) {
            --n;
            d[n] = s[n];
          }
          do {
            n -= 32;
            v = *(const xmm_t *)(s + n);
            w = *(const xmm_t *)(s + n + 16);
            __builtin_ia32_movntdq((xmm_a *)(d + n), v);
            __builtin_ia32_movntdq((xmm_a *)(d + n + 16), w);
          } while (n >= 32);
        } else {
          i = 0;
          while ((uintptr_t)(d + i) & 15) {
            d[i] = s[i];
            ++i;
          }
          do {
            v = *(const xmm_t *)(s + i);
            w = *(const xmm_t *)(s + i + 16);
            __builtin_ia32_movntdq((xmm_a *)(d + i), v);
            __builtin_ia32_movntdq((xmm_a *)(d + i + 16), w);
          } while ((i += 32) + 32 <= n);
          d += i;
          s += i;
          n -= i;
        }
        asm("sfence");
      }
#else

      if (d > s) {
        do {
          n -= 32;
          v = *(const xmm_t *)(s + n);
          w = *(const xmm_t *)(s + n + 16);
          *(xmm_t *)(d + n) = v;
          *(xmm_t *)(d + n + 16) = w;
        } while (n >= 32);
      } else {
        i = 0;
        do {
          v = *(const xmm_t *)(s + i);
          w = *(const xmm_t *)(s + i + 16);
          *(xmm_t *)(d + i) = v;
          *(xmm_t *)(d + i + 16) = w;
        } while ((i += 32) + 32 <= n);
        d += i;
        s += i;
        n -= i;
      }

#endif

      if (n) {
        if (n >= 16) {
          v = *(const xmm_t *)s;
          w = *(const xmm_t *)(s + n - 16);
          *(xmm_t *)d = v;
          *(xmm_t *)(d + n - 16) = w;
        } else if (n >= 8) {
          __builtin_memcpy(&a, s, 8);
          __builtin_memcpy(&b, s + n - 8, 8);
          __builtin_memcpy(d, &a, 8);
          __builtin_memcpy(d + n - 8, &b, 8);
        } else if (n >= 4) {
          __builtin_memcpy(&a, s, 4);
          __builtin_memcpy(&b, s + n - 4, 4);
          __builtin_memcpy(d, &a, 4);
          __builtin_memcpy(d + n - 4, &b, 4);
        } else if (n >= 2) {
          __builtin_memcpy(&a, s, 2);
          __builtin_memcpy(&b, s + n - 2, 2);
          __builtin_memcpy(d, &a, 2);
          __builtin_memcpy(d + n - 2, &b, 2);
        } else {
          *d = *s;
        }
      }

      return dst;
  }
}
