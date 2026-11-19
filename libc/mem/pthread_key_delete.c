/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2022 Justine Alexandra Roberts Tunney                              │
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
#include "libc/errno.h"
#include "libc/intrin/atomic.h"
#include "libc/intrin/dll.h"
#include "libc/thread/posixthread.internal.h"
#include "libc/thread/thread.h"
#include "libc/thread/tls.h"

/**
 * Deletes TLS slot.
 *
 * This function should only be called if all threads have finished
 * using the key registration. If a key is used after being deleted
 * then the behavior is undefined. If `k` was not registered by the
 * pthread_key_create() function then the behavior is undefined.
 *
 * @param key was created by pthread_key_create()
 * @return 0 on success, or errno on error
 * @raise EINVAL if `key` is invalid or already deleted
 */
int pthread_key_delete(pthread_key_t k) {
  if (!(0 <= k && k < PTHREAD_KEYS_MAX))
    return EINVAL;  // corrupt key identifier
  if (!atomic_exchange(&_pthread_key_dtor[k], 0))
    return EINVAL;  // delete called twice
  // the next pthread_key_create() hands out this slot again, and a
  // value a thread set under the old key must not come back under it
  _pthread_lock();
  for (struct Dll *e = dll_first(_pthread_list); e;
       e = dll_next(_pthread_list, e)) {
    struct CosmoTib *tib = POSIXTHREAD_CONTAINER(e)->tib;
    if (!tib)
      continue;
    if (k < PTHREAD_KEYS_FAST) {
      tib->tib_keys_static[k] = 0;
    } else if (tib->tib_keys_dynamic) {
      tib->tib_keys_dynamic[k - PTHREAD_KEYS_FAST] = 0;
    }
  }
  _pthread_unlock();
  return 0;
}

__weak_reference(pthread_key_delete, tss_delete);
