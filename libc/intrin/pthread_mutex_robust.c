#include "libc/calls/blockcancel.internal.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/cosmo.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/atomic.h"
#include "libc/limits.h"
#include "libc/thread/lock.h"
#include "libc/thread/posixthread.internal.h"
#include "libc/thread/thread.h"
#include "libc/thread/tls.h"

// robust mutexes follow the kernel's robust futex protocol. the futex
// word holds the owner's tid, FUTEX_WAITERS when somebody sleeps on it
// and FUTEX_OWNER_DIED once the owner is gone. each thread strings the
// mutexes it holds through the two words of _nsync, and on linux hands
// the list to the kernel with set_robust_list(), so a thread killed by
// a signal is covered too. elsewhere pthread_exit() walks the list.

#define FUTEX_WAITERS    0x80000000u
#define FUTEX_OWNER_DIED 0x40000000u
#define FUTEX_TID_MASK   0x3fffffffu

#define NODE(mutex) ((struct RobustList *)(mutex)->_nsync)
#define PREV(node)  (((struct RobustList **)(node))[1])
#define MUTEX_OF(node) \
  ((pthread_mutex_t *)((char *)(node) - offsetof(pthread_mutex_t, _nsync)))

static struct RobustHead *robust_head(void) {
  struct PosixThread *pt = (struct PosixThread *)__get_tls()->tib_pthread;
  struct RobustHead *head = &pt->pt_robust;
  if (!head->futex_offset) {
    head->list.next = &head->list;
    head->pending = 0;
    head->futex_offset =
        offsetof(pthread_mutex_t, _futex) - offsetof(pthread_mutex_t, _nsync);
    if (IsLinux())
      sys_set_robust_list(head, sizeof(*head));
  }
  return head;
}

static void robust_enqueue(struct RobustHead *head, pthread_mutex_t *mutex) {
  struct RobustList *node = NODE(mutex);
  node->next = head->list.next;
  PREV(node) = &head->list;
  if (head->list.next != &head->list)
    PREV(head->list.next) = node;
  head->list.next = node;
}

static void robust_dequeue(struct RobustHead *head, pthread_mutex_t *mutex) {
  struct RobustList *node = NODE(mutex);
  struct RobustList *prev = PREV(node);
  prev->next = node->next;
  if (node->next != &head->list)
    PREV(node->next) = prev;
  node->next = 0;
  PREV(node) = 0;
}

static void robust_set_word_bits(pthread_mutex_t *mutex, uint64_t set,
                                 uint64_t clear) {
  uint64_t word = atomic_load_explicit(&mutex->_word, memory_order_relaxed);
  while (!atomic_compare_exchange_weak_explicit(&mutex->_word, &word,
                                                (word | set) & ~clear,
                                                memory_order_relaxed,
                                                memory_order_relaxed)) {
  }
}

errno_t __mutex_lock_robust(pthread_mutex_t *mutex, uint64_t word, int clock,
                            const struct timespec *abstime, bool is_trylock) {
  unsigned me = atomic_load_explicit(&__get_tls()->tib_ptid,
                                     memory_order_relaxed);
  struct RobustHead *head = robust_head();
  unsigned assume_waiters = 0;
  for (;;) {
    if (MUTEX_NOTRECOVERABLE(word))
      return ENOTRECOVERABLE;
    unsigned old = 0;
    head->pending = NODE(mutex);
    if (atomic_compare_exchange_strong_explicit(
            &mutex->_futex, (int *)&old, me | assume_waiters,
            memory_order_acquire, memory_order_acquire)) {
      robust_enqueue(head, mutex);
      head->pending = 0;
      return 0;
    }
    if ((old & FUTEX_TID_MASK) == me) {
      head->pending = 0;
      return is_trylock ? EBUSY : EDEADLK;
    }
    if (old & FUTEX_OWNER_DIED) {
      unsigned new = me | (old & FUTEX_WAITERS) | assume_waiters;
      if (atomic_compare_exchange_strong_explicit(
              &mutex->_futex, (int *)&old, new, memory_order_acquire,
              memory_order_acquire)) {
        robust_enqueue(head, mutex);
        head->pending = 0;
        robust_set_word_bits(mutex, MUTEX_SET_INCONSISTENT(0), 0);
        return EOWNERDEAD;
      }
      continue;
    }
    head->pending = 0;
    if (is_trylock)
      return EBUSY;
    if (!(old & FUTEX_WAITERS)) {
      if (!atomic_compare_exchange_strong_explicit(
              &mutex->_futex, (int *)&old, old | FUTEX_WAITERS,
              memory_order_relaxed, memory_order_relaxed))
        continue;
      old |= FUTEX_WAITERS;
    }
    // somebody else may be sleeping here too, so from now on the owner
    // we become must wake the next one
    assume_waiters = FUTEX_WAITERS;
    int rc;
    BLOCK_CANCELATION;
    rc = cosmo_futex_wait(&mutex->_futex, old, MUTEX_PSHARED(word), clock,
                              abstime);
    ALLOW_CANCELATION;
    if (rc == -ETIMEDOUT)
      return ETIMEDOUT;
    word = atomic_load_explicit(&mutex->_word, memory_order_relaxed);
  }
}

errno_t __mutex_unlock_robust(pthread_mutex_t *mutex, uint64_t word) {
  unsigned me = atomic_load_explicit(&__get_tls()->tib_ptid,
                                     memory_order_relaxed);
  unsigned old = atomic_load_explicit(&mutex->_futex, memory_order_relaxed);
  if ((old & FUTEX_TID_MASK) != me)
    return EPERM;
  struct RobustHead *head = robust_head();
  head->pending = NODE(mutex);
  robust_dequeue(head, mutex);
  // an owner who got EOWNERDEAD and never made it consistent leaves the
  // mutex unusable for everybody
  int wake = 1;
  if (MUTEX_INCONSISTENT(word)) {
    robust_set_word_bits(mutex, MUTEX_SET_NOTRECOVERABLE(0),
                         MUTEX_SET_INCONSISTENT(0));
    wake = INT_MAX;
  }
  old = atomic_exchange_explicit(&mutex->_futex, 0, memory_order_release);
  head->pending = 0;
  if (old & FUTEX_WAITERS)
    cosmo_futex_wake(&mutex->_futex, wake, MUTEX_PSHARED(word));
  return 0;
}

errno_t __mutex_consistent_robust(pthread_mutex_t *mutex, uint64_t word) {
  unsigned me = atomic_load_explicit(&__get_tls()->tib_ptid,
                                     memory_order_relaxed);
  unsigned old = atomic_load_explicit(&mutex->_futex, memory_order_relaxed);
  if (!MUTEX_INCONSISTENT(word) || (old & FUTEX_TID_MASK) != me)
    return EINVAL;
  robust_set_word_bits(mutex, 0, MUTEX_SET_INCONSISTENT(0));
  return 0;
}

static void robust_owner_died(pthread_mutex_t *mutex, unsigned me) {
  unsigned old = atomic_load_explicit(&mutex->_futex, memory_order_relaxed);
  for (;;) {
    if ((old & FUTEX_TID_MASK) != me)
      return;
    unsigned new = (old & FUTEX_WAITERS) | FUTEX_OWNER_DIED;
    if (atomic_compare_exchange_weak_explicit(&mutex->_futex, (int *)&old,
                                              new, memory_order_release,
                                              memory_order_relaxed))
      break;
  }
  uint64_t word = atomic_load_explicit(&mutex->_word, memory_order_relaxed);
  if (old & FUTEX_WAITERS)
    cosmo_futex_wake(&mutex->_futex, 1, MUTEX_PSHARED(word));
}

// called by the exiting thread, before the kernel would do the same
// on linux. nodes are cleared as we go since the memory may outlive us
void __mutex_robust_exit(void) {
  struct PosixThread *pt = (struct PosixThread *)__get_tls()->tib_pthread;
  struct RobustHead *head = &pt->pt_robust;
  if (!head->futex_offset)
    return;
  unsigned me = atomic_load_explicit(&__get_tls()->tib_ptid,
                                     memory_order_relaxed);
  struct RobustList *next;
  for (struct RobustList *node = head->list.next; node != &head->list;
       node = next) {
    next = node->next;
    node->next = 0;
    PREV(node) = 0;
    robust_owner_died(MUTEX_OF(node), me);
  }
  head->list.next = &head->list;
  if (head->pending) {
    robust_owner_died(MUTEX_OF(head->pending), me);
    head->pending = 0;
  }
}

// the child starts with an empty list; mutexes the forking thread held
// stay owned by its tid in the parent, which is what glibc does too. the
// kernel forgets the registration across fork
void __mutex_robust_onfork_child(void) {
  struct PosixThread *pt = (struct PosixThread *)__get_tls()->tib_pthread;
  struct RobustHead *head = &pt->pt_robust;
  if (!head->futex_offset)
    return;
  head->list.next = &head->list;
  head->pending = 0;
  if (IsLinux())
    sys_set_robust_list(head, sizeof(*head));
}
