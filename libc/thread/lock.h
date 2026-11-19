#ifndef COSMOPOLITAN_LIBC_THREAD_LOCK_H_
#define COSMOPOLITAN_LIBC_THREAD_LOCK_H_
#include "libc/thread/thread.h"
COSMOPOLITAN_C_START_

//
//                                                     ┌undead
//                                                     │
//                                                     │┌dead
//                                                     ││
//                                                     ││┌robust
//                                                     │││
//                                                     │││  ┌depth
//                                                     │││  │
//         COSMOPOLITAN MUTEXES                        │││  │   ┌waited
//                                                     │││  │   │
//                                                     │││  │   │┌locked
//                                                     │││  │   ││
//                                                     │││  │   ││┌pshared
//                owner                                │││  │   │││
//                 tid                                 │││  │   │││┌type
//                  │                                  │││  │   ││││
//   ┌──────────────┴───────────────┐                  │││┌─┴──┐│││├┐
// 0b0000000000000000000000000000000000000000000000000000000000000000
//

#define MUTEX_DEPTH_MIN 0x00000020ull
#define MUTEX_DEPTH_MAX 0x000007e0ull

#define MUTEX_TYPE(word)    ((word) & 3)
#define MUTEX_PSHARED(word) (((word) >> 2) & 1)
#define MUTEX_ROBUST(word)  (((word) >> 11) & 1)
#define MUTEX_INCONSISTENT(word)   (((word) >> 12) & 1)
#define MUTEX_NOTRECOVERABLE(word) (((word) >> 13) & 1)
#define MUTEX_LOCKED(word)  ((word) & 8)
#define MUTEX_WAITED(word)  ((word) & 16)
#define MUTEX_DEPTH(word)   ((word) & MUTEX_DEPTH_MAX)
#define MUTEX_OWNER(word)   ((word) >> 32)

#define MUTEX_LOCK(word)                 (((word) & 7) | 8)
#define MUTEX_UNLOCK(word)               ((word) & 7)
#define MUTEX_SET_WAITED(word)           ((word) | 16)
#define MUTEX_SET_TYPE(word, type)       (((word) & ~3ull) | (type))
#define MUTEX_SET_PSHARED(word, pshared) \
  (((word) & ~4ull) | ((pshared) ? 4ull : 0))
#define MUTEX_SET_ROBUST(word, robust) \
  (((word) & ~(1ull << 11)) | ((uint64_t)!!(robust) << 11))
#define MUTEX_INC_DEPTH(word)            ((word) + MUTEX_DEPTH_MIN)
#define MUTEX_DEC_DEPTH(word)            ((word) - MUTEX_DEPTH_MIN)
#define MUTEX_SET_OWNER(word, tid)       ((uint64_t)(tid) << 32 | (uint32_t)(word))
#define MUTEX_SET_INCONSISTENT(word)     ((word) | (1ull << 12))
#define MUTEX_CLEAR_INCONSISTENT(word)   ((word) & ~(1ull << 12))
#define MUTEX_SET_NOTRECOVERABLE(word)   ((word) | (1ull << 13))

struct timespec;
errno_t __mutex_lock_robust(pthread_mutex_t *, uint64_t, int,
                            const struct timespec *, bool);
errno_t __mutex_unlock_robust(pthread_mutex_t *, uint64_t);
errno_t __mutex_consistent_robust(pthread_mutex_t *, uint64_t);
void __mutex_robust_exit(void);
void __mutex_robust_onfork_child(void);

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_THREAD_LOCK_H_ */
