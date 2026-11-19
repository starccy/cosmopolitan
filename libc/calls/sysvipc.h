#ifndef COSMOPOLITAN_LIBC_CALLS_SYSVIPC_H_
#define COSMOPOLITAN_LIBC_CALLS_SYSVIPC_H_
#include "libc/calls/ipc.h"
#include "libc/calls/struct/timespec.h"
#include "libc/calls/weirdtypes.h"
COSMOPOLITAN_C_START_

/* the linux kernel's 64-bit layouts, shared by x86_64 and aarch64 */

typedef unsigned long msgqnum_t;
typedef unsigned long msglen_t;
typedef unsigned long shmatt_t;

struct ipc_perm {
  key_t __key;
  uid_t uid;
  gid_t gid;
  uid_t cuid;
  gid_t cgid;
  mode_t mode;
  unsigned short __seq;
  unsigned short __pad2;
  unsigned long __unused1;
  unsigned long __unused2;
};

struct msqid_ds {
  struct ipc_perm msg_perm;
  time_t msg_stime;
  time_t msg_rtime;
  time_t msg_ctime;
  unsigned long msg_cbytes;
  msgqnum_t msg_qnum;
  msglen_t msg_qbytes;
  pid_t msg_lspid;
  pid_t msg_lrpid;
  unsigned long __unused4;
  unsigned long __unused5;
};

struct msginfo {
  int msgpool, msgmap, msgmax, msgmnb, msgmni, msgssz, msgtql;
  unsigned short msgseg;
};

struct msgbuf {
  long mtype;
  char mtext[1];
};

struct semid_ds {
  struct ipc_perm sem_perm;
  time_t sem_otime;
#ifdef __x86_64__
  unsigned long __unused1;
#endif
  time_t sem_ctime;
#ifdef __x86_64__
  unsigned long __unused2;
#endif
  unsigned long sem_nsems;
  unsigned long __unused3;
  unsigned long __unused4;
};

struct seminfo {
  int semmap, semmni, semmns, semmnu, semmsl, semopm, semume, semusz, semvmx,
      semaem;
};

struct sembuf {
  unsigned short sem_num;
  short sem_op;
  short sem_flg;
};

struct shmid_ds {
  struct ipc_perm shm_perm;
  size_t shm_segsz;
  time_t shm_atime;
  time_t shm_dtime;
  time_t shm_ctime;
  pid_t shm_cpid;
  pid_t shm_lpid;
  shmatt_t shm_nattch;
  unsigned long __unused4;
  unsigned long __unused5;
};

struct shminfo {
  unsigned long shmmax, shmmin, shmmni, shmseg, shmall, __unused[4];
};

struct shm_info {
  int used_ids;
  unsigned long shm_tot, shm_rss, shm_swp;
  unsigned long swap_attempts, swap_successes;
};

int msgget(key_t, int) libcesque;
int msgsnd(int, const void *, size_t, int) libcesque;
ssize_t msgrcv(int, void *, size_t, long, int) libcesque;
int msgctl(int, int, struct msqid_ds *) libcesque;
int semget(key_t, int, int) libcesque;
int semop(int, struct sembuf *, size_t) libcesque;
int semtimedop(int, struct sembuf *, size_t, const struct timespec *) libcesque;
int semctl(int, int, int, ...) libcesque;
int shmget(key_t, size_t, int) libcesque;
void *shmat(int, const void *, int) libcesque;
int shmdt(const void *) libcesque;
int shmctl(int, int, struct shmid_ds *) libcesque;
int klogctl(int, char *, int) libcesque;
int __msgget_emu(key_t, int);
int __msgsnd_emu(int, const void *, size_t, int);
ssize_t __msgrcv_emu(int, void *, size_t, long, int);
int __msgctl_emu(int, int, struct msqid_ds *);
int __shmget_emu(key_t, size_t, int);
void *__shmat_emu(int, const void *, int);
int __shmdt_emu(const void *);
int __shmctl_emu(int, int, struct shmid_ds *);
void __shm_forked_xnu(void);
int __semget_emu(key_t, int, int);
int __semctl_emu(int, int, int, unsigned long);
int __semtimedop_emu(int, struct sembuf *, size_t, const struct timespec *);

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_CALLS_SYSVIPC_H_ */
