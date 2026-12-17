#ifndef COSMOPOLITAN_LIBC_CALLS_STRUCT_FD_INTERNAL_H_
#define COSMOPOLITAN_LIBC_CALLS_STRUCT_FD_INTERNAL_H_
#include "libc/atomic.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/thread/thread.h"
COSMOPOLITAN_C_START_

#define kFdEmpty     0
#define kFdFile      1
#define kFdSocket    2
#define kFdConsole   4
#define kFdSerial    5  // metal
#define kFdZip       6  // unix + windows
#define kFdEpoll     7  // epoll: windows
#define kFdReserved  8
#define kFdDevNull   9
#define kFdDevRandom 10
#define kFdEvent     11  // eventfd: unix + windows
#define kFdProc      12  // /proc emulation: unix + windows

struct CursorShared {
  pthread_mutex_t lock;
  // pads the mutex to 64 bytes, so `pointer` keeps its offset in a
  // struct that is handed across execve()
  char pad[64 - sizeof(pthread_mutex_t)];
  long pointer;
  // windows: the file was opened by cosmo, so `pointer` is where it
  // stands whatever kind of handle it has, see __nt_syncio()
  char cursorio;
  uint64_t shmid;
};

struct Cursor {
  struct CursorShared *shared;
  atomic_int refs;
  bool is_multiprocess;
  // windows: the synchronous handle every child this file is handed to
  // inherits, and where `pointer` stood when we last set that handle
  int64_t synchandle;
  int64_t syncpos;
  struct Cursor *next_free_cursor;
};

// struct Fd::type of a kFdFile that is a fifo on windows, which execve()
// carries along with the fd
#define kFifoMark 0x46494630

// descriptors a process can have: the table is reserved for this many
// at startup, since it can only grow into the space after itself
#define FDS_MAX 200000

struct Fd {
  atomic_char kind;
  bool isbound;
  char connecting;
  bool used_explicit_drive_letter;
  bool was_created_during_vfork;
  unsigned flags;
  unsigned mode;
  long handle;
  int family;
  int type;
  int protocol;
  unsigned rcvtimeo;  // millis; 0 means wait forever
  unsigned sndtimeo;  // millis; 0 means wait forever
  void *connect_op;
  struct Cursor *cursor;
  int64_t dev;  // lazily set by flocks on windows
  int64_t ino;  // lazily set by flocks on windows
  char lockable;  // windows: 1 a disk file fcntl() locks by range, 2 not,
                  // 0 not asked yet
  long pkthandle6;  // packet sockets on windows: the ipv6 capture, or 0
  int pktifindex;
  char pktturn;
  uint64_t evcount;  // eventfd counter
  int evflags;       // EFD_SEMAPHORE
  int evpeer;        // eventfd off windows: the hidden socket end
  uint64_t evsigs;   // signalfd on windows: the signals it reads
  void *tftimer;     // timerfd off linux: its posix timer
  void *inotify;     // inotify off linux: the watches and the queue
  void *mqueue;      // xnu: a posix message queue, see mqueue-xnu.c
  void *epset;       // epoll on windows: the interest list
  void *scm;         // unix stream on windows: received fds not yet taken
  void *udg;         // unix datagram on windows, see unixdgram-nt.c
  void *pty;         // pseudoconsole on windows, see pty.internal.h
  bool ptymaster;
  bool devzero;  // windows: a kFdDevRandom that is /dev/zero
  bool devfull;  // windows: a kFdDevRandom that is /dev/full; xnu: /dev/full,
                 // opened as /dev/zero, see openat.c
  bool devnull;  // xnu: /dev/null
  char devdir;   // windows: a handleless kFdDevRandom standing for a
                 // directory: 1 /dev, 2 /dev/pts, 3 /dev/fd
  bool peergone;  // windows SOCK_DGRAM pair: ECONNREFUSED already reported
  bool xnupkt;      // xnu: a socketpair(SOCK_SEQPACKET) end, see unixpair-xnu.c
  bool xnugone;     // xnu: an AF_UNIX datagram peer gone, not yet told to send
  bool xnureset;    // xnu unix stream: the peer closed with unread data,
                    // which the next read at end of file reports ECONNRESET
  bool xnudgram;    // xnu: an AF_UNIX datagram socket made by socket()
  bool xnudgram6;   // xnu: an AF_INET6 udp socket made by socket()
  bool xnuudp;      // xnu: an inet datagram socket made by socket(), see
                    // udp-xnu.c
  uint8_t xnuicmp;  // xnu: a ping socket, 4 or 6 by family, see icmp-xnu.c
  uint8_t icmpttl;  // xnu ipv4 ping socket: the ip header of the last
  uint8_t icmptos;  // datagram received, cut off before the caller saw it
  uint32_t icmpdst;
  uint8_t xnudisc;  // xnu udp socket: 1 disconnected, 2 connected to port 0
  uint8_t xnuladdrset;  // xnu udp socket: 1 bind() named an address, 2 a
                        // connect to port 0 gave one, in xnuladdr
  uint8_t xnuladdr[16];
  uint8_t xnumloop;  // xnu udp socket: IP_MULTICAST_LOOP as set plus one
  bool listening;   // xnu, windows: listen() was called
  bool xnuseq;      // xnu: a socket(SOCK_SEQPACKET) framed on a stream
  bool xnupeeked;   // xnu unix socket: a message a MSG_PEEK took is kept,
                    // see unixpeek-xnu.c
  bool xnusnddeficit;  // xnu unix stream: SO_SNDBUF set below what's in
                       // flight, see __xnu_unix_sndbuf()
  int xnusndbuf;    // xnu unix socket: SO_SNDBUF as set (the host's figure),
                    // 0 for the default
  bool nocheck;     // xnu: SO_NO_CHECK as set, which xnu hasn't got
  bool xnuabstract; // xnu: bound an abstract name, see abstract-xnu.c
  int xnubinder;    // xnu: the pid that bound it
  int xnupidfd;     // xnu, windows: the pid a pidfd stands for
  bool xnusigfd;    // xnu: a signalfd (a kqueue), its signals in evsigs
  bool xnurdonly;   // xnu: /proc/self/fd/N opened read only, a dup the
                    // kernel can't narrow; F_GETFL says O_RDONLY
  uint8_t xnuopath;  // xnu: opened O_PATH (as O_EVTONLY), see __opath_xnu(); 8 for O_WRONLY|O_RDWR
  char pmtudisc;    // xnu: IP_MTU_DISCOVER as set, plus one
  int64_t xnuino;   // xnu: the inode either of those belongs to
  bool inowatch;    // xnu: an inotify watch may want the calls on it,
                    // see inoself.c; what it is and where it was opened
  bool inoisdir;
  bool inowrite;     // opened for writing, so its close is IN_CLOSE_WRITE
  bool inomade;      // the open made the file
  unsigned inodesc;  // the open file description, shared by dup()
  uint64_t inoname;  // a hash of the name it was opened by, for hard links
  int64_t inodev, inoino, inopdev, inopino;
  int xnupeer;      // xnu unix socket: the other end's fd plus one, 0 unknown,
                    // see unixpeer-xnu.c
  int64_t xnupeerino;  // and its inode when noted
  uint8_t ncredseg;    // xnu unix socket: whose credentials are on what's
                       // queued, see unixpeer-xnu.c
  struct {
    uint32_t len;
    int pid;
  } credseg[6];
  bool passcred;    // off linux: SO_PASSCRED as set, see passcred.c
  int credpid;      // windows unix socket: the pid of the process it's from;
                    // xnu: the peer's pid when the connection was made
  int credfrom;     // windows unix socket: who sent what's being received
  uint32_t credleft;  // windows unix stream: bytes left of that message
  void *fifo;       // windows fifo: its registry, see fifo-nt.c
  long fifow;       // windows fifo opened O_RDWR: the write end
  bool noquickack;  // off linux: TCP_QUICKACK cleared, see tcphint.c
  bool cork;        // windows socket: TCP_CORK as set
  int deferaccept;  // off linux: TCP_DEFER_ACCEPT as set
  unsigned usertimeout;  // off linux: TCP_USER_TIMEOUT as set, millis
  bool reuseport;   // windows socket: SO_REUSEPORT as set
  bool reuseaddr;   // windows datagram socket: SO_REUSEADDR as set
  char sockbuf;     // off linux: 1 SO_SNDBUF set, 2 SO_RCVBUF set, 3 both
  unsigned sndbuf;  // windows unix socket: SO_SNDBUF as linux keeps it, 0 default
  unsigned rcvbuf;  // windows unix socket: SO_RCVBUF likewise
  int rcvlowat;     // windows unix socket: SO_RCVLOWAT, 0 for the default 1
  int lingersecs;   // windows unix socket: SO_LINGER seconds
  bool lingeron;    // windows unix socket: SO_LINGER on
  uint16_t unixopts;  // windows unix socket: boolean options, see unixsock-nt.c
  uint8_t tclass;   // windows socket: IPV6_TCLASS as set
  char shut;        // windows, xnu socket: 1 after SHUT_RD, 2 SHUT_WR, 3 both
  bool twin;        // windows socket: dup() made another descriptor of it
  unsigned twinid;  // and the name its descriptors then share, see epoll.c
  bool msgtrunc;    // windows unix seqpacket: the last receive was cut
  int soerror;      // windows inet socket, xnu udp socket: an error to
                    // report once, see inetsock-nt.c and udp-xnu.c
  bool portlocked;  // windows inet socket: bind() named the port
  uint8_t nticmp;   // windows: a ping socket, 4 or 6 by family, see icmp-nt.c
  bool icmpconn;    // and connect() gave it the peer in icmppeer
  uint8_t icmppeer[28];
  uint32_t mcbind;  // windows udp socket: the multicast or broadcast ipv4
                    // address bind() named, bound as the any address
  char bound6;      // windows ipv6 socket: bind() named a native ipv6
                    // address 'n', or an ipv4-mapped one 'm'
  bool unnamed;     // windows udp socket: disconnected and so unbound again
  bool tcpreset;    // windows tcp socket: the peer reset the connection
  bool sendover;    // windows inet socket: a send that was cut short left
                    // more than the buffer holds, see send-nt.c
  bool connreport;  // windows tcp socket: a nonblocking connect finished,
                    // which the next connect() answers with success
  bool sotimestamp; // windows, xnu inet socket: SO_TIMESTAMP as set
  bool bpf;         // windows socket: SO_ATTACH_FILTER as set
  bool tcpinq;      // windows, xnu tcp socket: TCP_INQ as set
  bool linger2set;  // windows, xnu tcp socket: TCP_LINGER2 was set
  char tcpcc;       // windows, xnu tcp socket: TCP_CONGESTION, 0 cubic, 1 reno
  char syncnt;      // windows, xnu tcp socket: TCP_SYNCNT as set, 0 default
  uint16_t recvopts; // windows, xnu inet socket: the IP_RECV* options as set,
                    // see inetsock-nt.c and dualstack-xnu.c
  uint8_t ttl4;     // xnu ipv6 socket, windows inet socket: IP_TTL as set,
                    // 0 for the default 64
  uint8_t tos4;     // xnu ipv6 socket, windows inet socket: IP_TOS as set
  uint16_t hops6;   // windows socket: IPV6_UNICAST_HOPS plus one, 0 default
  uint32_t mcaddr4; // windows socket: the address IP_MULTICAST_IF was given
  int maxseg;       // windows tcp socket: TCP_MAXSEG as set, 0 default
  int windowclamp;  // windows, xnu tcp socket: TCP_WINDOW_CLAMP as set
  int linger2;      // windows, xnu tcp socket: TCP_LINGER2 as set
  bool xnuown;      // xnu tcp socket: made or accepted here, never shared
                    // since, so its close is the last one, see tcp-xnu.c
  bool keepcntset;  // xnu, windows tcp socket: TCP_KEEPCNT was set
  bool keepintvlset;  // windows tcp socket: TCP_KEEPINTVL was set
  bool xnuconnecting;  // xnu tcp socket: a connect() said EINPROGRESS and
                       // none has said how it went since, see tcp-xnu.c
  int64_t stamp;    // windows, xnu udp socket: when the last datagram came,
                    // in microseconds, 0 for none yet, -1 (xnu) for one
                    // that came without a time
  char syncio;  // windows disk file: 0 not known yet, 1 synchronous, 2 not
  int pipeid;   // windows: pipe()/socketpair() identity shared by both ends
  int pipesz;   // windows pipe: F_SETPIPE_SZ as set, 0 for the default
  atomic_uintptr_t peer;  // windows unix stream: the page both ends share
  char peerend;           // and which end this is, 0 or 1
  char pipeend; // windows: which end of that, 0 or 1
  char pipelock;  // windows or xnu pipe: flock() held, 1 shared or 2 exclusive
  char disk;    // windows kFdFile: 0 not known yet, 1 a disk file, 2 not
  atomic_int inflight;  // windows pipe: reads and writes under way
  char exec;    // windows disk file: 0 name doesn't say, 1 not exec, 2 exec
  long fionbio;     // windows socket: the handle FIONBIO was last set on
  size_t zipdir;  // immutable bundle directory index (zero for ordinary fds)
  int fionbio_pid;  // and in which process, since fork() doesn't keep it
};

struct Fds {
  atomic_int f;  // lowest free slot
  unsigned n;    // in fds
  size_t c;      // in bytes
  struct Fd *p;
  struct Cursor *freed_cursors;
};

struct Cursor *__cursor_new(void);
bool __cursor_ref(struct Cursor *);
void __cursor_unref(struct Cursor *);
void __cursor_lock(struct Cursor *);
void __cursor_unlock(struct Cursor *);
void __cursor_destroy(struct Cursor *);

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_CALLS_STRUCT_FD_INTERNAL_H_ */
