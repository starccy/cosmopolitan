#ifndef COSMOPOLITAN_LIBC_SOCK_INTERNAL_H_
#define COSMOPOLITAN_LIBC_SOCK_INTERNAL_H_
#include "libc/calls/struct/iovec.h"
#include "libc/dce.h"
#include "libc/calls/struct/sigset.h"
#include "libc/calls/struct/timespec.h"
#include "libc/intrin/fds.h"
#include "libc/nt/struct/ipadapteraddresses.h"
#include "libc/nt/struct/overlapped.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/nt/winsock.h"
#include "libc/sock/select.h"
#include "libc/sock/struct/ifreq.h"
#include "libc/sock/sock.h"
#include "libc/sock/struct/msghdr.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/msg.h"
COSMOPOLITAN_C_START_

struct iovec;
size_t __iovec_skip(struct iovec *, const struct iovec *, size_t, size_t);
size_t __iovec_total(const struct iovec *, size_t);

void __nt_adapter_name(const struct NtIpAdapterAddresses *, char[IFNAMSIZ]);
short __nt_adapter_flags(const struct NtIpAdapterAddresses *);

// the MSG_* bits with a name here; on the hosts other than linux any
// other bit (MSG_MORE, MSG_ZEROCOPY, MSG_CMSG_CLOEXEC, ...) is dropped
// by the send/recv wrappers the way linux drops bits it doesn't know
#define __MSG_NAMED                                                    \
  (MSG_OOB | MSG_PEEK | MSG_DONTROUTE | MSG_CTRUNC | MSG_TRUNC |        \
   MSG_DONTWAIT | MSG_WAITALL | MSG_NOSIGNAL | MSG_FASTOPEN)

#define kNtFdRead                   1
#define kNtFdWrite                  2
#define kNtFdOob                    4
#define kNtFdAccept                 8
#define kNtFdConnect                16
#define kNtFdClose                  32
#define kNtFdQos                    64
#define kNtFdGroupQos               128
#define kNtFdRoutingInterfaceChange 256
#define kNtFdAddressListChange      512

/* ------------------------------------------------------------------------------------*/

#define SOCKFD_OVERLAP_BUFSIZ 128

int32_t __sys_accept(int32_t, void *, uint32_t *, int) __wur;
int32_t __sys_accept4(int32_t, void *, uint32_t *, int) __wur;
int32_t __sys_bind(int32_t, const void *, uint32_t);
int32_t __sys_connect(int32_t, const void *, uint32_t);
int32_t __sys_getpeername(int32_t, void *, uint32_t *);
int32_t __sys_getsockname(int32_t, void *, uint32_t *);
int32_t __sys_socket(int32_t, int32_t, int32_t);
int32_t __sys_socketpair(int32_t, int32_t, int32_t, int32_t[2]);

int32_t sys_accept4(int32_t, struct sockaddr_storage *, uint32_t *,
                    int) __wur;
int32_t sys_bind(int32_t, const void *, uint32_t);
int32_t sys_connect(int32_t, const void *, uint32_t);
int32_t sys_getsockopt(int32_t, int32_t, int32_t, void *, uint32_t *);
int32_t sys_listen(int32_t, int32_t);
int32_t sys_getsockname(int32_t, void *, uint32_t *);
int32_t sys_getpeername(int32_t, void *, uint32_t *);
int32_t sys_shutdown(int32_t, int32_t);
int32_t sys_socket(int32_t, int32_t, int32_t);
int32_t sys_socketpair(int32_t, int32_t, int32_t, int32_t[2]);
ssize_t sys_recvfrom(int, void *, size_t, int, void *, uint32_t *);
int sys_recvmmsg(int, struct mmsghdr *, unsigned, int, struct timespec *);
struct Fd;
bool __is_pmtudisc(int, int);
ssize_t __cmsg2nt(const void *, size_t, void *, size_t, int *);
size_t __cmsg2linux_nt(const void *, size_t, void *, size_t, bool *);
ssize_t sys_sendmsg_nt(int, const struct msghdr *, uint32_t);
ssize_t sys_recvmsg_nt(int, struct msghdr *, uint32_t);
ssize_t __winsock_dgram_rc(struct Fd *, ssize_t, const struct iovec *, size_t,
                           bool *);
void __winsock_udp_connreset(int64_t, bool);
int __pmtudisc2nt(int);
int __pmtudisc2linux_nt(int);
int sys_sendmmsg(int, struct mmsghdr *, unsigned, int);
ssize_t sys_sendto(int, const void *, size_t, int, const void *, uint32_t);
int32_t sys_select(int32_t, fd_set *, fd_set *, fd_set *, struct timeval *);
int sys_pselect(int, fd_set *, fd_set *, fd_set *, struct timespec *,
                const void *);
int sys_setsockopt(int, int, int, const void *, uint32_t);

int sys_socket_nt(int, int, int);
int sys_socket_packet_nt(int, int);
int sys_bind_packet_nt(struct Fd *, const void *, uint32_t);
ssize_t sys_recv_packet_nt(struct Fd *, const struct iovec *, size_t, uint32_t,
                           void *, uint32_t *);

/*
int sys_socketpair_nt_stream(int, int, int, int[2]) ;
int sys_socketpair_nt_dgram(int, int, int, int[2]) ;
*/
int sys_socketpair_nt(int, int, int, int[2]);
int sys_select_nt(int, fd_set *, fd_set *, fd_set *, const struct timespec *,
                  const sigset_t *);

size_t __iovec2nt(struct NtIovec[hasatleast 16], const struct iovec *, size_t);

bool __winsock_recv_ready(int64_t, uint32_t);
// __winsock_block() can't be told not to block on a send (see the note
// in it), so a nonblocking send first asks whether the socket is
// writable, then sends at most this much, which a writable but nearly
// full buffer can be expected to take without a long wait
#define NONBLOCK_SEND_MAX 65536

bool __winsock_send_ready(int64_t);
int __winsock_fionbio(struct Fd *);
ssize_t __winsock_recv_nonblock(struct Fd *, const struct iovec *, size_t,
                                uint32_t, void *, uint32_t *);
ssize_t __winsock_send_nonblock(struct Fd *, const struct iovec *, size_t,
                                uint32_t, const void *, uint32_t);
size_t __winsock_clamp_send(struct iovec[hasatleast 16], const struct iovec *,
                            size_t);
struct Fd;
bool __sockopt_park(int64_t, int, int, int);
bool __sockopt_lookup(int64_t, int, int, int *);
void __sockopt_replay(struct Fd *);
void __sockopt_forget(int64_t);
ssize_t __winsock_block_send(int64_t, uint32_t, uint32_t, uint64_t,
                             int (*)(int64_t, struct NtOverlapped *,
                                     uint32_t *, void *),
                             void *, size_t, int *);
extern atomic_bool __sock_exiting;
void __sock_exit_nt(void);
ssize_t __winsock_block(int64_t, uint32_t, bool, uint32_t, uint64_t,
                        int (*)(int64_t, struct NtOverlapped *, uint32_t *,
                                void *),
                        void *);

struct msghdr;
bool __scm_stream_nt(struct Fd *);
bool __scm_seqpacket_nt(struct Fd *);

// unix stream on windows: the page both ends share, see peerconnect-nt.c
void __peer_connect_lock_nt(void);
void __peer_connect_unlock_nt(void);
void __peer_connect_nt(struct Fd *, const void *, uint32_t);
void __peer_accept_nt(struct Fd *, struct Fd *);
void __peer_listen_nt(struct Fd *);
void __peer_unlisten_nt(struct Fd *);
int __peer_listener_type_nt(const void *, uint32_t);
bool __scm_msgpipe_nt(struct Fd *);
bool __tcphint(int, int);
bool __dsopt(int, int, int);
int __dsopt_set(int, int, int, const void *, uint32_t);
int __dsopt_get(int, int, int, void *, uint32_t *);
size_t __ds_rewrite(int, const void *, uint32_t, char *, size_t, size_t);
void __xnu_unix_setup(int, bool, bool);
void __xnu_unix_seq_setup(int);
void __xnu_unix_stream_setup(int);
void __xnu_inet_dgram_setup(int, int, int);
int __xnu_icmp(int);
ssize_t __xnu_icmp_send(int, const struct iovec *, int, const void *,
                        uint32_t, int);
struct msghdr_bsd;
ssize_t __xnu_icmp_recvmsg(int, struct msghdr_bsd *, int);
int __xnu_icmp_bind_error(int, const struct sockaddr *, uint32_t);
int __xnu_loopback_index(void);
int __xnu_sock_type(int);
union sockaddr_storage_bsd;
struct pollfd;
bool __xnu_udp(int);
void __xnu_udp_close(int);
int __xnu_udp_take_error(int, int);
void __xnu_udp_failed(int, int);
void __xnu_udp_mcast_if(int, const void *, uint32_t);
int __xnu_udp_presend(int, const void *, uint32_t, size_t);
void __xnu_udp_sent(int, ssize_t, const struct iovec *, int, const void *,
                    uint32_t);
ssize_t __xnu_udp_errqueue(int, struct msghdr *, int);
bool __xnu_udp_poll_prep(struct pollfd *, size_t, uint8_t *);
bool __xnu_udp_poll_fix(struct pollfd *, size_t, const uint8_t *);
void __xnu_udp_bufsize(int, int, unsigned);
bool __xnu_udp_bufget(int, int, int *);
int __xnu_udp_bind_conflict(int, const struct sockaddr *, uint32_t);
void __xnu_udp_bound(int, const struct sockaddr *, uint32_t);
void __xnu_udp_connect0(int, const struct sockaddr *, uint32_t);
void __xnu_udp_disconnected(int, int);
void __xnu_udp_connected(int);
void __xnu_udp_sockname(int, union sockaddr_storage_bsd *, uint32_t);
void __xnu_udp_mapname(int, union sockaddr_storage_bsd *, uint32_t *);
int __xnu_udp_member(int, int, const void *);
void __xnu_unix_note_type(int, const void *, uint32_t);
int __xnu_unix_type_mismatch(int, const void *, uint32_t);
void __xnu_udp_mcast_if_changed(int);
int __xnu_udp_mcast_loop(int, int);
bool __xnu_udp_mcast_loop_get(int, int *);
uint32_t __xnu_udp_ifaddr(int, int);
void __xnu_unix_stream_sender(int, void *, uint32_t *, uint32_t);
int __xnu_unix_hup(int, int, int);
int __tcp_state_xnu(int);
int __xnu_tcp_connected(int, int, const void *, uint32_t);
void __xnu_sock_setup(int);
void __xnu_tcp_forked(void);
void __xnu_tcp_shared(int);
int __xnu_tcp_hup(int, int, int);
int __xnu_tcp_shutdown(int, int);
int __xnu_tcp_rdshut(int);
int __xnu_udp_shutdown(int, int);
void __xnu_tcp_reap(void);
void __xnu_tcp_forget(int);
void __xnu_tcp_relisten(int);
void __xnu_tcp_closing(int);
void __xnu_tcp_connect_error(int);
void __xnu_tcp_send_error(int);
void __xnu_tcp_bound(int);
const void *__xnu_tcp_refused(const void *, uint32_t, struct sockaddr_in6 *);
int __xnu_af_mismatch(int, const void *, uint32_t);
bool __xnu_tcpopt(int, int, int);
int __xnu_tcpopt_set(int, int, int, const void *, uint32_t);
int __xnu_tcpopt_get(int, int, int, void *, uint32_t *);
bool __iptos_opt(int, int);
int __iptos_set(int, int, const void *, uint32_t);
int __iptos_get(int, int, void *, uint32_t *);
bool __abstract_name(const void *, uint32_t, const char **, size_t *);
size_t __abstract_path(const char *, size_t, char *);
bool __abstract_unpath(const char *, size_t, char *, size_t *);
void __abstract_dir(void);
bool __abstract_stale(const void *, uint32_t);
void __abstract_bound(int);
void __abstract_closing(int, struct Fd *);
bool __xnu_unix_family(int);
int __xnu_unix_stream_state(int);
int __xnu_sock_outq(int, int *);
struct sockaddr_in6;
const void *__xnu_loopback(const void *, uint32_t, struct sockaddr_in6 *);
const void *__xnu_v4on6(int, const void *, uint32_t *, struct sockaddr_in6 *,
                        int);
void __xnu_unix_adopt(int);
bool __xnu_unix_seq(int);
void __xnu_unix_seq_closing(int);
bool __sockopt_xnu_v4mcast_on_v6(int, int, int, int *);
void __xnu_unix_passcred(int, bool);
void __xnu_unix_pair(int, int);
int __xnu_unix_peer(int);
void __xnu_unix_peer_closing(int);
void __xnu_unix_note_peer(int);
void __xnu_unix_rights_mark(int);
extern _Thread_local bool __xnu_send_creds;
void __xnu_unix_connect_lock(void);
void __xnu_unix_connect_unlock(void);
void __xnu_unix_connected(int);
void __xnu_unix_accepted(int, int);
int __xnu_unix_shutdown(int, int);
void __xnu_cred_passcred(int);
size_t __xnu_cred_limit(int);
void __xnu_cred_consumed(int, size_t, bool);
int __xnu_cred_sending(int);
void __xnu_cred_sent(int, int, size_t);
int __xnu_unix_cred(int);
void __cred_prepend(struct msghdr *, size_t, int);
bool __xnu_seqpacket(int);
ssize_t __xnu_unix_sendto_connected(int, const struct msghdr *, int);
ssize_t __xnu_unix_recvfrom(int, void *, size_t, int, void *, uint32_t *);
ssize_t __xnu_unix_sendto(int, const void *, size_t, int, const void *,
                          uint32_t);
ssize_t __xnu_unix_recvmsg(int, void *, int);
ssize_t __xnu_unix_sendmsg(int, const void *, int);
int __tcphint_check(int);
int __tcphint_set(int, int, const void *, uint32_t);
bool __usertimeout(int, int);
int __usertimeout_set(int, const void *, uint32_t);
int __usertimeout_get(int, void *, uint32_t *);
int __usertimeout_nt(struct Fd *, unsigned);
bool __bindif(int, int);
bool __bindif_name(int, int);
int __bindif_set(int, int, int, const void *, uint32_t);
int __bindif_get(int, int, int, void *, uint32_t *);
int __bindif_name_get(int, void *, uint32_t *);
int __bindif_nt_set(struct Fd *, bool, unsigned);
int __bindif_nt_get(struct Fd *, bool, unsigned *);
int __tcphint_get(int, int, void *, uint32_t *);
void __tcphint_reset(int);
bool __tcpinq_p(int);
void __inq_append(int, struct msghdr *, size_t);
void __sockbuf_set(int, int);
bool __sockbuf_set_p(int, int);

struct ucred;
struct cmsghdr;
bool __credopt(int, int);
int __credopt_set(int, int, const void *, uint32_t);
int __credopt_get(int, int, void *, uint32_t *);
size_t __cred_cmsg(struct msghdr *, int);
int __cred_check(const struct cmsghdr *);
int __scm_peer_pid_nt(struct Fd *);
void __scm_passcred_nt(struct Fd *, bool);
int __scm_pending_error_nt(struct Fd *);
int __xnu_unix_peer_pid(int, struct ucred *);

// an SCM_RIGHTS frame built for a datagram, unixdgram-nt.c's use of
// what scmrights-nt.c does for streams and socketpairs
struct ScmFrame {
  unsigned char *p;  // head, then `room` bytes for the caller
  size_t hlen;
  size_t made;
  int64_t proc;  // where the handles went
  struct Peer **peers;  // the shared pages counted for the receiver
};
ssize_t __scm_frame_build_nt(struct ScmFrame *, const struct msghdr *,
                             uint32_t, size_t);
void __scm_frame_done_nt(struct ScmFrame *, bool);
ssize_t __scm_frame_take_nt(struct Fd *, const unsigned char *, size_t, int);

// AF_UNIX SOCK_DGRAM on windows, unixdgram-nt.c
bool __udg_nt(const struct Fd *);
bool __udg_bound_nt(const struct Fd *);
int __udg_socket_nt(int, int, int);
int __udg_bind_nt(struct Fd *, const void *, uint32_t);
int __udg_connect_nt(struct Fd *, const void *, uint32_t);
ssize_t __udg_sendto_nt(int, const struct iovec *, size_t, int, const void *,
                        uint32_t, const struct msghdr *);
ssize_t __udg_recv_nt(int, const struct iovec *, size_t, int, void *,
                      uint32_t *, bool *);
ssize_t __udg_recvmsg_nt(int, struct msghdr *, int, bool);
int __udg_getname_nt(struct Fd *, bool, struct sockaddr_storage *, uint32_t *);
void __udg_ref_nt(struct Fd *);
void __udg_close_nt(struct Fd *);
void __udg_shutdown_nt(struct Fd *, int);

// the winsock sends and receives after the address was translated
ssize_t __winsock_sendto_nt(int, const struct iovec *, size_t, uint32_t,
                            const void *, uint32_t, void *, uint32_t);
ssize_t __winsock_recvfrom_nt(int, const struct iovec *, size_t, uint32_t,
                              void *, uint32_t *, struct NtMsgHdr *);
ssize_t __scm_msgpipe_send_nt(int, const struct msghdr *, int);
size_t __scm_frame_max_nt(void);
void __unix_bufsize_nt(int64_t);
int __scm_msgpipe_getsockopt_nt(struct Fd *, int, int, void *, uint32_t *);
int __scm_msgpipe_setsockopt_nt(struct Fd *, int, int, const void *, uint32_t);
int __scm_msgpipe_shutdown_nt(struct Fd *, int);
bool __scm_msgpipe_epipe_nt(struct Fd *, int);
bool __scm_msgpipe_inflight_nt(struct Fd *, uint32_t *, uint32_t *);
bool __scm_cred_wanted_nt(struct Fd *);
int32_t __scm_creds_in_nt(const struct msghdr *);
ssize_t sys_recv_msgpipe_nt(int, const struct iovec *, size_t, int,
                            struct msghdr *, bool);

// the SOL_SOCKET options linux keeps on every socket, answered for a
// unix socket on windows out of its descriptor, see unixsock-nt.c
int __unix_setsockopt_nt(struct Fd *, int, int, const void *, uint32_t);
int __unix_getsockopt_nt(struct Fd *, int, int, void *, uint32_t *);
int __unix_bind_taken_nt(const void *, uint32_t);
int __unix_bind_connected_nt(struct Fd *, const void *, uint32_t);
bool __unix_page_name_nt(struct Fd *, bool, void *, uint32_t *);
void __unix_connect_path_errno_nt(const struct sockaddr_un *);
void __unix_close_unread_nt(struct Fd *);
int __unix_autobind_nt(struct Fd *);
int __unix_sndbuf_wait_nt(struct Fd *, bool);
int __unix_abstract_claim_nt(int, const char16_t *, const void *, uint32_t);
void __unix_abstract_release_nt(int);
bool __unix_abstract_name_nt(const char16_t *, void *, uint32_t *, uint32_t);
ssize_t __scm_send_nt(int, const struct msghdr *, int);
ssize_t __winsock_send_nt(int, const struct iovec *, size_t, uint32_t);
ssize_t __scm_recv_nt(struct Fd *, const struct iovec *, size_t, uint32_t,
                      bool, uint64_t);
void __scm_take_nt(struct Fd *, struct msghdr *, bool, bool);
bool __scm_discard_nt(struct Fd *);
int __scm_fionread_nt(struct Fd *, uint32_t *);
void __scm_forget_nt(struct Fd *);
void __udg_passcred_nt(struct Fd *, bool);

// inet sockets on windows, inetsock-nt.c: linux's reading of an
// address, the state of a connect that failed, an error to report
// once, closing under a blocked operation
#define kSockUnconnected 0
#define kSockConnecting  1
#define kSockConnected   2
#define kSockFailed      3
const void *__inet_fixaddr_nt(const struct Fd *, const void *, uint32_t *,
                              struct sockaddr_storage *);
bool __inet_nt(const struct Fd *);
bool __inet_stream_nt(const struct Fd *);
bool __inet_dgram_nt(const struct Fd *);
bool __connect_failed_nt(struct Fd *);
void __connect_share_nt(struct Fd *);
bool __winsock_connected_nt(int64_t);
void __connect_reset_nt(struct Fd *, bool);
int __winsock_reopen_nt(struct Fd *);
bool __udp_recverr_nt(const struct Fd *);
bool __udp_pending_error_nt(struct Fd *);
void __udp_drain_errors_nt(struct Fd *);
int __sock_take_error_nt(struct Fd *);
void __sock_stamp_nt(struct Fd *);
void __winsock_inflight_enter(struct Fd *);
void __winsock_inflight_leave(struct Fd *, int64_t);
bool __closesocket_defer_nt(int64_t);
void __tcp_reset_check_nt(struct Fd *);
int __tcp_poll_nt(int, int, int);
ssize_t __tcp_recv_rc_nt(struct Fd *, ssize_t, int);
ssize_t __tcp_send_rc_nt(struct Fd *, ssize_t, bool);
bool __tcp_was_reset_nt(struct Fd *);
bool __sock_v4mapped_nt(const struct Fd *);
int __inet6_mismatch_nt(const struct Fd *, const void *, uint32_t);
size_t __inet_cmsgs_nt(struct Fd *, void *, size_t);
int __inet_sockopt_set_nt(struct Fd *, int, int, const void *, uint32_t);
int __inet_sockopt_get_nt(struct Fd *, int, int, void *, uint32_t *);
int __iptos_set_nt(struct Fd *, int, int, const void *, uint32_t);
int __iptos_get_nt(struct Fd *, int, int, void *, uint32_t *);
bool __tcp_port_taken_nt(struct Fd *, const void *, uint32_t);
bool __tcp_listening_nt(uint16_t, bool);
void __tcp_listening_forget_nt(void);
extern bool __sock_foreign_nt;
bool __inet_bind_conflict_nt(struct Fd *, const void *, uint32_t);
bool __icmp_nt(const struct Fd *);
void __unix_name_note_nt(const char *, const char *);
uint32_t __unix_sockmode_nt(struct Fd *);
void __unix_sockfile_mode_nt(struct Fd *, const char *);
int __icmp_bind_nt(struct Fd *, const void *, uint32_t);
int __icmp_connect_nt(struct Fd *, const void *, uint32_t);
bool __icmp_peer_nt(struct Fd *, void *, uint32_t *);
ssize_t __icmp_send_nt(int, const struct iovec *, size_t, const void *,
                       uint32_t);
ssize_t __icmp_recvmsg_nt(int, struct msghdr *, uint32_t);
ssize_t __recvfrom_raw_nt(int, const struct iovec *, size_t, uint32_t, void *,
                          uint32_t *);
int __mcastif_set_nt(struct Fd *, int, int, const void *, uint32_t);
int __mcastif_get_nt(struct Fd *, int, int, void *, uint32_t *);
ssize_t __inet_send_check_nt(struct Fd *, uint32_t);
ssize_t __inet_recv_check_nt(struct Fd *, uint32_t, bool);
void __inet_adopt_nt(struct Fd *);
bool __winsock_shutrd_nt(int64_t);
size_t __inet_pktinfo6_nt(struct Fd *, void *, size_t, size_t);
short __inet_poll_nt(struct Fd *, short, short *);

void WinSockInit(void);
void __winsock_warmup_nt(void);
int64_t __winsockerr(void);
int __fixupnewsockfd(int, int);
int64_t GetNtBaseSocket(int64_t);

int __fixsunpath(struct sockaddr_un *, const void **, uint32_t *);
void __unfixsunpath(void *, uint32_t *, uint32_t);

// socketpair() on windows: message pairs are a named pipe, whose ends
// are kFdFile with a socket mode, and stream pairs are two sockets we
// connected through a temporary path, marked by this mode. either way
// linux reports both ends as unnamed, and so do we
#define kSockPairStreamMode 0140600
forceinline bool __sockpair_nt(const struct Fd *f) {
  return (f->kind == kFdFile && (f->mode & 0170000) == 0140000) ||
         (f->kind == kFdSocket && f->mode == kSockPairStreamMode);
}

// whether an address is too short to be one. an AF_UNIX address is the
// family plus as much of the path as there is, so "\0name" (linux's
// abstract namespace) or a short path is under sizeof(struct sockaddr).
// linux checks the length itself, and some of its families (netlink)
// are shorter than sockaddr. AF_UNSPEC is the family alone, which is
// what disconnects a datagram socket
forceinline bool __sockaddr_too_short(const struct sockaddr *addr,
                                      uint32_t size) {
  if (size < sizeof(addr->sa_family))
    return true;
  if (IsLinux())
    return false;
  if (size >= sizeof(struct sockaddr))
    return false;
  return addr->sa_family != AF_UNIX && addr->sa_family != AF_UNSPEC;
}

COSMOPOLITAN_C_END_
#endif /* COSMOPOLITAN_LIBC_SOCK_INTERNAL_H_ */
