/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2020 Justine Alexandra Roberts Tunney                              │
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
#include "libc/assert.h"
#include "libc/calls/fasync.internal.h"
#include "libc/calls/internal.h"
#include "libc/calls/pipesz.internal.h"
#include "libc/calls/pty.internal.h"
#include "libc/calls/struct/iovec.h"
#include "libc/calls/struct/stat.h"
#include "libc/calls/struct/termios.h"
#include "libc/calls/struct/timespec.h"
#include "libc/calls/struct/timeval.h"
#include "libc/calls/syscall-sysv.internal.h"
#include "libc/calls/syscall_support-nt.internal.h"
#include "libc/calls/termios.h"
#include "libc/calls/termios.internal.h"
#include "libc/cosmotime.h"
#include "libc/dce.h"
#include "libc/errno.h"
#include "libc/intrin/cmpxchg.h"
#include "libc/intrin/describeflags.h"
#include "libc/intrin/fds.h"
#include "libc/intrin/kprintf.h"
#include "libc/intrin/strace.h"
#include "libc/intrin/pgrp.h"
#include "libc/sysv/consts/sig.h"
#include "libc/intrin/weaken.h"
#include "libc/macros.h"
#include "libc/mem/alloca.h"
#include "libc/mem/mem.h"
#include "libc/nt/console.h"
#include "libc/nt/enum/filetype.h"
#include "libc/nt/errors.h"
#include "libc/nt/files.h"
#include "libc/nt/ipc.h"
#include "libc/nt/iphlpapi.h"
#include "libc/nt/runtime.h"
#include "libc/nt/struct/ipadapteraddresses.h"
#include "libc/nt/thunk/msabi.h"
#include "libc/nt/winsock.h"
#include "libc/runtime/runtime.h"
#include "libc/runtime/stack.h"
#include "libc/serialize.h"
#include "libc/sock/in.h"
#include "libc/sock/internal.h"
#include "libc/sock/struct/ifconf.h"
#include "libc/sock/ifname.h"
#include "libc/sock/struct/ifreq.h"
#include "libc/sock/struct/sockaddr.h"
#include "libc/sock/syscall_fd.internal.h"
#include "libc/fmt/conv.h"
#include "libc/str/str.h"
#include "libc/sysv/consts/at.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/msg.h"
#include "libc/sysv/consts/sock.h"
#include "libc/sysv/consts/arp.h"
#include "libc/sysv/consts/f.h"
#include "libc/sysv/consts/fio.h"
#include "libc/sysv/consts/host.internal.h"
#include "libc/sysv/consts/iff.h"
#include "libc/sysv/consts/o.h"
#include "libc/sysv/consts/sio.h"
#include "libc/sysv/consts/s.h"
#include "libc/sysv/consts/termios.h"
#include "libc/sysv/errfuns.h"
#include "libc/thread/thread.h"
#include "libc/sysv/errno.h"
#include "libc/sysv/pib.h"

/* Maximum number of unicast addresses handled for each interface */
#define MAX_UNICAST_ADDR 32
#define MAX_NAME_CLASH   ((int)('z' - 'a')) /* Allow a..z */

__msabi extern typeof(__sys_ioctlsocket_nt) *const __imp_ioctlsocket;

static struct HostAdapterInfoNode {
  struct HostAdapterInfoNode *next;
  char name[IFNAMSIZ]; /* Obtained from FriendlyName */
  unsigned ifindex;    /* IfIndex, what an IPv6 scope id names */
  struct sockaddr unicast;
  struct sockaddr netmask;
  struct sockaddr broadcast;
  short flags;
  unsigned short hwtype;  // ARPHRD_*, from IfType
  unsigned char hwaddr[14];
} *__hostInfo;

static pthread_mutex_t g_ifmutex = PTHREAD_MUTEX_INITIALIZER;

#define TIOCGPTN    0x80045430
#define TIOCSPTLCK  0x40045431
#define TIOCGPTPEER 0x5441

// the pty ioctls on something that isn't a pty
static int ioctl_pty_nt(int fd, unsigned long request, void *arg) {
  if (!__isfdopen(fd))
    return ebadf();
  return enotty();
}

#define TIOCPTYGNAME 0x40807453  // xnu
#define TIOCPTYUNLK  0x20007452  // xnu

// what linux does with these on a pty master, for xnu
static int ioctl_pty_xnu(int fd, unsigned long request, void *arg) {
  char name[128];
  if (sys_ioctl(fd, TIOCPTYGNAME, name) == -1)
    return -1;
  if (request == TIOCGPTN) {
    const char *p = name + strlen(name);
    while (p > name && p[-1] >= '0' && p[-1] <= '9')
      --p;
    *(unsigned *)arg = atoi(p);
    return 0;
  }
  if (request == TIOCSPTLCK) {
    // xnu can't lock a slave back
    if (*(int *)arg)
      return 0;
    return sys_ioctl(fd, TIOCPTYUNLK, 0);
  }
  return sys_openat(AT_FDCWD, name, (int)(intptr_t)arg, 0);
}

static int ioctl_default(int fd, unsigned long request, void *arg) {
  int rc;
  int64_t handle;
  unsigned long host = __ioctl2host(request);
  if (!host) {
    if (!IsWindows())
      return sys_ioctl(fd, request, arg);
    return __isfdopen(fd) ? enotty() : ebadf();
  }
  if (!IsWindows()) {
    return sys_ioctl(fd, host, arg);
  } else if (__isfdopen(fd)) {
    if (__get_pib()->fds.p[fd].kind == kFdSocket) {
      handle = __get_pib()->fds.p[fd].handle;
      if ((rc = __imp_ioctlsocket(handle, host, arg)) != -1) {
        return rc;
      } else {
        return _weaken(__winsockerr)();
      }
    } else {
      return eopnotsupp();
    }
  } else {
    return ebadf();
  }
}

// a named fifo on xnu is a unix socket pair holding 8kb, whose writing
// side is left that much less room by what the reader hasn't taken yet
static uint32_t ioctl_fifo_queued_xnu(int fd) {
  struct {
    uint64_t ident;
    int16_t filter;
    uint16_t flags;
    uint32_t fflags;
    int64_t data;
    uint64_t udata;
  } in = {fd, -2 /* EVFILT_WRITE */, 1 /* EV_ADD */}, out = {0};
  int kq = sys_kqueue();
  if (kq == -1)
    return 0;
  struct timespec zero = {0};
  int n = sys_kevent(kq, &in, 1, &out, 1, &zero);
  sys_close(kq);
  if (!n)
    return 8192;  // no room at all
  if (n != 1 || out.data < 0 || out.data >= 8192)
    return 0;
  return 8192 - out.data;
}

static int ioctl_fionread(int fd, uint32_t *arg) {
  int rc;
  int64_t handle;
  if (__isfdopen(fd) && (__get_pib()->fds.p[fd].evflags & __EFD_INOTIFY) &&
      _weaken(__inotify_fionread)) {
    return _weaken(__inotify_fionread)(fd, __get_pib()->fds.p + fd, arg);
  } else if (IsXnu() && _weaken(__xnu_peek_bytes) &&
             (rc = _weaken(__xnu_peek_bytes)(fd)) >= 0) {
    // a message a MSG_PEEK took off the queue, see unixpeek-xnu.c
    *arg = rc;
    return 0;
  } else if (IsXnu() && _weaken(__xnu_sock_type) &&
             _weaken(__xnu_sock_type)(fd) == SOCK_DGRAM) {
    // linux counts the next datagram, xnu the whole queue
    uint32_t n = sizeof(int);
    return sys_getsockopt(fd, 0xffff, 0x1020 /* SO_NREAD */, arg, &n);
  } else if (IsXnu() && _weaken(__xnu_unix_seq) && _weaken(__xnu_unix_seq)(fd)) {
    // a socket(SOCK_SEQPACKET) of ours is framed on a stream: the next
    // frame's length is in its 4 byte header, see unixpair-xnu.c
    uint32_t len = 0;
    ssize_t r = sys_recvfrom(fd, &len, 4, 0x2 | 0x80 /* PEEK|DONTWAIT */, 0, 0);
    *arg = r == 4 ? len : 0;
    return 0;
  } else if (!IsWindows()) {
    rc = sys_ioctl(fd, __ioctl2host(FIONREAD), arg);
    struct stat st;
    int e = errno;
    // xnu counts nothing on a pipe's write end, while its fstat() gives
    // the bytes in the pipe from either end
    if (IsXnu() && !rc && !*arg && !fstat(fd, &st) && S_ISFIFO(st.st_mode)) {
      if (!st.st_dev && st.st_size > 0)
        *arg = st.st_size;
      else if (st.st_dev && (fcntl(fd, F_GETFL) & O_ACCMODE) == O_WRONLY)
        *arg = ioctl_fifo_queued_xnu(fd);
    }
    errno = e;
    return rc;
  } else if (__isfdopen(fd)) {
    handle = __get_pib()->fds.p[fd].handle;
    if (__get_pib()->fds.p[fd].kind == kFdSocket) {
      // a unix stream's queue may start with a frame that isn't data
      if (__get_pib()->fds.p[fd].family == AF_UNIX &&
          __get_pib()->fds.p[fd].type != SOCK_DGRAM &&
          _weaken(__scm_fionread_nt))
        return _weaken(__scm_fionread_nt)(__get_pib()->fds.p + fd, arg);
      // a unix datagram carries a head of ours, so the first datagram's
      // own length is what a peek that takes nothing says
      if (_weaken(__udg_nt) && _weaken(__udg_nt)(__get_pib()->fds.p + fd) &&
          _weaken(__udg_recv_nt)) {
        ssize_t n = _weaken(__udg_recv_nt)(
            fd, 0, 0, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT, 0, 0, 0);
        *(int *)arg = n < 0 ? 0 : n;
        return 0;
      }
      // linux counts the first datagram of a udp socket's queue, where
      // winsock counts the queue, so the first one is peeked at
      if (__get_pib()->fds.p[fd].type == SOCK_DGRAM &&
          _weaken(sys_recvfrom_nt)) {
        int e = errno;
        void *buf = malloc(65536);
        if (!buf)
          return enomem();
        ssize_t n = _weaken(sys_recvfrom_nt)(
            fd, &(struct iovec){buf, 65536}, 1, MSG_PEEK | MSG_DONTWAIT, 0, 0);
        free(buf);
        errno = e;
        *(int *)arg = n < 0 ? 0 : n;
        return 0;
      }
      if ((rc = __imp_ioctlsocket(handle, __ioctl2host(FIONREAD), arg)) != -1) {
        return rc;
      } else {
        return _weaken(__winsockerr)();
      }
    } else if (__get_pib()->fds.p[fd].kind == kFdConsole) {
      int bytes = CountConsoleInputBytes();
      *arg = MAX(0, bytes);
      return 0;
    } else if (__get_pib()->fds.p[fd].kind == kFdDevNull) {
      return enotty();
    } else if (__get_pib()->fds.p[fd].kind == kFdDevRandom) {
      return einval();
    } else if (GetFileType(handle) == kNtFileTypePipe) {
      uint32_t avail;
      if ((__get_pib()->fds.p[fd].flags & O_ACCMODE) == O_WRONLY) {
        // the write handle can't peek; linux counts the pipe's bytes
        // from either end, which the quota left to this one says
        *arg = _weaken(__pipe_fionread_nt)
                   ? _weaken(__pipe_fionread_nt)(__get_pib()->fds.p + fd,
                                                 handle)
                   : 0;
        return 0;
      }
      if (PeekNamedPipe(handle, 0, 0, 0, &avail, 0)) {
        *arg = avail;
        return 0;
      } else if (GetLastError() == kNtErrorBrokenPipe) {
        *arg = 0;  // win32 can give epipe on reader end
        return 0;
      } else {
        return __winerr();
      }
    } else {
      return eopnotsupp();
    }
  } else {
    return ebadf();
  }
}

/* Frees all the nodes of the _hostInfo */
static textwindows void freeHostInfo(void) {
  struct HostAdapterInfoNode *next, *node = __hostInfo;
  if (_weaken(free)) {
    while (node) {
      next = node->next;
      _weaken(free)(node);
      node = next;
    }
  }
  __hostInfo = NULL;
}

/* Given a short adapter name, look into __hostInfo to see if there is
 * an adapter with the same name. Returns the pointer to the HostAdapterInfoNode
 * if found, or NULL if not found
 */
static textwindows struct HostAdapterInfoNode *findAdapterByName(
    const char *name) {
  struct HostAdapterInfoNode *node = __hostInfo;
  while (node) {
    if (!strncmp(name, node->name, IFNAMSIZ)) {
      return node;
    }
    node = node->next;
  }
  return NULL;
}

// the adapter's friendly name as an interface name: at most IFNAMSIZ-2
// bytes of it, spaces as underscores, leaving room for the ":<n>" an
// adapter's second and later addresses get and a clash letter. the
// loopback adapter is "lo", the name programs look for
textwindows void __nt_adapter_name(const struct NtIpAdapterAddresses *aa,
                                   char name[IFNAMSIZ]) {
  if (aa->IfType == kNtIfTypeSoftwareLoopback) {
    strcpy(name, "lo");
    return;
  }
  tprecode16to8(name, IFNAMSIZ - 1, aa->FriendlyName);
  name[IFNAMSIZ - 2] = '\0';
  for (int i = 0; i < IFNAMSIZ - 2; ++i) {
    if (name[i] == ' ')
      name[i] = '_';
    if (!name[i])
      break;
  }
}

// IFF_UP and IFF_RUNNING from the operational status, IFF_POINTOPOINT
// and IFF_LOOPBACK from the type, IFF_MULTICAST unless the adapter
// opted out, IFF_BROADCAST when it has prefixes; promiscuity is not
// reported
textwindows short __nt_adapter_flags(const struct NtIpAdapterAddresses *aa) {
  short flags = 0;
  if (aa->OperStatus == kNtIfOperStatusUp)
    flags |= IFF_UP | IFF_RUNNING;
  if (aa->IfType == kNtIfTypePpp)
    flags |= IFF_POINTOPOINT;
  if (!(aa->Flags & kNtIpAdapterNoMulticast))
    flags |= IFF_MULTICAST;
  if (aa->IfType == kNtIfTypeSoftwareLoopback)
    flags |= IFF_LOOPBACK;
  if (aa->FirstPrefix)
    flags |= IFF_BROADCAST;
  return flags;
}

/* Creates a new HostAdapterInfoNode object, initializes it from
 * the given adapter, unicast address and address prefixes
 * and insert it in the __hostInfo.
 * Increments the pointers to the unicast addresses and
 * the address prefixes
 * Returns NULL if an error occurred or the newly created
 * HostAdapterInfoNode object (last in the list)
 */
static textwindows struct HostAdapterInfoNode *appendHostInfo(
    struct HostAdapterInfoNode *parentInfoNode,
    const char *baseName, /* Max length = IFNAMSIZ-1 */
    const struct NtIpAdapterAddresses
        *aa, /* Top level adapter object being processed */
    struct NtIpAdapterUnicastAddress *
        *ptrUA, /* Ptr to ptr to unicast address list node */
    struct NtIpAdapterPrefix *
        *ptrAP,  /* Ptr to ptr to Adapter prefix list node */
    int count) { /* count is used to create a unique name in case of alias */

  struct HostAdapterInfoNode *temp;
  struct HostAdapterInfoNode *node;
  uint32_t ip, netmask, broadcast;
  struct sockaddr_in *a;
  int attemptNum;

  if (!_weaken(calloc) || !(node = _weaken(calloc)(1, sizeof(*node)))) {
    errno = ENOMEM;
    return NULL;
  }

  memcpy(node->name, baseName, IFNAMSIZ);
  node->ifindex = aa->IfIndex;
  memcpy(node->hwaddr, aa->PhysicalAddress,
         MIN(aa->PhysicalAddressLength, sizeof(node->hwaddr)));
  switch (aa->IfType) {
    case kNtIfTypeEthernetCsmacd:
    case kNtIfTypeIeee80211:
      node->hwtype = ARPHRD_ETHER;
      break;
    case kNtIfTypeSoftwareLoopback:
      node->hwtype = ARPHRD_LOOPBACK;
      break;
    case kNtIfTypePpp:
      node->hwtype = ARPHRD_PPP;
      break;
    default:
      node->hwtype = ARPHRD_NONE;
  }

  /* Are there more than a single unicast address ? */
  if (count > 0 || ((*ptrUA)->Next != NULL)) {
    /* Yes, compose it using <baseName>:<count> */
    size_t nameLen = strlen(node->name);
    if (nameLen + 2 > IFNAMSIZ - 2) {
      /* Appending the ":x" will exceed the size, need to chop the end */
      nameLen -= 2;
    }
    node->name[nameLen - 2] = ':';
    node->name[nameLen - 1] = '0' + count;
    node->name[nameLen] = '\0';
  }

  /* Is there a name clash with other interfaces? */
  for (attemptNum = 0; attemptNum < MAX_NAME_CLASH; ++attemptNum) {
    temp = findAdapterByName(node->name);
    if (!temp) {
      break;
    } else {
      /* Yes, this name has been already used, append an extra
       * character to resolve conflict. Note since the max length
       * of the string now is IFNAMSIZ-2, we have just enough space for this.
       * E.g. 'Ethernet_1' -> 'Ethernet_1a'
       */
      size_t pos = strlen(node->name);
      node->name[pos] = 'a' + attemptNum;
      node->name[pos + 1] = '\0';
      /* Try again */
    }
  }

  if (attemptNum == MAX_NAME_CLASH) {
    /* Cannot resolve the conflict */
    if (_weaken(free)) {
      _weaken(free)(node);
    }
    errno = EEXIST;
    return NULL;
  }

  /* Finally we got a unique short and friendly name */
  node->unicast = *((*ptrUA)->Address.lpSockaddr);
  if (*ptrUA == aa->FirstUnicastAddress) {
    node->flags = __nt_adapter_flags(aa);
  } else {
    /* Copy from previous node */
    if (parentInfoNode)
      node->flags = parentInfoNode->flags;
    else
      node->flags = 0;
  }

  ip = ntohl(
      ((struct sockaddr_in *)(*ptrUA)->Address.lpSockaddr)->sin_addr.s_addr);
  netmask = (uint32_t)-1 << (32 - (*ptrUA)->OnLinkPrefixLength);
  broadcast = (ip & netmask) | (~netmask & -1);

  a = (struct sockaddr_in *)&node->netmask;
  a->sin_family = AF_INET;
  a->sin_addr.s_addr = htonl(netmask);

  a = (struct sockaddr_in *)&node->broadcast;
  a->sin_family = AF_INET;
  a->sin_addr.s_addr = htonl(broadcast);

  /* Process the prefix and extract the netmask and broadcast */
  /* According to the doc:
   *
   *     On Windows Vista and later, the linked IP_ADAPTER_PREFIX
   *     structures pointed to by the FirstPrefix member include three
   *     IP adapter prefixes for each IP address assigned to the
   *     adapter. These include the host IP address prefix, the subnet
   *     IP address prefix, and the subnet broadcast IP address prefix.
   *     In addition, for each adapter there is a multicast address
   *     prefix and a broadcast address prefix.
   *                   -Source: MSDN on IP_ADAPTER_ADDRESSES_LH
   *
   * For example, interface "Ethernet", with 2 unicast addresses:
   *
   *  - 192.168.1.84
   *  - 192.168.5.99
   *
   * The Prefix list has 8 elements:
   *
   *  #1: 192.168.1.0/24      <- Network, use the PrefixLength for netmask
   *  #2: 192.168.1.84/32     <- Host IP
   *  #3: 192.168.1.255/32    <- Subnet broadcast
   *
   *  #4: 192.168.5.0/24      <- Network
   *  #5: 192.168.5.99/32     <- Host IP
   *  #6: 192.168.5.255/32    <- Subnet broadcast
   *
   *  #7: 224.0.0.0/4         <- Multicast
   *  #8: 255.255.255.255/32  <- Broadcast
   */

  if (ptrAP && *ptrAP) {
    *ptrAP = (*ptrAP)->Next; /* skip net ip */
    if (*ptrAP) {
      *ptrAP = (*ptrAP)->Next; /* skip host ip */
      if (*ptrAP) {
        node->broadcast = *((*ptrAP)->Address.lpSockaddr);
      }
    }
  }

  *ptrUA = (*ptrUA)->Next;

  /* Append this node to the last node (if any) */
  if (parentInfoNode) {
    parentInfoNode->next = node;
  }

  /* Success */
  return node;
}

/* Returns -1 in case of failure */
static textwindows int createHostInfo(
    struct NtIpAdapterAddresses *firstAdapter) {
  static bool once;
  struct NtIpAdapterAddresses *aa;
  struct NtIpAdapterUnicastAddress *ua;
  struct NtIpAdapterPrefix *ap;
  struct HostAdapterInfoNode *node = NULL;
  char baseName[IFNAMSIZ];
  int count;
  /* __hostInfo must be empty */
  unassert(__hostInfo == NULL);
  for (aa = firstAdapter; aa; aa = aa->Next) {
    /* Skip all the interfaces with no address and the ones that are not AF_INET
     */
    if (!aa->FirstUnicastAddress ||
        aa->FirstUnicastAddress->Address.lpSockaddr->sa_family != AF_INET) {
      continue;
    }
    __nt_adapter_name(aa, baseName);
    for (count = 0, ua = aa->FirstUnicastAddress, ap = aa->FirstPrefix;
         (ua != NULL) && (count < MAX_UNICAST_ADDR); ++count) {
      node = appendHostInfo(node, baseName, aa, &ua, &ap, count);
      if (!node)
        goto err;
      if (!__hostInfo) {
        __hostInfo = node;
        if (_cmpxchg(&once, false, true)) {
          atexit(freeHostInfo);
        }
      }
    }
    /* Note: do we need to process the remaining adapter prefix?
     *      ap       - points to broadcast addr
     *      ap->Next - points to interface multicast addr
     * Ignoring them for now
     */
  }
  return 0;
err:
  freeHostInfo();
  return -1;
}

static textwindows int readAdapterAddresses(void) {
  uint32_t size, rc;
  struct NtIpAdapterAddresses *aa = NULL;
  /*
   * Calculate the required data size
   * Note: alternatively you can use AF_UNSPEC to also return IPv6 interfaces
   */
  rc = GetAdaptersAddresses(AF_INET,
                            kNtGaaFlagSkipAnycast | kNtGaaFlagSkipMulticast |
                                kNtGaaFlagSkipDnsServer |
                                kNtGaaFlagIncludePrefix,
                            NULL, /* Reserved */
                            NULL, /* Ptr */
                            &size);
  if (rc != kNtErrorBufferOverflow) {
    ebadf();
    goto err;
  }
  if (!_weaken(malloc) ||
      !(aa = (struct NtIpAdapterAddresses *)_weaken(malloc)(size))) {
    enomem();
    goto err;
  }
  /* Re-run GetAdaptersAddresses this time with a valid buffer */
  rc = GetAdaptersAddresses(AF_INET,
                            kNtGaaFlagSkipAnycast | kNtGaaFlagSkipMulticast |
                                kNtGaaFlagSkipDnsServer |
                                kNtGaaFlagIncludePrefix,
                            // kNtGaaFlagIncludePrefix,
                            NULL, aa, &size);
  if (rc != kNtErrorSuccess) {
    errno = __winerrno(GetLastError());
    goto err;
  }
  if (createHostInfo(aa) == -1)
    goto err;
  if (_weaken(free))
    _weaken(free)(aa);
  return 0;
err:
  if (_weaken(free))
    _weaken(free)(aa);
  freeHostInfo();
  return -1;
}

static textwindows int ioctl_siocgifconf_nt(int fd, struct ifconf *ifc) {
  struct ifreq *ptr;
  struct HostAdapterInfoNode *node;
  if (__hostInfo) {
    freeHostInfo();
  }
  if (readAdapterAddresses() == -1) {
    return -1;
  }
  if (!ifc->ifc_buf) {
    // a null buffer asks how long the list is
    int n = 0;
    for (node = __hostInfo; node; node = node->next)
      ++n;
    ifc->ifc_len = n * sizeof(struct ifreq);
    return 0;
  }
  if (ifc->ifc_len < 0 || (ifc->ifc_len && kisdangerous(ifc->ifc_buf)))
    return efault();
  for (ptr = ifc->ifc_req, node = __hostInfo;
       (((char *)(ptr + 1) - ifc->ifc_buf) <= ifc->ifc_len) && node;
       ptr++, node = node->next) {
    memcpy(ptr->ifr_name, node->name, IFNAMSIZ);
    memcpy(&ptr->ifr_addr, &node->unicast, sizeof(struct sockaddr));
  }
  ifc->ifc_len = (char *)ptr - ifc->ifc_buf;
  return 0;
}

static textwindows int ioctl_siocgifindex_nt(int fd, struct ifreq *ifr) {
  struct HostAdapterInfoNode *node;
  if (!__hostInfo && readAdapterAddresses() == -1)
    return -1;
  if (!(node = findAdapterByName(ifr->ifr_name)))
    return enodev();
  ifr->ifr_ifindex = node->ifindex;
  return 0;
}

static textwindows int ioctl_siocgifname_nt(int fd, struct ifreq *ifr) {
  struct HostAdapterInfoNode *node;
  if (!__hostInfo && readAdapterAddresses() == -1)
    return -1;
  for (node = __hostInfo; node; node = node->next) {
    if (node->ifindex == ifr->ifr_ifindex) {
      memcpy(ifr->ifr_name, node->name, IFNAMSIZ);
      return 0;
    }
  }
  return enodev();
}

/**
 * Returns unicast addresses.
 */
static textwindows int ioctl_siocgifaddr_nt(int fd, struct ifreq *ifr) {
  struct HostAdapterInfoNode *node;
  node = findAdapterByName(ifr->ifr_name);
  if (!node)
    return ebadf();
  memcpy(&ifr->ifr_addr, &node->unicast, sizeof(struct sockaddr));
  return 0;
}

// the adapter's physical address, in the ARPHRD_* numbering linux
// uses for it; a loopback adapter has none, like linux's lo
static textwindows int ioctl_siocgifhwaddr_nt(int fd, struct ifreq *ifr) {
  struct HostAdapterInfoNode *node;
  if (!__hostInfo && readAdapterAddresses() == -1)
    return -1;
  if (!(node = findAdapterByName(ifr->ifr_name)))
    return enodev();
  bzero(&ifr->ifr_hwaddr, sizeof(ifr->ifr_hwaddr));
  ifr->ifr_hwaddr.sa_family = node->hwtype;
  memcpy(ifr->ifr_hwaddr.sa_data, node->hwaddr, sizeof(node->hwaddr));
  return 0;
}

// xnu lists every interface's link layer address in the NET_RT_IFLIST
// sysctl, see ifname.c
static int ioctl_siocgifhwaddr_xnu(int fd, struct ifreq *ifr) {
  unsigned short type;
  unsigned char addr[14];
  int alen;
  if (__xnu_ifhwaddr(ifr->ifr_name, &type, addr, &alen) == -1)
    return -1;
  bzero(&ifr->ifr_hwaddr, sizeof(ifr->ifr_hwaddr));
  ifr->ifr_hwaddr.sa_family = type;
  memcpy(ifr->ifr_hwaddr.sa_data, addr, MIN(alen, sizeof(ifr->ifr_hwaddr.sa_data)));
  return 0;
}

/* Performs the SIOCGIFFLAGS operation */
static textwindows int ioctl_siocgifflags_nt(int fd, struct ifreq *ifr) {
  struct HostAdapterInfoNode *node;
  node = findAdapterByName(ifr->ifr_name);
  if (!node)
    return ebadf();
  ifr->ifr_flags = node->flags;
  return 0;
}

/* Performs the SIOCGIFNETMASK operation */
static textwindows int ioctl_siocgifnetmask_nt(int fd, struct ifreq *ifr) {
  struct HostAdapterInfoNode *node;
  node = findAdapterByName(ifr->ifr_name);
  if (!node)
    return ebadf();
  memcpy(&ifr->ifr_netmask, &node->netmask, sizeof(struct sockaddr));
  return 0;
}

/**
 * Returns broadcast address.
 */
static textwindows int ioctl_siocgifbrdaddr_nt(int fd, struct ifreq *ifr) {
  struct HostAdapterInfoNode *node;
  node = findAdapterByName(ifr->ifr_name);
  if (!node)
    return ebadf();
  memcpy(&ifr->ifr_broadaddr, &node->broadcast, sizeof(struct sockaddr));
  return 0;
}

static int ioctl_siocgifconf_sysv(int fd, struct ifconf *ifc) {
  /*
   * We're 100% compatible with Linux.
   * BSD ABIs mainly differ by having sockaddr::sa_len
   * XNU uses a 32-bit length in a struct that's packed!
   */
  int rc, fam;
  size_t bufMax;
  char *b, *p, *e;
  char ifcBsd[16];
  struct ifreq *req;
  uint32_t bufLen, ip;
  if (IsLinux()) {
    return sys_ioctl(fd, __ioctl2host(SIOCGIFCONF), ifc);
  }
  if (ifc->ifc_len < 0 ||
      (ifc->ifc_buf && ifc->ifc_len && kisdangerous(ifc->ifc_buf)))
    return efault();
#pragma GCC push_options
#pragma GCC diagnostic ignored "-Walloca-larger-than="
#pragma GCC diagnostic ignored "-Wanalyzer-out-of-bounds"
  bufMax = 15000; /* conservative guesstimate */
  b = alloca(bufMax);
  CheckLargeStackAllocation(b, bufMax);
#pragma GCC pop_options
  memcpy(ifcBsd, &bufMax, 8);                /* ifc_len */
  memcpy(ifcBsd + (IsXnu() ? 4 : 8), &b, 8); /* ifc_buf */
  if ((rc = sys_ioctl(fd, __ioctl2host(SIOCGIFCONF), &ifcBsd)) != -1) {
    /*
     * On XNU the size of the struct ifreq is different than Linux.
     * On Linux is fixed (40 bytes), but on XNU the struct sockaddr
     * has variable length, making the whole struct ifreq a variable
     * sized record.
     */
    memcpy(&bufLen, b, 4);
    // as on linux: no buffer asks how long one has to be, and a buffer
    // takes as many whole records as fit
    size_t room = ifc->ifc_buf ? ifc->ifc_len / sizeof(*req) : 0;
    size_t want = 0;
    req = ifc->ifc_req;
    for (p = b, e = p + MIN(bufMax, READ32LE(ifcBsd)); p + 16 + 16 <= e;
         p += IsBsd() ? 16 + MAX(16, p[16] & 255) : 40) {
      fam = p[IsBsd() ? 17 : 16] & 255;
      if (fam == AF_INET) {
        ++want;
        if (!ifc->ifc_buf || want > room)
          continue;
        ip = READ32BE(p + 20);
        bzero(req, sizeof(*req));
        memcpy(req->ifr_name, p, 16);
        // xnu's loopback is lo0; it's listed as lo, the name programs
        // look for, and a request naming lo is sent to lo0 again
        if (IsXnu() && !strcmp(req->ifr_name, "lo0"))
          strcpy(req->ifr_name, "lo");
        memcpy(&req->ifr_addr, p + 16, 16);
        req->ifr_addr.sa_family = AF_INET;
        ((struct sockaddr_in *)&req->ifr_addr)->sin_addr.s_addr = htonl(ip);
        ++req;
      } else if (IsBsd() && fam == __af2host(AF_INET6) && p + 40 <= e) {
        // Only BSD systems returns AF_INET6 addresses with SIOCGIFCONF
        // BSD don't return flags or prefix length, need to get them later
        ++want;
        if (!ifc->ifc_buf || want > room)
          continue;
        bzero(req, sizeof(*req));
        memcpy(req->ifr_name, p, 16);
        if (IsXnu() && !strcmp(req->ifr_name, "lo0"))
          strcpy(req->ifr_name, "lo");
        void *addr6 = p + 24;
        if (IN6_IS_ADDR_LINKLOCAL(addr6)) {
          // link-local bsd special https://stackoverflow.com/q/5888359/2838914
          req->ifr6_ifindex = ntohs(*((uint16_t *)(p + 26)));
          *((uint16_t *)(p + 26)) = 0x0;
          req->ifr6_scope = 0x20;  // link
        } else if (IN6_IS_ADDR_SITELOCAL(addr6)) {
          req->ifr6_scope = 0x40;  // site
        } else if (IN6_IS_ADDR_LOOPBACK(addr6)) {
          req->ifr6_scope = 0x10;  // host
        }
        memcpy(&req->ifr6_addr, addr6, 16);
        req->ifr_addr.sa_family = AF_INET6;
        ++req;
      }
    }
    if (ifc->ifc_buf)
      ifc->ifc_len = (char *)req - ifc->ifc_buf; /* Adjust len */
    else
      ifc->ifc_len = want * sizeof(*req);
  }
  return rc;
}

static inline void ioctl_sockaddr2linux(void *saddr) {
  char *p;
  if (saddr) {
    p = saddr;
    p[0] = p[1];
    p[1] = 0;
  }
}

/*
 * Used for all the ioctl that returns sockaddr structure that
 * requires adjustment between Linux and XNU
 */
// an ifreq request to the kernel, with linux's lo spelled lo0 for xnu
static int ioctl_ifreq_sysv(int fd, uint64_t op, struct ifreq *ifr) {
  bool lo = IsXnu() && !strcmp(ifr->ifr_name, "lo");
  if (lo)
    strcpy(ifr->ifr_name, "lo0");
  int rc = sys_ioctl(fd, __ioctl2host(op), ifr);
  if (lo) {
    int e = errno;
    strcpy(ifr->ifr_name, "lo");
    errno = e;
  }
  return rc;
}

static int ioctl_siocgifaddr_sysv(int fd, uint64_t op, struct ifreq *ifr) {
  if (ioctl_ifreq_sysv(fd, op, ifr) == -1)
    return -1;
  if (IsBsd())
    ioctl_sockaddr2linux(&ifr->ifr_addr);
  return 0;
}

static int ioctl_siocgifconf(int fd, void *arg) {
  if (!IsWindows()) {
    return ioctl_siocgifconf_sysv(fd, arg);
  } else {
    return ioctl_siocgifconf_nt(fd, arg);
  }
}

static int ioctl_siocgifaddr(int fd, void *arg) {
  if (!IsWindows()) {
    return ioctl_siocgifaddr_sysv(fd, SIOCGIFADDR, arg);
  } else {
    return ioctl_siocgifaddr_nt(fd, arg);
  }
}

static int ioctl_siocgifnetmask(int fd, void *arg) {
  if (!IsWindows()) {
    return ioctl_siocgifaddr_sysv(fd, SIOCGIFNETMASK, arg);
  } else {
    return ioctl_siocgifnetmask_nt(fd, arg);
  }
}

static int ioctl_siocgifbrdaddr(int fd, void *arg) {
  if (!IsWindows()) {
    return ioctl_siocgifaddr_sysv(fd, SIOCGIFBRDADDR, arg);
  } else {
    return ioctl_siocgifbrdaddr_nt(fd, arg);
  }
}

static int ioctl_siocgifdstaddr(int fd, void *arg) {
  if (!IsWindows()) {
    return ioctl_siocgifaddr_sysv(fd, SIOCGIFDSTADDR, arg);
  } else {
    return enotsup();
    /* Not supported - Unknown how to find out how to retrieve the destination
     * address of a PPP from the interface list returned by the
     * GetAdaptersAddresses function
     *
     return ioctl_siocgifdstaddr_nt(fd, arg);
     */
  }
}

static int ioctl_siocgifflags(int fd, void *arg) {
  if (!IsWindows()) {
    /* Both XNU and Linux are for once compatible here... */
    int rc = IsXnu() ? ioctl_ifreq_sysv(fd, SIOCGIFFLAGS, arg)
                     : ioctl_default(fd, SIOCGIFFLAGS, arg);
    if (rc != -1)
      ((struct ifreq *)arg)->ifr_flags =
          __iff2linux(((struct ifreq *)arg)->ifr_flags);
    return rc;
  } else {
    return ioctl_siocgifflags_nt(fd, arg);
  }
}

// The kernel's TCGETS structs share termios' first 36 bytes: the four
// flag words, c_line and c_cc[19]. termios2 adds the two speeds.
#define KERNEL_TERMIOS_SIZE 36

static int ioctl_tcgets(int fd, void *arg, bool two) {
  struct termios t;
  if (kisdangerous(arg))
    return efault();
  if (tcgetattr(fd, &t) == -1)
    return -1;
  memcpy(arg, &t, KERNEL_TERMIOS_SIZE);
  if (two) {
    // c_ispeed and c_ospeed of termios2: the output speed from CBAUD,
    // the input one from CIBAUD when set, BOTHER meaning the fields
    uint32_t ocode = t.c_cflag & CBAUD;
    uint32_t icode = (t.c_cflag >> 16) & CBAUD;
    uint32_t speeds[2];
    speeds[1] = ocode == BOTHER ? t._c_ospeed : __baud2rate(ocode);
    speeds[0] = !icode             ? speeds[1]
                : icode == BOTHER ? t._c_ispeed
                                  : __baud2rate(icode);
    memcpy((char *)arg + KERNEL_TERMIOS_SIZE, speeds, sizeof(speeds));
  }
  return 0;
}

static int ioctl_tcsets(int fd, const void *arg, bool two, int opt) {
  if (kisdangerous(arg))
    return efault();
  struct termios t;
  bzero(&t, sizeof(t));
  memcpy(&t, arg, KERNEL_TERMIOS_SIZE);
  if (two)
    memcpy(&t._c_ispeed, (const char *)arg + KERNEL_TERMIOS_SIZE, 8);
  return tcsetattr(fd, opt, &t);
}

static int ioctl_tiocgpgrp(int fd, void *arg) {
  int pgrp;
  if ((pgrp = tcgetpgrp(fd)) == -1)
    return -1;
  *(int32_t *)arg = pgrp;
  return 0;
}

static int ioctl_tiocgsid(int fd, void *arg) {
  int sid;
  if ((sid = tcgetsid(fd)) == -1)
    return -1;
  *(int32_t *)arg = sid;
  return 0;
}

static int ioctl_fionbio_nt(int fd, const void *arg) {
  int flags;
  if (kisdangerous(arg))
    return efault();
  if ((flags = fcntl(fd, F_GETFL)) == -1)
    return -1;
  int want = *(const int *)arg ? flags | O_NONBLOCK : flags & ~O_NONBLOCK;
  return want == flags ? 0 : fcntl(fd, F_SETFL, want);
}

static int ioctl_fioclex_nt(int fd, bool set) {
  int flags;
  if ((flags = fcntl(fd, F_GETFD)) == -1)
    return -1;
  int want = set ? flags | FD_CLOEXEC : flags & ~FD_CLOEXEC;
  return want == flags ? 0 : fcntl(fd, F_SETFD, want);
}

// the terminal is ours no more. a session leader letting go of it hangs
// up the foreground process group, which then gets a SIGCONT too
static int ioctl_tiocnotty_nt(int fd) {
  if (!__isfdkind(fd, kFdConsole))
    return enotty();
  int ctty = _weaken(__ctty_get) ? _weaken(__ctty_get)() : 0;
  if (ctty != 0)
    return enotty();
  struct CosmoPib *pib = __get_pib();
  bool leader = !pib->sid || pib->sid == pib->pid;
  if (_weaken(__ctty_set))
    _weaken(__ctty_set)(-1);
  if (leader && _weaken(kill)) {
    int pgrp = __fgpgrp ? __fgpgrp : getpgrp();
    _weaken(kill)(-pgrp, SIGHUP);
    _weaken(kill)(-pgrp, SIGCONT);
  }
  return 0;
}

/**
 * Performs special i/o operation on file descriptor.
 *
 * The following i/o requests are available.
 *
 * - `FIONREAD` takes an `int *` and returns how many bytes of input are
 *   available on a terminal/socket/pipe, waiting to be read. Be sure to
 *   only use it on the reading end of a pipe.
 *
 * - `TIOCGWINSZ` populates `struct winsize *` with the dimensions of
 *   your teletypewriter. It's an alias for tcgetwinsize().
 *
 * - `TIOCSWINSZ` with the dimensions of your teletypewriter to `struct
 *   winsize *`. It's an alias for tcsetwinsize().
 *
 * - `TIOCOUTQ` takes an `int *` and returns the number of bytes in the
 *   terminal's output buffer. Only available on UNIX.
 *
 * - `TIOCSTI` takes a `const char *` and may be used to fake input to a
 *   tty. This API isn't available on OpenBSD. Only available on UNIX.
 *
 * - `TIOCSCTTY` makes the terminal behind `fd` the controlling terminal
 *   of the calling process, which should have called setsid()
 *   beforehand.
 *
 * - `TIOCNOTTY` to give up the controlling terminal. A session leader
 *   doing so sends SIGHUP and SIGCONT to the foreground process group.
 *
 * - `TIOCNXCL` to give up exclusive mode on terminal. Only available on
 *   UNIX.
 *
 * - `SIOCGIFCONF` takes an struct ifconf object of a given size,
 *   whose arg is `struct ifconf *`. It implements the Linux style
 *   and modifies the following:
 *   - ifc_len: set it to the number of valid ifreq structures
 *     representingthe interfaces
 *   - ifc_ifcu.ifcu_req: sets the name of the interface for each
 *     interface
 *   The ifc_len is an input/output parameter: set it to the total
 *   size of the ifcu_buf (ifcu_req) buffer on input.
 *
 * - `SIOCGIFNETMASK` populates a `struct ifconf *` record with the
 *   network interface mask. This data structure should be obtained by
 *   calling `SIOCGIFCONF`.
 *
 * - `SIOCGIFBRDADDR` populates a `struct ifconf *` record with the
 *   network broadcast addr. This data structure should be obtained by
 *   calling `SIOCGIFCONF`.
 *
 * - `FIONBIO` isn't polyfilled; use `fcntl(F_SETFL, O_NONBLOCK)`
 * - `FIOCLEX` isn't polyfilled; use `fcntl(F_SETFD, FD_CLOEXEC)`
 * - `FIONCLEX` isn't polyfilled; use `fcntl(F_SETFD, 0)`
 * - `TIOCSCTTY` isn't polyfilled; use `login_tty()`
 * - `TCGETS` isn't polyfilled; use tcgetattr()
 * - `TCSETS` isn't polyfilled; use tcsetattr()
 * - `TCSETSW` isn't polyfilled; use tcsetattr()
 * - `TCSETSF` isn't polyfilled; use tcsetattr()
 * - `TCXONC` isn't polyfilled; use tcflow()
 * - `TCSBRK` isn't polyfilled; use tcdrain()
 * - `TCFLSH` isn't polyfilled; use tcflush()
 * - `TIOCGPTN` isn't polyfilled; use ptsname()
 * - `TIOCGSID` isn't polyfilled; use tcgetsid()
 * - `TCSBRK` isn't polyfilled; use tcsendbreak()
 * - `TCSBRK` isn't polyfilled; use tcsendbreak()
 * - `TIOCSPGRP` isn't polyfilled; use tcsetpgrp()
 * - `TIOCSPTLCK` isn't polyfilled; use unlockpt()
 *
 * @restartable
 * @vforksafe
 */
bool __proc_reaped(int);

// linux's PIDFD_GET_INFO, _IOWR(0xff, 11, struct pidfd_info) of any
// size the caller's header has: the pid, which a pidfd here keeps
static int ioctl_pidfd_info(int fd, unsigned long request, void *arg) {
  size_t size = (request >> 16) & 0x3fff;
  if (size < 64)
    return einval();
  if (kisdangerous(arg))
    return efault();
  uint32_t pid = __get_pib()->fds.p[fd].xnupidfd;
  // a process already reaped is ESRCH, as before linux 6.15 kept exit
  // codes for PIDFD_INFO_EXIT. on windows a reaped child is known as one
  // until the worker thread lets go of its handles, and gone after that
  int e = errno;
  if ((IsWindows() && _weaken(__proc_reaped) && _weaken(__proc_reaped)(pid)) ||
      (kill(pid, 0) == -1 && errno == ESRCH))
    return esrch();
  errno = e;
  unsigned char *p = arg;
  uint64_t mask = 1;  // PIDFD_INFO_PID
  bzero(p + 8, size - 8);
  memcpy(p, &mask, 8);
  memcpy(p + 16, &pid, 4);  // pid
  memcpy(p + 20, &pid, 4);  // tgid
  return 0;
}

int ioctl(int fd, unsigned long request, ...) {
  // codes are 32 bits on every host, and a caller declaring the
  // parameter as int (musl does) hands the upper half over sign extended
  request &= 0xffffffff;
  int rc;
  void *arg;
  va_list va;
  va_start(va, request);
  arg = va_arg(va, void *);
  va_end(va);
  if ((IsWindows() && __isfdopen(fd) &&
       (__get_pib()->fds.p[fd].flags & _O_PATH)) ||
      (__opath_xnu(fd) & 1)) {
    rc = ebadf();
  } else if (IsWindows() && __isfdopen(fd) && __get_pib()->fds.p[fd].pty &&
             (rc = __pty_ioctl_nt(fd, __get_pib()->fds.p + fd, request,
                                  arg)) != -2) {
    // the pty answered
  } else if ((IsWindows() || IsXnu()) && (request & 0xc000ffff) == 0xc000ff0b &&
             fd >= 0 && fd < __get_pib()->fds.n &&
             __get_pib()->fds.p[fd].xnupidfd) {
    rc = ioctl_pidfd_info(fd, request, arg);
  } else if (request == FIONREAD) {
    rc = ioctl_fionread(fd, arg);
  } else if (!IsLinux() && request == 0x80045200 /* RNDGETENTCNT */) {
    // the other hosts' random devices never run short, so the pool reads
    // as full, which is what linux says once it's seeded
    if (kisdangerous(arg)) {
      rc = efault();
    } else {
      *(int *)arg = 256;
      rc = 0;
    }
  } else if (IsLinux() && (request == TCGETS2 || request == TCSETS2 ||
                           request == TCSETSW2 || request == TCSETSF2)) {
    // the kernel's own termios2, which carries BOTHER speeds
    rc = sys_ioctl(fd, request, arg);
  } else if (!IsLinux() && request == TCFLSH) {
    rc = tcflush(fd, (int)(intptr_t)arg);
  } else if (!IsLinux() && request == 0x5409 /* TCSBRK */) {
    // a break means nothing on a pty master; a 0 sends one on a real
    // line and anything else drains the output
    if (IsXnu() && __pty_ismaster(fd))
      rc = 0;
    else
      rc = arg ? tcdrain(fd) : tcsendbreak(fd, 0);
  } else if (request == TCGETS || request == TCGETS2) {
    rc = ioctl_tcgets(fd, arg, request == TCGETS2);
  } else if (request == TCSETS || request == TCSETSW || request == TCSETSF) {
    rc = ioctl_tcsets(fd, arg, false, request - TCSETS);
  } else if (request == TCSETS2 || request == TCSETSW2 ||
             request == TCSETSF2) {
    rc = ioctl_tcsets(fd, arg, true, request - TCSETS2);
  } else if (IsWindows() && (request == TIOCGPTN || request == TIOCSPTLCK ||
                             request == TIOCGPTPEER)) {
    rc = ioctl_pty_nt(fd, request, arg);
  } else if (IsXnu() && (request == TIOCGPTN || request == TIOCSPTLCK ||
                         request == TIOCGPTPEER)) {
    rc = ioctl_pty_xnu(fd, request, arg);
  } else if (IsWindows() && request == TIOCSCTTY) {
    // the terminal behind fd becomes ours, so /dev/tty finds it again
    if (__isfdkind(fd, kFdConsole)) {
      if (_weaken(__ctty_set))
        _weaken(__ctty_set)(0);
      rc = 0;
    } else {
      rc = enotty();
    }
  } else if (IsWindows() && request == TIOCNOTTY) {
    rc = ioctl_tiocnotty_nt(fd);
  } else if (request == TIOCGPGRP) {
    rc = ioctl_tiocgpgrp(fd, arg);
  } else if (request == TIOCSPGRP) {
    rc = tcsetpgrp(fd, *(const int32_t *)arg);
  } else if (request == TIOCGSID) {
    rc = ioctl_tiocgsid(fd, arg);
  } else if (IsWindows() && (request == FIOSETOWN || request == FIOGETOWN) &&
             __isfdkind(fd, kFdEvent) &&
             (__get_pib()->fds.p[fd].evflags & __EFD_PIDFD)) {
    // a pidfd has no owner to signal
    rc = enotty();
  } else if (IsWindows() && (request == FIOASYNC || request == FIOSETOWN ||
                             request == FIOGETOWN || request == SIOCSPGRP ||
                             request == SIOCGPGRP)) {
    rc = __fasync_ioctl(fd, request, arg);
  } else if (IsXnu() && request == FIOGETOWN) {
    int owner = fcntl(fd, F_GETOWN);
    if (owner == -1 && errno) {
      rc = -1;
    } else {
      *(int *)arg = owner;
      rc = 0;
    }
  } else if (IsXnu() && request == FIOSETOWN) {
    rc = fcntl(fd, F_SETOWN, *(int *)arg);
  } else if (IsXnu() && request == TIOCOUTQ && _weaken(__xnu_sock_outq) &&
             _weaken(__xnu_sock_outq)(fd, (int *)arg) != -1) {
    rc = 0;
  } else if (IsXnu() && request == SIOCGIFMTU) {
    rc = ioctl_ifreq_sysv(fd, SIOCGIFMTU, arg);
  } else if (IsXnu() && request == SIOCGIFNAME && _weaken(if_indextoname)) {
    // the name of an index, lo0 spelled lo like the rest of the list
    struct ifreq *req = arg;
    char name[16];
    if (_weaken(if_indextoname)(req->ifr_ifindex, name)) {
      if (!strcmp(name, "lo0"))
        strcpy(name, "lo");
      memcpy(req->ifr_name, name, 16);
      rc = 0;
    } else {
      rc = enodev();
    }
  } else if (IsXnu() && request == SIOCGIFINDEX && _weaken(if_nametoindex)) {
    struct ifreq *req = arg;
    unsigned idx = _weaken(if_nametoindex)(req->ifr_name);
    if (idx) {
      req->ifr_ifindex = idx;
      rc = 0;
    } else {
      rc = enodev();
    }
  } else if (IsWindows() && request == TIOCOUTQ) {
    // a socket's unsent bytes, which winsock can't count: none
    if (!__isfdopen(fd)) {
      rc = ebadf();
    } else if (__isfdkind(fd, kFdSocket) || __sockpair_nt(__get_pib()->fds.p + fd)) {
      *(int *)arg = 0;
      rc = 0;
    } else {
      rc = enotty();
    }
  } else if ((IsWindows() || IsXnu()) &&
             (request == SIOCGSTAMP || request == SIOCGSTAMPNS)) {
    // when the last datagram came, noted by the receive, see
    // inetsock-nt.c and dualstack-xnu.c; ENOENT before any came
    if (IsWindows() ? !__isfdopen(fd) : __xnu_sock_type(fd) == -1 && errno == EBADF) {
      rc = ebadf();
    } else if (IsWindows() ? !__isfdkind(fd, kFdSocket)
                           : __xnu_sock_type(fd) == -1) {
      rc = enotty();
    } else if (fd >= __get_pib()->fds.n || !__get_pib()->fds.p[fd].stamp) {
      // xnu stamps datagrams only when asked: from the first SIOCGSTAMP
      // on, so later datagrams have a time (the kernel's stamps cost
      // receive buffer room, so they're not on by default). the message
      // reaches a caller only if it set SO_TIMESTAMP, see dualstack-xnu.c
      if (IsXnu()) {
        int one = 1;
        sys_setsockopt(fd, 0xffff, 0x400 /* SO_TIMESTAMP */, &one, sizeof(one));
      }
      rc = enoent();
    } else {
      int64_t us = __get_pib()->fds.p[fd].stamp;
      // -1 is a datagram that came unstamped, see dualstack-xnu.c
      if (us == -1) {
        struct timeval now = timeval_real();
        us = __get_pib()->fds.p[fd].stamp = now.tv_sec * 1000000 + now.tv_usec;
      }
      if (request == SIOCGSTAMP) {
        *(struct timeval *)arg =
            (struct timeval){us / 1000000, us % 1000000};
      } else {
        *(struct timespec *)arg =
            (struct timespec){us / 1000000, us % 1000000 * 1000};
      }
      rc = 0;
    }
  } else if (IsWindows() && request == FIONBIO) {
    rc = ioctl_fionbio_nt(fd, arg);
  } else if (request == FIONBIO && __kqfd_xnu(fd)) {
    // a pidfd or signalfd on xnu keeps its flags in the table
    if (kisdangerous(arg)) {
      rc = efault();
    } else {
      struct Fd *kq = __kqfd_xnu(fd);
      if (*(int *)arg) {
        kq->flags |= O_NONBLOCK;
      } else {
        kq->flags &= ~O_NONBLOCK;
      }
      rc = 0;
    }
  } else if (IsWindows() && (request == FIOCLEX || request == FIONCLEX)) {
    rc = ioctl_fioclex_nt(fd, request == FIOCLEX);
  } else if (request == TIOCGWINSZ) {
    return tcgetwinsize(fd, arg);
  } else if (request == TIOCSWINSZ) {
    return tcsetwinsize(fd, arg);
  } else if (request == SIOCGIFCONF || request == SIOCGIFADDR ||
             request == SIOCGIFNETMASK || request == SIOCGIFBRDADDR ||
             request == SIOCGIFDSTADDR || request == SIOCGIFFLAGS ||
             (IsWindows() && (request == SIOCGIFINDEX ||
                              request == SIOCGIFNAME ||
                              request == SIOCGIFHWADDR))) {
    // the interface list on windows is one static for all threads
    if (IsWindows())
      pthread_mutex_lock(&g_ifmutex);
    if (request == SIOCGIFCONF) {
      rc = ioctl_siocgifconf(fd, arg);
    } else if (request == SIOCGIFADDR) {
      rc = ioctl_siocgifaddr(fd, arg);
    } else if (request == SIOCGIFNETMASK) {
      rc = ioctl_siocgifnetmask(fd, arg);
    } else if (request == SIOCGIFBRDADDR) {
      rc = ioctl_siocgifbrdaddr(fd, arg);
    } else if (request == SIOCGIFDSTADDR) {
      rc = ioctl_siocgifdstaddr(fd, arg);
    } else if (request == SIOCGIFFLAGS) {
      rc = ioctl_siocgifflags(fd, arg);
    } else if (request == SIOCGIFINDEX) {
      rc = ioctl_siocgifindex_nt(fd, arg);
    } else if (request == SIOCGIFHWADDR) {
      rc = ioctl_siocgifhwaddr_nt(fd, arg);
    } else {
      rc = ioctl_siocgifname_nt(fd, arg);
    }
    if (IsWindows())
      pthread_mutex_unlock(&g_ifmutex);
  } else if (IsXnu() && request == SIOCGIFHWADDR) {
    rc = ioctl_siocgifhwaddr_xnu(fd, arg);
  } else {
    rc = ioctl_default(fd, request, arg);
  }
  STRACE("ioctl(%d, %s, %p) → %d% m", fd, DescribeIoctlRequest(request), arg,
         rc);
  return rc;
}
