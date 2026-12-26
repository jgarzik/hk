//! Sockets

use crate::arch::*;
use crate::arg::{list_mut, list_ref};
use crate::buf::{Dst, IoIn, IoOut, Src};
use crate::types::*;
use core::marker::PhantomData;
use core::ptr;

/// What `*len` promises the kernel must be there
fn fits(len: &u32, room: usize) {
    assert!(*len as usize <= room, "length beyond the buffer");
}

#[inline(always)]
pub fn sys_socket(domain: i32, sock_type: i32, protocol: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_SOCKET, domain, sock_type, protocol) }
}

#[inline(always)]
pub fn sys_connect(fd: i32, addr: impl Src) -> i64 {
    let (addr, len) = addr.raw();
    // SAFETY: `Src`
    unsafe { syscall!(SYS_CONNECT, fd, addr, len) }
}

#[inline(always)]
pub fn sys_bind(fd: i32, addr: impl Src) -> i64 {
    let (addr, len) = addr.raw();
    // SAFETY: `Src`
    unsafe { syscall!(SYS_BIND, fd, addr, len) }
}

#[inline(always)]
pub fn sys_listen(fd: i32, backlog: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_LISTEN, fd, backlog) }
}

/// accept without asking for the peer's address
#[inline(always)]
pub fn sys_accept(fd: i32) -> i64 {
    // SAFETY: NULL for both pointers
    unsafe { syscall!(SYS_ACCEPT, fd) }
}

/// accept with the peer's address; `len` in and out
#[inline(always)]
pub fn sys_accept_from(fd: i32, addr: impl Dst, len: &mut u32) -> i64 {
    let (addr, room) = addr.raw();
    fits(len, room);
    // SAFETY: `Dst`, and `len` is within it
    unsafe { syscall!(SYS_ACCEPT, fd, addr, len) }
}

/// accept4 without asking for the peer's address
#[inline(always)]
pub fn sys_accept4(fd: i32, flags: i32) -> i64 {
    // SAFETY: NULL for both pointers
    unsafe { syscall!(SYS_ACCEPT4, fd, 0u64, 0u64, flags) }
}

#[inline(always)]
pub fn sys_shutdown(fd: i32, how: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_SHUTDOWN, fd, how) }
}

/// `len` in and out: out, the address's own length, which may be more
#[inline(always)]
pub fn sys_getsockname(fd: i32, addr: impl Dst, len: &mut u32) -> i64 {
    let (addr, room) = addr.raw();
    fits(len, room);
    // SAFETY: `Dst`, and `len` is within it
    unsafe { syscall!(SYS_GETSOCKNAME, fd, addr, len) }
}

/// `len` as in [`sys_getsockname`]
#[inline(always)]
pub fn sys_getpeername(fd: i32, addr: impl Dst, len: &mut u32) -> i64 {
    let (addr, room) = addr.raw();
    fits(len, room);
    // SAFETY: `Dst`, and `len` is within it
    unsafe { syscall!(SYS_GETPEERNAME, fd, addr, len) }
}

/// sendto without an address, as `send`
#[inline(always)]
pub fn sys_send(fd: i32, buf: impl Src, flags: i32) -> i64 {
    sys_sendto(fd, buf, flags, None::<&[u8]>)
}

#[inline(always)]
pub fn sys_sendto(fd: i32, buf: impl Src, flags: i32, to: impl Src) -> i64 {
    let ((buf, len), (to, to_len)) = (buf.raw(), to.raw());
    // SAFETY: `Src`, both
    unsafe { syscall!(SYS_SENDTO, fd, buf, len, flags, to, to_len) }
}

/// recvfrom without an address, as `recv`
#[inline(always)]
pub fn sys_recv(fd: i32, buf: impl Dst, flags: i32) -> i64 {
    let (buf, len) = buf.raw();
    // SAFETY: `Dst`, and NULL for the address and its length
    unsafe { syscall!(SYS_RECVFROM, fd, buf, len, flags) }
}

/// recvfrom with the sender's address; `from_len` as in [`sys_getsockname`]
#[inline(always)]
pub fn sys_recvfrom(fd: i32, buf: impl Dst, flags: i32, from: impl Dst, from_len: &mut u32) -> i64 {
    let ((buf, len), (from, room)) = (buf.raw(), from.raw());
    fits(from_len, room);
    // SAFETY: `Dst`, both, and `from_len` is within the second
    unsafe { syscall!(SYS_RECVFROM, fd, buf, len, flags, from, from_len) }
}

#[inline(always)]
pub fn sys_socketpair(domain: i32, sock_type: i32, protocol: i32, sv: &mut [i32; 2]) -> i64 {
    // SAFETY: writes `sv`
    unsafe { syscall!(SYS_SOCKETPAIR, domain, sock_type, protocol, sv) }
}

/// A socket option: its level and its number there
#[derive(Clone, Copy)]
pub struct Opt {
    level: i32,
    name: i32,
}

impl Opt {
    /// # Safety
    /// The option's value is its bytes: neither call follows an address in
    /// it, and both take its length in bytes. An option the kernel does not
    /// have is fine.
    pub const unsafe fn new(level: i32, name: i32) -> Self {
        Self { level, name }
    }

    pub const fn level(self) -> i32 {
        self.level
    }

    /// Its number, which for some options is also a control message's type
    pub const fn name(self) -> i32 {
        self.name
    }
}

#[inline(always)]
pub fn sys_setsockopt(fd: i32, opt: Opt, val: impl Src) -> i64 {
    let (val, len) = val.raw();
    // SAFETY: `Src`, and nothing else is read (`Opt::new`)
    unsafe { syscall!(SYS_SETSOCKOPT, fd, opt.level, opt.name, val, len) }
}

/// `len` in and out
#[inline(always)]
pub fn sys_getsockopt(fd: i32, opt: Opt, val: impl Dst, len: &mut u32) -> i64 {
    let (val, room) = val.raw();
    fits(len, room);
    // SAFETY: `Dst`, `len` is within it, and nothing else is written
    // (`Opt::new`)
    unsafe { syscall!(SYS_GETSOCKOPT, fd, opt.level, opt.name, val, len) }
}

/// SO_ATTACH_FILTER, whose value tells where the filter is
#[inline(always)]
pub fn sys_attach_filter(fd: i32, filter: &[SockFilter]) -> i64 {
    sys_attach_prog(fd, SOL_SOCKET, SO_ATTACH_FILTER, filter)
}

/// PACKET_FANOUT_DATA of a classic BPF fanout group
#[inline(always)]
pub fn sys_fanout_filter(fd: i32, filter: &[SockFilter]) -> i64 {
    sys_attach_prog(fd, SOL_PACKET, PACKET_FANOUT_DATA, filter)
}

/// PACKET_FANOUT_DATA of an eBPF fanout group: the program's descriptor
#[inline(always)]
pub fn sys_fanout_prog(fd: i32, prog: i32) -> i64 {
    let (nr, len) = (PACKET_FANOUT_DATA, size_of_val(&prog));
    // SAFETY: reads `prog`; too short for a classic program's description
    unsafe { syscall!(SYS_SETSOCKOPT, fd, SOL_PACKET, nr, &prog, len) }
}

fn sys_attach_prog(fd: i32, level: i32, name: i32, filter: &[SockFilter]) -> i64 {
    let prog = SockFprog::new(filter);
    let len = size_of::<SockFprog>();
    // SAFETY: reads `prog` and the filter it describes, both borrowed
    unsafe { syscall!(SYS_SETSOCKOPT, fd, level, name, &prog, len) }
}

/// SO_GET_FILTER: `len` in and out counts instructions; an empty `filter`
/// is NULL
#[inline(always)]
pub fn sys_get_filter(fd: i32, filter: &mut [SockFilter], len: &mut u32) -> i64 {
    if !filter.is_empty() {
        fits(len, filter.len());
    }
    let at = list_mut(filter);
    // SAFETY: writes at most `len` instructions into `filter`, or to NULL,
    // which it refuses
    unsafe { syscall!(SYS_GETSOCKOPT, fd, SOL_SOCKET, SO_ATTACH_FILTER, at, len) }
}

/// `struct msghdr`
#[repr(C)]
struct MsgHdr {
    name: *mut u8,
    namelen: u32,
    /// Padding to the kernel; here, what `name` has room for, since the
    /// kernel may leave a greater length in `namelen`
    room: u32,
    iov: *const (),
    iovlen: usize,
    control: *mut u8,
    controllen: usize,
    flags: i32,
    pad: i32,
}

impl MsgHdr {
    fn new(iov: *const (), iovlen: usize) -> Self {
        Self {
            name: ptr::null_mut(),
            namelen: 0,
            room: 0,
            iov,
            iovlen,
            control: ptr::null_mut(),
            controllen: 0,
            flags: 0,
            pad: 0,
        }
    }
}

/// `struct msghdr` of a message to send
#[repr(transparent)]
pub struct MsgOut<'a> {
    hdr: MsgHdr,
    mem: PhantomData<&'a [u8]>,
}

impl<'a> MsgOut<'a> {
    pub fn new(iov: &'a [IoIn<'a>]) -> Self {
        Self {
            hdr: MsgHdr::new(list_ref(iov).cast(), iov.len()),
            mem: PhantomData,
        }
    }

    /// Where to
    pub fn name(mut self, name: impl Src + 'a) -> Self {
        let (at, len) = name.raw();
        // The kernel only reads it
        self.hdr.name = at.cast_mut();
        self.hdr.namelen = len as u32;
        self
    }

    /// The control messages
    pub fn control(mut self, ctl: impl Src + 'a) -> Self {
        let (at, len) = ctl.raw();
        // The kernel only reads them
        self.hdr.control = at.cast_mut();
        self.hdr.controllen = len;
        self
    }
}

/// `struct msghdr` of a message to receive
#[repr(transparent)]
pub struct MsgIn<'a> {
    hdr: MsgHdr,
    mem: PhantomData<&'a mut [u8]>,
}

impl<'a> MsgIn<'a> {
    pub fn new(iov: &'a [IoOut<'a>]) -> Self {
        Self {
            hdr: MsgHdr::new(list_ref(iov).cast(), iov.len()),
            mem: PhantomData,
        }
    }

    /// The sender's address
    pub fn name(mut self, name: impl Dst + 'a) -> Self {
        let (at, len) = name.raw();
        self.hdr.name = at;
        self.hdr.namelen = len as u32;
        self.hdr.room = len as u32;
        self
    }

    /// A length without a place for the address
    pub fn no_name(mut self, len: u32) -> Self {
        self.hdr.name = ptr::null_mut();
        self.hdr.namelen = len;
        self
    }

    /// Room for control messages
    pub fn control(mut self, ctl: impl Dst + 'a) -> Self {
        let (at, len) = ctl.raw();
        self.hdr.control = at;
        self.hdr.controllen = len;
        self
    }

    pub fn name_len(&self) -> u32 {
        self.hdr.namelen
    }

    pub fn control_len(&self) -> usize {
        self.hdr.controllen
    }

    pub fn flags(&self) -> i32 {
        self.hdr.flags
    }

    /// The kernel writes no more than there is room for
    fn check(&self) {
        assert!(self.hdr.name.is_null() || self.hdr.namelen <= self.hdr.room);
    }
}

#[inline(always)]
pub fn sys_sendmsg(fd: i32, msg: &MsgOut<'_>, flags: i32) -> i64 {
    // SAFETY: reads what `msg` borrows
    unsafe { syscall!(SYS_SENDMSG, fd, msg, flags) }
}

#[inline(always)]
pub fn sys_recvmsg(fd: i32, msg: &mut MsgIn<'_>, flags: i32) -> i64 {
    msg.check();
    // SAFETY: writes what `msg` borrows, within the lengths there
    unsafe { syscall!(SYS_RECVMSG, fd, msg, flags) }
}

/// `struct mmsghdr` of a message to receive
#[repr(C)]
pub struct MMsgIn<'a> {
    hdr: MsgIn<'a>,
    len: u32,
    pad: u32,
}

impl<'a> MMsgIn<'a> {
    pub fn new(hdr: MsgIn<'a>) -> Self {
        Self {
            hdr,
            len: 0,
            pad: 0,
        }
    }

    /// The bytes received
    pub fn bytes(&self) -> u32 {
        self.len
    }
}

/// The time left is written back
#[inline(always)]
pub fn sys_recvmmsg(
    fd: i32,
    msgs: &mut [MMsgIn<'_>],
    flags: i32,
    timeout: Option<&mut Timespec>,
) -> i64 {
    msgs.iter().for_each(|m| m.hdr.check());
    let (at, n) = (list_mut(msgs), msgs.len());
    // SAFETY: as `sys_recvmsg` for each of the `n`
    unsafe { syscall!(SYS_RECVMMSG, fd, at, n, flags, timeout) }
}

pub const SOL_IP: i32 = 0;
pub const SOL_SOCKET: i32 = 1;
pub const SOL_UDP: i32 = 17;
pub const SOL_IPV6: i32 = 41;
pub const SOL_ICMPV6: i32 = 58;
pub const SOL_RAW: i32 = 255;
pub const SOL_PACKET: i32 = 263;
pub const SOL_NETLINK: i32 = 270;

/// Not an [`Opt`]: the value is a `struct sock_fprog`, and getsockopt
/// (SO_GET_FILTER) counts instructions
pub const SO_ATTACH_FILTER: i32 = 26;
/// Not an [`Opt`]: for a classic BPF group, the value is a
/// `struct sock_fprog`
pub const PACKET_FANOUT_DATA: i32 = 22;

/// Options of one level. The `unsafe` is the caller's word that every line
/// keeps the contract of [`Opt::new`].
macro_rules! opts {
    (unsafe $level:ident { $($n:ident = $nr:expr;)* }) => {
        $(pub const $n: Opt =
            // SAFETY: the caller's, at the list
            unsafe { Opt::new($level, $nr) };)*
    };
}

// SAFETY: numbers as in Linux include/uapi/asm-generic/socket.h; each value is its bytes
opts! {
    unsafe SOL_SOCKET {
        SO_REUSEADDR = 2;
        SO_TYPE = 3;
        SO_ERROR = 4;
        SO_DONTROUTE = 5;
        SO_BROADCAST = 6;
        SO_SNDBUF = 7;
        SO_RCVBUF = 8;
        SO_KEEPALIVE = 9;
        SO_OOBINLINE = 10;
        SO_NO_CHECK = 11;
        SO_PRIORITY = 12;
        SO_LINGER = 13;
        SO_REUSEPORT = 15;
        SO_PASSCRED = 16;
        SO_PEERCRED = 17;
        SO_RCVLOWAT = 18;
        SO_SNDLOWAT = 19;
        SO_RCVTIMEO = 20;
        SO_SNDTIMEO = 21;
        SO_BINDTODEVICE = 25;
        SO_DETACH_FILTER = 27;
        SO_TIMESTAMP = 29;
        SO_ACCEPTCONN = 30;
        SO_RCVBUFFORCE = 33;
        SO_TIMESTAMPNS = 35;
        SO_MARK = 36;
        SO_TIMESTAMPING = 37;
        SO_PROTOCOL = 38;
        SO_DOMAIN = 39;
        SO_RXQ_OVFL = 40;
        SO_PEEK_OFF = 42;
        SO_LOCK_FILTER = 44;
        SO_INCOMING_CPU = 49;
        SO_ATTACH_BPF = 50;
        SO_PEERGROUPS = 59;
        SO_BINDTOIFINDEX = 62;
        SO_PASSPIDFD = 76;
        SO_PEERPIDFD = 77;
        SO_PASSRIGHTS = 83;
        SO_INQ = 84;
        SO_RIGHTS_NOTRUNC = 85;
    }
}

// SAFETY: numbers as in Linux include/uapi/linux/in.h; each value is its bytes
opts! {
    unsafe SOL_IP {
        IP_TOS = 1;
        IP_TTL = 2;
        IP_HDRINCL = 3;
        IP_OPTIONS = 4;
        IP_RECVOPTS = 6;
        IP_RETOPTS = 7;
        IP_PKTINFO = 8;
        IP_MTU_DISCOVER = 10;
        IP_RECVERR = 11;
        IP_RECVTTL = 12;
        IP_RECVTOS = 13;
        IP_MTU = 14;
        IP_FREEBIND = 15;
        IP_TRANSPARENT = 19;
        IP_PROTOCOL = 52;
    }
}

// SAFETY: numbers as in Linux include/uapi/linux/in6.h; each value is its bytes
opts! {
    unsafe SOL_IPV6 {
        IPV6_ADDRFORM = 1;
        IPV6_CHECKSUM = 7;
        IPV6_UNICAST_HOPS = 16;
        IPV6_MULTICAST_IF = 17;
        IPV6_MULTICAST_HOPS = 18;
        IPV6_MULTICAST_LOOP = 19;
        IPV6_ADD_MEMBERSHIP = 20;
        IPV6_DROP_MEMBERSHIP = 21;
        IPV6_MTU_DISCOVER = 23;
        IPV6_MTU = 24;
        IPV6_RECVERR = 25;
        IPV6_V6ONLY = 26;
        IPV6_HDRINCL = 36;
        IPV6_RECVPKTINFO = 49;
        IPV6_PKTINFO = 50;
        IPV6_RECVHOPLIMIT = 51;
        IPV6_HOPLIMIT = 52;
        IPV6_DONTFRAG = 62;
        IPV6_RECVTCLASS = 66;
        IPV6_TCLASS = 67;
        IPV6_MINHOPCOUNT = 73;
        IPV6_TRANSPARENT = 75;
        IPV6_UNICAST_IF = 76;
        IPV6_FREEBIND = 78;
    }
}

// SAFETY: numbers as in Linux include/uapi/linux/icmpv6.h; each value is its bytes
opts! {
    unsafe SOL_ICMPV6 {
        ICMP6_FILTER = 1;
    }
}

// SAFETY: numbers as in Linux include/uapi/linux/tcp.h; each value is its bytes
opts! {
    unsafe IPPROTO_TCP {
        TCP_NODELAY = 1;
        TCP_MAXSEG = 2;
        TCP_CORK = 3;
        TCP_KEEPIDLE = 4;
        TCP_KEEPINTVL = 5;
        TCP_KEEPCNT = 6;
        TCP_SYNCNT = 7;
        TCP_LINGER2 = 8;
        TCP_DEFER_ACCEPT = 9;
        TCP_WINDOW_CLAMP = 10;
        TCP_INFO = 11;
        TCP_QUICKACK = 12;
        TCP_CONGESTION = 13;
        TCP_USER_TIMEOUT = 18;
        TCP_FASTOPEN = 23;
        TCP_NOTSENT_LOWAT = 25;
        TCP_FASTOPEN_CONNECT = 30;
        TCP_FASTOPEN_KEY = 33;
    }
}

// SAFETY: numbers as in Linux include/uapi/linux/udp.h; each value is its bytes
opts! {
    unsafe SOL_UDP {
        UDP_CORK = 1;
        UDP_ENCAP = 100;
        UDP_NO_CHECK6_TX = 101;
        UDP_NO_CHECK6_RX = 102;
        UDP_SEGMENT = 103;
        UDP_GRO = 104;
    }
}

// SAFETY: numbers as in Linux include/uapi/linux/icmp.h; each value is its bytes
opts! {
    unsafe SOL_RAW {
        ICMP_FILTER = 1;
        // IPV6_CHECKSUM at the raw level (Linux rawv6_setsockopt)
        RAW_IPV6_CHECKSUM = 7;
    }
}

// SAFETY: numbers as in Linux include/uapi/linux/if_packet.h; each value is its bytes
opts! {
    unsafe SOL_PACKET {
        PACKET_ADD_MEMBERSHIP = 1;
        PACKET_DROP_MEMBERSHIP = 2;
        PACKET_RX_RING = 5;
        PACKET_STATISTICS = 6;
        PACKET_COPY_THRESH = 7;
        PACKET_AUXDATA = 8;
        PACKET_VERSION = 10;
        PACKET_HDRLEN = 11;
        PACKET_RESERVE = 12;
        PACKET_TX_RING = 13;
        PACKET_LOSS = 14;
        PACKET_VNET_HDR = 15;
        PACKET_TIMESTAMP = 17;
        PACKET_FANOUT = 18;
        PACKET_TX_HAS_OFF = 19;
        PACKET_QDISC_BYPASS = 20;
        PACKET_ROLLOVER_STATS = 21;
        PACKET_VNET_HDR_SZ = 24;
    }
}

// SAFETY: numbers as in Linux include/uapi/linux/netlink.h; each value is its bytes
opts! {
    unsafe SOL_NETLINK {
        NETLINK_ADD_MEMBERSHIP = 1;
        NETLINK_DROP_MEMBERSHIP = 2;
        NETLINK_PKTINFO = 3;
        NETLINK_NO_ENOBUFS = 5;
        NETLINK_LISTEN_ALL_NSID = 8;
        NETLINK_LIST_MEMBERSHIPS = 9;
        NETLINK_CAP_ACK = 10;
        NETLINK_EXT_ACK = 11;
        NETLINK_GET_STRICT_CHK = 12;
    }
}
