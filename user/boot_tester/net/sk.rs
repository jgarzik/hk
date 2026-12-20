//! Socket test helpers (shared by udp, sockopts, nonblock, sockcore):
//! IPv4 addresses, option access, polling, timing, verdict printing.

#![allow(dead_code)]

// The options, for the tests that import this module whole
use hk_syscall::{
    AF_INET, CLOCK_MONOTONIC, PollFd, SOCK_DGRAM, SOCK_STREAM, SockAddrIn, Timespec, sys_bind,
    sys_clock_gettime, sys_close, sys_connect, sys_getsockname, sys_getsockopt, sys_poll, sys_recv,
    sys_recvfrom, sys_recvmsg, sys_send, sys_sendto, sys_setsockopt, sys_socket,
};
pub use hk_syscall::{
    IP_PKTINFO, IP_RECVERR, IP_RECVTOS, IP_RECVTTL, IP_TOS, IP_TTL, IPPROTO_TCP, SO_ACCEPTCONN,
    SO_BINDTODEVICE, SO_BROADCAST, SO_DOMAIN, SO_ERROR, SO_KEEPALIVE, SO_LINGER, SO_PROTOCOL,
    SO_RCVBUF, SO_RCVBUFFORCE, SO_RCVLOWAT, SO_RCVTIMEO, SO_REUSEADDR, SO_REUSEPORT, SO_RXQ_OVFL,
    SO_SNDBUF, SO_SNDLOWAT, SO_SNDTIMEO, SO_TIMESTAMP, SO_TYPE, SOL_IP, SOL_SOCKET, SOL_UDP,
};
use hk_syscall::{IoOut, MsgIn, Opt, SYS_GETSOCKOPT, SYS_SETSOCKOPT, Span, syscall6};
use hk_syscall::{SOL_NETLINK, SOL_RAW};

pub const LO: [u8; 4] = [127, 0, 0, 1];
pub const ANY: [u8; 4] = [0, 0, 0, 0];

pub const MSG_OOB: i32 = 0x01;
pub const MSG_PEEK: i32 = 0x02;
pub const MSG_CTRUNC: i32 = 0x08;
pub const MSG_TRUNC: i32 = 0x20;
pub const MSG_DONTWAIT: i32 = 0x40;
pub const MSG_WAITALL: i32 = 0x100;
pub const MSG_ERRQUEUE: i32 = 0x2000;
pub const MSG_NOSIGNAL: i32 = 0x4000;

pub const EPERM: i64 = -1;
pub const ESRCH: i64 = -3;
pub const EINTR: i64 = -4;
pub const EBADF: i64 = -9;
pub const EAGAIN: i64 = -11;
pub const EACCES: i64 = -13;
pub const EFAULT: i64 = -14;
pub const EINVAL: i64 = -22;
pub const EPIPE: i64 = -32;
pub const EDOM: i64 = -33;
pub const ESPIPE: i64 = -29;
pub const ENOTSOCK: i64 = -88;
pub const EDESTADDRREQ: i64 = -89;
pub const EMSGSIZE: i64 = -90;
pub const ENOPROTOOPT: i64 = -92;
pub const EPROTONOSUPPORT: i64 = -93;
pub const ESOCKTNOSUPPORT: i64 = -94;
pub const EOPNOTSUPP: i64 = -95;
pub const EAFNOSUPPORT: i64 = -97;
pub const EADDRINUSE: i64 = -98;
pub const EADDRNOTAVAIL: i64 = -99;
pub const ENETUNREACH: i64 = -101;
pub const EISCONN: i64 = -106;
pub const ENOTCONN: i64 = -107;
pub const ECONNRESET: i64 = -104;
pub const ECONNREFUSED: i64 = -111;
pub const EALREADY: i64 = -114;
pub const EINPROGRESS: i64 = -115;

/// An unmapped user address (EFAULT everywhere)
pub const BAD: u64 = 0x10;

/// Network-order sockaddr_in
pub fn sin(ip: [u8; 4], port: u16) -> SockAddrIn {
    SockAddrIn::new(AF_INET as u16, port.to_be(), u32::from_ne_bytes(ip))
}

pub fn udp() -> i32 {
    sys_socket(AF_INET, SOCK_DGRAM, 0) as i32
}

pub fn tcp() -> i32 {
    sys_socket(AF_INET, SOCK_STREAM, 0) as i32
}

pub fn close(fd: i32) {
    if fd >= 0 {
        sys_close(fd as u64);
    }
}

pub fn bind(fd: i32, ip: [u8; 4], port: u16) -> i64 {
    sys_bind(fd, &sin(ip, port))
}

pub fn connect(fd: i32, ip: [u8; 4], port: u16) -> i64 {
    sys_connect(fd, &sin(ip, port))
}

/// Local (address, port) of `fd`
pub fn name(fd: i32) -> ([u8; 4], u16) {
    let mut a = sin(ANY, 0);
    let mut len = 16u32;
    sys_getsockname(fd, &mut a, &mut len);
    (a.sin_addr.to_ne_bytes(), u16::from_be(a.sin_port))
}

pub fn port(fd: i32) -> u16 {
    name(fd).1
}

pub fn setint(fd: i32, opt: Opt, v: i32) -> i64 {
    sys_setsockopt(fd, opt, &v)
}

/// `len` bytes at [`BAD`]
pub fn bad_span(len: usize) -> Span<'static> {
    assert!(len < 4096 - BAD as usize);
    // SAFETY: nothing is mapped in the first page
    unsafe { Span::new(BAD as *mut u8, len) }
}

/// An option Linux does not have
pub fn no_opt(level: i32, name: i32) -> Opt {
    let none = [(level, 999), (12345, name), (SOL_NETLINK, 99), (SOL_RAW, 2)];
    assert!(none.contains(&(level, name)));
    // SAFETY: refused before its value is looked at
    unsafe { Opt::new(level, name) }
}

/// setsockopt by address
///
/// # Safety
/// `val` is an address the kernel refuses, or has `len` readable bytes,
/// where any address it follows is such an address too.
pub unsafe fn raw_setsockopt(fd: i32, level: i32, name: i32, val: u64, len: u32) -> i64 {
    let (fd, level, name) = (fd as u64, level as u64, name as u64);
    // SAFETY: the caller's
    unsafe { syscall6(SYS_SETSOCKOPT, fd, level, name, val, len.into(), 0) }
}

/// getsockopt by addresses
///
/// # Safety
/// `len` is the address of a writable length or one the kernel refuses;
/// `val` one it refuses, or has that many writable bytes.
pub unsafe fn raw_getsockopt(fd: i32, opt: Opt, val: u64, len: u64) -> i64 {
    let (level, name) = (opt.level() as u64, opt.name() as u64);
    // SAFETY: the caller's
    unsafe { syscall6(SYS_GETSOCKOPT, fd as u64, level, name, val, len, 0) }
}

/// (return, value) of an int option
pub fn getint(fd: i32, opt: Opt) -> (i64, i32) {
    let mut v: i32 = -12345;
    let mut len = 4u32;
    let r = sys_getsockopt(fd, opt, &mut v, &mut len);
    (r, v)
}

pub fn send_to(fd: i32, data: &[u8], ip: [u8; 4], port: u16, flags: i32) -> i64 {
    sys_sendto(fd, data, flags, &sin(ip, port))
}

pub fn send(fd: i32, data: &[u8], flags: i32) -> i64 {
    sys_send(fd, data, flags)
}

pub fn recv(fd: i32, buf: &mut [u8], flags: i32) -> i64 {
    sys_recv(fd, &mut *buf, flags)
}

/// recvfrom with the source: (return, address, port)
pub fn recv_from(fd: i32, buf: &mut [u8], flags: i32) -> (i64, [u8; 4], u16) {
    let mut a = sin(ANY, 0);
    let mut len = 16u32;
    let r = sys_recvfrom(fd, &mut *buf, flags, &mut a, &mut len);
    (r, a.sin_addr.to_ne_bytes(), u16::from_be(a.sin_port))
}

/// recvmsg with a control buffer: (return, msg_flags, control length)
pub fn recv_msg(fd: i32, buf: &mut [u8], ctl: &mut [u8], flags: i32) -> (i64, i32, usize) {
    let iov = [IoOut::new(buf)];
    let mut m = MsgIn::new(&iov).control(ctl);
    let r = sys_recvmsg(fd, &mut m, flags);
    (r, m.flags(), m.control_len())
}

/// Find control message (level, type) in `ctl[..len]`: its data
pub fn cmsg_find(ctl: &[u8], len: usize, level: i32, ty: i32) -> Option<&[u8]> {
    let mut off = 0;
    while off + 16 <= len {
        let l = u64::from_ne_bytes(ctl[off..off + 8].try_into().unwrap()) as usize;
        if l < 16 || off + l > len {
            return None;
        }
        let lv = i32::from_ne_bytes(ctl[off + 8..off + 12].try_into().unwrap());
        let t = i32::from_ne_bytes(ctl[off + 12..off + 16].try_into().unwrap());
        if lv == level && t == ty {
            return Some(&ctl[off + 16..off + l]);
        }
        off += (l + 7) & !7;
    }
    None
}

/// poll one fd: (return, revents)
pub fn poll1(fd: i32, events: i16, ms: i32) -> (i64, i16) {
    let mut p = PollFd {
        fd,
        events,
        revents: 0,
    };
    let r = sys_poll(core::slice::from_mut(&mut p), ms);
    (r, p.revents)
}

pub fn now_ms() -> u64 {
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    sys_clock_gettime(CLOCK_MONOTONIC, &mut ts);
    ts.tv_sec as u64 * 1000 + ts.tv_nsec as u64 / 1_000_000
}

/// A bound UDP socket on 127.0.0.1 (ephemeral port)
pub fn udp_lo() -> (i32, u16) {
    let fd = udp();
    bind(fd, LO, 0);
    (fd, port(fd))
}
