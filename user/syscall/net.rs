//! Sockets

use crate::arch::*;
use crate::types::*;

#[inline(always)]
pub fn sys_socket(domain: i32, sock_type: i32, protocol: i32) -> i64 {
    unsafe { syscall!(SYS_SOCKET, domain, sock_type, protocol) }
}

#[inline(always)]
pub fn sys_connect(fd: i32, addr: *const u8, addrlen: u32) -> i64 {
    unsafe { syscall!(SYS_CONNECT, fd, addr, addrlen) }
}

#[inline(always)]
pub fn sys_bind(fd: i32, addr: *const u8, addrlen: u32) -> i64 {
    unsafe { syscall!(SYS_BIND, fd, addr, addrlen) }
}

#[inline(always)]
pub fn sys_listen(fd: i32, backlog: i32) -> i64 {
    unsafe { syscall!(SYS_LISTEN, fd, backlog) }
}

#[inline(always)]
pub fn sys_accept(fd: i32, addr: *mut u8, addrlen: *mut u32) -> i64 {
    unsafe { syscall!(SYS_ACCEPT, fd, addr, addrlen) }
}

/// accept4(fd, addr, addrlen, flags)
#[inline(always)]
pub fn sys_accept4(fd: i32, addr: *mut u8, addrlen: *mut u32, flags: i32) -> i64 {
    unsafe { syscall!(SYS_ACCEPT4, fd, addr, addrlen, flags) }
}

#[inline(always)]
pub fn sys_shutdown(fd: i32, how: i32) -> i64 {
    unsafe { syscall!(SYS_SHUTDOWN, fd, how) }
}

#[inline(always)]
pub fn sys_getsockname(fd: i32, addr: *mut u8, addrlen: *mut u32) -> i64 {
    unsafe { syscall!(SYS_GETSOCKNAME, fd, addr, addrlen) }
}

#[inline(always)]
pub fn sys_getpeername(fd: i32, addr: *mut u8, addrlen: *mut u32) -> i64 {
    unsafe { syscall!(SYS_GETPEERNAME, fd, addr, addrlen) }
}

#[inline(always)]
pub fn sys_sendto(
    fd: i32,
    buf: *const u8,
    len: usize,
    flags: i32,
    dest_addr: *const u8,
    addrlen: u32,
) -> i64 {
    unsafe { syscall!(SYS_SENDTO, fd, buf, len, flags, dest_addr, addrlen) }
}

#[inline(always)]
pub fn sys_recvfrom(
    fd: i32,
    buf: *mut u8,
    len: usize,
    flags: i32,
    src_addr: *mut u8,
    addrlen: *mut u32,
) -> i64 {
    unsafe { syscall!(SYS_RECVFROM, fd, buf, len, flags, src_addr, addrlen) }
}

#[inline(always)]
pub fn sys_setsockopt(fd: i32, level: i32, optname: i32, optval: *const u8, optlen: u32) -> i64 {
    unsafe { syscall!(SYS_SETSOCKOPT, fd, level, optname, optval, optlen) }
}

#[inline(always)]
pub fn sys_getsockopt(fd: i32, level: i32, optname: i32, optval: *mut u8, optlen: *mut u32) -> i64 {
    unsafe { syscall!(SYS_GETSOCKOPT, fd, level, optname, optval, optlen) }
}

#[inline(always)]
pub fn sys_socketpair(domain: i32, sock_type: i32, protocol: i32, sv: *mut [i32; 2]) -> i64 {
    unsafe { syscall!(SYS_SOCKETPAIR, domain, sock_type, protocol, sv) }
}

#[inline(always)]
pub fn sys_sendmsg(fd: i32, msg: *const MsgHdr, flags: i32) -> i64 {
    unsafe { syscall!(SYS_SENDMSG, fd, msg, flags) }
}

#[inline(always)]
pub fn sys_recvmsg(fd: i32, msg: *mut MsgHdr, flags: i32) -> i64 {
    unsafe { syscall!(SYS_RECVMSG, fd, msg, flags) }
}

#[inline(always)]
pub fn sys_sendmmsg(fd: i32, msgvec: *mut MMsgHdr, vlen: u32, flags: i32) -> i64 {
    unsafe { syscall!(SYS_SENDMMSG, fd, msgvec, vlen, flags) }
}

#[inline(always)]
pub fn sys_recvmmsg(
    fd: i32,
    msgvec: *mut MMsgHdr,
    vlen: u32,
    flags: i32,
    timeout: *const Timespec,
) -> i64 {
    unsafe { syscall!(SYS_RECVMMSG, fd, msgvec, vlen, flags, timeout) }
}
