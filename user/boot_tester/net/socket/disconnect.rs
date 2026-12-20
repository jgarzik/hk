//! connect(AF_UNSPEC) and unconnected names of datagram sockets (hk
//! and Linux __udp_disconnect, inet_getname): the local address and the
//! device go, a raw socket hears nothing more, and a peer with port 0
//! is no peer

use hk_syscall::{
    AF_INET, SO_BINDTODEVICE, SOCK_RAW, sys_connect, sys_getpeername, sys_getsockopt,
    sys_setsockopt,
};

use crate::harness::T;
use crate::net::sk::*;

pub fn run_tests() {
    crate::helpers::println(b"=== Datagram Disconnect Tests ===");
    test_raw();
    test_peername();
}

fn raw() -> i32 {
    hk_syscall::sys_socket(AF_INET, SOCK_RAW, 253) as i32
}

pub fn disconnect(fd: i32) -> i64 {
    sys_connect(fd, &hk_syscall::SockAddrIn::new(0, 0, 0))
}

/// The length of SO_BINDTODEVICE's name
pub fn dev_len(fd: i32) -> i64 {
    let mut b = [0u8; 16];
    let mut len = 16u32;
    match sys_getsockopt(fd, SO_BINDTODEVICE, &mut b, &mut len) {
        0 => i64::from(len),
        e => e,
    }
}

pub fn bind_lo_dev(fd: i32) -> i64 {
    sys_setsockopt(fd, SO_BINDTODEVICE, b"lo\0")
}

fn peername(fd: i32) -> i64 {
    let mut b = [0u8; 16];
    let mut len = 16u32;
    sys_getpeername(fd, &mut b, &mut len)
}

fn test_raw() {
    let mut t = T::new(b"RAW_DISCONNECT");
    let (a, tx) = (raw(), raw());
    t.eq(b"device", bind_lo_dev(a), 0);
    t.eq(b"connect", connect(a, LO, 0), 0);
    t.ok(b"source", name(a).0 == LO, 0);
    let mut b = [0u8; 64];
    t.eq(b"send", send_to(tx, b"1", LO, 0, 0), 1);
    t.eq(
        b"hears",
        crate::net::ipv4::icmp::recv_wait(a, &mut b, 2000).0,
        21,
    );
    t.eq(b"disconnect", disconnect(a), 0);
    t.ok(b"no source", name(a).0 == ANY, i64::from(name(a).0[0]));
    t.eq(b"no device", dev_len(a), 0);
    t.eq(b"send again", send_to(tx, b"2", LO, 0, 0), 1);
    t.eq(b"silent", poll1(a, 1, 100).0, 0);
    close(a);
    close(tx);
    t.done();
}

fn test_peername() {
    let mut t = T::new(b"GETPEERNAME_PORT0");
    let (r, u) = (raw(), udp());
    t.eq(b"raw connect", connect(r, LO, 0), 0);
    t.eq(b"raw", peername(r), ENOTCONN);
    t.eq(b"raw connect 7", connect(r, LO, 7), 0);
    t.eq(b"raw 7", peername(r), 0);
    t.eq(b"udp connect", connect(u, LO, 0), 0);
    t.eq(b"udp", peername(u), ENOTCONN);
    close(r);
    close(u);
    t.done();
}
