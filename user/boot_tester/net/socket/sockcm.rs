//! SOL_SOCKET control messages of a send (hk and Linux
//! __sock_cmsg_send) on UDP, raw and AF_PACKET sockets, and the
//! priority IP_TOS gives a socket; SOL_IP ones (ip_cmsg_send), and
//! IP_PROTOCOL as an option

use hk_syscall::{
    AF_INET, IP_TOS, SO_MARK, SO_PRIORITY, SO_TIMESTAMPING, SOCK_RAW, SOL_SOCKET, sys_exit,
    sys_fork, sys_sendmsg, sys_setresuid, sys_socket, sys_wait4,
};
use hk_syscall::{IP_PROTOCOL, IP_TTL, IoIn, MsgOut, SOL_IP, SockAddrIn};

use crate::harness::T;
use crate::helpers::{host_mode, linux_at_least};
use crate::net::packet::raw::{ETH_P_TEST, bound, ifindex, test_frame};
use crate::net::sk::*;

const SCM_RIGHTS: i32 = 1;

pub fn run_tests() {
    crate::helpers::println(b"=== Send Control Message Tests ===");
    test_cmsg();
    test_mark_perm();
    test_tos_priority();
    test_ip_cmsg();
    test_ip_protocol();
}

/// Send `data` to 127.0.0.1:`port` (None: no address) with one
/// SOL_SOCKET control message of `d`
fn send_cm(fd: i32, data: &[u8], port: Option<u16>, ty: i32, d: &[u8]) -> i64 {
    send_cm_to(fd, data, port.map(|p| sin(LO, p)), (SOL_SOCKET, ty), d)
}

/// Send `data` to `to` with one control message of `d`
pub fn send_cm_to(
    fd: i32,
    data: &[u8],
    to: Option<SockAddrIn>,
    (level, ty): (i32, i32),
    d: &[u8],
) -> i64 {
    let mut c = [0u8; 32];
    c[..8].copy_from_slice(&(16 + d.len()).to_ne_bytes());
    c[8..12].copy_from_slice(&level.to_ne_bytes());
    c[12..16].copy_from_slice(&ty.to_ne_bytes());
    c[16..16 + d.len()].copy_from_slice(d);
    let io = [IoIn::new(data)];
    let m = MsgOut::new(&io)
        .name(to.as_ref())
        .control(&c[..16 + d.len().div_ceil(8) * 8]);
    sys_sendmsg(fd, &m, 0)
}

fn test_cmsg() {
    let mut t = T::new(b"SEND_SOL_SOCKET_CMSG");
    let one = 1u32.to_ne_bytes();
    let (u, p) = udp_lo();
    let r = sys_socket(AF_INET, SOCK_RAW, 253) as i32;
    let k = bound(SOCK_RAW, ETH_P_TEST, ifindex(b"lo"));
    let mut f = [0u8; 100];
    let frame = test_frame(&mut f, 1, 60);
    for (fd, data, port) in [
        (u, &b"x"[..], Some(p)),
        (r, b"x", Some(0)),
        (k, frame, None),
    ] {
        let mut go = |why: &[u8], ty, d: &[u8], want| {
            t.eq(why, send_cm(fd, data, port, ty, d), want);
        };
        let n = data.len() as i64;
        go(b"mark", SO_MARK.name(), &one, n);
        go(b"short mark", SO_MARK.name(), &one[..2], EINVAL);
        // A control message since Linux 6.14
        if !host_mode() || linux_at_least(6, 14) {
            go(b"priority", SO_PRIORITY.name(), &one, n);
            go(b"long priority", SO_PRIORITY.name(), &[0; 8], EINVAL);
        }
        go(b"rights", SCM_RIGHTS, &one, n);
        go(b"stamp tx", SO_TIMESTAMPING.name(), &2u32.to_ne_bytes(), n);
        go(
            b"stamp rx",
            SO_TIMESTAMPING.name(),
            &8u32.to_ne_bytes(),
            EINVAL,
        );
        go(b"unknown", 99, &one, EINVAL);
    }
    close(u);
    close(r);
    close(k);
    t.done();
}

/// SO_MARK needs CAP_NET_ADMIN or CAP_NET_RAW
fn test_mark_perm() {
    let mut t = T::new(b"SEND_CMSG_MARK_PERM");
    let pid = sys_fork();
    if pid == 0 {
        let (u, p) = udp_lo();
        sys_setresuid(1000, 1000, 1000);
        let r = send_cm(u, b"x", Some(p), SO_MARK.name(), &1u32.to_ne_bytes());
        sys_exit((-r) as u64);
    }
    let mut st = 0;
    sys_wait4(pid, Some(&mut st), 0, None);
    t.eq(b"status", i64::from(st >> 8), -EPERM);
    t.done();
}

/// Linux __ip_sock_set_tos: sk_priority = rt_tos2priority
fn test_tos_priority() {
    let mut t = T::new(b"IP_TOS_PRIORITY");
    let fd = udp();
    for (tos, prio) in [(0x10, 6), (0x08, 2), (0x02, 0), (0, 0)] {
        t.eq(b"set", setint(fd, IP_TOS, tos), 0);
        t.eq(b"priority", i64::from(getint(fd, SO_PRIORITY).1), prio);
    }
    close(fd);
    t.done();
}

/// Linux ip_cmsg_send: IP_TTL and IP_PROTOCOL are an int from 1 to 255,
/// IP_TOS an int or a byte
fn test_ip_cmsg() {
    let mut t = T::new(b"SEND_SOL_IP_CMSG");
    let (u, p) = udp_lo();
    let mut go = |why: &[u8], ty, d: &[u8], want| {
        let r = send_cm_to(u, b"x", Some(sin(LO, p)), (SOL_IP, ty), d);
        t.eq(why, r, want);
    };
    for ty in [IP_TTL.name(), IP_PROTOCOL.name()] {
        for (v, want) in [(0, EINVAL), (1, 1), (255, 1), (256, EINVAL), (-1, EINVAL)] {
            go(b"int", ty, &i32::to_ne_bytes(v), want);
        }
        go(b"byte", ty, &[17], EINVAL);
        go(b"long", ty, &[1; 8], EINVAL);
    }
    let ty = IP_TOS.name();
    for (v, want) in [(0, 1), (255, 1), (256, EINVAL)] {
        go(b"tos", ty, &i32::to_ne_bytes(v), want);
    }
    go(b"tos byte", ty, &[8], 1);
    go(b"tos short", ty, &[8; 2], EINVAL);
    close(u);
    t.done();
}

/// Linux do_ip_getsockopt: IP_PROTOCOL is inet_num, a raw socket's
/// protocol and another's local port; it cannot be set
fn test_ip_protocol() {
    let mut t = T::new(b"IP_PROTOCOL");
    let r = sys_socket(AF_INET, SOCK_RAW, 253) as i32;
    let (u, p) = udp_lo();
    let (n, s) = (udp(), tcp());
    for (fd, want) in [(r, 253), (u, i32::from(p)), (n, 0), (s, 0)] {
        let (e, v) = getint(fd, IP_PROTOCOL);
        t.eq(b"get", e, 0);
        t.eq(b"value", i64::from(v), i64::from(want));
        t.eq(b"set", setint(fd, IP_PROTOCOL, 17), -92);
        close(fd);
    }
    t.done();
}
