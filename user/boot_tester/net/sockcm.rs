//! SOL_SOCKET control messages of a send (hk and Linux
//! __sock_cmsg_send) on UDP, raw and AF_PACKET sockets, and the
//! priority IP_TOS gives a socket

use hk_syscall::{
    AF_INET, IoVec, MsgHdr, SOCK_RAW, sys_exit, sys_fork, sys_sendmsg, sys_setresuid, sys_socket,
    sys_wait4,
};

use crate::harness::T;
use crate::helpers::{host_mode, linux_at_least};
use crate::net::packet::{ETH_P_TEST, bound, ifindex, test_frame};
use crate::net::sk::*;

const SO_PRIORITY: i32 = 12;
const SO_MARK: i32 = 36;
const SO_TIMESTAMPING: i32 = 37;
const SCM_RIGHTS: i32 = 1;

pub fn run_tests() {
    crate::helpers::println(b"=== Send Control Message Tests ===");
    test_cmsg();
    test_mark_perm();
    test_tos_priority();
}

/// Send `data` to 127.0.0.1:`port` (None: no address) with one control
/// message of `d`
fn send_cm(fd: i32, data: &[u8], port: Option<u16>, ty: i32, d: &[u8]) -> i64 {
    #[repr(align(8))]
    struct Ctl([u8; 32]);
    let mut c = Ctl([0; 32]);
    c.0[..8].copy_from_slice(&(16 + d.len()).to_ne_bytes());
    c.0[8..12].copy_from_slice(&SOL_SOCKET.to_ne_bytes());
    c.0[12..16].copy_from_slice(&ty.to_ne_bytes());
    c.0[16..16 + d.len()].copy_from_slice(d);
    let mut io = IoVec {
        iov_base: data.as_ptr(),
        iov_len: data.len(),
    };
    let mut m = MsgHdr::new(&mut io, 1);
    let mut to = sin(LO, port.unwrap_or(0));
    if port.is_some() {
        m.msg_name = &mut to;
        m.msg_namelen = 16;
    }
    m.msg_control = c.0.as_mut_ptr();
    m.msg_controllen = 16 + (d.len() + 7) / 8 * 8;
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
        go(b"mark", SO_MARK, &one, n);
        go(b"short mark", SO_MARK, &one[..2], EINVAL);
        // A control message since Linux 6.14
        if !host_mode() || linux_at_least(6, 14) {
            go(b"priority", SO_PRIORITY, &one, n);
            go(b"long priority", SO_PRIORITY, &[0; 8], EINVAL);
        }
        go(b"rights", SCM_RIGHTS, &one, n);
        go(b"stamp tx", SO_TIMESTAMPING, &2u32.to_ne_bytes(), n);
        go(b"stamp rx", SO_TIMESTAMPING, &8u32.to_ne_bytes(), EINVAL);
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
        let r = send_cm(u, b"x", Some(p), SO_MARK, &1u32.to_ne_bytes());
        sys_exit((-r) as u64);
    }
    let mut st = 0;
    sys_wait4(pid, Some(&mut st), 0, None);
    t.eq(b"status", (st >> 8) as i64, -EPERM);
    t.done();
}

/// Linux __ip_sock_set_tos: sk_priority = rt_tos2priority
fn test_tos_priority() {
    let mut t = T::new(b"IP_TOS_PRIORITY");
    let fd = udp();
    for (tos, prio) in [(0x10, 6), (0x08, 2), (0x02, 0), (0, 0)] {
        t.eq(b"set", setint(fd, SOL_IP, IP_TOS, tos), 0);
        t.eq(
            b"priority",
            getint(fd, SOL_SOCKET, SO_PRIORITY).1 as i64,
            prio,
        );
    }
    close(fd);
    t.done();
}
