//! SOCK_PACKET (hk and Linux): the obsolete packet socket addressed by
//! device name (struct sockaddr_pkt), bind/getsockname by name, its
//! send rules, frames received over lo from the link header, no socket
//! options of its own (EOPNOTSUPP) and no mmap (ENODEV).

use hk_syscall::Space;
use hk_syscall::{
    PACKET_AUXDATA, SO_TYPE, sys_bind, sys_getsockname, sys_getsockopt, sys_recvfrom, sys_sendto,
};

use crate::harness::T;
use crate::helpers::println;
use crate::net::packet::raw::{ENODEV, ETH_P_ALL, ETH_P_TEST, psock, test_frame};
use crate::net::packet::ring::map;
use crate::net::sk::*;

const SOCK_PACKET: i32 = 10;
const AF_PACKET: u16 = 17;
const ARPHRD_LOOPBACK: u16 = 772;

pub fn run_tests() {
    println(b"=== SOCK_PACKET Tests ===");
    test_spkt();
}

/// struct sockaddr_pkt for device `dev` and `proto`
fn spkt_addr(dev: &[u8], proto: u16) -> [u8; 18] {
    let mut a = [0u8; 18];
    a[0..2].copy_from_slice(&AF_PACKET.to_ne_bytes());
    a[2..2 + dev.len()].copy_from_slice(dev);
    a[16..18].copy_from_slice(&proto.to_be_bytes());
    a
}

fn test_spkt() {
    let mut t = T::new(b"PACKET_SOCK_PACKET");
    let fd = psock(SOCK_PACKET, ETH_P_ALL);
    t.ok(b"create", fd >= 0, i64::from(fd));
    t.eq(
        b"SO_TYPE",
        i64::from(getint(fd, SO_TYPE).1),
        i64::from(SOCK_PACKET),
    );
    let a = spkt_addr(b"lo", 0);
    t.eq(b"bind len", sys_bind(fd, &a), EINVAL);
    let bad = spkt_addr(b"nosuchdev0", 0);
    t.eq(b"bind unknown", sys_bind(fd, &bad[..16]), ENODEV);
    t.eq(b"bind lo", sys_bind(fd, &a[..16]), 0);
    let mut n = [0u8; 32];
    let mut nl = 32u32;
    t.eq(b"getsockname", sys_getsockname(fd, &mut n, &mut nl), 0);
    t.eq(b"name len", i64::from(nl), 16);
    t.eq(
        b"name family",
        i64::from(u16::from_ne_bytes([n[0], n[1]])),
        i64::from(AF_PACKET),
    );
    t.ok(b"name device", &n[2..5] == b"lo\0", i64::from(n[2]));
    t.eq(b"setsockopt", setint(fd, PACKET_AUXDATA, 1), EOPNOTSUPP);
    let mut v = [0u8; 4];
    let mut vl = 4u32;
    t.eq(
        b"getsockopt",
        sys_getsockopt(fd, PACKET_AUXDATA, &mut v, &mut vl),
        EOPNOTSUPP,
    );
    t.eq(b"mmap", map(&mut Space::new(), fd, 4096, 0), ENODEV);

    let tx = psock(SOCK_PACKET, 0);
    let mut f = [0u8; 64];
    let fr = test_frame(&mut f, 0xc1, 60);
    t.eq(b"no address", send(tx, fr, 0), ENOTCONN);
    let to = spkt_addr(b"lo", ETH_P_TEST);
    t.eq(b"short address", sys_sendto(tx, fr, 0, &to[..10]), EINVAL);
    t.eq(b"unknown device", sys_sendto(tx, fr, 0, &bad), ENODEV);
    t.eq(b"short frame", sys_sendto(tx, &fr[..10], 0, &to), EINVAL);
    t.eq(b"send", sys_sendto(tx, fr, 0, &to), 60);
    let mut buf = [0u8; 128];
    let end = now_ms() + 3000;
    let mut got = None;
    while now_ms() < end {
        poll1(fd, 1, 200);
        let mut a = [0u8; 32];
        let mut al = 32u32;
        let r = sys_recvfrom(fd, &mut buf, MSG_DONTWAIT, &mut a, &mut al);
        if r == 60 && buf[12..14] == ETH_P_TEST.to_be_bytes() && buf[14] == 0xc1 {
            got = Some((al, a));
            break;
        }
    }
    match got {
        Some((al, a)) => {
            t.eq(b"addr len", i64::from(al), 18);
            t.eq(
                b"spkt_family",
                i64::from(u16::from_ne_bytes([a[0], a[1]])),
                i64::from(ARPHRD_LOOPBACK),
            );
            t.ok(b"spkt_device", &a[2..5] == b"lo\0", i64::from(a[2]));
            t.eq(
                b"spkt_protocol",
                i64::from(u16::from_be_bytes([a[16], a[17]])),
                i64::from(ETH_P_TEST),
            );
        }
        None => {
            t.ok(b"frame", false, 0);
        }
    }
    close(tx);
    close(fd);
    t.done();
}
