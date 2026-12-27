//! recvmmsg and the msghdr write-back (hk and Linux): MSG_WAITFORONE
//! on any socket, an error after the first message kept for the next
//! call, the time left written back, out-of-band data ending the call,
//! and msg_namelen left alone without a name buffer

use hk_syscall::{
    AF_UNIX, SO_ERROR, SOCK_RAW, SOCK_STREAM, Timespec, sys_recvmmsg, sys_recvmsg, sys_socketpair,
};
use hk_syscall::{Dst, IoOut, MMsgIn, MsgIn};

use crate::harness::T;
use crate::net::packet::raw::{ETH_P_TEST, bound, test_frame};
use crate::net::sk::*;

const MSG_WAITFORONE: i32 = 0x10000;

pub fn run_tests() {
    crate::helpers::println(b"=== recvmmsg Tests ===");
    test_waitforone();
    test_late_error();
    test_time_left();
    test_oob();
    test_namelen();
}

/// recvmmsg into `a` and `b`: the return, the first's length
fn recv2(fd: i32, a: impl Dst, b: impl Dst, flags: i32) -> (i64, u32) {
    let (a, b) = ([IoOut::new(a)], [IoOut::new(b)]);
    let mut v = [MMsgIn::new(MsgIn::new(&a)), MMsgIn::new(MsgIn::new(&b))];
    let r = sys_recvmmsg(fd, &mut v, flags, None);
    (r, v[0].bytes())
}

/// MSG_WAITFORONE is recvmmsg's alone: the socket, AF_PACKET with its
/// own flag check too, does not see it
fn test_waitforone() {
    let mut t = T::new(b"RECVMMSG_WAITFORONE");
    let lo = crate::net::packet::raw::ifindex(b"lo");
    let rx = bound(SOCK_RAW, ETH_P_TEST, lo);
    let tx = bound(SOCK_RAW, ETH_P_TEST, lo);
    let mut f = [0u8; 100];
    t.eq(b"send", send(tx, test_frame(&mut f, 1, 60), 0), 60);
    let (mut a, mut b) = ([0u8; 100], [0u8; 100]);
    let r = recv2(rx, &mut a, &mut b, MSG_WAITFORONE);
    t.eq(b"one", r.0, 1);
    t.eq(b"length", i64::from(r.1), 60);
    close(rx);
    close(tx);
    t.done();
}

/// Linux do_recvmmsg: an error after the first message is the socket's
/// (SO_ERROR), and a pending one comes before any message
fn test_late_error() {
    let mut t = T::new(b"RECVMMSG_LATE_ERROR");
    let (rx, p) = udp_lo();
    let tx = udp();
    let two = |t: &mut T| {
        t.eq(b"send 1", send_to(tx, b"one", LO, p, 0), 3);
        t.eq(b"send 2", send_to(tx, b"two", LO, p, 0), 3);
        let mut a = [0u8; 8];

        let r = recv2(rx, &mut a, bad_span(8), MSG_DONTWAIT);
        t.eq(b"first only", r.0, 1);
        t.ok(b"its data", &a[..3] == b"one", i64::from(a[0]));
    };
    two(&mut t);
    t.eq(b"SO_ERROR", i64::from(getint(rx, SO_ERROR).1), -EFAULT);
    two(&mut t);
    t.eq(b"send 3", send_to(tx, b"three", LO, p, 0), 5);
    let (mut a, mut b) = ([0u8; 8], [0u8; 8]);
    let r = recv2(rx, &mut a, &mut b, MSG_DONTWAIT);
    t.eq(b"error first", r.0, EFAULT);
    let r = recv2(rx, &mut a, &mut b, MSG_DONTWAIT);
    t.eq(b"then the message", r.0, 1);
    t.eq(b"nothing pending", i64::from(getint(rx, SO_ERROR).1), 0);
    close(rx);
    close(tx);
    t.done();
}

fn test_time_left() {
    let mut t = T::new(b"RECVMMSG_TIME_LEFT");
    let (rx, p) = udp_lo();
    let mut a = [0u8; 8];
    let io = [IoOut::new(&mut a)];
    let mut v = [MMsgIn::new(MsgIn::new(&io))];
    let mut ts = Timespec {
        tv_sec: 100,
        tv_nsec: 0,
    };

    t.eq(
        b"nothing",
        sys_recvmmsg(rx, &mut v, MSG_DONTWAIT, Some(&mut ts)),
        EAGAIN,
    );

    t.eq(b"untouched", ts.tv_sec, 100);
    t.eq(b"send", send_to(rx, b"x", LO, p, 0), 1);
    t.eq(b"recv", sys_recvmmsg(rx, &mut v, 0, Some(&mut ts)), 1);
    t.ok(b"left", (40..100).contains(&ts.tv_sec), ts.tv_sec);
    close(rx);
    t.done();
}

/// Out-of-band data ends the call: a second try would be EINVAL, kept
/// as the socket's error
fn test_oob() {
    let mut t = T::new(b"RECVMMSG_OOB");
    let mut sv = [-1i32; 2];
    sys_socketpair(AF_UNIX, SOCK_STREAM, 0, &mut sv);
    let [c, s] = sv;
    t.eq(b"send", send(c, b"!", MSG_OOB), 1);
    let (mut a, mut b) = ([0u8; 4], [0u8; 4]);
    let r = recv2(s, &mut a, &mut b, MSG_OOB);
    t.eq(b"recv", r.0, 1);
    t.ok(b"byte", a[0] == b'!', i64::from(a[0]));
    t.eq(b"no error", i64::from(getint(s, SO_ERROR).1), 0);
    close(c);
    close(s);
    t.done();
}

/// Linux ____sys_recvmsg: move_addr_to_user only with a msg_name
fn test_namelen() {
    let mut t = T::new(b"RECVMSG_NAMELEN");
    let (rx, p) = udp_lo();
    t.eq(b"send", send_to(rx, b"x", LO, p, 0), 1);
    let mut a = [0u8; 8];
    let io = [IoOut::new(&mut a)];
    let mut m = MsgIn::new(&io).no_name(77);
    t.eq(b"recv", sys_recvmsg(rx, &mut m, 0), 1);
    t.eq(b"namelen", m.name_len().into(), 77);
    // Nor does a length below zero count without one (__copy_msghdr)
    t.eq(b"send", send_to(rx, b"y", LO, p, 0), 1);
    let mut m = MsgIn::new(&io).no_name(u32::MAX);
    t.eq(b"negative namelen", sys_recvmsg(rx, &mut m, 0), 1);
    close(rx);
    t.done();
}
