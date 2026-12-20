//! Netlink socket rules (Linux net/netlink/af_netlink.c), the same on hk
//! and Linux:
//!
//! - NL_CONGESTED_READ: a socket whose receive buffer overran while its
//!   queue was empty hears again after a read, even one that finds
//!   nothing (netlink_rcv_wake on every exit of netlink_recvmsg)
//! - NL_CONGESTED_OPT: setting NETLINK_NO_ENOBUFS ends the congestion
//! - NL_MEMBER_UNBOUND: NETLINK_ADD_MEMBERSHIP does not bind the socket
//! - NL_CONNECTED: a connected socket takes unicasts from its peer only
//! - NL_SEND_CHECKS: MSG_OOB, an empty send and SCM_RIGHTS are refused
//! - NL_LISTEN_ALL_PERM: NETLINK_LISTEN_ALL_NSID wants CAP_NET_BROADCAST
//! - NL_MCAST_PORT: a multicast that names a port reaches that socket
//!   once, and its result is the unicast's
//! - NL_ACK_CONTROL: control messages that ask get an ACK
//! - NL_GENL_GROUP: a generic netlink group no family owns is ENOENT to
//!   join and left out of a bind

use core::ffi::CStr;
use core::ptr::null_mut;

use hk_syscall::{
    IoVec, MqAttr, MsgHdr, SOCK_RAW, SigEvent, SigVal, sys_bind, sys_close, sys_connect, sys_exit,
    sys_fork, sys_getsockname, sys_getsockopt, sys_kill, sys_mq_notify, sys_mq_open, sys_mq_unlink,
    sys_recvfrom, sys_sendmsg, sys_sendto, sys_setsockopt, sys_socket, sys_wait4,
};

use crate::harness::{T, fail_why};
use crate::helpers::{host_mode, println, skip};
use crate::net::nl::*;

const NETLINK_USERSOCK: i32 = 2;
const NETLINK_GENERIC: i32 = 16;
const NETLINK_LIST_MEMBERSHIPS: i32 = 9;
const NETLINK_LISTEN_ALL_NSID: i32 = 8;
const SOL_SOCKET: i32 = 1;
const SO_RCVBUF: i32 = 8;
const MSG_OOB: i32 = 1;
const MSG_DONTWAIT: i32 = 0x40;
const SIGKILL: u32 = 9;

const EPERM: i64 = -1;
const EAGAIN: i64 = -11;
const EINVAL: i64 = -22;
const ENODATA: i64 = -61;
const EOPNOTSUPP: i64 = -95;
const ENOBUFS: i64 = -105;
const ECONNREFUSED: i64 = -111;

pub fn run_tests() {
    println(b"=== Netlink Socket Tests ===");
    congested(b"NL_CONGESTED_READ", false);
    congested(b"NL_CONGESTED_OPT", true);
    member_unbound();
    connected();
    send_checks();
    listen_all_perm();
    mcast_port();
    ack_control();
    genl_group();
}

fn sock(proto: i32) -> i32 {
    sys_socket(AF_NETLINK, SOCK_RAW, proto) as i32
}

/// A socket of `proto`, autobound
fn bound(proto: i32) -> i32 {
    let fd = sock(proto);
    let any = nladdr(0, 0);
    sys_bind(fd, any.as_ptr(), 12);
    fd
}

fn port(fd: i32) -> u32 {
    let mut a = [0u8; 12];
    let mut len = 12u32;
    sys_getsockname(fd, a.as_mut_ptr(), &mut len);
    u32::from_ne_bytes([a[4], a[5], a[6], a[7]])
}

fn opt(fd: i32, o: i32, v: i32) -> i64 {
    sys_setsockopt(fd, SOL_NETLINK, o, (&raw const v).cast(), 4)
}

/// Send `data` to (`pid`, `groups`) without waiting
fn send(fd: i32, data: &[u8], pid: u32, groups: u32) -> i64 {
    let dst = nladdr(pid, groups);
    sys_sendto(
        fd,
        data.as_ptr(),
        data.len(),
        MSG_DONTWAIT,
        dst.as_ptr(),
        12,
    )
}

/// Receive without waiting
fn recv(fd: i32, buf: &mut [u8]) -> i64 {
    sys_recvfrom(
        fd,
        buf.as_mut_ptr(),
        buf.len(),
        MSG_DONTWAIT,
        null_mut(),
        null_mut(),
    )
}

/// One SIGEV_THREAD registration whose cookie is charged to netlink
/// socket `nl` and not queued; the queue's descriptor stays open
fn charge_cookie(nl: i32, name: &CStr) -> i64 {
    let attr = MqAttr::new(1, 8);
    const O_RDWR_CREAT: i32 = 0o102;
    let q = sys_mq_open(name, O_RDWR_CREAT, 0o600, Some(&attr));
    if q < 0 {
        return q;
    }
    sys_mq_unlink(name);
    let cookie = [7u8; 32];
    let sev = SigEvent {
        sigev_value: SigVal {
            sival_ptr: cookie.as_ptr() as u64,
        },
        sigev_signo: nl,
        sigev_notify: 2, // SIGEV_THREAD
        ..SigEvent::default()
    };
    sys_mq_notify(q as i32, Some(&sev))
}

/// A child that charges cookies to `nl` until the receive buffer is
/// full, where it blocks, and keeps them until it is killed
fn charger(nl: i32) -> i64 {
    let pid = sys_fork();
    if pid == 0 {
        for _ in 0..64 {
            if charge_cookie(nl, c"nl_congested") != 0 {
                break;
            }
        }
        loop {
            msleep(1000);
        }
    }
    pid
}

fn kill(pid: i64) {
    sys_kill(pid, SIGKILL);
    sys_wait4(pid, None, 0, None);
}

fn rcvbuf(fd: i32, v: i32) {
    sys_setsockopt(fd, SOL_SOCKET, SO_RCVBUF, (&raw const v).cast(), 4);
}

/// Overrun a socket while its queue is empty: cookies of mqueue
/// notifications fill the receive buffer without being queued. Then the
/// buffer grows, so that only the congestion keeps messages out; a read
/// that finds nothing, or NETLINK_NO_ENOBUFS, must end it.
fn congested(name: &'static [u8], by_opt: bool) {
    let mut t = T::new(name);
    let (rx, tx) = (bound(NETLINK_ROUTE), bound(NETLINK_ROUTE));
    let Some(mut cfg) = Nl::open() else {
        return fail_why(name, b"open", 0);
    };
    rcvbuf(rx, 0);
    opt(rx, NETLINK_ADD_MEMBERSHIP, RTNLGRP_LINK);
    let pid = charger(rx);
    msleep(300);
    // Refused: no room. The overrun is reported once.
    for mtu in [65535u32, 65536] {
        let mut r = Req::new(RTM_NEWLINK, 0, &ifinfo(1, 0, 0));
        r.u32(IFLA_MTU, mtu);
        t.eq(b"mtu", i64::from(cfg.ack(&mut r)), 0);
    }
    rcvbuf(rx, 200_000);
    let mut buf = [0u8; 64];
    if by_opt {
        t.eq(b"option", opt(rx, NETLINK_NO_ENOBUFS, 1), 0);
    } else {
        t.eq(b"overrun", recv(rx, &mut buf), ENOBUFS);
        t.eq(b"empty", recv(rx, &mut buf), EAGAIN);
    }
    t.eq(b"send", send(tx, &[0u8; 16], port(rx), 0), 16);
    if by_opt {
        // The overrun before the option is still reported
        t.eq(b"overrun", recv(rx, &mut buf), ENOBUFS);
    }
    t.eq(b"received", recv(rx, &mut buf), 16);
    kill(pid);
    sys_close(rx as u64);
    sys_close(tx as u64);
    t.done();
}

fn member_unbound() {
    let mut t = T::new(b"NL_MEMBER_UNBOUND");
    let fd = sock(NETLINK_ROUTE);
    t.eq(b"join", opt(fd, NETLINK_ADD_MEMBERSHIP, RTNLGRP_LINK), 0);
    t.eq(b"port", i64::from(port(fd)), 0);
    let a = nladdr(0x7a5a_5a5a, 0);
    t.eq(b"bind", sys_bind(fd, a.as_ptr(), 12), 0);
    t.eq(b"bound port", i64::from(port(fd)), 0x7a5a_5a5a);
    sys_close(fd as u64);
    t.done();
}

fn connected() {
    let mut t = T::new(b"NL_CONNECTED");
    let [rx, peer, other] = [0; 3].map(|_| bound(NETLINK_USERSOCK));
    let to = nladdr(port(peer), 0);
    t.eq(b"connect", sys_connect(rx, to.as_ptr(), 12), 0);
    t.eq(b"peer", send(peer, &[1; 16], port(rx), 0), 16);
    t.eq(b"other", send(other, &[2; 16], port(rx), 0), ECONNREFUSED);
    // AF_UNSPEC disconnects
    let unspec = [0u8; 12];
    t.eq(b"disconnect", sys_connect(rx, unspec.as_ptr(), 12), 0);
    t.eq(b"other again", send(other, &[3; 16], port(rx), 0), 16);
    let mut b = [0u8; 16];
    t.eq(b"first", recv(rx, &mut b), 16);
    t.eq(b"from the peer", i64::from(b[0]), 1);
    t.eq(b"second", recv(rx, &mut b), 16);
    t.eq(b"from the other", i64::from(b[0]), 3);
    for fd in [rx, peer, other] {
        sys_close(fd as u64);
    }
    t.done();
}

/// sendmsg of 16 bytes to the kernel with one SCM_RIGHTS descriptor
fn send_rights(fd: i32) -> i64 {
    let data = [0u8; 16];
    let mut iov = IoVec {
        iov_base: data.as_ptr(),
        iov_len: data.len(),
    };
    // struct cmsghdr: len 20, SOL_SOCKET, SCM_RIGHTS; the descriptor
    let mut ctl = [0u32; 6];
    (ctl[0], ctl[2], ctl[3], ctl[4]) = (20, 1, 1, fd as u32);
    let mut msg = MsgHdr::new(&mut iov, 1);
    msg.msg_control = ctl.as_mut_ptr().cast();
    msg.msg_controllen = 24;
    sys_sendmsg(fd, &msg, 0)
}

fn send_checks() {
    let mut t = T::new(b"NL_SEND_CHECKS");
    let fd = bound(NETLINK_ROUTE);
    let k = nladdr(0, 0);
    let mut b = [0u8; 16];
    let r = sys_sendto(fd, b.as_ptr(), 16, MSG_OOB, k.as_ptr(), 12);
    t.eq(b"send oob", r, EOPNOTSUPP);
    let r = sys_recvfrom(
        fd,
        b.as_mut_ptr(),
        16,
        MSG_OOB | MSG_DONTWAIT,
        null_mut(),
        null_mut(),
    );
    t.eq(b"recv oob", r, EOPNOTSUPP);
    let r = sys_sendto(fd, b.as_ptr(), 0, 0, k.as_ptr(), 12);
    t.eq(b"empty", r, ENODATA);
    t.eq(b"rights", send_rights(fd), EINVAL);
    sys_close(fd as u64);
    t.done();
}

fn listen_all_perm() {
    let mut t = T::new(b"NL_LISTEN_ALL_PERM");
    let fd = sock(NETLINK_ROUTE);
    t.eq(b"root", opt(fd, NETLINK_LISTEN_ALL_NSID, 1), 0);
    let pid = sys_fork();
    if pid == 0 {
        if !crate::net::netlink::drop_caps() {
            sys_exit(99);
        }
        sys_exit(opt(fd, NETLINK_LISTEN_ALL_NSID, 1).unsigned_abs());
    }
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    t.eq(b"no capability", -i64::from(st >> 8 & 0xff), EPERM);
    sys_close(fd as u64);
    t.done();
}

/// Datagrams waiting on `fd`
fn count(fd: i32) -> i64 {
    let mut b = [0u8; 64];
    (0..).take_while(|_| recv(fd, &mut b) >= 0).count() as i64
}

fn mcast_port() {
    const GRP: i32 = 5;
    const BIT: u32 = 1 << (GRP - 1);
    let mut t = T::new(b"NL_MCAST_PORT");
    let [tx, named, member] = [0; 3].map(|_| bound(NETLINK_USERSOCK));
    for fd in [tx, named, member] {
        t.eq(b"join", opt(fd, NETLINK_ADD_MEMBERSHIP, GRP), 0);
    }
    t.eq(b"send", send(tx, &[1; 16], port(named), BIT), 16);
    // Both copies name the group
    let mut b = [0u8; 16];
    let (mut a, mut alen) = ([0u8; 12], 12u32);
    let r = sys_recvfrom(
        named,
        b.as_mut_ptr(),
        16,
        MSG_DONTWAIT,
        a.as_mut_ptr(),
        &mut alen,
    );
    t.eq(b"named gets it", r, 16);
    let g = u32::from_ne_bytes([a[8], a[9], a[10], a[11]]);
    t.eq(b"group", i64::from(g), i64::from(BIT));
    t.eq(b"named once", count(named), 0);
    t.eq(b"member", count(member), 1);
    t.eq(b"sender", count(tx), 0);
    // Port 0 is the kernel, which has no NETLINK_USERSOCK socket
    let r = send(tx, &[1; 16], 0, BIT);
    t.eq(b"no port", r, ECONNREFUSED);
    t.eq(b"member again", count(member), 1);
    for fd in [tx, named, member] {
        sys_close(fd as u64);
    }
    t.done();
}

/// NLMSG_NOOP with NLM_F_ACK, sent to the kernel as a request or not
fn ack_control() {
    const NETLINK_KOBJECT_UEVENT: i32 = 15;
    const NOOP: u16 = 1;
    let mut t = T::new(b"NL_ACK_CONTROL");
    for proto in [NETLINK_ROUTE, NETLINK_KOBJECT_UEVENT, NETLINK_GENERIC] {
        let fd = bound(proto);
        for flags in [NLM_F_ACK, NLM_F_ACK | NLM_F_REQUEST] {
            let mut m = [0u8; 16];
            m[0] = 16;
            m[4..6].copy_from_slice(&NOOP.to_ne_bytes());
            m[6..8].copy_from_slice(&flags.to_ne_bytes());
            t.eq(b"send", send(fd, &m, 0, 0), 16);
            // nlmsghdr, the error, the request's header
            let mut b = [0xffu8; 64];
            t.eq(b"ack", recv(fd, &mut b), 36);
            let ty = u16::from_ne_bytes([b[4], b[5]]);
            t.eq(b"type", i64::from(ty), i64::from(NLMSG_ERROR));
            let e = i32::from_ne_bytes([b[16], b[17], b[18], b[19]]);
            t.eq(b"error", i64::from(e), 0);
        }
        sys_close(fd as u64);
    }
    t.done();
}

/// Groups 1..=32 `fd` is a member of
fn members(fd: i32) -> u32 {
    let (mut g, mut len) = ([0u32; 16], 64u32);
    sys_getsockopt(
        fd,
        SOL_NETLINK,
        NETLINK_LIST_MEMBERSHIPS,
        g.as_mut_ptr().cast(),
        &mut len,
    );
    g[0]
}

fn genl_group() {
    const ENOENT: i64 = -2;
    /// nlctrl's "notify" (GENL_ID_CTRL)
    const CTRL: i32 = 16;
    let mut t = T::new(b"NL_GENL_GROUP");
    let fd = sock(NETLINK_GENERIC);
    t.eq(b"nlctrl", opt(fd, NETLINK_ADD_MEMBERSHIP, CTRL), 0);
    // Which groups are free depends on the kernel's families
    let free = (1..=32).find(|&g| opt(fd, NETLINK_ADD_MEMBERSHIP, g) == ENOENT);
    let Some(free) = free else {
        sys_close(fd as u64);
        // Older Linux lets a group no family owns be joined
        return if host_mode() {
            skip(b"NL_GENL_GROUP", b"this kernel joins any group")
        } else {
            fail_why(b"NL_GENL_GROUP", b"every group joined", 0)
        };
    };
    sys_close(fd as u64);
    let fd = sock(NETLINK_GENERIC);
    let (ctrl, free) = (1u32 << (CTRL - 1), 1u32 << (free - 1));
    let a = nladdr(0, ctrl | free);
    t.eq(b"bind", sys_bind(fd, a.as_ptr(), 12), 0);
    t.eq(b"members", i64::from(members(fd)), i64::from(ctrl));
    sys_close(fd as u64);
    t.done();
}
