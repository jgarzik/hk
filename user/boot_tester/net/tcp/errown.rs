//! ICMP errors that come back while the sender still owns its socket
//! (hk and Linux: tcp_v4_err under sock_owned_by_user). The peer, in
//! another network namespace behind a veth pair, forwards and has no
//! route to where the socket connects: its answer to a segment arrives
//! before the call that sent the segment returns.
//!
//! - TCP_ERR_OWNED_SYN: the answer to connect's SYN is judged by the
//!   state and sequence numbers the connect just set: it is queued for
//!   IP_RECVERR at once, and counted in LockDroppedIcmps, not in
//!   OutOfWindowIcmps

use hk_syscall::{AF_INET, IP_RECVERR, SOCK_NONBLOCK, SOCK_STREAM, sys_socket};

use crate::harness::T;
use crate::net::ipv4::icmp::recv_err;
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::Nl;
use crate::net::sk::*;
use crate::net::tcp::snmp::Mib;
use crate::net::tcp::tsq::{B, Net};
use crate::proc::sysctl::write_file;

/// A network the peer has no route to
const NOWHERE: [u8; 4] = [10, 99, 0, 1];
const ICMP_DEST_UNREACH: u8 = 3;
const SO_EE_ORIGIN_ICMP: u8 = 2;

pub fn run_tests() {
    crate::helpers::println(b"=== TCP Owned Socket Error Tests ===");
    in_netns(b"TCP_ERR_OWNED_SYN", syn);
}

fn tcpext(name: &[u8]) -> i64 {
    Mib::read(c"/proc/net/netstat").map_or(-1, |m| m.val(b"TcpExt", name))
}

/// The peer forwards from its first turn on
fn forward(_nl: &mut Nl, _dev: u32, _c: i32, n: u32) {
    if n == 0 {
        write_file(c"/proc/sys/net/ipv4/ip_forward", b"1");
    }
}

fn syn(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut n) = Net::with(&mut t, forward, false) else {
        return false;
    };
    n.turn(&mut t);
    t.eq(b"route", n.via([10, 99, 0, 0], 24), 0);
    let fd = sys_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0) as i32;
    t.eq(b"IP_RECVERR", setint(fd, IP_RECVERR, 1), 0);
    let (owned, outside) = (tcpext(b"LockDroppedIcmps"), tcpext(b"OutOfWindowIcmps"));
    t.eq(b"connect", connect(fd, NOWHERE, 80), EINPROGRESS);
    // No wait: the SYN is sent again only after a second
    let mut buf = [0u8; 64];
    let (r, _, ee, to, port) = recv_err(fd, &mut buf);
    t.ok(b"queued", r >= 0, r);
    if let Some(e) = ee {
        t.eq(b"errno", e.errno.into(), -ENETUNREACH);
        t.eq(b"origin", e.origin.into(), SO_EE_ORIGIN_ICMP.into());
        t.eq(b"type", e.ty.into(), ICMP_DEST_UNREACH.into());
        t.eq(b"code", e.code.into(), 0);
        t.ok(b"from the peer", e.offender == B, 0);
    } else {
        t.ok(b"extended error", false, 0);
    }
    t.ok(b"about the SYN", (to, port) == (NOWHERE, 80), port.into());
    t.eq(b"while owned", tcpext(b"LockDroppedIcmps") - owned, 1);
    t.eq(b"in window", tcpext(b"OutOfWindowIcmps") - outside, 0);
    close(fd);
    !t.failed()
}
