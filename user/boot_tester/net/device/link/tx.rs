//! What becomes of a frame handed to a device: counted once it is sent,
//! dropped without an error while there is no carrier

use crate::helpers::sleep_ms;
use hk_syscall::sys_close;

use super::{index, set_flags};
use crate::harness::T;
use crate::net::device::vdev::{create_dummy_req, create_veth_req};
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::*;
use crate::net::packet::raw::{ETH_P_ALL, ETH_P_TEST, Sll, bound, find, sendto_ll, test_frame};

const IFLA_STATS: u16 = 7;
const IFLA_CARRIER: u16 = 33;
const SOCK_RAW: i32 = 3;

pub fn run_tests() {
    in_netns(b"LINK_TX_COUNT", count);
    in_netns(b"LINK_TX_NO_CARRIER", no_carrier);
}

/// rtnl_link_stats' tx_packets and tx_bytes of link `idx`
fn sent(nl: &mut Nl, idx: u32) -> (u32, u32) {
    let seq = nl.send(&mut Req::new(RTM_GETLINK, 0, &ifinfo(idx, 0, 0)));
    let buf = &mut *rxbuf();
    let n = nl.recv(buf, 0).max(0) as usize;
    let mut v = (0, 0);
    each_msg(&buf[..n], &mut |m| {
        if m.seq == seq
            && m.ty == RTM_NEWLINK
            && let Some(a) = m.attr(16, IFLA_STATS)
        {
            let at = |o: usize| u32::from_ne_bytes([a[o], a[o + 1], a[o + 2], a[o + 3]]);
            v = (at(4), at(12));
        }
    });
    v
}

/// What `n` frames of `len` bytes sent on `idx` add to its counters; the
/// result of the last send
fn send(nl: &mut Nl, idx: u32, n: u32, len: usize) -> (i64, u32, u32) {
    let tx = bound(SOCK_RAW, ETH_P_TEST, idx as i32);
    let to = Sll::new(ETH_P_TEST, idx as i32);
    let before = sent(nl, idx);
    let mut f = [0u8; 1514];
    let mut r = 0;
    for _ in 0..n {
        r = sendto_ll(tx, test_frame(&mut f, 1, len), &to, 20);
    }
    let after = sent(nl, idx);
    sys_close(tx as u64);
    (r, after.0 - before.0, after.1 - before.1)
}

/// dummy and veth count each frame with its length, lo without its
/// Ethernet header
fn count(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return false;
    };
    t.eq(b"dummy", create_dummy_req(&mut nl, b"tc0\0"), 0);
    let r = create_veth_req(&mut nl, b"tc1\0", b"tc2\0", None);
    t.eq(b"veth", r, 0);
    for dev in [&b"tc2\0"[..], b"tc1\0", b"tc0\0", b"lo\0"] {
        let i = index(&mut nl, dev);
        t.eq(b"up", set_flags(&mut nl, i, IFF_UP, IFF_UP), 0);
    }
    for (dev, len) in [(&b"tc0\0"[..], 100), (b"tc1\0", 100), (b"lo\0", 86)] {
        let i = index(&mut nl, dev);
        // Linux's IPv6 may send of its own accord: not every time
        let (r, packets, bytes) = (0..5)
            .map(|_| send(&mut nl, i, 3, 100))
            .find(|s| s.1 == 3)
            .unwrap_or_default();
        t.eq(b"sent", r, 100);
        t.eq(b"packets", i64::from(packets), 3);
        t.eq(b"bytes", i64::from(bytes), 3 * len);
    }
    !t.failed()
}

/// Set the carrier of dummy `idx`, and wait until what follows is done
/// (linkwatch: at most once a second)
fn set_carrier(nl: &mut Nl, idx: u32, on: bool) -> i64 {
    let mut r = Req::new(RTM_NEWLINK, 0, &ifinfo(idx, 0, 0));
    r.attr(IFLA_CARRIER, &[u8::from(on)]);
    let r = i64::from(nl.ack(&mut r));
    sleep_ms(1500);
    r
}

/// A device that lost its carrier has Linux's noop qdisc, also one that
/// has no queue: the frame is gone, the sender hears of no error, and no
/// tap sees it. With the carrier back frames are sent again.
fn no_carrier(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return false;
    };
    t.eq(b"dummy", create_dummy_req(&mut nl, b"nc0\0"), 0);
    let i = index(&mut nl, b"nc0\0");
    t.eq(b"up", set_flags(&mut nl, i, IFF_UP, IFF_UP), 0);
    t.eq(b"carrier off", set_carrier(&mut nl, i, false), 0);
    let tap = bound(SOCK_RAW, ETH_P_ALL, i as i32);
    let (r, packets, _) = send(&mut nl, i, 3, 100);
    t.eq(b"no error", r, 100);
    t.eq(b"not sent", i64::from(packets), 0);
    let mut buf = [0u8; 256];
    let mine = |f: &[u8], _: &Sll| f.len() == 100;
    t.ok(b"no tap", find(tap, &mut buf, 100, &mine).is_none(), 0);
    t.eq(b"carrier on", set_carrier(&mut nl, i, true), 0);
    let (r, packets, _) = send(&mut nl, i, 3, 100);
    t.eq(b"sent", r, 100);
    t.ok(b"counted", packets >= 3, i64::from(packets));
    let got = find(tap, &mut buf, 1000, &mine);
    t.ok(b"tap", got.is_some(), 0);
    sys_close(tap as u64);
    !t.failed()
}
