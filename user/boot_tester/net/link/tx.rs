//! What becomes of a frame handed to a device: counted once it is sent

use hk_syscall::sys_close;

use super::{index, set_flags};
use crate::harness::T;
use crate::net::nl::*;
use crate::net::packet::{ETH_P_TEST, Sll, bound, sendto_ll, test_frame};
use crate::net::rtnl_ack::in_netns;
use crate::net::vdev::{create_dummy_req, create_veth_req};

const IFLA_STATS: u16 = 7;
const SOCK_RAW: i32 = 3;

pub fn run_tests() {
    in_netns(b"LINK_TX_COUNT", count);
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

/// lo, dummy and veth count each frame with its length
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
    for dev in [&b"tc0\0"[..], b"tc1\0", b"lo\0"] {
        let i = index(&mut nl, dev);
        // Linux's IPv6 may send of its own accord: not every time
        let (r, packets, bytes) = (0..5)
            .map(|_| send(&mut nl, i, 3, 100))
            .find(|s| s.1 == 3)
            .unwrap_or_default();
        t.eq(b"sent", r, 100);
        t.eq(b"packets", i64::from(packets), 3);
        t.eq(b"bytes", i64::from(bytes), 300);
    }
    !t.failed()
}
