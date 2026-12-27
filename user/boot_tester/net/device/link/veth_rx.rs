//! What a veth end does to a frame it hands to its peer (Linux
//! __dev_forward_skb): nothing over the peer's MTU gets through, and the
//! packet mark does not leave the namespace

use hk_syscall::sys_attach_filter;
use hk_syscall::{
    CLONE_NEWNET, SO_MARK, sys_close, sys_exit, sys_fork, sys_pipe2, sys_read, sys_setsockopt,
    sys_unshare, sys_write,
};

use super::{index, set_flags};
use crate::harness::T;
use crate::helpers::sleep_ms;
use crate::net::device::vdev::{create_veth_req, get_link_by_name};
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::*;
use crate::net::packet::raw::{ETH_P_TEST, Sll, bound, find, insns, sendto_ll, test_frame};
use crate::net::tcp::xfer::wait_child;

const IFLA_STATS: u16 = 7;
const SOCK_RAW: i32 = 3;

/// Wait for linkwatch to activate `name` after its peer came up (Linux
/// `linkwatch_do_dev` -> `dev_activate`, replacing the `noop_qdisc`).
/// On hk and Linux 6.15+, the first `RTM_GETLINK` invokes `linkwatch_sync_dev`
/// synchronously; on older kernels (e.g. Linux 6.8), polling until
/// `IFF_LOWER_UP` and `IF_OPER_UP` waits for `linkwatch_work` to run.
fn wait_carrier(nl: &mut Nl, name: &[u8]) -> bool {
    for _ in 0..100 {
        if let Ok(q) = get_link_by_name(nl, name)
            && q.flags & IFF_LOWER_UP != 0
            && q.operstate == IF_OPER_UP
        {
            return true;
        }
        sleep_ms(10);
    }
    false
}

pub fn run_tests() {
    in_netns(b"VETH_PEER_MTU", peer_mtu);
    in_netns(b"VETH_MARK", mark);
}

/// rtnl_link_stats.tx_dropped of link `idx`
fn tx_dropped(nl: &mut Nl, idx: u32) -> i64 {
    let seq = nl.send(&mut Req::new(RTM_GETLINK, 0, &ifinfo(idx, 0, 0)));
    let buf = &mut *rxbuf();
    let n = nl.recv(buf, 0);
    let mut v = -1;
    if n > 0 {
        each_msg(&buf[..n as usize], &mut |m| {
            if m.seq == seq && m.ty == RTM_NEWLINK {
                v = m.attr(16, IFLA_STATS).map_or(-1, |a| {
                    i64::from(u32::from_ne_bytes([a[28], a[29], a[30], a[31]]))
                });
            }
        });
    }
    v
}

fn peer_mtu(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return false;
    };
    let r = create_veth_req(&mut nl, b"vm0\0", b"vm1\0", None);
    t.eq(b"create", r, 0);
    let (a, b) = (index(&mut nl, b"vm0\0"), index(&mut nl, b"vm1\0"));
    let mut m = Req::new(RTM_NEWLINK, 0, &ifinfo(b, 0, 0));
    m.u32(IFLA_MTU, 1000);
    t.eq(b"mtu", i64::from(nl.ack(&mut m)), 0);
    t.eq(b"up a", set_flags(&mut nl, a, IFF_UP, IFF_UP), 0);
    t.eq(b"up b", set_flags(&mut nl, b, IFF_UP, IFF_UP), 0);
    t.ok(b"carrier a", wait_carrier(&mut nl, b"vm0\0"), 0);
    let tx = bound(SOCK_RAW, ETH_P_TEST, a as i32);
    let rx = bound(SOCK_RAW, ETH_P_TEST, b as i32);
    let to = Sll::new(ETH_P_TEST, a as i32);
    let before = tx_dropped(&mut nl, a);
    let mut f = [0u8; 1514];
    let mut buf = [0u8; 1600];
    // MTU + Ethernet header + VLAN header pass; one byte more does not
    for (len, tag) in [(1019usize, 1u8), (1500, 2), (1018, 3)] {
        sendto_ll(tx, test_frame(&mut f, tag, len), &to, 20);
    }
    let got = find(rx, &mut buf, 2000, &|_, _| true);
    t.eq(b"first received", got.map_or(-1, |g| g.0 as i64), 1018);
    t.eq(b"dropped", tx_dropped(&mut nl, a) - before, 2);
    sys_close(tx as u64);
    sys_close(rx as u64);
    !t.failed()
}

/// A marked frame within the namespace keeps the mark; one that left it
/// has none. The receiver's filter passes `want` alone.
fn mark(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return false;
    };
    t.eq(b"same ns", marked(&mut nl, None, 7), 1);
    t.eq(b"same ns, no 0", marked(&mut nl, None, 0), 0);
    let (mut up, mut go) = ([0i32; 2], [0i32; 2]);
    sys_pipe2(&mut up, 0);
    sys_pipe2(&mut go, 0);
    let pid = sys_fork();
    if pid == 0 {
        let mut b = [0u8; 1];
        sys_unshare(CLONE_NEWNET);
        sys_write(up[1] as u64, &b);
        sys_read(go[0] as u64, &mut b);
        let Some(mut nl) = Nl::open() else {
            sys_exit(9);
        };
        let i = index(&mut nl, b"mk1\0");
        set_flags(&mut nl, i, IFF_UP, IFF_UP);
        let rx = filtered(i, 0);
        sys_write(up[1] as u64, &b);
        let mut buf = [0u8; 128];
        let got = find(rx, &mut buf, 3000, &|_, _| true);
        sys_exit(if got.is_some() { 0 } else { 1 });
    }
    let mut b = [0u8; 1];
    sys_read(up[0] as u64, &mut b);
    let r = create_veth_req(&mut nl, b"mk0\0", b"mk1\0", Some(pid as u32));
    t.eq(b"create", r, 0);
    let a = index(&mut nl, b"mk0\0");
    t.eq(b"up", set_flags(&mut nl, a, IFF_UP, IFF_UP), 0);
    sys_write(go[1] as u64, &b);
    sys_read(up[0] as u64, &mut b);
    t.ok(b"carrier a", wait_carrier(&mut nl, b"mk0\0"), 0);
    send_marked(a, 7);
    t.eq(b"other ns", i64::from(wait_child(pid) >> 8), 0);
    for fd in up.iter().chain(&go) {
        sys_close(*fd as u64);
    }
    !t.failed()
}

/// A packet socket on link `idx` that passes frames marked `want`
fn filtered(idx: u32, want: u32) -> i32 {
    let fd = bound(SOCK_RAW, ETH_P_TEST, idx as i32);

    let p = insns([
        // ld [SKF_AD_OFF + SKF_AD_MARK]
        (0x20, 0, 0, 0xffff_f000 + 20),
        (0x15, 0, 1, want),
        (0x06, 0, 0, 0xffff),
        (0x06, 0, 0, 0),
    ]);
    sys_attach_filter(fd, &p);
    fd
}

/// Send a test frame marked `mark` on link `idx`
fn send_marked(idx: u32, mark: u32) {
    let tx = bound(SOCK_RAW, ETH_P_TEST, idx as i32);

    sys_setsockopt(tx, SO_MARK, &mark);
    let mut f = [0u8; 64];
    let to = Sll::new(ETH_P_TEST, idx as i32);
    sendto_ll(tx, test_frame(&mut f, 9, 60), &to, 20);
    sys_close(tx as u64);
}

/// Frames marked 7 sent over a pair in this namespace that reach a
/// receiver passing only `want`
fn marked(nl: &mut Nl, pid: Option<u32>, want: u32) -> i64 {
    if index(nl, b"ms0\0") == 0 {
        create_veth_req(nl, b"ms0\0", b"ms1\0", pid);
    }
    let (a, b) = (index(nl, b"ms0\0"), index(nl, b"ms1\0"));
    set_flags(nl, a, IFF_UP, IFF_UP);
    set_flags(nl, b, IFF_UP, IFF_UP);
    if !wait_carrier(nl, b"ms0\0") {
        return -1;
    }
    let rx = filtered(b, want);
    send_marked(a, 7);
    let mut buf = [0u8; 128];
    let got = find(rx, &mut buf, 500, &|_, _| true);
    sys_close(rx as u64);
    i64::from(got.is_some())
}
