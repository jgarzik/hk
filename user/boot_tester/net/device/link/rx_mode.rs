//! Which frames a device takes besides those to its own address (Linux
//! ndo_set_rx_mode): packet sockets' unicast and multicast memberships,
//! and what the filter of the machine's network card lets through

use crate::helpers::sleep_ms;
use hk_syscall::{
    Opt, PACKET_ADD_MEMBERSHIP as ADD, PACKET_DROP_MEMBERSHIP as DROP, sys_close, sys_setsockopt,
};

use super::{index, link_u32};
use crate::harness::T;
use crate::helpers::skip;
use crate::net::device::vdev::create_dummy_req;
use crate::net::ipv4::ip::mac_of;
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::*;
use crate::net::packet::raw::{Sll, bound, find, sendto_ll};

const IFLA_PROMISCUITY: u16 = 30;
const MULTICAST: u16 = 0;
const PROMISC: u16 = 1;
const ALLMULTI: u16 = 2;
const UNICAST: u16 = 3;
const ETH_P_ARP: u16 = 0x0806;
const SOCK_RAW: i32 = 3;
const EINVAL: i64 = -22;

pub fn run_tests() {
    in_netns(b"RX_ADDR_MEMBERS", members);
}

/// Those that set up eth0, after the tests that want it untouched
pub fn run_eth_tests() {
    match net_setup_eth0() {
        Ok(eth) => filter(eth),
        Err(e) => skip(b"RX_FILTER", e.as_bytes()),
    }
}

fn member(fd: i32, opt: Opt, idx: u32, ty: u16, addr: &[u8]) -> i64 {
    let mut m = [0u8; 16];
    m[..4].copy_from_slice(&idx.to_ne_bytes());
    m[4..6].copy_from_slice(&ty.to_ne_bytes());
    m[6..8].copy_from_slice(&(addr.len() as u16).to_ne_bytes());
    m[8..8 + addr.len()].copy_from_slice(addr);
    sys_setsockopt(fd, opt, &m)
}

/// A device that cannot filter by a list of unicast addresses is
/// promiscuous while it has any and is up (Linux __dev_set_rx_mode)
fn members(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return false;
    };
    t.eq(b"create", create_dummy_req(&mut nl, b"rx0\0"), 0);
    let idx = index(&mut nl, b"rx0\0");
    let count = |nl: &mut Nl| link_u32(nl, idx, IFLA_PROMISCUITY);
    let fd = bound(SOCK_RAW, ETH_P_ARP, idx as i32);
    let (a, b) = ([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
    t.eq(b"short uc", member(fd, ADD, idx, UNICAST, &a[..5]), EINVAL);
    t.eq(b"short mc", member(fd, ADD, idx, MULTICAST, &[]), EINVAL);
    t.eq(b"not kept", member(fd, DROP, idx, UNICAST, &a[..5]), 0);
    t.eq(b"add", member(fd, ADD, idx, UNICAST, &a), 0);
    t.eq(b"down", count(&mut nl), 0);
    t.eq(b"up", i64::from(set_link_up(&mut nl, idx, true)), 0);
    t.eq(b"one", count(&mut nl), 1);
    t.eq(b"add 2", member(fd, ADD, idx, UNICAST, &b), 0);
    t.eq(b"two", count(&mut nl), 1);
    t.eq(b"drop", member(fd, DROP, idx, UNICAST, &a), 0);
    t.eq(b"one left", count(&mut nl), 1);
    let mc = [1, 0, 0x5e, 1, 2, 3];
    t.eq(b"group", member(fd, ADD, idx, MULTICAST, &mc), 0);
    // Closing the socket ends its memberships
    let fd2 = bound(SOCK_RAW, ETH_P_ARP, idx as i32);
    t.eq(b"other", member(fd2, ADD, idx, MULTICAST, &mc), 0);
    sys_close(fd as u64);
    t.eq(b"closed", count(&mut nl), 0);
    sys_close(fd2 as u64);
    !t.failed()
}

/// Asks slirp for its address, which it answers to the asking one
struct Asker {
    fd: i32,
    idx: u32,
    /// The card's own address
    own: [u8; 6],
    /// The last byte of the IP address that asked last
    ip: u8,
}

impl Asker {
    fn ask(&self, me: [u8; 6]) {
        let mut f = [0u8; 42];
        f[..6].fill(0xff);
        f[6..12].copy_from_slice(&me);
        f[12..22].copy_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
        f[22..28].copy_from_slice(&me);
        f[28..32].copy_from_slice(&[10, 0, 2, self.ip]);
        f[38..42].copy_from_slice(&[10, 0, 2, 2]);
        sendto_ll(self.fd, &f, &Sll::new(ETH_P_ARP, self.idx as i32), 20);
    }

    /// Whether an answer to `me` gets through the card within `tries`.
    /// The card's own address asks next: when it has its answer, the one
    /// before it was dropped. No fixed time would tell, as QEMU's e1000
    /// holds frames back after a change of its filter. Each try asks for
    /// another IP address, so that a late answer is not taken for its.
    fn answered(&mut self, me: [u8; 6], tries: u32) -> i64 {
        let mut b = [0u8; 128];
        for _ in 0..tries {
            self.ip += 1;
            self.ask(me);
            self.ask(self.own);
            let ip = self.ip;
            let own = self.own;
            let r = find(self.fd, &mut b, 5000, &|p, _| {
                (p[..6] == me || p[..6] == own) && p[21] == 2 && p[38..42] == [10, 0, 2, ip]
            });
            match r {
                None => return -1,
                Some(_) if b[..6] == me => return 1,
                Some(_) => sleep_ms(20),
            }
        }
        0
    }
}

/// The card itself drops frames for others: those to a foreign unicast
/// address or a group nobody joined, until a membership asks for them
fn filter(idx: u32) {
    let mut t = T::new(b"RX_FILTER");
    let Some(own) = Nl::open().and_then(|mut nl| mac_of(&mut nl, idx)) else {
        t.ok(b"own address", false, 0);
        return t.done();
    };
    let rx = bound(SOCK_RAW, ETH_P_ARP, idx as i32);
    let mut a = Asker {
        fd: rx,
        idx,
        own,
        ip: 100,
    };
    // The last two bytes of each differ from those of 224.0.0.1, which the
    // device has joined: QEMU's e1000 looks unicast addresses up in the
    // multicast hash table, too
    let (uc, mc) = ([2, 0, 0, 0x77, 0x12, 0x34], [1, 0, 0x5e, 0x7f, 0x77, 1]);
    for (before, what, me, ty) in [
        (&b"before unicast"[..], &b"unicast"[..], uc, UNICAST),
        (b"before promiscuous", b"promiscuous", uc, PROMISC),
        (b"before group", b"group", mc, MULTICAST),
        (b"before all groups", b"all groups", mc, ALLMULTI),
    ] {
        t.eq(before, a.answered(me, 1), 0);
        let addr: &[u8] = match ty {
            UNICAST | MULTICAST => &me,
            _ => &[],
        };
        t.eq(what, member(rx, ADD, idx, ty, addr), 0);
        t.eq(what, a.answered(me, 5), 1);
        t.eq(what, member(rx, DROP, idx, ty, addr), 0);
        // Linux may set the filter from a work item
        sleep_ms(100);
    }
    t.eq(b"at the end", a.answered(uc, 1), 0);
    sys_close(rx as u64);
    t.done();
}
