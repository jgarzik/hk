//! A carrier change is put into effect by linkwatch: announced for a
//! device that is up only (Linux linkwatch_do_dev), and its ARP entries
//! go unless they are permanent, externally validated or
//! arp_evict_nocarrier is off (Linux arp_netdev_event, neigh_flush_dev)

use hk_syscall::{sys_fork, sys_kill};

use super::{drain, index, listener, set_flags};
use crate::harness::{T, pass};
use crate::helpers::{host_mode, linux_at_least, read_file, skip};
use crate::net::device::vdev::{
    create_dummy_req, create_veth_req, del_link_by_index, get_link_by_name,
};
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::*;
use crate::net::routing::neigh::{NDA_DST, NDA_FLAGS_EXT, NDA_LLADDR, ndmsg};
use crate::net::routing::neigh_nl::{add, get};
use crate::net::tcp::xfer::wait_child;
use crate::proc::sysctl::write_file;

/// Linkwatch announces carrier changes at most once a second
const LINKWATCH_MS: i32 = 1500;
const NLM_F_REPLACE: u16 = 0x100;
const NUD_REACHABLE: u16 = 0x02;
const NUD_STALE: u16 = 0x04;
const NUD_PERMANENT: u16 = 0x80;
const NTF_EXT_EXT_VALIDATED: u32 = 4;

pub fn run_tests() {
    in_netns(b"LINK_CARRIER_DOWN", carrier_down);
    in_netns(b"LINK_CARRIER_ARP", carrier_arp);
    const SYNC: &[u8] = b"LINK_CARRIER_SYNC";
    if host_mode() && !linux_at_least(6, 15) {
        skip(SYNC, b"Linux before 6.15 reports it at once");
    } else {
        in_netns(SYNC, carrier_sync);
    }
    // Not in a namespace of its own: /sys shows this one's devices
    let t = carrier_gone();
    if !t.failed() {
        pass(CARRIER_GONE);
    }
}

const CARRIER_GONE: &[u8] = b"LINK_CARRIER_GONE";

/// A device goes while its sysfs `carrier` is read: the read waits for
/// RTNL, under which the removal waits for reads to end (Linux
/// sysfs_rtnl_lock)
fn carrier_gone() -> T {
    let mut t = T::new(CARRIER_GONE);
    let pid = sys_fork();
    if pid == 0 {
        let mut b = [0u8; 8];
        loop {
            read_file(c"/sys/class/net/cg0/carrier", &mut b);
        }
    }
    t.ok(b"fork", pid > 0, pid);
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return t;
    };
    let mut b = [0u8; 8];
    for round in 0..50 {
        t.eq(b"create", create_dummy_req(&mut nl, b"cg0\0"), 0);
        let i = index(&mut nl, b"cg0\0");
        let n = read_file(c"/sys/class/net/cg0/carrier", &mut b);
        t.eq(b"nothing while down", n, 0);
        t.eq(b"up", set_flags(&mut nl, i, IFF_UP, IFF_UP), 0);
        let n = read_file(c"/sys/class/net/cg0/carrier", &mut b);
        t.ok(b"carrier", n == 2 && b[0] == b'1', n);
        t.ok(b"delete", del_link_by_index(&mut nl, i) == 0, round);
    }
    if pid > 0 {
        sys_kill(pid, 9);
        wait_child(pid);
    }
    t
}

/// A carrier that RTM_GETLINK reports is one that frames are sent on:
/// linkwatch, which activates the device, ran (Linux rtnl_getlink, since
/// 6.15)
fn carrier_sync(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return false;
    };
    let r = create_veth_req(&mut nl, b"cs0\0", b"cs1\0", None);
    t.eq(b"create", r, 0);
    let (a, b) = (index(&mut nl, b"cs0\0"), index(&mut nl, b"cs1\0"));
    t.eq(b"up a", set_flags(&mut nl, a, IFF_UP, IFF_UP), 0);
    for round in 0..40 {
        t.eq(b"up b", set_flags(&mut nl, b, IFF_UP, IFF_UP), 0);
        let q = get_link_by_name(&mut nl, b"cs0\0");
        let up = q.is_ok_and(|q| q.flags & IFF_LOWER_UP != 0 && q.operstate == IF_OPER_UP);
        t.ok(b"in effect", up, round);
        t.eq(b"down b", set_flags(&mut nl, b, 0, IFF_UP), 0);
    }
    !t.failed()
}

fn carrier_down(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let (Some(mut nl), Some(ev)) = (Nl::open(), listener(&[RTNLGRP_LINK])) else {
        t.ok(b"open", false, 0);
        return false;
    };
    let r = create_veth_req(&mut nl, b"cd0\0", b"cd1\0", None);
    t.eq(b"create", r, 0);
    let (a, b) = (index(&mut nl, b"cd0\0"), index(&mut nl, b"cd1\0"));
    t.eq(b"up a", set_flags(&mut nl, a, IFF_UP, IFF_UP), 0);
    t.eq(b"up b", set_flags(&mut nl, b, IFF_UP, IFF_UP), 0);
    drain(&ev, LINKWATCH_MS, &mut |_| {});
    // Both ends lose the carrier; only the one still up says so
    t.eq(b"down b", set_flags(&mut nl, b, 0, IFF_UP), 0);
    let (mut na, mut nb, mut fa) = (0, 0, IFF_LOWER_UP);
    drain(&ev, LINKWATCH_MS, &mut |m| {
        if m.ty != RTM_NEWLINK {
            return;
        }
        if m.u32_at(4) == a {
            na += 1;
            fa = m.u32_at(8);
        } else if m.u32_at(4) == b {
            nb += 1;
        }
    });
    t.eq(b"b announced once", nb, 1);
    t.eq(b"a announced once", na, 1);
    t.ok(b"a lost it", fa & IFF_LOWER_UP == 0, i64::from(fa));
    // The state of the one that is down is kept up to date all the same
    t.eq(b"up b again", set_flags(&mut nl, b, IFF_UP, IFF_UP), 0);
    drain(&ev, LINKWATCH_MS, &mut |_| {});
    for n in [b"cd0\0", b"cd1\0"] {
        let s = get_link_by_name(&mut nl, n).map_or(0, |q| q.operstate);
        t.eq(b"operstate up", i64::from(s), i64::from(IF_OPER_UP));
    }
    !t.failed()
}

/// Take the carrier of link `a` away through its peer `b` and wait for
/// the announcement; false if there was none
fn lose_carrier(nl: &mut Nl, ev: &Nl, a: u32, b: u32) -> bool {
    set_flags(nl, a, IFF_UP, IFF_UP);
    set_flags(nl, b, IFF_UP, IFF_UP);
    drain(ev, LINKWATCH_MS, &mut |_| {});
    set_flags(nl, b, 0, IFF_UP);
    let mut lost = false;
    drain(ev, LINKWATCH_MS, &mut |m| {
        lost |= m.ty == RTM_NEWLINK && m.u32_at(4) == a && m.u32_at(8) & IFF_LOWER_UP == 0;
    });
    lost
}

/// Add `ip` on `idx` as NTF_EXT_EXT_VALIDATED (newer than Linux 6.8)
fn add_validated(nl: &mut Nl, idx: u32, ip: [u8; 4]) -> i64 {
    let flags = NLM_F_CREATE | NLM_F_REPLACE;
    let mut r = Req::new(RTM_NEWNEIGH, flags, &ndmsg(AF_INET, idx, NUD_STALE));
    r.attr(NDA_DST, &ip);
    r.attr(NDA_LLADDR, &[2, 0, 0, 0, 0, 4]);
    r.attr(NDA_FLAGS_EXT, &NTF_EXT_EXT_VALIDATED.to_ne_bytes());
    i64::from(nl.ack(&mut r))
}

fn carrier_arp(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let (Some(mut nl), Some(ev)) = (Nl::open(), listener(&[RTNLGRP_LINK])) else {
        t.ok(b"open", false, 0);
        return false;
    };
    let r = create_veth_req(&mut nl, b"ca0\0", b"ca1\0", None);
    t.eq(b"create", r, 0);
    let (a, b) = (index(&mut nl, b"ca0\0"), index(&mut nl, b"ca1\0"));
    t.eq(b"up a", set_flags(&mut nl, a, IFF_UP, IFF_UP), 0);
    t.eq(b"up b", set_flags(&mut nl, b, IFF_UP, IFF_UP), 0);
    let (dynamic, fixed) = ([10, 9, 2, 2], [10, 9, 2, 3]);
    let ll = Some([2, 0, 0, 0, 0, 2]);
    let new = NLM_F_CREATE | NLM_F_REPLACE;
    for (ip, state) in [(dynamic, NUD_REACHABLE), (fixed, NUD_PERMANENT)] {
        t.eq(b"add", add(&mut nl, a, new, (state, 0), ip, ll, 0), 0);
    }
    let validated = [10, 9, 2, 4];
    if !host_mode() {
        t.eq(b"validated", add_validated(&mut nl, a, validated), 0);
    }
    t.ok(b"carrier lost", lose_carrier(&mut nl, &ev, a, b), 0);
    if !host_mode() {
        let r = get(&mut nl, a, 0, validated);
        t.ok(b"validated kept", r.is_ok(), 0);
    }
    t.ok(b"dynamic gone", get(&mut nl, a, 0, dynamic).is_err(), 0);
    t.ok(b"permanent kept", get(&mut nl, a, 0, fixed).is_ok(), 0);

    let path = c"/proc/sys/net/ipv4/conf/ca0/arp_evict_nocarrier";
    t.ok(b"evict off", write_file(path, b"0") > 0, 0);
    let r = add(&mut nl, a, new, (NUD_REACHABLE, 0), dynamic, ll, 0);
    t.eq(b"add again", r, 0);
    t.ok(b"lost again", lose_carrier(&mut nl, &ev, a, b), 0);
    t.ok(b"dynamic kept", get(&mut nl, a, 0, dynamic).is_ok(), 0);
    !t.failed()
}
