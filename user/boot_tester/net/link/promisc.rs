//! Promiscuity: the administrator's IFF_PROMISC is one user of it beside
//! the packet sockets' memberships (Linux dev->gflags and
//! dev->promiscuity); /sys flags show the device's own flags

use hk_syscall::{sys_close, sys_setsockopt};

use super::{drain, index, link_u32, listener, set_flags};
use crate::harness::T;
use crate::net::nl::*;
use crate::net::packet::{ETH_P_ALL, SOL_PACKET, bound};
use crate::net::rtnl_ack::in_netns;
use crate::net::vdev::{create_dummy_req, get_link_by_name};

const IFF_PROMISC: u32 = 1 << 8;
const IFF_ALLMULTI: u32 = 1 << 9;
const IFLA_PROMISCUITY: u16 = 30;
const PACKET_ADD_MEMBERSHIP: i32 = 1;
const PACKET_DROP_MEMBERSHIP: i32 = 2;
const PACKET_MR_PROMISC: u16 = 1;

pub fn run_tests() {
    in_netns(b"LINK_PROMISC", promisc);
    test_sysfs_flags();
}

fn member(fd: i32, opt: i32, idx: u32) -> i64 {
    let mut m = [0u8; 16];
    m[..4].copy_from_slice(&idx.to_ne_bytes());
    m[4..6].copy_from_slice(&PACKET_MR_PROMISC.to_ne_bytes());
    sys_setsockopt(fd, SOL_PACKET, opt, m.as_ptr(), 16)
}

fn promisc(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let (Some(mut nl), Some(ev)) = (Nl::open(), listener(&[RTNLGRP_LINK])) else {
        t.ok(b"open", false, 0);
        return false;
    };
    t.eq(b"create", create_dummy_req(&mut nl, b"pr0\0"), 0);
    let idx = index(&mut nl, b"pr0\0");
    let count = |nl: &mut Nl| link_u32(nl, idx, IFLA_PROMISCUITY);
    let flag = |nl: &mut Nl| {
        get_link_by_name(nl, b"pr0\0").map_or(-1, |q| i64::from(q.flags & IFF_PROMISC))
    };
    t.eq(b"none", count(&mut nl), 0);

    // A membership alone: counted, announced, not the admin's flag
    let fd = bound(3, ETH_P_ALL, idx as i32);
    drain(&ev, 200, &mut |_| {});
    t.eq(b"member", member(fd, PACKET_ADD_MEMBERSHIP, idx), 0);
    t.eq(b"member count", count(&mut nl), 1);
    t.eq(b"member flag", flag(&mut nl), 0);
    let mut change = -1;
    drain(&ev, 300, &mut |m| {
        if m.ty == RTM_NEWLINK && m.u32_at(4) == idx {
            change = i64::from(m.u32_at(12));
        }
    });
    t.eq(b"member announced", change, i64::from(IFF_PROMISC));

    // The admin's flag is one more user, set twice or not
    for _ in 0..2 {
        let r = set_flags(&mut nl, idx, IFF_PROMISC, IFF_PROMISC);
        t.eq(b"set", r, 0);
        t.eq(b"both count", count(&mut nl), 2);
        t.eq(b"both flag", flag(&mut nl), i64::from(IFF_PROMISC));
    }
    t.eq(b"drop", member(fd, PACKET_DROP_MEMBERSHIP, idx), 0);
    t.eq(b"admin count", count(&mut nl), 1);
    t.eq(b"admin flag", flag(&mut nl), i64::from(IFF_PROMISC));
    t.eq(b"clear", set_flags(&mut nl, idx, 0, IFF_PROMISC), 0);
    t.eq(b"cleared count", count(&mut nl), 0);
    t.eq(b"cleared flag", flag(&mut nl), 0);

    // Allmulti is kept apart
    let r = set_flags(&mut nl, idx, IFF_ALLMULTI, IFF_ALLMULTI);
    t.eq(b"allmulti", r, 0);
    let f = get_link_by_name(&mut nl, b"pr0\0").map_or(0, |q| q.flags);
    t.eq(
        b"allmulti flag",
        i64::from(f & (IFF_ALLMULTI | IFF_PROMISC)),
        i64::from(IFF_ALLMULTI),
    );
    t.eq(b"allmulti count", count(&mut nl), 0);
    sys_close(fd as u64);
    !t.failed()
}

/// /sys/class/net/DEV/flags is dev->flags: promiscuity whoever asked for
/// it, and none of the state netlink adds (IFF_RUNNING, IFF_LOWER_UP)
fn test_sysfs_flags() {
    let mut t = T::new(b"LINK_SYSFS_FLAGS");
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        t.done();
        return;
    };
    t.eq(b"create", create_dummy_req(&mut nl, b"pr1\0"), 0);
    let idx = index(&mut nl, b"pr1\0");
    t.eq(b"up", i64::from(set_link_up(&mut nl, idx, true)), 0);
    let fd = bound(3, ETH_P_ALL, idx as i32);
    t.eq(b"member", member(fd, PACKET_ADD_MEMBERSHIP, idx), 0);
    let mut b = [0u8; 32];
    let n = crate::proc::sysctl::read_file(b"/sys/class/net/pr1/flags\0", &mut b);
    // IFF_UP | IFF_BROADCAST | IFF_NOARP | IFF_PROMISC
    t.ok(b"flags", b.starts_with(b"0x183\n"), n);
    sys_close(fd as u64);
    let r = nl.ack(&mut Req::new(17, 0, &ifinfo(idx, 0, 0)));
    t.eq(b"delete", i64::from(r), 0);
    t.done();
}
