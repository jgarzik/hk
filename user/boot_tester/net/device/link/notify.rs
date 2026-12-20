//! The link's own announcement comes before what its change causes
//! (Linux __dev_notify_flags), and a new link is announced once with its
//! flags (rtnl_configure_link)

use super::{drain, index, listener};
use crate::harness::T;
use crate::net::device::vdev::create_dummy_req;
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::*;

const RTNLGRP_IPV4_ROUTE: i32 = 7;
const IFLA_LINKINFO: u16 = 18;

pub fn run_tests() {
    in_netns(b"LINK_UP_ORDER", up_order);
    in_netns(b"LINK_CREATE_UP", create_up);
}

fn up_order(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let groups = [RTNLGRP_LINK, RTNLGRP_IPV4_ROUTE];
    let (Some(mut nl), Some(ev)) = (Nl::open(), listener(&groups)) else {
        t.ok(b"open", false, 0);
        return false;
    };
    t.eq(b"create", create_dummy_req(&mut nl, b"uo0\0"), 0);
    let idx = index(&mut nl, b"uo0\0");
    let r = addr(&mut nl, true, idx, [10, 9, 1, 1], 24, 0);
    t.eq(b"addr", i64::from(r), 0);
    drain(&ev, 200, &mut |_| {});
    t.eq(b"up", i64::from(set_link_up(&mut nl, idx, true)), 0);
    let (mut n, mut link, mut route, mut change) = (0i64, -1, -1, 0);
    drain(&ev, 300, &mut |m| {
        if m.ty == RTM_NEWLINK && m.u32_at(4) == idx && m.u32_at(8) & IFF_UP != 0 && link < 0 {
            link = n;
            change = m.u32_at(12);
        }
        if m.ty == RTM_NEWROUTE && route < 0 {
            route = n;
        }
        n += 1;
    });
    t.ok(b"link announced", link >= 0, link);
    t.ok(b"route announced", route >= 0, route);
    t.ok(b"link first", link < route, route);
    t.eq(b"change mask", i64::from(change), i64::from(IFF_UP));
    !t.failed()
}

fn create_up(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let (Some(mut nl), Some(ev)) = (Nl::open(), listener(&[RTNLGRP_LINK])) else {
        t.ok(b"open", false, 0);
        return false;
    };
    // IFLA_INFO_KIND "dummy"
    let info = *b"\x0a\0\x01\0dummy\0\0\0";
    let mut r = Req::new(
        RTM_NEWLINK,
        NLM_F_CREATE | NLM_F_EXCL,
        &ifinfo(0, IFF_UP, IFF_UP),
    );
    r.attr(IFLA_IFNAME, b"cu0\0")
        .attr(IFLA_LINKINFO | 1 << 15, &info);
    t.eq(b"create", i64::from(nl.ack(&mut r)), 0);
    let idx = index(&mut nl, b"cu0\0");
    let (mut n, mut flags, mut change) = (0, 0, 0);
    drain(&ev, 300, &mut |m| {
        if m.ty == RTM_NEWLINK && m.u32_at(4) == idx {
            n += 1;
            flags = m.u32_at(8);
            change = m.u32_at(12);
        }
    });
    t.eq(b"announced once", n, 1);
    t.ok(b"up", flags & IFF_UP != 0, i64::from(flags));
    t.eq(b"change mask", i64::from(change), i64::from(u32::MAX));
    !t.failed()
}
