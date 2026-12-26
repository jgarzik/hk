//! IPv6 routes of one prefix and metric (hk and Linux: fib6_add_rt2node,
//! rt6_duplicate_nexthop). Two devices in a network namespace of the
//! test's own, the ends of a veth pair.
//!
//! - FIB6_PER_DEV: the routes the kernel makes for a device are that
//!   device's: fe80::/64, ff00::/8 and an address's prefix stay on one
//!   device when another gets them, and when the other goes down; an
//!   address's local route has metric 0
//! - FIB6_SIBLING: a route to a prefix through another device stands
//!   beside the first unless NLM_F_EXCL is set; one through the same
//!   device is a duplicate; NLM_F_REPLACE takes the place of one route

use crate::harness::T;
use crate::helpers::sleep_ms;
use crate::net::device::vdev::{create_veth_req, ensure_vdev_modules, get_link_by_name};
use crate::net::ipv6::add_addr6;
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::*;

const RTA_PRIORITY: u16 = 6;
const RTA_TABLE: u16 = 15;
const NLM_F_REPLACE: u16 = 0x100;
const EEXIST: i64 = -17;
const ENOENT: i64 = -2;

const LINK_LOCAL: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const MULTICAST: [u8; 16] = [0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
/// The prefix both devices get an address of
const NET: [u8; 16] = [0xfd, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
/// The prefix the test routes itself
const FAR: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

pub fn run_tests() {
    crate::helpers::println(b"=== IPv6 FIB Tests ===");
    ensure_vdev_modules();
    in_netns(b"FIB6_PER_DEV", per_dev);
    in_netns(b"FIB6_SIBLING", sibling);
}

/// An IPv6 route as RTM_GETROUTE lists it
pub struct Route6 {
    pub dst: [u8; 16],
    pub dst_len: u8,
    pub gw: [u8; 16],
    pub oif: u32,
    pub metric: Option<u32>,
    pub table: u32,
}

fn addr_of(m: &Msg<'_>, ty: u16) -> [u8; 16] {
    let mut a = [0u8; 16];
    if let Some(b) = m.attr(12, ty)
        && b.len() == 16
    {
        a.copy_from_slice(b);
    }
    a
}

/// How many of the namespace's IPv6 routes `f` picks
pub fn count6(nl: &mut Nl, f: &dyn Fn(&Route6) -> bool) -> i64 {
    let mut n = 0;
    let mut hdr = rtmsg(0, 0, 0, 0, 0);
    hdr[0] = AF_INET6;
    let mut r = Req::new(RTM_GETROUTE, 0, &hdr);
    nl.dump(&mut r, &mut |m| {
        if m.ty != RTM_NEWROUTE || m.body.len() < 12 || m.body[0] != AF_INET6 {
            return;
        }
        let route = Route6 {
            dst: addr_of(m, RTA_DST),
            dst_len: m.body[1],
            gw: addr_of(m, RTA_GATEWAY),
            oif: m.attr_u32(12, RTA_OIF).unwrap_or(0),
            metric: m.attr_u32(12, RTA_PRIORITY),
            table: m.attr_u32(12, RTA_TABLE).unwrap_or(u32::from(m.body[4])),
        };
        n += i64::from(f(&route));
    });
    n
}

/// How many routes to `dst/len` leave through `oif`
pub fn count_dev(nl: &mut Nl, dst: [u8; 16], len: u8, oif: u32) -> i64 {
    count6(nl, &|r| r.dst == dst && r.dst_len == len && r.oif == oif)
}

/// Wait until `f` counts `want`, as long as two seconds: what it
/// counted last
pub fn settle(nl: &mut Nl, want: i64, f: &dyn Fn(&mut Nl) -> i64) -> i64 {
    let mut got = f(nl);
    for _ in 0..40 {
        if got == want {
            break;
        }
        sleep_ms(50);
        got = f(nl);
    }
    got
}

/// Wait for the local route of `addr`, which Linux adds from the
/// address's duplicate detection work: until then nothing sent to the
/// address arrives
pub fn local_route(nl: &mut Nl, addr: [u8; 16]) -> bool {
    settle(nl, 1, &|nl| {
        count6(nl, &|r| r.dst == addr && r.dst_len == 128)
    }) == 1
}

/// The two devices, up, each with its link-local address's route
fn devices(t: &mut T, nl: &mut Nl) -> Option<(u32, u32)> {
    t.eq(b"veth", create_veth_req(nl, b"fa0\0", b"fa1\0", None), 0);
    let a = get_link_by_name(nl, b"fa0\0").ok()?.ifindex;
    let b = get_link_by_name(nl, b"fa1\0").ok()?.ifindex;
    for i in [a, b] {
        t.eq(b"up", set_link_up(nl, i, true).into(), 0);
    }
    settle(nl, 2, &|nl| {
        count_dev(nl, LINK_LOCAL, 64, a) + count_dev(nl, LINK_LOCAL, 64, b)
    });
    Some((a, b))
}

fn per_dev(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let Some((a, b)) = devices(&mut t, &mut nl) else {
        return false;
    };
    for (i, host) in [(a, 1), (b, 2)] {
        let mut addr = NET;
        addr[15] = host;
        t.eq(b"address", add_addr6(&mut nl, i, addr, 64).into(), 0);
    }
    for i in [a, b] {
        t.eq(b"link-local", count_dev(&mut nl, LINK_LOCAL, 64, i), 1);
        t.eq(b"multicast", count_dev(&mut nl, MULTICAST, 8, i), 1);
        t.eq(b"prefix", count_dev(&mut nl, NET, 64, i), 1);
    }
    let mut own = NET;
    own[15] = 1;
    // Linux adds it from the address's duplicate detection work
    let local = settle(&mut nl, 1, &|nl| {
        count6(nl, &|r| {
            r.dst == own && r.dst_len == 128 && r.table == u32::from(RT_TABLE_LOCAL)
        })
    });
    t.eq(b"local route", local, 1);
    let zero = count6(&mut nl, &|r| {
        r.dst == own && r.dst_len == 128 && r.metric == Some(0)
    });
    t.eq(b"local metric", zero, 1);

    t.eq(b"down", set_link_up(&mut nl, a, false).into(), 0);
    t.eq(
        b"down: link-local",
        count_dev(&mut nl, LINK_LOCAL, 64, b),
        1,
    );
    t.eq(b"down: multicast", count_dev(&mut nl, MULTICAST, 8, b), 1);
    t.eq(b"down: prefix", count_dev(&mut nl, NET, 64, b), 1);
    t.eq(b"down: gone", count_dev(&mut nl, NET, 64, a), 0);
    !t.failed()
}

/// RTM_NEWROUTE for FAR/64 through `oif` at `metric`
fn add(nl: &mut Nl, oif: u32, metric: u32, flags: u16) -> i64 {
    let mut hdr = rtmsg(
        64,
        RT_TABLE_MAIN,
        RTPROT_BOOT,
        RT_SCOPE_UNIVERSE,
        RTN_UNICAST,
    );
    hdr[0] = AF_INET6;
    let mut r = Req::new(RTM_NEWROUTE, flags, &hdr);
    r.attr(RTA_DST, &FAR)
        .u32(RTA_OIF, oif)
        .u32(RTA_PRIORITY, metric);
    nl.ack(&mut r).into()
}

fn sibling(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let Some((a, b)) = devices(&mut t, &mut nl) else {
        return false;
    };
    let excl = NLM_F_CREATE | NLM_F_EXCL;
    let at = |nl: &mut Nl, metric| count6(nl, &|r| r.dst == FAR && r.metric == Some(metric));
    t.eq(b"replace none", add(&mut nl, a, 7, NLM_F_REPLACE), ENOENT);
    t.eq(b"first", add(&mut nl, a, 7, excl), 0);
    t.eq(b"other device, excl", add(&mut nl, b, 7, excl), EEXIST);
    t.eq(b"other device", add(&mut nl, b, 7, NLM_F_CREATE), 0);
    t.eq(b"both", at(&mut nl, 7), 2);
    t.eq(b"same device", add(&mut nl, b, 7, NLM_F_CREATE), EEXIST);
    t.eq(b"other metric", add(&mut nl, b, 8, excl), 0);
    t.eq(b"replace", add(&mut nl, a, 7, NLM_F_REPLACE), 0);
    t.eq(b"replaced one", at(&mut nl, 7), 2);
    t.eq(b"of a", count_dev(&mut nl, FAR, 64, a), 1);
    t.eq(b"of b", count_dev(&mut nl, FAR, 64, b), 2);
    !t.failed()
}
