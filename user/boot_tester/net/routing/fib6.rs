//! IPv6 routes of one prefix and metric (hk and Linux: fib6_add_rt2node,
//! rt6_duplicate_nexthop). Two devices in a network namespace of the
//! test's own, the ends of a veth pair.
//!
//! - FIB6_PER_DEV: the routes the kernel makes for a device are that
//!   device's: fe80::/64, ff00::/8 and an address's prefix stay on one
//!   device when another gets them, and when the other goes down; an
//!   address's local route has metric 0
//! - FIB6_ADDR_ROUTE: the on-link route of an address's prefix lives
//!   as the address does (inet6_addr_add, inet6_addr_modify): it
//!   expires with an address that has a valid lifetime, as
//!   RTA_CACHEINFO shows, and not with one set for ever, also after
//!   the lifetime changes; of two permanent addresses in a prefix the
//!   first to go leaves the route and the last takes it; a permanent
//!   one that leaves an expiring one behind leaves the route to expire
//!   with it (check_cleanup_prefix_route)
//! - FIB6_KEEP_DOWN: with keep_addr_on_down a device that goes down
//!   keeps its permanent addresses, not the link-local one or one
//!   with a lifetime (addrconf_ifdown), and gets their on-link routes
//!   back when it comes up (fixup_permanent_addr)
//! - FIB6_SIBLING: a route to a prefix through another device stands
//!   beside the first unless NLM_F_EXCL is set; one through the same
//!   device is a duplicate; NLM_F_REPLACE takes the place of one route;
//!   without NLM_F_CREATE a route is still made unless NLM_F_REPLACE
//!   asks for one that is there (fib6_add_1)
//! - FIB6_DUP_EXPIRING: a duplicate of a route that expires is
//!   refused, and the route that is there stays the kernel's, no
//!   longer expiring (fib6_add_rt2node)
//! - FIB6_DOWN_ADDR: an address added to a device that is down, or
//!   changed there, has no on-link route and no local route until the
//!   device is up (fib6_nh_init, addrconf_dad_begin)
//! - FIB6_SHARED_DOWN: the local route of an address two devices have
//!   goes when the last device that is up loses or parks the address
//!   (ipv6_del_addr, addrconf_ifdown)

use crate::harness::T;
use crate::helpers::sleep_ms;
use crate::net::device::vdev::{create_veth_req, ensure_vdev_modules, get_link_by_name};
use crate::net::ipv6::{add_addr6, del_addr6};
use crate::net::ndisc_ra::addrs;
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::*;
use crate::proc::sysctl::write_file;

const RTA_PRIORITY: u16 = 6;
const IFA_RT_PRIORITY: u16 = 9;
const RTA_CACHEINFO: u16 = 12;
const RTPROT_KERNEL: u8 = 2;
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
    in_netns(b"FIB6_ADDR_ROUTE", addr_route);
    in_netns(b"FIB6_KEEP_DOWN", keep_down);
    in_netns(b"FIB6_DUP_EXPIRING", dup_expiring);
    in_netns(b"FIB6_DOWN_ADDR", down_addr);
    in_netns(b"FIB6_SHARED_DOWN", shared_down);
}

/// An IPv6 route as RTM_GETROUTE lists it
pub struct Route6 {
    pub dst: [u8; 16],
    pub dst_len: u8,
    pub gw: [u8; 16],
    pub oif: u32,
    pub metric: Option<u32>,
    pub table: u32,
    pub proto: u8,
    /// What is left of its life in clock ticks, 0 if it does not
    /// expire (RTA_CACHEINFO's rta_expires)
    pub expires: i32,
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
            proto: m.body[5],
            expires: m
                .attr(12, RTA_CACHEINFO)
                .and_then(|c| c.get(8..12)?.try_into().ok())
                .map_or(0, i32::from_ne_bytes),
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

/// RTM_NEWADDR for `addr/64`, valid and preferred for `valid` seconds,
/// with no duplicate detection
fn addr_lft(nl: &mut Nl, oif: u32, addr: [u8; 16], valid: u32, flags: u16) -> i64 {
    const IFA_CACHEINFO: u16 = 6;
    const IFA_FLAGS: u16 = 8;
    const IFA_F_NODAD: u32 = 2;
    let mut ci = [0u8; 16];
    ci[..4].copy_from_slice(&valid.to_ne_bytes());
    ci[4..8].copy_from_slice(&valid.to_ne_bytes());
    let mut r = Req::new(RTM_NEWADDR, flags, &ifaddr(AF_INET6, 64, oif));
    r.attr(IFA_LOCAL, &addr)
        .attr(IFA_ADDRESS, &addr)
        .attr(IFA_CACHEINFO, &ci)
        .u32(IFA_FLAGS, IFA_F_NODAD);
    nl.ack(&mut r).into()
}

/// What is left of the life of the kernel's on-link route to `dst/64`
/// through `oif`, in clock ticks: 0 if it does not expire, -1 if there
/// is not one such route
fn expiry(nl: &mut Nl, dst: [u8; 16], oif: u32) -> i64 {
    let left = core::cell::Cell::new(0);
    let n = count6(nl, &|r| {
        let it = r.dst == dst && r.dst_len == 64 && r.oif == oif && r.proto == RTPROT_KERNEL;
        if it {
            left.set(r.expires);
        }
        it
    });
    match n {
        1 => left.get().into(),
        _ => -1,
    }
}

/// Prefix `k` of the test's, and host `h` in a prefix
fn net(k: u8) -> [u8; 16] {
    let mut p = NET;
    p[5] = k;
    p
}

fn host(mut p: [u8; 16], h: u8) -> [u8; 16] {
    p[15] = h;
    p
}

fn addr_route(name: &'static [u8]) -> bool {
    const FOREVER: u32 = u32::MAX;
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let Some((a, _)) = devices(&mut t, &mut nl) else {
        return false;
    };
    let nl = &mut nl;
    // For ever, for a while, and from one to the other
    let p = net(1);
    t.eq(b"permanent", add_addr6(nl, a, host(p, 1), 64).into(), 0);
    t.eq(b"no expiry", expiry(nl, p, a), 0);
    let p = net(2);
    let mine = host(p, 1);
    t.eq(b"a while", addr_lft(nl, a, mine, 600, NLM_F_CREATE), 0);
    let e = expiry(nl, p, a);
    t.ok(b"expires", e > 0 && e <= 60_000, e);
    t.eq(
        b"for ever",
        addr_lft(nl, a, mine, FOREVER, NLM_F_REPLACE),
        0,
    );
    t.eq(b"expiry gone", expiry(nl, p, a), 0);
    t.eq(
        b"a while again",
        addr_lft(nl, a, mine, 300, NLM_F_REPLACE),
        0,
    );
    let e = expiry(nl, p, a);
    t.ok(b"expires again", e > 0 && e <= 30_000, e);

    // Two permanent addresses: the route goes with the last
    let p = net(3);
    for h in [1, 2] {
        t.eq(b"permanent", add_addr6(nl, a, host(p, h), 64).into(), 0);
    }
    t.eq(b"one route", count_dev(nl, p, 64, a), 1);
    t.eq(b"delete", del_addr6(nl, a, host(p, 1), 64).into(), 0);
    t.eq(b"route stays", count_dev(nl, p, 64, a), 1);
    t.eq(b"delete", del_addr6(nl, a, host(p, 2), 64).into(), 0);
    t.eq(b"route gone", count_dev(nl, p, 64, a), 0);

    // A permanent address goes, one that expires is left
    let p = net(4);
    t.eq(b"permanent", add_addr6(nl, a, host(p, 1), 64).into(), 0);
    t.eq(
        b"a while",
        addr_lft(nl, a, host(p, 2), 600, NLM_F_CREATE),
        0,
    );
    t.eq(b"the first one's", expiry(nl, p, a), 0);
    t.eq(b"delete", del_addr6(nl, a, host(p, 1), 64).into(), 0);
    let e = expiry(nl, p, a);
    t.ok(b"left to expire", e > 0 && e <= 60_000, e);
    !t.failed()
}

fn keep_down(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let Some((a, _)) = devices(&mut t, &mut nl) else {
        return false;
    };
    let nl = &mut nl;
    let keep = c"/proc/sys/net/ipv6/conf/fa0/keep_addr_on_down";
    t.ok(b"keep", write_file(keep, b"1") > 0, 0);
    let (p, q) = (net(5), net(6));
    t.eq(b"permanent", add_addr6(nl, a, host(p, 1), 64).into(), 0);
    t.eq(
        b"a while",
        addr_lft(nl, a, host(q, 1), 600, NLM_F_CREATE),
        0,
    );
    t.eq(b"addresses", addrs(nl, a), 3);
    t.eq(b"down", set_link_up(nl, a, false).into(), 0);
    t.eq(b"kept", addrs(nl, a), 1);
    t.eq(b"no route", count_dev(nl, p, 64, a), 0);
    t.eq(b"up", set_link_up(nl, a, true).into(), 0);
    t.eq(b"route back", settle(nl, 0, &|nl| expiry(nl, p, a)), 0);
    t.eq(b"the other's not", count_dev(nl, q, 64, a), 0);
    t.eq(b"link-local back", settle(nl, 2, &|nl| addrs(nl, a)), 2);
    !t.failed()
}

/// How many local routes `addr` has
fn locals(nl: &mut Nl, addr: [u8; 16]) -> i64 {
    count6(nl, &|r| r.dst == addr && r.dst_len == 128)
}

fn dup_expiring(name: &'static [u8]) -> bool {
    /// The metric of an address's on-link route
    const ADDRCONF: u32 = 256;
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let Some((a, _)) = devices(&mut t, &mut nl) else {
        return false;
    };
    let nl = &mut nl;
    let p = net(8);
    t.eq(
        b"a while",
        addr_lft(nl, a, host(p, 1), 600, NLM_F_CREATE),
        0,
    );
    let e = expiry(nl, p, a);
    t.ok(b"expires", e > 0, e);
    t.eq(
        b"duplicate",
        add_to(nl, p, a, ADDRCONF, NLM_F_CREATE),
        EEXIST,
    );
    // Still the one route, the kernel's, and it no longer expires
    t.eq(b"one route", count_dev(nl, p, 64, a), 1);
    t.eq(b"the kernel's, for good", expiry(nl, p, a), 0);
    !t.failed()
}

fn down_addr(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let Some((a, _)) = devices(&mut t, &mut nl) else {
        return false;
    };
    let nl = &mut nl;
    let p = net(7);
    t.eq(b"down", set_link_up(nl, a, false).into(), 0);
    // Add without IFA_F_NODAD: Linux's addrconf_dad_begin completes
    // NODAD addresses even while !IF_READY, whereas a normal address
    // stays tentative with neither on-link nor local route until UP.
    let mut add = Req::new(
        RTM_NEWADDR,
        NLM_F_CREATE | NLM_F_EXCL,
        &ifaddr(AF_INET6, 64, a),
    );
    add.attr(IFA_LOCAL, &host(p, 1))
        .attr(IFA_ADDRESS, &host(p, 1));
    t.eq(b"add", nl.ack(&mut add).into(), 0);
    t.eq(b"no on-link route", count_dev(nl, p, 64, a), 0);
    t.eq(b"no local route", locals(nl, host(p, 1)), 0);
    // A change of its metric makes none either
    let mut r = Req::new(RTM_NEWADDR, NLM_F_REPLACE, &ifaddr(AF_INET6, 64, a));
    r.attr(IFA_LOCAL, &host(p, 1))
        .attr(IFA_ADDRESS, &host(p, 1))
        .u32(IFA_RT_PRIORITY, 300);
    t.eq(b"change", nl.ack(&mut r).into(), 0);
    t.eq(b"still none", count_dev(nl, p, 64, a), 0);
    t.eq(b"up", set_link_up(nl, a, true).into(), 0);
    let back = settle(nl, 1, &|nl| count_dev(nl, p, 64, a));
    t.eq(b"on-link route", back, 1);
    !t.failed()
}

fn shared_down(name: &'static [u8]) -> bool {
    const FOREVER: u32 = u32::MAX;
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let Some((a, b)) = devices(&mut t, &mut nl) else {
        return false;
    };
    let nl = &mut nl;
    for keep in [
        c"/proc/sys/net/ipv6/conf/fa0/keep_addr_on_down",
        c"/proc/sys/net/ipv6/conf/fa1/keep_addr_on_down",
    ] {
        t.ok(b"keep", write_file(keep, b"1") > 0, 0);
    }
    let x = host(net(9), 1);
    // Linux has a local route for each device's address, hk one for both
    let some = |nl: &mut Nl| settle(nl, 1, &|nl| i64::from(locals(nl, x) > 0));
    for dev in [a, b] {
        t.eq(b"add", addr_lft(nl, dev, x, FOREVER, NLM_F_CREATE), 0);
    }
    t.eq(b"local route", some(nl), 1);
    t.eq(b"one down", set_link_up(nl, a, false).into(), 0);
    t.eq(b"the other's", some(nl), 1);
    t.eq(b"delete the other's", del_addr6(nl, b, x, 64).into(), 0);
    t.eq(b"none: one parked", locals(nl, x), 0);
    t.eq(b"add", addr_lft(nl, b, x, FOREVER, NLM_F_CREATE), 0);
    t.eq(b"local route again", some(nl), 1);
    t.eq(b"both down", set_link_up(nl, b, false).into(), 0);
    t.eq(b"none: both parked", locals(nl, x), 0);
    t.eq(b"one up", set_link_up(nl, a, true).into(), 0);
    t.eq(b"back", some(nl), 1);
    !t.failed()
}

/// RTM_NEWROUTE for `dst/64` through `oif` at `metric`
fn add_to(nl: &mut Nl, dst: [u8; 16], oif: u32, metric: u32, flags: u16) -> i64 {
    let mut hdr = rtmsg(
        64,
        RT_TABLE_MAIN,
        RTPROT_BOOT,
        RT_SCOPE_UNIVERSE,
        RTN_UNICAST,
    );
    hdr[0] = AF_INET6;
    let mut r = Req::new(RTM_NEWROUTE, flags, &hdr);
    r.attr(RTA_DST, &dst)
        .u32(RTA_OIF, oif)
        .u32(RTA_PRIORITY, metric);
    nl.ack(&mut r).into()
}

fn add(nl: &mut Nl, oif: u32, metric: u32, flags: u16) -> i64 {
    add_to(nl, FAR, oif, metric, flags)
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
    // Linux only warns of a missing NLM_F_CREATE
    t.eq(b"excl alone", add(&mut nl, a, 9, NLM_F_EXCL), 0);
    t.eq(b"made", at(&mut nl, 9), 1);
    t.eq(b"no flag", add(&mut nl, a, 10, 0), 0);
    t.eq(b"made", at(&mut nl, 10), 1);
    !t.failed()
}
