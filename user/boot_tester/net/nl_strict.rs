//! What route and link dumps filter by (Linux ip_valid_fib_dump_req,
//! rtnl_valid_dump_ifinfo_req), the same on hk and Linux:
//!
//! - NL_STRICT_ROUTE: protocol, type, device and table of a strict
//!   route dump; its errors
//! - NL_LINK_FILTER: IFLA_MASTER and IFLA_INFO_KIND, strict or not; a
//!   namespace id that names none

use hk_syscall::sys_setsockopt;

use crate::harness::T;
use crate::helpers::println;
use crate::net::nl::*;
use crate::net::rtnl_ack::in_netns;

const SOL_NETLINK: i32 = 270;
const NETLINK_GET_STRICT_CHK: i32 = 12;
const NLM_F_DUMP_FILTERED: u16 = 0x20;
const IFLA_MASTER: u16 = 10;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_TARGET_NETNSID: u16 = 46;
const RTM_F_PREFIX: u32 = 0x800;
const EINVAL: i32 = -22;
const ENODEV: i32 = -19;
const ENOENT: i32 = -2;
const RTA_TABLE: u16 = 15;
const BOOT: u8 = 3;
const MAIN: u8 = 254;

pub fn run_tests() {
    println(b"=== Netlink Dump Filter Tests ===");
    in_netns(b"NL_STRICT_ROUTE", strict_route);
    in_netns(b"NL_LINK_FILTER", link_filter);
}

fn strict(nl: &Nl) -> i64 {
    let one = 1i32;
    let p = (&raw const one).cast();
    sys_setsockopt(nl.fd, SOL_NETLINK, NETLINK_GET_STRICT_CHK, p, 4)
}

/// Dump by `r`: the messages, and how many `is` does not hold for
fn dump(nl: &mut Nl, r: &mut Req, is: &dyn Fn(&Msg) -> bool) -> (i32, i64) {
    let mut other = 0;
    let n = nl.dump(r, &mut |m| other += i64::from(!is(m)));
    (n, other)
}

fn req(h: [u8; 12]) -> Req {
    Req::new(RTM_GETROUTE, 0, &h)
}

fn strict_route(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    t.eq(b"up", i64::from(set_link_up(&mut nl, 1, true)), 0);
    let dst = [10, 98, 0, 1];
    let f = NLM_F_CREATE | NLM_F_EXCL;
    t.eq(
        b"route",
        i64::from(route(&mut nl, true, dst, 32, [0; 4], 1, f)),
        0,
    );
    t.eq(b"strict", strict(&nl), 0);
    let marked = |m: &Msg| m.flags & NLM_F_DUMP_FILTERED != 0;
    // The kernel's own routes are of the local table
    let (n, bad) = dump(&mut nl, &mut req(rtmsg(0, 0, BOOT, 0, 0)), &|m| {
        m.body[5] == BOOT && m.attr_ip(12, RTA_DST) == Some(dst) && marked(m)
    });
    t.ok(b"protocol", n == 1 && bad == 0, n.into());
    let (n, bad) = dump(&mut nl, &mut req(rtmsg(0, 0, 0, 0, RTN_LOCAL)), &|m| {
        m.body[7] == RTN_LOCAL && marked(m)
    });
    t.ok(b"type", n >= 1 && bad == 0, n.into());
    let (n, bad) = dump(&mut nl, &mut req(rtmsg(0, MAIN, 0, 0, 0)), &|m| {
        m.body[4] == MAIN && marked(m)
    });
    t.ok(b"table", n == 1 && bad == 0, n.into());
    let mut r = req(rtmsg(0, 0, 0, 0, 0));
    let (n, bad) = dump(&mut nl, r.u32(RTA_OIF, 1), &|m| {
        m.attr_u32(12, RTA_OIF) == Some(1) && marked(m)
    });
    t.ok(b"device", n >= 2 && bad == 0, n.into());
    let mut h = rtmsg(0, 0, 0, 0, 0);
    h[8..].copy_from_slice(&RTM_F_PREFIX.to_ne_bytes());
    t.eq(
        b"prefixes",
        dump(&mut nl, &mut req(h), &|_| true).0.into(),
        0,
    );
    // Errors
    let mut err = |why: &[u8], r: &mut Req, want: i32| {
        let n = dump(&mut nl, r, &|_| true).0;
        t.eq(why, n.into(), want.into());
    };
    let mut r = req(rtmsg(0, 0, 0, 0, 0));
    err(b"no such device", r.u32(RTA_OIF, 9999), ENODEV);
    let mut r = req(rtmsg(0, 0, 0, 0, 0));
    err(b"no such table", r.u32(RTA_TABLE, 4242), ENOENT);
    err(b"prefix length", &mut req(rtmsg(8, 0, 0, 0, 0)), EINVAL);
    h[8..].copy_from_slice(&0x100u32.to_ne_bytes());
    err(b"flags", &mut req(h), EINVAL);
    let mut r = req(rtmsg(0, 0, 0, 0, 0));
    err(b"attribute", r.attr(RTA_DST, &dst), EINVAL);
    !t.failed()
}

fn link_filter(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let link = || Req::new(RTM_GETLINK, 0, &ifinfo(0, 0, 0));
    let marked = |m: &Msg| m.flags & NLM_F_DUMP_FILTERED != 0;
    for on in [false, true] {
        if on {
            t.eq(b"strict", strict(&nl), 0);
        }
        // No device has a master here
        let (n, _) = dump(&mut nl, link().u32(IFLA_MASTER, 77), &marked);
        t.eq(b"of a master", n.into(), 0);
        let (n, bad) = dump(&mut nl, link().u32(IFLA_MASTER, u32::MAX), &marked);
        t.ok(b"without one", n >= 1 && bad == 0, n.into());
        // A kind nobody registered filters nothing
        let mut kind = [0u8; 12];
        kind[..2].copy_from_slice(&12u16.to_ne_bytes());
        kind[2..4].copy_from_slice(&IFLA_INFO_KIND.to_ne_bytes());
        kind[4..].copy_from_slice(b"no-kind\0");
        let (n, bad) = dump(&mut nl, link().attr(IFLA_LINKINFO, &kind), &|m| !marked(m));
        t.ok(b"unknown kind", n >= 1 && bad == 0, n.into());
        let (n, _) = dump(&mut nl, link().u32(IFLA_TARGET_NETNSID, 4242), &marked);
        t.eq(b"namespace id", n.into(), EINVAL.into());
    }
    !t.failed()
}
