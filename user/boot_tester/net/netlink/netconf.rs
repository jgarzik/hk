//! IPv4 device configuration over NETLINK_ROUTE (hk and Linux):
//! - RTM_GETNETCONF of one device, of "all" and "default" (ifindex -1,
//!   -2), of none (ENODEV), without an ifindex (EINVAL), and the dump:
//!   the devices, then "all", then "default";
//! - RTM_NEWNETCONF to RTNLGRP_IPV4_NETCONF for a sysctl write (the one
//!   attribute, only if it changed), a new device (every attribute), and
//!   RTM_DELNETCONF when it goes;
//! - IFLA_AF_SPEC sets a device's values; one out of range is ERANGE and
//!   mc_forwarding EINVAL, and a change is told (a 6.8 kernel neither
//!   checks nor tells).

use core::ffi::CStr;
use hk_syscall::NETLINK_ADD_MEMBERSHIP;
use hk_syscall::{O_WRONLY, sys_close, sys_open, sys_setsockopt, sys_write};

use crate::harness::T;
use crate::helpers::host_mode;
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::netlink::rtnl_link_set::add_dummy;
use crate::net::nl::*;

const RTM_SETLINK: u16 = 19;
const RTM_DELLINK: u16 = 17;
const RTM_NEWNETCONF: u16 = 80;
const RTM_DELNETCONF: u16 = 81;
const RTM_GETNETCONF: u16 = 82;
const GROUP: i32 = 24;
const IFINDEX: u16 = 1;
const FORWARDING: u16 = 2;
const RP_FILTER: u16 = 3;
const PROXY_NEIGH: u16 = 5;
const IFLA_AF_SPEC: u16 = 26;
const CONF_MC_FORWARDING: u16 = 2;
const CONF_PROXY_ARP: u16 = 3;
const CONF_RP_FILTER: u16 = 8;
const HDR: usize = 4;
const ENODEV: i64 = -19;
const EINVAL: i64 = -22;
const ERANGE: i64 = -34;

pub fn run_tests() {
    crate::helpers::println(b"=== Netconf Tests ===");
    in_netns(b"NETCONF_GET", get);
    in_netns(b"NETCONF_EVENTS", events);
}

fn family() -> [u8; 4] {
    [AF_INET, 0, 0, 0]
}

/// RTM_GETNETCONF of `i`: the error, or 1 if every attribute is there
fn get_one(nl: &mut Nl, i: i32) -> i64 {
    let mut r = Req::new(RTM_GETNETCONF, 0, &family());
    r.attr(IFINDEX, &i.to_ne_bytes());
    let seq = nl.send(&mut r);
    let buf = &mut *rxbuf();
    let n = nl.recv(buf, 0).max(0) as usize;
    let mut out = 0;
    each_msg(&buf[..n], &mut |m| {
        if m.seq != seq {
            return;
        }
        if m.ty == RTM_NEWNETCONF {
            let all = [IFINDEX, FORWARDING, RP_FILTER, 4, PROXY_NEIGH, 6, 8];
            let here = m.attr_u32(HDR, IFINDEX) == Some(i as u32);
            let has = all.iter().all(|&a| m.attr_u32(HDR, a).is_some());
            out = i64::from(here && has);
        } else {
            out = m.error().into();
        }
    });
    out
}

fn get(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return false;
    };
    for i in [1, -1, -2] {
        t.eq(b"one", get_one(&mut nl, i), 1);
    }
    // EINVAL before Linux bbcf91053bb6
    let e = get_one(&mut nl, 999);
    t.ok(b"no device", e == ENODEV || host_mode() && e == EINVAL, e);
    let mut r = Req::new(RTM_GETNETCONF, 0, &family());
    t.eq(b"no index", nl.ack(&mut r).into(), EINVAL);
    let mut seen = [0i32; 16];
    let mut n = 0;
    let mut r = Req::new(RTM_GETNETCONF, 0, &family());
    let e = nl.dump(&mut r, &mut |m| {
        if let (Some(s), Some(i)) = (seen.get_mut(n), m.attr_u32(HDR, IFINDEX)) {
            *s = i as i32;
            n += 1;
        }
    });
    t.ok(b"dump", e >= 3, e.into());
    let ok = n >= 3 && seen[0] == 1 && seen[n - 2..n] == [-1, -2];
    t.ok(b"dumped", ok, n as i64);
    !t.failed()
}

/// The next message: its type, ifindex, value of `attr` and number of
/// attributes; None if there is none
fn event(nl: &Nl, attr: u16) -> Option<(u16, u32, Option<u32>, usize)> {
    if !wait_readable(nl.fd, 200) {
        return None;
    }
    let buf = &mut *rxbuf();
    let n = nl.recv(buf, 0).max(0) as usize;
    let mut out = None;
    each_msg(&buf[..n], &mut |m| {
        let count = (1..=9).filter(|&a| m.attr(HDR, a).is_some()).count();
        let i = m.attr_u32(HDR, IFINDEX).unwrap_or(0);
        out = out.or(Some((m.ty, i, m.attr_u32(HDR, attr), count)));
    });
    out
}

fn write(path: &CStr, v: &[u8]) -> i64 {
    let fd = sys_open(path, O_WRONLY, 0);
    if fd < 0 {
        return fd;
    }
    let r = sys_write(fd as u64, v);
    sys_close(fd as u64);
    r
}

/// RTM_SETLINK of `lo` with one IPv4 value in IFLA_AF_SPEC
fn af_spec(nl: &mut Nl, conf: u16, v: u32) -> i64 {
    const NESTED: u16 = 0x8000;
    let mut b = [0u8; 16];
    for (at, len, ty) in [
        (0, 16u16, u16::from(AF_INET) | NESTED),
        (4, 12, 1 | NESTED),
        (8, 8, conf),
    ] {
        b[at..at + 2].copy_from_slice(&len.to_ne_bytes());
        b[at + 2..at + 4].copy_from_slice(&ty.to_ne_bytes());
    }
    b[12..].copy_from_slice(&v.to_ne_bytes());
    let mut r = Req::new(RTM_SETLINK, 0, &ifinfo(1, 0, 0));
    r.attr(IFLA_AF_SPEC | NESTED, &b);
    nl.ack(&mut r).into()
}

fn events(name: &'static [u8]) -> bool {
    const RP: &CStr = c"/proc/sys/net/ipv4/conf/lo/rp_filter";
    let mut t = T::new(name);
    let (Some(mut nl), Some(ev)) = (Nl::open(), Nl::open()) else {
        t.ok(b"open", false, 0);
        return false;
    };

    let group = GROUP;

    t.eq(
        b"join",
        sys_setsockopt(ev.fd, NETLINK_ADD_MEMBERSHIP, &group),
        0,
    );
    write(RP, b"0");
    while event(&ev, 0).is_some() {}
    t.eq(b"write", write(RP, b"1"), 1);
    let e = event(&ev, RP_FILTER);
    t.ok(b"told", e == Some((RTM_NEWNETCONF, 1, Some(1), 2)), 0);
    t.eq(b"same", write(RP, b"1"), 1);
    t.ok(b"not told", event(&ev, RP_FILTER).is_none(), 0);

    if let Some(i) = add_dummy(&mut nl) {
        let e = event(&ev, FORWARDING);
        let new = e.is_some_and(|e| e.0 == RTM_NEWNETCONF && e.1 == i && e.3 == 7);
        t.ok(b"new device", new, 0);
        let mut r = Req::new(RTM_DELLINK, 0, &ifinfo(i, 0, 0));
        t.eq(b"delete", nl.ack(&mut r).into(), 0);
        let e = event(&ev, FORWARDING);
        t.ok(b"gone", e == Some((RTM_DELNETCONF, i, None, 1)), 0);
    } else {
        t.ok(b"dummy", false, 0);
    }

    t.eq(b"af spec", af_spec(&mut nl, CONF_PROXY_ARP, 1), 0);
    if !host_mode() {
        let e = event(&ev, PROXY_NEIGH);
        t.ok(b"af told", e == Some((RTM_NEWNETCONF, 1, Some(1), 2)), 0);
        t.eq(b"range", af_spec(&mut nl, CONF_RP_FILTER, 3), ERANGE);
        t.eq(b"reject", af_spec(&mut nl, CONF_MC_FORWARDING, 1), EINVAL);
    }
    !t.failed()
}
