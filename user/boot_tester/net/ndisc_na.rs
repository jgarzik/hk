//! Neighbour advertisements as their receiver takes them (hk and Linux:
//! ndisc_recv_na). They are made by hand on a packet socket at one end
//! of a veth pair; the other end is the host, whose neighbour entries
//! show what it made of them.
//!
//! - NDISC_NA_UPDATE: an advertisement without the override flag and
//!   with another link-layer address leaves a reachable entry its
//!   address and makes it stale (RFC 4861 7.2.5); one with the flag
//!   replaces the address
//! - NDISC_NA_UNTRACKED: an advertisement for a neighbour the host does
//!   not track makes no entry unless accept_untracked_na is set and the
//!   host forwards; the entry is stale even if the advertisement says
//!   solicited; in mode 2 the sender must be in the prefix of an address
//!   of the device; an advertisement for the host's own address is
//!   never learned from
//! - NDISC_NA_TLLA_LEN: an advertisement whose target link-layer
//!   address option is not as long as the device's address takes is
//!   dropped whole (ndisc_opt_addr_data)

use crate::harness::T;
use crate::net::ipv6::add_addr6;
use crate::net::ndisc_ns::{NA, NDA_DST, node};
use crate::net::ndisc_ra::Host;
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::*;
use crate::net::routing::fib6::{local_route, settle};
use crate::net::sk::close;
use crate::proc::sysctl::write_file;

const OPT_TLLA: u8 = 2;
const SOLICITED: u8 = 0x40;
const OVERRIDE: u8 = 0x20;
const NDA_LLADDR: u16 = 2;
const NUD_REACHABLE: u16 = 0x02;
const NUD_STALE: u16 = 0x04;

/// The host's address
const OWN: [u8; 16] = [0xfd, 0, 0, 0xad, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
/// A sender in the host's prefix, and one outside any
const INSIDE: [u8; 16] = [0xfd, 0, 0, 0xad, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77];
const OUTSIDE: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0x99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

pub fn run_tests() {
    crate::helpers::println(b"=== Neighbour Advertisement Tests ===");
    crate::net::device::vdev::ensure_vdev_modules();
    in_netns(b"NDISC_NA_UPDATE", update);
    in_netns(b"NDISC_NA_UNTRACKED", untracked);
    in_netns(b"NDISC_NA_TLLA_LEN", tlla_len);
}

/// A reachable entry for neighbour `node(n)`
fn track(nl: &mut Nl, dev: u32, n: u8) -> i64 {
    let (addr, mac) = node(n);
    let mut hdr = [0u8; 12];
    hdr[0] = AF_INET6;
    hdr[4..8].copy_from_slice(&dev.to_ne_bytes());
    hdr[8..10].copy_from_slice(&NUD_REACHABLE.to_ne_bytes());
    let mut r = Req::new(RTM_NEWNEIGH, NLM_F_CREATE | NLM_F_EXCL, &hdr);
    r.attr(NDA_DST, &addr).attr(NDA_LLADDR, &mac);
    nl.ack(&mut r).into()
}

fn tlla_len(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let Some(h) = host(&mut t, &mut nl) else {
        return false;
    };
    t.eq(b"second neighbour", track(&mut nl, h.dev, 2), 0);
    let (addr, mac) = node(1);
    // Two units long: an address and eight bytes more
    let mut m = [0u8; 40];
    (m[0], m[4]) = (NA, OVERRIDE);
    m[8..24].copy_from_slice(&addr);
    (m[24], m[25]) = (OPT_TLLA, 2);
    m[26..32].copy_from_slice(&[2, 0, 0, 0, 0xee, 1]);
    t.eq(b"send", h.send(&addr, &OWN, &m), 0);
    // The second neighbour's follows it: once that is in, the first
    // was dealt with
    let (addr2, _) = node(2);
    let mac2 = [2, 0, 0, 0, 0xee, 2];
    t.ok(b"send", advertise(&h, &addr2, &addr2, OVERRIDE, mac2), 0);
    let seen = settle(&mut nl, 1, &|nl| {
        i64::from(neigh(nl, h.dev, &addr2).is_some_and(|(_, l)| l == mac2))
    });
    t.eq(b"dealt with", seen, 1);
    let got = neigh(&mut nl, h.dev, &addr);
    t.ok(
        b"dropped",
        got == Some((NUD_REACHABLE, mac)),
        got.map_or(-1, |(s, l)| i64::from(s) << 8 | i64::from(l[4])),
    );
    close(h.tap);
    !t.failed()
}

/// The host with its address, and a reachable neighbour `node(1)`
fn host(t: &mut T, nl: &mut Nl) -> Option<Host> {
    let h = Host::new(t, nl, b"na0\0", b"na1\0")?;
    t.eq(b"address", add_addr6(nl, h.dev, OWN, 64).into(), 0);
    t.ok(b"local route", local_route(nl, OWN), 0);
    t.eq(b"neighbour", track(nl, h.dev, 1), 0);
    Some(h)
}

/// The host's entry for `a`: its state and link-layer address
fn neigh(nl: &mut Nl, dev: u32, a: &[u8; 16]) -> Option<(u16, [u8; 6])> {
    let mut out = None;
    let mut r = Req::new(
        RTM_GETNEIGH,
        0,
        &[AF_INET6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    );
    nl.dump(&mut r, &mut |m| {
        if m.ty == RTM_NEWNEIGH
            && m.body.len() >= 12
            && m.u32_at(4) == dev
            && m.attr(12, NDA_DST) == Some(a)
        {
            let mut mac = [0u8; 6];
            if let Some(l) = m.attr(12, NDA_LLADDR)
                && l.len() == 6
            {
                mac.copy_from_slice(l);
            }
            out = Some((u16::from_ne_bytes([m.body[8], m.body[9]]), mac));
        }
    });
    out
}

/// An advertisement from `src` for `target` with `flags`, its target
/// link-layer address `mac`
fn advertise(h: &Host, src: &[u8; 16], target: &[u8; 16], flags: u8, mac: [u8; 6]) -> bool {
    let mut m = [0u8; 32];
    (m[0], m[4]) = (NA, flags);
    m[8..24].copy_from_slice(target);
    (m[24], m[25]) = (OPT_TLLA, 1);
    m[26..].copy_from_slice(&mac);
    h.send(src, &OWN, &m) == 0
}

/// The neighbour `node(1)` advertises a link-layer address ending in
/// `k` with the override flag: true once the host has it, and so has
/// dealt with all that was sent before
fn mark(h: &Host, nl: &mut Nl, k: u8) -> bool {
    let (addr, _) = node(1);
    let mac = [2, 0, 0, 0, 0xcc, k];
    advertise(h, &addr, &addr, OVERRIDE, mac)
        && settle(nl, 1, &|nl| {
            i64::from(neigh(nl, h.dev, &addr).is_some_and(|(_, l)| l == mac))
        }) == 1
}

fn update(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let Some(h) = host(&mut t, &mut nl) else {
        return false;
    };
    let (addr, mac) = node(1);
    let other = [2, 0, 0, 0, 0xdd, 1];
    t.ok(b"send", advertise(&h, &addr, &addr, 0, other), 0);
    let stale = settle(&mut nl, 1, &|nl| {
        i64::from(neigh(nl, h.dev, &addr).is_some_and(|(s, _)| s == NUD_STALE))
    });
    t.eq(b"stale", stale, 1);
    let kept = neigh(&mut nl, h.dev, &addr).is_some_and(|(_, l)| l == mac);
    t.ok(b"address kept", kept, 0);
    t.ok(b"override", mark(&h, &mut nl, 1), 0);
    close(h.tap);
    !t.failed()
}

fn untracked(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let Some(h) = host(&mut t, &mut nl) else {
        return false;
    };
    let mac = [2, 0, 0, 0, 0xdd, 2];
    let flags = SOLICITED | OVERRIDE;
    let new = |n: u8| {
        let mut a = OWN;
        a[15] = n;
        a
    };
    let set = |file, v: &[u8]| write_file(file, v) > 0;
    let accept = c"/proc/sys/net/ipv6/conf/na1/accept_untracked_na";
    let forwarding = c"/proc/sys/net/ipv6/conf/na1/forwarding";

    // A host that does not forward
    t.ok(b"accept", set(accept, b"1"), 0);
    t.ok(b"forwarding off", set(forwarding, b"0"), 0);
    t.ok(b"send", advertise(&h, &INSIDE, &new(0x10), flags, mac), 0);
    t.ok(b"mark", mark(&h, &mut nl, 1), 0);
    let got = neigh(&mut nl, h.dev, &new(0x10));
    t.ok(b"host: no entry", got.is_none(), 0);

    // A router: a stale entry
    t.ok(b"forwarding", set(forwarding, b"1"), 0);
    t.ok(b"send", advertise(&h, &INSIDE, &new(0x11), flags, mac), 0);
    t.ok(b"mark", mark(&h, &mut nl, 2), 0);
    let got = neigh(&mut nl, h.dev, &new(0x11));
    t.ok(
        b"router: entry",
        got == Some((NUD_STALE, mac)),
        got.map_or(-1, |g| g.0.into()),
    );

    // Mode 2: only from a sender in a prefix of the device
    t.ok(b"accept 2", set(accept, b"2"), 0);
    t.ok(b"send", advertise(&h, &OUTSIDE, &new(0x12), flags, mac), 0);
    t.ok(b"send", advertise(&h, &INSIDE, &new(0x13), flags, mac), 0);
    t.ok(b"mark", mark(&h, &mut nl, 3), 0);
    let got = neigh(&mut nl, h.dev, &new(0x12));
    t.ok(b"outside: no entry", got.is_none(), 0);
    let got = neigh(&mut nl, h.dev, &new(0x13));
    t.ok(b"inside: entry", got.is_some(), 0);

    // The host's own address
    t.ok(b"send", advertise(&h, &INSIDE, &OWN, flags, mac), 0);
    t.ok(b"mark", mark(&h, &mut nl, 4), 0);
    let got = neigh(&mut nl, h.dev, &OWN);
    t.ok(b"own: no entry", got.is_none(), 0);
    close(h.tap);
    !t.failed()
}
