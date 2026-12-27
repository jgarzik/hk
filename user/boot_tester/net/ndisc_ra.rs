//! Router advertisements as a host takes them (hk and Linux:
//! ndisc_router_discovery, addrconf_prefix_rcv). They are made by hand
//! on a packet socket at one end of a veth pair; the other end is the
//! host.
//!
//! - NDISC_RA_ROUTERS: each router's default route is its own: a second
//!   router's stands beside the first's, a router's next advertisement
//!   leaves its one route, a lifetime of zero deletes that router's
//!   only; the same holds for a prefix's on-link route, and for the
//!   routes of two devices that hear the same router
//! - NDISC_RA_MAX_ADDRS: prefixes make addresses only while the device
//!   has fewer than max_addresses (addrconf_prefix_rcv_add_addr)
//! - NDISC_RA_STATIC_PREFIX: the on-link route of an address set by
//!   hand is not a router's to renew or withdraw: a prefix option for
//!   it adds no second route, and one with a lifetime of zero leaves
//!   the route (addrconf_prefix_rcv looks for RTF_ADDRCONF and
//!   RTF_PREFIX_RT, which only its own routes have); an address set on
//!   a prefix a router advertised takes the route over
//!   (fib6_add_rt2node)
//! - NDISC_RA_AUTO_PREFIX: the address a device makes itself from an
//!   advertised prefix adds no route of its own (ipv6_add_addr), so
//!   the prefix's on-link route stays the router's to withdraw

//! - NDISC_RA_AUTO_ROUTE: an advertised prefix's on-link route is the
//!   kernel's (RTPROT_KERNEL, addrconf_prefix_route) and expires with
//!   the prefix's valid lifetime; the address the device made in the
//!   prefix is not permanent, so the route stays when the address goes
//!   (ipv6_del_addr on the reference kernel; Linux 6.19 and later
//!   remove the route with the prefix's last address)
//! - NDISC_RA_TWO_HOURS: an advertisement does not cut the valid
//!   lifetime of an address that is there below two hours (RFC 4862
//!   5.5.3 e, addrconf_prefix_rcv_add_addr); its preferred lifetime
//!   it sets, and a longer valid lifetime too
//! - NDISC_RA_KEEP_DOWN: a device that goes down with
//!   keep_addr_on_down loses the address it made from an advertised
//!   prefix and keeps a permanent one, tentative if it runs duplicate
//!   detection and without its local route (addrconf_ifdown); up
//!   again, that address has its routes back and the advertised
//!   prefix has none (fixup_permanent_addr)
//! - NDISC_DAD_RESTART: a device that goes down while an address is
//!   under duplicate detection ends that run; the address is
//!   tentative until a run begun after the device came up is over
//!   (addrconf_ifdown, addrconf_del_dad_work, fixup_permanent_addr)
//! - NDISC_RA_FLOOR: an address with less than two hours left keeps
//!   what it has left, whether an advertisement says five seconds or
//!   none; none deprecates it
//! - NDISC_RA_FOREVER: the on-link route of a prefix advertised for
//!   ever does not expire when an address set by hand in the prefix
//!   goes and the advertised one stays
//! - NDISC_RA_SLLA_LEN: an advertisement whose source link-layer
//!   address option is not as long as the device's addresses makes
//!   its router a default router and nothing else: no address of its
//!   prefix (ndisc_router_discovery: ndisc_opt_addr_data)

use hk_syscall::{SOCK_RAW, sys_send};

use crate::harness::T;
use crate::helpers::sleep_ms;
use crate::net::device::vdev::{create_veth_req, ensure_vdev_modules, get_link_by_name};
use crate::net::ipv6::{add_addr6, del_addr6};
use crate::net::ndisc_ns::{ALL_NODES, FRAME, frame, node, slla};
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::*;
use crate::net::packet::raw::{ETH_P_ALL, bound};
use crate::net::routing::fib6::{count_dev, count6, settle};
use crate::net::sk::close;
use crate::proc::sysctl::write_file;

const RA: u8 = 134;
const OPT_PREFIX: u8 = 3;
/// A prefix information option's on-link and autonomous flags
const PIO_ONLINK: u8 = 0x80;
const PIO_AUTO: u8 = 0x40;
const DEFAULT: [u8; 16] = [0; 16];
const PREFIX: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0xa, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

pub fn run_tests() {
    crate::helpers::println(b"=== Router Advertisement Tests ===");
    ensure_vdev_modules();
    in_netns(b"NDISC_RA_ROUTERS", routers);
    in_netns(b"NDISC_RA_MAX_ADDRS", max_addrs);
    in_netns(b"NDISC_RA_STATIC_PREFIX", static_prefix);
    in_netns(b"NDISC_RA_AUTO_PREFIX", auto_prefix);
    in_netns(b"NDISC_RA_AUTO_ROUTE", auto_route);
    in_netns(b"NDISC_RA_TWO_HOURS", two_hours);
    in_netns(b"NDISC_RA_KEEP_DOWN", keep_down);
    in_netns(b"NDISC_DAD_RESTART", dad_restart);
    in_netns(b"NDISC_RA_FLOOR", floor);
    in_netns(b"NDISC_RA_FOREVER", forever);
    in_netns(b"NDISC_RA_SLLA_LEN", slla_len);
}

/// A prefix information option: the prefix, its length, flags and
/// valid lifetime in seconds
pub(super) struct Pio {
    pub prefix: [u8; 16],
    pub len: u8,
    pub flags: u8,
    pub valid: u32,
}

/// A host: the far end of a veth pair, and the socket at the near end
pub(super) struct Host {
    pub tap: i32,
    pub dev: u32,
    pub mac: [u8; 6],
}

impl Host {
    /// The pair `near`/`far`, both up and running: a frame sent before
    /// that is dropped, and a socket bound to a device that is down
    /// has ENETDOWN pending
    pub(super) fn new(t: &mut T, nl: &mut Nl, near: &[u8], far: &[u8]) -> Option<Self> {
        t.eq(b"veth", create_veth_req(nl, near, far, None), 0);
        let near = get_link_by_name(nl, near).ok()?;
        let far = get_link_by_name(nl, far).ok()?;
        for l in [&near, &far] {
            t.eq(b"up", set_link_up(nl, l.ifindex, true).into(), 0);
        }
        let running = |nl: &mut Nl, i| {
            get_link(nl, i).is_some_and(|l| l.flags & IFF_RUNNING != 0 && l.operstate == IF_OPER_UP)
        };
        let both = settle(nl, 2, &|nl| {
            i64::from(running(nl, near.ifindex)) + i64::from(running(nl, far.ifindex))
        });
        t.eq(b"running", both, 2);
        let tap = bound(SOCK_RAW, ETH_P_ALL, near.ifindex as i32);
        t.ok(b"tap", tap >= 0, tap.into());
        Some(Self {
            tap,
            dev: far.ifindex,
            mac: far.mac,
        })
    }

    /// Router `n` advertises itself for `lifetime` seconds, with `pio`
    pub(super) fn advertise(&self, n: u8, lifetime: u16, pio: Option<&Pio>) -> i64 {
        let (src, mac) = node(n);
        let mut m = [0u8; 56];
        m[0] = RA;
        m[6..8].copy_from_slice(&lifetime.to_be_bytes());
        m[16..24].copy_from_slice(&slla(mac));
        let mut len = 24;
        if let Some(p) = pio {
            let o = &mut m[24..56];
            (o[0], o[1], o[2], o[3]) = (OPT_PREFIX, 4, p.len, p.flags);
            o[4..8].copy_from_slice(&p.valid.to_be_bytes());
            o[8..12].copy_from_slice(&p.valid.to_be_bytes());
            o[16..32].copy_from_slice(&p.prefix);
            len = 56;
        }
        self.send(&src, &ALL_NODES, &m[..len])
    }

    /// Send ICMPv6 message `m`, hop limit 255, from `src` to `dst`: 0,
    /// or what send returned instead of the frame's length
    pub(super) fn send(&self, src: &[u8; 16], dst: &[u8; 16], m: &[u8]) -> i64 {
        let mut f = [0u8; FRAME];
        let n = frame(&mut f, self.mac, (src, dst), 255, m);
        match sys_send(self.tap, &f[..n], 0) {
            r if r == n as i64 => 0,
            r => r,
        }
    }
}

/// How many default routes go through router `n` on device `dev`
fn via(nl: &mut Nl, n: u8, dev: u32) -> i64 {
    let gw = node(n).0;
    count6(nl, &|r| r.dst_len == 0 && r.gw == gw && r.oif == dev)
}

fn routers(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let Some(h) = Host::new(&mut t, &mut nl, b"ra0\0", b"ra1\0") else {
        return false;
    };
    let Some(h2) = Host::new(&mut t, &mut nl, b"rb0\0", b"rb1\0") else {
        return false;
    };
    let (d, d2) = (h.dev, h2.dev);
    let defaults = |nl: &mut Nl| count6(nl, &|r| r.dst_len == 0 && r.gw != DEFAULT);

    // Two routers on one link
    t.eq(b"send", h.advertise(1, 600, None), 0);
    t.eq(b"first router", settle(&mut nl, 1, &|nl| via(nl, 1, d)), 1);
    t.eq(b"send", h.advertise(2, 600, None), 0);
    t.eq(b"second router", settle(&mut nl, 1, &|nl| via(nl, 2, d)), 1);
    t.eq(b"first stays", via(&mut nl, 1, d), 1);
    // The same router on another link
    t.eq(b"send", h2.advertise(1, 600, None), 0);
    t.eq(b"other link", settle(&mut nl, 1, &|nl| via(nl, 1, d2)), 1);
    t.eq(b"three", defaults(&mut nl), 3);
    // Again: no second route for it; then gone, alone
    t.eq(b"send", h.advertise(2, 900, None), 0);
    t.eq(b"send", h.advertise(2, 0, None), 0);
    t.eq(b"withdrawn", settle(&mut nl, 0, &|nl| via(nl, 2, d)), 0);
    t.eq(b"two left", defaults(&mut nl), 2);
    t.eq(b"first left", via(&mut nl, 1, d), 1);
    t.eq(b"other link left", via(&mut nl, 1, d2), 1);

    // A prefix both links have
    let mut pio = Pio {
        prefix: PREFIX,
        len: 64,
        flags: PIO_ONLINK,
        valid: 600,
    };
    let on = |nl: &mut Nl, dev| count_dev(nl, PREFIX, 64, dev);
    t.eq(b"send", h.advertise(1, 600, Some(&pio)), 0);
    t.eq(b"prefix", settle(&mut nl, 1, &|nl| on(nl, d)), 1);
    t.eq(b"send", h2.advertise(1, 600, Some(&pio)), 0);
    t.eq(
        b"prefix, other link",
        settle(&mut nl, 1, &|nl| on(nl, d2)),
        1,
    );
    t.eq(b"prefix stays", on(&mut nl, d), 1);
    t.eq(b"send", h.advertise(1, 600, Some(&pio)), 0);
    pio.valid = 0;
    t.eq(b"send", h2.advertise(1, 600, Some(&pio)), 0);
    t.eq(b"prefix withdrawn", settle(&mut nl, 0, &|nl| on(nl, d2)), 0);
    t.eq(b"prefix left", on(&mut nl, d), 1);
    t.eq(b"routers left", defaults(&mut nl), 2);

    close(h.tap);
    close(h2.tap);
    !t.failed()
}

/// How many IPv6 addresses device `dev` has
pub(super) fn addrs(nl: &mut Nl, dev: u32) -> i64 {
    let mut n = 0;
    let mut r = Req::new(RTM_GETADDR, 0, &ifaddr(AF_INET6, 0, 0));
    nl.dump(&mut r, &mut |m| {
        n += i64::from(m.ty == RTM_NEWADDR && m.body.len() >= 8 && m.u32_at(4) == dev);
    });
    n
}

fn max_addrs(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let Some(h) = Host::new(&mut t, &mut nl, b"ma0\0", b"ma1\0") else {
        return false;
    };
    let d = h.dev;
    let limit = c"/proc/sys/net/ipv6/conf/ma1/max_addresses";
    t.ok(b"limit", write_file(limit, b"3") > 0, 0);
    t.eq(b"link-local", settle(&mut nl, 1, &|nl| addrs(nl, d)), 1);
    // Four prefixes: room for two addresses beside the link-local one
    for k in 1..=4 {
        let mut pio = Pio {
            prefix: PREFIX,
            len: 64,
            flags: PIO_ONLINK | PIO_AUTO,
            valid: 600,
        };
        pio.prefix[5] = 0xc0 + k;
        t.eq(b"send", h.advertise(1, 0, Some(&pio)), 0);
    }
    // A router's route, last: all before it is dealt with
    t.eq(b"send", h.advertise(2, 600, None), 0);
    t.eq(b"dealt with", settle(&mut nl, 1, &|nl| via(nl, 2, d)), 1);
    t.eq(b"addresses", addrs(&mut nl, d), 3);
    close(h.tap);
    !t.failed()
}

fn static_prefix(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let Some(h) = Host::new(&mut t, &mut nl, b"sp0\0", b"sp1\0") else {
        return false;
    };
    let d = h.dev;
    let mut pio = Pio {
        prefix: PREFIX,
        len: 64,
        flags: PIO_ONLINK,
        valid: 600,
    };
    pio.prefix[5] = 0xd0;
    let prefix = pio.prefix;
    let mut addr = prefix;
    addr[15] = 1;
    let on = |nl: &mut Nl| count_dev(nl, prefix, 64, d);
    t.eq(b"address", add_addr6(&mut nl, d, addr, 64).into(), 0);
    t.eq(b"its route", settle(&mut nl, 1, &|nl| on(nl)), 1);
    // Each advertisement is followed by a router's, whose route shows
    // that the one before it was dealt with
    t.eq(b"send", h.advertise(1, 0, Some(&pio)), 0);
    t.eq(b"send", h.advertise(2, 600, None), 0);
    t.eq(b"renewed", settle(&mut nl, 1, &|nl| via(nl, 2, d)), 1);
    t.eq(b"one route", on(&mut nl), 1);
    pio.valid = 0;
    t.eq(b"send", h.advertise(1, 0, Some(&pio)), 0);
    t.eq(b"send", h.advertise(3, 600, None), 0);
    t.eq(b"withdrawn", settle(&mut nl, 1, &|nl| via(nl, 3, d)), 1);
    t.eq(b"route stays", on(&mut nl), 1);

    // The other order: the router's prefix first, then an address
    pio.prefix[5] = 0xd1;
    pio.valid = 600;
    let prefix = pio.prefix;
    let mut addr = prefix;
    addr[15] = 1;
    let on = |nl: &mut Nl| count_dev(nl, prefix, 64, d);
    t.eq(b"send", h.advertise(1, 0, Some(&pio)), 0);
    t.eq(b"advertised", settle(&mut nl, 1, &|nl| on(nl)), 1);
    t.eq(b"address", add_addr6(&mut nl, d, addr, 64).into(), 0);
    t.eq(b"still one", on(&mut nl), 1);
    pio.valid = 0;
    t.eq(b"send", h.advertise(1, 0, Some(&pio)), 0);
    t.eq(b"send", h.advertise(4, 600, None), 0);
    t.eq(b"withdrawn", settle(&mut nl, 1, &|nl| via(nl, 4, d)), 1);
    t.eq(b"taken over", on(&mut nl), 1);
    close(h.tap);
    !t.failed()
}

fn auto_prefix(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let Some(h) = Host::new(&mut t, &mut nl, b"ap0\0", b"ap1\0") else {
        return false;
    };
    let d = h.dev;
    let mut pio = Pio {
        prefix: PREFIX,
        len: 64,
        flags: PIO_ONLINK | PIO_AUTO,
        valid: 600,
    };
    pio.prefix[5] = 0xd2;
    let prefix = pio.prefix;
    let on = |nl: &mut Nl| count_dev(nl, prefix, 64, d);
    t.eq(b"link-local", settle(&mut nl, 1, &|nl| addrs(nl, d)), 1);
    t.eq(b"send", h.advertise(1, 0, Some(&pio)), 0);
    t.eq(b"address", settle(&mut nl, 2, &|nl| addrs(nl, d)), 2);
    t.eq(b"one route", on(&mut nl), 1);
    pio.valid = 0;
    t.eq(b"send", h.advertise(1, 0, Some(&pio)), 0);
    t.eq(b"withdrawn", settle(&mut nl, 0, &|nl| on(nl)), 0);
    close(h.tap);
    !t.failed()
}

/// The address a device with `mac` makes in `prefix`: the prefix and
/// the modified EUI-64
fn slaac(prefix: [u8; 16], m: [u8; 6]) -> [u8; 16] {
    let mut addr = prefix;
    addr[8..].copy_from_slice(&[m[0] ^ 2, m[1], m[2], 0xff, 0xfe, m[3], m[4], m[5]]);
    addr
}

/// Address `addr` of `dev` as RTM_GETADDR shows it: its flags, and
/// the preferred and valid lifetimes it has left, seconds
/// (IFA_CACHEINFO)
fn ifa_of(nl: &mut Nl, dev: u32, addr: [u8; 16]) -> Option<(u32, u32, u32)> {
    const IFA_CACHEINFO: u16 = 6;
    const IFA_FLAGS: u16 = 8;
    let mut found = None;
    let mut r = Req::new(RTM_GETADDR, 0, &ifaddr(AF_INET6, 0, 0));
    nl.dump(&mut r, &mut |m| {
        let it = m.ty == RTM_NEWADDR
            && m.body.len() >= 8
            && m.u32_at(4) == dev
            && m.attr(8, IFA_ADDRESS) == Some(&addr[..]);
        if let (true, Some(ci)) = (it, m.attr(8, IFA_CACHEINFO))
            && ci.len() >= 8
        {
            let word = |i: usize| u32::from_ne_bytes([ci[i], ci[i + 1], ci[i + 2], ci[i + 3]]);
            let flags = m.attr_u32(8, IFA_FLAGS).unwrap_or(m.body[2].into());
            found = Some((flags, word(0), word(4)));
        }
    });
    found
}

fn two_hours(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let Some(h) = Host::new(&mut t, &mut nl, b"th0\0", b"th1\0") else {
        return false;
    };
    let d = h.dev;
    let mut pio = Pio {
        prefix: PREFIX,
        len: 64,
        flags: PIO_ONLINK | PIO_AUTO,
        valid: 86_400,
    };
    pio.prefix[5] = 0xd5;
    let addr = slaac(pio.prefix, h.mac);
    let valid = |nl: &mut Nl| ifa_of(nl, d, addr).map_or(-1, |(_, _, v)| i64::from(v));
    t.eq(b"link-local", settle(&mut nl, 1, &|nl| addrs(nl, d)), 1);
    t.eq(b"send", h.advertise(1, 0, Some(&pio)), 0);
    t.eq(b"address", settle(&mut nl, 2, &|nl| addrs(nl, d)), 2);
    let v = valid(&mut nl);
    t.ok(b"a day", v > 86_300 && v <= 86_400, v);
    // Five seconds: each advertisement is followed by a router's,
    // whose route shows that the one before it was dealt with
    pio.valid = 5;
    t.eq(b"send", h.advertise(1, 0, Some(&pio)), 0);
    t.eq(b"send", h.advertise(2, 600, None), 0);
    t.eq(b"dealt with", settle(&mut nl, 1, &|nl| via(nl, 2, d)), 1);
    let (_, p, v) = ifa_of(&mut nl, d, addr).unwrap_or((0, 0, 0));
    t.ok(b"two hours", v > 7100 && v <= 7200, v.into());
    t.ok(b"preferred", p <= 5, p.into());
    pio.valid = 100_000;
    t.eq(b"send", h.advertise(1, 0, Some(&pio)), 0);
    t.eq(b"send", h.advertise(3, 600, None), 0);
    t.eq(b"dealt with", settle(&mut nl, 1, &|nl| via(nl, 3, d)), 1);
    let v = valid(&mut nl);
    t.ok(b"longer", v > 99_900 && v <= 100_000, v);
    close(h.tap);
    !t.failed()
}

fn floor(name: &'static [u8]) -> bool {
    const IFA_F_DEPRECATED: u32 = 0x20;
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let Some(h) = Host::new(&mut t, &mut nl, b"fl0\0", b"fl1\0") else {
        return false;
    };
    let d = h.dev;
    let mut pio = Pio {
        prefix: PREFIX,
        len: 64,
        flags: PIO_AUTO,
        valid: 600,
    };
    pio.prefix[5] = 0xd6;
    let addr = slaac(pio.prefix, h.mac);
    t.eq(b"link-local", settle(&mut nl, 1, &|nl| addrs(nl, d)), 1);
    t.eq(b"send", h.advertise(1, 0, Some(&pio)), 0);
    t.eq(b"address", settle(&mut nl, 2, &|nl| addrs(nl, d)), 2);
    // Less than two hours left: an advertisement cuts nothing off
    // it, whether it says five seconds or none
    for (n, valid) in [(2, 5), (3, 0)] {
        pio.valid = valid;
        t.eq(b"send", h.advertise(1, 0, Some(&pio)), 0);
        t.eq(b"send", h.advertise(n, 600, None), 0);
        t.eq(b"dealt with", settle(&mut nl, 1, &|nl| via(nl, n, d)), 1);
        let (_, p, v) = ifa_of(&mut nl, d, addr).unwrap_or((0, 0, 0));
        t.ok(b"what was left", v > 580 && v <= 600, v.into());
        t.ok(b"preferred", p <= valid, p.into());
        if valid == 0 {
            // Linux's addrconf_prefix_rcv_add_addr schedules addrconf_verify()
            // asynchronously on addrconf_wq to set IFA_F_DEPRECATED.
            let dep = settle(&mut nl, 1, &|nl| {
                ifa_of(nl, d, addr).map_or(0, |(f, _, _)| i64::from(f & IFA_F_DEPRECATED != 0))
            });
            t.eq(b"deprecated", dep, 1);
        }
    }
    close(h.tap);
    !t.failed()
}

fn forever(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let Some(h) = Host::new(&mut t, &mut nl, b"fe0\0", b"fe1\0") else {
        return false;
    };
    let d = h.dev;
    let mut pio = Pio {
        prefix: PREFIX,
        len: 64,
        flags: PIO_ONLINK | PIO_AUTO,
        valid: u32::MAX,
    };
    pio.prefix[5] = 0xd7;
    let prefix = pio.prefix;
    t.eq(b"link-local", settle(&mut nl, 1, &|nl| addrs(nl, d)), 1);
    t.eq(b"send", h.advertise(1, 0, Some(&pio)), 0);
    t.eq(b"address", settle(&mut nl, 2, &|nl| addrs(nl, d)), 2);
    let mut by_hand = prefix;
    by_hand[15] = 9;
    t.eq(b"by hand", add_addr6(&mut nl, d, by_hand, 64).into(), 0);
    t.eq(b"gone again", del_addr6(&mut nl, d, by_hand, 64).into(), 0);
    // The advertised address is there for ever, and so is its route
    let left = core::cell::Cell::new(0);
    let n = count6(&mut nl, &|r| {
        let it = r.dst == prefix && r.dst_len == 64 && r.oif == d;
        if it {
            left.set(r.expires);
        }
        it
    });
    t.eq(b"route stays", n, 1);
    t.eq(b"for ever", left.get().into(), 0);
    close(h.tap);
    !t.failed()
}

fn slla_len(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let Some(h) = Host::new(&mut t, &mut nl, b"fs0\0", b"fs1\0") else {
        return false;
    };
    let d = h.dev;
    let (src, mac) = node(4);
    let mut prefix = PREFIX;
    prefix[5] = 0xd8;
    // The option two units long, then the prefix for 600 seconds
    let mut m = [0u8; 64];
    m[0] = RA;
    m[6..8].copy_from_slice(&600u16.to_be_bytes());
    m[16..24].copy_from_slice(&slla(mac));
    m[17] = 2;
    let o = &mut m[32..64];
    (o[0], o[1], o[2], o[3]) = (OPT_PREFIX, 4, 64, PIO_ONLINK | PIO_AUTO);
    o[4..8].copy_from_slice(&600u32.to_be_bytes());
    o[8..12].copy_from_slice(&600u32.to_be_bytes());
    o[16..32].copy_from_slice(&prefix);
    t.eq(b"link-local", settle(&mut nl, 1, &|nl| addrs(nl, d)), 1);
    t.eq(b"send", h.send(&src, &ALL_NODES, &m), 0);
    t.eq(b"its router", settle(&mut nl, 1, &|nl| via(nl, 4, d)), 1);
    // One in order after it, dealt with: so was the first
    t.eq(b"send", h.advertise(5, 600, None), 0);
    t.eq(b"dealt with", settle(&mut nl, 1, &|nl| via(nl, 5, d)), 1);
    t.eq(b"no address", addrs(&mut nl, d), 1);
    let routes = count6(&mut nl, &|r| r.dst == prefix && r.dst_len == 64);
    t.eq(b"no route", routes, 0);
    close(h.tap);
    !t.failed()
}

fn keep_down(name: &'static [u8]) -> bool {
    const IFA_F_TENTATIVE: u32 = 0x40;
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let Some(h) = Host::new(&mut t, &mut nl, b"kd0\0", b"kd1\0") else {
        return false;
    };
    let d = h.dev;
    let keep = c"/proc/sys/net/ipv6/conf/kd1/keep_addr_on_down";
    t.ok(b"keep", write_file(keep, b"1") > 0, 0);
    let mut pio = Pio {
        prefix: PREFIX,
        len: 64,
        flags: PIO_ONLINK | PIO_AUTO,
        valid: 600,
    };
    pio.prefix[5] = 0xd6;
    let advertised = pio.prefix;
    // Two addresses set by hand, in a prefix of their own: the second
    // runs duplicate detection
    let mut own = PREFIX;
    own[5] = 0xd7;
    let (mut quick, mut slow) = (own, own);
    (quick[15], slow[15]) = (1, 2);
    let local = |nl: &mut Nl, a: [u8; 16]| count6(nl, &|r| r.dst == a && r.dst_len == 128);
    let tentative = |nl: &mut Nl| {
        ifa_of(nl, d, slow).map_or(-1, |(f, _, _)| i64::from(f & IFA_F_TENTATIVE != 0))
    };
    t.eq(b"link-local", settle(&mut nl, 1, &|nl| addrs(nl, d)), 1);
    t.eq(b"send", h.advertise(1, 0, Some(&pio)), 0);
    t.eq(b"made one", settle(&mut nl, 2, &|nl| addrs(nl, d)), 2);
    t.eq(b"by hand", add_addr6(&mut nl, d, quick, 64).into(), 0);
    let mut r = Req::new(RTM_NEWADDR, NLM_F_CREATE, &ifaddr(AF_INET6, 64, d));
    r.attr(IFA_LOCAL, &slow).attr(IFA_ADDRESS, &slow);
    t.eq(b"by hand, detected", nl.ack(&mut r).into(), 0);
    for _ in 0..2 {
        settle(&mut nl, 0, &|nl| tentative(nl));
    }
    t.eq(b"detection done", tentative(&mut nl), 0);
    t.eq(
        b"local route",
        settle(&mut nl, 1, &|nl| local(nl, quick)),
        1,
    );

    t.eq(b"down", set_link_up(&mut nl, d, false).into(), 0);
    t.eq(b"two kept", addrs(&mut nl, d), 2);
    t.eq(b"no local route", local(&mut nl, quick), 0);
    t.eq(b"tentative", tentative(&mut nl), 1);

    t.eq(b"up", set_link_up(&mut nl, d, true).into(), 0);
    t.eq(
        b"on-link route",
        settle(&mut nl, 1, &|nl| count_dev(nl, own, 64, d)),
        1,
    );
    t.eq(
        b"local route back",
        settle(&mut nl, 1, &|nl| local(nl, quick)),
        1,
    );
    for _ in 0..2 {
        settle(&mut nl, 0, &|nl| tentative(nl));
    }
    t.eq(b"detected again", tentative(&mut nl), 0);
    t.eq(
        b"link-local back",
        settle(&mut nl, 3, &|nl| addrs(nl, d)),
        3,
    );
    t.ok(
        b"made one gone",
        ifa_of(&mut nl, d, slaac(advertised, h.mac)).is_none(),
        0,
    );
    t.eq(
        b"its prefix: no route",
        count_dev(&mut nl, advertised, 64, d),
        0,
    );
    close(h.tap);
    !t.failed()
}

fn dad_restart(name: &'static [u8]) -> bool {
    const IFA_F_TENTATIVE: u32 = 0x40;
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let Some(h) = Host::new(&mut t, &mut nl, b"dr0\0", b"dr1\0") else {
        return false;
    };
    let d = h.dev;
    let keep = c"/proc/sys/net/ipv6/conf/dr1/keep_addr_on_down";
    t.ok(b"keep", write_file(keep, b"1") > 0, 0);
    let mut addr = PREFIX;
    (addr[5], addr[15]) = (0xd8, 1);
    let tentative = |nl: &mut Nl| {
        ifa_of(nl, d, addr).map_or(-1, |(f, _, _)| i64::from(f & IFA_F_TENTATIVE != 0))
    };
    t.eq(b"link-local", settle(&mut nl, 1, &|nl| addrs(nl, d)), 1);
    let mut r = Req::new(RTM_NEWADDR, NLM_F_CREATE, &ifaddr(AF_INET6, 64, d));
    r.attr(IFA_LOCAL, &addr).attr(IFA_ADDRESS, &addr);
    t.eq(b"address", nl.ack(&mut r).into(), 0);
    t.eq(b"tentative", tentative(&mut nl), 1);
    // Detection takes a second at least. Down and up after 0.6 s: at
    // 1.1 s the first run's second is over, the second run's is not
    sleep_ms(600);
    t.eq(b"down", set_link_up(&mut nl, d, false).into(), 0);
    t.eq(b"up", set_link_up(&mut nl, d, true).into(), 0);
    sleep_ms(500);
    t.eq(b"still tentative", tentative(&mut nl), 1);
    for _ in 0..2 {
        settle(&mut nl, 0, &|nl| tentative(nl));
    }
    t.eq(b"detected", tentative(&mut nl), 0);
    close(h.tap);
    !t.failed()
}

fn auto_route(name: &'static [u8]) -> bool {
    const RTPROT_KERNEL: u8 = 2;
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let Some(h) = Host::new(&mut t, &mut nl, b"ar0\0", b"ar1\0") else {
        return false;
    };
    let d = h.dev;
    let mut pio = Pio {
        prefix: PREFIX,
        len: 64,
        flags: PIO_ONLINK | PIO_AUTO,
        valid: 600,
    };
    pio.prefix[5] = 0xd3;
    let prefix = pio.prefix;
    let on = |nl: &mut Nl| count_dev(nl, prefix, 64, d);
    t.eq(b"link-local", settle(&mut nl, 1, &|nl| addrs(nl, d)), 1);
    t.eq(b"send", h.advertise(1, 0, Some(&pio)), 0);
    t.eq(b"address", settle(&mut nl, 2, &|nl| addrs(nl, d)), 2);
    let left = core::cell::Cell::new((0, 0));
    let n = count6(&mut nl, &|r| {
        let it = r.dst == prefix && r.dst_len == 64 && r.oif == d;
        if it {
            left.set((r.proto, r.expires));
        }
        it
    });
    let (proto, expires) = left.get();
    t.eq(b"one route", n, 1);
    t.eq(b"the kernel's", proto.into(), RTPROT_KERNEL.into());
    t.ok(b"expires", expires > 0 && expires <= 60_000, expires.into());
    let addr = slaac(prefix, h.mac);
    t.eq(b"delete", del_addr6(&mut nl, d, addr, 64).into(), 0);
    t.eq(b"address gone", addrs(&mut nl, d), 1);
    t.eq(b"route stays", on(&mut nl), 1);
    close(h.tap);
    !t.failed()
}
