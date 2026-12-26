//! Neighbour solicitations as their receiver judges and answers them
//! (hk and Linux: ndisc_rcv, ndisc_recv_ns). They are made by hand on a
//! packet socket at one end of a veth pair; the other end owns the
//! address asked for, and the same socket sees what it answers. A valid
//! solicitation for a second address follows each, from a sender of
//! its own: its answer shows that the one before it was dealt with.
//!
//! - NDISC_NS_VALID: which solicitations are answered at all. One from
//!   the unspecified address (duplicate address detection) must go to
//!   the target's solicited-node address and carry no source link-layer
//!   address; the hop limit is 255 and the code 0; options have a
//!   length, the link-layer address one that of the device's address;
//!   the first of two such options counts, an unknown one is skipped
//! - NDISC_NS_DAD: a tentative address fails its detection for a valid
//!   solicitation from the unspecified address, not for one sent
//!   elsewhere than its solicited-node address
//! - NDISC_DAD_STOP: an address that failed stays tentative
//!   (addrconf_dad_stop), with IFA_F_DADFAILED beside
//! - NDISC_NS_REPLY: who is answered and remembered. The answer comes
//!   from the address asked for. A solicitation sent to the address
//!   itself is answered without the override flag and the target's
//!   link-layer address; one sent to a group without its sender's
//!   link-layer address is not answered, the sender being unknown,
//!   while one sent to the address itself has its sender solicited; a
//!   solicitation for another node's address leaves no neighbour entry
//!   for its sender

use core::cell::Cell;

use hk_syscall::{SOCK_RAW, sys_send};

use crate::harness::T;
use crate::helpers::sleep_ms;
use crate::net::device::vdev::{create_veth_req, ensure_vdev_modules, get_link_by_name};
use crate::net::ipv4::raw::csum;
use crate::net::ipv6::add_addr6;
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::*;
use crate::net::packet::raw::{ETH_P_ALL, Sll, bound, find};
use crate::net::sk::close;

const ETH_P_IPV6: [u8; 2] = [0x86, 0xdd];
const NEXTHDR_ICMPV6: u8 = 58;
pub(super) const ETH: usize = 14;
/// Where the ICMPv6 message starts in a frame
pub(super) const ICMP: usize = ETH + 40;
pub(super) const NS: u8 = 135;
pub(super) const NA: u8 = 136;
const OPT_SLLA: u8 = 1;
const NA_SOLICITED: u8 = 0x40;
const NA_OVERRIDE: u8 = 0x20;
const IFA_F_DADFAILED: u32 = 0x08;
const IFA_F_TENTATIVE: u32 = 0x40;
pub(super) const NDA_DST: u16 = 1;
pub(super) const IFA_FLAGS: u16 = 8;

pub(super) const ANY: [u8; 16] = [0; 16];
pub(super) const ALL_NODES: [u8; 16] = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
/// The address the solicitations ask for
const TARGET: [u8; 16] = [0xfd, 0, 0, 0xad, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
/// The address the solicitation after each asks for
const MARK: [u8; 16] = [0xfd, 0, 0, 0xad, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
/// An address under duplicate address detection
const TENT: [u8; 16] = [0xfd, 0, 0, 0xad, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3];

pub fn run_tests() {
    crate::helpers::println(b"=== Neighbour Solicitation Tests ===");
    ensure_vdev_modules();
    in_netns(b"NDISC_NS_VALID", valid);
    in_netns(b"NDISC_NS_DAD", dad);
    in_netns(b"NDISC_DAD_STOP", dad_stop);
    in_netns(b"NDISC_NS_REPLY", reply);
}

/// A node that is not there: its link-local address and Ethernet
/// address, both ending in `n`
pub(super) fn node(n: u8) -> ([u8; 16], [u8; 6]) {
    let mut a = [0u8; 16];
    (a[0], a[1], a[15]) = (0xfe, 0x80, n);
    (a, [2, 0, 0, 0, 0, n])
}

/// The solicited-node multicast address of `a`
pub(super) fn solicited(a: &[u8; 16]) -> [u8; 16] {
    let mut m = ALL_NODES;
    (m[11], m[12]) = (1, 0xff);
    m[13..].copy_from_slice(&a[13..]);
    m
}

/// The Ethernet address a frame for IPv6 address `a` goes to, if `a` is
/// not `own`'s
pub(super) fn eth_dst(a: &[u8; 16], own: [u8; 6]) -> [u8; 6] {
    if a[0] == 0xff {
        [0x33, 0x33, a[12], a[13], a[14], a[15]]
    } else {
        own
    }
}

/// A source link-layer address option for `mac`
pub(super) fn slla(mac: [u8; 6]) -> [u8; 8] {
    [OPT_SLLA, 1, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]]
}

/// A neighbour solicitation
struct Sol {
    src: [u8; 16],
    dst: [u8; 16],
    hops: u8,
    code: u8,
    target: [u8; 16],
    opts: [u8; 16],
    /// How much of `opts` it carries
    olen: usize,
}

impl Sol {
    /// A valid one for `target` from `src`, sent to its solicited-node
    /// address
    fn new(src: [u8; 16], target: [u8; 16], options: &[u8]) -> Self {
        let mut opts = [0u8; 16];
        opts[..options.len()].copy_from_slice(options);
        Self {
            src,
            dst: solicited(&target),
            hops: 255,
            code: 0,
            target,
            opts,
            olen: options.len(),
        }
    }

    /// The frame that carries it to the device whose address is `peer`
    fn frame(&self, out: &mut [u8; FRAME], peer: [u8; 6]) -> usize {
        let mut m = [0u8; 40];
        let len = 24 + self.olen;
        (m[0], m[1]) = (NS, self.code);
        m[8..24].copy_from_slice(&self.target);
        m[24..len].copy_from_slice(&self.opts[..self.olen]);
        frame(out, peer, (&self.src, &self.dst), self.hops, &m[..len])
    }
}

/// The most a frame made here holds
pub(super) const FRAME: usize = 160;

/// The frame that carries ICMPv6 message `m`, its checksum not yet
/// filled in, between the addresses `ends` (source, destination) to
/// the device whose Ethernet address is `peer`: its length
pub(super) fn frame(
    out: &mut [u8; FRAME],
    peer: [u8; 6],
    ends: (&[u8; 16], &[u8; 16]),
    hops: u8,
    m: &[u8],
) -> usize {
    let (src, dst) = ends;
    out.fill(0);
    out[..6].copy_from_slice(&eth_dst(dst, peer));
    out[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 0xee]);
    out[12..14].copy_from_slice(&ETH_P_IPV6);
    let ip = &mut out[ETH..];
    ip[0] = 0x60;
    ip[4..6].copy_from_slice(&(m.len() as u16).to_be_bytes());
    (ip[6], ip[7]) = (NEXTHDR_ICMPV6, hops);
    ip[8..24].copy_from_slice(src);
    ip[24..40].copy_from_slice(dst);
    out[ICMP..ICMP + m.len()].copy_from_slice(m);
    let ck = checksum(ends, m);
    out[ICMP + 2..ICMP + 4].copy_from_slice(&ck.to_be_bytes());
    ICMP + m.len()
}

/// The ICMPv6 checksum of message `m`: over the pseudo-header too
fn checksum(ends: (&[u8; 16], &[u8; 16]), m: &[u8]) -> u16 {
    let mut b = [0u8; 40 + FRAME];
    b[..16].copy_from_slice(ends.0);
    b[16..32].copy_from_slice(ends.1);
    b[32..36].copy_from_slice(&(m.len() as u32).to_be_bytes());
    b[39] = NEXTHDR_ICMPV6;
    b[40..40 + m.len()].copy_from_slice(m);
    csum(&b[..40 + m.len()])
}

/// The veth pair: the socket at the near end, the far end's link
struct Pair {
    tap: i32,
    far: u32,
    far_mac: [u8; 6],
    nl: Nl,
    /// Solicitations for MARK sent
    marks: Cell<u8>,
}

/// What the far end sent about a solicitation
#[derive(Default)]
struct Seen {
    /// Its advertisement for TARGET: the Ethernet destination, the
    /// flags, the length of the ICMPv6 message
    na: Option<([u8; 6], u8, usize)>,
    /// The address that advertisement came from
    from: [u8; 16],
    /// It solicited the sender, `Sol::src`
    ns: bool,
    /// The advertisement for MARK came
    mark: bool,
}

impl Pair {
    fn new(t: &mut T) -> Option<Self> {
        let mut nl = Nl::open()?;
        t.eq(
            b"veth",
            create_veth_req(&mut nl, b"nd0\0", b"nd1\0", None),
            0,
        );
        let near = get_link_by_name(&mut nl, b"nd0\0").ok()?;
        let far = get_link_by_name(&mut nl, b"nd1\0").ok()?;
        let tap = bound(SOCK_RAW, ETH_P_ALL, near.ifindex as i32);
        t.ok(b"tap", tap >= 0, tap.into());
        for l in [&near, &far] {
            t.eq(b"up", set_link_up(&mut nl, l.ifindex, true).into(), 0);
        }
        // MARK last: once it answers, TARGET does
        for a in [TARGET, MARK] {
            let r = add_addr6(&mut nl, far.ifindex, a, 64);
            t.eq(b"address", r.into(), 0);
        }
        let p = Self {
            tap,
            far: far.ifindex,
            far_mac: far.mac,
            nl,
            marks: Cell::new(0),
        };
        let ready = (0..40).any(|_| p.ask(&Sol::new(ANY, MARK, &[]), 50).mark);
        t.ok(b"ready", ready, 0);
        Some(p)
    }

    fn send(&self, s: &Sol) -> bool {
        let mut f = [0u8; FRAME];
        let n = s.frame(&mut f, self.far_mac);
        sys_send(self.tap, &f[..n], 0) == n as i64
    }

    /// Send `s`, then a valid solicitation for MARK: what the far end
    /// sent until it answered that one, for which it has `ms`
    fn ask(&self, s: &Sol, ms: u64) -> Seen {
        let mut seen = Seen::default();
        // The answer to this one goes to an Ethernet address of its own
        let k = self.marks.replace(self.marks.get().wrapping_add(1));
        let (from, mut mac) = node(0xc0);
        mac[4] = k;
        if !self.send(s) || !self.send(&Sol::new(from, MARK, &slla(mac))) {
            return seen;
        }
        let mut buf = [0u8; 256];
        let nd = |f: &[u8], _: &Sll| {
            f.len() >= ICMP + 24 && f[6..12] == self.far_mac && (f[ICMP] == NA || f[ICMP] == NS)
        };
        while let Some((n, _)) = find(self.tap, &mut buf, ms, &nd) {
            let about = &buf[ICMP + 8..ICMP + 24];
            if buf[ICMP] == NS {
                seen.ns |= about == s.src;
            } else if about == MARK {
                if buf[..6] == mac {
                    seen.mark = true;
                    break;
                }
            } else if about == TARGET && seen.na.is_none() {
                let mut to = [0u8; 6];
                to.copy_from_slice(&buf[..6]);
                seen.na = Some((to, buf[ICMP + 4] & 0x60, n - ICMP));
                seen.from.copy_from_slice(&buf[ETH + 8..ETH + 24]);
            }
        }
        seen
    }

    /// Whether the far end has a neighbour entry for `a`
    fn neighbour(&mut self, a: [u8; 16]) -> bool {
        let mut found = false;
        let far = self.far;
        let mut r = Req::new(
            RTM_GETNEIGH,
            0,
            &[AF_INET6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        );
        self.nl.dump(&mut r, &mut |m| {
            found |= m.ty == RTM_NEWNEIGH
                && m.body.len() >= 12
                && m.u32_at(4) == far
                && m.attr(12, NDA_DST) == Some(&a);
        });
        found
    }

    /// The flags of address `a` at the far end
    fn flags(&mut self, a: [u8; 16]) -> Option<u32> {
        let mut out = None;
        let far = self.far;
        let mut r = Req::new(RTM_GETADDR, 0, &ifaddr(AF_INET6, 0, 0));
        self.nl.dump(&mut r, &mut |m| {
            if m.ty == RTM_NEWADDR
                && m.body.len() >= 8
                && m.u32_at(4) == far
                && m.attr(8, IFA_ADDRESS) == Some(&a)
            {
                out = m.attr_u32(8, IFA_FLAGS);
            }
        });
        out
    }
}

/// Whether `s` is answered with `want`, the advertisement's Ethernet
/// destination and flags, or not at all
fn check(t: &mut T, p: &Pair, why: &'static [u8], s: &Sol, want: Option<([u8; 6], u8)>) {
    let seen = p.ask(s, 2000);
    t.ok(b"marker", seen.mark, 0);
    let got = seen.na.map(|(to, flags, _)| (to, flags));
    let code = seen.na.map_or(-1, |(to, flags, _)| {
        i64::from(to[5]) * 256 + i64::from(flags)
    });
    t.ok(why, got == want, code);
}

fn valid(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(p) = Pair::new(&mut t) else {
        return false;
    };
    let all_nodes = Some((eth_dst(&ALL_NODES, [0; 6]), NA_OVERRIDE));
    let to = |mac| Some((mac, NA_SOLICITED | NA_OVERRIDE));

    // From the unspecified address
    let good = Sol::new(ANY, TARGET, &[]);
    check(&mut t, &p, b"dad", &good, all_nodes);
    let s = Sol {
        dst: ALL_NODES,
        ..Sol::new(ANY, TARGET, &[])
    };
    check(&mut t, &p, b"dad to all nodes", &s, None);
    let s = Sol {
        dst: TARGET,
        ..Sol::new(ANY, TARGET, &[])
    };
    check(&mut t, &p, b"dad to the address", &s, None);
    let (_, mac) = node(0xa4);
    let s = Sol::new(ANY, TARGET, &slla(mac));
    check(&mut t, &p, b"dad with an address", &s, None);

    // From a neighbour
    let (src, mac) = node(0xa5);
    let s = Sol::new(src, TARGET, &slla(mac));
    check(&mut t, &p, b"neighbour", &s, to(mac));
    let s = Sol {
        hops: 254,
        ..Sol::new(src, TARGET, &slla(mac))
    };
    check(&mut t, &p, b"hop limit", &s, None);
    let s = Sol {
        code: 1,
        ..Sol::new(src, TARGET, &slla(mac))
    };
    check(&mut t, &p, b"code", &s, None);

    // Options
    let (src, mac) = node(0xa6);
    let mut long = [0u8; 16];
    long[..8].copy_from_slice(&slla(mac));
    long[1] = 2;
    let s = Sol::new(src, TARGET, &long);
    check(&mut t, &p, b"long address option", &s, None);
    let (src, mac) = node(0xa7);
    let mut two = [0u8; 16];
    two[..8].copy_from_slice(&slla(mac));
    two[8..].copy_from_slice(&slla(node(0x77).1));
    let s = Sol::new(src, TARGET, &two);
    check(&mut t, &p, b"first of two", &s, to(mac));
    let (src, mac) = node(0xa8);
    let mut zero = [0u8; 16];
    zero[..8].copy_from_slice(&slla(mac));
    zero[8] = 200;
    let s = Sol::new(src, TARGET, &zero);
    check(&mut t, &p, b"option of no length", &s, None);
    let s = Sol::new(src, TARGET, &long[..8]);
    check(&mut t, &p, b"option cut short", &s, None);
    let (src, mac) = node(0xa9);
    let mut unknown = [0u8; 16];
    (unknown[0], unknown[1]) = (200, 1);
    unknown[8..].copy_from_slice(&slla(mac));
    let s = Sol::new(src, TARGET, &unknown);
    check(&mut t, &p, b"unknown option", &s, to(mac));

    close(p.tap);
    !t.failed()
}

/// Add `TENT` at the far end without IFA_F_NODAD: tentative for a
/// second
fn tentative(t: &mut T, p: &mut Pair) {
    let mut r = Req::new(
        RTM_NEWADDR,
        NLM_F_CREATE | NLM_F_EXCL,
        &ifaddr(AF_INET6, 64, p.far),
    );
    r.attr(IFA_LOCAL, &TENT).attr(IFA_ADDRESS, &TENT);
    t.eq(b"tentative", p.nl.ack(&mut r).into(), 0);
}

/// Solicit `TENT` from the unspecified address until it has failed,
/// as it listens to its group a moment after it is added: its flags
fn fail(t: &mut T, p: &mut Pair) -> u32 {
    let mut f = 0;
    for _ in 0..10 {
        t.ok(b"marker", p.ask(&Sol::new(ANY, TENT, &[]), 2000).mark, 0);
        f = p.flags(TENT).unwrap_or(0);
        if f & IFA_F_DADFAILED != 0 {
            break;
        }
        sleep_ms(30);
    }
    f
}

fn dad(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut p) = Pair::new(&mut t) else {
        return false;
    };
    tentative(&mut t, &mut p);
    let s = Sol {
        dst: ALL_NODES,
        ..Sol::new(ANY, TENT, &[])
    };
    t.ok(b"marker", p.ask(&s, 2000).mark, 0);
    let f = p.flags(TENT);
    t.ok(
        b"kept",
        f.is_some_and(|f| f & IFA_F_DADFAILED == 0),
        f.map_or(-1, i64::from),
    );
    let f = fail(&mut t, &mut p);
    t.ok(b"failed", f & IFA_F_DADFAILED != 0, f.into());
    close(p.tap);
    !t.failed()
}

fn dad_stop(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut p) = Pair::new(&mut t) else {
        return false;
    };
    tentative(&mut t, &mut p);
    let f = fail(&mut t, &mut p);
    let both = IFA_F_DADFAILED | IFA_F_TENTATIVE;
    t.ok(b"flags", f & both == both, f.into());
    close(p.tap);
    !t.failed()
}

fn reply(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut p) = Pair::new(&mut t) else {
        return false;
    };
    // To the address itself: solicited, no override, no option
    let (src, mac) = node(0xb1);
    let s = Sol {
        dst: TARGET,
        ..Sol::new(src, TARGET, &slla(mac))
    };
    let seen = p.ask(&s, 2000);
    t.ok(b"marker", seen.mark, 0);
    let want = Some((mac, NA_SOLICITED, 24));
    let (_, flags, len) = seen.na.unwrap_or_default();
    t.ok(
        b"unicast",
        seen.na == want,
        i64::from(flags) * 1000 + len as i64,
    );
    t.ok(
        b"from the address",
        seen.from == TARGET,
        seen.from[15].into(),
    );

    // To the group by a stranger who does not say where it is
    let (src, _) = node(0xb2);
    let seen = p.ask(&Sol::new(src, TARGET, &[]), 2000);
    t.ok(b"marker", seen.mark, 0);
    t.ok(b"stranger not answered", seen.na.is_none(), 0);
    t.ok(b"stranger not solicited", !seen.ns, 0);

    // To the address itself by one: it is asked where it is
    let (src, _) = node(0xb4);
    let s = Sol {
        dst: TARGET,
        ..Sol::new(src, TARGET, &[])
    };
    let seen = p.ask(&s, 2000);
    t.ok(b"marker", seen.mark, 0);
    t.ok(b"sender solicited", seen.ns, 0);

    // For another node's address
    let (src, mac) = node(0xb3);
    let mut other = TARGET;
    other[15] = 0x99;
    let seen = p.ask(&Sol::new(src, other, &slla(mac)), 2000);
    t.ok(b"marker", seen.mark, 0);
    t.ok(b"not remembered", !p.neighbour(src), 0);
    // For ours: remembered
    let (src, mac) = node(0xb5);
    let seen = p.ask(&Sol::new(src, TARGET, &slla(mac)), 2000);
    t.ok(b"marker", seen.mark, 0);
    t.ok(b"remembered", p.neighbour(src), 0);

    close(p.tap);
    !t.failed()
}
