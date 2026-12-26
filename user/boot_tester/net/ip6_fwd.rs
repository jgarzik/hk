//! What a router forwards, and from which neighbour it asks (hk and
//! Linux: ip6_forward, ndisc_solicit). The router's two devices are
//! the far ends of two veth pairs; packets are made by hand on a
//! packet socket at the near end of the first, and a socket at the
//! near end of the second sees the router ask for the destination's
//! link-layer address when it forwards.
//!
//! - IP6_FWD_SRC: a packet from the unspecified address is not
//!   forwarded to another link; one from a link-local address is
//!   answered with destination unreachable, beyond scope of the source
//!   address's neighbour (ICMPV6_NOT_NEIGHBOUR)
//! - NDISC_NS_SOURCE: a solicitation for a packet whose source is not
//!   an address of the device goes from the device's link-local
//!   address, and is not sent when it has none (ndisc_send_ns)

use hk_syscall::{sys_bind, sys_sendto};

use crate::harness::T;
use crate::helpers::sleep_ms;
use crate::net::ipv6::{add_addr6, del_addr6, sin6, udp6};
use crate::net::ndisc_ns::{ETH, ICMP, NDA_DST, NS, node};
use crate::net::ndisc_ra::Host;
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::*;
use crate::net::packet::raw::find;
use crate::net::sk::close;
use crate::proc::sysctl::write_file;

const ECHO_REQUEST: u8 = 128;
const DEST_UNREACH: u8 = 1;
const NOT_NEIGHBOUR: u8 = 2;
const NDA_LLADDR: u16 = 2;
const NUD_PERMANENT: u16 = 0x80;
const ANY: [u8; 16] = [0; 16];
/// The link the packets come from, and the one they are for
const NEAR: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0xf0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const FAR: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0xf1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
/// An address of the router that is on neither link's device
const ELSEWHERE: [u8; 16] = [0xfd, 0, 0, 0xd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

pub fn run_tests() {
    crate::helpers::println(b"=== IPv6 Forwarding Tests ===");
    crate::net::device::vdev::ensure_vdev_modules();
    in_netns(b"IP6_FWD_SRC", fwd_src);
    in_netns(b"NDISC_NS_SOURCE", ns_source);
}

/// Host `n` of `net`
fn host(net: [u8; 16], n: u8) -> [u8; 16] {
    let mut a = net;
    a[15] = n;
    a
}

/// The router: its device on the near link and the one on the far
/// link, each with host 1 of its link's prefix
fn router(t: &mut T, nl: &mut Nl) -> Option<(Host, Host)> {
    let a = Host::new(t, nl, b"fw0\0", b"fw1\0")?;
    let b = Host::new(t, nl, b"fx0\0", b"fx1\0")?;
    t.eq(b"near", add_addr6(nl, a.dev, host(NEAR, 1), 64).into(), 0);
    t.eq(b"far", add_addr6(nl, b.dev, host(FAR, 1), 64).into(), 0);
    Some((a, b))
}

/// The solicitations for hosts of FAR the router sent on the far link:
/// for each the host and the address it came from
struct Asked {
    who: [u8; 8],
    from: [[u8; 16]; 8],
    n: usize,
}

impl Asked {
    /// Those until the one for host `last`
    fn until(b: &Host, last: u8) -> Self {
        let mut a = Self {
            who: [0; 8],
            from: [[0; 16]; 8],
            n: 0,
        };
        let mut buf = [0u8; 256];
        let ns = |f: &[u8], _: &_| {
            f.len() >= ICMP + 24
                && f[6..12] == b.mac
                && f[ICMP] == NS
                && f[ICMP + 8..ICMP + 23] == FAR[..15]
        };
        while a.n < a.who.len() && find(b.tap, &mut buf, 2000, &ns).is_some() {
            a.who[a.n] = buf[ICMP + 23];
            a.from[a.n].copy_from_slice(&buf[ETH + 8..ETH + 24]);
            a.n += 1;
            if buf[ICMP + 23] == last {
                break;
            }
        }
        a
    }

    /// The source of the first solicitation for host `n`
    fn from(&self, n: u8) -> Option<[u8; 16]> {
        let i = self.who[..self.n].iter().position(|w| *w == n)?;
        Some(self.from[i])
    }
}

/// Wait for the link-local address of `dev` to pass duplicate address
/// detection: the address
fn link_local(nl: &mut Nl, dev: u32) -> Option<[u8; 16]> {
    const IFA_F_TENTATIVE: u8 = 0x40;
    let mut out = None;
    for _ in 0..100 {
        let mut r = Req::new(RTM_GETADDR, 0, &ifaddr(AF_INET6, 0, 0));
        nl.dump(&mut r, &mut |m| {
            if m.ty == RTM_NEWADDR
                && m.body.len() >= 8
                && m.u32_at(4) == dev
                && m.body[2] & IFA_F_TENTATIVE == 0
                && let Some(a) = m.attr(8, IFA_ADDRESS)
                && a.len() == 16
                && a[..2] == [0xfe, 0x80]
            {
                let mut b = [0u8; 16];
                b.copy_from_slice(a);
                out = Some(b);
            }
        });
        if out.is_some() {
            break;
        }
        sleep_ms(50);
    }
    out
}

/// An echo request from `src` to host `n` of FAR, handed to the router
fn echo(a: &Host, src: &[u8; 16], n: u8) -> i64 {
    let m = [ECHO_REQUEST, 0, 0, 0, 0, 7, 0, n];
    a.send(src, &host(FAR, n), &m)
}

fn fwd_src(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let Some((a, b)) = router(&mut t, &mut nl) else {
        return false;
    };
    let all = c"/proc/sys/net/ipv6/conf/all/forwarding";
    t.ok(b"forwarding", write_file(all, b"1") > 0, 0);
    // The link-local sender is a neighbour the router knows
    let (ll, mac) = node(0xb1);
    let mut hdr = [0u8; 12];
    hdr[0] = AF_INET6;
    hdr[4..8].copy_from_slice(&a.dev.to_ne_bytes());
    hdr[8..10].copy_from_slice(&NUD_PERMANENT.to_ne_bytes());
    let mut r = Req::new(RTM_NEWNEIGH, NLM_F_CREATE | NLM_F_EXCL, &hdr);
    r.attr(NDA_DST, &ll).attr(NDA_LLADDR, &mac);
    t.eq(b"neighbour", nl.ack(&mut r).into(), 0);

    for h in [&a, &b] {
        t.ok(b"link-local", link_local(&mut nl, h.dev).is_some(), 0);
    }
    let global = host(NEAR, 5);
    t.eq(b"send", echo(&a, &global, 0x21), 0);
    let asked = Asked::until(&b, 0x21);
    t.ok(b"forwarded", asked.from(0x21).is_some(), 0);
    // From nowhere, from the link only, then one that is forwarded
    t.eq(b"send", echo(&a, &ANY, 0x22), 0);
    t.eq(b"send", echo(&a, &ll, 0x23), 0);
    t.eq(b"send", echo(&a, &global, 0x24), 0);
    let asked = Asked::until(&b, 0x24);
    t.ok(b"marker", asked.from(0x24).is_some(), 0);
    t.ok(b"unspecified", asked.from(0x22).is_none(), 0);
    t.ok(b"link-local", asked.from(0x23).is_none(), 0);
    // The answer to the link-local sender
    let mut buf = [0u8; 256];
    let unreach = |f: &[u8], _: &_| {
        f.len() >= ICMP + 8
            && f[..6] == mac
            && f[ICMP] == DEST_UNREACH
            && f[ICMP + 1] == NOT_NEIGHBOUR
    };
    let got = find(a.tap, &mut buf, 2000, &unreach);
    t.ok(b"not a neighbour", got.is_some(), 0);
    close(a.tap);
    close(b.tap);
    !t.failed()
}

/// A datagram from the router's address `src` (None: its choice) to
/// host `n` of FAR
fn datagram(src: Option<[u8; 16]>, n: u8) -> i64 {
    let fd = udp6();
    let mut r = 0;
    if let Some(a) = src {
        r = sys_bind(fd, &sin6(a, 0, 0));
    }
    if r == 0 {
        r = sys_sendto(fd, b"x", 0, &sin6(host(FAR, n), 9, 0));
    }
    close(fd);
    r
}

fn ns_source(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let Some((a, b)) = router(&mut t, &mut nl) else {
        return false;
    };
    t.eq(b"lo up", set_link_up(&mut nl, 1, true).into(), 0);
    t.eq(
        b"elsewhere",
        add_addr6(&mut nl, 1, ELSEWHERE, 128).into(),
        0,
    );
    let d = b.dev;
    let Some(ll) = link_local(&mut nl, d) else {
        t.ok(b"link-local", false, 0);
        return false;
    };

    // From an address of the device, then from one of another device
    t.eq(b"send", datagram(None, 0x31), 1);
    t.eq(b"send", datagram(Some(ELSEWHERE), 0x32), 1);
    let asked = Asked::until(&b, 0x32);
    let from = asked.from(0x31);
    t.ok(b"from its address", from == Some(host(FAR, 1)), 0);
    let from = asked.from(0x32);
    t.ok(
        b"from link-local",
        from == Some(ll),
        from.map_or(-1, |f| f[0].into()),
    );

    // Without a link-local address: not asked at all
    t.eq(b"delete", del_addr6(&mut nl, d, ll, 64).into(), 0);
    t.eq(b"send", datagram(Some(ELSEWHERE), 0x33), 1);
    t.eq(b"send", datagram(None, 0x34), 1);
    let asked = Asked::until(&b, 0x34);
    t.ok(b"marker", asked.from(0x34).is_some(), 0);
    t.ok(b"not asked", asked.from(0x33).is_none(), 0);
    close(a.tap);
    close(b.tap);
    !t.failed()
}
