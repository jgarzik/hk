//! The host as a router: ip0 is one network (10.66.0.0/24), ip2 the
//! other (10.67.0.0/24), each with its wire

use core::ffi::CStr;
use hk_syscall::{PACKET_VNET_HDR, sys_attach_filter, sys_fork, sys_kill, sys_setsockopt};

use super::*;
use crate::arch::fpu::pin;
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::packet::raw::{insns, psock};
use crate::net::packet::vnet::vh;
use crate::net::routing::fib_rules::{FRA_IIFNAME, frh, rule_req};
use crate::net::sk::{self, bind, close};
use crate::net::tcp::snmp::{Mib, SNMP};
use crate::net::tcp::xfer::wait_child;
use crate::path::Path;
use crate::proc::sysctl::write_file;

const NETSTAT: &CStr = c"/proc/net/netstat";
/// The router's address on the second network, and a host there
pub const ME2: [u8; 4] = [10, 67, 0, 1];
pub const FAR: [u8; 4] = [10, 67, 0, 2];
const TIME_EXCEEDED: u8 = 11;
const UNREACH: u8 = 3;
const PARAMETERPROB: u8 = 12;

pub fn run_tests() {
    in_netns(b"IP_FWD", plain);
    in_netns(b"IP_FWD_TTL", ttl);
    in_netns(b"IP_FWD_MTU", mtu);
    in_netns(b"IP_FWD_GSO", gso);
    in_netns(b"IP_FWD_UNREACH", unreach);
    in_netns(b"IP_FWD_L2", link_types);
    in_netns(b"IP_FWD_MARTIANS", martians);
    in_netns(b"IP_RP_FILTER", rp_filter);
    in_netns(b"IP_RP_FILTER_RULE", rp_filter_rule);
    in_netns(b"IP_ACCEPT_LOCAL", accept_local);
    in_netns(b"IP_CUSTOM_LOCAL", custom_local);
    in_netns(b"IP_SRC_VMARK", src_vmark);
    in_netns(b"IP_FWD_OPTIONS", options);
    in_netns(b"IP_SOURCE_ROUTE", source_route);
    in_netns(b"IP_STRICT_ROUTE", strict_route);
    in_netns(b"IP_BC_FORWARDING", bc_forwarding);
    in_netns(b"IP_FWD_PRIORITY", priority);
    in_netns(b"IP_FWD_TO_LO", to_lo);
    in_netns(b"IP_FWD_LO_ROUTE_GONE", lo_route_gone);
}

/// Write `val` to net.ipv4.conf.`dev`.`name`
pub fn conf(dev: &[u8], name: &[u8], val: &[u8]) -> bool {
    let path: Path = Path::new()
        .with(b"/proc/sys/net/ipv4/conf/")
        .with(dev)
        .with(b"/")
        .with(name);
    write_file(&path, val) > 0
}

/// The router
pub struct Router {
    /// The first network's wire, where the sender is
    pub a: Wire,
    /// The second's
    pub b: Wire,
}

impl Router {
    pub fn new(t: &mut T) -> Option<Self> {
        let a = Wire::new(t)?;
        let b = Wire::pair(t, [b"ip2\0", b"ip3\0"], ME2, FAR)?;
        // Whatever the namespace began with
        for d in [&b"all"[..], b"ip0", b"ip2"] {
            t.ok(b"rp_filter", conf(d, b"rp_filter", b"0\n"), 0);
        }
        t.ok(b"forwarding", conf(b"all", b"forwarding", b"1\n"), 0);
        (!t.failed()).then_some(Self { a, b })
    }
}

/// `name` of /proc/net/snmp's `tag` row
fn snmp(tag: &[u8], name: &[u8]) -> i64 {
    Mib::read(SNMP).map_or(-1, |m| m.val(tag, name))
}

/// A UDP packet from `src` to `dst` with `n` bytes of data (at most 1400)
fn udp(src: [u8; 4], dst: [u8; 4], n: usize, frag: u16, out: &mut [u8]) -> usize {
    let mut u = [0u8; 1408];
    let d: [u8; 1400] = core::array::from_fn(|i| i as u8);
    let k = udp_dgram(1000, 6700, &d[..n], &mut u);
    let mut ip = Ip::new(IPPROTO_UDP, src, dst);
    ip.frag = frag;
    ip.build(&u[..k], out)
}

/// Give a header its checksum
fn fix(h: &mut [u8]) {
    let ihl = usize::from(h[0] & 15) * 4;
    h[10..12].fill(0);
    let c = csum(&h[..ihl]);
    h[10..12].copy_from_slice(&c.to_be_bytes());
}

/// A UDP packet's header with options `opt` (a multiple of 4 bytes)
fn with_opts(src: [u8; 4], dst: [u8; 4], opt: &[u8], out: &mut [u8]) -> usize {
    let mut p = [0u8; 64];
    let n = udp(src, dst, 4, 0, &mut p);
    let o = opt.len();
    out[..20].copy_from_slice(&p[..20]);
    out[20..20 + o].copy_from_slice(opt);
    out[20 + o..n + o].copy_from_slice(&p[20..n]);
    out[0] = 0x45 + (o / 4) as u8;
    out[2..4].copy_from_slice(&((n + o) as u16).to_be_bytes());
    fix(out);
    n + o
}

/// The next UDP packet on `w`; its length
fn next_udp(w: &Wire, ms: u64, out: &mut [u8]) -> usize {
    w.next(ETH_P_IP, ms, out, &|d| d[9] == IPPROTO_UDP)
}

/// The next ICMP message to the sender: type, code and the 4 bytes after
/// the checksum
pub fn next_icmp(w: &Wire, ms: u64) -> Option<(u8, u8, [u8; 4])> {
    let mut p = [0u8; 1600];
    let n = w.next(ETH_P_IP, ms, &mut p, &|d| d[9] == IPPROTO_ICMP);
    let h = usize::from(p[0] & 15) * 4;
    (n >= h + 8).then(|| (p[h], p[h + 1], [p[h + 4], p[h + 5], p[h + 6], p[h + 7]]))
}

/// Check the next ICMP message
fn want_icmp(t: &mut T, w: &Wire, what: &[u8], ty: u8, code: u8) -> [u8; 4] {
    let got = next_icmp(w, 1000);
    let (gt, gc, rest) = got.unwrap_or((255, 255, [0; 4]));
    t.eq(what, i64::from(gt) << 8 | i64::from(gc), {
        i64::from(ty) << 8 | i64::from(code)
    });
    rest
}

/// Off: dropped and counted as an address error. On: the packet goes out
/// the other side unchanged but for TTL and checksum.
fn plain(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(r) = Router::new(&mut t) else {
        return false;
    };
    let (mut p, mut q) = ([0u8; 1500], [0u8; 1500]);
    let n = udp(PEER, FAR, 100, 0x4000, &mut p);
    conf(b"all", b"forwarding", b"0\n");
    let bad = snmp(b"Ip", b"InAddrErrors");
    r.a.put_ip(&p[..n]);
    t.eq(b"not forwarding", next_udp(&r.b, 100, &mut q) as i64, 0);
    t.eq(b"InAddrErrors", snmp(b"Ip", b"InAddrErrors") - bad, 1);
    conf(b"all", b"forwarding", b"1\n");
    let fwd = snmp(b"Ip", b"ForwDatagrams");
    let del = snmp(b"Ip", b"InDelivers");
    r.a.put_ip(&p[..n]);
    t.eq(b"forwarded", next_udp(&r.b, 1000, &mut q) as i64, n as i64);
    t.eq(b"TTL", i64::from(q[8]), 63);
    t.eq(b"checksum", i64::from(csum(&q[..20])), 0);
    p[8] = 63;
    fix(&mut p);
    t.ok(b"the rest", p[..n] == q[..n], 0);
    t.eq(b"ForwDatagrams", snmp(b"Ip", b"ForwDatagrams") - fwd, 1);
    t.eq(b"InDelivers", snmp(b"Ip", b"InDelivers") - del, 0);
    // The router's far address is its own
    let rx = sk::udp();
    bind(rx, ME2, 6700);
    let n = udp(PEER, ME2, 9, 0, &mut p);
    r.a.put_ip(&p[..n]);
    sk::poll1(rx, 1, 1000);
    t.eq(b"to us", sk::recv(rx, &mut q, sk::MSG_DONTWAIT), 9);
    close(rx);
    // One direction only: the receiving device decides
    conf(b"ip0", b"forwarding", b"0\n");
    let n = udp(PEER, FAR, 10, 0, &mut p);
    r.a.put_ip(&p[..n]);
    t.eq(b"ip0 off", next_udp(&r.b, 100, &mut q) as i64, 0);
    let n = udp(FAR, PEER, 10, 0, &mut p);
    r.b.put_ip(&p[..n]);
    t.eq(b"ip2 on", next_udp(&r.a, 1000, &mut q) as i64, n as i64);
    !t.failed()
}

/// The last hop: time exceeded, InHdrErrors
fn ttl(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(r) = Router::new(&mut t) else {
        return false;
    };
    let (mut p, mut q) = ([0u8; 100], [0u8; 100]);
    let n = udp(PEER, FAR, 8, 0, &mut p);
    for ttl in [1, 0] {
        p[8] = ttl;
        fix(&mut p);
        let bad = snmp(b"Ip", b"InHdrErrors");
        r.a.put_ip(&p[..n]);
        want_icmp(&mut t, &r.a, b"exceeded", TIME_EXCEEDED, 0);
        t.eq(b"InHdrErrors", snmp(b"Ip", b"InHdrErrors") - bad, 1);
    }
    t.eq(b"not sent", next_udp(&r.b, 50, &mut q) as i64, 0);
    p[8] = 2;
    fix(&mut p);
    r.a.put_ip(&p[..n]);
    t.eq(b"sent", next_udp(&r.b, 1000, &mut q) as i64, n as i64);
    t.eq(b"TTL", i64::from(q[8]), 1);
    !t.failed()
}

/// Set link `idx`'s MTU
fn set_mtu(nl: &mut Nl, idx: u32, mtu: u32) -> i64 {
    let mut m = Req::new(RTM_NEWLINK, 0, &ifinfo(idx, 0, 0));
    m.u32(IFLA_MTU, mtu);
    i64::from(nl.ack(&mut m))
}

/// Larger than the next link's MTU: frag needed with DF; else
/// fragments, whose own place in a fragmented datagram is kept
fn mtu(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut r) = Router::new(&mut t) else {
        return false;
    };
    t.eq(b"mtu", set_mtu(&mut r.b.nl, r.b.host, 1000), 0);
    let (mut p, mut q) = ([0u8; 1500], [0u8; 1500]);
    let n = udp(PEER, FAR, 1172, 0x4000, &mut p);
    let fails = snmp(b"Ip", b"FragFails");
    r.a.put_ip(&p[..n]);
    let rest = want_icmp(&mut t, &r.a, b"frag needed", UNREACH, 4);
    t.eq(
        b"next hop MTU",
        i64::from(u16::from_be_bytes([rest[2], rest[3]])),
        1000,
    );
    t.eq(b"FragFails", snmp(b"Ip", b"FragFails") - fails, 1);
    // 1180 bytes after the header: 976 and 204, of a datagram that has
    // more before and after it
    for (first, last, more) in [(0u16, 122u16, 0u16), (0x2000 | 100, 222, 0x2000)] {
        let n = udp(PEER, FAR, 1172, first, &mut p);
        r.a.put_ip(&p[..n]);
        let k = next_udp(&r.b, 1000, &mut q);
        t.eq(b"first", k as i64, 996);
        t.eq(
            b"first offset",
            i64::from(u16::from_be_bytes([q[6], q[7]])),
            i64::from(0x2000 | first),
        );
        t.ok(b"first data", q[20..996] == p[20..996], 0);
        t.eq(b"TTL", i64::from(q[8]), 63);
        let k = next_udp(&r.b, 1000, &mut q);
        t.eq(b"last", k as i64, 224);
        t.eq(
            b"last offset",
            i64::from(u16::from_be_bytes([q[6], q[7]])),
            i64::from(more | last),
        );
        t.ok(b"last data", q[20..224] == p[996..1200], 0);
        t.eq(b"checksum", i64::from(csum(&q[..20])), 0);
    }
    !t.failed()
}

/// An skb of many packets that may not be fragmented is judged by its
/// packets (Linux ip_exceeds_mtu, skb_gso_validate_network_len): it goes
/// through whole while each fits the next link
fn gso(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut r) = Router::new(&mut t) else {
        return false;
    };
    t.eq(b"mtu", set_mtu(&mut r.b.nl, r.b.host, 1000), 0);
    let tx = psock(SOCK_RAW, 0);
    t.eq(b"vnet", sk::setint(tx, PACKET_VNET_HDR, 1), 0);
    let (mut f, mut q) = ([0u8; 1500], [0u8; 1500]);
    f[10..16].copy_from_slice(&r.a.mac);
    f[16..22].copy_from_slice(&PEER_MAC);
    f[22..24].copy_from_slice(&ETH_P_IP.to_be_bytes());
    let n = udp(PEER, FAR, 1300, 0x4000, &mut f[24..]);
    let to = Sll::new(ETH_P_IP, r.a.wire as i32);
    // Packets of exactly the MTU, and one byte longer
    for (size, pass) in [(972u16, true), (973, false)] {
        // NEEDS_CSUM, UDP_L4
        f[..10].copy_from_slice(&vh(1, 5, 42, size, 34, 6));
        let sent = sendto_ll(tx, &f[..24 + n], &to, 20);
        t.eq(b"send", sent, (24 + n) as i64);
        let got = next_udp(&r.b, if pass { 1000 } else { 50 }, &mut q);
        t.eq(b"whole", got as i64, if pass { n as i64 } else { 0 });
        if !pass {
            let rest = want_icmp(&mut t, &r.a, b"frag needed", UNREACH, 4);
            let mtu = u16::from_be_bytes([rest[2], rest[3]]);
            t.eq(b"next hop MTU", i64::from(mtu), 1000);
        }
    }
    close(tx);
    !t.failed()
}

/// Add a route of type `ty` to `dst`/32
fn typed(nl: &mut Nl, dst: [u8; 4], ty: u8) -> i64 {
    let h = rtmsg(32, RT_TABLE_MAIN, RTPROT_BOOT, RT_SCOPE_UNIVERSE, ty);
    let mut r = Req::new(RTM_NEWROUTE, NLM_F_CREATE, &h);
    r.attr(RTA_DST, &dst);
    i64::from(nl.ack(&mut r))
}

/// No way there: the sender is told why, and no more than its credit
/// allows (Linux ip_error)
fn unreach(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut r) = Router::new(&mut t) else {
        return false;
    };
    // Only ip_error's own limit
    write_file(c"/proc/sys/net/ipv4/icmp_ratemask", b"0\n");
    let mut p = [0u8; 100];
    let no = snmp(b"Ip", b"InNoRoutes");
    let no_x = Mib::read(NETSTAT).map_or(-1, |m| m.val(b"IpExt", b"InNoRoutes"));
    let n = udp(PEER, [10, 99, 0, 1], 8, 0, &mut p);
    r.a.put_ip(&p[..n]);
    want_icmp(&mut t, &r.a, b"no route", UNREACH, 0);
    let x = Mib::read(NETSTAT).map_or(-1, |m| m.val(b"IpExt", b"InNoRoutes"));
    t.eq(b"InNoRoutes", x - no_x, 1);
    t.eq(b"not in snmp", snmp(b"Ip", b"InNoRoutes") - no, 0);
    for (last, ty, code) in [(7u8, 7u8, 1u8), (8, 8, 13), (6, 6, 255)] {
        let dst = [10, 99, 1, last];
        t.eq(b"route", typed(&mut r.a.nl, dst, ty), 0);
        let n = udp([10, 66, 0, 100 + last], dst, 8, 0, &mut p);
        let perm = (0x80, 0);
        let host = r.a.host;
        crate::net::routing::neigh_nl::add(
            &mut r.a.nl,
            host,
            NLM_F_CREATE,
            perm,
            [10, 66, 0, 100 + last],
            Some(PEER_MAC),
            0,
        );
        r.a.put_ip(&p[..n]);
        if code == 255 {
            t.ok(b"blackhole", next_icmp(&r.a, 100).is_none(), 0);
        } else {
            want_icmp(&mut t, &r.a, b"error route", UNREACH, code);
        }
    }
    let src = [10, 66, 0, 2];
    let n = udp(src, [10, 99, 1, 7], 8, 0, &mut p);
    for _ in 0..20 {
        r.a.put_ip(&p[..n]);
    }
    let mut got = 0;
    while next_icmp(&r.a, 100).is_some() {
        got += 1;
    }
    // Five messages' credit, one more each second
    t.ok(b"limited", (3..=8).contains(&got), got);
    !t.failed()
}

/// Only packets to the router's own link address are forwarded
fn link_types(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(r) = Router::new(&mut t) else {
        return false;
    };
    let (mut p, mut q) = ([0u8; 100], [0u8; 100]);
    let n = udp(PEER, FAR, 8, 0, &mut p);
    for dst in [[0xff; 6], [1, 0, 0x5e, 1, 2, 3], [2, 9, 9, 9, 9, 9]] {
        r.a.put(dst, PEER_MAC, ETH_P_IP, &p[..n]);
        t.eq(b"not ours", next_udp(&r.b, 50, &mut q) as i64, 0);
    }
    r.a.put_ip(&p[..n]);
    t.eq(b"ours", next_udp(&r.b, 1000, &mut q) as i64, n as i64);
    !t.failed()
}

/// Sources and destinations no router passes on
fn martians(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(r) = Router::new(&mut t) else {
        return false;
    };
    for d in [&b"all"[..], b"ip0"] {
        conf(d, b"log_martians", b"1\n");
    }
    let (mut p, mut q) = ([0u8; 100], [0u8; 100]);
    for (i, (src, dst)) in [
        (ME, FAR),
        (ME2, FAR),
        ([127, 0, 0, 1], FAR),
        ([224, 0, 0, 1], FAR),
        ([255; 4], FAR),
        (PEER, [127, 0, 0, 1]),
        (PEER, [10, 67, 0, 255]),
    ]
    .into_iter()
    .enumerate()
    {
        let n = udp(src, dst, 8, 0, &mut p);
        r.a.put_ip(&p[..n]);
        let got = next_udp(&r.b, 50, &mut q);
        t.eq(b"passed case", if got == 0 { -1 } else { i as i64 }, -1);
    }
    let n = udp(PEER, FAR, 8, 0, &mut p);
    r.a.put_ip(&p[..n]);
    t.eq(b"passed", next_udp(&r.b, 1000, &mut q) as i64, n as i64);
    !t.failed()
}

/// Reverse path filtering: strict (1) wants the route back to go out
/// the receiving device, loose (2) any route back
fn rp_filter(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(r) = Router::new(&mut t) else {
        return false;
    };
    let drops = || Mib::read(NETSTAT).map_or(-1, |m| m.val(b"TcpExt", b"IPReversePathFilter"));
    let (mut p, mut q) = ([0u8; 100], [0u8; 100]);
    let (wrong, none) = ([10, 67, 0, 77], [10, 99, 0, 1]);
    // (all, ip0), then whether each source passes; the larger counts
    for (all, dev, pass) in [
        (b"0\n", b"0\n", [true, true, true]),
        (b"0\n", b"1\n", [true, false, false]),
        (b"1\n", b"0\n", [true, false, false]),
        (b"1\n", b"2\n", [true, true, false]),
        (b"2\n", b"1\n", [true, true, false]),
    ] {
        conf(b"all", b"rp_filter", all);
        conf(b"ip0", b"rp_filter", dev);
        for (src, pass) in [PEER, wrong, none].into_iter().zip(pass) {
            let before = drops();
            let n = udp(src, FAR, 8, 0, &mut p);
            r.a.put_ip(&p[..n]);
            let got = next_udp(&r.b, if pass { 1000 } else { 50 }, &mut q);
            t.eq(b"passed", got as i64, if pass { n as i64 } else { 0 });
            t.eq(b"counted", drops() - before, i64::from(!pass));
        }
    }
    // Packets for the router itself are filtered too
    conf(b"all", b"rp_filter", b"1\n");
    let rx = sk::udp();
    bind(rx, ME, 6700);
    for (src, want) in [(wrong, sk::EAGAIN), (PEER, 8)] {
        let n = udp(src, ME, 8, 0, &mut p);
        r.a.put_ip(&p[..n]);
        sk::poll1(rx, 1, if want > 0 { 1000 } else { 50 });
        let got = sk::recv(rx, &mut q, sk::MSG_DONTWAIT);
        t.eq(b"to us", got, want);
    }
    close(rx);
    !t.failed()
}

/// The way back of a packet passing through is looked up as if it came
/// in by the device it leaves by (Linux __fib_validate_source's
/// flowi4_iif), that of one for us as if from here: a rule for the far
/// network's device decides for the first alone
fn rp_filter_rule(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut r) = Router::new(&mut t) else {
        return false;
    };
    conf(b"all", b"rp_filter", b"1\n");
    let wrong = [10, 67, 0, 77];
    // Table 200 has the two sources' networks the other way around
    for (dst, oif) in [(PEER, r.b.host), (wrong, r.a.host)] {
        let e = crate::net::routing::route_iif::add_route_tbl(&mut r.a.nl, dst, 32, None, oif, 200);
        t.eq(b"route", e, 0);
    }
    let flags = NLM_F_CREATE | NLM_F_EXCL;
    let mut q = rule_req(RTM_NEWRULE, flags, frh(0, 0, 200, 1), 100, &|q| {
        q.attr(FRA_IIFNAME, b"ip2\0");
    });
    let rx = sk::udp();
    bind(rx, ME, 6700);
    let (mut p, mut d) = ([0u8; 100], [0u8; 100]);
    for rule in [false, true] {
        if rule {
            t.eq(b"rule", i64::from(r.a.nl.ack(&mut q)), 0);
        }
        for (src, main) in [(PEER, true), (wrong, false)] {
            let pass = main != rule;
            let n = udp(src, FAR, 8, 0, &mut p);
            r.a.put_ip(&p[..n]);
            let got = next_udp(&r.b, if pass { 1000 } else { 50 }, &mut d);
            t.eq(b"through", got as i64, if pass { n as i64 } else { 0 });
            let n = udp(src, ME, 8, 0, &mut p);
            r.a.put_ip(&p[..n]);
            sk::poll1(rx, 1, if main { 1000 } else { 50 });
            let got = sk::recv(rx, &mut d, sk::MSG_DONTWAIT);
            t.eq(b"to us", got, if main { 8 } else { sk::EAGAIN });
        }
    }
    close(rx);
    !t.failed()
}

/// One of our own addresses as a source from outside: only with
/// accept_local
fn accept_local(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(r) = Router::new(&mut t) else {
        return false;
    };
    let (mut p, mut q) = ([0u8; 100], [0u8; 100]);
    let rx = sk::udp();
    bind(rx, ME, 6700);
    for (on, want) in [(b"0\n", sk::EAGAIN), (b"1\n", 8), (b"0\n", sk::EAGAIN)] {
        conf(b"ip0", b"accept_local", on);
        let n = udp(ME2, ME, 8, 0, &mut p);
        r.a.put_ip(&p[..n]);
        sk::poll1(rx, 1, if want > 0 { 1000 } else { 50 });
        let got = sk::recv(rx, &mut q, sk::MSG_DONTWAIT);
        t.eq(b"own source", got, want);
        let n = udp(ME2, FAR, 8, 0, &mut p);
        r.a.put_ip(&p[..n]);
        let got = next_udp(&r.b, if want > 0 { 1000 } else { 50 }, &mut q);
        t.eq(
            b"forwarded",
            got as i64,
            if want > 0 { n as i64 } else { 0 },
        );
    }
    close(rx);
    !t.failed()
}

/// A local route in the main table makes its address one of ours: no
/// packet from outside has it as its source (Linux
/// fib_has_custom_local_routes, set by the route's type)
fn custom_local(name: &'static [u8]) -> bool {
    const RT_SCOPE_HOST: u8 = 254;
    let mut t = T::new(name);
    let Some(mut r) = Router::new(&mut t) else {
        return false;
    };
    set_flags(&mut r.a.nl, 1, IFF_UP, IFF_UP);
    let src = [10, 66, 0, 50];
    let (mut p, mut q) = ([0u8; 100], [0u8; 100]);
    let n = udp(src, FAR, 8, 0, &mut p);
    r.a.put_ip(&p[..n]);
    let got = next_udp(&r.b, 1000, &mut q);
    t.eq(b"a stranger's", got as i64, n as i64);
    let h = rtmsg(32, RT_TABLE_MAIN, RTPROT_BOOT, RT_SCOPE_HOST, RTN_LOCAL);
    let mut m = Req::new(RTM_NEWROUTE, NLM_F_CREATE, &h);
    m.attr(RTA_DST, &src);
    m.u32(RTA_OIF, 1);
    t.eq(b"route", i64::from(r.a.nl.ack(&mut m)), 0);
    r.a.put_ip(&p[..n]);
    t.eq(b"ours", next_udp(&r.b, 50, &mut q) as i64, 0);
    !t.failed()
}

/// A rule that sends marked traffic elsewhere: without src_valid_mark
/// the lookup back does not see the mark. No mark is set on received
/// packets here, so a rule for mark 0 is the visible half.
fn src_vmark(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(r) = Router::new(&mut t) else {
        return false;
    };
    let (mut p, mut q) = ([0u8; 100], [0u8; 100]);
    conf(b"all", b"rp_filter", b"1\n");
    for v in [b"1\n", b"0\n"] {
        t.ok(b"src_valid_mark", conf(b"ip0", b"src_valid_mark", v), 0);
        let n = udp(PEER, FAR, 8, 0, &mut p);
        r.a.put_ip(&p[..n]);
        t.eq(b"passed", next_udp(&r.b, 1000, &mut q) as i64, n as i64);
    }
    !t.failed()
}

/// Record route and timestamps get the address of the device the
/// packet leaves by
fn options(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(r) = Router::new(&mut t) else {
        return false;
    };
    let (mut p, mut q) = ([0u8; 200], [0u8; 200]);
    // Record route with two free slots
    let rr = [7, 11, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let n = with_opts(PEER, FAR, &rr, &mut p);
    r.a.put_ip(&p[..n]);
    t.eq(b"rr", next_udp(&r.b, 1000, &mut q) as i64, n as i64);
    t.eq(b"rr pointer", i64::from(q[22]), 8);
    t.ok(b"rr slot", q[23..27] == ME2, i64::from(q[24]));
    t.ok(b"rr free", q[27..31] == [0; 4], 0);
    t.eq(b"checksum", i64::from(csum(&q[..32])), 0);
    // Timestamps with addresses
    let ts = [68, 12, 5, 1, 0, 0, 0, 0, 0, 0, 0, 0];
    let n = with_opts(PEER, FAR, &ts, &mut p);
    r.a.put_ip(&p[..n]);
    t.eq(b"ts", next_udp(&r.b, 1000, &mut q) as i64, n as i64);
    t.eq(b"ts pointer", i64::from(q[22]), 13);
    t.ok(b"ts stamp", q[28..32] != [0; 4], 0);
    t.eq(b"checksum", i64::from(csum(&q[..32])), 0);
    // A bad one is answered
    let n = with_opts(PEER, FAR, &[7, 2, 4, 0], &mut p);
    r.a.put_ip(&p[..n]);
    want_icmp(&mut t, &r.a, b"bad option", PARAMETERPROB, 0);
    !t.failed()
}

/// Loose source routes are followed only where both "all" and the
/// device accept them; each hop swaps its address into the route
fn source_route(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(r) = Router::new(&mut t) else {
        return false;
    };
    let (mut p, mut q) = ([0u8; 200], [0u8; 200]);
    let opt = [131, 11, 4, 10, 67, 0, 2, 10, 68, 0, 9, 0];
    let n = with_opts(PEER, ME, &opt, &mut p);
    for (all, dev) in [(b"0\n", b"0\n"), (b"0\n", b"1\n"), (b"1\n", b"0\n")] {
        conf(b"all", b"accept_source_route", all);
        conf(b"ip0", b"accept_source_route", dev);
        r.a.put_ip(&p[..n]);
        t.eq(b"refused", next_udp(&r.b, 50, &mut q) as i64, 0);
    }
    conf(b"all", b"accept_source_route", b"1\n");
    conf(b"ip0", b"accept_source_route", b"1\n");
    r.a.put_ip(&p[..n]);
    t.eq(b"followed", next_udp(&r.b, 1000, &mut q) as i64, n as i64);
    t.ok(b"to the next hop", q[16..20] == FAR, i64::from(q[17]));
    t.eq(b"pointer", i64::from(q[22]), 8);
    t.ok(b"our address", q[23..27] == ME2, i64::from(q[24]));
    t.ok(b"hop to come", q[27..31] == [10, 68, 0, 9], 0);
    t.eq(b"checksum", i64::from(csum(&q[..32])), 0);
    // Past our own address on the way
    let own = [131, 11, 4, 10, 67, 0, 1, 10, 67, 0, 2, 0];
    let n = with_opts(PEER, ME, &own, &mut p);
    r.a.put_ip(&p[..n]);
    t.eq(b"own hop", next_udp(&r.b, 1000, &mut q) as i64, n as i64);
    t.ok(b"to the last", q[16..20] == FAR, i64::from(q[17]));
    t.eq(b"pointer", i64::from(q[22]), 12);
    // Passing through a host that is not on the route
    let n = with_opts(PEER, FAR, &opt, &mut p);
    r.a.put_ip(&p[..n]);
    t.eq(b"in transit", next_udp(&r.b, 1000, &mut q) as i64, n as i64);
    t.eq(b"pointer", i64::from(q[22]), 4);
    // The route's last hop is ours
    let rx = sk::udp();
    bind(rx, ME2, 6700);
    let n = with_opts(PEER, ME, &[131, 7, 4, 10, 67, 0, 1, 0], &mut p);
    r.a.put_ip(&p[..n]);
    sk::poll1(rx, 1, 1000);
    t.eq(b"ends here", sk::recv(rx, &mut q, sk::MSG_DONTWAIT), 4);
    close(rx);
    !t.failed()
}

/// A strict source route names every router: a hop behind a gateway, or
/// a host not on the route, is an error
fn strict_route(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut r) = Router::new(&mut t) else {
        return false;
    };
    conf(b"all", b"accept_source_route", b"1\n");
    conf(b"ip0", b"accept_source_route", b"1\n");
    let oif = r.b.host;
    let a = route(
        &mut r.b.nl,
        true,
        [10, 68, 0, 0],
        24,
        FAR,
        oif,
        NLM_F_CREATE,
    );
    t.eq(b"route", i64::from(a), 0);
    let (mut p, mut q) = ([0u8; 200], [0u8; 200]);
    let n = with_opts(PEER, ME, &[137, 7, 4, 10, 68, 0, 9, 0], &mut p);
    r.a.put_ip(&p[..n]);
    want_icmp(&mut t, &r.a, b"behind a gateway", UNREACH, 5);
    let n = with_opts(PEER, ME, &[137, 7, 4, 10, 67, 0, 2, 0], &mut p);
    r.a.put_ip(&p[..n]);
    t.eq(b"on link", next_udp(&r.b, 1000, &mut q) as i64, n as i64);
    let n = with_opts(PEER, FAR, &[137, 7, 4, 10, 67, 0, 9, 0], &mut p);
    r.a.put_ip(&p[..n]);
    let rest = want_icmp(&mut t, &r.a, b"not on it", PARAMETERPROB, 0);
    t.eq(b"pointer", i64::from(rest[0]), 16);
    !t.failed()
}

/// Directed broadcasts go on with bc_forwarding on "all" and the
/// receiving device, and then only there; without it the router itself
/// receives them, as it does one it sends
fn bc_forwarding(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(r) = Router::new(&mut t) else {
        return false;
    };
    let (mut p, mut f, mut d) = ([0u8; 100], [0u8; 200], [0u8; 16]);
    let far_all = [10, 67, 0, 255];
    let n = udp(PEER, far_all, 8, 0, &mut p);
    // A socket for each of the router's devices: the far wire's end is in
    // this namespace as well and takes the broadcast for itself
    let on = |t: &mut T, dev: &[u8]| {
        let fd = sk::udp();
        let r = sys_setsockopt(fd, sk::SO_BINDTODEVICE, dev);
        t.eq(b"device", r, 0);
        t.eq(b"reuse", sk::setint(fd, sk::SO_REUSEADDR, 1), 0);
        t.eq(b"bind", bind(fd, sk::ANY, 6700), 0);
        fd
    };
    let (near, far) = (on(&mut t, b"ip0\0"), on(&mut t, b"ip2\0"));
    let is_udp = |d: &[u8], _: &Sll| d[12..14] == ETH_P_IP.to_be_bytes() && d[23] == IPPROTO_UDP;
    for (all, dev, want) in [
        (b"0\n", b"1\n", false),
        (b"1\n", b"0\n", false),
        (b"1\n", b"1\n", true),
    ] {
        conf(b"all", b"bc_forwarding", all);
        conf(b"ip0", b"bc_forwarding", dev);
        r.a.put_ip(&p[..n]);
        let got = find(r.b.fd, &mut f, if want { 1000 } else { 50 }, &is_udp);
        t.eq(b"forwarded", i64::from(got.is_some()), i64::from(want));
        // Either for the router or for the far network
        sk::poll1(near, 1, if want { 50 } else { 1000 });
        let got = sk::recv(near, &mut d, sk::MSG_DONTWAIT);
        t.eq(b"received", got, if want { sk::EAGAIN } else { 8 });
        // It did not send it (Linux ip_mc_output is not called)
        sk::poll1(far, 1, 50);
        let got = sk::recv(far, &mut d, sk::MSG_DONTWAIT);
        t.eq(b"not looped back", got, sk::EAGAIN);
    }
    t.ok(b"to all", f[..6] == [0xff; 6], i64::from(f[0]));
    t.eq(b"TTL", i64::from(f[14 + 8]), 63);
    let r = sk::setint(far, sk::SO_BROADCAST, 1);
    t.eq(b"SO_BROADCAST", r, 0);
    t.eq(b"send", sk::send_to(far, b"all", far_all, 6700, 0), 3);
    sk::poll1(far, 1, 1000);
    t.eq(b"own", sk::recv(far, &mut d, sk::MSG_DONTWAIT), 3);
    close(near);
    close(far);
    !t.failed()
}

/// ip_forward_update_priority: the packet's priority comes from its TOS
fn priority(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let file = c"/proc/sys/net/ipv4/ip_forward_update_priority";
    t.ok(b"default", crate::proc::sysctl::reads(file, b"1\n"), 0);
    let pmtu = c"/proc/sys/net/ipv4/ip_forward_use_pmtu";
    t.ok(b"use_pmtu", crate::proc::sysctl::reads(pmtu, b"0\n"), 0);
    t.eq(b"range", write_file(file, b"2\n"), sk::EINVAL);
    t.eq(b"off", write_file(file, b"0\n"), 2);
    !t.failed()
}

/// A route out of lo leads nowhere: the packet goes around until its
/// TTL is spent, and no socket here gets it
fn to_lo(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut r) = Router::new(&mut t) else {
        return false;
    };
    set_flags(&mut r.a.nl, 1, IFF_UP, IFF_UP);
    let a = route(
        &mut r.a.nl,
        true,
        [10, 70, 0, 0],
        24,
        [0; 4],
        1,
        NLM_F_CREATE,
    );
    t.eq(b"route", i64::from(a), 0);
    let rx = sk::udp();
    bind(rx, sk::ANY, 6700);
    let (mut p, mut q) = ([0u8; 100], [0u8; 100]);
    let n = udp(PEER, [10, 70, 0, 1], 8, 0, &mut p);
    p[8] = 5;
    fix(&mut p);
    let fwd = snmp(b"Ip", b"ForwDatagrams");
    r.a.put_ip(&p[..n]);
    want_icmp(&mut t, &r.a, b"exceeded", TIME_EXCEEDED, 0);
    t.eq(b"ForwDatagrams", snmp(b"Ip", b"ForwDatagrams") - fwd, 4);
    t.eq(
        b"not delivered",
        sk::recv(rx, &mut q, sk::MSG_DONTWAIT),
        sk::EAGAIN,
    );
    close(rx);
    !t.failed()
}

/// Packets going around on lo keep their route: deleted meanwhile, none
/// leaves by the wider one it uncovers (Linux: an skb keeps its dst)
fn lo_route_gone(name: &'static [u8]) -> bool {
    const ROUNDS: u32 = 300;
    let mut t = T::new(name);
    let Some(mut r) = Router::new(&mut t) else {
        return false;
    };
    set_flags(&mut r.a.nl, 1, IFF_UP, IFF_UP);
    let dst = [10, 70, 0, 0];
    let wide = route(&mut r.b.nl, true, dst, 16, FAR, 0, NLM_F_CREATE);
    t.eq(b"wide route", i64::from(wide), 0);
    let mut p = [0u8; 100];
    let n = udp(PEER, [10, 70, 0, 1], 8, 0, &mut p);
    p[8] = 255;
    fix(&mut p);
    // Out of ip2: what went straight through has a TTL of 254, what had
    // been on lo less
    let straight = bound(SOCK_RAW, ETH_P_ALL, r.b.wire as i32);
    let strayed = bound(SOCK_RAW, ETH_P_ALL, r.b.wire as i32);
    for (fd, jt, jf) in [(straight, 0, 1), (strayed, 1, 0)] {
        let ttl = insns([
            (0x28, 0, 0, 12),
            (0x15, 0, 3, u32::from(ETH_P_IP)),
            (0x30, 0, 0, 22),
            (0x15, jt, jf, 254),
            (0x06, 0, 0, 0xffff),
            (0x06, 0, 0, 0),
        ]);
        t.eq(b"filter", sys_attach_filter(fd, &ttl), 0);
    }
    // They go around on the CPU that sent them: the routes come and go
    // on another
    let pid = sys_fork();
    if pid == 0 {
        pin(2);
        loop {
            r.a.put_ip(&p[..n]);
        }
    }
    pin(1);
    for _ in 0..ROUNDS {
        let add = route(&mut r.a.nl, true, dst, 24, [0; 4], 1, NLM_F_CREATE);
        let del = route(&mut r.a.nl, false, dst, 24, [0; 4], 1, 0);
        t.ok(b"routes", add == 0 && del == 0, i64::from(add.min(del)));
    }
    let ok = sk::poll1(straight, 1, 1000).0;
    sys_kill(pid, 9);
    wait_child(pid);
    t.eq(b"some went straight", ok, 1);
    let mut q = [0u8; 100];
    let ttl = if sk::poll1(strayed, 1, 50).0 == 1 {
        sk::recv(strayed, &mut q, sk::MSG_DONTWAIT);
        i64::from(q[22])
    } else {
        0
    };
    t.eq(b"none from lo", ttl, 0);
    close(straight);
    close(strayed);
    !t.failed()
}
