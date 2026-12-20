//! ARP as net.ipv4.conf's arp_* attributes have it (Linux arp_process,
//! arp_solicit)

use super::forward::{FAR, ME2, Router, conf};
use super::input::{arp, has_ll};
use super::*;
use crate::helpers::sleep_ms;
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::routing::neigh_nl;
use crate::net::sk::{self, bind, close};
use crate::net::tcp::snmp::{Mib, NETSTAT};

const REQUEST: u8 = 1;
const REPLY: u8 = 2;
const BCAST: [u8; 6] = [0xff; 6];

pub fn run_tests() {
    in_netns(b"ARP_MARTIANS", martians);
    in_netns(b"ARP_IGNORE", ignore);
    in_netns(b"ARP_FILTER", filter);
    in_netns(b"ARP_ACCEPT", accept);
    in_netns(b"ARP_DROP_GARP", drop_garp);
    in_netns(b"ARP_ANNOUNCE", announce);
    in_netns(b"ARP_NOTIFY", notify);
    in_netns(b"IP_L2_MULTICAST", l2_multicast);
}

/// Ask for `tip` from `sip` on `w`'s wire: is there an answer?
fn answered(w: &Wire, sip: [u8; 4], tip: [u8; 4]) -> bool {
    let q = arp(REQUEST, 1, PEER_MAC, sip, [0; 6], tip);
    w.put(BCAST, PEER_MAC, ETH_P_ARP, &q);
    let mut r = [0u8; 28];
    let want = |d: &[u8]| d[7] == REPLY && d[14..18] == tip && d[24..28] == sip;
    w.next(ETH_P_ARP, 150, &mut r, &want) == 28
}

fn known(w: &mut Wire, ip: [u8; 4]) -> bool {
    neigh_nl::get(&mut w.nl, w.host, 0, ip).is_ok()
}

/// Requests no host sends are not answered and teach nothing
fn martians(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut w) = Wire::new(&mut t) else {
        return false;
    };
    for sip in [ME, [224, 0, 0, 1], [255; 4], [127, 0, 0, 1]] {
        let last = i64::from(sip[3]);
        t.ok(b"no answer", !answered(&w, sip, ME), last);
        t.ok(b"not learnt", !known(&mut w, sip), last);
    }
    t.ok(b"127.0.0.1", !answered(&w, PEER, [127, 0, 0, 1]), 0);
    t.ok(b"somebody else", !answered(&w, PEER, [10, 66, 0, 9]), 0);
    t.ok(b"us", answered(&w, PEER, ME), 0);
    t.ok(b"a probe", answered(&w, [0; 4], ME), 0);
    !t.failed()
}

/// arp_ignore: which of our addresses are told where
fn ignore(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut r) = Router::new(&mut t) else {
        return false;
    };
    // An address of host scope on ip0
    let host = [10, 66, 0, 99];
    let mut ifa = ifaddr(2, 32, r.a.host);
    ifa[3] = 254; // RT_SCOPE_HOST
    let mut m = Req::new(RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, &ifa);
    m.attr(IFA_LOCAL, &host);
    t.eq(b"host address", i64::from(r.a.nl.ack(&mut m)), 0);
    let foreign = [10, 99, 0, 1];
    let z = [0; 4];
    // mode: (from PEER for ME, ME2, host; from another subnet for ME;
    // a probe for ME2)
    for (mode, want) in [
        (b"0\n", [true, true, true, true, true]),
        (b"1\n", [true, false, true, true, false]),
        (b"2\n", [true, false, true, false, false]),
        (b"3\n", [true, true, false, true, true]),
        (b"4\n", [true, true, true, true, true]),
        (b"8\n", [false; 5]),
    ] {
        t.ok(b"arp_ignore", conf(b"ip0", b"arp_ignore", mode), 0);
        for (i, (sip, tip)) in [
            (PEER, ME),
            (PEER, ME2),
            (PEER, host),
            (foreign, ME),
            (z, ME2),
        ]
        .into_iter()
        .enumerate()
        {
            let got = answered(&r.a, sip, tip);
            t.ok(
                b"mode, case",
                got == want[i],
                i64::from(mode[0]) * 10 + i as i64,
            );
        }
    }
    !t.failed()
}

/// arp_filter: only the device we would answer by answers
fn filter(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(r) = Router::new(&mut t) else {
        return false;
    };
    let count = || Mib::read(NETSTAT).map_or(-1, |m| m.val(b"TcpExt", b"ArpFilter"));
    t.ok(b"off", answered(&r.a, FAR, ME), 0);
    t.ok(b"on", conf(b"ip0", b"arp_filter", b"1\n"), 0);
    let n = count();
    t.ok(b"the way back is ip2", !answered(&r.a, FAR, ME), 0);
    t.eq(b"ArpFilter", count() - n, 1);
    t.ok(b"the way back is ip0", answered(&r.a, PEER, ME), 0);
    !t.failed()
}

/// arp_accept: unsolicited ARP makes an entry never, always, from the
/// device's subnets
fn accept(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut w) = Wire::new(&mut t) else {
        return false;
    };
    let tell = |w: &Wire, op, ip, tip| {
        let p = arp(op, 1, PEER_MAC, ip, PEER_MAC, tip);
        w.put(BCAST, PEER_MAC, ETH_P_ARP, &p);
        sleep_ms(50);
    };
    for (i, (mode, near, far)) in [
        (b"0\n", false, false),
        (b"1\n", true, true),
        (b"2\n", true, false),
    ]
    .into_iter()
    .enumerate()
    {
        t.ok(b"arp_accept", conf(b"ip0", b"arp_accept", mode), 0);
        for (j, op) in [REQUEST, REPLY].into_iter().enumerate() {
            let c = (i * 10 + j) as u8;
            let (a, b) = ([10, 66, 0, 100 + c], [10, 98, 0, 100 + c]);
            tell(&w, op, a, a);
            tell(&w, op, b, b);
            t.ok(b"gratuitous, near", known(&mut w, a) == near, i64::from(c));
            t.ok(b"gratuitous, far", known(&mut w, b) == far, i64::from(c));
        }
        // A reply nobody asked for; a request for somebody else tells
        // nothing even then
        let (a, b) = ([10, 66, 0, 200 + i as u8], [10, 66, 0, 210 + i as u8]);
        tell(&w, REPLY, a, ME);
        tell(&w, REQUEST, b, [10, 66, 0, 9]);
        t.ok(b"unsolicited", known(&mut w, a) == near, i as i64);
        t.ok(b"overheard", !known(&mut w, b), i as i64);
    }
    !t.failed()
}

/// drop_gratuitous_arp: not even a known entry is changed
fn drop_garp(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut w) = Wire::new(&mut t) else {
        return false;
    };
    let ip = [10, 66, 0, 7];
    let (a, b) = ([2, 0x66, 0, 0, 0, 0xa], [2, 0x66, 0, 0, 0, 0xb]);
    w.put(BCAST, a, ETH_P_ARP, &arp(REQUEST, 1, a, ip, [0; 6], ME));
    t.ok(b"learnt", has_ll(&mut w, ip, a), 0);
    let garp = arp(REQUEST, 1, b, ip, [0; 6], ip);
    t.ok(b"on", conf(b"ip0", b"drop_gratuitous_arp", b"1\n"), 0);
    w.put(BCAST, b, ETH_P_ARP, &garp);
    sleep_ms(100);
    t.ok(b"dropped", has_ll(&mut w, ip, a), 0);
    t.ok(b"off", conf(b"ip0", b"drop_gratuitous_arp", b"0\n"), 0);
    w.put(BCAST, b, ETH_P_ARP, &garp);
    t.ok(b"taken", has_ll(&mut w, ip, b), 0);
    !t.failed()
}

/// arp_announce: which of our addresses a request is sent from
fn announce(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut r) = Router::new(&mut t) else {
        return false;
    };
    // A secondary address
    let second = [10, 66, 0, 77];
    let a = addr(&mut r.a.nl, true, r.a.host, second, 24, NLM_F_CREATE);
    t.eq(b"second address", i64::from(a), 0);
    for (i, (mode, other, sec)) in [
        (b"0\n", ME2, second),
        (b"1\n", ME, second),
        (b"2\n", ME, ME),
    ]
    .into_iter()
    .enumerate()
    {
        t.ok(b"arp_announce", conf(b"ip0", b"arp_announce", mode), 0);
        for (j, (from, want)) in [(ME2, other), (second, sec)].into_iter().enumerate() {
            let to = [10, 66, 0, 120 + (i * 2 + j) as u8];
            let fd = sk::udp();
            t.eq(b"bind", bind(fd, from, 0), 0);
            t.eq(b"send", sk::send_to(fd, b"x", to, 9, 0), 1);
            let mut q = [0u8; 28];
            let n = r.a.next(ETH_P_ARP, 1000, &mut q, &|d| d[24..28] == to);
            t.eq(b"asked", n as i64, 28);
            t.ok(b"from", q[14..18] == want, (i * 2 + j) as i64);
            close(fd);
        }
    }
    !t.failed()
}

/// arp_notify: a device coming up tells its link of each address
fn notify(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut w) = Wire::new(&mut t) else {
        return false;
    };
    let garp = |d: &[u8]| d[7] == REQUEST && d[14..18] == ME && d[24..28] == ME;
    for (on, want) in [(b"0\n", 0), (b"1\n", 28)] {
        t.ok(b"arp_notify", conf(b"ip0", b"arp_notify", on), 0);
        t.eq(b"down", set_flags(&mut w.nl, w.host, 0, IFF_UP), 0);
        t.eq(b"up", set_flags(&mut w.nl, w.host, IFF_UP, IFF_UP), 0);
        let mut p = [0u8; 28];
        let n = w.next(ETH_P_ARP, if want == 0 { 100 } else { 1000 }, &mut p, &garp);
        t.eq(b"announced", n as i64, want);
        t.ok(b"no target", p[18..24] == [0; 6], 0);
    }
    !t.failed()
}

/// drop_unicast_in_l2_multicast: a packet for us in a frame for all
fn l2_multicast(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(w) = Wire::new(&mut t) else {
        return false;
    };
    let fd = sk::udp();
    t.eq(b"bind", bind(fd, sk::ANY, 6603), 0);
    let (mut u, mut p, mut b) = ([0u8; 32], [0u8; 64], [0u8; 32]);
    for (on, dst, want) in [
        (b"0\n", ME, true),
        (b"1\n", ME, false),
        (b"1\n", [10, 66, 0, 255], true),
    ] {
        let name = b"drop_unicast_in_l2_multicast";
        t.ok(b"attribute", conf(b"ip0", name, on), 0);
        let k = udp_dgram(68, 6603, b"all", &mut u);
        let k = Ip::new(IPPROTO_UDP, PEER, dst).build(&u[..k], &mut p);
        w.put(BCAST, PEER_MAC, ETH_P_IP, &p[..k]);
        sk::poll1(fd, 1, if want { 1000 } else { 100 });
        let n = sk::recv(fd, &mut b, sk::MSG_DONTWAIT);
        t.eq(b"received", n, if want { 3 } else { sk::EAGAIN });
    }
    close(fd);
    !t.failed()
}
