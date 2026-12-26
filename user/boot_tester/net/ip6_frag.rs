//! Fragments as their receiver puts them together (hk and Linux:
//! ip6_frag_queue, inet_frag_queue_insert). Echo requests are cut by
//! hand and sent from a packet socket at one end of a veth pair; the
//! host at the other end answers those it could put together.
//!
//! - IP6_FRAG_DUP: a fragment that lies within a run of fragments
//!   already there, each of which came at the end of the one before, is
//!   dropped and the datagram still completes; one that reaches out of
//!   a run loses the datagram, and a fragment put before the last one
//!   is a run of its own

use core::ops::Range;

use hk_syscall::sys_send;

use crate::harness::T;
use crate::net::ipv6::add_addr6;
use crate::net::ndisc_ns::{ETH, FRAME, ICMP, NDA_DST, frame};
use crate::net::ndisc_ra::Host;
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::*;
use crate::net::packet::raw::find;
use crate::net::routing::fib6::local_route;
use crate::net::sk::close;

const ECHO_REQUEST: u8 = 128;
const ECHO_REPLY: u8 = 129;
const NEXTHDR_FRAGMENT: u8 = 44;
const NEXTHDR_ICMPV6: u8 = 58;
const NDA_LLADDR: u16 = 2;
const NUD_PERMANENT: u16 = 0x80;
/// The host's address, and the sender's beside it
const OWN: [u8; 16] = [0xfd, 0, 0, 0xf6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const SENDER: [u8; 16] = [0xfd, 0, 0, 0xf6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc1];
const SENDER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 0xee];
/// An echo request: its header and 16 bytes
const LEN: usize = 24;
/// The identifier of the echo requests sent here
const IDENT: u8 = 9;

pub fn run_tests() {
    crate::helpers::println(b"=== IPv6 Fragment Tests ===");
    crate::net::device::vdev::ensure_vdev_modules();
    in_netns(b"IP6_FRAG_DUP", dup);
}

/// Echo request `seq` from the sender to the host
fn echo(seq: u8) -> [u8; LEN] {
    let mut m = [0u8; LEN];
    (m[0], m[5], m[7]) = (ECHO_REQUEST, IDENT, seq);
    for (i, b) in m[8..].iter_mut().enumerate() {
        *b = i as u8;
    }
    m
}

/// Send echo request `seq` in the pieces `at`, one fragment for each:
/// more follow all but the one that holds the request's end
fn pieces(h: &Host, seq: u8, at: &[Range<usize>]) -> bool {
    let mut whole = [0u8; FRAME];
    frame(&mut whole, h.mac, (&SENDER, &OWN), 64, &echo(seq));
    at.iter().all(|at| {
        let n = at.len();
        let mut f = [0u8; FRAME];
        f[..ICMP].copy_from_slice(&whole[..ICMP]);
        f[ETH + 4..ETH + 6].copy_from_slice(&((8 + n) as u16).to_be_bytes());
        f[ETH + 6] = NEXTHDR_FRAGMENT;
        // The fragment header: the offset counts 8 bytes, above 3 flag
        // bits
        let more = u16::from(at.end < LEN);
        f[ICMP] = NEXTHDR_ICMPV6;
        f[ICMP + 2..ICMP + 4].copy_from_slice(&(at.start as u16 | more).to_be_bytes());
        f[ICMP + 7] = seq;
        f[ICMP + 8..ICMP + 8 + n].copy_from_slice(&whole[ICMP + at.start..ICMP + at.end]);
        let len = ICMP + 8 + n;
        sys_send(h.tap, &f[..len], 0) == len as i64
    })
}

/// The requests the host answered until it answered `last`: a bit for
/// each sequence number
fn answered(h: &Host, last: u8) -> u32 {
    let mut got = 0;
    let mut buf = [0u8; 256];
    let reply = |f: &[u8], _: &_| {
        f.len() >= ICMP + 8
            && f[ETH + 6] == NEXTHDR_ICMPV6
            && f[ICMP] == ECHO_REPLY
            && f[ICMP + 5] == IDENT
    };
    while find(h.tap, &mut buf, 2000, &reply).is_some() {
        got |= 1 << (buf[ICMP + 7] & 31);
        if buf[ICMP + 7] == last {
            break;
        }
    }
    got
}

fn dup(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let Some(h) = Host::new(&mut t, &mut nl, b"fq0\0", b"fq1\0") else {
        return false;
    };
    t.eq(b"address", add_addr6(&mut nl, h.dev, OWN, 64).into(), 0);
    t.ok(b"local route", local_route(&mut nl, OWN), 0);
    let mut hdr = [0u8; 12];
    hdr[0] = AF_INET6;
    hdr[4..8].copy_from_slice(&h.dev.to_ne_bytes());
    hdr[8..10].copy_from_slice(&NUD_PERMANENT.to_ne_bytes());
    let mut r = Req::new(RTM_NEWNEIGH, NLM_F_CREATE | NLM_F_EXCL, &hdr);
    r.attr(NDA_DST, &SENDER).attr(NDA_LLADDR, &SENDER_MAC);
    t.eq(b"neighbour", nl.ack(&mut r).into(), 0);

    // Whole, then in three pieces
    let mut sent = h.send(&SENDER, &OWN, &echo(1)) == 0;
    sent &= pieces(&h, 2, &[0..8, 8..16, 16..24]);
    // The first two pieces again as one: within their run, a duplicate
    sent &= pieces(&h, 3, &[0..8, 8..16, 0..16, 16..24]);
    // One that starts in a run and ends beyond it: the datagram is
    // lost, and what follows does not complete it
    sent &= pieces(&h, 4, &[0..8, 0..16, 8..16, 16..24]);
    // A piece put before the last one is a run of its own, so one over
    // both is in neither
    sent &= pieces(&h, 5, &[8..16, 0..8, 0..16, 16..24]);
    sent &= h.send(&SENDER, &OWN, &echo(6)) == 0;
    t.ok(b"sent", sent, 0);
    let got = answered(&h, 6);
    t.ok(b"marker", got & (1 << 6) != 0, got.into());
    t.ok(b"whole", got & (1 << 1) != 0, got.into());
    t.ok(b"pieces", got & (1 << 2) != 0, got.into());
    t.ok(b"duplicate dropped", got & (1 << 3) != 0, got.into());
    t.ok(b"overlap", got & (1 << 4) == 0, got.into());
    t.ok(b"two runs", got & (1 << 5) == 0, got.into());
    close(h.tap);
    !t.failed()
}
