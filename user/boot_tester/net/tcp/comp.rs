//! SACK compression (hk and Linux __tcp_ack_snd_check): a played peer
//! sends small segments beyond a hole
//!
//! - TCP_SACK_COMPRESS: the first three are ACKed at once, the others by
//!   one ACK after a share of the RTT; TCPAckCompressed counts every ACK
//!   saved. The segment that fills the hole is ACKed at once, for all

use core::ffi::CStr;

use hk_syscall::{SO_LINGER, TCP_QUICKACK, sys_listen, sys_setsockopt};

use crate::harness::T;
use crate::helpers::sleep_ms;
use crate::net::sk::*;
use crate::net::tcp::snmp::Mib;
use crate::net::tcp::synrecv::{ACK, PEER_PORT, Peer, SYN, Seg, got};
use crate::net::tcp::xfer::accept;
use crate::proc::sysctl::write_file;

const DELAY: &CStr = c"/proc/sys/net/ipv4/tcp_comp_sack_delay_ns";
/// The peer's first sequence number, and its timestamp
const Y: u32 = 0x5000_0000;
const TSVAL: u32 = 1000;
/// The RTT the receiver sees, ms: it holds an ACK for a twentieth of it
/// or longer
const RTT: i64 = 600;
/// Segments beyond the hole, one byte each
const N: u32 = 24;

pub fn run_tests() {
    crate::helpers::println(b"=== TCP SACK Compression Tests ===");
    let mut t = T::new(b"TCP_SACK_COMPRESS");
    t.eq(b"delay", write_file(DELAY, b"100000000"), 9);
    compress(&mut t);
    t.eq(b"delay back", write_file(DELAY, b"1000000"), 7);
    t.done();
}

/// The timestamps option after two NOPs
fn ts(ecr: u32) -> [u8; 12] {
    let (v, e) = (TSVAL.to_be_bytes(), ecr.to_be_bytes());
    [1, 1, 8, 10, v[0], v[1], v[2], v[3], e[0], e[1], e[2], e[3]]
}

fn compressed() -> i64 {
    Mib::read(c"/proc/net/netstat").map_or(-1, |m| m.val(b"TcpExt", b"TCPAckCompressed"))
}

/// The ACKs that come until none does for `ms`: how many, and the last
fn acks(peer: &Peer, port: u16, ms: u64) -> (i64, Seg) {
    let (mut n, mut last) = (0, Seg::default());
    while let Some(s) = peer.next_from(port, ms) {
        n += 1;
        last = s;
    }
    (n, last)
}

fn compress(t: &mut T) {
    let Some(peer) = Peer::new(t) else {
        return;
    };
    let l = tcp();
    bind(l, LO, 0);
    let pl = port(l);
    t.eq(b"listen", sys_listen(l, 8), 0);
    // SACK permitted and timestamps
    let mut o = ts(0);
    (o[0], o[1]) = (4, 2);
    peer.send_full((PEER_PORT, pl), Y, 0, SYN, &o, &[]);
    let sa = peer.next_from(pl, 1000);
    let (f, iss, _) = got(sa);
    t.eq(b"syn-ack", f, i64::from(SYN | ACK));
    let Some((tsval, _)) = sa.and_then(|s| s.ts) else {
        t.ok(b"timestamps", false, 0);
        return close(l);
    };
    // A slow ACK and an old echo: a long RTT both ways
    sleep_ms(RTT as u64);
    let echo = ts(tsval);
    let seg = |seq: u32, d: &[u8]| {
        peer.send_full((PEER_PORT, pl), seq, iss + 1, ACK, &echo, d);
    };
    seg(Y + 1, &[]);
    let c = accept(l);
    t.ok(b"accept", c >= 0, i64::from(c));
    seg(Y + 1, &[7; 536]);
    let (n, s) = acks(&peer, pl, 300);
    t.ok(b"data acked", n >= 1 && s.ack == Y + 537, n);
    // Not in quickack mode, which compresses nothing
    setint(c, TCP_QUICKACK, 0);
    let before = compressed();
    let hole = Y + 537;
    for k in 1..=N {
        seg(hole + k, b"x");
    }
    let (n, s) = acks(&peer, pl, 300);
    let saved = compressed() - before;
    t.ok(b"duplicates", n >= 4 && s.ack == hole, n);
    t.ok(b"held back", saved >= i64::from(N) / 2, saved);
    t.eq(b"every ACK counted", n + saved, i64::from(N));
    seg(hole, b"x");
    let s = peer.next_from(pl, 1000).unwrap_or_default();
    t.eq(b"all acked", i64::from(s.ack), i64::from(hole + N + 1));
    let linger0 = [1i32, 0];
    sys_setsockopt(c, SO_LINGER, &linger0);
    close(c);
    close(l);
}
