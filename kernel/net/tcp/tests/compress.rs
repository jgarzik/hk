//! SACK compression (Linux __tcp_ack_snd_check, tcp_compressed_ack_kick)

use super::*;
use crate::net::mib::*;
use alloc::sync::Arc;

/// A receiver past quick ACK mode, its buffer fixed and its window
/// open (a window that grows is ACKed at once: Linux tcp_grow_window), and
/// its counters
fn receiver() -> (Pair, Arc<NetMib>) {
    let m = NetMib::new().unwrap();
    let mut p = Pair::new(1000);
    p.b.mib = Some(m.clone());
    p.b.live.quick.set(0);
    p.b.cfg.moderate_rcvbuf = false;
    p.b.rcv_ssthresh = p.b.window_clamp;
    p.b.srtt_us = 8 * 100_000;
    p.b.rcv_rtt.rtt_us = 8 * 100_000;
    (p, m)
}

/// Segment `k` of 100 bytes after RCV.NXT; the ACKs it makes
fn seg(p: &mut Pair, k: u32) -> Vec<Seg> {
    let data = pattern(100);
    let s = Seg {
        seq: p.b.rcv_nxt.wrapping_add(k * 100),
        ack: p.b.snd_una,
        flags: flags::ACK,
        wnd: 1000,
        data,
        ..Default::default()
    };
    let mut out = Out::default();
    p.b.feed(&seg_in(&s), p.now, &mut out);
    wire(&out)
}

/// Behind a hole three duplicates go at once, then one ACK for all that
/// came within a millisecond, with every block
#[test]
fn one_for_many() {
    let (mut p, m) = receiver();
    for k in 1..=3 {
        assert_eq!(seg(&mut p, k).len(), 1);
    }
    for k in 4..=20 {
        assert!(seg(&mut p, k).is_empty());
    }
    let at = p.b.next_timer().unwrap();
    assert!((1..=2).contains(&(at - p.now)), "{at} {}", p.now);
    p.now = at;
    let mut out = Out::default();
    p.b.on_timer(at, &mut out);
    let acks = wire(&out);
    assert_eq!(acks.len(), 1);
    let nxt = p.b.rcv_nxt;
    assert_eq!(acks[0].ack, nxt);
    assert_eq!(
        acks[0].sack.blocks(),
        [(nxt.wrapping_add(100), nxt.wrapping_add(2100))]
    );
    // 17 held, one sent
    assert_eq!(m.net.fold(LINUX_MIB_TCPACKCOMPRESSED), 16);
    assert_eq!(p.b.next_timer(), None);
}

/// No more than tcp_comp_sack_nr are held; none without SACK or with 0
#[test]
fn bounded() {
    let (mut p, _) = receiver();
    p.b.cfg.comp_sack_nr = 5;
    let sent: usize = (1..=9).map(|k| seg(&mut p, k).len()).sum();
    assert_eq!(sent, 4);
    for sack in [true, false] {
        let (mut p, _) = receiver();
        match sack {
            true => p.b.cfg.comp_sack_nr = 0,
            false => p.b.sack_ok = 0,
        }
        assert!((1..=20).all(|k| seg(&mut p, k).len() == 1));
    }
}

/// The hole filled: the ACK goes at once and stands for those held
#[test]
fn filled_hole_acks() {
    let (mut p, m) = receiver();
    for k in 1..=8 {
        seg(&mut p, k);
    }
    let end = p.b.rcv_nxt.wrapping_add(900);
    let acks = seg(&mut p, 0);
    assert_eq!((acks.len(), acks[0].ack), (1, end));
    assert_eq!(m.net.fold(LINUX_MIB_TCPACKCOMPRESSED), 5);
    assert_eq!(p.b.dack.comp_at, None);
}

/// A third block: the ACK held back goes before it, or the sender might
/// never hear of the oldest
#[test]
fn many_blocks() {
    let (mut p, _) = receiver();
    for k in [1, 2, 3] {
        seg(&mut p, k);
    }
    assert!(seg(&mut p, 10).is_empty());
    assert_eq!(seg(&mut p, 20).len(), 1);
}
