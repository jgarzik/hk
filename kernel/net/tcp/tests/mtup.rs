//! Path MTU probing (RFC 4821; Linux tcp_mtu_probing, tcp_mtu_probe)

use super::*;
use crate::net::mib::*;
use alloc::sync::Arc;

/// The path silently drops segments of more payload than this
const HOLE: usize = 1200;

fn hole(_: &Pair, _to_b: bool, s: &Seg, _: usize) -> Fate {
    match s.data.len() > HOLE {
        true => Fate::Drop,
        false => Fate::Pass,
    }
}

/// tcp_mtu_probing 1: timeouts past tcp_retries1 make the segments
/// small, and the data arrives; with 0 it never does
#[test]
fn black_hole() {
    for probing in [0, 1] {
        let mut p = Pair::new(1460);
        p.a.cfg.mtu_probing = probing;
        let mss = p.a.live.mss.get();
        assert!(mss as usize > HOLE);
        p.filter = hole;
        p.send_a(&pattern(1400));
        let arrived = p.until(|p| p.b.rcvq_len() == 1400, 12);
        assert_eq!(arrived, probing == 1);
        assert_eq!(p.a.mtup.enabled, probing == 1);
        if probing == 1 {
            assert_eq!(p.a.live.mss.get(), 1024);
            assert_eq!(p.read_b(2000), pattern(1400));
        } else {
            assert_eq!(p.a.live.mss.get(), mss);
        }
    }
}

/// Still no answer: half of it at each timeout, down to the floor
#[test]
fn black_hole_halves() {
    let mut p = Pair::new(1460);
    p.a.cfg.mtu_probing = 1;
    p.a.cfg.mtu_probe_floor = 200;
    let mut seen = Vec::new();
    for _ in 0..6 {
        p.a.mtu_probing();
        seen.push(p.a.live.mss.get());
    }
    assert_eq!(seen, [1024, 512, 256, 200, 200, 200]);
}

/// A bulk sender that probes from the start
fn probing(m: &Arc<NetMib>) -> Pair {
    let mut p = Pair::new(1460);
    p.a.mib = Some(m.clone());
    p.a.cfg.mtu_probing = 2;
    p.a.mtup_init();
    p.a.update_mss();
    p.a.cong.set_cwnd(40);
    p
}

/// Send `n` bytes and read them, all in order
fn bulk(p: &mut Pair, n: usize) {
    let data = pattern(n);
    let (mut sent, mut got) = (0, Vec::new());
    for _ in 0..10_000 {
        if got.len() == n {
            break;
        }
        sent += p.a.send(&data[sent..]);
        let mut out = Out::default();
        p.a.output(p.now, &mut out);
        p.take(true, out);
        p.run();
        let r = p.read_b(1 << 20);
        match r.is_empty() && p.wire.is_empty() {
            true => _ = p.tick(),
            false => got.extend(r),
        }
    }
    assert!(got == data);
}

/// On a path that takes everything the segments grow to nearly the
/// clamp, the search ending within tcp_probe_threshold of it
#[test]
fn probes_grow() {
    let m = NetMib::new().unwrap();
    let mut p = probing(&m);
    assert_eq!(p.a.live.mss.get(), 1024);
    bulk(&mut p, 600_000);
    let mss = p.a.live.mss.get();
    assert!((1440..=1448).contains(&mss), "{mss}");
    assert!(m.net.fold(LINUX_MIB_TCPMTUPSUCCESS) >= 3);
    assert_eq!(m.net.fold(LINUX_MIB_TCPMTUPFAIL), 0);
    assert_eq!(p.a.stats.total_retrans, 0);
}

/// On a narrower one lost probes bound the search, are sent again in
/// smaller segments, and cost no congestion window
#[test]
fn probes_find_the_hole() {
    let m = NetMib::new().unwrap();
    let mut p = probing(&m);
    p.filter = hole;
    bulk(&mut p, 600_000);
    let mss = p.a.live.mss.get() as usize;
    assert!((HOLE - 8..=HOLE).contains(&mss), "{mss}");
    assert!(m.net.fold(LINUX_MIB_TCPMTUPFAIL) >= 1);
    assert_eq!(m.net.fold(LINUX_MIB_TCPTIMEOUTS), 0);
    assert!(p.a.cong.snd_ssthresh() > 1000);
}
