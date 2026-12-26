//! Segments the device's queue drops (Linux __tcp_transmit_skb's
//! tcp_enter_cwr, TCP_RESOURCE_PROBE_INTERVAL)

use super::*;
use crate::net::tcp::cb::{Link, Tmr, TxErr};
use crate::net::tcp::recovery::CaState;
use alloc::sync::Arc;

/// A device whose queue is full
struct Full;

impl Link for Full {
    fn queue_xmit(&self, _skb: Box<SkBuff>, _confirm: &mut bool) -> Result<(), TxErr> {
        Err(TxErr::Dropped)
    }

    fn publish(&self, _e: crate::net::tcp::cb::Edges) {}

    fn rx_flush(&self) {}

    fn queued(&self) -> usize {
        0
    }

    fn queue_limit(&self) -> usize {
        usize::MAX
    }

    fn throttle(&self) -> bool {
        true
    }
}

fn full() -> Out {
    Out {
        link: Some(Arc::new(Full)),
        ..Out::default()
    }
}

/// New data the device does not take stays at the send queue's head,
/// the window is reduced, and the probe timer sends it later
#[test]
fn new_data_stays_queued() {
    let mut p = Pair::new(1000);
    let cwnd = p.a.cong.snd_cwnd();
    let (una, next) = (p.a.snd_una, p.a.snd_nxt);
    p.a.send(&pattern(300));
    p.a.output(p.now, &mut full());
    assert_eq!((p.a.snd_una, p.a.snd_nxt, p.a.packets_out), (una, next, 0));
    assert_eq!(p.a.ca_state, CaState::Cwr);
    assert!(p.a.cong.snd_ssthresh() < cwnd);
    let (kind, at) = p.a.live.tmr.get().unwrap();
    assert_eq!(kind, Tmr::Probe);
    // Dropped again: once more in 500 ms, no backoff
    p.now = at;
    p.a.on_timer(p.now, &mut full());
    assert_eq!(p.a.live.tmr.get(), Some((Tmr::Probe, at + 500)));
    assert_eq!((p.a.live.probes.get(), p.a.live.backoff.get()), (1, 0));
    // The device has room
    assert!(p.tick());
    p.run();
    assert_eq!(p.read_b(1000), pattern(300));
    assert_eq!((p.a.live.probes.get(), p.a.packets_out), (0, 0));
}

/// A retransmission the device does not take is tried again after 500 ms
/// without backing off, and is none in flight
#[test]
fn retransmission_retried_soon() {
    let mut p = Pair::new(1000);
    p.filter = |_, to_b, s, _| match to_b && !s.data.is_empty() {
        true => Fate::Drop,
        false => Fate::Pass,
    };
    p.send_a(&pattern(300));
    // Past the loss probe, to the RTO
    while p.a.live.tmr.get().unwrap().0 != Tmr::Rtx {
        assert!(p.tick());
    }
    let at = p.a.live.tmr.get().unwrap().1;
    p.now = at;
    p.a.on_timer(p.now, &mut full());
    assert_eq!(p.a.live.tmr.get(), Some((Tmr::Rtx, at + 500)));
    assert_eq!((p.a.live.retransmits.get(), p.a.live.backoff.get()), (1, 0));
    assert_eq!(p.a.retrans_out, 0);
    p.filter = pass;
    assert!(p.until(|p| p.b.rcvq_len() == 300, 10));
    assert_eq!(p.read_b(1000), pattern(300));
}

/// A zero-window probe the device does not take does not back off
#[test]
fn window_probe_retried_soon() {
    let mut p = Pair::with_cap(1000, 4096);
    while p.a.snd_wnd != 0 {
        p.send_a(&pattern(1000));
        p.run();
        assert!(p.a.snd_wnd == 0 || p.tick());
    }
    p.send_a(&pattern(1000));
    while p.a.live.tmr.get().is_none_or(|t| t.0 != Tmr::Probe) {
        assert!(p.tick());
        p.run();
    }
    let (before, at) = (p.a.live.backoff.get(), p.a.live.tmr.get().unwrap().1);
    p.now = at;
    p.a.on_timer(p.now, &mut full());
    assert_eq!(p.a.live.tmr.get(), Some((Tmr::Probe, at + 500)));
    assert_eq!(p.a.live.backoff.get(), before);
}

/// A SYN the device does not take is tried again after 500 ms
#[test]
fn syn_retried_soon() {
    let mut a = TcpCb::new(cfg(), Default::default(), Default::default());
    a.connect(open(1000, 1460), 0, &mut full());
    let (kind, at) = a.live.tmr.get().unwrap();
    assert_eq!(kind, Tmr::Rtx);
    a.on_timer(at, &mut full());
    assert_eq!(a.live.tmr.get(), Some((Tmr::Rtx, at + 500)));
    let mut out = Out::default();
    a.on_timer(at + 500, &mut out);
    assert!(wire(&out)[0].has(flags::SYN));
}
