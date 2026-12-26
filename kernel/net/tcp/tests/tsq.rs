//! TCP small queues and segments still on this host (Linux
//! tcp_small_queue_check, skb_still_in_host_queue)

use super::*;
use crate::net::mib::*;
use crate::net::tcp::cb::{Link, TxErr};
use crate::sync::Spinlock;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};

/// A device that keeps what it gets
struct Slow {
    held: Spinlock<Vec<Box<SkBuff>>>,
    limit: usize,
    throttled: AtomicUsize,
}

impl Slow {
    fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            held: Spinlock::new(Vec::new()),
            limit,
            throttled: AtomicUsize::new(0),
        })
    }

    fn len(&self) -> usize {
        self.held.lock().len()
    }

    /// It sends everything
    fn done(&self) {
        self.held.lock().clear();
    }
}

impl Link for Slow {
    fn queue_xmit(&self, skb: Box<SkBuff>, _confirm: &mut bool) -> Result<(), TxErr> {
        self.held.lock().push(skb);
        Ok(())
    }

    fn rx_flush(&self) {}

    fn queued(&self) -> usize {
        self.held.lock().iter().map(|s| s.truesize()).sum()
    }

    fn queue_limit(&self) -> usize {
        self.limit
    }

    fn throttle(&self) -> bool {
        self.throttled.fetch_add(1, Relaxed) == 0
    }
}

fn to(d: &Arc<Slow>) -> Out {
    Out {
        link: Some(d.clone()),
        ..Out::default()
    }
}

/// Two skbs may always wait; the third does once the limit is reached,
/// and goes when the device sent them, with no ACK needed
#[test]
fn small_queue_stops_and_goes_on() {
    let mut p = Pair::new(1000);
    p.a.opts.nodelay = true;
    let d = Slow::new(1);
    for _ in 0..3 {
        p.a.send(&pattern(100));
        p.a.output(p.now, &mut to(&d));
    }
    assert_eq!((d.len(), p.a.packets_out), (2, 2));
    assert!(d.throttled.load(Relaxed) > 0);
    // Still there: nothing more
    p.a.tsq_write(p.now, &mut to(&d));
    assert_eq!(d.len(), 2);
    d.done();
    p.a.tsq_write(p.now, &mut to(&d));
    assert_eq!((d.len(), p.a.packets_out), (1, 3));
    assert_eq!(p.a.snd_nxt, p.a.write_seq);
}

/// A small send waits while more than it is on this host, if the sysctl
/// allows; one that fills an skb does not
#[test]
fn autocorks() {
    let m = NetMib::new().unwrap();
    for (on, want) in [(true, 1), (false, 2)] {
        let mut p = Pair::new(1000);
        p.a.mib = Some(m.clone());
        p.a.opts.nodelay = true;
        p.a.cfg.autocork = on;
        let d = Slow::new(4 << 20);
        for _ in 0..2 {
            p.a.send(&pattern(100));
            p.a.push(p.now, false, &mut to(&d));
        }
        assert_eq!(d.len(), want);
        d.done();
        p.a.tsq_write(p.now, &mut to(&d));
        assert_eq!(p.a.snd_nxt, p.a.write_seq);
    }
    assert_eq!(m.net.fold(LINUX_MIB_TCPAUTOCORKING), 1);
    let mut p = Pair::new(1000);
    p.a.cong.set_cwnd(10_000);
    p.a.snd_wnd = 1 << 22;
    let d = Slow::new(4 << 20);
    for _ in 0..2 {
        p.a.send(&pattern(p.a.size_goal() as usize));
        p.a.push(p.now, false, &mut to(&d));
    }
    assert_eq!(d.len(), 2);
}

/// With the default limit a slow device gets two big skbs, or a
/// millisecond's worth, whatever the congestion window allows
#[test]
fn small_queue_bounds_bulk() {
    let mut p = Pair::new(1000);
    p.a.cong.set_cwnd(10_000);
    p.a.snd_wnd = 1 << 22;
    p.a.pacing_rate = 0;
    let d = Slow::new(4 << 20);
    for _ in 0..40 {
        p.a.send(&pattern(1000));
        p.a.output(p.now, &mut to(&d));
    }
    let (n, held) = (d.len(), d.queued());
    let one = held / n;
    assert!((2..=4).contains(&n), "{n}");
    // Bigger at a higher rate
    p.a.pacing_rate = 8 * (one as u64) << 10;
    p.a.output(p.now, &mut to(&d));
    assert!(d.len() > n && d.queued() <= 12 * one);
}

/// What has not left this host is not sent again, by the loss probe or
/// the timeout; once it left, it is
#[test]
fn no_retransmission_of_queued() {
    let m = NetMib::new().unwrap();
    let mut p = Pair::new(1000);
    p.a.mib = Some(m.clone());
    let d = Slow::new(4 << 20);
    p.a.send(&pattern(300));
    p.a.output(p.now, &mut to(&d));
    assert_eq!(d.len(), 1);
    let mut timers = 0;
    while p.a.live.retransmits.get() < 2 {
        p.now = p.a.next_timer().unwrap();
        p.a.on_timer(p.now, &mut to(&d));
        timers += 1;
        assert!(timers < 10);
    }
    assert_eq!((d.len(), p.a.stats.total_retrans), (1, 0));
    assert!(m.net.fold(LINUX_MIB_TCPSPURIOUS_RTX_HOSTQUEUES) >= 2);
    d.done();
    p.now = p.a.next_timer().unwrap();
    p.a.on_timer(p.now, &mut to(&d));
    assert_eq!((d.len(), p.a.stats.total_retrans), (1, 1));
}
