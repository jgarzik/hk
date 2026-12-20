use super::*;

#[test]
fn iw10_slow_start_growth() {
    let mut p = Pair::new(1000);
    let mss = p.a.live.mss.get() as usize;
    assert_eq!(p.a.cong.snd_cwnd(), 10);
    p.filter = drop_all;
    p.log.clear();
    p.send_a(&pattern(100_000));
    // The initial window: ten segments
    assert_eq!(p.log.len(), 10);
    // Slow start roughly doubles per round trip: a round delivers the
    // data on the wire, then the ACKs it drew
    let mut p = Pair::with_cap(1000, 1 << 20);
    p.a.sndbuf = 1 << 20;
    let mut rounds = Vec::new();
    p.send_a(&pattern(300_000));
    for _ in 0..3 {
        let before = p.a.snd_max;
        for _ in 0..2 {
            for _ in 0..p.wire.len() {
                p.step();
            }
        }
        rounds.push(p.a.snd_max.wrapping_sub(before) as usize / mss);
    }
    assert!(rounds[1] >= 16, "rounds {:?}", rounds);
    // Congestion avoidance: about one segment per window
    let c = &mut p.a.cong;
    c.set_ssthresh(c.snd_cwnd());
    let w = c.snd_cwnd();
    c.cong_avoid_ai(w, w);
    assert_eq!(c.snd_cwnd(), w + 1);
}

/// The flight filling the congestion window after a transmit pass is
/// cwnd-limited, whether or not the pass sent anything (Linux
/// tcp_write_xmit: is_cwnd_limited |= in_flight >= cwnd, then
/// tcp_cwnd_validate on sent_pkts || is_cwnd_limited)
#[test]
fn full_flight_is_cwnd_limited() {
    let mut p = Pair::new(1000);
    let mss = p.a.live.mss.get() as usize;
    p.a.cong.set_cwnd(2);
    p.a.cong.set_ssthresh(2);
    p.filter = drop_all;
    // Exactly the window: nothing left queued, yet the window is full
    p.send_a(&pattern(2 * mss));
    assert_eq!(p.a.packets_out, 2);
    assert!(p.a.cong.cwnd_limited());
    // A pass that sends nothing still records it
    let mut q = Pair::new(1000);
    q.a.cong.set_cwnd(2);
    q.a.cong.set_ssthresh(2);
    q.filter = drop_all;
    q.send_a(&pattern(mss));
    assert!(!q.a.cong.cwnd_limited());
    q.a.cong.set_cwnd(1);
    q.a.cong.set_ssthresh(1);
    q.send_a(&pattern(mss));
    assert_eq!(q.a.packets_out, 1);
    assert!(q.a.cong.cwnd_limited());
}
