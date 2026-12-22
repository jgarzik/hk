use super::*;

#[test]
fn loss_recovers() {
    let mut p = Pair::new(1000);
    p.filter = lossy;
    let data = pattern(200_000);
    assert_eq!(transfer(&mut p, &data, 200_000), data);
}

/// Data in flight is lost while the peer shuts its window (it dropped
/// what it could not hold, Linux tcp_data_queue under memory pressure):
/// each retransmission timeout resends the queue's head as a zero-window
/// probe, beyond tcp_retries2 while the peer keeps answering, and the
/// connection times out only once the peer has been silent for twice
/// RTO_MAX (Linux tcp_retransmit_timer's shrunk-window branch,
/// tcp_rtx_probe0_timed_out)
#[test]
fn shrunk_window_retransmits_probe_head() {
    let mut p = Pair::new(1000);
    p.filter = |_, to_b, s, _| {
        if to_b && !s.data.is_empty() {
            Fate::Drop
        } else {
            Fate::Pass
        }
    };
    let data = pattern(3000);
    assert_eq!(p.send_a(&data), 3000);
    p.run();
    let una = p.a.snd_una;
    assert_ne!(una, p.a.snd_max, "data in flight");
    // The peer's ACK: nothing new, its window shut
    let shut = |p: &Pair| SegIn {
        seq: p.a.rcv_nxt.raw(),
        ack: una.raw(),
        flags: flags::ACK,
        wnd: 0,
        ..Default::default()
    };
    let mut out = Out::default();
    let now = p.now;
    p.a.feed(&shut(&p), now, &mut out);
    assert_eq!(p.a.snd_wnd, 0);
    // The tail loss probe finds no window for the tail (Linux
    // __tcp_retransmit_skb -EAGAIN) and gives way to the RTO
    let t = p.a.next_timer().expect("loss probe armed");
    p.now = t;
    let mut out = Out::default();
    p.a.on_timer(t, &mut out);
    assert!(wire(&out).is_empty());
    // Answered probes: past retries2, never a timeout
    for i in 0..(cfg().retries2 + 5) {
        let t = p.a.next_timer().expect("retransmit timer armed");
        p.now = t;
        let mut out = Out::default();
        p.a.on_timer(t, &mut out);
        let segs = wire(&out);
        assert!(
            segs.iter()
                .any(|s| s.seq == una.raw() && !s.data.is_empty()),
            "timeout {i}: head resent as a probe"
        );
        assert_eq!(p.a.state, TcpState::Established, "timeout {i}");
        let mut out = Out::default();
        p.a.feed(&shut(&p), t, &mut out);
    }
    // A silent peer: timed out after twice RTO_MAX without an ACK
    let quiet = p.now;
    let mut out = Out::default();
    for _ in 0..100 {
        let Some(t) = p.a.next_timer() else {
            break;
        };
        p.now = t;
        p.a.on_timer(t, &mut out);
        if p.a.state != TcpState::Established {
            break;
        }
    }
    assert_eq!(p.a.state, TcpState::Closed);
    assert_eq!(out.err, Some(KernelError::TimedOut));
    assert!(p.now - quiet > 2 * RTO_MAX);
}

#[test]
fn fast_retransmit_on_dupacks() {
    let mut p = Pair::new(1000);
    fn drop_second(_: &Pair, to_b: bool, _: &Seg, i: usize) -> Fate {
        if to_b && i == 3 {
            Fate::Drop
        } else {
            Fate::Pass
        }
    }
    p.filter = drop_second;
    p.a.live.cwnd.set(20);
    p.send_a(&pattern(10_000));
    let t = p.now;
    p.run();
    // Repaired without waiting for the RTO
    assert_eq!(p.now, t);
    assert_eq!(p.b.rcvq_len(), 10_000);
    assert_eq!(p.a.snd_una, p.a.snd_max);
}

#[test]
fn corked_segment_is_retransmitted() {
    // A lost corked partial segment must be retransmitted (Linux
    // tcp_retransmit_skb ignores Nagle and cork)
    let mut p = Pair::new(1000);
    p.a.opts.cork = true;
    fn drop_first_data(_: &Pair, to_b: bool, s: &Seg, i: usize) -> Fate {
        if to_b && !s.data.is_empty() && i == 2 {
            Fate::Drop
        } else {
            Fate::Pass
        }
    }
    p.filter = drop_first_data;
    p.send_a(&pattern(100));
    // The probe pushes it (lost), the RTO must resend it
    p.until(
        |p| p.b.rcvq_len() == 100 || p.a.state == TcpState::Closed,
        30,
    );
    assert_eq!(p.a.state, TcpState::Established);
    assert_eq!(p.b.rcvq_len(), 100);
}

/// Without SACK, three duplicate ACKs mark the head lost (Linux
/// tcp_newreno_mark_lost): Recovery, one fast retransmission, the window
/// reduced by PRR and set to ssthresh when recovery ends
#[test]
fn reno_fast_recovery_as_linux() {
    use crate::net::mib::*;
    use crate::net::tcp::recovery::CaState;
    let (mut p, m) = reno_pair(1000);
    p.filter = |_, to_b, s, _| {
        static DROPPED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
        let third = s.seq == 1001 + 2 * 988;
        if to_b && third && !DROPPED.swap(true, core::sync::atomic::Ordering::Relaxed) {
            Fate::Drop
        } else {
            Fate::Pass
        }
    };
    p.a.cong.set_cwnd(20);
    p.send_a(&pattern(10 * 988));
    let t = p.now;
    p.run();
    assert_eq!(p.now, t, "no timeout");
    assert_eq!(p.b.rcvq_len(), 10 * 988);
    assert_eq!(m.net.fold(LINUX_MIB_TCPRENORECOVERY), 1);
    assert_eq!(m.net.fold(LINUX_MIB_TCPFASTRETRANS), 1);
    assert_eq!(m.tcp.fold(TCP_MIB_RETRANSSEGS), 1);
    assert_eq!(m.net.fold(LINUX_MIB_TCPTIMEOUTS), 0);
    let s = sends(&p);
    assert_eq!(s.values().filter(|&&n| n > 1).count(), 1);
    assert_eq!(s[&(1001 + 2 * 988)], 2);
    // Reno holds Recovery until data above high_seq is acked (RFC
    // 6582, Linux tcp_is_non_sack_preventing_reopen)
    assert_eq!(p.a.ca_state, CaState::Recovery);
    p.send_a(&pattern(988));
    p.run();
    assert_eq!(p.a.ca_state, CaState::Open);
    assert_eq!(
        (
            p.a.packets_out,
            p.a.sacked_out,
            p.a.lost_out,
            p.a.retrans_out
        ),
        (0, 0, 0, 0)
    );
    // ssthresh: half the window of 20 at the third duplicate (Linux
    // tcp_reno_ssthresh); recovery ends at it
    assert_eq!(p.a.cong.snd_ssthresh(), 10);
    assert_eq!(p.a.cong.snd_cwnd(), 10);
}

/// Small skbs lost together are merged as the head is retransmitted
/// (Linux tcp_retrans_try_collapse): the data take their truesize
/// along (skb_shift), the merged skbs' heads leave the queue
#[test]
fn retrans_collapse_moves_truesize() {
    let mut p = Pair::new(1000);
    p.a.opts.nodelay = true;
    p.filter = |_, to_b, s, _| {
        if to_b && !s.data.is_empty() {
            Fate::Drop
        } else {
            Fate::Pass
        }
    };
    for i in 0..3u8 {
        p.send_a(&[i; 100]);
    }
    assert_eq!(p.a.rtx.len(), 3);
    assert_eq!(p.a.wmem_queued, 3 * (HEAD_TRUESIZE + 100));
    // The loss probe, then the RTO
    for _ in 0..2 {
        let t = p.a.next_timer().expect("armed");
        p.now = t;
        let mut out = Out::default();
        p.a.on_timer(t, &mut out);
        assert_eq!(p.a.wmem_queued, queued_truesize(&p.a));
    }
    assert_eq!(p.a.rtx.len(), 1);
    assert_eq!(p.a.wmem_queued, HEAD_TRUESIZE + 300);
}

/// A lost tail has nothing after it to be SACKed: the loss probe
/// resends the last segment after 2 RTT and repairs it without a
/// timeout; an ACK beyond the probe's episode then reduces the window
/// once (Linux tcp_schedule_loss_probe, tcp_send_loss_probe,
/// tcp_process_tlp_ack: TCPLossProbes, TCPLossProbeRecovery)
#[test]
fn tail_loss_probe_repairs_lost_tail() {
    use crate::net::mib::*;
    use crate::net::tcp::recovery::CaState;
    use core::sync::atomic::Ordering::Relaxed;
    static TAIL: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    fn drop_tail(_: &Pair, to_b: bool, s: &Seg, _: usize) -> Fate {
        if to_b && !s.data.is_empty() && TAIL.compare_exchange(s.seq, 0, Relaxed, Relaxed).is_ok() {
            Fate::Drop
        } else {
            Fate::Pass
        }
    }
    let (mut p, m) = sack_pair(1000);
    let mss = p.a.live.mss.get();
    TAIL.store((p.a.snd_nxt + 4 * mss).raw(), Relaxed);
    p.filter = drop_tail;
    p.send_a(&pattern(5 * mss as usize));
    p.run();
    assert_eq!(p.b.rcvq_len(), 4 * mss as usize);
    assert!(matches!(
        p.a.live.tmr.get(),
        Some((crate::net::tcp::cb::Tmr::LossProbe, _))
    ));
    assert!(p.tick());
    p.run();
    assert_eq!(p.b.rcvq_len(), 5 * mss as usize);
    assert_eq!(m.net.fold(LINUX_MIB_TCPLOSSPROBES), 1);
    assert_eq!(m.net.fold(LINUX_MIB_TCPTIMEOUTS), 0);
    assert_eq!(p.a.tlp_high_seq, Some(p.a.snd_max));
    let cwnd = p.a.cong.snd_cwnd();
    p.send_a(&pattern(mss as usize));
    p.run();
    assert_eq!(m.net.fold(LINUX_MIB_TCPLOSSPROBERECOVERY), 1);
    assert_eq!(p.a.tlp_high_seq, None);
    assert!(p.a.cong.snd_cwnd() < cwnd);
    assert_ne!(p.a.ca_state, CaState::Loss);
}

/// A loss probe with the congestion window full still sends one new
/// segment (Linux tcp_write_xmit with push_one 2: cwnd_quota 1)
#[test]
fn loss_probe_ignores_full_cwnd() {
    use crate::net::mib::*;
    let (mut p, m) = sack_pair(1000);
    let mss = p.a.live.mss.get();
    p.a.cong.set_cwnd(2);
    p.filter = drop_all;
    let una = p.a.snd_nxt;
    p.send_a(&pattern(4 * mss as usize));
    p.run();
    assert_eq!(p.a.packets_out, 2);
    assert!(matches!(
        p.a.live.tmr.get(),
        Some((crate::net::tcp::cb::Tmr::LossProbe, _))
    ));
    let n = p.log.len();
    assert!(p.tick());
    let sent: Vec<u32> = p.log[n..]
        .iter()
        .filter(|l| l.1 && !l.2.data.is_empty())
        .map(|l| l.2.seq)
        .collect();
    assert_eq!(sent, [(una + 2 * mss).raw()]);
    assert_eq!(p.a.packets_out, 3);
    assert!(!p.a.tlp_retrans);
    assert_eq!(p.a.tlp_high_seq, Some(p.a.snd_max));
    assert_eq!(m.net.fold(LINUX_MIB_TCPLOSSPROBES), 1);
}

/// Whole skbs lost, repeated and reordered: nothing is lost to the
/// reader, and the counts hold after every segment
#[test]
fn gso_loss() {
    for f in [lossy as fn(&Pair, bool, &Seg, usize) -> Fate, messy] {
        let mut p = gso_pair(700, 20_000);
        p.filter = f;
        let data = pattern(300_000);
        let (mut sent, mut got) = (0, Vec::new());
        for _ in 0..200_000 {
            if sent < data.len() {
                sent += p.send_a(&data[sent..]);
            }
            while p.step() {
                counts(&p.a);
            }
            got.extend(p.read_b(1 << 20));
            p.run();
            if got.len() >= data.len() {
                break;
            }
            if p.wire.is_empty() {
                p.tick();
                counts(&p.a);
            }
        }
        assert_eq!(got, data);
    }
}
