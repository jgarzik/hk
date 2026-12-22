use super::*;

#[test]
fn active_close_and_time_wait() {
    let mut p = Pair::new(1460);
    let mut out = Out::default();
    p.a.close(false, p.now, &mut out);
    p.take(true, out);
    assert_eq!(p.a.state, TcpState::FinWait1);
    p.run_acks();
    assert_eq!(p.a.state, TcpState::FinWait2);
    assert_eq!(p.b.state, TcpState::CloseWait);
    assert_eq!(p.b_out.shut & RCV_SHUTDOWN, RCV_SHUTDOWN);
    let mut out = Out::default();
    p.b.close(false, p.now, &mut out);
    p.take(false, out);
    assert_eq!(p.b.state, TcpState::LastAck);
    p.run();
    assert_eq!(p.a.state, TcpState::TimeWait);
    assert!(p.a_out.timewait);
    assert_eq!(p.b.state, TcpState::Closed);
    assert!(p.b_out.done);
    // Handed to its timewait entry, which owns 2MSL: the control block
    // keeps no timer (Linux tcp_time_wait)
    assert_eq!(p.a.next_timer(), None);
}

/// Linux tcp_twsk_unique: a connect from a port of its own takes the
/// tuple at once, one picking a port only an entry older than the delay
/// and in true TIME_WAIT; the connection goes on past the old one's
/// sequence numbers and echoes its TS.Recent
#[test]
fn time_wait_reuse() {
    let (p, tw, _) = tw_pair();
    let now = p.now;
    let r = tw.reuse(None, now).expect("bound port");
    assert_eq!(r.seq, p.a.snd_max + 65537);
    assert_eq!(r.ts_recent, tw.ts_recent);
    assert_eq!(tw.reuse(Some(1000), now + 1000), None);
    assert_eq!(tw.reuse(Some(1000), now + 1001), Some(r));
    let mut c = TcpCb::new(cfg(), Default::default(), Default::default());
    c.connect_init(open(7, 1460), now + 1001);
    c.tw_reuse(&r);
    let mut out = Out::default();
    c.connect_send(None, now + 1001, &mut out);
    let w = wire(&out);
    assert_eq!(w[0].seq, r.seq.raw());
    assert_eq!(w[0].ts.map(|t| t.1), Some(r.ts_recent));
    // Without a timestamp there is nothing to tell old segments by
    let off = Cfg { ts: 0, ..cfg() };
    let mut p = Pair::with_cfgs(1460, 64 * 1024, off, off);
    let (tw, _) = tw_close(&mut p);
    assert_eq!(tw.reuse(None, p.now + 5000), None);
}

/// An orphan's FIN_WAIT_2 is only reused by a bound port
#[test]
fn fin_wait2_entry_reuse() {
    let mut p = Pair::new(1460);
    let mut out = Out::default();
    p.a.close(false, p.now, &mut out);
    p.take(true, out);
    p.run_acks();
    assert_eq!(p.a.state, TcpState::FinWait2);
    let tw = TwCb::from_cb(&p.a);
    assert!(tw.reuse(None, p.now).is_some());
    assert_eq!(tw.reuse(Some(1000), p.now + 5000), None);
}

/// A retransmitted FIN is ACKed at once and restarts 2MSL (Linux
/// tcp_timewait_state_process: out of window, reschedule and ACK)
#[test]
fn time_wait_reacks_fin_and_restarts() {
    let (mut p, mut tw, fin) = tw_pair();
    p.now += 30_000;
    let st = tw.rcv(&seg_in(&fin).hdr(), p.now, false, None);
    assert_eq!(st, TwStatus::Ack);
    let a = tw.ack(p.now);
    assert!(a.has(flags::ACK) && !a.has(flags::SYN | flags::FIN | flags::RST));
    assert_eq!(a.ack, Seq::new(fin.seq) + 1);
    assert_eq!(a.seq, p.a.snd_max);
    assert!(a.ts.is_some_and(|(_, e)| e == tw.ts_recent));
    assert_eq!(tw.expires(), p.now + TIMEWAIT_LEN);
}

/// A bare in-window ACK restarts 2MSL and needs no answer; an
/// in-window RST ends the entry, unless tcp_rfc1337
#[test]
fn time_wait_bare_ack_and_rst() {
    let (mut p, mut tw, _) = tw_pair();
    p.now += 1000;
    let ack = tw_seg(tw.rcv_nxt.raw(), flags::ACK, None);
    assert_eq!(tw.rcv(&ack, p.now, false, None), TwStatus::Success);
    let at = p.now + TIMEWAIT_LEN;
    assert_eq!(tw.expires(), at);
    let rst = tw_seg(tw.rcv_nxt.raw(), flags::RST, None);
    p.now += 1000;
    // RFC 1337: ignored, no reschedule either
    assert_eq!(tw.rcv(&rst, p.now, true, None), TwStatus::Success);
    assert_eq!(tw.expires(), at);
    assert_eq!(tw.rcv(&rst, p.now, false, None), TwStatus::Kill);
    // Out of window: dropped, the entry stays
    let far = tw_seg((tw.rcv_nxt + 1000).raw(), flags::RST, None);
    assert_eq!(tw.rcv(&far, p.now, false, None), TwStatus::Success);
}

/// Out-of-window ACKs are rate limited (Linux tcp_oow_rate_limited,
/// TCPACKSkippedTimeWait); a segment with sequence space never is
#[test]
fn time_wait_oow_rate_limit() {
    use crate::net::mib::*;
    let m = NetMib::new().unwrap();
    let (mut p, mut tw, fin) = tw_pair();
    let old = tw_seg((tw.rcv_nxt - 5).raw(), flags::ACK, None);
    assert_eq!(tw.rcv(&old, p.now, false, Some(&m)), TwStatus::Ack);
    p.now += 100;
    assert_eq!(tw.rcv(&old, p.now, false, Some(&m)), TwStatus::Success);
    assert_eq!(m.net.fold(LINUX_MIB_TCPACKSKIPPEDTIMEWAIT), 1);
    let fin = seg_in(&fin).hdr();
    assert_eq!(tw.rcv(&fin, p.now, false, Some(&m)), TwStatus::Ack);
    p.now += crate::net::tcp::cb::OOW_RATELIMIT;
    assert_eq!(tw.rcv(&old, p.now, false, Some(&m)), TwStatus::Ack);
}

#[test]
fn passive_close_last_ack() {
    let mut p = Pair::new(1460);
    let mut out = Out::default();
    p.b.close(false, p.now, &mut out);
    p.take(false, out);
    p.run();
    assert_eq!(p.a.state, TcpState::CloseWait);
    // CLOSE_WAIT still sends
    p.send_a(b"late data");
    p.run();
    // b's reader is gone: data in FIN_WAIT_2 for a closed socket resets
    assert_eq!(p.b.state, TcpState::Closed);
    assert_eq!(p.b.rcvq_len(), 0);
    assert_eq!(p.a_out.err, Some(KernelError::BrokenPipe));
}

#[test]
fn half_close_keeps_receiving() {
    let mut p = Pair::new(1460);
    let mut out = Out::default();
    assert!(p.a.shutdown_wr(p.now, &mut out));
    p.take(true, out);
    p.run_acks();
    assert_eq!(p.a.state, TcpState::FinWait2);
    assert_eq!(p.b.state, TcpState::CloseWait);
    // b keeps sending to a, which keeps reading
    core::mem::swap(&mut p.a, &mut p.b);
    let data = pattern(20_000);
    assert_eq!(transfer(&mut p, &data, 10_000), data);
    core::mem::swap(&mut p.a, &mut p.b);
    let mut out = Out::default();
    p.b.close(false, p.now, &mut out);
    p.take(false, out);
    p.run();
    assert_eq!(p.a.state, TcpState::TimeWait);
    assert_eq!(p.b.state, TcpState::Closed);
}

#[test]
fn simultaneous_close() {
    let mut p = Pair::new(1460);
    let mut o1 = Out::default();
    p.a.close(false, p.now, &mut o1);
    let mut o2 = Out::default();
    p.b.close(false, p.now, &mut o2);
    p.take(true, o1);
    p.take(false, o2);
    // Both FINs cross
    p.step();
    p.step();
    assert_eq!(p.a.state, TcpState::Closing);
    assert_eq!(p.b.state, TcpState::Closing);
    p.run();
    assert_eq!(p.a.state, TcpState::TimeWait);
    assert_eq!(p.b.state, TcpState::TimeWait);
}

#[test]
fn rst_rules_rfc5961() {
    let mut p = Pair::new(1460);
    let nxt = p.a.rcv_nxt.raw();
    let rst = |seq| SegIn {
        seq,
        flags: flags::RST,
        ..Default::default()
    };
    // In window, not exact: challenge ACK (spaced past the 500 ms
    // per-connection rate limit)
    let mut out = Out::default();
    p.a.feed(&rst(nxt + 10), 1000, &mut out);
    assert_eq!(p.a.state, TcpState::Established);
    assert_eq!(wire(&out).len(), 1);
    assert!(wire(&out)[0].has(flags::ACK) && wire(&out)[0].ack == nxt);
    // Out of window: silently dropped
    let mut out = Out::default();
    p.a.feed(&rst(nxt.wrapping_sub(100_000)), 2000, &mut out);
    assert!(wire(&out).is_empty() && p.a.state == TcpState::Established);
    // SYN on an established connection: challenge ACK
    let syn = SegIn {
        flags: flags::SYN,
        ..rst(nxt)
    };
    let mut out = Out::default();
    p.a.feed(&syn, 3000, &mut out);
    assert_eq!(p.a.state, TcpState::Established);
    assert!(wire(&out)[0].has(flags::ACK));
    // ACK of data never sent: ACK back, segment dropped
    let bad = SegIn {
        flags: flags::ACK,
        ack: (p.a.snd_max + 1000).raw(),
        data: b"zz",
        ..rst(nxt)
    };
    let mut out = Out::default();
    p.a.feed(&bad, 4000, &mut out);
    assert_eq!(p.a.rcvq_len(), 0);
    assert!(wire(&out)[0].has(flags::ACK));
    // Exact: reset
    let mut out = Out::default();
    p.a.feed(&rst(nxt), 5000, &mut out);
    assert_eq!(p.a.state, TcpState::Closed);
    assert_eq!(out.err, Some(KernelError::ConnectionReset));
    assert!(out.done);
}

#[test]
fn reset_errors_by_state() {
    let mut p = Pair::new(1460);
    let mut out = Out::default();
    p.b.close(false, p.now, &mut out);
    p.take(false, out);
    p.run();
    assert_eq!(p.a.state, TcpState::CloseWait);
    let rst = SegIn {
        seq: p.a.rcv_nxt.raw(),
        flags: flags::RST,
        ..Default::default()
    };
    let mut out = Out::default();
    p.a.feed(&rst, 0, &mut out);
    assert_eq!(out.err, Some(KernelError::BrokenPipe));
}

/// Linux tcp_disconnect: RST and ECONNRESET for a connection, a bare
/// error report (no state change wakeup) for a closed socket
#[test]
fn disconnect_reports() {
    let mut p = Pair::new(1460);
    let mut out = Out::default();
    p.a.disconnect(&mut out);
    assert_eq!(p.a.state, TcpState::Closed);
    assert!(wire(&out)[0].has(flags::RST));
    assert_eq!(out.err, Some(KernelError::ConnectionReset));
    assert_eq!(out.wake & (wake::STATE | wake::ERR), wake::ERR);
    let mut out = Out::default();
    p.a.disconnect(&mut out);
    assert!(wire(&out).is_empty());
    assert_eq!(out.err, None);
    assert_eq!(out.wake, wake::ERR);
}

#[test]
fn close_with_unread_data_resets() {
    let mut p = Pair::new(1460);
    p.send_a(b"unread");
    p.run();
    assert_eq!(p.b.rcvq_len(), 6);
    let mut out = Out::default();
    p.b.close(false, p.now, &mut out);
    assert_eq!(p.b.state, TcpState::Closed);
    assert!(wire(&out)[0].has(flags::RST));
    p.take(false, out);
    p.run();
    assert_eq!(p.a.state, TcpState::Closed);
    assert_eq!(p.a_out.err, Some(KernelError::ConnectionReset));
}

/// Linux __tcp_close: unread data resets in LAST_ACK too (not a
/// need-reset state), the FIN still unacknowledged
#[test]
fn close_with_unread_data_resets_in_last_ack() {
    let mut p = Pair::new(1460);
    p.send_a(b"unread");
    let mut out = Out::default();
    assert!(p.a.shutdown_wr(p.now, &mut out));
    p.take(true, out);
    p.run();
    assert_eq!(p.b.state, TcpState::CloseWait);
    let mut out = Out::default();
    assert!(p.b.shutdown_wr(p.now, &mut out));
    assert_eq!(p.b.state, TcpState::LastAck);
    let mut out = Out::default();
    p.b.close(false, p.now, &mut out);
    assert_eq!(p.b.state, TcpState::Closed);
    assert!(wire(&out).iter().any(|s| s.has(flags::RST)));
}

#[test]
fn linger_zero_resets() {
    let mut p = Pair::new(1460);
    let mut out = Out::default();
    p.a.close(true, p.now, &mut out);
    assert!(wire(&out)[0].has(flags::RST));
    p.take(true, out);
    p.run();
    assert_eq!(p.b.state, TcpState::Closed);
    assert_eq!(p.b_out.err, Some(KernelError::ConnectionReset));
}

/// Where a reset is taken (Linux tcp_validate_incoming): RCV.NXT - 1
/// after a FIN (macOS), also before Last.ACK.sent, and the right edge of
/// the right-most SACK block; others are challenged
#[test]
fn rst_after_fin_and_at_sack_edge() {
    let mut p = Pair::new(1000);
    p.b.sack_ok = p.b.sack_ok.max(1);
    let nxt = p.b.rcv_nxt;
    let d = pattern(100);
    for off in [400, 200] {
        let s = to_b(&p, (nxt + off).raw(), flags::ACK, &d);
        p.b.feed(&s, 0, &mut Out::default());
    }
    let rst = |p: &Pair, off: u32| to_b(p, (nxt + off).raw(), flags::RST, &[]);
    for off in [300, 1] {
        let s = rst(&p, off);
        p.b.feed(&s, 0, &mut Out::default());
        assert_eq!(p.b.state, TcpState::Established, "{off}");
    }
    let s = rst(&p, 500);
    let mut out = Out::default();
    p.b.feed(&s, 0, &mut out);
    assert_eq!(p.b.state, TcpState::Closed);
    assert_eq!(out.err, Some(KernelError::ConnectionReset));

    let mut p = Pair::new(1000);
    let fin = p.b.rcv_nxt.raw();
    let s = to_b(&p, fin, flags::ACK | flags::FIN, &[]);
    p.b.feed(&s, 0, &mut Out::default());
    assert_eq!(p.b.state, TcpState::CloseWait);
    // Its ACK, with no data before it, waits for the next tick only
    assert_eq!(p.b.dack.at, Some(0));
    p.b.on_timer(0, &mut Out::default());
    assert_eq!(p.b.rcv_wup, p.b.rcv_nxt);
    let s = to_b(&p, fin, flags::RST, &[]);
    let mut out = Out::default();
    p.b.feed(&s, 0, &mut out);
    assert_eq!(p.b.state, TcpState::Closed);
    assert_eq!(out.err, Some(KernelError::BrokenPipe));
}

#[test]
fn close_in_syn_received_sends_fin() {
    let mut p = crossed_syns();
    let mut out = Out::default();
    p.a.close(false, p.now, &mut out);
    // A FIN, not a RST (Linux __tcp_close: no unread data, no linger 0)
    assert_eq!(p.a.state, TcpState::FinWait1);
    let w = wire(&out);
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].flags, flags::FIN | flags::ACK);
    assert_eq!((w[0].seq, w[0].ack), (101, 901));
    assert!(!out.done && out.err.is_none());
    p.take(true, out);
    p.run_acks();
    assert_eq!(p.a.state, TcpState::FinWait2);
    assert_eq!(p.b.state, TcpState::CloseWait);
    assert!(!p.log.iter().any(|(_, _, s)| s.has(flags::RST)));
}

#[test]
fn fin_wait1_resends_unacked_synack() {
    let mut p = crossed_syns();
    p.wire.clear();
    p.filter = |_, to_b, _, _| if to_b { Fate::Drop } else { Fate::Pass };
    let mut out = Out::default();
    p.a.close(false, p.now, &mut out);
    p.take(true, out);
    // The tail loss probe resends the FIN (Linux tcp_send_loss_probe:
    // the last skb), then the timeout resends the SYN-ACK alone (Linux:
    // the head of the retransmit queue, still in FIN_WAIT_1), then the
    // FIN once it is acknowledged
    let n = p.log.len();
    assert!(p.tick());
    let probe: Vec<&Seg> = p.log[n..].iter().filter(|l| l.1).map(|l| &l.2).collect();
    assert_eq!(probe.len(), 1);
    assert_eq!(
        (probe[0].flags, probe[0].seq),
        (flags::FIN | flags::ACK, 101)
    );
    let n2 = p.log.len();
    assert!(p.tick());
    assert!(n2 > n);
    let n = n2;
    let w: Vec<Seg> = p.log[n..]
        .iter()
        .filter(|(_, to_b, _)| *to_b)
        .map(|(_, _, s)| s.clone())
        .collect();
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].flags, flags::SYN | flags::ACK);
    assert_eq!((w[0].seq, w[0].ack), (100, 901));
    assert!(w[0].mss.is_some());
    assert_eq!(p.a.state, TcpState::FinWait1);
    assert_eq!(p.a.stats.total_retrans, 2);
    p.filter = pass;
    let mut out = Out::default();
    let ack = SegIn {
        seq: 901,
        ack: 101,
        flags: flags::ACK,
        wnd: 1000,
        ..Default::default()
    };
    p.a.feed(&ack, p.now, &mut out);
    // The ACK of the SYN-ACK clears the retransmission stamp, so the
    // timeout looks spurious and is undone (Linux tcp_process_loss ->
    // tcp_try_undo_loss, FLAG_SYN_ACKED): the FIN waits for the timer
    assert!(wire(&out).is_empty());
    // Disorder, not Open: the FIN skb was retransmitted (the probe)
    assert_eq!(p.a.ca_state, crate::net::tcp::recovery::CaState::Disorder);
    let n = p.log.len();
    p.wire.clear();
    p.filter = |_, to_b, _, _| if to_b { Fate::Pass } else { Fate::Drop };
    while !p.log[n..].iter().any(|l| l.1) {
        assert!(p.tick());
    }
    let w: Vec<Seg> = p.log[n..]
        .iter()
        .filter(|(_, to_b, _)| *to_b)
        .map(|(_, _, s)| s.clone())
        .collect();
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].flags, flags::FIN | flags::ACK);
    assert_eq!(w[0].seq, 101);
    p.wire.clear();
    assert_eq!(p.a.state, TcpState::FinWait1);
    let mut out = Out::default();
    p.a.feed(&SegIn { ack: 102, ..ack }, p.now, &mut out);
    assert_eq!(p.a.state, TcpState::FinWait2);
}

#[test]
fn tw_reopens_with_newer_timestamp() {
    let (p, mut tw, _) = tw_pair();
    let now = p.now;
    let old = (tw.rcv_nxt - 10).raw();
    let (r, next) = (tw.ts_recent, (tw.rcv_nxt + 1).raw());
    // An old SYN with an older timestamp fails PAWS: ACKed, no takeover
    let s = tw_seg(old, flags::SYN, Some((r.wrapping_sub(1), 0)));
    assert_eq!(tw.rcv(&s, now, false, None), TwStatus::Ack);
    // The new connection's ISN is past the old one's sequence space
    // (Linux tcp_tw_isn = tw_snd_nxt + 65535 + 2)
    let isn = tw.snd_nxt + 65537;
    let s = tw_seg(old, flags::SYN, Some((r.wrapping_add(1), 0)));
    assert_eq!(tw.rcv(&s, now, false, None), TwStatus::Syn(isn));
    let s = tw_seg(next, flags::SYN, None);
    assert_eq!(tw.rcv(&s, now, false, None), TwStatus::Syn(isn));
    // Not with ACK
    let s = tw_seg(next, flags::SYN | flags::ACK, None);
    assert!(!matches!(tw.rcv(&s, now, false, None), TwStatus::Syn(_)));
}

#[test]
fn time_wait_entry_is_compact() {
    let cb = core::mem::size_of::<crate::net::tcp::cb::TcpCb>();
    // The whole `Arc<TimeWait>` block, the embedded 2MSL timer included
    // (Linux tcp_timewait_sock has its tw_timer too), comes from its own
    // cache at that exact size (Linux twsk_slab), no kmalloc rounding;
    // well under the control block
    let tw = crate::util::kalloc::arc_layout::<crate::net::tcp::timewait::TimeWait>().size();
    assert!(tw <= 512 && tw < cb, "Arc<TimeWait> {tw} B vs TcpCb {cb} B");
    // `Arc<Eh>` must stay in `kmalloc-128` so TIME_WAIT slab overhead stays
    // bounded under both default and lockdep builds.
    let eh = crate::util::kalloc::arc_layout::<crate::net::tcp::table::Eh>().size();
    assert!(eh <= 128, "Arc<Eh> {eh} B exceeds kmalloc-128");
}

#[test]
fn orphan_fin_wait2_times_out() {
    // tcp_fin_timeout within TIME_WAIT's length: the ACK of our FIN
    // hands the orphan to a timewait entry in the FIN_WAIT2 substate
    // for it (Linux tcp_rcv_state_process -> tcp_time_wait)
    let mut p = Pair::new(1460);
    let mut out = Out::default();
    p.a.close(false, p.now, &mut out);
    p.take(true, out);
    p.run_acks();
    assert_eq!(p.a.state, TcpState::FinWait2);
    assert!(p.a_out.timewait);
    let tw = TwCb::from_cb(&p.a);
    assert_eq!(tw.substate(), TcpState::FinWait2);
    assert_eq!(tw.expires() - p.a.clock, 60_000);
    // Past it: the keepalive timer waits out the excess, then a
    // timewait entry for the excess again (Linux tcp_keepalive_timer)
    let mut c = cfg();
    c.fin_timeout = 100_000;
    let mut p = Pair::with_cfgs(1460, 64 * 1024, c, cfg());
    let mut out = Out::default();
    p.a.close(false, p.now, &mut out);
    p.take(true, out);
    p.run_acks();
    assert!(!p.a_out.timewait);
    let t = p.now;
    assert!(p.until(|p| p.a_out.timewait, 10));
    assert_eq!(p.now - t, 40_000);
    assert_eq!(TwCb::from_cb(&p.a).expires() - p.now, 40_000);
    // Not orphaned (shutdown only): no timeout
    let mut p = Pair::new(1460);
    let mut out = Out::default();
    p.a.shutdown_wr(p.now, &mut out);
    p.take(true, out);
    p.run_acks();
    assert_eq!(p.a.state, TcpState::FinWait2);
    assert_eq!(p.a.next_timer(), None);
}
