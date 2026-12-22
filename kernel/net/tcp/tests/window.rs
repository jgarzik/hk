use super::*;

/// Linux tcp_acceptable_seq: a segment without data has SND.NXT unless
/// the peer shrank its window below that by more than the scale's
/// rounding; then the window's end
#[test]
fn control_seq_within_shrunk_window() {
    for (wnd, over) in [(0, 2000), (14, 208), (15, 0)] {
        let mut p = Pair::new(1000);
        p.filter = drop_all;
        // Two segments from the initial window of the peer, unanswered
        p.send_a(&pattern(2000));
        let (una, nxt) = (p.a.snd_una, p.a.snd_max);
        assert_eq!(nxt.distance(una), 2000);
        let s = SegIn {
            seq: p.a.rcv_nxt.raw(),
            ack: una.raw(),
            flags: flags::ACK,
            wnd,
            data: b"x",
            ..Default::default()
        };
        p.a.feed(&s, p.now, &mut Out::default());
        let want = (nxt - over).raw();
        let mut out = Out::default();
        p.a.send_ack(&mut out);
        assert_eq!(wire(&out)[0].seq, want, "ACK, wnd {wnd}");
        let mut out = Out::default();
        p.a.disconnect(&mut out);
        let w = wire(&out);
        assert!(w[0].has(flags::RST));
        assert_eq!(w[0].seq, want, "RST, wnd {wnd}");
    }
}

/// Linux __tcp_ack_snd_check: more than a segment unacknowledged is
/// held while the window cannot advance, but not from a reader that
/// waits for more (SO_RCVLOWAT), who will not make room
#[test]
fn rcvlowat_acks_at_once() {
    for low in [1, 100_000] {
        let mut p = Pair::new(1000);
        for _ in 0..4 {
            p.send_a(&pattern(1000));
            p.run();
        }
        p.read_b(1 << 20);
        p.run();
        assert_eq!(p.a.snd_una, p.a.snd_max);
        p.b.opts.rcvlowat = low;
        p.b.live.quick.set(0);
        p.b.rcv_ssthresh = p.b.rcv_wnd() / 2;
        p.b.window_clamp = p.b.rcv_ssthresh;
        p.b.dack.at = None;
        p.send_a(&pattern(2 * p.a.live.mss.get() as usize));
        p.run();
        assert_eq!(p.a.snd_una == p.a.snd_max, low != 1, "rcvlowat {low}");
    }
}

#[test]
fn zero_window_then_recovery() {
    let mut p = Pair::with_cap(1000, 4000);
    let data = pattern(30_000);
    let mut sent = p.send_a(&data);
    p.run();
    // b reads nothing: the window closes and a probes
    for _ in 0..6 {
        p.tick();
        p.run();
    }
    assert_eq!(p.a.snd_wnd, 0);
    // The scaled window (unit 128) may round past the window space,
    // never past twice what the buffer holds
    let q = p.b.rcvq_len();
    assert!(q >= 1000 && q <= 2 * p.b.full_space() as usize, "{q}");
    let una = (p.a.snd_una - 1).raw();
    let probes = p.log.iter().filter(|l| l.1 && l.2.seq == una).count();
    assert!(probes >= 3, "zero window probes: {}", probes);
    // b reads slowly: everything arrives in order
    let mut got = Vec::new();
    for _ in 0..10_000 {
        got.extend(p.read_b(1000));
        if sent < data.len() {
            sent += p.send_a(&data[sent..]);
        }
        p.run();
        if got.len() == data.len() {
            break;
        }
        if p.wire.is_empty() && p.b.rcvq_len() == 0 {
            p.tick();
        }
    }
    assert_eq!(got, data);
}

#[test]
fn lost_window_update_recovered_by_probe() {
    let mut p = Pair::with_cap(1000, 6000);
    let data = pattern(3000);
    p.send_a(&data);
    p.run();
    let rest = pattern(5000);
    p.send_a(&rest);
    // b's window shuts with part of the data held (its delayed ACKs
    // fire; a's segments are at most half b's small window)
    assert!(p.until(|p| p.a.snd_wnd == 0, 20));
    let held = p.b.rcvq_len();
    assert!((2000..8000).contains(&held), "{held}");
    p.filter = drop_window_updates;
    let first = p.read_b(10_000);
    p.run();
    // The update was lost; the persist timer finds the open window
    let ok = p.until(|p| p.b.rcvq_len() > 0, 50);
    assert!(ok, "probe should find the window");
    assert_eq!(first.len(), held);
}

/// After shrunk-window probing past tcp_retries2, the peer reopens its
/// window acking only the probed head: the rest of the lost flight goes
/// out at once, and the probes never count as retransmission timeouts,
/// so the next ordinary RTO does not time the connection out (Linux:
/// tcp_enter_loss marks the flight lost; icsk_retransmits stays 0 in
/// the shrunk-window branch)
#[test]
fn shrunk_window_reopen_resends_rest() {
    let mut p = Pair::new(1000);
    p.filter = |_, to_b, s, _| {
        if to_b && !s.data.is_empty() {
            Fate::Drop
        } else {
            Fate::Pass
        }
    };
    assert_eq!(p.send_a(&pattern(3000)), 3000);
    p.run();
    let una = p.a.snd_una;
    let ack = |p: &Pair, ack: Seq, wnd: u16| SegIn {
        seq: p.a.rcv_nxt.raw(),
        ack: ack.raw(),
        flags: flags::ACK,
        wnd,
        ..Default::default()
    };
    let mut out = Out::default();
    let now = p.now;
    p.a.feed(&ack(&p, una, 0), now, &mut out);
    for _ in 0..(cfg().retries2 + 5) {
        let t = p.a.next_timer().expect("armed");
        p.now = t;
        let mut out = Out::default();
        p.a.on_timer(t, &mut out);
        let mut out = Out::default();
        p.a.feed(&ack(&p, una, 0), t, &mut out);
    }
    // The window opens, the head acked: the rest goes out now
    let head = una + 1000;
    let mut out = Out::default();
    let now = p.now;
    p.a.feed(&ack(&p, head, 60_000), now, &mut out);
    assert_eq!(p.a.wmem_queued, queued_truesize(&p.a));
    assert!(
        wire(&out)
            .iter()
            .any(|s| s.seq == head.raw() && !s.data.is_empty()),
        "rest of the flight resent at once"
    );
    // The next ordinary timeout retransmits; no ETIMEDOUT
    let t = p.a.next_timer().expect("armed");
    p.now = t;
    let mut out = Out::default();
    p.a.on_timer(t, &mut out);
    assert_eq!(p.a.state, TcpState::Established);
    assert_eq!(out.err, None);
}

#[test]
fn window_edge_never_moves_left() {
    let mut p = Pair::with_cap(1000, 8000);
    let data = pattern(50_000);
    let mut sent = 0;
    let mut edge = 0u32;
    for i in 0..2000 {
        if sent < data.len() {
            sent += p.send_a(&data[sent..]);
        }
        p.run();
        for (_, _, s) in p.log.iter().filter(|l| !l.1 && !l.2.has(flags::SYN)) {
            let e = s.ack.wrapping_add((s.wnd as u32) << p.b.rcv_wscale);
            if edge != 0 {
                assert!(Seq::new(e).after_eq(Seq::new(edge)), "window shrank");
            }
            edge = e;
        }
        p.log.clear();
        assert_eq!(p.a.wmem_queued, queued_truesize(&p.a));
        if i % 3 == 0 {
            p.read_b(1500);
        }
        if p.wire.is_empty() && !p.tick() && sent == data.len() && p.b.rcvq_len() == 0 {
            break;
        }
    }
}

/// A segment the window does not hold whole stays (Linux
/// tcp_snd_wnd_test), also with nothing in flight, until the probe
/// timer sends what fits (tcp_write_wakeup), its FIN left behind
#[test]
fn partial_window_waits_for_probe() {
    for fin in [false, true] {
        let mut p = Pair::new(1000);
        // A window of 384 bytes (3 units of 128)
        let s = SegIn {
            seq: p.a.rcv_nxt.raw(),
            ack: p.a.snd_una.raw(),
            flags: flags::ACK,
            wnd: 3,
            ..Default::default()
        };
        p.a.feed(&s, p.now, &mut Out::default());
        assert_eq!(p.a.snd_wnd, 384);
        let una = p.a.snd_una;
        let mut out = Out::default();
        if fin {
            // The data fits, its FIN does not
            p.a.send(&pattern(384));
            p.a.shutdown_wr(p.now, &mut out);
        } else {
            p.a.send(&pattern(500));
            p.a.output(p.now, &mut out);
        }
        assert!(wire(&out).is_empty());
        let t = p.a.next_timer().expect("probe timer");
        let mut out = Out::default();
        p.a.on_timer(t, &mut out);
        let w = wire(&out);
        assert_eq!(w.len(), 1);
        assert_eq!((w[0].seq, w[0].data.len()), (una.raw(), 384));
        assert!(!w[0].has(flags::FIN));
    }
}

/// Data running past the window (Linux tcp_sequence): taken whole into
/// an empty receive queue, dropped (BeyondWindow, an ACK at once) with
/// data queued
#[test]
fn data_past_window() {
    use crate::net::mib::LINUX_MIB_BEYOND_WINDOW;
    // A 40000-byte buffer offers 40000 * 65 / 256 (Linux
    // TCP_DEFAULT_SCALING_RATIO before any segment is measured)
    let mut p = Pair::with_cap(60_000, 40_000);
    let mib = crate::net::mib::NetMib::new().unwrap();
    p.b.mib = Some(mib.clone());
    assert_eq!(p.b.rcv_wnd(), 10_156);
    let flood = pattern(30_000);
    let seg = |p: &Pair| SegIn {
        seq: p.b.rcv_nxt.raw(),
        ack: p.b.snd_una.raw(),
        flags: flags::ACK,
        wnd: 1000,
        data: &flood,
        ..Default::default()
    };
    let end = p.b.rcv_nxt + 30_000;
    let mut out = Out::default();
    p.b.feed(&seg(&p), p.now, &mut out);
    assert_eq!(p.b.rcv_nxt, end);
    assert_eq!(p.b.rcvq_len(), 30_000);
    // Its ACK offers a zero window
    assert_eq!(wire(&out).last().unwrap().wnd, 0);
    assert_eq!(mib.net.fold(LINUX_MIB_BEYOND_WINDOW), 0);
    let mut out = Out::default();
    p.b.feed(&seg(&p), p.now, &mut out);
    assert_eq!(p.b.rcv_nxt, end);
    assert_eq!(wire(&out).len(), 1);
    assert_eq!(mib.net.fold(LINUX_MIB_BEYOND_WINDOW), 1);
}

/// Data dropped for lack of memory is answered with a zero window that
/// is recorded (Linux tcp_select_window, ICSK_ACK_NOMEM): the reader's
/// progress sends a window update, and what was in flight within the
/// window offered before stays acceptable (rcv_mwnd_seq)
#[test]
fn nomem_window_reopens() {
    let mut p = Pair::new(1000);
    let d = pattern(1000);
    let nxt = p.b.rcv_nxt;
    p.b.feed(&to_b(&p, nxt.raw(), flags::ACK, &d), 0, &mut Out::default());
    // What rmem_ok leaves after a drop
    p.b.ack_nomem = true;
    let mut out = Out::default();
    p.b.send_ack(&mut out);
    assert_eq!(wire(&out)[0].wnd, 0);
    assert_eq!(p.b.rcv_wnd(), 0);
    assert_eq!(p.b.pred_flags, 0);
    // The reader empties the queue: the window opens at once
    let mut out = Out::default();
    let mut buf = [0u8; 1000];
    assert_eq!(p.b.recv(&mut buf, 0, true, &mut out), 1000);
    let w = wire(&out);
    assert_eq!(w.len(), 1, "window update");
    assert_ne!(w[0].wnd, 0);
    // Shut again: a segment sent into the window offered before is still
    // in sequence space (a RST there is challenged, not ignored)
    p.b.ack_nomem = true;
    p.b.send_ack(&mut Out::default());
    assert_eq!(p.b.rcv_wnd(), 0);
    let at = (p.b.rcv_nxt + 2000).raw();
    let mut out = Out::default();
    p.b.feed(&to_b(&p, at, flags::RST | flags::ACK, &[]), 0, &mut out);
    assert_eq!(wire(&out).len(), 1, "challenge ACK");
}

/// Header prediction leaves to the slow path a segment past the window
/// and an ACK older than SND.UNA (Linux tcp_rcv_established: "validate",
/// between(ack_seq, snd_una, snd_nxt))
#[test]
fn fast_path_checks_window_and_ack() {
    use crate::net::mib::{LINUX_MIB_BEYOND_WINDOW, LINUX_MIB_TCPHPHITS};
    let mut p = Pair::new(1000);
    let mib = crate::net::mib::NetMib::new().unwrap();
    p.send_a(b"x");
    p.run();
    p.b.send(&[1; 10]);
    let mut out = Out::default();
    p.b.output(p.now, &mut out);
    p.take(false, out);
    p.run();
    p.b.mib = Some(mib.clone());
    assert_ne!(p.b.pred_flags, 0);
    let d = pattern(500);
    let mut s = to_b(&p, p.b.rcv_nxt.raw(), flags::ACK, &d);
    s.wnd = (p.b.snd_wnd >> p.b.snd_wscale) as u16;
    // Past the window, data queued: refused
    let adv = p.b.rcv_adv;
    p.b.rcv_adv = p.b.rcv_nxt + 100;
    p.b.rcv_mwnd_seq = p.b.rcv_adv;
    let nxt = p.b.rcv_nxt;
    p.b.feed(&s, p.now, &mut Out::default());
    assert_eq!(p.b.rcv_nxt, nxt);
    assert_eq!(mib.net.fold(LINUX_MIB_BEYOND_WINDOW), 1);
    p.b.rcv_adv = adv;
    p.b.rcv_mwnd_seq = adv;
    // An old ACK: the data is taken, not as a prediction hit
    s.ack = (p.b.snd_una - 5).raw();
    p.b.feed(&s, p.now, &mut Out::default());
    assert_eq!(p.b.rcv_nxt, nxt + 500);
    assert_eq!(mib.net.fold(LINUX_MIB_TCPHPHITS), 0);
    // A current one is a hit
    let mut s = to_b(&p, p.b.rcv_nxt.raw(), flags::ACK, &d);
    s.wnd = (p.b.snd_wnd >> p.b.snd_wscale) as u16;
    p.b.feed(&s, p.now, &mut Out::default());
    assert_eq!(mib.net.fold(LINUX_MIB_TCPHPHITS), 1);
}

#[test]
fn peer_without_wscale_or_ts() {
    // b does not do window scaling or timestamps: a falls back to both off
    let mut p = Pair::with_cfgs(1460, 200_000, cfg(), no_opts());
    let (syn, synack) = (p.log[0].2.clone(), p.log[1].2.clone());
    assert!(syn.ws.is_some() && syn.ts.is_some());
    assert_eq!((synack.ws, synack.ts), (None, None));
    for c in [&p.a, &p.b] {
        assert!(!c.wscale_ok && !c.ts_ok);
        assert_eq!((c.snd_wscale, c.rcv_wscale), (0, 0));
        assert_eq!(c.live.mss.get(), 1460);
    }
    // Windows stay below 64 KB, data flows, no options on the wire
    let data = pattern(150_000);
    assert_eq!(transfer(&mut p, &data, 10_000), data);
    assert!(
        p.log[1..]
            .iter()
            .all(|l| l.2.ts.is_none() && l.2.ws.is_none())
    );
    assert!(p.a.snd_wnd <= 65535);
    // The other way round: only a lacks them
    let p = Pair::with_cfgs(1460, 200_000, no_opts(), cfg());
    assert_eq!((p.log[0].2.ws, p.log[0].2.ts), (None, None));
    assert_eq!((p.log[1].2.ws, p.log[1].2.ts), (None, None));
    assert!(!p.b.wscale_ok && !p.b.ts_ok);
}

#[test]
fn wscale_opens_large_window() {
    // A 1 MB buffer: the scaled window exceeds 64 KB on the wire
    let mut p = Pair::with_cap(1460, 1 << 20);
    assert_eq!(p.b.rcv_wscale, 7);
    let data = pattern(600_000);
    p.send_a(&data[..400_000]);
    p.run();
    assert!(p.a.snd_wnd > 65535, "snd_wnd {}", p.a.snd_wnd);
    let ack = p.log.iter().rev().find(|l| !l.1).unwrap().2.clone();
    assert_eq!((ack.wnd as u32) << 7, p.a.snd_wnd);
    // ... and more than 64 KB can be in flight
    p.a.live.cwnd.set(1000);
    p.filter = drop_all;
    p.send_a(&data[400_000..]);
    assert!(p.a.snd_max.distance(p.a.snd_una) > 65535);
    // The locked buffer picks its own scale (Linux SOCK_RCVBUF_LOCK)
    let mut b = TcpCb::new(cfg(), Default::default(), Default::default());
    b.rcvbuf = 4096;
    b.userlocks = crate::net::tcp::buf::RCVBUF_LOCK;
    let mut a = TcpCb::new(cfg(), Default::default(), Default::default());
    let mut out = Out::default();
    a.connect(open(1, 1460), 0, &mut out);
    let mut o2 = Out::default();
    b.passive_in(&seg_in(&wire(&out)[0]), open(2, 1460), 0, &mut o2);
    assert_eq!(b.rcv_wscale, 0);
    assert_eq!(wire(&o2)[0].ws, Some(0));
}

#[test]
fn zero_window_probes_with_options() {
    // Persist with timestamps and scaling: probes are answered with the
    // window, and a dead peer is given up on
    let mut p = Pair::with_cap(1000, 4000);
    p.send_a(&pattern(10_000));
    assert!(p.until(|p| p.a.snd_wnd == 0, 20));
    p.filter = drop_all;
    p.until(|p| p.a.state == TcpState::Closed, 100);
    assert_eq!(p.a_out.err, Some(KernelError::TimedOut));
}

#[test]
fn old_ack_does_not_update_window() {
    // An ACK below SND.UNA (Linux old_ack) carries no window update
    let mut p = Pair::new(1000);
    p.send_a(&pattern(5000));
    p.run();
    let wnd = p.a.snd_wnd;
    assert!(wnd > 0);
    let old = SegIn {
        seq: (p.a.rcv_nxt + 10).raw(),
        ack: (p.a.snd_una - 500).raw(),
        flags: flags::ACK,
        wnd: 0,
        ts: Some((p.a.ts_recent.wrapping_add(1), 0)),
        ..Default::default()
    };
    p.a.feed(&old, p.now, &mut Out::default());
    assert_eq!(p.a.snd_wnd, wnd);
    // The acceptable ACK range is bounded by the bytes acknowledged so
    // far (Linux: min(max_window, bytes_acked))
    let mut q = Pair::new(1000);
    q.send_a(b"x");
    q.run();
    let far = SegIn {
        seq: q.a.rcv_nxt.raw(),
        ack: (q.a.snd_una - 5000).raw(),
        flags: flags::ACK,
        wnd: 0,
        ts: Some((q.a.ts_recent.wrapping_add(1), 0)),
        ..Default::default()
    };
    let mut out = Out::default();
    q.a.feed(&far, q.now, &mut out);
    assert!(q.a.snd_wnd > 0);
    assert_eq!(
        wire(&out).len(),
        1,
        "challenge ACK for an ACK below the range"
    );
}

/// A duplicate ACK at SND.WL1 may only grow the window or close it
/// (Linux tcp_may_update_window: seq == wl1 needs nwin > snd_wnd or
/// nwin == 0); a smaller nonzero window there is ignored
#[test]
fn dup_ack_does_not_shrink_window() {
    let mut p = Pair::new(1000);
    p.send_a(&pattern(5000));
    p.run();
    let wnd = p.a.snd_wnd;
    assert!(wnd > 1 << p.a.snd_wscale);
    let dup = SegIn {
        seq: p.a.rcv_nxt.raw(),
        ack: p.a.snd_una.raw(),
        flags: flags::ACK,
        wnd: 1,
        ts: Some((p.a.ts_recent.wrapping_add(1), 0)),
        ..Default::default()
    };
    p.a.feed(&dup, p.now, &mut Out::default());
    assert_eq!(p.a.snd_wnd, wnd);
    // A zero window at WL1 is taken
    let zero = SegIn { wnd: 0, ..dup };
    p.a.feed(&zero, p.now, &mut Out::default());
    assert_eq!(p.a.snd_wnd, 0);
}
