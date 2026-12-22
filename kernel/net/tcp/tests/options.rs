use super::*;

/// Linux tcp_send_delayed_ack: at most tcp_delack_max, one tick less
/// than the smallest RTO
#[test]
fn delayed_ack_before_min_rto() {
    let mut p = Pair::new(1000);
    p.send_a(b"x");
    p.run();
    p.b.live.quick.set(0);
    p.b.live.pingpong.set(true);
    p.b.live.ato.set(800);
    p.b.srtt_us = 8 * 500_000;
    let t = p.now;
    p.send_a(b"y");
    p.run();
    assert_eq!(p.b.dack.at, Some(t + 199));
}

#[test]
fn paws_rejects_old_timestamps() {
    let mut p = Pair::new(1460);
    p.send_a(b"one");
    p.now += 10;
    p.run();
    let old = p
        .log
        .iter()
        .find(|l| l.1 && !l.2.data.is_empty())
        .unwrap()
        .2
        .clone();
    p.now += 1000;
    p.send_a(b"two");
    p.run();
    assert_eq!(p.b.rcvq_len(), 6);
    // A segment with an older TSval (a wrapped sequence replay): dropped
    // with a duplicate ACK
    let mut replay = old.clone();
    replay.seq = p.b.rcv_nxt.raw();
    replay.data = b"evil".to_vec();
    let mut out = Out::default();
    p.b.feed(&seg_in(&replay), p.now, &mut out);
    assert_eq!(p.b.rcvq_len(), 6);
    assert_eq!(wire(&out).len(), 1);
    assert_eq!(wire(&out)[0].ack, p.b.rcv_nxt.raw());
    // The same with a fresh TSval is accepted
    replay.ts = Some((old.ts.unwrap().0.wrapping_add(5000), 0));
    let mut out = Out::default();
    p.b.feed(&seg_in(&replay), p.now, &mut out);
    assert_eq!(p.b.rcvq_len(), 10);
    // An old RST is still honoured (RFC 7323 5.3 / Linux)
    let rst = Seg {
        seq: p.b.rcv_nxt.raw(),
        flags: flags::RST,
        ts: old.ts,
        ..Default::default()
    };
    let mut out = Out::default();
    p.b.feed(&seg_in(&rst), p.now, &mut out);
    assert_eq!(p.b.state, TcpState::Closed);
}

#[test]
fn ts_recent_follows_last_ack_sent() {
    // TS.Recent is taken only from segments at or before Last.ACK.sent:
    // with ACKs delayed it echoes the earliest unacknowledged segment
    let mut p = Pair::new(1000);
    p.b.live.quick.set(0);
    p.b.live.ato.set(40);
    p.send_a(&pattern(500));
    let first = p.log.last().unwrap().2.ts.unwrap().0;
    p.step();
    p.now += 5;
    p.send_a(&pattern(500));
    p.step();
    assert_eq!(p.b.ts_recent, first);
    // Delayed: the ACK goes out with the timer and echoes the first
    assert!(p.wire.is_empty());
    p.tick();
    let ack = p.log.last().unwrap().2.clone();
    assert!(!ack.has(flags::SYN) && ack.data.is_empty());
    assert_eq!(ack.ts.unwrap().1, first);
}

#[test]
fn delayed_ack_timing() {
    let mut p = Pair::new(1000);
    // Quickack mode at the start: the first ACKs are immediate
    p.send_a(&pattern(100));
    p.run();
    assert_eq!(p.a.snd_una, p.a.snd_max);
    assert!(p.b.live.quick.get() > 0);
    // Leave quickack mode: a lone small segment waits for the ATO
    p.b.live.quick.set(0);
    let t = p.now;
    p.send_a(&pattern(100));
    p.run();
    assert_ne!(p.a.snd_una, p.a.snd_max);
    assert_eq!(p.b.dack.at, Some(t + 40));
    p.tick();
    p.run();
    assert_eq!(p.now, t + 40);
    assert_eq!(p.a.snd_una, p.a.snd_max);
    // Two full segments are acknowledged at once
    // by the reader making room (Linux tcp_cleanup_rbuf), or on arrival
    // if the right edge advances by what arrived
    let mss = p.a.live.mss.get() as usize;
    // The first one measures the MSS and truesize; a window that still
    // grows would ask for quick ACKs
    p.send_a(&pattern(mss));
    p.run();
    p.read_b(1 << 20);
    p.b.rcv_ssthresh = p.b.window_clamp;
    p.b.live.quick.set(0);
    p.log.clear();
    p.send_a(&pattern(2 * mss));
    p.step();
    assert!(p.wire.len() == 1, "first segment: ACK delayed");
    p.step();
    p.read_b(1 << 20);
    p.run();
    assert_eq!(p.a.snd_una, p.a.snd_max);
    let acks = p.log.iter().filter(|l| !l.1).count();
    assert_eq!(acks, 1, "one ACK for two segments");
    // A reply carries the ACK (no separate pure ACK)
    p.b.live.quick.set(0);
    p.send_a(&pattern(10));
    p.run();
    p.log.clear();
    let mut out = Out::default();
    p.b.send(b"reply");
    p.b.output(p.now, &mut out);
    assert_eq!(wire(&out).len(), 1);
    assert_eq!(wire(&out)[0].ack, p.b.rcv_nxt.raw());
    assert_eq!(p.b.dack.at, None);
}

#[test]
fn quickack_option() {
    let mut p = Pair::new(1000);
    assert!(p.b.quickack());
    let mut out = Out::default();
    p.b.set_quickack(0, &mut out);
    assert!(!p.b.quickack());
    // An owed ACK goes out when quickack is turned on
    p.send_a(&pattern(100));
    p.run();
    assert!(p.b.dack.pending, "pingpong delays the ACK");
    // (Linux: the ACK waits for the reader, and did not need quickack)
    let mut out = Out::default();
    p.b.recv(&mut [0; 100], 0, true, &mut out);
    assert_eq!(wire(&out).len(), 0);
    p.b.set_quickack(1, &mut out);
    assert!(p.b.quickack());
    assert_eq!(wire(&out).len(), 1);
    assert!(!p.b.dack.pending);
}

#[test]
fn nagle_coalesces_small_writes() {
    let mut p = Pair::new(1000);
    p.b.live.quick.set(0);
    p.b.set_quickack(0, &mut Out::default());
    p.log.clear();
    // The first small write goes out; the next ones wait for its ACK
    for _ in 0..5 {
        p.send_a(b"0123456789");
    }
    let sent: Vec<usize> = p
        .log
        .iter()
        .filter(|l| l.1)
        .map(|l| l.2.data.len())
        .collect();
    assert_eq!(sent, [10]);
    p.until(|p| p.b.rcvq_len() == 50, 20);
    let sent: Vec<usize> = p
        .log
        .iter()
        .filter(|l| l.1)
        .map(|l| l.2.data.len())
        .collect();
    assert_eq!(sent, [10, 40]);
    // TCP_NODELAY: each write is a segment
    p.a.opts.nodelay = true;
    p.log.clear();
    for _ in 0..3 {
        p.send_a(b"abc");
    }
    let sent: Vec<usize> = p
        .log
        .iter()
        .filter(|l| l.1)
        .map(|l| l.2.data.len())
        .collect();
    assert_eq!(sent, [3, 3, 3]);
}

#[test]
fn cork_holds_partial_segments() {
    let mut p = Pair::new(1000);
    let m = p.a.live.mss.get() as usize;
    p.a.opts.cork = true;
    p.log.clear();
    let t = p.now;
    p.send_a(&pattern(2 * m + 500));
    // Two full segments go, the 500-byte tail waits
    let sent: Vec<usize> = p
        .log
        .iter()
        .filter(|l| l.1)
        .map(|l| l.2.data.len())
        .collect();
    assert_eq!(sent, [m, m]);
    p.run();
    assert_eq!(p.b.rcvq_len(), 2 * m);
    // ... until the 200 ms probe timer pushes it
    p.until(|p| p.b.rcvq_len() == 2 * m + 500, 10);
    assert_eq!(p.b.rcvq_len(), 2 * m + 500);
    assert!(p.now - t >= 200, "pushed after {} ms", p.now - t);
    // Uncorking sends at once
    p.send_a(&pattern(300));
    assert_eq!(p.wire.len(), 0);
    p.a.opts.cork = false;
    let mut out = Out::default();
    p.a.output(p.now, &mut out);
    assert_eq!(wire(&out).len(), 1);
    assert_eq!(wire(&out)[0].data.len(), 300);
    // MSG_MORE holds the tail of that send only
    p.take(true, out);
    p.run();
    p.log.clear();
    p.a.send(&pattern(m + 200));
    let mut out = Out::default();
    p.a.output_more(p.now, &mut out);
    let sent: Vec<usize> = wire(&out).iter().map(|s| s.data.len()).collect();
    assert_eq!(sent, [m]);
}

#[test]
fn ts_recent_needs_valid_ack() {
    // An in-window segment with an impossible ACK must not move
    // TS.Recent (Linux updates it only after the ACK checks): else a blind
    // attacker pushes TS.Recent ahead and PAWS drops the real peer
    let mut p = Pair::new(1460);
    let before_ts = p.b.ts_recent;
    let bogus = SegIn {
        seq: p.b.rcv_nxt.raw(),
        ack: (p.b.snd_max + 100_000).raw(),
        flags: flags::ACK,
        wnd: 1000,
        ts: Some((before_ts.wrapping_add(0x7fff_0000), 0)),
        ..Default::default()
    };
    p.b.feed(&bogus, p.now, &mut Out::default());
    assert_eq!(p.b.ts_recent, before_ts);
    // The real peer still gets through
    let data = pattern(1000);
    assert_eq!(transfer(&mut p, &data, 1000), data);
}

/// An old ACK (below SND.UNA, no SACK blocks) still updates TS.Recent,
/// though not the window (Linux tcp_ack old_ack: tcp_replace_ts_recent
/// before the SACK check)
#[test]
fn old_ack_updates_ts_recent() {
    let mut p = Pair::new(1000);
    p.send_a(&pattern(5000));
    p.run();
    let wnd = p.a.snd_wnd;
    let tsv = p.a.ts_recent.wrapping_add(7);
    let old = SegIn {
        seq: p.a.rcv_nxt.raw(),
        ack: (p.a.snd_una - 500).raw(),
        flags: flags::ACK,
        wnd: 0,
        ts: Some((tsv, 0)),
        ..Default::default()
    };
    p.a.feed(&old, p.now, &mut Out::default());
    assert_eq!(p.a.ts_recent, tsv);
    assert_eq!(p.a.snd_wnd, wnd);
}
