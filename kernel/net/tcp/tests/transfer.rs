use super::*;

#[test]
fn bulk_transfer_both_ways() {
    let mut p = Pair::new(1460);
    let data = pattern(300_000);
    assert_eq!(transfer(&mut p, &data, 100_000), data);
    // Reverse direction
    core::mem::swap(&mut p.a, &mut p.b);
    let got = transfer(&mut p, &data[..123_457], 100_000);
    assert_eq!(got, &data[..123_457]);
}

/// An ACK of new data asks to confirm the next hop's neighbour (Linux
/// tcp_ack's FLAG_FORWARD_PROGRESS -> sk_dst_confirm); data acking
/// nothing new does not, and our FIN acked does (FIN_WAIT1 -> 2)
#[test]
fn forward_progress_confirms_neighbour() {
    let mut p = Pair::new(1460);
    p.a.dst_pending_confirm = false;
    p.b.dst_pending_confirm = false;
    p.send_a(b"hello");
    p.run();
    assert!(p.a.dst_pending_confirm);
    assert!(!p.b.dst_pending_confirm);
    p.a.dst_pending_confirm = false;
    let mut out = Out::default();
    p.a.close(false, p.now, &mut out);
    p.take(true, out);
    p.run_acks();
    assert_eq!(p.a.state, TcpState::FinWait2);
    assert!(p.a.dst_pending_confirm);
}

#[test]
fn pmtu_shrinks_segments() {
    let mut p = Pair::new(1460);
    p.filter = drop_all;
    p.send_a(&pattern(3000));
    let mut out = Out::default();
    p.a.pmtu(576, p.now, &mut out);
    assert_eq!(p.a.live.mss.get(), 524);
    assert!(!wire(&out).is_empty());
    assert!(wire(&out).iter().all(|s| s.data.len() <= 524));
    assert_eq!(p.a.wmem_queued, queued_truesize(&p.a));
}

/// IPv4 `TcpCb` subtracts 40 bytes (20 IPv4 + 20 TCP) in `mtu_to_mss` and `pmtu`;
/// IPv6 `TcpCb` (`hdr_len = 60`, 40 IPv6 + 20 TCP) subtracts 60 bytes so an
/// ICMPv6 Packet Too Big (e.g. MTU 1280) shrinks MSS to 1220 (1208 with 12-byte
/// TCP timestamps), never 1240 (1228 with timestamps).
#[test]
fn pmtu_ipv4_vs_ipv6_hdr_len() {
    // 1. Without timestamps: MTU 1280 -> 1240 for IPv4, 1220 for IPv6.
    let mut no_ts = cfg();
    no_ts.ts = 0;
    let mut v4 = TcpCb::new(no_ts, Default::default(), Default::default());
    v4.peer_mss = 1460;
    assert_eq!(v4.hdr_len(), crate::net::tcp::cb::HDRS);
    assert_eq!(v4.mtu_to_mss(1280), 1240);
    v4.pmtu(1280, 10, &mut Out::default());
    assert_eq!(v4.live.mss.get(), 1240);

    let mut v6 = TcpCb::new_v6(no_ts, Default::default(), Default::default());
    v6.peer_mss = 1440;
    assert_eq!(v6.hdr_len(), crate::net::tcp::cb::HDRS6);
    assert_eq!(v6.mtu_to_mss(1280), 1220);
    v6.pmtu(1280, 10, &mut Out::default());
    assert_eq!(v6.live.mss.get(), 1220);

    // 2. Established IPv6 connection with timestamps (12 bytes) and data in
    //    flight: Packet Too Big (MTU 1280) must retransmit segments <= 1208
    //    bytes so payload + 12 TS + 60 (IPv6+TCP) <= 1280.
    let mut p = Pair::new(1440);
    p.a.set_ip_hdr_len(40);
    assert_eq!(p.a.hdr_len(), 60);
    p.filter = drop_all;
    p.send_a(&pattern(4000));
    let mut out = Out::default();
    p.a.pmtu(1280, p.now, &mut out);
    assert_eq!(p.a.live.mss.get(), 1208);
    assert!(!wire(&out).is_empty());
    assert!(wire(&out).iter().all(|s| s.data.len() <= 1208));
}

/// After the MSS fell with data queued, the old skbs leave short rests
/// ahead of the queue's tail: they go with the rest of the window
/// (Linux tcp_write_xmit: TCP_NAGLE_PUSH for all but the tail), not one
/// per round trip
#[test]
fn short_skb_ahead_of_tail_is_sent() {
    let mut p = Pair::with_cap(1460, 1 << 20);
    p.a.sndbuf = 1 << 20;
    p.filter = drop_all;
    p.send_a(&pattern(60 * 1460));
    let una = p.a.snd_una;
    assert_eq!(p.a.snd_nxt.distance(una), 10 * p.a.live.mss.get());
    // The flight arrived, then the path MTU fell
    let ack = |p: &Pair, ack: Seq| SegIn {
        seq: p.a.rcv_nxt.raw(),
        ack: ack.raw(),
        flags: flags::ACK,
        wnd: 60_000,
        ..Default::default()
    };
    let (nxt, now) = (p.a.snd_nxt, p.now);
    p.a.pmtu(1040, now, &mut Out::default());
    let mss = p.a.live.mss.get() as usize;
    let mut out = Out::default();
    p.a.feed(&ack(&p, nxt), now, &mut out);
    let sent: Vec<usize> = wire(&out).iter().map(|s| s.data.len()).collect();
    assert!(sent.iter().any(|&n| n < mss), "{sent:?}");
    assert_eq!(p.a.in_flight(), p.a.cong.snd_cwnd(), "{sent:?}");
}

/// Linux tcp_sequence starts at Last.ACK.sent (rcv_wup): an old segment
/// after it is processed (its ACK counts), one before it is not
#[test]
fn old_segment_from_last_ack_sent() {
    let mut p = Pair::new(1000);
    p.send_a(b"x");
    p.run();
    p.b.live.quick.set(0);
    let d = pattern(100);
    let start = p.b.rcv_nxt;
    let mut out = Out::default();
    p.b.feed(&to_b(&p, start.raw(), flags::ACK, &d), 0, &mut out);
    assert!(wire(&out).is_empty(), "delayed");
    assert_eq!(p.b.rcv_wup, start);
    // b has data in flight; an old pure segment acknowledges it
    p.b.send(&[1; 10]);
    let wup = p.b.rcv_wup;
    p.b.output(0, &mut Out::default());
    p.b.rcv_wup = wup;
    let mut s = to_b(&p, start.raw(), flags::ACK, &[]);
    s.ack = p.b.snd_max.raw();
    p.b.feed(&s, 0, &mut Out::default());
    assert_eq!(p.b.snd_una, p.b.snd_max);
}

/// Header prediction (Linux tcp_rcv_established): bulk data goes the
/// fast path (TCPHPHits), its ACKs too (TCPHPAcks); out-of-order data
/// turns prediction off until the hole is filled (tcp_data_queue_ofo,
/// tcp_fast_path_check)
#[test]
fn header_prediction() {
    use crate::net::mib::*;
    let mut p = Pair::new(1460);
    let (ma, mb) = (NetMib::new().unwrap(), NetMib::new().unwrap());
    p.a.mib = Some(ma.clone());
    p.b.mib = Some(mb.clone());
    assert_ne!(p.b.pred_flags, 0);
    let data = pattern(50_000);
    assert_eq!(transfer(&mut p, &data, 200), data);
    assert!(mb.net.fold(LINUX_MIB_TCPHPHITS) > 10);
    // A hole: the next segment held back, the one after it arrives
    let s = p.a.snd_max;
    p.send_a(&pattern(2 * 1448));
    let mut w: Vec<_> = p.wire.drain(..).collect();
    assert_eq!(w.len(), 2);
    let second = w.pop().unwrap();
    let first = w.pop().unwrap();
    assert_eq!(first.1.seq, s.raw());
    let mut out = Out::default();
    p.b.feed(&seg_in(&second.1), p.now, &mut out);
    assert_eq!(p.b.pred_flags, 0);
    let hits = mb.net.fold(LINUX_MIB_TCPHPHITS);
    let mut out = Out::default();
    p.b.feed(&seg_in(&first.1), p.now, &mut out);
    // Filled on the slow path, prediction back on
    assert_eq!(mb.net.fold(LINUX_MIB_TCPHPHITS), hits);
    assert_ne!(p.b.pred_flags, 0);
    assert_eq!(p.b.rcv_nxt, s + 2 * 1448);
    // An ACK with the predicted window advancing SND.UNA: a fast ACK
    assert_ne!(p.a.pred_flags, 0);
    let s = p.a.snd_max;
    p.send_a(&pattern(1448));
    p.wire.clear();
    let ack = SegIn {
        seq: p.a.rcv_nxt.raw(),
        ack: (s + 1448).raw(),
        flags: flags::ACK,
        wnd: p.a.pred_flags as u16,
        ts: Some((p.a.ts_recent, p.a.tsval())),
        ..Default::default()
    };
    let (hp, pure) = (
        ma.net.fold(LINUX_MIB_TCPHPACKS),
        ma.net.fold(LINUX_MIB_TCPPUREACKS),
    );
    let mut out = Out::default();
    p.a.feed(&ack, p.now, &mut out);
    assert_eq!(p.a.snd_una, s + 1448);
    assert_eq!(ma.net.fold(LINUX_MIB_TCPHPACKS), hp + 1);
    // The same again advances nothing: a pure ACK (Linux tcp_ack's
    // slow branch, entered from the fast path)
    let mut out = Out::default();
    p.a.feed(&ack, p.now, &mut out);
    assert_eq!(ma.net.fold(LINUX_MIB_TCPHPACKS), hp + 1);
    assert_eq!(ma.net.fold(LINUX_MIB_TCPPUREACKS), pure + 1);
}

#[test]
fn oow_acks_rate_limited() {
    // Out-of-window pure segments get at most one dupack per 500 ms
    // (Linux tcp_oow_rate_limited); data segments are not limited
    let mut p = Pair::new(1460);
    let stale = SegIn {
        seq: (p.a.rcv_nxt - 5000).raw(),
        ack: p.a.snd_una.raw(),
        flags: flags::ACK,
        wnd: 1000,
        ..Default::default()
    };
    let mut n = 0;
    for _ in 0..10 {
        let mut out = Out::default();
        p.a.feed(&stale, p.now, &mut out);
        n += wire(&out).len();
    }
    assert_eq!(n, 1);
    let mut out = Out::default();
    p.a.feed(&stale, p.now + 500, &mut out);
    assert_eq!(wire(&out).len(), 1);
    // Challenge ACKs (in-window RST) share the limit
    let rst = SegIn {
        seq: (p.a.rcv_nxt + 10).raw(),
        flags: flags::RST,
        ..Default::default()
    };
    let mut out = Out::default();
    p.a.feed(&rst, p.now + 600, &mut out);
    assert!(wire(&out).is_empty());
    assert_eq!(p.a.state, TcpState::Established);
}

/// Any acceptable ACK, even a duplicate, clears the soft error (Linux
/// tcp_ack: sk_err_soft = 0); an old one does not
#[test]
fn ack_clears_soft_error() {
    let mut p = Pair::new(1000);
    p.send_a(&pattern(3000));
    p.run();
    let dup = SegIn {
        seq: p.a.rcv_nxt.raw(),
        ack: p.a.snd_una.raw(),
        flags: flags::ACK,
        wnd: (p.a.snd_wnd >> p.a.snd_wscale) as u16,
        ts: Some((p.a.ts_recent, 0)),
        ..Default::default()
    };
    let old = SegIn {
        ack: (p.a.snd_una - 500).raw(),
        ..dup
    };
    p.a.soft_err = Some(KernelError::HostUnreachable);
    p.a.feed(&old, p.now, &mut Out::default());
    assert_eq!(p.a.soft_err, Some(KernelError::HostUnreachable));
    p.a.feed(&dup, p.now, &mut Out::default());
    assert_eq!(p.a.soft_err, None);
}

/// Skbs of several segments: whole ones of one MSS but the last, as the
/// receiver gets them cut up or not; the packet counts follow
#[test]
fn gso_bulk() {
    let mut p = gso_pair(1000, 65_000);
    let data = pattern(400_000);
    let (mut sent, mut got) = (0, Vec::new());
    for _ in 0..10_000 {
        if sent < data.len() {
            sent += p.a.send(&data[sent..]);
        }
        let mut out = Out::default();
        p.a.output(p.now, &mut out);
        p.take(true, out);
        counts(&p.a);
        while p.step() {
            counts(&p.a);
        }
        got.extend(p.read_b(1 << 20));
        p.run();
        if got.len() == data.len() {
            break;
        }
        if p.wire.is_empty() && sent == data.len() {
            p.tick();
        }
    }
    assert_eq!(got, data);
    let largest = p.log.iter().map(|(_, _, s)| s.data.len()).max().unwrap();
    assert!(largest > 10_000, "largest skb {largest}");
    assert_eq!(p.a.packets_out, 0);
}
