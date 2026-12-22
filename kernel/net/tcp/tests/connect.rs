use super::*;

#[test]
fn handshake_options_and_isn() {
    let p = Pair::new(1460);
    let syn = &p.log[0].2;
    assert!(syn.has(flags::SYN) && !syn.has(flags::ACK));
    assert_eq!((syn.seq, syn.mss), (1000, Some(1460)));
    let synack = &p.log[1].2;
    assert!(synack.has(flags::SYN | flags::ACK));
    assert_eq!((synack.seq, synack.ack), (5000, 1001));
    // Timestamps (12 option bytes) come off the MSS
    assert_eq!((p.a.live.mss.get(), p.b.live.mss.get()), (1448, 1448));
    assert!(p.a.ts_ok && p.b.ts_ok && p.a.wscale_ok && p.b.wscale_ok);
    assert_eq!(syn.ws, Some(p.a.rcv_wscale));
    assert_eq!(synack.ws, Some(p.b.rcv_wscale));
    assert_eq!(p.a.snd_wscale, p.b.rcv_wscale);
    // tcp_rmem[2] = 6 MB: scale 7 (Linux tcp_select_initial_window)
    assert_eq!(p.a.rcv_wscale, 7);
    // The SYN-ACK echoes the SYN's TSval
    assert_eq!(synack.ts.unwrap().1, syn.ts.unwrap().0);
    assert_eq!(p.a.snd_una, 1001);
    assert_eq!(p.b.rcv_nxt, 1001);
}

#[test]
fn mss_default_without_option() {
    let mut a = TcpCb::new(cfg(), Default::default(), Default::default());
    let mut out = Out::default();
    a.connect(open(1, 1460), 0, &mut out);
    let synack = SegIn {
        seq: 77,
        ack: 2,
        flags: flags::SYN | flags::ACK,
        wnd: 8000,
        ..Default::default()
    };
    let mut out = Out::default();
    a.feed(&synack, 5, &mut out);
    assert_eq!(a.state, TcpState::Established);
    assert_eq!(a.live.mss.get(), MSS_DEFAULT);
    assert!(out.established);
}

#[test]
fn syn_retries_then_etimedout() {
    let mut p = Pair::bare();
    p.filter = drop_all;
    let mut out = Out::default();
    p.a.connect(open(1, 1460), 0, &mut out);
    p.take(true, out);
    p.until(|p| p.a.state == TcpState::Closed, 100);
    let syns: Vec<u64> = p.log.iter().map(|l| l.0).collect();
    // syn_retries 2: SYN at 0, 1 s, 3 s; give up at 7 s
    assert_eq!(syns, [0, 1000, 3000]);
    assert_eq!(p.now, 7000);
    assert_eq!(p.a_out.err, Some(KernelError::TimedOut));
    assert!(p.a_out.done);
}

/// Linux tcp_syn_linear_timeouts: that many timeouts of a SYN before
/// the backoff starts, and as many more SYNs; tcp_syn_retries' time
/// still bounds the whole
#[test]
fn syn_linear_timeouts() {
    let mut p = Pair::bare();
    let c = Cfg {
        syn_linear_timeouts: 2,
        ..cfg()
    };
    p.a = TcpCb::new(c, Default::default(), Default::default());
    p.filter = drop_all;
    let mut out = Out::default();
    p.a.connect(open(1, 1460), 0, &mut out);
    p.take(true, out);
    p.until(|p| p.a.state == TcpState::Closed, 100);
    let syns: Vec<u64> = p.log.iter().map(|l| l.0).collect();
    assert_eq!(syns, [0, 1000, 2000, 3000, 5000]);
    assert_eq!(p.now, 9000);
}

/// Linux tcp_rcv_synsent_state_process: a bad ACK answering the first
/// SYN is an old connection of the peer, reset, and the SYN goes again
/// at once; not for one after a retransmission
#[test]
fn syn_sent_bad_ack_resends_syn() {
    let mut a = TcpCb::new(cfg(), Default::default(), Default::default());
    a.connect(open(500, 1460), 0, &mut Out::default());
    let bad = SegIn {
        seq: 9,
        ack: 77,
        flags: flags::ACK,
        ..Default::default()
    };
    let mut out = Out::default();
    a.feed(&bad, 10, &mut out);
    assert!(wire(&out)[0].has(flags::RST));
    assert_eq!(a.next_timer(), Some(12));
    let mut out = Out::default();
    a.on_timer(12, &mut out);
    assert_eq!(
        (wire(&out)[0].flags & flags::SYN, wire(&out)[0].seq),
        (flags::SYN, 500)
    );
    let t = a.next_timer();
    assert!(t >= Some(1012));
    a.feed(&bad, 20, &mut Out::default());
    assert_eq!(a.next_timer(), t);
}

#[test]
fn simultaneous_open() {
    let mut p = Pair::bare();
    let mut o1 = Out::default();
    p.a.connect(open(100, 1460), 0, &mut o1);
    let mut o2 = Out::default();
    p.b.connect(open(900, 1460), 0, &mut o2);
    p.take(true, o1);
    p.take(false, o2);
    p.step();
    p.step();
    assert_eq!(p.a.state, TcpState::SynReceived);
    assert_eq!(p.b.state, TcpState::SynReceived);
    p.run();
    assert_eq!(p.a.state, TcpState::Established);
    assert_eq!(p.b.state, TcpState::Established);
    let data = pattern(5000);
    assert_eq!(transfer(&mut p, &data, 1000), data);
}

#[test]
fn syn_sent_refused_and_bad_ack() {
    let mut a = TcpCb::new(cfg(), Default::default(), Default::default());
    let mut out = Out::default();
    a.connect(open(500, 1460), 0, &mut out);
    // An ACK for something else: RST from its ACK, still SYN_SENT
    let bad = SegIn {
        seq: 9,
        ack: 77,
        flags: flags::ACK,
        ..Default::default()
    };
    let mut out = Out::default();
    a.feed(&bad, 0, &mut out);
    assert_eq!(a.state, TcpState::SynSent);
    assert_eq!((wire(&out)[0].flags, wire(&out)[0].seq), (flags::RST, 77));
    // RST without ACK: ignored
    let mut out = Out::default();
    a.feed(
        &SegIn {
            flags: flags::RST,
            ..bad
        },
        0,
        &mut out,
    );
    assert_eq!(a.state, TcpState::SynSent);
    // RST+ACK of our SYN: refused
    let mut out = Out::default();
    a.feed(
        &SegIn {
            flags: flags::RST | flags::ACK,
            ack: 501,
            ..bad
        },
        0,
        &mut out,
    );
    assert_eq!(a.state, TcpState::Closed);
    assert_eq!(out.err, Some(KernelError::ConnectionRefused));
}

#[test]
fn ack_with_data_completes_handshake() {
    let mut a = TcpCb::new(cfg(), Default::default(), Default::default());
    let mut out = Out::default();
    a.connect(open(10, 1460), 0, &mut out);
    let syn = wire(&out)[0].clone();
    let mut out = Out::default();
    let mut b = passive(&syn, 99, 1460, BUFS.0, 0, &mut out);
    let ack = SegIn {
        seq: 11,
        ack: 100,
        flags: flags::ACK | flags::PSH,
        wnd: 1000,
        data: b"payload",
        ..Default::default()
    };
    let mut out = Out::default();
    b.feed(&ack, 1, &mut out);
    assert_eq!(b.state, TcpState::Established);
    assert!(out.established);
    assert_eq!(b.rcvq_len(), 7);
}

#[test]
fn crossed_synack_establishes() {
    let mut p = crossed_syns();
    // b's bare SYN-ACK completes a's handshake (Linux 6.11+
    // tcp_validate_incoming), answered by an ACK (a duplicate SYN)
    let i = p.wire.iter().position(|(to_b, _)| !to_b).unwrap();
    let (_, synack) = p.wire.remove(i).unwrap();
    assert_eq!(synack.flags, flags::SYN | flags::ACK);
    let mut out = Out::default();
    p.a.feed(&seg_in(&synack), p.now, &mut out);
    assert_eq!(p.a.state, TcpState::Established);
    assert!(out.established);
    let w = wire(&out);
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].flags, flags::ACK);
    assert_eq!((w[0].seq, w[0].ack), (101, 901));
    // Anything but a bare SYN-ACK for our SYN still gets a challenge ACK
    let mut q = crossed_syns();
    let i = q.wire.iter().position(|(to_b, _)| !to_b).unwrap();
    let (_, synack) = q.wire.remove(i).unwrap();
    let mut out = Out::default();
    let bad = Seg { ack: 100, ..synack };
    q.a.feed(&seg_in(&bad), q.now, &mut out);
    assert_eq!(q.a.state, TcpState::SynReceived);
}

#[test]
fn shutdown_in_syn_received_sends_fin() {
    let mut p = crossed_syns();
    let mut out = Out::default();
    assert!(p.a.shutdown_wr(p.now, &mut out));
    // Linux tcp_close_state: FIN_WAIT_1 and the FIN at once, behind the
    // unacknowledged SYN-ACK
    assert_eq!(p.a.state, TcpState::FinWait1);
    let w = wire(&out);
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].flags, flags::FIN | flags::ACK);
    assert_eq!(w[0].seq, 101);
    p.take(true, out);
    p.run_acks();
    assert_eq!(p.a.state, TcpState::FinWait2);
    assert_eq!(p.b.state, TcpState::CloseWait);
}

/// A SYN cookie handshake (Linux tcp_conn_request with want_cookie, then
/// cookie_v4_check): the stateless SYN-ACK carries the SYN's options in
/// its timestamp, the ACK rebuilds the request with the cookie's MSS,
/// and the child, ESTABLISHED by that ACK, carries data both ways
#[test]
fn syncookie_handshake() {
    use crate::net::inet::ipv4::Ipv4Addr;
    use crate::net::tcp::output::Tuple;
    use crate::net::tcp::req::{Limits, ReqState, Request};
    use crate::net::tcp::syncookies::{
        check, init_sequence, init_timestamp, request, timestamp_decode,
    };
    let t = Tuple {
        laddr: Ipv4Addr(0x0a00_0001),
        lport: 80,
        raddr: Ipv4Addr(0x0a00_0002),
        rport: 40000,
    };
    let mut p = Pair::bare();
    p.now = 100_000;
    let mut out = Out::default();
    p.a.connect(open(1000, 1452), p.now, &mut out);
    let syn = seg_in(&wire(&out)[0]).hdr();
    let c = cfg();
    let (r, mss) = request(&syn, &c, 0);
    assert_eq!(mss, 1452);
    let (isn, m) = init_sequence(&t, syn.seq, mss, p.now);
    assert_eq!(m, 1440);
    let lim = Limits {
        rcvbuf: 128 * 1024,
        ..Limits::default()
    };
    let req = Request::with(&syn, r, mss, &open(isn, 1460), &c, &lim, None);
    let sa = req.synack(init_timestamp(&r, p.now).wrapping_add(req.ts_off), None);
    assert!(sa.ws.is_some() && sa.sack_perm && sa.ts.is_some());
    assert_eq!(sa.ack, syn.seq.wrapping_add(1));
    p.now += 10;
    let mut out = Out::default();
    let skb = SkBuff::alloc_tx(0, Gfp::KERNEL).unwrap();
    p.a.input(&sa, skb, p.now, &mut out);
    assert_eq!(p.a.state, TcpState::Established);
    let ack = wire(&out).remove(0);
    let ah = seg_in(&ack).hdr();
    let mss = check(&t, ah.seq, ah.ack, p.now);
    assert_eq!(mss, 1440);
    let off = req.ts_off;
    let ts = ah.ts.map(|(v, e)| (v, e.wrapping_sub(off)));
    let r2 = timestamp_decode(ts, &c).unwrap();
    assert_eq!(r2, r);
    p.b.rcvbuf = 128 * 1024;
    let o = open(ah.ack.wrapping_sub(1), 1460);
    let o = Open { ts_off: off, ..o };
    let mut syn = ah.clone();
    syn.seq = ah.seq.wrapping_sub(1);
    let req = Request::with(&syn, r2, mss, &o, &c, &lim, Some(1440));
    p.b.child_open(&req, &ReqState::default(), o, &ah, p.now);
    let mut out = Out::default();
    p.b.feed(&seg_in(&ack), p.now, &mut out);
    assert_eq!(p.b.state, TcpState::Established);
    assert!(p.b.ts_ok && p.b.sack_ok != 0 && p.b.wscale_ok);
    assert_eq!(p.b.snd_wscale, p.a.rcv_wscale);
    assert_eq!(Some(p.b.rcv_wscale), sa.ws);
    assert_eq!(p.b.peer_mss, 1440);
    p.take(false, out);
    let data = pattern(100_000);
    assert_eq!(transfer(&mut p, &data, 500), data);
    core::mem::swap(&mut p.a, &mut p.b);
    assert_eq!(transfer(&mut p, &data, 500), data);
}

/// TCP_DEFER_ACCEPT on a connecting socket saves the handshake's last
/// ACK for the delayed ACK timer (Linux tcp_rcv_synsent_state_process)
#[test]
fn defer_accept_active_delays_ack() {
    let mut p = Pair::bare();
    p.a.opts.defer_accept = 1;
    let mut out = Out::default();
    p.a.connect(open(1000, 1460), p.now, &mut out);
    let syn = wire(&out).remove(0);
    let mut out = Out::default();
    p.b.passive_in(&seg_in(&syn), open(5000, 1460), p.now, &mut out);
    let synack = wire(&out).remove(0);
    let mut out = Out::default();
    p.a.feed(&seg_in(&synack), p.now, &mut out);
    assert_eq!(p.a.state, TcpState::Established);
    assert!(wire(&out).is_empty());
    assert_eq!(
        p.a.next_timer(),
        Some(p.now + crate::net::tcp::ack::DELACK_MAX)
    );
    let mut out = Out::default();
    p.a.on_timer(p.now + crate::net::tcp::ack::DELACK_MAX, &mut out);
    let w = wire(&out);
    assert!(w.len() == 1 && w[0].has(flags::ACK) && w[0].ack == 5001);
}

/// A reset in SYN_RECEIVED (a simultaneous open) is ECONNRESET: Linux
/// tcp_reset gives ECONNREFUSED only in SYN_SENT
#[test]
fn reset_in_syn_received_is_connreset() {
    let mut a = TcpCb::new(cfg(), Default::default(), Default::default());
    let mut out = Out::default();
    a.connect(open(1000, 1460), 0, &mut out);
    let syn = SegIn {
        seq: 7000,
        flags: flags::SYN,
        wnd: 1000,
        ..Default::default()
    };
    let mut out = Out::default();
    a.feed(&syn, 0, &mut out);
    assert_eq!(a.state, TcpState::SynReceived);
    let rst = SegIn {
        seq: 7001,
        flags: flags::RST,
        ..Default::default()
    };
    let mut out = Out::default();
    a.feed(&rst, 0, &mut out);
    assert_eq!(a.state, TcpState::Closed);
    assert_eq!(out.err, Some(KernelError::ConnectionReset));
}

/// A SYN timeout enters CA_Loss (Linux tcp_retransmit_timer's
/// tcp_enter_loss): ssthresh from the algorithm (reno here, the options'
/// default: half of 10), and after more than one SYN retransmission the
/// transfer starts from one packet (tcp_init_transfer)
#[test]
fn syn_timeouts_enter_loss() {
    use crate::net::tcp::recovery::CaState;
    let a = syn_timeouts(2);
    assert_eq!(a.stats.total_retrans, 2);
    assert!(a.undo_marker.is_some());
    assert_eq!(a.cong.snd_ssthresh(), 5);
    assert_eq!(a.cong.snd_cwnd(), 1);
    // Without SACK, CA_Loss holds until data above the SYN is acked
    assert_eq!(a.ca_state, CaState::Loss);
    let a = syn_timeouts(1);
    assert_eq!(a.cong.snd_cwnd(), crate::net::tcp::cong::INIT_CWND);
    let a = syn_timeouts(0);
    assert_eq!(a.ca_state, CaState::Open);
    assert!(a.cong.in_initial_slowstart());
}
