use super::*;

/// Linux tcp_set_state / tcp_connect / tcp_create_openreq_child and
/// tcp_transmit_skb counting: a handshake, then an orderly close
#[test]
fn mib_open_close() {
    use crate::net::mib::*;
    let (mut p, m) = mib_pair();
    assert_eq!(m.tcp.fold(TCP_MIB_ACTIVEOPENS), 1);
    assert_eq!(m.tcp.fold(TCP_MIB_PASSIVEOPENS), 1);
    assert_eq!(m.tcp.fold(TCP_MIB_CURRESTAB), 2);
    // SYN, ACK (the request counts its SYN-ACK)
    assert_eq!(m.tcp.fold(TCP_MIB_OUTSEGS), 2);
    let mut out = Out::default();
    p.a.close(false, p.now, &mut out);
    p.take(true, out);
    p.run_acks();
    // FIN_WAIT_2 left ESTABLISHED, CLOSE_WAIT is still counted
    assert_eq!(m.tcp.fold(TCP_MIB_CURRESTAB), 1);
    let mut out = Out::default();
    p.b.close(false, p.now, &mut out);
    p.take(false, out);
    p.run();
    assert_eq!(p.a.state, TcpState::TimeWait);
    assert_eq!(m.tcp.fold(TCP_MIB_CURRESTAB), 0);
    assert_eq!(m.tcp.fold(TCP_MIB_ESTABRESETS), 0);
    // FIN, ACK, FIN, ACK
    assert_eq!(m.tcp.fold(TCP_MIB_OUTSEGS), 6);
    assert_eq!(m.tcp.fold(TCP_MIB_RETRANSSEGS), 0);
    // Both FINs were new sequence space
    assert_eq!(m.net.fold(LINUX_MIB_TCPORIGDATASENT), 2);
    // a's SYN and both FINs; the ACKs of the FINs are pure
    assert_eq!(m.net.fold(LINUX_MIB_TCPDELIVERED), 3);
    // The third ACK and the two FINs' ACKs (Linux: tcp_ack's slow
    // path, the handshake's included)
    assert_eq!(m.net.fold(LINUX_MIB_TCPPUREACKS), 3);
}

/// A TIME_WAIT socket rejects an old-timestamp pure ACK as any PAWS
/// failure (Linux tcp_timewait_state_process: PAWSTimewait, an ACK
/// back), not as an established socket's silent old ACK
#[test]
fn mib_timewait_paws_rejects() {
    use crate::net::mib::*;
    let (mut p, m) = mib_pair();
    let (mut tw, _) = tw_close(&mut p);
    let last = p.log.iter().rev().find(|l| !l.1).unwrap().2.clone();
    let (tsv, tse) = last.ts.unwrap();
    let old = Seg {
        seq: (tw.rcv_nxt - 1).raw(),
        ack: last.ack,
        flags: flags::ACK,
        wnd: last.wnd,
        ts: Some((tsv.wrapping_sub(1000), tse)),
        ..Default::default()
    };
    p.now += 10;
    let st = tw.rcv(&seg_in(&old).hdr(), p.now, false, Some(&m));
    assert_eq!(m.net.fold(LINUX_MIB_PAWS_TW_REJECTED), 1);
    assert_eq!(m.net.fold(LINUX_MIB_PAWS_OLD_ACK), 0);
    assert_eq!(st, TwStatus::Ack);
    assert_eq!(tw.expires(), p.now + TIMEWAIT_LEN);
    // An in-window RST with an old timestamp is rejected until
    // TS.Recent is PAWS_MSL (60 s) old (Linux tcp_paws_reject)
    let rst = Seg {
        seq: tw.rcv_nxt.raw(),
        flags: flags::RST,
        ts: Some((tsv.wrapping_sub(1000), 0)),
        ..Default::default()
    };
    let rst = seg_in(&rst).hdr();
    assert_eq!(tw.rcv(&rst, p.now, false, Some(&m)), TwStatus::Success);
    assert_eq!(m.net.fold(LINUX_MIB_PAWS_TW_REJECTED), 2);
    let st = tw.rcv(&rst, p.now + 61_000, false, Some(&m));
    assert_eq!(st, TwStatus::Kill);
}

/// An abort resets both ends: EstabResets on each, one OutRst
#[test]
fn mib_reset() {
    use crate::net::mib::*;
    let (mut p, m) = mib_pair();
    let mut out = Out::default();
    p.a.close(true, p.now, &mut out);
    p.take(true, out);
    p.run();
    assert_eq!(p.b.state, TcpState::Closed);
    assert_eq!(m.tcp.fold(TCP_MIB_CURRESTAB), 0);
    assert_eq!(m.tcp.fold(TCP_MIB_ESTABRESETS), 2);
    assert_eq!(m.tcp.fold(TCP_MIB_OUTRSTS), 1);
    assert_eq!(m.net.fold(LINUX_MIB_TCPABORTONDATA), 1);
    assert_eq!(m.tcp.fold(TCP_MIB_ATTEMPTFAILS), 0);
}

/// A lost data segment: one timeout, one retransmission, which is not
/// in OutSegs
#[test]
fn mib_retransmit() {
    use crate::net::mib::*;
    let (mut p, m) = mib_pair();
    let segs = m.tcp.fold(TCP_MIB_OUTSEGS);
    p.filter = |_, to_b, s, _| {
        if to_b && !s.data.is_empty() {
            Fate::Drop
        } else {
            Fate::Pass
        }
    };
    p.send_a(b"lost");
    p.run();
    p.filter = pass;
    p.until(|p| p.b.rcvq_len() == 4, 10);
    // A tail loss probe repairs it before the RTO (Linux TLP)
    assert_eq!(m.net.fold(LINUX_MIB_TCPTIMEOUTS), 0);
    assert_eq!(m.net.fold(LINUX_MIB_TCPLOSSPROBES), 1);
    assert_eq!(m.tcp.fold(TCP_MIB_RETRANSSEGS), 1);
    // The data once, b's ACK of the retransmission
    assert_eq!(m.tcp.fold(TCP_MIB_OUTSEGS), segs + 2);
}

/// A refused connect is a failed attempt
#[test]
fn mib_refused() {
    use crate::net::mib::*;
    let m = crate::net::mib::NetMib::new().unwrap();
    let mut a = TcpCb::new(cfg(), Default::default(), Default::default());
    a.mib = Some(m.clone());
    let mut out = Out::default();
    a.connect(open(1000, 1460), 0, &mut out);
    let syn = wire(&out)[0].clone();
    let rst = SegIn {
        seq: 0,
        ack: syn.seq.wrapping_add(1),
        flags: flags::RST | flags::ACK,
        ..Default::default()
    };
    let mut out = Out::default();
    a.feed(&rst, 1, &mut out);
    assert_eq!(a.state, TcpState::Closed);
    assert_eq!(m.tcp.fold(TCP_MIB_ACTIVEOPENS), 1);
    assert_eq!(m.tcp.fold(TCP_MIB_ATTEMPTFAILS), 1);
    assert_eq!(m.tcp.fold(TCP_MIB_CURRESTAB), 0);
}

/// A retransmission is data sent too (Linux __tcp_transmit_skb ->
/// tcp_event_data_sent): lsndtime follows it
#[test]
fn retransmission_is_data_sent() {
    let mut p = Pair::new(1000);
    p.filter = drop_all;
    p.now = 100;
    p.send_a(&pattern(2000));
    assert_eq!(p.a.lsndtime, 100);
    assert!(p.tick());
    assert!(p.now > 100);
    assert!(p.a.stats.total_retrans > 0 || p.a.tlp_high_seq.is_some());
    assert_eq!(p.a.lsndtime, p.now);
}

/// The handshake delivers one packet each way (Linux: the SYN acked
/// in tcp_clean_rtx_queue, the SYN-ACK in tcp_rcv_state_process
/// SYN_RECV), then every data packet acked counts (tp->delivered, as
/// tcpi_delivered reports it)
#[test]
fn delivered_counts_packets() {
    let mut p = Pair::new(1000);
    assert_eq!((p.a.delivered, p.b.delivered), (1, 1));
    let mss = p.a.live.mss.get() as usize;
    let data = pattern(3 * mss);
    assert_eq!(transfer(&mut p, &data, 100), data);
    assert_eq!(p.a.delivered, 4);
}

/// A simultaneous open delivers two packets each way (Linux: our SYN,
/// still on the retransmit queue, acked in tcp_ack's
/// tcp_clean_rtx_queue, TCPDelivered; then tcp_rcv_state_process
/// SYN_RECV's SYN-ACK delivery, not in the MIB)
#[test]
fn simultaneous_open_delivered() {
    use crate::net::mib::*;
    let mut p = crossed_syns();
    let m = crate::net::mib::NetMib::new().unwrap();
    p.a.mib = Some(m.clone());
    p.run();
    assert_eq!(p.a.state, TcpState::Established);
    assert_eq!(p.b.state, TcpState::Established);
    assert_eq!((p.a.delivered, p.b.delivered), (2, 2));
    assert_eq!(m.net.fold(LINUX_MIB_TCPDELIVERED), 1);
}
