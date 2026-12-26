use super::*;

/// Linux tcp_ld_RTO_revert (RFC 6069): an unreachable quoting the head
/// takes one step of the backoff back, the timeout counted from the
/// head's last transmission; overdue, it is sent again now
#[test]
fn icmp_unreachable_reverts_backoff() {
    let mut p = Pair::new(1000);
    p.filter = drop_all;
    p.send_a(b"hello");
    let una = p.a.snd_una;
    // Not a retransmission yet: nothing to undo
    let t = p.a.next_timer();
    p.a.rto_revert(una, p.now, &mut Out::default());
    assert_eq!(p.a.next_timer(), t);
    p.until(|p| p.a.live.backoff.get() == 3, 100);
    let (sent, rto) = (p.now, p.a.live.rto.get());
    assert_eq!(p.a.next_timer(), Some(sent + 8 * rto));
    // Another segment than the head
    p.a.rto_revert(una + 1, sent + 1, &mut Out::default());
    assert_eq!(p.a.live.backoff.get(), 3);
    p.a.rto_revert(una, sent + 1, &mut Out::default());
    // The time passed is rounded up to a tick
    let t = p.a.next_timer().expect("armed");
    assert!((sent + 4 * rto - 1..=sent + 4 * rto).contains(&t));
    let mut out = Out::default();
    p.a.rto_revert(una, sent + 3 * rto, &mut out);
    let w = wire(&out);
    assert_eq!((w.len(), w[0].seq), (1, una.raw()));
    assert_eq!(p.a.live.backoff.get(), 2);
}

/// Linux tcp_v6_err: of the ICMPv6 errors only "no route to
/// destination" reverts the backoff
#[test]
fn icmp6_noroute_alone_reverts() {
    use crate::net::inet6::icmpv6::{Icmp6Err, code, err_convert, ty};
    use crate::net::inet6::ipv6::Ipv6Addr;
    let revert = |t: u8, c: u8| {
        let (err, fatal) = err_convert(t, c);
        crate::net::tcp::revert6(&Icmp6Err {
            ty: t,
            code: c,
            info: 0,
            ifindex: 1,
            offender: Ipv6Addr::LOOPBACK,
            to: Ipv6Addr::LOOPBACK,
            hop_limit: 64,
            tclass: 0,
            inner: &[],
            l4_off: 0,
            proto: crate::net::inet6::ipv6::NEXTHDR_TCP,
            inner_src: Ipv6Addr::LOOPBACK,
            inner_dst: Ipv6Addr::LOOPBACK,
            inner_sport: 1,
            inner_dport: 2,
            inner_seq: 0,
            err,
            fatal,
        })
    };
    assert!(revert(ty::DEST_UNREACH, code::NOROUTE));
    for c in [
        code::ADM_PROHIBITED,
        code::NOT_NEIGHBOUR,
        code::ADDR_UNREACH,
        code::PORT_UNREACH,
    ] {
        assert!(!revert(ty::DEST_UNREACH, c), "code {c}");
    }
    assert!(!revert(ty::TIME_EXCEED, code::NOROUTE));
    assert!(!revert(ty::PARAMPROB, code::NOROUTE));
}

#[test]
fn soft_error_reported_on_timeout() {
    let mut p = Pair::bare();
    p.filter = drop_all;
    let mut out = Out::default();
    p.a.connect(open(1, 1460), 0, &mut out);
    p.a.soft_err = Some(KernelError::HostUnreachable);
    p.take(true, out);
    p.until(|p| p.a.state == TcpState::Closed, 100);
    assert_eq!(p.a_out.err, Some(KernelError::HostUnreachable));
}

#[test]
fn rto_backoff_and_give_up() {
    let mut p = Pair::new(1460);
    p.filter = drop_all;
    p.log.clear();
    p.send_a(b"hello");
    let t0 = p.now;
    p.until(|p| p.a.state == TcpState::Closed, 100);
    let times: Vec<u64> = p.log.iter().filter(|l| l.1).map(|l| l.0 - t0).collect();
    // The simulated handshake's RTT is 1 us: srtt_us 8, rttvar_us
    // TCP_RTO_MIN, so RTO = 1 + 200000 us, 201 ms rounded up (Linux
    // __tcp_set_rto). First the tail loss probe after 2 RTT + RTO_MIN
    // (Linux tcp_schedule_loss_probe, a lone packet), the RTO
    // restarting from it, doubling up to 120 s; given up once
    // tcp_retries2's model time, (2^10 - 1) * 200 ms + 6 * 120 s,
    // passed since the first retransmission (Linux
    // retransmits_timed_out): 15 retransmissions
    assert_eq!((p.a.srtt_us, p.a.rttvar_us), (8, 200_000));
    assert_eq!(times.len(), 17);
    let gaps: Vec<u64> = times.windows(2).map(|w| w[1] - w[0]).collect();
    let model = 1023 * 200 + 6 * RTO_MAX;
    let last = times[times.len() - 1] - times[2];
    assert!(last < model && last + RTO_MAX >= model, "{last}");
    assert_eq!(&gaps[..7], &[201, 201, 402, 804, 1608, 3216, 6432]);
    assert!(gaps.iter().all(|&g| g <= RTO_MAX));
    assert_eq!(*gaps.last().unwrap(), RTO_MAX);
    assert_eq!(p.a_out.err, Some(KernelError::TimedOut));
}

#[test]
fn karn_and_rtt_estimate() {
    let mut p = Pair::new(1460);
    // A 100 ms round trip
    p.send_a(b"x");
    p.now += 100;
    p.run();
    let (srtt, var) = p.a.rtt();
    assert!(srtt > 0 && srtt <= 100_000, "srtt {}", srtt);
    assert!(var > 0);
    let rto = p.a.rto_cur();
    assert!((200..=1000).contains(&rto), "rto {}", rto);
}

/// A control block made over a socket's lockless fields (a reconnect)
/// starts with no timeouts counted (Linux tcp_disconnect clears
/// icsk_retransmits with icsk_backoff and icsk_probes_out)
#[test]
fn new_control_block_clears_timeout_counts() {
    let live: alloc::sync::Arc<crate::net::tcp::cb::Live> = Default::default();
    live.retransmits.set(7);
    live.backoff.set(7);
    live.probes.set(7);
    let cb = TcpCb::new(cfg(), live, Default::default());
    assert_eq!(cb.live.retransmits.get(), 0);
    assert_eq!(cb.live.backoff.get(), 0);
    assert_eq!(cb.live.probes.get(), 0);
}

#[test]
fn timestamps_echo_and_rtt() {
    let mut p = Pair::new(1460);
    // A 100 ms round trip measured from the TS echo
    p.send_a(b"ping");
    let seg = p.log.last().unwrap().2.clone();
    let (v, e) = seg.ts.unwrap();
    assert_eq!(e, p.a.ts_recent);
    p.now += 100;
    p.run();
    let ack = p.log.last().unwrap().2.clone();
    assert_eq!(ack.ts.unwrap().1, v, "ACK echoes the data's TSval");
    // SRTT about 0 from the handshake, then the data's 100 ms (its send
    // time, not the echo: Linux prefers seq_rtt_us): about 100 / 8
    assert!((12_500..=12_501).contains(&p.a.rtt().0), "{}", p.a.rtt().0);
    let s1 = p.a.srtt_us;
    // The minimum: the handshake's 1 us on the simulated wire
    assert_eq!(p.a.min_rtt(), 1);
    // A retransmission is timed too (Karn would skip it)
    p.filter = drop_all;
    p.send_a(b"lost");
    let t0 = p.now;
    p.tick();
    assert!(p.now > t0);
    p.filter = pass;
    p.now += 50;
    let rexmit = p.log.iter().rev().find(|l| l.1).unwrap().2.clone();
    p.wire.push_back((true, rexmit));
    p.run();
    // The retransmission's echo gives a sample of 50 ms (Karn: no send
    // time sample; Linux tcp_rtt_tsopt_us), by tcp_rtt_estimator
    let want = (s1 as i64 + (50_000 - i64::from(s1 >> 3))) as u32;
    assert_eq!(p.a.srtt_us, want);
}

#[test]
fn keepalive_dead_peer_times_out() {
    let mut p = Pair::new(1460);
    p.a.opts.keepidle = 10;
    p.a.opts.keepintvl = 2;
    p.a.opts.keepcnt = 3;
    p.a.set_keepalive(true, p.now);
    let t0 = p.now;
    // A live peer answers every probe: nothing happens
    p.until(|p| p.now >= t0 + 60_000, 50);
    assert_eq!(p.a.state, TcpState::Established);
    let probes = p
        .log
        .iter()
        .filter(|l| l.1 && l.2.seq == (p.a.snd_una - 1).raw())
        .count();
    assert!(probes >= 5);
    // The peer dies: 3 unanswered probes 2 s apart, then a reset
    p.filter = drop_all;
    p.log.clear();
    let t1 = p.now;
    p.until(|p| p.a.state == TcpState::Closed, 50);
    assert_eq!(p.a_out.err, Some(KernelError::TimedOut));
    let sent: Vec<u64> = p.log.iter().filter(|l| l.1).map(|l| l.0 - t1).collect();
    assert_eq!(sent.len(), 4, "3 probes and a RST: {:?}", sent);
    assert!(p.log.last().unwrap().2.has(flags::RST));
    assert!(p.now - t1 <= 10_000 + 3 * 2000);
}

#[test]
fn keepalive_waits_for_idle() {
    let mut p = Pair::new(1460);
    p.a.opts.keepidle = 10;
    p.a.set_keepalive(true, p.now);
    assert_eq!(p.a.next_timer(), Some(p.now + 10_000));
    // Traffic pushes the probe back
    p.now += 6000;
    p.send_a(b"x");
    p.run();
    p.log.clear();
    // At 10 s it finds 4 s idle and waits 6 s more
    p.tick();
    assert_eq!((p.now, p.a.live.keep_at.get()), (10_000, Some(16_000)));
    p.tick();
    assert_eq!(p.now, 16_000);
    let probes = p
        .log
        .iter()
        .filter(|l| l.1 && l.2.seq == (p.a.snd_una - 1).raw())
        .count();
    assert_eq!(probes, 1);
    // Off: no timer
    p.a.set_keepalive(false, p.now);
    assert!(p.a.live.keep_at.get().is_none());
}

#[test]
fn user_timeout_bounds_retransmission() {
    let mut p = Pair::new(1460);
    p.a.opts.user_timeout = 5000;
    p.filter = drop_all;
    let t0 = p.now;
    p.send_a(b"data");
    p.until(|p| p.a.state == TcpState::Closed, 100);
    assert_eq!(p.a_out.err, Some(KernelError::TimedOut));
    // Gave up 5 s after the first retransmission (the loss probe at
    // 201 ms, the RTO at 402 ms; Linux retransmits_timed_out from
    // retrans_stamp, the timer clamped to it), not after 15
    // retransmissions
    let dt = p.now - t0;
    assert_eq!(dt, 5402, "gave up after {} ms", dt);
}

/// A timeout marks the flight lost and slow-starts from one packet
/// (Linux tcp_enter_loss, CA_Loss, TCPSlowStartRetrans)
#[test]
fn rto_enters_loss_as_linux() {
    use crate::net::mib::*;
    use crate::net::tcp::recovery::CaState;
    let (mut p, m) = reno_pair(1000);
    p.filter = drop_all;
    p.send_a(&pattern(6 * 988));
    p.run();
    assert_eq!(p.a.packets_out, 6);
    p.filter = |_, to_b, _, _| if to_b { Fate::Drop } else { Fate::Pass };
    assert!(p.tick());
    assert_eq!(p.a.ca_state, CaState::Loss);
    assert_eq!((p.a.lost_out, p.a.retrans_out), (6, 1));
    assert_eq!(p.a.cong.snd_cwnd(), 1);
    p.wire.clear();
    p.filter = pass;
    assert!(p.until(|p| p.b.rcvq_len() == 6 * 988, 20));
    assert_eq!(m.net.fold(LINUX_MIB_TCPTIMEOUTS), 2);
    assert_eq!(m.net.fold(LINUX_MIB_TCPSLOWSTARTRETRANS), 5);
    assert_eq!(p.a.ca_state, CaState::Loss);
    p.send_a(&pattern(988));
    p.run();
    assert_eq!(p.a.ca_state, CaState::Open);
    assert_eq!((p.a.packets_out, p.a.lost_out, p.a.retrans_out), (0, 0, 0));
}

/// With timestamps the first ACK of the originals echoes a TSval from
/// before the resend (retrans_stamp): the timeout is undone at once
/// (Linux tcp_try_undo_loss via tcp_packet_delayed, RFC 3522)
#[test]
fn eifel_undoes_spurious_timeout() {
    use crate::net::mib::*;
    let (mut p, m) = frto_pair(1);
    let held = held_acks(&mut p);
    let mut out = Out::default();
    p.a.feed(&seg_in(&held[0]), p.now, &mut out);
    p.take(true, out);
    assert_eq!(m.net.fold(LINUX_MIB_TCPLOSSUNDO), 1);
    assert_eq!(m.net.fold(LINUX_MIB_TCPSPURIOUSRTOS), 0);
    assert!(p.a.cong.snd_cwnd() >= 10);
    assert_eq!(
        p.a.cong.snd_ssthresh(),
        crate::net::tcp::cong::INFINITE_SSTHRESH
    );
}

/// Linux tcp_model_timeout's values (ms)
#[test]
fn model_timeout_values() {
    use crate::net::tcp::timer::model_timeout;
    assert_eq!(model_timeout(2, 1000), 7 * 1000);
    assert_eq!(model_timeout(9, 200), 1023 * 200);
    assert_eq!(model_timeout(10, 200), 1023 * 200 + RTO_MAX);
    assert_eq!(model_timeout(15, 200), 1023 * 200 + 6 * RTO_MAX);
    // tcp_orphan_retries' 8
    assert_eq!(model_timeout(8, 200), 511 * 200);
}

/// F-RTO (RFC 5682): ACKs of never retransmitted data after a timeout
/// show it spurious: undone, TCPSpuriousRTOs (Linux tcp_process_loss
/// step 3.b, tcp_try_undo_loss)
#[test]
fn frto_undoes_spurious_timeout() {
    use crate::net::mib::*;
    let (mut p, m) = frto_pair(0);
    spurious_rto(&mut p);
    assert_eq!(m.net.fold(LINUX_MIB_TCPSPURIOUSRTOS), 1);
    assert_eq!(m.net.fold(LINUX_MIB_TCPLOSSUNDO), 1);
    assert_eq!(p.a.ca_state, crate::net::tcp::recovery::CaState::Open);
    assert!(p.a.cong.snd_cwnd() >= 10);
    assert_eq!(
        p.a.cong.snd_ssthresh(),
        crate::net::tcp::cong::INFINITE_SSTHRESH
    );
    p.run();
    assert_eq!(p.b.rcvq_len(), 20 * 988);
}

/// tcp_frto 0: the timeout stands
#[test]
fn frto_off_keeps_the_reduction() {
    use crate::net::mib::*;
    let (mut p, m) = frto_pair(0);
    p.a.cfg.frto = 0;
    spurious_rto(&mut p);
    assert_eq!(m.net.fold(LINUX_MIB_TCPSPURIOUSRTOS), 0);
    assert_eq!(m.net.fold(LINUX_MIB_TCPLOSSUNDO), 0);
    assert!(p.a.cong.snd_ssthresh() < crate::net::tcp::cong::INFINITE_SSTHRESH);
}

/// The minimum RTT is windowed (Linux tcp_update_rtt_min over
/// tcp_min_rtt_wlen with lib/win_minmax.c); a suspected delayed ACK's
/// longer RTT is skipped
#[test]
fn min_rtt_windowed() {
    use crate::net::tcp::recovery::flag;
    let mut a = TcpCb::new(
        Cfg {
            min_rtt_wlen: 1,
            ..cfg()
        },
        Default::default(),
        Default::default(),
    );
    assert_eq!(a.min_rtt(), u64::from(u32::MAX));
    a.tick(0);
    a.update_rtt_min(100_000, 0);
    a.tick(500);
    a.update_rtt_min(200_000, 0);
    assert_eq!(a.min_rtt(), 100_000);
    a.update_rtt_min(150_000, flag::ACK_MAYBE_DELAYED);
    a.tick(1500);
    a.update_rtt_min(300_000, 0);
    // The 1 s window passed: the second choice, from its second quarter
    assert_eq!(a.min_rtt(), 200_000);
    a.update_rtt_min(0, 0);
    assert_eq!(a.min_rtt(), 1000);
}

/// Linux tcp_rtt_estimator / tcp_set_rto, step by step (us)
#[test]
fn rtt_estimator_as_linux() {
    let mut a = TcpCb::new(cfg(), Default::default(), Default::default());
    a.snd_una = Seq::new(0);
    a.snd_nxt = Seq::new(1000);
    // First: srtt 8m, mdev 2m, rttvar max(mdev, TCP_RTO_MIN)
    a.rtt_estimator(100_000);
    a.set_rto();
    assert_eq!(
        (a.srtt_us, a.mdev_us, a.mdev_max_us, a.rttvar_us),
        (800_000, 200_000, 200_000, 200_000)
    );
    assert_eq!((a.rtt_seq, a.live.rto.get()), (Seq::new(1000), 300));
    // Falling: the error less mdev / 4 is 0, so mdev holds
    a.rtt_estimator(50_000);
    a.set_rto();
    assert_eq!(
        (a.srtt_us, a.mdev_us, a.rttvar_us),
        (750_000, 200_000, 200_000)
    );
    assert_eq!(a.live.rto.get(), 294);
    // Rising past the round's end: rttvar follows the new maximum, the
    // round restarts at TCP_RTO_MIN
    a.snd_una = Seq::new(1001);
    a.snd_nxt = Seq::new(2000);
    a.rtt_estimator(200_000);
    a.set_rto();
    assert_eq!(
        (a.srtt_us, a.mdev_us, a.rttvar_us),
        (856_250, 256_250, 256_250)
    );
    assert_eq!(
        (a.mdev_max_us, a.rtt_seq, a.live.rto.get()),
        (200_000, Seq::new(2000), 364)
    );
}

/// Linux tcp_orphan_retries with net.ipv4.tcp_orphan_retries
#[test]
fn orphan_retries_sysctl() {
    let mut a = TcpCb::new(cfg(), Default::default(), Default::default());
    // 0 (the default): 8 while the RTO is below its maximum, else none
    assert_eq!((a.orphan_retries(true), a.orphan_retries(false)), (8, 0));
    a.cfg.orphan_retries = 3;
    assert_eq!((a.orphan_retries(true), a.orphan_retries(false)), (3, 3));
    // An ICMP error and the RTO at its maximum: none
    a.soft_err = Some(KernelError::HostUnreachable);
    assert_eq!((a.orphan_retries(true), a.orphan_retries(false)), (3, 0));
}

/// What is left of the RTO becomes timer ms rounded up (Linux
/// tcp_rearm_rto / tcp_schedule_loss_probe: usecs_to_jiffies)
#[test]
fn rto_delta_rounds_up() {
    use crate::net::tcp::cb::Tmr;
    let (mut p, _) = sack_pair(1000);
    p.filter = drop_all;
    p.now = 100;
    p.send_a(&pattern(2000));
    let head =
        p.a.rtx
            .first()
            .map(crate::net::tcp::cb::skb_mstamp_us)
            .unwrap();
    let rto = p.a.rto_cur();
    // Half a ms after the head went out
    p.a.tcp_mstamp = head + 500;
    p.a.live.tmr.set(Some((Tmr::LossProbe, 0)));
    p.a.rearm_rto(100);
    assert_eq!(p.a.live.tmr.get(), Some((Tmr::Rtx, 100 + rto)));
    // A probe due after the RTO is pulled in to it
    p.a.srtt_us = 8 * 1_000_000;
    assert!(p.a.schedule_loss_probe(100, false));
    assert_eq!(p.a.live.tmr.get(), Some((Tmr::LossProbe, 100 + rto)));
}
