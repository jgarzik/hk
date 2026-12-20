//! Receive window, buffers and memory limits (Linux tcp_input.c's
//! buffer tuning, tcp_select_initial_window, tcp_try_rmem_schedule)

use super::*;
use crate::net::mib::*;

/// A connected pair counting into one MIB, b's buffer `rcvbuf` and
/// locks `locks`
fn mib_pair_buf(mss: u32, rcvbuf: u32, locks: u8) -> (Pair, alloc::sync::Arc<NetMib>) {
    let m = NetMib::new().unwrap();
    let mut p = Pair::bare();
    p.a.mib = Some(m.clone());
    let mut out = Out::default();
    p.a.connect(open(1000, mss), p.now, &mut out);
    p.take(true, out);
    let (_, syn) = p.wire.pop_front().unwrap();
    let mut out = Out::default();
    p.b.mib = Some(m.clone());
    p.b.rcvbuf = rcvbuf;
    p.b.userlocks = locks;
    p.b.passive_in(&seg_in(&syn), open(5000, mss), p.now, &mut out);
    p.take(false, out);
    p.run();
    assert_eq!(p.b.state, TcpState::Established);
    (p, m)
}

/// The SYN's and SYN-ACK's windows come from the buffer as Linux
/// tcp_select_initial_window makes them: tcp_rmem[1]'s 131072 bytes
/// hold 131072 * 65 / 256 (TCP_DEFAULT_SCALING_RATIO) = 33280, rounded
/// down to whole segments; the scale fits tcp_rmem[2]; once
/// established the clamp keeps a segment of the buffer back
/// (tcp_init_buffer_space) and rcv_ssthresh starts within it
#[test]
fn initial_window_from_buffer() {
    let mut a = TcpCb::new(cfg(), Default::default(), Default::default());
    a.rcvbuf = 131_072;
    let mut out = Out::default();
    a.connect(open(1, 65_483), 0, &mut out);
    let syn = wire(&out).remove(0);
    assert_eq!((syn.wnd, syn.ws), (33_280, Some(7)));
    let mut a = TcpCb::new(cfg(), Default::default(), Default::default());
    a.rcvbuf = 131_072;
    let mut out = Out::default();
    a.connect(open(1, 1460), 0, &mut out);
    let syn = wire(&out).remove(0);
    // 22 segments of 1460
    assert_eq!(syn.wnd, 32_120);
    // The SYN-ACK: segments less the timestamp option
    let mut b = TcpCb::new(cfg(), Default::default(), Default::default());
    b.rcvbuf = 131_072;
    let mut o2 = Out::default();
    b.passive_in(&seg_in(&syn), open(2, 1460), 0, &mut o2);
    let synack = wire(&o2).remove(0);
    assert_eq!(synack.wnd, 22 * 1448);
    let mut o3 = Out::default();
    a.feed(&seg_in(&synack), 1, &mut o3);
    assert_eq!(a.state, TcpState::Established);
    assert_eq!(a.window_clamp(), 33_280 - 1460);
    assert_eq!(a.rcv_ssthresh(), 33_280 - 1460);
    // A fixed SO_RCVBUF bounds the clamp, and so the scale
    let mut c = TcpCb::new(cfg(), Default::default(), Default::default());
    c.rcvbuf = 4096;
    c.userlocks = crate::net::tcp::buf::RCVBUF_LOCK;
    let mut out = Out::default();
    c.connect(open(1, 1460), 0, &mut out);
    let syn = wire(&out).remove(0);
    assert_eq!((syn.wnd, syn.ws), (1040, Some(0)));
}

/// TCP_WINDOW_CLAMP (Linux tcp_set_window_clamp): at least
/// SOCK_MIN_RCVBUF / 2, 0 only while closed; a smaller clamp lowers
/// rcv_ssthresh and the window offered
#[test]
fn window_clamp_option() {
    let mut c = TcpCb::new(cfg(), Default::default(), Default::default());
    assert_eq!(c.window_clamp(), 0);
    c.set_window_clamp(100).unwrap();
    assert_eq!(c.window_clamp(), 1152);
    c.set_window_clamp(0).unwrap();
    assert_eq!(c.window_clamp(), 0);
    c.set_window_clamp(20_000).unwrap();
    // The next connection starts from it
    let mut out = Out::default();
    c.connect(open(1, 1460), 0, &mut out);
    assert_eq!(c.window_clamp(), 20_000);
    let mut p = Pair::with_cap(1460, 1 << 20);
    assert_eq!(p.b.set_window_clamp(0), Err(KernelError::InvalidArgument));
    p.b.set_window_clamp(5000).unwrap();
    assert_eq!(p.b.rcv_ssthresh(), 5000);
    assert!(p.b.window_now() <= 5000_u32.next_multiple_of(1 << p.b.rcv_wscale));
    // Raised again: rcv_ssthresh follows to the window offered
    let offered = p.b.rcv_wnd_adv();
    p.b.set_window_clamp(1 << 20).unwrap();
    assert_eq!(p.b.rcv_ssthresh(), offered.max(5000));
}

/// rcv_ssthresh grows as segments with little overhead arrive (Linux
/// tcp_grow_window), up to the clamp, and TCP_INFO reports it
#[test]
fn rcv_ssthresh_grows() {
    let mut p = Pair::with_cap(1460, 1 << 20);
    let start = p.b.rcv_ssthresh();
    assert_eq!(start, 65_535);
    let data = pattern(400_000);
    assert_eq!(transfer(&mut p, &data, 10_000), data);
    let ssth = p.b.rcv_ssthresh();
    assert!(ssth > start && ssth <= p.b.window_clamp(), "{ssth}");
    let info = super::super::info::tcp_info(&p.b, p.now);
    let at = |o: usize| u32::from_ne_bytes(info[o..o + 4].try_into().unwrap());
    assert_eq!(at(64), ssth);
}

/// Past a fixed receive buffer (Linux tcp_try_rmem_schedule's
/// sk_rmem_alloc > sk_rcvbuf): tcp_prune_queue cuts rcv_ssthresh
/// (tcp_clamp_window), prunes the out-of-order queue from the top down
/// to the incoming skb (OfoPruned) and, still over, drops it
/// (RcvPruned, TCPOFODrop); an in-order skb prunes what lies above
/// it; in-order one-byte skbs filling the buffer collapse into a
/// compact one (tcp_collapse, TCPRcvCollapsed), and the next byte fits
#[test]
fn rcvbuf_limit_prunes() {
    let (mut p, m) = mib_pair_buf(1460, 4000, crate::net::tcp::buf::RCVBUF_LOCK);
    let base = p.b.rcv_nxt;
    let ack = p.b.snd_una;
    let one = |p: &mut Pair, off: u32| {
        let d = [7u8];
        let s = SegIn {
            seq: base.wrapping_add(off),
            ack,
            flags: flags::ACK,
            wnd: 8000,
            data: &d,
            ..Default::default()
        };
        let mut out = Out::default();
        p.b.feed(&s, p.now, &mut out);
        wire(&out)
    };
    // One-byte skbs beyond a hole, each a whole skb of truesize
    let mut off = 2;
    while p.b.rmem_alloc() <= p.b.rcvbuf as usize {
        one(&mut p, off);
        off += 2;
    }
    assert_eq!(m.net.fold(LINUX_MIB_RCVPRUNED), 0);
    // Landing last, nothing to prune below it: dropped
    let held = p.b.ooo.pieces();
    one(&mut p, off);
    assert_eq!(p.b.ooo.pieces(), held);
    assert_eq!(m.net.fold(LINUX_MIB_PRUNECALLED), 1);
    assert_eq!(m.net.fold(LINUX_MIB_RCVPRUNED), 1);
    assert_eq!(m.net.fold(LINUX_MIB_TCPOFODROP), 1);
    assert_eq!(m.net.fold(LINUX_MIB_OFOPRUNED), 0);
    assert_eq!(p.b.rcv_ssthresh(), p.b.window_clamp().min(2 * 1460));
    // In order: the out-of-order skbs above it go
    one(&mut p, 0);
    assert_eq!(m.net.fold(LINUX_MIB_OFOPRUNED), 1);
    assert!(p.b.ooo.pieces() < held);
    assert_eq!(p.b.rcvq_len(), 1);
    // Fill the buffer in order (nothing out of order is left to prune):
    // the bloated one-byte skbs collapse into a compact one (Linux
    // tcp_prune_queue's tcp_collapse), so the next byte still fits
    p.b.ooo = super::super::cb::Ooo::default();
    let mut n = 1;
    while p.b.rmem_alloc() <= p.b.rcvbuf as usize {
        one(&mut p, n);
        n += 1;
    }
    one(&mut p, n);
    assert!(m.net.fold(LINUX_MIB_TCPRCVCOLLAPSED) > 0);
    assert_eq!(m.net.fold(LINUX_MIB_TCPRCVQDROP), 0);
    assert_eq!(p.b.rcvq_len(), n as usize + 1);
    assert!(p.b.rmem_alloc() <= p.b.rcvbuf as usize);
}

/// Push `data` from a to b, b reading what arrived every `step` ms of
/// the virtual clock (a receive RTT for tcp_rcv_space_adjust)
fn paced(p: &mut Pair, data: &[u8], step: u64) -> usize {
    let (mut sent, mut got) = (0, 0);
    for _ in 0..100_000 {
        if sent < data.len() {
            sent += p.send_a(&data[sent..]);
        }
        p.run();
        got += p.read_b(1 << 20).len();
        p.run();
        if got >= data.len() {
            break;
        }
        p.now += step;
        if p.wire.is_empty() {
            p.tick();
        }
    }
    got
}

/// Dynamic right-sizing (Linux tcp_rcv_space_adjust): a reader taking
/// more each receive RTT gets a buffer for it, up to tcp_rmem[2], and
/// the window clamp follows; TCP_INFO reports the receive RTT and the
/// space. A fixed SO_RCVBUF or tcp_moderate_rcvbuf 0 leaves the buffer
#[test]
fn rcvbuf_autotuning() {
    let data = pattern(3 << 20);
    let mut p = Pair::with_cap(1460, 131_072);
    let clamp = p.b.window_clamp();
    assert_eq!(paced(&mut p, &data, 1), data.len());
    assert!(p.b.rcvbuf > 131_072, "{}", p.b.rcvbuf);
    assert!(p.b.rcvbuf <= p.b.cfg.rmem_max);
    assert!(p.b.window_clamp() > clamp);
    assert_eq!(
        p.b.window_clamp(),
        p.b.win_from_space(i64::from(p.b.rcvbuf)) as u32
    );
    let info = super::super::info::tcp_info(&p.b, p.now);
    let at = |o: usize| u32::from_ne_bytes(info[o..o + 4].try_into().unwrap());
    assert!(at(92) > 0, "rcv_rtt");
    assert_eq!(at(96), p.b.rcvq_space.space);
    assert!(at(96) > 0);
    // SO_RCVBUF set
    let mut p = Pair::with_cap(1460, 131_072);
    p.b.userlocks = crate::net::tcp::buf::RCVBUF_LOCK;
    assert_eq!(paced(&mut p, &data, 1), data.len());
    assert_eq!(p.b.rcvbuf, 131_072);
    // tcp_moderate_rcvbuf 0
    let mut c = cfg();
    c.moderate_rcvbuf = false;
    let mut p = Pair::with_cfgs(1460, 131_072, cfg(), c);
    assert_eq!(paced(&mut p, &data, 1), data.len());
    assert_eq!(p.b.rcvbuf, 131_072);
}

/// SO_RCVLOWAT on TCP (Linux tcp_set_rcvlowat): at most half of
/// tcp_rmem[2] (of a fixed buffer), and an unfixed buffer grows to
/// offer it as window, the clamp with it
#[test]
fn rcvlowat_grows_buffer() {
    let mut c = TcpCb::new(cfg(), Default::default(), Default::default());
    c.rcvbuf = 131_072;
    assert_eq!(c.set_rcvlowat(i32::MAX), (6 * 1024 * 1024) / 2);
    let mut c = TcpCb::new(cfg(), Default::default(), Default::default());
    c.rcvbuf = 131_072;
    assert_eq!(c.set_rcvlowat(100_000), 100_000);
    assert_eq!(c.rcvbuf, c.space_from_win(100_000) as u32);
    assert_eq!(c.window_clamp(), 100_000);
    c.userlocks = crate::net::tcp::buf::RCVBUF_LOCK;
    assert_eq!(c.set_rcvlowat(i32::MAX), c.rcvbuf as i32 / 2);
}

/// A pair whose a starts from tcp_wmem[1]'s 16 KiB send buffer, with
/// `locks`
fn snd_pair(locks: u8) -> Pair {
    let mut p = Pair::bare();
    p.a.sndbuf = 16_384;
    p.a.userlocks = locks;
    let mut out = Out::default();
    p.a.connect(open(1000, 1460), p.now, &mut out);
    p.take(true, out);
    let (_, syn) = p.wire.pop_front().unwrap();
    let mut out = Out::default();
    p.b.rcvbuf = 1 << 22;
    p.b.passive_in(&seg_in(&syn), open(5000, 1460), p.now, &mut out);
    p.take(false, out);
    p.run();
    assert_eq!(p.a.state, TcpState::Established);
    p
}

/// Linux tcp_sndbuf_expand when established (tcp_init_buffer_space):
/// twice the initial window of worst-case skbs, each
/// roundup_pow_of_two(MSS + MAX_TCP_HEADER + shinfo) + sk_buff; as the
/// window grows, an ACK freeing space for a sender that found the
/// buffer full expands it again (tcp_new_space); never a set SO_SNDBUF
#[test]
fn sndbuf_expand() {
    use core::sync::atomic::Ordering;
    let mut p = snd_pair(0);
    assert_eq!(p.a.sndbuf, 2 * 10 * (4096 + 256));
    let data = pattern(2 << 20);
    let (mut sent, mut got) = (0, 0);
    for _ in 0..10_000 {
        if sent < data.len() {
            let n = p.send_a(&data[sent..]);
            sent += n;
            if sent < data.len() {
                // The sender found the buffer full (sk_stream_wait_memory)
                p.a.live.nospace.store(true, Ordering::Release);
            }
        }
        p.run();
        got += p.read_b(1 << 22).len();
        if got == data.len() {
            break;
        }
        if p.wire.is_empty() {
            p.tick();
        }
    }
    assert_eq!(got, data.len());
    // Expanded for a window of more than ten segments, a whole number
    // of worst-case skbs
    assert!(p.a.sndbuf > 2 * 10 * (4096 + 256), "{}", p.a.sndbuf);
    assert_eq!(p.a.sndbuf % (2 * (4096 + 256)), 0);
    let p = snd_pair(crate::net::tcp::buf::SNDBUF_LOCK);
    assert_eq!(p.a.sndbuf, 16_384);
}

/// Linux sk_stream_moderate_sndbuf: half of what is queued
/// (sk_wmem_queued), at least SOCK_MIN_SNDBUF; a set SO_SNDBUF stays
#[test]
fn sndbuf_moderate() {
    let mut p = snd_pair(0);
    p.filter = drop_all;
    let sent = p.send_a(&pattern(30_000));
    assert_eq!(sent, 30_000);
    let q = p.a.wmem_queued;
    p.a.moderate_sndbuf();
    assert_eq!(p.a.sndbuf as usize, q / 2);
    let mut p = snd_pair(0);
    p.a.moderate_sndbuf();
    assert_eq!(p.a.sndbuf, crate::net::sock::MIN_SNDBUF);
    let mut p = snd_pair(crate::net::tcp::buf::SNDBUF_LOCK);
    p.a.moderate_sndbuf();
    assert_eq!(p.a.sndbuf, 16_384);
}

/// Remote-sized values wrap where Linux's unsigned C arithmetic
/// wraps, never panicking: tcp_rcv_space_adjust's u64 growth for a
/// huge copy, tcp_init_buffer_space's u32 sum with a huge clamp
#[test]
fn buffer_arithmetic_wraps() {
    let mut c = TcpCb::new(cfg(), Default::default(), Default::default());
    c.adv_mss = 1460;
    c.rcvq_space.space = 1;
    c.rcvbuf_grow(u32::MAX);
    assert!(c.rcvbuf <= c.cfg.rmem_max);
    let mut c = TcpCb::new(cfg(), Default::default(), Default::default());
    c.adv_mss = 1460;
    c.rcvbuf = 1 << 20;
    c.window_clamp = u32::MAX - 100;
    c.init_buffer_space();
    assert_eq!(c.window_clamp(), c.full_space() - 1460);
    c.set_window_clamp(-1).unwrap();
    c.init_buffer_space();
}

/// Challenge ACKs of connections sharing `net` at `now`, one in-window
/// SYN each (RFC 5961 4.2): how many went out
fn challenges(net: &alloc::sync::Arc<crate::net::tcp::netns::TcpNet>, n: usize, now: u64) -> usize {
    let mut sent = 0;
    for _ in 0..n {
        let mut p = Pair::new(1460);
        p.b.net = net.clone();
        let syn = SegIn {
            seq: p.b.rcv_nxt,
            flags: flags::SYN,
            ..Default::default()
        };
        let mut out = Out::default();
        p.b.feed(&syn, now, &mut out);
        sent += wire(&out).len();
    }
    sent
}

/// The namespace's challenge-ACK budget (Linux tcp_send_challenge_ack,
/// tcp_challenge_ack_limit): by default (INT_MAX) none; with a limit,
/// each second draws a budget from [limit/2, limit*3/2) shared by every
/// connection
#[test]
fn challenge_ack_budget() {
    let net = alloc::sync::Arc::new(crate::net::tcp::netns::TcpNet::default());
    assert_eq!(net.challenge_limit(), i32::MAX);
    assert_eq!(challenges(&net, 8, 5000), 8);
    net.set_challenge_limit(2).unwrap();
    // A budget of 1 or 2 for second 6
    let n = challenges(&net, 8, 6000);
    assert!((1..=2).contains(&n), "{n}");
    assert_eq!(challenges(&net, 8, 6500), 0);
    // A new second, a new budget
    assert!(challenges(&net, 8, 7000) >= 1);
}

/// Linux inet_twsk_alloc's tcp_max_tw_buckets: refused once as many
/// entries are scheduled; a negative limit compares as a huge one
#[test]
fn tw_buckets_limit() {
    let net = crate::net::tcp::netns::TcpNet::default();
    net.set_max_tw_buckets(2).unwrap();
    assert!(!net.tw_full());
    net.tw_add();
    net.tw_add();
    assert!(net.tw_full());
    net.tw_sub();
    assert!(!net.tw_full());
    net.set_max_tw_buckets(0).unwrap();
    assert!(net.tw_full());
    net.set_max_tw_buckets(-1).unwrap();
    assert!(!net.tw_full());
}

/// A timewait entry in the FIN_WAIT2 substate (Linux
/// tcp_timewait_state_process): a duplicate ACK does nothing, new data
/// or a SYN resets, an in-window RST ends it, an out-of-window segment
/// is ACKed, and the peer's FIN makes it a true TIME_WAIT for 2MSL
#[test]
fn fin_wait2_timewait_entry() {
    let mut p = Pair::new(1460);
    let mut out = Out::default();
    p.a.close(false, p.now, &mut out);
    p.take(true, out);
    p.run_acks();
    assert!(p.a_out.timewait);
    let tw0 = TwCb::from_cb(&p.a);
    assert_eq!(tw0.substate(), TcpState::FinWait2);
    let (nxt, una) = (tw0.rcv_nxt, p.a.snd_max);
    let seg = |seq: u32, fl: u8, data: &[u8]| {
        let mut h = SegIn {
            seq,
            ack: una,
            flags: fl,
            ..Default::default()
        }
        .hdr();
        h.set_len(data.len() as u32);
        h
    };
    let now = p.now + 10;
    let mut tw = tw0.clone();
    assert_eq!(
        tw.rcv(&seg(nxt, flags::ACK, &[]), now, false, None),
        TwStatus::Success
    );
    assert_eq!(
        tw.rcv(&seg(nxt, flags::ACK, &[1, 2]), now, false, None),
        TwStatus::Rst
    );
    assert_eq!(
        tw.rcv(&seg(nxt, flags::SYN, &[]), now, false, None),
        TwStatus::Rst
    );
    assert_eq!(
        tw.rcv(&seg(nxt, flags::RST, &[]), now, false, None),
        TwStatus::Kill
    );
    let far = nxt.wrapping_add(1 << 30);
    assert_eq!(
        tw.rcv(&seg(far, flags::ACK, &[]), now, false, None),
        TwStatus::Ack
    );
    let fin = seg(nxt, flags::ACK | flags::FIN, &[]);
    assert_eq!(tw.rcv(&fin, now, false, None), TwStatus::Ack);
    assert_eq!(tw.substate(), TcpState::TimeWait);
    assert_eq!(tw.rcv_nxt, nxt.wrapping_add(1));
    assert_eq!(tw.expires(), now + TIMEWAIT_LEN);
    assert_eq!(tw.ack(now).ack, nxt.wrapping_add(1));
}

/// Linux tcp_space subtracts the socket's backlog (sk_backlog.len): the
/// window offered shrinks while segments wait for the owner
#[test]
fn backlog_counts_in_space() {
    use core::sync::atomic::Ordering;
    let mut p = Pair::with_cap(1460, 1 << 16);
    let free = p.b.space();
    p.b.live.backlog_len.store(1 << 15, Ordering::Relaxed);
    assert_eq!(p.b.space(), free - p.b.win_from_space(1 << 15));
    p.b.live.backlog_len.store(1 << 16, Ordering::Relaxed);
    assert_eq!(p.b.window_now(), 0);
}

/// Without window scaling, free space at least half the buffer's but
/// below the MSS estimate keeps the window offered: Linux v6.8
/// __tcp_select_window's `window` is an int, so `window <= free_space -
/// mss` compares signed and a negative difference never rounds the
/// window down to 0
#[test]
fn small_buffer_keeps_window() {
    use core::sync::atomic::Ordering;
    let mut p = Pair::new(1460);
    p.b.rcv_wscale = 0;
    p.b.dack.rcv_mss = 1460;
    // A buffer holding a window of 2000 bytes
    p.b.rcvbuf = (2000 << 8) / u32::from(p.b.scaling_ratio);
    let full = i64::from(p.b.full_space());
    assert!(full > 1460 && full < 2 * 1460);
    // Free space in [full / 2, mss)
    let back = p.b.space_from_win(700) as usize;
    p.b.live.backlog_len.store(back, Ordering::Relaxed);
    let free = p.b.space();
    assert!(free >= full / 2 && free < 1460);
    p.b.rcv_wup = p.b.rcv_nxt;
    p.b.rcv_adv = p.b.rcv_nxt.wrapping_add(500);
    assert_eq!(p.b.window_now(), 500);
}

/// Send memory is skb truesize against all of SO_SNDBUF (Linux
/// sk_wmem_queued, sk_stream_memory_free): charged as skbs are queued
/// or split, released as they are acknowledged or merged, through
/// losses, SACK and retransmission; the buffer takes payload up to it
#[test]
fn send_memory_is_truesize() {
    let mut p = Pair::with_cap(1000, 1 << 20);
    p.a.sndbuf = 64 * 1024;
    p.filter = drop_all;
    let n = p.send_a(&pattern(200_000));
    assert_eq!(p.a.wmem_queued, queued_truesize(&p.a));
    // Up to one skb past the buffer, payload short of it
    let skb = p.a.wq.iter().next().map(|s| s.truesize()).unwrap();
    assert!(p.a.wmem_queued >= 64 * 1024 && p.a.wmem_queued < 64 * 1024 + skb);
    assert!(n < 64 * 1024 && n > 32 * 1024, "{n}");
    assert!(!p.a.memory_free());
    assert!(!p.a.writable());
    let mut p = Pair::with_cap(1000, 1 << 20);
    p.filter = lossy;
    let data = pattern(300_000);
    let mut sent = 0;
    for _ in 0..20_000 {
        if sent < data.len() {
            sent += p.send_a(&data[sent..]);
        }
        p.run();
        assert_eq!(p.a.wmem_queued, queued_truesize(&p.a));
        p.read_b(1 << 20);
        if sent == data.len() && p.a.snd_una == p.a.snd_max {
            break;
        }
        if p.wire.is_empty() {
            p.tick();
        }
    }
    assert_eq!(p.a.snd_una, p.a.snd_max);
    assert_eq!(p.a.wmem_queued, 0);
}

/// 1 KiB writes into `p.a` with SO_SNDBUF 4096 (8192) until one is
/// short: the bytes taken
fn fill_sndbuf(p: &mut Pair) -> usize {
    p.a.sndbuf = 8192;
    let mut n = 0;
    while n < 1 << 16 {
        let k = p.send_a(&[0x5a; 1024]);
        n += k;
        if k < 1024 {
            break;
        }
    }
    assert_eq!(p.a.wmem_queued, queued_truesize(&p.a));
    assert!(!p.a.memory_free());
    n
}

/// Send memory grows with the payload copied in (Linux
/// tcp_stream_alloc_skb charges an skb its header room, each copy adds
/// its bytes: skb_copy_to_page_nocache): on a 64 KiB-MSS path
/// (loopback) with nothing acknowledged, 1 KiB writes each go out in
/// an skb of their own and the buffer takes them until heads and
/// payload reach it, not one write per MSS. Against a zero window the
/// skbs fill to the MSS, about 7 KiB in all.
#[test]
fn send_memory_grows_with_payload() {
    let mut p = Pair::with_cap(65_483, 1 << 20);
    p.a.opts.nodelay = true;
    p.filter = drop_all;
    let n = fill_sndbuf(&mut p);
    let skb = HEAD_TRUESIZE + 1024;
    assert_eq!(n, 8192_usize.div_ceil(skb) * 1024);
    assert_eq!(p.a.wmem_queued, 8192_usize.div_ceil(skb) * skb);
    let mut p = Pair::with_cap(1460, 1 << 20);
    p.a.snd_wnd = 0;
    let n = fill_sndbuf(&mut p);
    let mss = p.a.live.mss.get() as usize;
    let k = 8192_usize.div_ceil(HEAD_TRUESIZE + mss);
    assert_eq!((n, p.a.wq.len()), (k * mss, k));
    assert!(n > 6 * 1024 && n < 8 * 1024, "{n}");
}

/// Linux tcp_bound_to_half_wnd: half the largest window seen (all of
/// it up to TCP_MSS_DEFAULT), at least 68 bytes of packet
fn half_wnd(c: &TcpCb, mss: u32) -> u32 {
    let w = c.max_wnd;
    let cut = if w > 536 { w >> 1 } else { w };
    if cut != 0 && mss > cut {
        cut.max(68 - (20 + c.opt_len()))
    } else {
        mss
    }
}

/// The send MSS is bounded by half the peer's largest window (Linux
/// tcp_sync_mss -> tcp_bound_to_half_wnd): on loopback against a small
/// receive buffer the active side's comes from the SYN-ACK's window,
/// the passive side's from the handshake's last ACK; it grows with
/// the window (tcp_ack_update_window: a larger max_window resyncs it).
/// A zero window then takes about Linux's 7 KiB of SO_SNDBUF 4096.
#[test]
fn mss_bound_to_half_wnd() {
    let (mut p, _) = mib_pair_buf(65_483, 8192, crate::net::tcp::buf::RCVBUF_LOCK);
    let full = 65_483 - p.a.opt_len();
    assert!(p.a.max_wnd < full);
    assert_eq!(p.a.live.mss.get(), half_wnd(&p.a, full));
    assert!(p.a.live.mss.get() < full / 4, "{}", p.a.live.mss.get());
    assert_eq!(p.b.live.mss.get(), half_wnd(&p.b, full));
    assert!(p.b.live.mss.get() < full);
    // A default buffer: the window grows as b reads, the MSS follows
    let mut p = Pair::with_cap(65_483, 1 << 22);
    let before = p.a.live.mss.get();
    assert_eq!(before, half_wnd(&p.a, full));
    assert!(before < full, "{before}");
    let data = pattern(200_000);
    let mut sent = 0;
    for _ in 0..2000 {
        sent += p.send_a(&data[sent..]);
        p.run();
        p.read_b(1 << 20);
        if sent == data.len() {
            break;
        }
    }
    assert!(p.a.live.mss.get() > before);
    assert_eq!(p.a.live.mss.get(), half_wnd(&p.a, full));
    // Against a zero window from the start
    let (mut p, _) = mib_pair_buf(65_483, 8192, crate::net::tcp::buf::RCVBUF_LOCK);
    p.a.snd_wnd = 0;
    let n = fill_sndbuf(&mut p);
    let mss = p.a.live.mss.get() as usize;
    let k = 8192_usize.div_ceil(HEAD_TRUESIZE + mss);
    assert_eq!(n, k * mss);
    assert!(n < 12 * 1024, "{n}");
}

/// Send skbs hold about what they are charged (Linux fills page frags
/// as data are copied): tiny TCP_NODELAY writes on a 64 KiB-MSS path
/// each pin a buffer of a page at most, not an MSS, through splits,
/// partial ACKs, SACK merges and retransmit collapsing
#[test]
fn send_memory_held_as_charged() {
    let mut p = Pair::with_cap(65_483, 1 << 20);
    p.a.opts.nodelay = true;
    p.filter = drop_all;
    for _ in 0..200 {
        assert_eq!(p.send_a(&[1; 3]), 3);
    }
    assert!(p.a.rtx.len() >= 10);
    tight(&p.a);
    assert_eq!(p.a.wmem_queued, queued_truesize(&p.a));
    // Nagle coalescing into one skb grows it by pages
    let mut p = Pair::with_cap(65_483, 1 << 20);
    p.filter = drop_all;
    for _ in 0..100 {
        p.send_a(&[1; 700]);
        tight(&p.a);
    }
    // A large skb cut by a small window, then partly acknowledged: the
    // part left behind gives back the buffer it no longer uses
    let mut p = Pair::with_cap(65_483, 1 << 20);
    p.filter = |_, to_b, s, _| {
        if to_b && !s.data.is_empty() {
            Fate::Drop
        } else {
            Fate::Pass
        }
    };
    let (una, wnd) = (p.a.snd_una, p.a.snd_wnd);
    p.a.snd_wnd = 0;
    let mss = p.a.live.mss.get() as usize;
    assert!(mss > 3 * 4096, "{mss}");
    assert_eq!(p.send_a(&pattern(mss)), mss);
    p.a.snd_wnd = 3000;
    // Only the probe timer cuts to the window (tcp_write_wakeup)
    p.now = p.a.next_timer().expect("probe timer");
    let mut out = Out::default();
    p.a.on_timer(p.now, &mut out);
    assert_eq!(p.a.rtx.len(), 1);
    assert_eq!(p.a.wmem_queued, queued_truesize(&p.a));
    p.a.snd_wnd = wnd;
    p.a.opts.nodelay = true;
    p.send_a(&[]);
    assert!(p.a.rtx.len() > 1);
    let ack = SegIn {
        seq: p.a.rcv_nxt,
        ack: una.wrapping_add(3000 + mss as u32 / 2),
        flags: flags::ACK,
        wnd: u16::MAX,
        ..Default::default()
    };
    let mut out = Out::default();
    let now = p.now;
    p.a.feed(&ack, now, &mut out);
    assert_eq!(p.a.wmem_queued, queued_truesize(&p.a));
    // Its retransmission sends what is unacknowledged (tcp_trim_head)
    for _ in 0..2 {
        let t = p.a.next_timer().expect("armed");
        p.now = t;
        p.a.on_timer(t, &mut Out::default());
        assert_eq!(p.a.wmem_queued, queued_truesize(&p.a));
    }
    // A lossy transfer of small writes into a small window
    let mut p = Pair::with_cap(1000, 6000);
    p.a.opts.nodelay = true;
    p.filter = lossy;
    let data = pattern(100_000);
    let mut sent = 0;
    for i in 0..20_000 {
        if sent < data.len() {
            let n = (i % 7) * 300 + 1;
            sent += p.send_a(&data[sent..(sent + n).min(data.len())]);
        }
        p.run();
        tight(&p.a);
        assert_eq!(p.a.wmem_queued, queued_truesize(&p.a));
        p.read_b(1 << 20);
        if sent == data.len() && p.a.snd_una == p.a.snd_max {
            break;
        }
        if p.wire.is_empty() {
            p.tick();
        }
    }
    assert_eq!(p.a.snd_una, p.a.snd_max);
}

/// TCP_LINGER2 (Linux tp->linger2, tcp_fin_time): a positive value is
/// the orphan's FIN_WAIT_2 lifetime (at least 3.5 RTO); negative, an
/// orphan reaching FIN_WAIT_2 is done with a reset (TCPAbortOnData),
/// and one closed in FIN_WAIT_2 is reset (TCPAbortOnLinger)
#[test]
fn linger2() {
    let (mut p, _) = mib_pair_buf(1460, 1 << 20, 0);
    p.a.opts.linger2 = 5000;
    let mut out = Out::default();
    p.a.close(false, p.now, &mut out);
    p.take(true, out);
    p.run_acks();
    assert!(p.a_out.timewait);
    assert_eq!(TwCb::from_cb(&p.a).expires() - p.a.clock, 5000);
    // Negative: the ACK of our FIN ends it
    let (mut p, m) = mib_pair_buf(1460, 1 << 20, 0);
    p.a.opts.linger2 = -1;
    let mut out = Out::default();
    p.a.close(false, p.now, &mut out);
    p.take(true, out);
    p.run_acks();
    assert_eq!(p.a.state, TcpState::Closed);
    assert!(!p.a_out.timewait);
    assert_eq!(m.net.fold(LINUX_MIB_TCPABORTONDATA), 1);
    assert!(p.log.iter().any(|l| l.1 && l.2.has(flags::RST)));
    // Negative, closed in FIN_WAIT_2
    let (mut p, m) = mib_pair_buf(1460, 1 << 20, 0);
    p.a.opts.linger2 = -1;
    let mut out = Out::default();
    p.a.shutdown_wr(p.now, &mut out);
    p.take(true, out);
    p.run_acks();
    assert_eq!(p.a.state, TcpState::FinWait2);
    let mut out = Out::default();
    p.a.close(false, p.now, &mut out);
    assert!(wire(&out).iter().any(|s| s.has(flags::RST)));
    assert_eq!(p.a.state, TcpState::Closed);
    assert_eq!(m.net.fold(LINUX_MIB_TCPABORTONLINGER), 1);
}

/// An orphan whose FIN is acknowledged by a segment bringing data or a
/// FIN beyond RCV.NXT is done at once (Linux tcp_rcv_state_process
/// FIN_WAIT1: tcp_done, TCPAbortOnData, the segment answered with a
/// RST; an active Fast Open connection's FIN pauses Fast Open), not
/// left in FIN_WAIT_2 without a timer
#[test]
fn orphan_fin_acked_with_ooo_fin() {
    let (mut p, m) = mib_pair_buf(1460, 1 << 20, 0);
    p.a.syn_fastopen = true;
    let mut out = Out::default();
    p.a.close(false, p.now, &mut out);
    assert_eq!(p.a.state, TcpState::FinWait1);
    let seg = SegIn {
        seq: p.a.rcv_nxt.wrapping_add(10),
        ack: p.a.snd_max,
        flags: flags::ACK | flags::FIN,
        wnd: 1000,
        ts: Some((p.b.tsval(), p.a.tsval())),
        ..Default::default()
    };
    let mut out = Out::default();
    p.a.feed(&seg, p.now, &mut out);
    assert_eq!(p.a.state, TcpState::Closed);
    assert!(out.done && out.tfo_disable);
    assert!(
        wire(&out)
            .iter()
            .any(|s| s.has(flags::RST) && s.seq == seg.ack)
    );
    assert_eq!(m.net.fold(LINUX_MIB_TCPABORTONDATA), 1);
}

/// An orphan reaching FIN_WAIT_2 from its backlog, the socket owned,
/// keeps its socket on the keepalive timer for all of tcp_fin_time
/// (Linux tcp_rcv_state_process's sock_owned_by_user), which then
/// resets it, nothing being left past TIME_WAIT's length
#[test]
fn owned_orphan_fin_wait2_keeps_socket() {
    let mut p = Pair::new(1460);
    let mut out = Out::default();
    p.a.close(false, p.now, &mut out);
    p.take(true, out);
    p.a.owned = true;
    p.run_acks();
    assert_eq!(p.a.state, TcpState::FinWait2);
    assert!(!p.a_out.timewait);
    assert_eq!(p.a.live.wait_at.get(), Some(p.now + 60_000));
    let t = p.now;
    assert!(p.until(|p| p.a.state == TcpState::Closed, 10));
    assert_eq!(p.now - t, 60_000);
    assert!(!p.a_out.timewait);
    assert!(p.log.iter().any(|l| l.1 && l.2.has(flags::RST)));
}

/// A segment's measurements for the receiver
fn seg(len: u32, flags: u8) -> crate::net::tcp::ack::SegLen {
    crate::net::tcp::ack::SegLen {
        len,
        seg: len,
        hlen: 32,
        truesize: 2 * len,
        flags,
    }
}

/// A reader that takes all of a full-sized segment with PSH owes its
/// sender the ACK at once: a window of one segment must not cost a
/// delayed ACK each (Linux tcp_measure_rcv_mss, tcp_cleanup_rbuf)
#[test]
fn full_pushed_segment_acks_after_read() {
    for (fl, acks) in [(flags::ACK | flags::PSH, 1), (flags::ACK, 0)] {
        let mut p = Pair::new(1000);
        p.b.live.quick.set(0);
        p.b.live.ato.set(40);
        p.b.dack.rcv_mss = 1000;
        p.b.rcv_nxt = p.b.rcv_nxt.wrapping_add(1000);
        p.b.data_recv(seg(1000, fl), p.now);
        let mut out = Out::default();
        p.b.cleanup_rbuf(&mut out);
        assert_eq!(wire(&out).len(), acks, "flags {fl:#x}");
    }
}

/// Two short segments are worth an ACK even in interactive mode
/// (ICSK_ACK_PUSHED2), one is not
#[test]
fn second_short_segment_acks_interactive() {
    let mut p = Pair::new(1000);
    p.b.live.quick.set(0);
    p.b.live.ato.set(40);
    p.b.live.pingpong.set(true);
    let mut out = Out::default();
    p.b.data_recv(seg(10, flags::ACK | flags::PSH), p.now);
    p.b.cleanup_rbuf(&mut out);
    assert_eq!(wire(&out).len(), 0);
    p.b.data_recv(seg(10, flags::ACK | flags::PSH), p.now);
    p.b.cleanup_rbuf(&mut out);
    assert_eq!(wire(&out).len(), 1);
    assert!(!p.b.dack.pushed && !p.b.dack.pushed2);
}

/// The MSS estimate comes down when two segments in a row of one size
/// could be full-sized, not for a short one with PSH; a new estimate
/// measures truesize, and the window the buffer holds with it
#[test]
fn rcv_mss_follows_segments() {
    let mut p = Pair::new(1460);
    p.b.dack.rcv_mss = 1400;
    p.b.data_recv(seg(1000, flags::ACK), p.now);
    assert_eq!(p.b.dack.rcv_mss, 1400);
    p.b.data_recv(seg(1000, flags::ACK), p.now);
    assert_eq!(p.b.dack.rcv_mss, 1000);
    p.b.data_recv(seg(100, flags::ACK | flags::PSH), p.now);
    p.b.data_recv(seg(100, flags::ACK | flags::PSH), p.now);
    assert_eq!(p.b.dack.rcv_mss, 1000);

    p.b.scaling_ratio = 64;
    p.b.window_clamp = p.b.rcvbuf / 4;
    p.b.data_recv(seg(1200, flags::ACK), p.now);
    assert_eq!(p.b.scaling_ratio, 128);
    assert_eq!(p.b.window_clamp, p.b.rcvbuf / 2);
}

/// Reading what a reset connection still holds sends nothing, however
/// its ACK was owed, and arms no timer (Linux __tcp_send_ack)
#[test]
fn no_ack_after_reset() {
    let mut p = Pair::new(1000);
    p.b.live.quick.set(0);
    p.b.live.ato.set(40);
    p.b.live.pingpong.set(true);
    p.send_a(&[1; 100]);
    p.run();
    assert!(p.b.dack.pending && p.b.dack.pushed);
    let mut out = Out::default();
    p.b.set_closed(&mut out);
    assert!(!p.b.dack.pending, "the timers' stop forgets the ACK");
    p.b.dack.pending = true;
    p.b.live.pingpong.set(false);
    let mut out = Out::default();
    assert_eq!(p.b.recv(&mut [0; 200], 0, true, &mut out), 100);
    assert_eq!(wire(&out).len(), 0);
    assert_eq!(p.b.dack.at, None);
}

/// Linux tcp_rcvbuf_grow: twice what the reader took in an RTT, plus
/// the sender's growth (slow start doubles it), or over a receive RTT
/// below tcp_rcvbuf_low_rtt the window in its proportion, plus what is
/// queued beyond a hole
#[test]
fn rcvbuf_grows_as_linux() {
    let grown = |rtt_us: u32, hole: bool| {
        let mut p = Pair::with_cap(1460, 4096);
        if hole {
            let s = super::to_b(&p, p.b.rcv_nxt.wrapping_add(100), flags::ACK, &[1; 50]);
            p.b.feed(&s, p.now, &mut Out::default());
        }
        p.b.rcvbuf = 4096;
        p.b.rcv_rtt.rtt_us = rtt_us << 3;
        p.b.rcvq_space.space = 10_000;
        p.b.rcvbuf_grow(20_000);
        assert_eq!(p.b.rcvq_space.space, 20_000);
        let win = |w| p.b.space_from_win(w) as u32;
        (p.b.rcvbuf, win(60_000), win(120_000), win(120_150))
    };
    let (got, low, ..) = grown(500, false);
    assert_eq!(got, low);
    let (got, _, start, _) = grown(2000, false);
    assert_eq!(got, start);
    let (got, .., hole) = grown(2000, true);
    assert_eq!(got, hole);
}

/// tcp_rcvbuf_grow's arithmetic at the extremes of what the peer and
/// tcp_rcvbuf_low_rtt make of it: no overflow, at most tcp_rmem[2]
#[test]
fn rcvbuf_grow_extremes() {
    for low in [0, 1, 1000, i32::MAX as u32] {
        for rtt in [0, 1, 1000, low.wrapping_sub(1), low, u32::MAX >> 3] {
            for (old, new) in [
                (0, u32::MAX),
                (u32::MAX, 0),
                (1, 1 << 31),
                (1, i32::MAX as u32),
            ] {
                let mut p = Pair::with_cap(1460, 4096);
                p.b.cfg.rcvbuf_low_rtt = low;
                p.b.rcv_rtt.rtt_us = rtt << 3;
                p.b.rcvq_space.space = old;
                p.b.rcvbuf_grow(new);
                assert!(p.b.rcvbuf <= p.b.cfg.rmem_max.max(4096) as u32);
            }
        }
    }
}

/// What the reader left queued is not what it took (Linux
/// tcp_rcv_space_adjust: copied -= inq)
#[test]
fn rcv_space_without_backlog() {
    let mut p = Pair::with_cap(1460, 1 << 20);
    p.send_a(&pattern(30_000));
    p.run();
    let space = p.b.rcvq_space.space;
    p.b.rcv_rtt.rtt_us = 8;
    p.now += 10;
    p.b.tick(p.now);
    // 16000 taken with 14000 left: less than the initial space
    assert_eq!(p.read_b(16_000).len(), 16_000);
    assert!(space > 2000, "{space}");
    assert_eq!(p.b.rcvq_space.space, space);
}

/// Linux rcv_collapse_credit: a collapse walks both queues, so it waits
/// until an eighth of the buffer was queued since the last one
#[test]
fn collapse_needs_credit() {
    let (mut p, m) = mib_pair_buf(1460, 8000, crate::net::tcp::buf::RCVBUF_LOCK);
    let mut feed = |p: &mut Pair| {
        let s = super::to_b(p, p.b.rcv_nxt, flags::ACK, &[7]);
        p.b.feed(&s, p.now, &mut Out::default());
    };
    for _ in 0..1000 {
        feed(&mut p);
        if m.net.fold(LINUX_MIB_TCPRCVCOLLAPSED) != 0 {
            break;
        }
    }
    assert!(
        m.net.fold(LINUX_MIB_TCPRCVCOLLAPSED) != 0,
        "rmem {} of {}, credit {}, window {}, prunes {}",
        p.b.rmem_alloc(),
        p.b.rcvbuf,
        p.b.collapse_credit,
        p.b.rcv_wnd(),
        m.net.fold(LINUX_MIB_PRUNECALLED)
    );
    // The skb that did not fit counts again
    assert!(
        p.b.collapse_credit < p.b.rcvbuf >> 3,
        "{}",
        p.b.collapse_credit
    );
    let n = m.net.fold(LINUX_MIB_TCPRCVCOLLAPSED);
    // Over the buffer again without new memory: no walk
    let full = p.b.rcvbuf;
    p.b.rcvbuf = 1;
    p.b.collapse_credit = 0;
    feed(&mut p);
    assert_eq!(m.net.fold(LINUX_MIB_TCPRCVCOLLAPSED), n);
    p.b.rcvbuf = full;
}
