use super::*;

#[test]
fn dup_and_reorder() {
    let mut p = Pair::new(500);
    p.filter = messy;
    let data = pattern(100_000);
    assert_eq!(transfer(&mut p, &data, 200_000), data);
}

/// tcp_ooo_try_coalesce: an skb that continues another joins it, by
/// copy or by reference, unless a clone shares their bytes; the queue's
/// counts follow
#[test]
fn ooo_coalesces() {
    use crate::net::tcp::ofo::{Ins, Ooo};
    let mut o = Ooo::default();
    assert_eq!(o.insert(piece(100, 10, 1), None).0, Ins::Queued);
    assert_eq!(o.insert(piece(110, 1000, 2), None).0, Ins::Merged);
    assert_eq!(o.insert(piece(1110, 2000, 3), None).0, Ins::Merged);
    assert_eq!((o.pieces(), o.bytes()), (1, 3010));
    let shared = piece(3110, 10, 4);
    let held = shared
        .clone_gfp(crate::mm::alloc::page_alloc::Gfp::KERNEL)
        .unwrap();
    assert_eq!(o.insert(shared, None).0, Ins::Queued);
    // Before another: not joined
    assert_eq!(o.insert(piece(90, 10, 0), None).0, Ins::Queued);
    assert_eq!((o.pieces(), o.bytes()), (3, 3030));
    let want = [(90, 10, 0), (100, 3010, 1), (3110, 10, 4)];
    for (seq, len, first) in want {
        let seq = Seq::new(seq);
        let s = o.take(seq, seq, None).0.unwrap();
        assert_eq!((s.tcp().seq, s.len()), (seq, len));
        assert_eq!(s.view().bytes(0), Some([first]));
        if seq == Seq::new(100) {
            assert_eq!(s.view().bytes(9), Some([1, 2]));
            assert_eq!(s.view().bytes(1009), Some([2, 3]));
        }
    }
    assert_eq!((o.bytes(), o.truesize()), (0, 0));
    drop(held);
}

/// tcp_data_queue_ofo: a covered skb is dropped, one starting where
/// another starts and reaching past it replaces it and the ones it
/// covers; partial overlaps are trimmed as they reach RCV.NXT
#[test]
fn ooo_insert_and_take() {
    use crate::net::tcp::ofo::{Ins, Ooo};
    use crate::net::tcp::sack::Dsack;
    let mut o = Ooo::default();
    let q = |o: &mut Ooo, s| o.insert(s, None).0;
    assert_eq!(q(&mut o, piece(110, 10, 1)), Ins::Queued);
    assert_eq!(q(&mut o, piece(130, 10, 3)), Ins::Queued);
    // Covered: dropped, its bytes D-SACKed
    let mut d = Dsack::default();
    assert_eq!(o.insert(piece(112, 4, 9), Some(&mut d)), (Ins::Covered, 1));
    assert_eq!((d.on, d.blk), (true, (Seq::new(112), Seq::new(116))));
    // A partial overlap with the one before (and the one after)
    let mut d = Dsack::default();
    assert_eq!(o.insert(piece(118, 14, 2), Some(&mut d)), (Ins::Queued, 1));
    assert_eq!(d.blk, (Seq::new(118), Seq::new(120)));
    assert_eq!((o.pieces(), o.bytes()), (3, 34));
    assert!(o.take(Seq::new(100), Seq::new(100), None).0.is_none());
    let a = o.take(Seq::new(110), Seq::new(110), None).0.unwrap();
    assert_eq!((a.tcp().seq, a.data()), (Seq::new(110), &[1u8; 10][..]));
    // Bytes RCV.NXT passed before the walk are D-SACKed
    let mut d = Dsack::default();
    let (b, n) = o.take(Seq::new(120), Seq::new(120), Some(&mut d));
    let b = b.unwrap();
    assert_eq!((b.tcp().seq, b.data()), (Seq::new(120), &[2u8; 12][..]));
    assert_eq!((n, d.blk), (1, (Seq::new(118), Seq::new(120))));
    let c = o.take(Seq::new(132), Seq::new(132), None).0.unwrap();
    assert_eq!((c.tcp().seq, c.data()), (Seq::new(132), &[3u8; 8][..]));
    assert!(o.is_empty() && o.bytes() == 0);
    // Same start, longer: replaces and swallows what it covers
    q(&mut o, piece(200, 5, 1));
    q(&mut o, piece(210, 5, 2));
    q(&mut o, piece(220, 5, 3));
    let mut d = Dsack::default();
    assert_eq!(o.insert(piece(200, 22, 7), Some(&mut d)), (Ins::Queued, 1));
    assert_eq!(
        d.blk,
        (Seq::new(200), Seq::new(205)),
        "only blocks touching the first extend it"
    );
    assert_eq!((o.pieces(), o.bytes()), (2, 27));
    // An skb RCV.NXT already passed is dropped on the way
    assert_eq!(
        o.take(Seq::new(230), Seq::new(230), None)
            .0
            .map(|s| s.tcp().seq),
        None
    );
    assert!(o.is_empty());
}

#[test]
fn ooo_prune_from_the_top() {
    use crate::net::tcp::ofo::Ooo;
    let mut o = Ooo::default();
    o.insert(piece(110, 10, 1), None);
    o.insert(piece(130, 10, 3), None);
    // Only skbs at or beyond the incoming segment go, highest first
    // (Linux tcp_prune_ofo_queue stops where it would land last)
    let ts = piece(0, 10, 1).truesize();
    assert_eq!(o.prune_after(Seq::new(120)), Some(ts));
    assert_eq!(o.bytes(), 10);
    assert_eq!(o.prune_after(Seq::new(120)), None);
    assert_eq!(o.prune_after(Seq::new(110)), Some(ts));
    assert!(o.is_empty() && o.prune_after(Seq::new(100)).is_none());
}

/// A FIN beyond a hole that header prediction's segments fill (Linux:
/// its skb in the out-of-order queue turns prediction off): EOF at once,
/// and the hole's SACK block covers the FIN
#[test]
fn fin_beyond_hole() {
    for len in [0, 50] {
        let mut p = Pair::new(1000);
        // Established header prediction
        p.send_a(b"x");
        p.run();
        let nxt = p.b.rcv_nxt;
        let (hole, tail) = (pattern(100), pattern(len));
        let mut out = Out::default();
        let at = nxt + 100;
        let fin = to_b(&p, at.raw(), flags::ACK | flags::FIN, &tail);
        p.b.feed(&fin, 0, &mut out);
        assert_eq!(p.b.state, TcpState::Established);
        let w = wire(&out);
        assert_eq!(
            w[0].sack.blocks(),
            &[(at, at + (len as u32 + 1))],
            "len {len}"
        );
        let mut out = Out::default();
        let mut s = to_b(&p, nxt.raw(), flags::ACK, &hole);
        s.wnd = (p.b.snd_wnd >> p.b.snd_wscale) as u16;
        p.b.feed(&s, 0, &mut out);
        assert_eq!(p.b.state, TcpState::CloseWait, "len {len}");
        assert_eq!(out.shut, RCV_SHUTDOWN);
        assert_eq!(p.b.rcvq_len(), 101 + len);
    }
}

#[test]
fn covered_ooo_intervals_do_not_block_fin() {
    let mut p = Pair::new(1460);
    let base = p.b.rcv_nxt;
    let seg = |off: u32, len: usize, fl: u8| ((base + off).raw(), alloc::vec![7u8; len], fl);
    let ack = p.b.snd_una;
    let mut feed = |b: &mut TcpCb, (seq, d, fl): (u32, Vec<u8>, u8)| {
        let s = SegIn {
            seq,
            ack: ack.raw(),
            flags: flags::ACK | fl,
            wnd: 8000,
            data: &d,
            ..Default::default()
        };
        let mut out = Out::default();
        b.feed(&s, 0, &mut out);
        out
    };
    feed(&mut p.b, seg(100, 100, 0));
    feed(&mut p.b, seg(300, 100, 0));
    // A go-back-N retransmission covers both holes and both intervals
    feed(&mut p.b, seg(0, 400, 0));
    assert_eq!(p.b.rcvq_len(), 400);
    feed(&mut p.b, seg(400, 0, flags::FIN));
    assert_eq!(p.b.state, TcpState::CloseWait);
    assert_eq!(p.b.rcv_nxt, base + 401);
}

#[test]
fn ooo_truesize() {
    use crate::net::tcp::ofo::Ooo;
    let mut o = Ooo::default();
    // Many tiny scattered segments: each charged its truesize
    let ts = piece(0, 1, 1).truesize();
    for i in 0..2000u32 {
        o.insert(piece(10 + i * 3, 1, 1), None);
    }
    assert_eq!(o.pieces(), 2000);
    assert_eq!(o.truesize(), 2000 * ts);
    // Sequence numbers wrap
    let mut o = Ooo::default();
    o.insert(piece(0xffff_fffc, 8, 4), None);
    o.insert(piece(10, 4, 5), None);
    assert_eq!(
        o.take(Seq::new(0xffff_fffe), Seq::new(0xffff_fffe), None)
            .0
            .unwrap()
            .data(),
        &[4u8; 6][..]
    );
    assert_eq!(
        o.take(Seq::new(10), Seq::new(10), None).0.unwrap().data(),
        &[5u8; 4][..]
    );
}

/// SACK is offered on the SYN and SYN-ACK when tcp_sack allows, and
/// used only when both did (Linux tcp_syn_options, tcp_parse_options)
#[test]
fn sack_negotiation() {
    let p = Pair::new(1460);
    assert!(p.log[0].2.sack_perm && p.log[1].2.sack_perm);
    assert!(p.a.sack_ok != 0 && p.b.sack_ok != 0);
    let off = Cfg {
        sack: false,
        ..cfg()
    };
    // Off at the passive end: no SACK_PERM on its SYN-ACK
    let p = Pair::with_cfgs(1460, 64 * 1024, cfg(), off);
    assert!(p.log[0].2.sack_perm && !p.log[1].2.sack_perm);
    assert!(p.a.sack_ok == 0 && p.b.sack_ok == 0);
    // Off at the active end: not offered, so not accepted
    let p = Pair::with_cfgs(1460, 64 * 1024, off, cfg());
    assert!(!p.log[0].2.sack_perm && !p.log[1].2.sack_perm);
    assert!(p.a.sack_ok == 0 && p.b.sack_ok == 0);
}

/// Out-of-order data is reported newest block first, merged as holes
/// fill, three blocks beside the timestamp (Linux
/// tcp_sack_new_ofo_skb, tcp_sack_remove, tcp_established_options)
#[test]
fn sack_blocks_for_out_of_order_data() {
    let mut p = Pair::new(1000);
    let mss = p.a.live.mss.get();
    p.send_a(&pattern(10 * mss as usize));
    let segs = take_to_b(&mut p);
    assert_eq!(segs.len(), 10);
    let base = segs[0].seq;
    let blk = |i: u32, j: u32| (Seq::new(base + i * mss), Seq::new(base + j * mss));
    // 1, 3, 5, 7 lost: each arrival beyond a hole is SACKed at once
    let mut acks = Vec::new();
    for i in [0, 2, 4, 6, 8, 9] {
        acks.extend(feed_b(&mut p, &segs[i]));
    }
    let last = acks.last().unwrap();
    assert_eq!(last.ack, blk(1, 1).0.raw());
    assert_eq!(last.sack.blocks(), &[blk(8, 10), blk(6, 7), blk(4, 5)]);
    // Filling hole 3 merges two blocks; the oldest reappears
    let a = feed_b(&mut p, &segs[3]);
    assert_eq!(a[0].sack.blocks(), &[blk(2, 5), blk(8, 10), blk(6, 7)]);
    // Filling hole 1 moves RCV.NXT past a block
    let a = feed_b(&mut p, &segs[1]);
    assert_eq!(a[0].ack, blk(5, 5).0.raw());
    assert_eq!(a[0].sack.blocks(), &[blk(8, 10), blk(6, 7)]);
    feed_b(&mut p, &segs[5]);
    let a = feed_b(&mut p, &segs[7]);
    assert_eq!((a[0].ack, a[0].sack.n), (blk(10, 10).0.raw(), 0));
    // Without SACK no blocks
    let mut p = Pair::with_cfgs(
        1000,
        64 * 1024,
        Cfg {
            sack: false,
            ..cfg()
        },
        cfg(),
    );
    p.send_a(&pattern(3000));
    let segs = take_to_b(&mut p);
    let a = feed_b(&mut p, &segs[2]);
    assert_eq!(a[0].sack.n, 0);
}

/// A duplicate is reported once in a D-SACK block ahead of the SACK
/// blocks (Linux tcp_dsack_set, TCPDSACKOldSent / TCPDSACKOfoSent)
#[test]
fn dsack_reports_duplicates() {
    let mut p = Pair::new(1000);
    let mib = crate::net::mib::NetMib::new().unwrap();
    p.b.mib = Some(mib.clone());
    let mss = p.a.live.mss.get();
    p.send_a(&pattern(3 * mss as usize));
    let segs = take_to_b(&mut p);
    feed_b(&mut p, &segs[0]);
    // An old duplicate: D-SACK of it, nothing else
    let a = feed_b(&mut p, &segs[0]);
    assert_eq!(
        a[0].sack.blocks(),
        &[(Seq::new(segs[0].seq), Seq::new(segs[1].seq))]
    );
    // ... sent once
    let a = feed_b(&mut p, &segs[2]);
    let ofo = (Seq::new(segs[2].seq), Seq::new(segs[2].seq) + mss);
    assert_eq!(a[0].sack.blocks(), &[ofo]);
    // An out-of-order duplicate: D-SACK first, then the block
    let a = feed_b(&mut p, &segs[2]);
    assert_eq!(a[0].sack.blocks(), &[ofo, ofo]);
    use crate::net::mib::*;
    assert_eq!(mib.net.fold(LINUX_MIB_TCPDSACKOLDSENT), 1);
    assert_eq!(mib.net.fold(LINUX_MIB_TCPDSACKOFOSENT), 1);
    // tcp_dsack=0: none
    let mut p = Pair::with_cfgs(
        1000,
        64 * 1024,
        cfg(),
        Cfg {
            dsack: false,
            ..cfg()
        },
    );
    p.send_a(&pattern(1000));
    let segs = take_to_b(&mut p);
    feed_b(&mut p, &segs[0]);
    assert_eq!(feed_b(&mut p, &segs[0])[0].sack.n, 0);
}

/// Losses in a window are found by SACK and RACK and repaired by fast
/// retransmissions of just the lost segments, no timeout (Linux
/// tcp_sacktag_write_queue, tcp_rack_mark_lost, tcp_enter_recovery,
/// tcp_xmit_retransmit_queue)
#[test]
fn sack_recovers_lost_segments_only() {
    use crate::net::mib::*;
    use crate::net::tcp::recovery::CaState;
    use core::sync::atomic::Ordering::Relaxed;
    let (mut p, m) = sack_pair(1000);
    let mss = p.a.live.mss.get();
    let base = p.a.snd_nxt.raw();
    for (d, i) in DROP.iter().zip([2u32, 5, 6]) {
        d.store(base + i * mss, Relaxed);
    }
    p.filter = drop_listed;
    p.a.cong.set_cwnd(20);
    p.send_a(&pattern(12 * mss as usize));
    let t = p.now;
    p.run();
    assert_eq!(p.now, t, "no timeout");
    assert_eq!(p.b.rcvq_len(), 12 * mss as usize);
    let s = sends(&p);
    let again: Vec<u32> = s.iter().filter(|(_, n)| **n > 1).map(|(k, _)| *k).collect();
    assert_eq!(again, [base + 2 * mss, base + 5 * mss, base + 6 * mss]);
    assert!(s.values().all(|&n| n <= 2));
    assert_eq!(m.net.fold(LINUX_MIB_TCPSACKRECOVERY), 1);
    assert_eq!(m.net.fold(LINUX_MIB_TCPRENORECOVERY), 0);
    assert_eq!(m.net.fold(LINUX_MIB_TCPFASTRETRANS), 3);
    assert_eq!(m.net.fold(LINUX_MIB_TCPTIMEOUTS), 0);
    // SACK recovery ends as soon as high_seq is acked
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
    assert_eq!(p.a.cong.snd_cwnd(), p.a.cong.snd_ssthresh());
}

/// A reordered segment looks lost (no reordering seen yet: no RACK
/// window); its spurious retransmission comes back D-SACKed after the
/// cumulative ACK forgot it, and the reduction is undone (Linux
/// tcp_check_dsack's "dumb counting" of undo_retrans,
/// tcp_try_undo_dsack). The reordering itself is not seen: on the
/// test's frozen clock the original and the retransmission share one
/// timestamp (Linux tcp_try_undo_partial needs an earlier echo)
#[test]
fn dsack_undoes_spurious_retransmission() {
    use crate::net::mib::*;
    let (mut p, m) = sack_pair(1000);
    fn delay_third(_: &Pair, to_b: bool, s: &Seg, _: usize) -> Fate {
        static ONCE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
        if to_b
            && !s.data.is_empty()
            && s.data[0] == pattern(3000)[2 * 988]
            && !ONCE.swap(true, core::sync::atomic::Ordering::Relaxed)
        {
            Fate::Delay
        } else {
            Fate::Pass
        }
    }
    p.filter = delay_third;
    p.a.cong.set_cwnd(20);
    let data = pattern(10 * 988);
    p.send_a(&data);
    p.run();
    assert_eq!(p.b.rcvq_len(), data.len());
    assert!(m.net.fold(LINUX_MIB_TCPDSACKRECV) >= 1);
    assert!(p.a.dsack_dups >= 1);
    assert!(p.a.sack_ok & crate::net::tcp::cb::DSACK_SEEN != 0);
    assert_eq!(m.net.fold(LINUX_MIB_TCPDSACKUNDO), 1);
    assert_eq!(m.net.fold(LINUX_MIB_TCPTIMEOUTS), 0);
}

/// A hole filled by its original, not the retransmission (the echo
/// predates the retransmission): reordering of the distance to the
/// highest SACK (Linux tcp_try_undo_partial -> tcp_check_sack_reordering,
/// TCPTSReorder)
#[test]
fn reordering_seen_by_timestamps() {
    use crate::net::mib::*;
    let (mut p, m) = sack_pair(1000);
    p.a.cong.set_cwnd(20);
    p.send_a(&pattern(8 * 988));
    let segs = take_to_b(&mut p);
    p.now = 100;
    // 3 is late, 7 lost; b SACKs 4..7
    let mut acks = Vec::new();
    for i in [0, 1, 2, 4, 5, 6] {
        acks.extend(feed_b(&mut p, &segs[i]));
    }
    for a in &acks {
        p.a.feed(&seg_in(a), p.now, &mut Out::default());
    }
    assert_eq!(p.a.ca_state, crate::net::tcp::recovery::CaState::Recovery);
    assert_eq!(p.a.retrans_out, 1);
    assert_eq!(p.a.reordering, 3);
    // The original 3 arrives: a partial ACK echoing its old TSval
    let ack = feed_b(&mut p, &segs[3]);
    p.a.feed(&seg_in(&ack[0]), p.now, &mut Out::default());
    assert_eq!(p.a.reordering, 4);
    assert_eq!(p.a.reord_seen, 1);
    assert_eq!(m.net.fold(LINUX_MIB_TCPTSREORDER), 1);
}

/// New data sent once all that is out but the lost head was SACKed lies
/// past the highest SACK: its SACKs in order are no reordering (Linux
/// tcp_event_new_data_sent sets highest_sack)
#[test]
fn new_data_after_all_is_sacked_is_not_reordered() {
    use crate::net::mib::*;
    let (mut p, m) = sack_pair(1000);
    p.a.cong.set_cwnd(20);
    p.send_a(&pattern(5 * 988));
    let segs = take_to_b(&mut p);
    for s in &segs[1..] {
        for a in feed_b(&mut p, s) {
            p.a.feed(&seg_in(&a), p.now, &mut Out::default());
        }
    }
    assert_eq!((p.a.packets_out, p.a.sacked_out), (5, 4));
    assert_eq!(p.a.highest_sack, None);
    p.a.cong.set_cwnd(20);
    p.send_a(&pattern(6 * 988));
    let new: Vec<Seg> = take_to_b(&mut p)
        .into_iter()
        .filter(|s| Seq::new(s.seq).after_eq(Seq::new(segs[4].seq) + 988))
        .collect();
    assert!(new.len() >= 4);
    assert_eq!(p.a.highest_sack, Some(Seq::new(new[0].seq)));
    // One ACK for all of them: a burst is SACKed at once
    let mut last = None;
    for s in &new {
        last = feed_b(&mut p, s).pop().or(last);
    }
    p.a.feed(&seg_in(&last.unwrap()), p.now, &mut Out::default());
    assert_eq!(p.a.sacked_out, 4 + new.len() as u32);
    assert_eq!(m.net.fold(LINUX_MIB_TCPSACKREORDER), 0);
    assert_eq!((p.a.reordering, p.a.reord_seen), (3, 0));
}

/// SACKed small segments join the SACKed skb before them when its
/// buffer has room (Linux tcp_shift_skb_data / tcp_shifted_skb:
/// SACKMerged; the first one has no SACKed skb before it:
/// SACKShiftFallback), and the counts stay right through recovery
#[test]
fn sacked_skbs_merge() {
    use crate::net::mib::*;
    let (mut p, m) = sack_pair(1000);
    p.a.opts.nodelay = true;
    let mut segs = Vec::new();
    for i in 0..6u8 {
        p.send_a(&[i; 100]);
        segs.extend(take_to_b(&mut p));
    }
    assert_eq!((segs.len(), p.a.packets_out, p.a.rtx.len()), (6, 6, 6));
    let mut acks = Vec::new();
    for s in &segs[1..] {
        acks.extend(feed_b(&mut p, s));
    }
    let mut out = Out::default();
    for a in &acks {
        p.a.feed(&seg_in(a), p.now, &mut out);
    }
    assert_eq!(m.net.fold(LINUX_MIB_SACKSHIFTFALLBACK), 1);
    assert_eq!(m.net.fold(LINUX_MIB_SACKMERGED), 4);
    // One SACKed skb of five segments behind the lost one, the
    // truesize moved with the data (Linux skb_shift)
    assert_eq!(p.a.rtx.len(), 2);
    assert_eq!(p.a.wmem_queued, queued_truesize(&p.a));
    assert_eq!((p.a.packets_out, p.a.sacked_out), (6, 5));
    // The lost one went again; its ACK clears everything
    let w = wire(&out);
    assert_eq!(w.last().unwrap().seq, segs[0].seq);
    let ack = feed_b(&mut p, &segs[0]);
    p.a.feed(&seg_in(&ack[0]), p.now, &mut Out::default());
    assert_eq!(
        (
            p.a.packets_out,
            p.a.sacked_out,
            p.a.lost_out,
            p.a.retrans_out
        ),
        (0, 0, 0, 0)
    );
    assert!(p.a.rtx.is_empty());
    assert_eq!(p.a.wmem_queued, 0);
}

/// A segment not yet past RTT + the reordering window waits on the
/// RACK reordering timer, which then marks it lost and starts recovery
/// (Linux tcp_rack_mark_lost, ICSK_TIME_REO_TIMEOUT,
/// tcp_rack_reo_timeout)
#[test]
fn rack_reordering_timer_marks_loss() {
    use crate::net::mib::*;
    use crate::net::tcp::cb::Tmr;
    use crate::net::tcp::recovery::CaState;
    let (mut p, m) = sack_pair(1000);
    // A 100 ms path: reordering window min_rtt/4 = 25 ms
    p.a.rtt_min.reset(0, 100_000);
    p.a.srtt_us = 100_000 << 3;
    p.now = 1000;
    p.a.cong.set_cwnd(20);
    p.send_a(&pattern(4 * 988));
    let segs = take_to_b(&mut p);
    p.now = 1100;
    let acks = feed_b(&mut p, &segs[1]);
    let mut out = Out::default();
    p.a.feed(&seg_in(&acks[0]), p.now, &mut out);
    assert!(wire(&out).is_empty());
    assert_eq!(p.a.live.tmr.get(), Some((Tmr::Reo, 1100 + 25 + 2)));
    assert_eq!(p.a.ca_state, CaState::Disorder);
    p.now = 1127;
    let mut out = Out::default();
    p.a.on_timer(p.now, &mut out);
    let w = wire(&out);
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].seq, segs[0].seq);
    assert_eq!(p.a.ca_state, CaState::Recovery);
    assert_eq!(m.net.fold(LINUX_MIB_TCPSACKRECOVERY), 1);
    assert!(matches!(p.a.live.tmr.get(), Some((Tmr::Rtx, _))));
}
