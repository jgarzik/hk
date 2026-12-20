//! Segment arrival (RFC 9293 3.10.7, RFC 5961, RFC 7323; Linux
//! tcp_input.c tcp_rcv_state_process / tcp_validate_incoming / tcp_ack /
//! tcp_data_queue / tcp_fin), I/O-free
//!
//! Order for synchronized states: PAWS (RFC 7323 5: an old timestamp
//! drops the segment with a duplicate ACK, except RSTs and Linux's
//! "disordered ACK" exception), sequence acceptability (Linux
//! tcp_sequence: a segment may start at the right window edge, so a
//! zero window still lets ACKs, RSTs and window probes in), RST
//! (exactly RCV.NXT resets, else challenge ACK), SYN (challenge ACK,
//! or SYN-ACK retransmission for a duplicate SYN in SYN_RECEIVED),
//! TS.Recent update, ACK (RFC 5961 range check, send queue, RTT from the
//! timestamp echo or Karn's timed segment, congestion, scaled window
//! update), text (in order to the receive queue, else the out-of-order
//! map; never beyond the advertised window), FIN; then data or an ACK
//! goes out, or the delayed ACK timer is armed (`ack.rs`).

use super::ack::SegLen;
use super::cb::{
    Ins, MemKind, OOW_RATELIMIT, Out, PAWS_WRAP, RCV_SHUTDOWN, Seg, SegIn, TS_LEN, TcpCb, TcpState,
    Tmr, after, before, between, flags, skb_mstamp_us, wake,
};
use super::cong::AckSample;
use super::mem;
use super::output::HLEN;
use super::recovery::{CaState, Rexmit, flag, tag};
use super::sack::SackState;
use crate::net::mib::*;
use crate::net::skb::SkBuff;
use crate::util::error::KernelError;
use alloc::boxed::Box;

/// Why a segment is not acceptable (Linux tcp_sequence's drop reasons)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OutOfWindow {
    /// It ends before Last.ACK.sent
    Old,
    /// It starts or runs past the window
    Beyond,
}

impl TcpCb {
    /// Process a segment for this connection: its header `s`, its
    /// payload the data of `skb` (queued as it is, nothing copied)
    pub fn input(&mut self, s: &SegIn, skb: Box<SkBuff>, now: u64, out: &mut Out) {
        self.tick(now);
        // Linux tcp_segs_in
        let segs = u32::from(skb.gso.segs.max(1));
        self.stats.segs_in = self.stats.segs_in.wrapping_add(segs);
        if s.data_len() != 0 {
            self.stats.data_segs_in = self.stats.data_segs_in.wrapping_add(segs);
        }
        match self.state {
            TcpState::Closed | TcpState::Listen => {}
            TcpState::SynSent => self.rcv_syn_sent(s, skb, now, out),
            _ => self.rcv_synced(s, skb, now, out),
        }
    }

    /// RFC 9293 3.10.7.3 (Linux tcp_rcv_synsent_state_process)
    fn rcv_syn_sent(&mut self, s: &SegIn, skb: Box<SkBuff>, now: u64, out: &mut Out) {
        if self.defer_connect {
            // "We sent nothing yet, so no segment belongs to this
            // connection": no reset either
            return;
        }
        let ack_ok = s.has(flags::ACK);
        if ack_ok
            && (!after(s.ack, self.iss) || after(s.ack, self.snd_max) || !self.synack_ts_ok(s))
        {
            if after(s.ack, self.iss) && !after(s.ack, self.snd_max) {
                // In range, so the echoed timestamp failed
                self.net_stat(LINUX_MIB_PAWSACTIVEREJECTED);
            } else if self.live.retransmits.get() == 0 {
                // The peer still holds an old connection, which the
                // reset below ends: resend the SYN at once ("previous
                // FIN/ACK or RST/ACK might be ignored")
                let at = now + super::timer::TIMEOUT_MIN;
                self.live.tmr.set(Some((Tmr::Rtx, at)));
            }
            if !s.has(flags::RST) {
                self.reset_seg(
                    Seg {
                        seq: s.ack,
                        flags: flags::RST,
                        ..Default::default()
                    },
                    out,
                );
            }
            return;
        }
        if s.has(flags::RST) {
            if ack_ok {
                self.fail(KernelError::ConnectionRefused, out);
            }
            return;
        }
        if !s.has(flags::SYN) {
            return;
        }
        // PAWS against a reused TIME_WAIT entry's TS.Recent: an old
        // SYN is no simultaneous open
        if !ack_ok && s.ts.is_some_and(|(v, _)| self.ts_ok && !self.paws_ok(v, 0)) {
            return;
        }
        self.syn_rcvd(s, now);
        if !ack_ok {
            // Simultaneous open: SYN-ACK from our ISS, wait for its ACK
            // (not in OutSegs: its end is not beyond SND.NXT, as Linux)
            self.set_state(TcpState::SynReceived);
            let _ = self.syn_seg(out);
            return;
        }
        let prior_snd_una = self.snd_una;
        self.snd_una = s.ack;
        // Linux tcp_clean_rtx_queue acknowledges the SYN, a packet
        // delivered (FLAG_SYN_ACKED clears retrans_stamp)
        self.count_delivered(1);
        self.net_stat(LINUX_MIB_TCPDELIVERED);
        self.syn_unacked = false;
        self.rtx_stamp = None;
        if self.packets_out != 0 {
            // The SYN's data, acknowledged with it or not
            let mut st = SackState::default();
            self.clean_rtx_queue(prior_snd_una, prior_snd_una, &mut st);
        }
        // Linux tcp_ack of the SYN-ACK: a timed-out SYN left CA_Loss
        // (tcp_fastretrans_alert), before tcp_finish_connect
        let mut flg = flag::SND_UNA_ADVANCED | flag::SYN_ACKED;
        if self.ack_is_dubious(flg) {
            let mut rexmit = Rexmit::None;
            self.rcv_tsecr = s.ts.filter(|_| self.ts_ok).map(|(_, e)| e);
            self.fastretrans_alert(prior_snd_una, 0, &mut flg, &mut rexmit);
        }
        self.established(s, now, out);
        // Linux tcp_finish_connect: predicted only unscaled
        if self.snd_wscale == 0 {
            self.fast_path_on(self.snd_wnd);
        } else {
            self.pred_flags = 0;
        }
        if self.syn_fastopen || self.syn_data {
            if self.rcv_fastopen_synack(s, skb, out) {
                // The SYN's data went unacknowledged: resent at once
                self.output(now, out);
                return;
            }
        } else {
            // Linux: the SYN-ACK's data is dropped (only Fast Open
            // takes it); the ACK covers the SYN alone
            drop(skb);
        }
        if self.write_pending != 0 || self.opts.defer_accept != 0 || self.live.pingpong.get() {
            // Linux: "Save one ACK" for the data expected soon (a writer
            // waits for the connection, or the like): the
            // ACK owed, quickack mode, the delayed ACK timer at
            // TCP_DELACK_MAX; the segment consumed
            self.dack.pending = true;
            self.enter_quickack();
            self.dack.at = Some(now + super::ack::DELACK_MAX);
            return;
        }
        self.ack_now = true;
        self.output(now, out);
    }

    /// Linux tcp_rcv_fastopen_synack: teach the cookie cache what the
    /// SYN-ACK says (its MSS, its cookie; a lost SYN; another option
    /// format to try); data in the SYN it did not acknowledge is marked
    /// lost and resent (TCPFastOpenActiveFail, true); else acknowledged
    /// data counts TCPFastOpenActive and the SYN-ACK's own data is
    /// queued (tcp_fastopen_add_skb)
    fn rcv_fastopen_synack(&mut self, s: &SegIn, mut skb: Box<SkBuff>, out: &mut Out) -> bool {
        let data = self.syn_data.then(|| self.rtx_head()).flatten();
        let mss = s.mss.unwrap_or(0);
        let mut cookie = s.foc.filter(|c| c.len > 0);
        let (mut syn_lost, mut try_exp) = (false, 0);
        if !self.syn_fastopen {
            // Ignore an unsolicited cookie
            cookie = None;
        } else if self.stats.total_retrans != 0 {
            syn_lost = cookie.is_none() && data.is_some();
        } else if cookie.is_none() && !self.syn_data {
            try_exp = if self.syn_fastopen_exp { 2 } else { 1 };
        }
        out.fo_cache = Some(super::cb::FoCache {
            mss,
            cookie,
            syn_lost,
            try_exp,
        });
        if let Some(head) = data {
            let seqs: alloc::vec::Vec<u32> = self
                .rtx
                .iter()
                .map(|x| x.tcp().seq)
                .filter(|&q| !before(q, head))
                .collect();
            for q in seqs {
                self.mark_skb_lost(q);
            }
            self.non_congestion_loss_retransmit(out);
            self.net_stat(LINUX_MIB_TCPFASTOPENACTIVEFAIL);
            return true;
        }
        self.syn_data_acked = self.syn_data;
        if self.syn_data_acked {
            self.net_stat(LINUX_MIB_TCPFASTOPENACTIVE);
            // SYN-data is counted as two packets in tcp_ack
            if self.delivered > 1 {
                self.delivered -= 1;
            }
        }
        let len = skb.len();
        if len != 0 {
            skb.dev = None;
            let c = skb.tcp_mut();
            c.seq = self.rcv_nxt;
            c.end_seq = self.rcv_nxt.wrapping_add(len as u32);
            c.flags &= !flags::SYN;
            // sk_forced_mem_schedule, skb_set_owner_r
            let ts = skb.truesize();
            self.mem_force(ts);
            self.rcvq_truesize += ts;
            self.stats.bytes_received = len as u64;
            self.rcv_nxt = self.rcv_nxt.wrapping_add(len as u32);
            self.rcv_bytes += len;
            self.rcvq.push_back(skb);
            out.wake |= wake::DATA;
        }
        false
    }

    /// A SYN-ACK's echo must lie between our SYN's TSval and now (Linux
    /// tcp_rcv_synsent_state_process "PAWS active rejected")
    fn synack_ts_ok(&self, s: &SegIn) -> bool {
        match s.ts {
            Some((_, e)) if self.ts_ok && e != 0 => {
                let sent = (self.lsndtime as u32).wrapping_add(self.ts_off);
                between(e, sent, self.tsval())
            }
            _ => true,
        }
    }

    /// The handshake completed with `s`
    fn established(&mut self, s: &SegIn, now: u64, out: &mut Out) {
        self.set_state(TcpState::Established);
        // The handshake's timeouts are over (Linux tcp_finish_connect,
        // tcp_rcv_state_process SYN_RECV: icsk_retransmits = 0)
        self.live.retransmits.set(0);
        // Linux tcp_create_openreq_child: the request became a socket
        self.tcp_stat_if(self.passive, TCP_MIB_PASSIVEOPENS);
        self.snd_wnd = self.seg_wnd(s);
        if self.passive {
            // Linux tcp_create_openreq_child: max_window from the ACK,
            // then tcp_v4_syn_recv_sock's tcp_sync_mss
            self.max_wnd = self.snd_wnd;
            self.update_mss();
        } else {
            self.max_wnd = self.max_wnd.max(self.snd_wnd);
        }
        self.snd_wl1 = s.seq;
        // The handshake's RTT (Linux tcp_ack of the SYN-ACK,
        // tcp_synack_rtt_meas): our SYN's or SYN-ACK's unless it was
        // resent (Karn), else the timestamp echo; none: RFC 6298 5.7's
        // 3 s (tcp_init_metrics). A child measures only without an
        // estimate yet (tcp_rcv_state_process: a Fast Open child's
        // tcp_ack may have sampled the data it sent)
        if !self.passive || self.srtt_us == 0 {
            let rtt = if self.syn_rtx {
                -1
            } else {
                self.tcp_mstamp.saturating_sub(self.syn_mstamp) as i64
            };
            let mut st = SackState::default();
            (st.seq_rtt_us, st.ca_rtt_us) = (rtt, rtt);
            self.ack_update_rtt(s, flag::SYN_ACKED, &mut st);
        }
        if self.srtt_us == 0 {
            self.set_rto_fallback();
        }
        self.update_pacing_rate();
        self.live.backoff.set(0);
        self.rtx_stamp = None;
        self.live.tmr.set(None);
        self.rcv_tstamp = now;
        if self.tfo {
            // Set up at creation
            self.synrecv_fastopen(now);
        } else {
            self.init_transfer();
        }
        self.arm_keepalive(now);
        out.established = true;
        out.wake |= wake::STATE | wake::EST;
    }

    /// A Fast Open child's SYN-ACK was acknowledged, in SYN_RECEIVED or
    /// FIN_WAIT_1 (Linux tcp_rcv_synrecv_state_fastopen): a SYN-ACK
    /// timeout's loss state is undone if nothing is in flight, the
    /// timeouts are over, the request goes (reqsk_fastopen_remove) and
    /// the RTO follows what the child sent meanwhile (tcp_rearm_rto)
    fn synrecv_fastopen(&mut self, now: u64) {
        if self.ca_state == CaState::Loss && self.packets_out == 0 {
            self.try_undo_recovery();
        }
        self.rtx_stamp = None;
        self.live.retransmits.set(0);
        self.tfo = false;
        self.rearm_rto(now);
    }

    /// Linux tcp_sequence: the segment ends at or after Last.ACK.sent
    /// and fits the largest window offered (a FIN may stick out); data
    /// running past it is taken only into an empty receive queue
    fn acceptable(&self, s: &SegIn) -> Result<(), OutOfWindow> {
        let end = s.seq.wrapping_add(s.seq_len());
        if before(end, self.rcv_wup) {
            return Err(OutOfWindow::Old);
        }
        let limit = self.rcv_nxt.wrapping_add(self.max_rcv_wnd());
        let fin = u32::from(s.has(flags::FIN));
        if after(end.wrapping_sub(fin), limit) && (after(s.seq, limit) || !self.rcvq.is_empty()) {
            return Err(OutOfWindow::Beyond);
        }
        Ok(())
    }

    /// Linux tcp_paws_check: TSval not older than TS.Recent by more than
    /// `win`, or TS.Recent unset or too old to trust
    fn paws_ok(&self, tsval: u32, win: i32) -> bool {
        (self.ts_recent.wrapping_sub(tsval) as i32) <= win
            || self.clock.saturating_sub(self.ts_stamp) >= PAWS_WRAP
            || self.ts_recent == 0
    }

    /// RFC 7323 5.3 PAWS (Linux tcp_validate_incoming + tcp_paws_discard
    /// + tcp_disordered_ack_check): true if `s` must be dropped
    fn paws_reject(&self, s: &SegIn) -> bool {
        let Some((v, _)) = s.ts else {
            return false;
        };
        if !self.ts_ok || self.paws_ok(v, 1) || s.has(flags::RST) {
            return false;
        }
        // A reordered pure duplicate ACK within the replay window passes
        let replay = (self.live.rto.get() * 6 / 5) as i32;
        let disordered = s.has(flags::ACK)
            && s.seq_len() == 0
            && s.seq == self.rcv_nxt
            && s.ack == self.snd_una
            && !self.may_update_window(s)
            && (self.ts_recent.wrapping_sub(v) as i32) <= replay;
        !disordered
    }

    /// Linux tcp_may_update_window
    fn may_update_window(&self, s: &SegIn) -> bool {
        after(s.ack, self.snd_una)
            || after(s.seq, self.snd_wl1)
            || (s.seq == self.snd_wl1 && (self.seg_wnd(s) > self.snd_wnd || s.wnd == 0))
    }

    /// RFC 7323 4.3 (Linux tcp_replace_ts_recent): remember the TSval of
    /// a segment at or before Last.ACK.sent
    fn update_ts_recent(&mut self, s: &SegIn) {
        if let Some((v, _)) = s.ts
            && self.ts_ok
            && !after(s.seq, self.rcv_wup)
            && self.paws_ok(v, 0)
        {
            self.ts_recent = v;
            self.ts_stamp = self.clock;
        }
    }

    /// RTT in us from the timestamp echo of a segment acknowledging new
    /// data (RFC 7323 4; Linux tcp_rtt_tsopt_us: ms in us, at least 1)
    fn ts_rtt(&self, s: &SegIn) -> Option<u64> {
        let (_, e) = s.ts?;
        if !self.ts_ok || e == 0 {
            return None;
        }
        let d = self.tsval().wrapping_sub(e) as i32;
        (d >= 0).then_some((d as u64 * 1000).max(1))
    }

    /// Header length the fast path predicts (Linux tcp_header_len)
    pub(super) fn tcp_header_len(&self) -> u32 {
        HLEN as u32 + self.opt_len()
    }

    /// Linux __tcp_fast_path_on: predict segments with our header
    /// length, ACK alone and the window field `wnd`
    pub(super) fn fast_path_on(&mut self, wnd: u32) {
        self.pred_flags = ((self.tcp_header_len() / 4) << 28) | (u32::from(flags::ACK) << 16) | wnd;
    }

    /// Linux tcp_fast_path_check: back on with nothing out of order, an
    /// open window and sk_rmem_alloc below sk_rcvbuf (hk has no urgent
    /// data)
    fn fast_path_check(&mut self) {
        if self.ooo_empty() && self.rcv_wnd() != 0 && self.rmem_alloc() < self.rcvbuf as usize {
            self.fast_path_on(self.snd_wnd >> self.snd_wscale);
        }
    }

    /// Linux tcp_rcv_established's header prediction: in ESTABLISHED a
    /// segment with the predicted header word (`pred_flags`), at
    /// RCV.NXT, its ACK from SND.UNA to SND.NXT, with a timestamp not older
    /// than TS.Recent when one is expected, skips validation. A pure ACK
    /// is processed as a fast ACK (TCPHPAcks if it advances SND.UNA,
    /// else TCPPureAcks); data that fits the memory already held goes
    /// straight to the receive queue (TCPHPHits), the ACK taken only if
    /// it moved. Handed back for the slow path otherwise
    fn rcv_established_fast(
        &mut self,
        s: &SegIn,
        skb: Box<SkBuff>,
        now: u64,
        out: &mut Out,
    ) -> Option<Box<SkBuff>> {
        let word = (u32::from(skb.tcp().doff) << 28)
            | (u32::from(s.flags & !flags::PSH) << 16)
            | u32::from(s.wnd);
        if self.pred_flags == 0
            || word != self.pred_flags
            || s.seq != self.rcv_nxt
            || !between(s.ack, self.snd_una, self.snd_max)
        {
            return Some(skb);
        }
        let ts = self.tcp_header_len() == HLEN as u32 + TS_LEN;
        if ts {
            // tcp_parse_aligned_timestamp, then "If PAWS failed, check
            // it more carefully in slow path"
            let Some((v, _)) = s.ts else {
                return Some(skb);
            };
            if (v.wrapping_sub(self.ts_recent) as i32) < 0 {
                return Some(skb);
            }
        }
        let len = skb.len();
        let end = s.seq.wrapping_add(len as u32);
        if len != 0 && after(end, self.rcv_nxt.wrapping_add(self.rcv_wnd())) {
            return Some(skb);
        }
        self.rcv_tsecr = s.ts.filter(|_| self.ts_ok).map(|(_, e)| e);
        if len == 0 {
            if ts && self.rcv_nxt == self.rcv_wup {
                self.store_ts_recent(s);
            }
            self.rcv_ack(s, now, 0, out);
            self.data_snd_check(now, out);
            // "update last ts ecr directly instead of calling
            // tcp_rcv_rtt_measure_ts()"
            self.rcv_rtt_note_tsecr();
            return None;
        }
        // Linux: truesize past sk_forward_alloc takes the slow path's
        // steps 5 on
        let truesize = skb.truesize();
        if !self.rmem_fits(truesize) {
            return Some(skb);
        }
        if ts && self.rcv_nxt == self.rcv_wup {
            self.store_ts_recent(s);
        }
        self.rcv_rtt_measure_ts(len as u32);
        self.net_stat(LINUX_MIB_TCPHPHITS);
        let mut skb = skb;
        skb.dev = None;
        skb.tcp_mut().end_seq = end;
        self.stats.bytes_received += len as u64;
        let seg = SegLen::of(&skb);
        self.rcv_queue(skb);
        self.data_recv(seg, now);
        if s.ack != self.snd_una {
            self.rcv_ack(s, now, flag::DATA, out);
        } else {
            // tcp_update_wl
            self.snd_wl1 = s.seq;
        }
        self.output(now, out);
        out.wake |= wake::DATA;
        self.mem_settle();
        None
    }

    /// Linux tcp_store_ts_recent: the timestamp of a predicted segment
    fn store_ts_recent(&mut self, s: &SegIn) {
        if let Some((v, _)) = s.ts {
            self.ts_recent = v;
            self.ts_stamp = self.clock;
        }
    }

    /// Synchronized states and SYN_RECEIVED
    fn rcv_synced(&mut self, s: &SegIn, skb: Box<SkBuff>, now: u64, out: &mut Out) {
        let skb = if self.state == TcpState::Established {
            match self.rcv_established_fast(s, skb, now, out) {
                Some(skb) => skb,
                None => return,
            }
        } else {
            skb
        };
        // A request, or a Fast Open child still holding its request, in
        // SYN_RECEIVED or closed to FIN_WAIT_1 (Linux
        // tcp_rcv_state_process runs tcp_check_req with fastopen for it
        // too)
        let req = self.passive && (self.state == TcpState::SynReceived || self.tfo);
        if req
            && s.has(flags::SYN)
            && !s.has(flags::ACK | flags::RST)
            && s.seq == self.irs
            && !self.paws_reject(s)
        {
            // Retransmitted SYN: the SYN-ACK was lost (Linux
            // tcp_check_req, rate limited)
            if !self.oow_recent() {
                self.rtx_synack(now, out);
            } else {
                self.net_stat(LINUX_MIB_TCPACKSKIPPEDSYNRECV);
            }
            return;
        }
        if self.paws_reject(s) {
            if s.has(flags::SYN) {
                self.syn_challenge(out);
                return;
            }
            if s.has(flags::ACK) && s.seq_len() == 0 && before(s.seq, self.rcv_nxt) {
                // An old pure ACK is just dropped (Linux
                // tcp_disordered_ack_check TCP_RFC7323_PAWS_ACK)
                self.net_stat(LINUX_MIB_PAWS_OLD_ACK);
                return;
            }
            self.net_stat(LINUX_MIB_PAWSESTABREJECTED);
            if !self.oow_limited(s, LINUX_MIB_TCPACKSKIPPEDPAWS) {
                self.send_ack(out); // dupack
            }
            return;
        }
        if let Err(why) = self.acceptable(s) {
            if s.has(flags::SYN) {
                self.syn_challenge(out);
                return;
            }
            if s.has(flags::RST) {
                if self.rst_after_fin(s) {
                    self.on_reset(out);
                }
                return;
            }
            self.net_stat_if(why == OutOfWindow::Beyond, LINUX_MIB_BEYOND_WINDOW);
            if !self.oow_limited(s, LINUX_MIB_TCPACKSKIPPEDSEQ) {
                self.dupack(s, out);
            }
            return;
        }
        if s.has(flags::RST) {
            if !self.rst_taken(s) {
                // Linux tcp_validate_incoming: an out-of-order RST before
                // any data on an active Fast Open connection
                if self.syn_fastopen
                    && self.stats.data_segs_in == 0
                    && self.state == TcpState::Established
                {
                    out.tfo_disable = true;
                }
                self.challenge_ack(out); // RFC 5961 3.2
            } else if req && self.tfo {
                // Linux tcp_check_req embryonic_reset for Fast Open:
                // reqsk_fastopen_remove(reset), then tcp_reset
                self.tcp_stat(TCP_MIB_ATTEMPTFAILS);
                self.tfo_reset = true;
                self.on_reset(out);
            } else if req {
                // Linux tcp_check_req: the request dies (embryonic_reset)
                self.tcp_stat(TCP_MIB_ATTEMPTFAILS);
                self.net_stat(LINUX_MIB_EMBRYONICRSTS);
                self.on_reset(out);
            } else {
                self.on_reset(out);
            }
            return;
        }
        // Crossed SYNs: the peer's bare SYN-ACK for our SYN completes
        // the handshake (Linux tcp_validate_incoming, since 6.11; a user
        // socket only: not a request, not an orphan)
        // (Linux also tests sk->sk_socket: an orphan never stays in
        // SYN_RECEIVED here, close() takes it to FIN_WAIT_1 or CLOSED)
        let cross = self.state == TcpState::SynReceived
            && !self.passive
            && s.has(flags::ACK)
            && s.seq_len() == 1
            && s.seq.wrapping_add(1) == self.rcv_nxt
            && s.ack == self.snd_nxt;
        if s.has(flags::SYN) && !cross {
            if req {
                // A new SYN in window: reset, drop the request (Linux
                // tcp_check_req embryonic_reset); a Fast Open child
                // only answers it ("try not to reset the local
                // connection")
                self.tcp_stat(TCP_MIB_ATTEMPTFAILS);
                if let Some(r) = super::output::reset_for(s) {
                    self.reset_seg(r, out);
                }
                if !self.tfo {
                    self.net_stat(LINUX_MIB_EMBRYONICRSTS);
                    self.set_closed(out);
                }
            } else {
                self.syn_challenge(out); // RFC 5961 4.2
            }
            return;
        }
        if !s.has(flags::ACK) {
            return;
        }
        if self.state == TcpState::SynReceived {
            if !after(s.ack, self.snd_una) || after(s.ack, self.snd_max) {
                self.reset_seg(
                    Seg {
                        seq: s.ack,
                        flags: flags::RST,
                        ..Default::default()
                    },
                    out,
                );
                return;
            }
            if req && !self.req_full {
                // Linux tcp_check_req: "While TCP_DEFER_ACCEPT is
                // active, drop bare ACK" (the request remembers it was
                // acked, its TSval noted first)
                let defer = u32::from(self.opts.defer_accept);
                if self.live.retransmits.get() < defer && s.end_seq == self.irs.wrapping_add(1) {
                    self.update_ts_recent(s);
                    self.req_acked = true;
                    self.net_stat(LINUX_MIB_TCPDEFERACCEPTDROP);
                    return;
                }
                // tcp_check_req accepted it: the listener makes the
                // child, then the child processes it (state unchanged)
                out.req_ack = Some(skb);
                return;
            }
            if self.passive {
                // Linux tcp_create_openreq_child: the child's SND.UNA is
                // past its SYN-ACK; tcp_rcv_state_process then runs
                // tcp_ack(FLAG_SLOWPATH), which cleans what a Fast Open
                // child sent meanwhile from the retransmit queue
                self.snd_una = self.iss.wrapping_add(1);
                self.syn_unacked = false;
                if !self.rcv_ack(s, now, flag::SLOWPATH, out) {
                    return;
                }
            } else {
                self.update_ts_recent(s);
                // Linux tcp_rcv_state_process: tcp_ack(FLAG_SLOWPATH)
                self.net_stat_if(s.seq_len() == 0, LINUX_MIB_TCPPUREACKS);
                self.snd_una = s.ack;
                // Simultaneous open: our SYN is on the retransmit queue,
                // acked in tcp_ack (tcp_clean_rtx_queue, TCPDelivered)
                self.count_delivered(1);
                self.net_stat(LINUX_MIB_TCPDELIVERED);
                self.syn_unacked = false;
            }
            // SYN-ACK delivery, which tcp_ack does not track
            self.count_delivered(1);
            self.established(s, now, out);
            // Linux tcp_rcv_state_process scales the completing
            // segment's window, a SYN-ACK's too
            self.snd_wnd = u32::from(s.wnd) << self.snd_wscale;
            self.fast_path_on(self.snd_wnd >> self.snd_wscale);
            if cross {
                // Its SYN is old: a duplicate, ACKed at once (Linux
                // tcp_data_queue: a retransmit, DelayedACKLost)
                self.net_stat(LINUX_MIB_DELAYEDACKLOST);
                self.enter_quickack();
                self.ack_now = true;
            }
        } else {
            if self.tfo {
                // A Fast Open child closed in SYN_RECEIVED: its SND.UNA
                // is past its SYN-ACK (Linux tcp_create_openreq_child),
                // so an ACK not past it is old (tcp_ack's old_ack); one
                // beyond SND.MAX acknowledges unsent data. Neither is
                // acceptable (challenged), and both are refused before
                // SND.UNA moves
                if !after(s.ack, self.iss) || after(s.ack, self.snd_max) {
                    self.challenge_ack(out);
                    return;
                }
                self.snd_una = self.iss.wrapping_add(1);
                self.syn_unacked = false;
            }
            if !self.rcv_ack(s, now, flag::SLOWPATH, out) {
                return;
            }
            if self.tfo {
                // Linux tcp_rcv_state_process FIN_WAIT1 with fastopen_rsk
                self.synrecv_fastopen(now);
            }
        }
        if !self.after_ack(s, now, out) {
            return;
        }
        if self.state == TcpState::Established && !out.established {
            // Linux tcp_rcv_established, after tcp_ack
            self.rcv_rtt_measure_ts(s.seq_len());
        }
        self.rcv_text(s, skb, now, out);
        self.output(now, out);
    }

    /// Linux tcp_reset_check: a RST at RCV.NXT - 1 after a FIN (macOS
    /// aborts a connection with a FIN and a RST of the same sequence
    /// number)
    fn rst_after_fin(&self, s: &SegIn) -> bool {
        s.seq == self.rcv_nxt.wrapping_sub(1)
            && matches!(
                self.state,
                TcpState::CloseWait | TcpState::LastAck | TcpState::Closing
            )
    }

    /// RFC 5961 3.2 (Linux tcp_validate_incoming): an acceptable RST
    /// resets the connection at RCV.NXT, at RCV.NXT - 1 after a FIN, or
    /// at the right edge of the right-most SACK block
    fn rst_taken(&self, s: &SegIn) -> bool {
        let mut edges = self.selective_acks.blocks().iter().map(|b| b.1);
        let right = edges
            .next()
            .map(|e| edges.fold(e, |m, e| if after(e, m) { e } else { m }));
        s.seq == self.rcv_nxt || self.rst_after_fin(s) || (self.is_sack() && right == Some(s.seq))
    }

    /// Linux __tcp_oow_rate_limited: true if an out-of-window or
    /// challenge ACK went out less than OOW_RATELIMIT ago (else note now)
    fn oow_recent(&mut self) -> bool {
        let now = self.clock;
        if self
            .last_oow
            .is_some_and(|t| now.saturating_sub(t) < OOW_RATELIMIT)
        {
            return true;
        }
        self.last_oow = Some(now);
        false
    }

    /// Linux tcp_oow_rate_limited: data segments are never limited
    /// (they are not part of an ACK loop), pure ones and SYNs are; a
    /// skipped ACK counts in `mib`
    fn oow_limited(&mut self, s: &SegIn, mib: usize) -> bool {
        if s.data_len() != 0 && !s.has(flags::SYN) {
            return false;
        }
        if !self.oow_recent() {
            return false;
        }
        self.net_stat(mib);
        true
    }

    /// RFC 5961 challenge ACK, rate limited per connection, then by
    /// the namespace's per-second budget (Linux tcp_send_challenge_ack)
    fn challenge_ack(&mut self, out: &mut Out) {
        if self.oow_recent() {
            self.net_stat(LINUX_MIB_TCPACKSKIPPEDCHALLENGE);
            return;
        }
        if self
            .net
            .as_ref()
            .is_some_and(|n| !n.challenge_ok(self.clock))
        {
            return;
        }
        self.net_stat(LINUX_MIB_TCPCHALLENGEACK);
        self.send_ack(out);
    }

    /// A SYN on a synchronized connection (Linux tcp_validate_incoming
    /// syn_challenge: an input error in ESTABLISHED, where
    /// tcp_rcv_established passes syn_inerr)
    fn syn_challenge(&mut self, out: &mut Out) {
        self.tcp_stat_if(self.state == TcpState::Established, TCP_MIB_INERRS);
        self.net_stat(LINUX_MIB_TCPSYNCHALLENGE);
        self.challenge_ack(out);
    }

    /// An unacceptable or old segment: ACK at once (Linux
    /// tcp_send_dupack: duplicated data means our ACK was lost, so stop
    /// delaying ACKs for a while)
    fn dupack(&mut self, s: &SegIn, out: &mut Out) {
        if s.seq_len() != 0 && before(s.seq, self.rcv_nxt) {
            self.net_stat(LINUX_MIB_DELAYEDACKLOST);
            self.enter_quickack();
            let end = s.seq.wrapping_add(s.seq_len());
            let end = if after(end, self.rcv_nxt) {
                self.rcv_nxt
            } else {
                end
            };
            self.dsack_set(s.seq, end);
        }
        self.send_ack(out);
    }

    /// State changes once our FIN is acknowledged by `s`; false if the
    /// segment is consumed (Linux tcp_rcv_state_process: an orphan
    /// reaching FIN_WAIT_2 may go to a timewait entry at once; one with
    /// TCP_LINGER2 negative, or whose segment brings data or a FIN
    /// beyond RCV.NXT, is done with a reset)
    fn after_ack(&mut self, s: &SegIn, now: u64, out: &mut Out) -> bool {
        if !self.fin_acked() {
            return true;
        }
        match self.state {
            TcpState::FinWait1 => {
                self.set_state(TcpState::FinWait2);
                self.dst_pending_confirm = true;
                self.live.tmr.set(None);
                out.wake |= wake::STATE;
                let fin = s.has(flags::FIN);
                let end = s.end_seq.wrapping_sub(u32::from(fin));
                if !self.orphan {
                    return true;
                }
                let ooo = s.seq != s.end_seq && after(end, self.rcv_nxt);
                if self.opts.linger2 < 0 || ooo {
                    // Linux tcp_done, TCPAbortOnData; the segment is
                    // answered with a reset (tcp_v4_do_rcv). An out of
                    // order FIN after close() on an active Fast Open
                    // connection pauses Fast Open
                    out.tfo_disable |= self.opts.linger2 >= 0 && self.syn_fastopen && fin;
                    if let Some(r) = super::output::reset_for(s) {
                        self.reset_seg(r, out);
                    }
                    self.set_closed(out);
                    self.net_stat(LINUX_MIB_TCPABORTONDATA);
                    return false;
                }
                !self.orphan_fw2(now, fin, out)
            }
            TcpState::Closing => {
                self.time_wait(out);
                false
            }
            TcpState::LastAck => {
                self.set_closed(out);
                false
            }
            _ => true,
        }
    }

    /// RST accepted (Linux tcp_reset): the error a user sees
    fn on_reset(&mut self, out: &mut Out) {
        let err = match self.state {
            TcpState::SynSent => KernelError::ConnectionRefused,
            TcpState::CloseWait => KernelError::BrokenPipe,
            _ => KernelError::ConnectionReset,
        };
        self.fail(err, out);
    }

    /// The ACK field (RFC 9293 3.10.7.4 fifth check, RFC 5961 5.2: the
    /// acceptable range below SND.UNA is min(max window, bytes acked) as
    /// in Linux tcp_ack); false if the segment must be dropped. An old
    /// ACK (below SND.UNA) updates TS.Recent but not the window.
    /// Then Linux tcp_ack: the window, the retransmit queue
    /// (tcp_clean_rtx_queue), loss recovery for a dubious ACK
    /// (tcp_fastretrans_alert), the timers, the congestion window
    /// (tcp_cong_control) and the retransmissions it allows
    /// (tcp_xmit_recovery).
    /// `fl`: flags the caller knows (SLOWPATH off the fast path, DATA)
    fn rcv_ack(&mut self, s: &SegIn, now: u64, fl: u32, out: &mut Out) -> bool {
        let ack = s.ack;
        let span = self
            .max_wnd
            .min(self.stats.bytes_acked.min(u64::from(u32::MAX)) as u32);
        if after(ack, self.snd_max) || before(ack, self.snd_una.wrapping_sub(span)) {
            self.challenge_ack(out);
            return false;
        }
        let prior_snd_una = self.snd_una;
        self.rcv_tsecr = s.ts.filter(|_| self.ts_ok).map(|(_, e)| e);
        let blocks = if self.is_sack() { s.sack.blocks() } else { &[] };
        let mut st = SackState::default();
        let mut rexmit = Rexmit::None;
        if before(ack, prior_snd_una) {
            // Linux old_ack: it may carry new data, so TS.Recent first,
            // before SACK processing can trigger a retransmission; its
            // SACK blocks may still tell something
            self.update_ts_recent(s);
            if !blocks.is_empty() {
                let prior_delivered = self.delivered;
                let mut flg = self.sacktag_write_queue(ack, blocks, prior_snd_una, &mut st);
                self.fastretrans_alert(prior_snd_una, 0, &mut flg, &mut rexmit);
                self.newly_delivered(prior_delivered);
                self.xmit_recovery(rexmit, out);
            }
            return true;
        }
        let mut flg = fl;
        if after(ack, prior_snd_una) {
            flg |= flag::SND_UNA_ADVANCED;
            self.live.retransmits.set(0);
        }
        let prior_fack = if self.is_reno() {
            self.snd_una
        } else {
            self.highest_sack_seq()
        };
        let prior_packets = self.packets_out;
        let (prior_delivered, prior_lost) = (self.delivered, self.lost);
        // FLAG_UPDATE_TS_RECENT comes with the slow path
        if fl & flag::SLOWPATH != 0 {
            self.update_ts_recent(s);
        }
        if flg & (flag::SLOWPATH | flag::SND_UNA_ADVANCED) == flag::SND_UNA_ADVANCED {
            // Linux: "Window is constant, pure forward advance"
            self.snd_wl1 = s.seq;
            flg |= flag::WIN_UPDATE;
            self.net_stat(LINUX_MIB_TCPHPACKS);
        } else {
            if s.seq_len() != 0 {
                flg |= flag::DATA;
            } else {
                self.net_stat(LINUX_MIB_TCPPUREACKS);
            }
            flg |= self.ack_update_window(s, out);
            if !blocks.is_empty() {
                flg |= self.sacktag_write_queue(ack, blocks, prior_snd_una, &mut st);
            }
        }
        if st.sack_delivered != 0 {
            self.count_delivered(st.sack_delivered);
        }
        // Something worked: the soft error log goes (Linux tcp_ack)
        self.soft_err = None;
        self.live.probes.set(0);
        self.rcv_tstamp = now;
        let acked = ack.wrapping_sub(prior_snd_una);
        if acked != 0 {
            self.stats.bytes_acked += u64::from(acked);
            self.snd_una = ack;
            if self.syn_unacked {
                // Linux tcp_clean_rtx_queue: the SYN skb, FLAG_SYN_ACKED
                self.syn_unacked = false;
                self.rtx_stamp = None;
                flg |= flag::SYN_ACKED | flag::SET_XMIT_TIMER;
            }
            if before(self.snd_nxt, ack) {
                self.snd_nxt = ack;
            }
            out.wake |= wake::SPACE;
        }
        if prior_packets == 0 {
            // Linux no_queue: a D-SACK may undo a reduction
            if flg & flag::DSACKING_ACK != 0 {
                self.fastretrans_alert(prior_snd_una, 0, &mut flg, &mut rexmit);
                self.newly_delivered(prior_delivered);
            }
            if flg & flag::SET_XMIT_TIMER != 0 {
                self.set_xmit_timer(now);
            }
            self.process_tlp_ack(ack, flg);
            self.mem_settle();
            return true;
        }
        flg |= self.clean_rtx_queue(prior_snd_una, prior_fack, &mut st);
        self.ack_update_rtt(s, flg, &mut st);
        self.ca_acked(&st);
        self.mem_settle();
        self.check_space();
        self.rack_update_reo_wnd(st.prior_delivered);
        self.process_tlp_ack(ack, flg);
        if self.ack_is_dubious(flg) {
            let num_dupack =
                u32::from(flg & (flag::SND_UNA_ADVANCED | flag::NOT_DUP | flag::DSACKING_ACK) == 0);
            self.fastretrans_alert(prior_snd_una, num_dupack, &mut flg, &mut rexmit);
        }
        if flg & flag::SET_XMIT_TIMER != 0 {
            self.set_xmit_timer(now);
        }
        if flg & flag::FORWARD_PROGRESS != 0 || flg & flag::NOT_DUP == 0 {
            // Linux sk_dst_confirm
            self.dst_pending_confirm = true;
        }
        let delivered = self.newly_delivered(prior_delivered);
        let lost = self.lost.wrapping_sub(prior_lost);
        self.cong_control(ack, delivered, lost, flg);
        self.xmit_recovery(rexmit, out);
        true
    }

    /// Linux tcp_newly_delivered: the packets this ACK delivered
    fn newly_delivered(&self, prior: u32) -> u32 {
        let d = self.delivered.wrapping_sub(prior);
        self.net_add(LINUX_MIB_TCPDELIVERED, u64::from(d));
        d
    }

    /// The window of an acceptable ACK, taken when Linux
    /// tcp_may_update_window allows (tcp_ack_update_window: SND.WL1
    /// follows; a changed window with data waiting may restart an idle
    /// window); one opening a zero window stops the probes (Linux
    /// tcp_ack_probe). Returns FLAG_WIN_UPDATE if taken
    fn ack_update_window(&mut self, s: &SegIn, out: &mut Out) -> u32 {
        if !self.may_update_window(s) {
            return 0;
        }
        self.snd_wl1 = s.seq;
        let nwin = self.seg_wnd(s);
        if self.snd_wnd == nwin {
            return flag::WIN_UPDATE;
        }
        let old_wnd = self.snd_wnd;
        self.snd_wnd = nwin;
        // Linux: "the only place, where fast path is recovered for
        // sending TCP"
        self.pred_flags = 0;
        self.fast_path_check();
        if self.send_head() {
            self.slow_start_after_idle_check(self.clock);
        }
        if nwin > self.max_wnd {
            // Linux tcp_ack_update_window: tcp_sync_mss
            self.max_wnd = nwin;
            self.update_mss();
        }
        if old_wnd == 0 && nwin > 0 && self.live.tmr.get().is_some_and(|t| t.0 == Tmr::Probe) {
            // Linux tcp_ack_probe
            self.live.tmr.set(None);
            self.live.backoff.set(0);
            self.probes_tstamp = None;
            out.wake |= wake::SPACE;
        }
        flag::WIN_UPDATE
    }

    /// Linux tcp_ack_update_rtt: the RTT of the packets acked or SACKed
    /// (none if retransmitted data was acked: Karn), else of the
    /// timestamp echo, feeds the congestion sample (rs->rtt_us), the
    /// minimum RTT and the RTO estimator; a valid sample ends the backoff
    fn ack_update_rtt(&mut self, s: &SegIn, flg: u32, st: &mut SackState) {
        if st.seq_rtt_us < 0
            && flg & flag::ACKED != 0
            && let Some(r) = self.ts_rtt(s)
        {
            st.seq_rtt_us = r as i64;
            st.ca_rtt_us = st.seq_rtt_us;
        }
        if st.seq_rtt_us < 0 {
            return;
        }
        self.update_rtt_min(st.ca_rtt_us.max(0) as u64, flg);
        self.rtt_estimator(st.seq_rtt_us);
        self.set_rto();
        self.live.backoff.set(0);
    }

    /// The algorithm's accounting of the ACK (Linux tcp_clean_rtx_queue
    /// calling icsk_ca_ops->pkts_acked): the packets it acknowledged,
    /// its RTT (us, -1 if none), the bytes delivered over that round
    /// trip
    fn ca_acked(&mut self, st: &SackState) {
        let rtt_us = st.ca_rtt_us.clamp(-1, i64::from(i32::MAX)) as i32;
        let dlv = st
            .prior_delivered
            .map_or(0, |p| self.delivered.wrapping_sub(p));
        let s = AckSample {
            pkts_acked: st.pkts_acked,
            rtt_us,
            in_flight: self.live.mss.get().saturating_mul(dlv),
        };
        self.ca_pkts_acked(&s);
    }

    /// Linux tcp_clean_rtx_queue: skbs wholly acknowledged leave the
    /// retransmit queue, their tags and packets with them; an skb of
    /// several segments loses the acknowledged ones (tcp_tso_acked).
    /// Returns the ACK's FLAG_* bits.
    fn clean_rtx_queue(&mut self, prior_snd_una: u32, prior_fack: u32, st: &mut SackState) -> u32 {
        let mut flg = 0;
        let mut reord = self.snd_max;
        let mut pkts_acked = 0;
        let (mut first_ackt, mut last_ackt) = (None, 0);
        let prior_sacked = self.sacked_out;
        let mut fully_acked = true;
        while let Some(f) = self.rtx.first() {
            let (t, tx) = (f.tcp(), skb_mstamp_us(f));
            let acked_pcount;
            let mut fully = true;
            // Where the skb starts once its acked head is trimmed
            let mut at = t.seq;
            if after(t.end_seq, self.snd_una) {
                if t.pcount() == 1 || !after(self.snd_una, t.seq) {
                    break;
                }
                // Without memory: none, as Linux tcp_tso_acked
                acked_pcount = self
                    .rtx_trim_head(t.seq, self.snd_una.wrapping_sub(t.seq) as usize)
                    .unwrap_or(0);
                if acked_pcount == 0 {
                    break;
                }
                at = self.snd_una;
                fully = false;
            } else {
                acked_pcount = t.pcount();
            }
            if t.sacked & tag::RETRANS != 0 {
                if t.sacked & tag::SACKED_RETRANS != 0 {
                    self.retrans_out = self.retrans_out.saturating_sub(acked_pcount);
                }
                flg |= flag::RETRANS_DATA_ACKED;
            } else if t.sacked & tag::SACKED_ACKED == 0 {
                last_ackt = tx;
                first_ackt.get_or_insert(tx);
                if before(t.seq, reord) {
                    reord = t.seq;
                }
                if !after(t.end_seq, self.high_seq) {
                    flg |= flag::ORIG_SACK_ACKED;
                }
            }
            if t.sacked & tag::SACKED_ACKED != 0 {
                self.sacked_out = self.sacked_out.saturating_sub(acked_pcount);
            } else if !self.is_reno() {
                self.count_delivered(acked_pcount);
                if !self.spurious_retrans(t.sacked, tx) {
                    self.rack_advance(t.sacked, t.end_seq, tx);
                }
            }
            if t.sacked & tag::LOST != 0 {
                self.lost_out = self.lost_out.saturating_sub(acked_pcount);
            }
            self.packets_out = self.packets_out.saturating_sub(acked_pcount);
            pkts_acked += acked_pcount;
            // Linux tcp_rate_skb_delivered: the skb as trimmed
            self.rate_skb_delivered(st, at);
            flg |= flag::DATA_ACKED;
            fully_acked = fully;
            if !fully {
                break;
            }
            if self.rtx_hint == Some(t.seq) {
                self.rtx_hint = None;
            }
            if let Some(skb) = self.rtx.pop_first() {
                self.wmem_free(skb);
            }
            if self.highest_sack == Some(t.seq) {
                // Linux tcp_highest_sack_replace
                self.highest_sack = self.rtx_head();
            }
        }
        if self
            .rtx
            .first()
            .is_some_and(|h| h.tcp().sacked & tag::SACKED_ACKED != 0)
        {
            flg |= flag::SACK_RENEGING;
        }
        st.pkts_acked = pkts_acked;
        // The RTTs: of the oldest and newest never retransmitted data
        // acked (Karn), of the newest SACKed
        let now = self.tcp_mstamp;
        let delta = |t: u64| now.saturating_sub(t) as i64;
        (st.seq_rtt_us, st.ca_rtt_us) = (-1, -1);
        if let Some(first) = first_ackt
            && flg & flag::RETRANS_DATA_ACKED == 0
        {
            st.seq_rtt_us = delta(first);
            st.ca_rtt_us = delta(last_ackt);
            // A lone runt packet over the round trip, nothing SACKed:
            // conservatively a delayed ACK
            if pkts_acked == 1
                && fully_acked
                && prior_sacked == 0
                && self.snd_una.wrapping_sub(prior_snd_una) < self.live.mss.get()
                && st.prior_delivered.map(|p| p.wrapping_add(1)) == Some(self.delivered)
                && flg & (flag::CA_ALERT | flag::SYN_ACKED) == 0
            {
                flg |= flag::ACK_MAYBE_DELAYED;
            }
        }
        let mut sack_rtt_us = -1;
        if let (Some(first), Some(last)) = (st.first_sackt, st.last_sackt) {
            sack_rtt_us = delta(first);
            st.ca_rtt_us = delta(last);
        }
        if st.seq_rtt_us < 0 {
            st.seq_rtt_us = sack_rtt_us;
        }
        if flg & flag::ACKED != 0 {
            flg |= flag::SET_XMIT_TIMER;
            if self.is_reno() {
                self.remove_reno_sacks(pkts_acked);
                // A cumulative ACK cannot tell which copy arrived
                if flg & flag::RETRANS_DATA_ACKED != 0 {
                    flg &= !flag::ORIG_SACK_ACKED;
                }
            } else if before(reord, prior_fack) {
                // A never retransmitted hole filled: reordering
                self.check_sack_reordering(reord, false);
            }
        } else if let Some(first) = st.first_sackt
            && self.rtx.first().is_some_and(|h| first < skb_mstamp_us(h))
        {
            // The SACK round trip is from data sent before the head was
            // last (re)sent: rearm (else the RTO keeps stretching)
            flg |= flag::SET_XMIT_TIMER;
        }
        flg
    }

    /// Linux tcp_skb_spurious_retrans: a retransmitted skb whose echo
    /// predates its (last) transmission at `sent` us
    fn spurious_retrans(&self, sacked: u8, sent: u64) -> bool {
        let ts = ((sent / 1000) as u32).wrapping_add(self.ts_off);
        sacked & tag::RETRANS != 0 && self.rcv_tsecr.is_some_and(|e| e != 0 && before(e, ts))
    }

    /// Segment text and FIN (Linux tcp_rcv_state_process step 7, then
    /// tcp_data_queue / tcp_fin): `skb`'s data is the payload of `s`
    fn rcv_text(&mut self, s: &SegIn, mut skb: Box<SkBuff>, now: u64, out: &mut Out) {
        let mut seq = s.seq.wrapping_add(u32::from(s.has(flags::SYN)));
        let fin = s.has(flags::FIN);
        let data_end = seq.wrapping_add(skb.len() as u32);
        let end = data_end.wrapping_add(u32::from(fin));
        if seq == end {
            return;
        }
        // The peer's FIN was received: nothing new can arrive
        let done = !matches!(
            self.state,
            TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
        );
        if done && !before(seq, self.rcv_nxt) {
            return;
        }
        if self.state != TcpState::Established
            && (done || self.rcv_shut)
            && after(data_end, self.rcv_nxt)
        {
            // Data for a closed reader (Linux: abort on data; with a FIN
            // on a Fast Open connection, pause Fast Open)
            out.tfo_disable |= self.syn_fastopen && fin;
            self.net_stat(LINUX_MIB_TCPABORTONDATA);
            self.abort(out);
            out.err = Some(KernelError::ConnectionReset);
            return;
        }
        // Linux tcp_data_queue: a D-SACK is for this segment only
        self.dsack.on = false;
        let wnd = self.rcv_wnd();
        if !after(end, self.rcv_nxt) {
            // A retransmit of what we have
            self.net_stat(LINUX_MIB_DELAYEDACKLOST);
            self.dsack_set(seq, end);
            self.ack_out_of_window();
            return;
        }
        if seq != self.rcv_nxt && !before(seq, self.rcv_nxt.wrapping_add(wnd)) {
            self.net_stat(LINUX_MIB_BEYOND_WINDOW);
            self.ack_out_of_window();
            return;
        }
        if before(seq, self.rcv_nxt) {
            // Partly old: D-SACK its head
            self.dsack_set(seq, self.rcv_nxt);
        }
        // A bare FIN is taken even into a closed window: it needs no
        // memory ("some stacks are known to send bare FIN packets in a
        // loop even if we send RWIN 0 in our ACK")
        let bare_fin = seq == self.rcv_nxt && seq == data_end;
        if wnd == 0 && !bare_fin {
            self.net_stat(LINUX_MIB_TCPZEROWINDOWDROP);
            self.ack_out_of_window();
            return;
        }
        if before(seq, self.rcv_nxt) {
            if !skb.eat(self.rcv_nxt.wrapping_sub(seq) as usize) {
                // No memory: dropped, it comes again
                return;
            }
            seq = self.rcv_nxt;
        }
        if !skb.is_empty() && !self.rmem_ok(seq, skb.truesize(), out) {
            // Dropped whole, FIN too; it comes again
            return;
        }
        skb.tcp_mut().seq = seq;
        skb.tcp_mut().end_seq = data_end;
        if seq == self.rcv_nxt {
            self.queue_rcv(skb, fin, now, out);
        } else {
            self.queue_ofo(skb, fin);
        }
        self.mem_settle();
    }

    /// Linux tcp_data_queue's out_of_window: the segment is dropped, an
    /// ACK sent at once (quickack mode)
    fn ack_out_of_window(&mut self) {
        self.enter_quickack();
        self.dack.pending = true;
    }

    /// Memory for an skb of truesize `size` at `seq` (Linux
    /// tcp_data_queue / tcp_data_queue_ofo around
    /// tcp_try_rmem_schedule). Out-of-order data that does not fit is
    /// dropped (TCPOFODrop); in-order data is still taken into an empty
    /// receive queue (sk_forced_mem_schedule, so the reader can always
    /// progress), else dropped (TCPRcvQDrop), with an immediate
    /// zero-window ACK (ICSK_ACK_NOMEM) either way. The reader is woken
    /// when it fails.
    fn rmem_ok(&mut self, seq: u32, size: usize, out: &mut Out) -> bool {
        let in_order = seq == self.rcv_nxt;
        if self.try_rmem_schedule(seq, size) {
            if !in_order {
                self.net_stat(LINUX_MIB_TCPOFOQUEUE);
            }
            return true;
        }
        out.wake |= wake::DATA;
        if !in_order {
            self.net_stat(LINUX_MIB_TCPOFODROP);
            return false;
        }
        self.ack_nomem = true;
        self.ack_now = true;
        if !self.rcvq.is_empty() {
            self.net_stat(LINUX_MIB_TCPRCVQDROP);
            return false;
        }
        self.mem_force(size);
        true
    }

    /// Linux tcp_try_rmem_schedule: past the receive buffer or the
    /// memory limits, prune; still short of memory, drop out-of-order
    /// skbs beyond `seq` until it is granted
    fn try_rmem_schedule(&mut self, seq: u32, size: usize) -> bool {
        if self.rmem_alloc() <= self.rcvbuf as usize && self.mem_schedule(size, MemKind::Recv) {
            return true;
        }
        if !self.prune_queue(seq) {
            return false;
        }
        while !self.mem_schedule(size, MemKind::Recv) {
            if !self.prune_ofo_queue(seq) {
                return false;
            }
        }
        true
    }

    /// Linux tcp_prune_queue: get within the receive buffer again;
    /// false (RcvPruned) when even pruning the out-of-order queue
    /// beyond `seq` leaves it over, after collapsing the queues into
    /// fewer skbs (tcp_collapse_ofo_queue, tcp_collapse) did not.
    /// Nothing queued: nothing to do.
    fn prune_queue(&mut self, seq: u32) -> bool {
        if self.rmem_alloc() == 0 {
            return false;
        }
        self.net_stat(LINUX_MIB_PRUNECALLED);
        let over = |c: &Self| c.rmem_alloc() > c.rcvbuf as usize;
        if over(self) {
            self.clamp_window();
        } else if mem::under_pressure() {
            self.adjust_rcv_ssthresh();
        }
        if !over(self) {
            return true;
        }
        // Linux's order: tcp_collapse_ofo_queue, then tcp_collapse of the
        // receive queue, before the destructive pruning below. Both walk
        // the queues, so only once an eighth of the buffer was queued
        // since the last time (rcv_collapse_credit), not for each segment
        if self.collapse_credit >= self.rcvbuf >> 3 {
            self.collapse_credit = 0;
            self.collapse_ofo();
            if !self.rcvq.is_empty() {
                self.collapse_rcvq();
            }
            self.mem_settle();
            if !over(self) {
                return true;
            }
        }
        self.prune_ofo_queue(seq);
        if !over(self) {
            return true;
        }
        self.net_stat(LINUX_MIB_RCVPRUNED);
        // "Massive buffer overcommit": header prediction off
        self.pred_flags = 0;
        false
    }

    /// Linux tcp_prune_ofo_queue: drop out-of-order skbs from the
    /// highest sequence down, stopping at one `seq` would follow, at
    /// least 1/8 of the receive buffer each pass until the socket is
    /// within it and not under memory pressure; true if any went
    fn prune_ofo_queue(&mut self, seq: u32) -> bool {
        if self.ooo.is_empty() {
            return false;
        }
        let goal0 = i64::from(self.rcvbuf >> 3);
        let mut goal = goal0;
        let mut pruned = false;
        while let Some(ts) = self.ooo.prune_after(seq) {
            pruned = true;
            goal -= ts as i64;
            if self.ooo.is_empty() || goal <= 0 {
                if self.rmem_alloc() <= self.rcvbuf as usize && !mem::under_pressure() {
                    break;
                }
                goal = goal0;
            }
        }
        if pruned {
            self.net_stat(LINUX_MIB_OFOPRUNED);
            // The blocks are stale now
            if self.is_sack() {
                self.sack_reset();
            }
        }
        pruned
    }

    /// An accepted skb beyond a hole (its payload at `skb.tcp.seq`, then
    /// a FIN if `fin`, kept as `ooo_fin`) goes to the out-of-order
    /// queue, ACKed at once (Linux tcp_data_queue_ofo). Linked through
    /// the skb itself: nothing allocates; the device reference is
    /// dropped (TCP has no further use for it).
    fn queue_ofo(&mut self, mut skb: Box<SkBuff>, fin: bool) {
        // "Disable header prediction": the fast path would fill the
        // hole without looking at what is beyond it
        self.pred_flags = 0;
        self.ack_now = true;
        let len = skb.len();
        let (truesize, paged) = (skb.truesize() as u32, skb.paged_truesize() as u32);
        let mut merged = false;
        let (seq, end) = (skb.tcp().seq, skb.tcp().end_seq);
        let mut kept = fin;
        let rmem = self.rmem_alloc();
        if fin {
            self.ooo_fin = Some(end);
        }
        if len != 0 {
            self.stats.bytes_received += len as u64;
            skb.dev = None;
            let d = self.dsack_on().then_some(&mut self.dsack);
            let (ins, sets) = self.ooo.insert(skb, d);
            kept |= ins == Ins::Queued;
            merged = ins == Ins::Merged;
            self.net_add(LINUX_MIB_TCPRCVCOALESCE, u64::from(merged));
            self.net_add(LINUX_MIB_TCPDSACKOFOSENT, sets);
            let m = core::mem::take(&mut self.ooo.merged);
            self.net_add(LINUX_MIB_TCPOFOMERGE, m);
        }
        if self.is_sack() {
            // The skb's block covers its FIN
            self.sack_new_ofo_skb(seq, end.wrapping_add(u32::from(fin)));
            if merged {
                self.grow_window(len as u32, paged, false);
            } else if kept {
                // Linux tcp_data_queue_ofo: an skb kept grows the window,
                // but not without SACK, where only an ACK that repeats
                // the window counts as a duplicate
                self.grow_window(len as u32, truesize, true);
            }
        }
        self.collapse_credit_add(rmem);
        // "do not grow rcvbuf for not-yet-accepted or orphaned sockets"
        if !self.unaccepted && !self.orphan {
            self.rcvbuf_grow(self.rcvq_space.space);
        }
    }

    /// An accepted skb at RCV.NXT goes to the receive queue, owing a
    /// possibly delayed ACK, with the out-of-order skbs it reached
    /// behind it (Linux tcp_data_queue's queue_and_out, tcp_ofo_queue)
    /// and the FIN, its own (`fin`) or one that waited beyond the hole
    fn queue_rcv(&mut self, mut skb: Box<SkBuff>, fin: bool, now: u64, out: &mut Out) {
        let had_ooo = !self.ooo_empty();
        if fin {
            self.ooo_fin = Some(skb.tcp().end_seq);
        }
        if !skb.is_empty() {
            self.stats.bytes_received += skb.len() as u64;
            skb.dev = None;
            let seg = SegLen::of(&skb);
            self.rcv_queue(skb);
            self.data_recv(seg, now);
            out.wake |= wake::DATA;
        }
        // Linux tcp_ofo_queue: bytes below RCV.NXT as it starts are
        // D-SACKed
        let high = self.rcv_nxt;
        while self.ooo_fin != Some(self.rcv_nxt) {
            let d = self.dsack_on().then_some(&mut self.dsack);
            let (next, sets) = self.ooo.take(self.rcv_nxt, high, d);
            self.net_add(LINUX_MIB_TCPDSACKOLDSENT, sets);
            let Some(next) = next else {
                break;
            };
            self.rcvq_add(next);
        }
        match self.ooo_fin {
            Some(f) if f == self.rcv_nxt => self.rcv_fin(out),
            // Data reached past the FIN: forget it
            Some(f) if before(f, self.rcv_nxt) => self.ooo_fin = None,
            _ => {}
        }
        // RFC 5681 4.2: ACK at once when a hole is filled
        if had_ooo {
            self.ack_now = true;
        }
        if self.selective_acks.n != 0 {
            self.sack_remove();
        }
        self.fast_path_check();
    }

    /// Nothing waits beyond a hole (Linux RB_EMPTY_ROOT of
    /// out_of_order_queue, which holds an out-of-order FIN's skb)
    pub(super) fn ooo_empty(&self) -> bool {
        self.ooo.is_empty() && self.ooo_fin.is_none()
    }

    /// Queue a received in-order skb (Linux tcp_queue_rcv)
    fn rcv_queue(&mut self, skb: Box<SkBuff>) {
        let rmem = self.rmem_alloc();
        self.rcvq_add(skb);
        self.collapse_credit_add(rmem);
    }

    /// Append an in-order skb starting at RCV.NXT, received or moved from
    /// the out-of-order queue (Linux tcp_ofo_queue, which adds no
    /// memory): joined to the tail when it can be (tcp_try_coalesce),
    /// else queued
    fn rcvq_add(&mut self, mut skb: Box<SkBuff>) {
        let n = skb.len();
        self.rcv_nxt = self.rcv_nxt.wrapping_add(n as u32);
        self.rcv_bytes += n;
        if let Some(mut tail) = self.rcvq.pop_back() {
            let r = try_coalesce(&mut tail, skb);
            self.rcvq.push_back(tail);
            match r {
                Ok(delta) => {
                    self.rcvq_truesize += delta;
                    self.net_stat(LINUX_MIB_TCPRCVCOALESCE);
                    return;
                }
                Err(s) => skb = s,
            }
        }
        self.rcvq_truesize += skb.truesize();
        self.rcvq.push_back(skb);
    }

    /// The peer's FIN is in sequence (RFC 9293 eighth check)
    fn rcv_fin(&mut self, out: &mut Out) {
        self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
        // Linux tcp_fin: nothing beyond the FIN is held
        self.ooo_fin = None;
        self.ooo = Default::default();
        if self.is_sack() {
            self.sack_reset();
        }
        // Linux inet_csk_schedule_ack; our own close already sent or
        // under way gets its ACK at once (tcp_send_ack)
        self.dack.pending = true;
        self.ack_now |= matches!(self.state, TcpState::FinWait1 | TcpState::FinWait2);
        self.fin_rcvd = true;
        out.shut |= RCV_SHUTDOWN;
        out.wake |= wake::STATE | wake::FIN;
        match self.state {
            TcpState::Established => {
                self.set_state(TcpState::CloseWait);
                // The ACK may wait for our own FIN or a reply to ride on
                self.live.pingpong.set(true);
            }
            TcpState::FinWait1 if self.fin_acked() => self.time_wait(out),
            TcpState::FinWait1 => self.set_state(TcpState::Closing),
            TcpState::FinWait2 => self.time_wait(out),
            _ => {}
        }
    }
}

/// Linux tcp_try_coalesce: `from` continues `to`, after which no FIN
/// came: its data join `to` (skb_try_coalesce), which takes its end, ACK
/// and flags. Returns what `to`'s truesize grew by, or `from` back
pub(super) fn try_coalesce(to: &mut SkBuff, from: Box<SkBuff>) -> Result<usize, Box<SkBuff>> {
    let (t, f) = (to.tcp(), from.tcp());
    if f.seq != t.end_seq || t.has(flags::FIN) {
        return Err(from);
    }
    let delta = to.try_coalesce(from)?;
    let c = to.tcp_mut();
    c.end_seq = f.end_seq;
    c.ack_seq = f.ack_seq;
    c.flags |= f.flags;
    Ok(delta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::page_alloc::Gfp;

    /// A partially acknowledged skb of two segments is trimmed, then
    /// sampled as trimmed (Linux tcp_clean_rtx_queue: tcp_tso_acked,
    /// then tcp_rate_skb_delivered on the same skb)
    #[test]
    fn partial_ack_rate_sample() {
        let mut cb = TcpCb::new(super::super::cb::Cfg::default(), Default::default());
        let seq = 1000;
        let mut skb = SkBuff::alloc_tx(2000, Gfp::KERNEL).unwrap();
        skb.put_slice(&[0; 2000]).unwrap();
        let t = skb.tcp_mut();
        t.seq = seq;
        t.end_seq = seq + 2000;
        t.set_pcount(2);
        t.set_gso_size(1000);
        t.tx_delivered = 5;
        t.tx_delivered_mstamp = 1;
        skb.tstamp = 1000;
        cb.rtx
            .insert_by(skb, |a, b| before(a.tcp().seq, b.tcp().seq));
        cb.packets_out = 2;
        cb.snd_max = seq + 2000;
        cb.snd_nxt = cb.snd_max;
        cb.snd_una = seq + 1000;
        let mut st = SackState::default();
        cb.clean_rtx_queue(seq, seq, &mut st);
        assert_eq!(cb.rtx_head(), Some(seq + 1000));
        assert_eq!(cb.packets_out, 1);
        assert_eq!(st.prior_delivered, Some(5));
    }

    /// An in-order skb `len` bytes at `seq` with `room` bytes of tailroom
    fn rx_skb(seq: u32, len: usize, room: usize) -> Box<SkBuff> {
        let mut skb = SkBuff::alloc_tx(len + room, Gfp::KERNEL).unwrap();
        skb.put_slice(&alloc::vec![seq as u8; len]).unwrap();
        let t = skb.tcp_mut();
        t.seq = seq;
        t.end_seq = seq + len as u32;
        skb
    }

    /// In-order data goes into the receive queue's tail when it fits
    /// there (Linux tcp_queue_rcv -> tcp_try_coalesce, TCPRcvCoalesce),
    /// else as an skb of its own; the reader sees the bytes in order
    #[test]
    fn rcv_queue_coalesces() {
        let mut cb = TcpCb::new(super::super::cb::Cfg::default(), Default::default());
        let mib = crate::net::mib::NetMib::new().unwrap();
        cb.mib = Some(mib.clone());
        cb.rcv_nxt = 100;
        cb.copied_seq = 100;
        cb.rcv_queue(rx_skb(100, 10, 30));
        cb.rcv_queue(rx_skb(110, 20, 0));
        assert_eq!(cb.rcvq.iter().count(), 1);
        assert_eq!(mib.net.fold(LINUX_MIB_TCPRCVCOALESCE), 1);
        // No room left: its head joins as a fragment, and is charged
        let before = cb.rcvq_truesize;
        let s = rx_skb(130, 20, 0);
        let grows = s.truesize() - core::mem::size_of::<SkBuff>();
        cb.rcv_queue(s);
        assert_eq!(cb.rcvq.iter().count(), 1);
        assert_eq!(cb.rcvq.back().unwrap().headlen(), 30);
        assert_eq!(cb.rcvq_truesize, before + grows);
        assert_eq!(cb.rcvq_truesize, cb.rcvq.back().unwrap().truesize());
        assert_eq!(mib.net.fold(LINUX_MIB_TCPRCVCOALESCE), 2);
        // One a clone shares is queued apart
        let s = rx_skb(150, 5, 0);
        let held = s.clone_gfp(Gfp::KERNEL).unwrap();
        cb.rcv_queue(s);
        assert_eq!(cb.rcvq.iter().count(), 2);
        assert_eq!(cb.rcv_nxt, 155);
        drop(held);
        let mut out = Out::default();
        let mut buf = [0u8; 64];
        assert_eq!(cb.recv(&mut buf, 0, true, &mut out), 55);
        assert_eq!(cb.rcvq_truesize, 0);
        assert!(buf[..10].iter().all(|&b| b == 100));
        assert!(buf[10..30].iter().all(|&b| b == 110));
        assert!(buf[30..50].iter().all(|&b| b == 130));
        assert!(buf[50..55].iter().all(|&b| b == 150));
    }
}
