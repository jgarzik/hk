//! Segment output: what the control block sends (Linux tcp_output.c,
//! I/O-free) and the wire format (header, options, checksum).
//!
//! Data goes out skb by skb (Linux tcp_write_xmit): the write queue's
//! head, cut at the MSS or the window (tcp_fragment), is cloned for
//! transmission and moves to the retransmit queue, where the skbs
//! marked lost are sent again as the window allows
//! (tcp_xmit_retransmit_queue; `recovery.rs` decides what is lost),
//! cut to the MSS or merged with the small skbs behind them
//! (tcp_retrans_try_collapse). SND.NXT never moves back. Transmitted clones and
//! header-only segments are allocated GFP_ATOMIC (Linux
//! __tcp_push_pending_frames, tcp_send_ack, tcp_retransmit_skb); a
//! failed allocation sends nothing now and the retransmit or probe
//! timer tries again; so does a segment the device's queue drops, which
//! also reduces the congestion window (tcp_transmit_skb: tcp_enter_cwr).
//!
//! Partial segments follow Linux: Nagle with Minshall's variant (hold a
//! partial segment only while an earlier partial one is unacknowledged)
//! unless TCP_NODELAY; TCP_CORK and MSG_MORE hold every partial segment
//! until uncorked, a full segment forms, or the 200 ms (RTO-based) probe
//! timer pushes it out (Linux tcp_write_wakeup). A FIN is never held.

use alloc::boxed::Box;

use super::ack::DELACK_MAX;
use super::cb::{
    Foc, Out, RTO_MIN, Seg, SegIn, Seq, TcpCb, TcpSkbCb, TcpState, Tmr, TxErr, flags, skb_mstamp_us,
};
use super::recovery::{CaState, tag, tso_segs};
use super::sack::Sacks;
use crate::mm::alloc::page_alloc::Gfp;
use crate::net::IpAddr;
use crate::net::core::csum::{csum_view, finish, pseudo};
use crate::net::core::gso::{Gso, GsoType};
use crate::net::core::skb::{SkBuff, TX_HEADROOM};
use crate::net::core::skb_data::View;
use crate::net::inet::ipv4::{self, IPPROTO_TCP, Ipv4Addr};
use crate::net::inet6::ipv6::Ipv6Addr;
use crate::net::mib::*;
use crate::net::uapi::Family;

/// TCP header without options
pub const HLEN: usize = 20;
/// TCP header with every option it may carry
const HLEN_MAX: usize = 60;
/// TCP option kinds
const OPT_EOL: u8 = 0;
const OPT_NOP: u8 = 1;
const OPT_MSS: u8 = 2;
const OPT_WS: u8 = 3;
const OPT_SACK_PERM: u8 = 4;
const OPT_SACK: u8 = 5;
const OPT_TS: u8 = 8;
/// Fast Open (RFC 7413) and the experimental option with its magic
/// (Linux TCPOPT_FASTOPEN, TCPOPT_EXP, TCPOPT_FASTOPEN_MAGIC)
const OPT_FASTOPEN: u8 = 34;
const OPT_EXP: u8 = 254;
const FASTOPEN_MAGIC: u16 = 0xF989;
/// SACK option bytes: the kind and length (with two NOPs before them,
/// Linux TCPOLEN_SACK_BASE_ALIGNED), then 8 per block
pub(super) const SACK_BASE: u32 = 4;
pub(super) const SACK_PERBLOCK: u32 = 8;

/// How partial segments are pushed (Linux nonagle modes)
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Push {
    /// Nagle / TCP_NODELAY / TCP_CORK as set
    Normal,
    /// MSG_MORE: hold partial segments for this call
    More,
    /// Probe timer: one segment regardless (Linux tcp_write_wakeup)
    Force,
    /// Tail loss probe: one new segment, Nagle off, even with the
    /// congestion window full, no probe scheduled for it (Linux
    /// tcp_write_xmit with push_one 2)
    Tlp,
    /// All the window allows, Nagle off (Linux TCP_NAGLE_OFF: F-RTO's
    /// new data)
    NagleOff,
}

impl Push {
    /// One segment, never held
    fn one(self) -> bool {
        matches!(self, Push::Force | Push::Tlp)
    }
}

/// Truesize of a send queue skb before its payload (Linux
/// tcp_stream_alloc_skb: SKB_TRUESIZE of the linear header room; the
/// payload is charged as it is copied in or moved). hk's skb has no
/// head: the charge is for the one of its transmitted copy
pub(super) const HEAD_TRUESIZE: usize = TX_HEADROOM + core::mem::size_of::<SkBuff>();

/// An skb for the send queues, its payload to come in page fragments,
/// charged as a head only (Linux tcp_stream_alloc_skb, before
/// sk_wmem_schedule)
pub(super) fn stream_alloc(gfp: Gfp) -> Option<Box<SkBuff>> {
    let mut s = SkBuff::paged(gfp)?;
    s.set_truesize(HEAD_TRUESIZE);
    Some(s)
}

/// Cut `skb` after `at` payload bytes (Linux tcp_fragment): the rest
/// moves to a new skb by reference (skb_split), which takes the FIN and
/// PSH flags and the rest's truesize, on top of its own head (the
/// caller charges that). None without memory (`skb` unchanged)
fn fragment(skb: &mut SkBuff, at: usize, gfp: Gfp) -> Option<Box<SkBuff>> {
    let rest = skb.len().checked_sub(at)?;
    let mut n = stream_alloc(gfp)?;
    if !skb.split(&mut n, at, gfp) {
        return None;
    }
    n.set_truesize(HEAD_TRUESIZE + rest);
    skb.set_truesize(skb.truesize().saturating_sub(rest));
    n.set_tcp(skb.tcp());
    n.tstamp = skb.tstamp;
    n.tcp_mut().seq = skb.tcp().seq + at as u32;
    skb.tcp_mut().end_seq = n.tcp().seq;
    skb.tcp_mut().flags &= !(flags::FIN | flags::PSH);
    Some(n)
}

/// The GSO state of a segment on its way from its queued skb's control
/// block (Linux __tcp_transmit_skb's gso_segs, tcp_set_skb_tso_segs)
fn set_gso(skb: &mut SkBuff, t: &TcpSkbCb) {
    if t.pcount() > 1 {
        skb.gso = Gso {
            ty: GsoType::Tcp4,
            size: t.gso_size() as u16,
            segs: t.pcount() as u16,
            ..Gso::default()
        };
    }
}

use super::mtup::Probed;

/// Linux sysctl_tcp_min_tso_segs, sk_pacing_shift, tcp_tso_rtt_log and
/// tcp_tso_win_divisor at their defaults
const MIN_TSO_SEGS: u32 = 2;
const PACING_SHIFT: u32 = 10;
const TSO_RTT_LOG: u32 = 9;
const TSO_WIN_DIVISOR: u32 = 3;

impl TcpCb {
    /// Segments wanted in one skb (Linux tcp_tso_segs): about a
    /// millisecond of the rate cwnd allows, and more the closer the peer
    /// is (tcp_tso_autosize), within the route's limits
    fn tso_autosize(&self, mss: u32) -> u32 {
        // Linux tcp_write_xmit: disable GSO/TSO in urgent mode so each
        // segment carries an exact urg_ptr.
        if self.snd_una != self.snd_up {
            return 1;
        }
        let max = u64::from(self.gso.size);
        let mut bytes = self.pacing_rate >> PACING_SHIFT;
        let r = self.min_rtt() >> TSO_RTT_LOG;
        if r < 32 {
            bytes = bytes.saturating_add(max >> r);
        }
        let segs = (bytes.min(max) / u64::from(mss.max(1))) as u32;
        segs.max(MIN_TSO_SEGS).clamp(1, self.gso.segs)
    }

    /// Enough of this connection is in this host's queues: about a
    /// millisecond at its rate, or two skbs of `truesize`, doubled
    /// `factor` times (Linux tcp_small_queue_check). With at most one
    /// skb sent and not acknowledged it always goes on, so a late
    /// transmit completion cannot stall it
    fn small_queue(&self, truesize: usize, factor: u32, out: &Out) -> bool {
        let rate = usize::try_from(self.pacing_rate >> PACING_SHIFT).unwrap_or(usize::MAX);
        let limit = rate.max(truesize.saturating_mul(2));
        let over = |l: &dyn super::cb::Link| {
            l.queued() >= limit.min(l.queue_limit()).saturating_mul(1 << factor)
        };
        self.rtx.len() > 1 && out.throttled(over)
    }

    /// The copy last sent of the queued skb at `seq` has not left this
    /// host: no reason to send it again (Linux skb_still_in_host_queue)
    pub(super) fn in_host_queue(&mut self, seq: Seq, out: &Out) -> bool {
        let busy = self.rtx_with(seq, |s| out.throttled(|_| s.fclone_busy()));
        let busy = busy.unwrap_or(false);
        if busy {
            self.net_stat(LINUX_MIB_TCPSPURIOUS_RTX_HOSTQUEUES);
        }
        busy
    }

    /// This host's queues have room again (Linux tcp_tsq_write)
    pub(super) fn tsq_write(&mut self, now: u64, out: &mut Out) {
        if !self.may_send() || self.state == TcpState::SynReceived {
            return;
        }
        self.tick(now);
        if self.lost_out > self.retrans_out && self.cong.snd_cwnd() > self.in_flight() {
            self.xmit_retransmit_queue(out);
        }
        let _ = self.xmit_inner(now, Push::Normal, false, out);
    }

    /// Packets the congestion window still takes: at most half of it at
    /// once, "for better scheduling" (Linux tcp_cwnd_test)
    fn cwnd_test(&self) -> u32 {
        let cwnd = self.cong.snd_cwnd();
        (cwnd >> 1)
            .max(1)
            .min(cwnd.saturating_sub(self.in_flight()))
    }

    /// Wait for an ACK that lets a bigger skb go (Linux
    /// tcp_tso_should_defer): `len` bytes of more than one segment head
    /// the queue, its `tail` or not, `window` bytes of it left. Some(it
    /// is the congestion window that limits)
    fn tso_should_defer(&self, len: u32, window: u32, tail: bool, max_segs: u32) -> Option<bool> {
        const MSEC: u64 = 1_000_000;
        if self.ca_state >= super::recovery::CaState::Recovery
            || self.tcp_clock_cache > self.wstamp_ns + MSEC
        {
            return None;
        }
        let mss = self.live.mss.get();
        let cwnd = self.cong.snd_cwnd();
        let cong = cwnd.saturating_sub(self.in_flight()).saturating_mul(mss);
        let limit = window.min(cong);
        if limit >= max_segs.saturating_mul(mss)
            || (!tail && limit >= len)
            || limit >= self.snd_wnd.min(cwnd.saturating_mul(mss)) / TSO_WIN_DIVISOR
        {
            return None;
        }
        // The next ACK is due within min(1 ms, half the RTT), or not soon
        // enough to wait for
        let sent = self.rtx.first()?.tstamp as u64;
        let srtt = u64::from(self.srtt_us) * (1000 >> 3);
        let due = (sent + srtt).wrapping_sub(self.tcp_clock_cache) as i64;
        if due > (srtt >> 1).min(MSEC) as i64 {
            return None;
        }
        if cong < window {
            if cong <= len {
                return Some(true);
            }
        } else if window <= len {
            return Some(false);
        }
        // Nothing follows a FIN
        (!(tail && self.fin_queued)).then_some(false)
    }

    /// What an error about a segment sent now is checked against
    pub fn edges(&self) -> super::cb::Edges {
        super::cb::Edges {
            state: self.state,
            snd_una: self.snd_una,
            snd_max: self.snd_max,
            defer: self.handshake.is_deferred(),
        }
    }

    /// Send `skb`; the congestion window is reduced if the device's queue
    /// drops it (Linux __tcp_transmit_skb)
    fn tx(&mut self, skb: Box<SkBuff>, out: &mut Out) -> Result<(), TxErr> {
        out.sending(self.edges());
        let r = out.xmit(skb, &mut self.dst_pending_confirm);
        if r == Err(TxErr::Dropped) {
            self.enter_cwr();
        }
        r
    }

    /// Send the header-only segment `h`
    pub(super) fn tx_ctl(&mut self, h: Seg, out: &mut Out) -> Result<(), TxErr> {
        let skb = out.ctl_skb(h)?;
        self.tx(skb, out)
    }

    /// Send a SYN (SYN_SENT) or SYN-ACK (the peer's SYN received:
    /// SYN_RECEIVED, or FIN_WAIT_1 after a close there) with our options
    pub(super) fn syn_seg(&mut self, out: &mut Out) -> Result<(), TxErr> {
        self.syn_seg_foc(None, out)
    }

    /// Send a SYN or SYN-ACK carrying an optional one-shot Fast Open
    /// cookie option (first SYN or SYN-ACK only; retries pass `None`).
    pub(super) fn syn_seg_foc(&mut self, foc: Option<Foc>, out: &mut Out) -> Result<(), TxErr> {
        let synack = self.state != TcpState::SynSent;
        self.handshake.syn_mstamp = self.tcp_mstamp;
        let foc = if synack {
            foc
        } else {
            let mut opt = foc;
            self.take_active_foc(&mut opt)
        };
        // TS.Recent of a SYN: 0 but for a reused TIME_WAIT entry's
        let ts = self.ts_ok.then(|| (self.tsval(), self.ts_recent));
        let h = Seg {
            seq: self.iss,
            ack: if synack { self.rcv_nxt } else { Seq::ZERO },
            flags: flags::SYN | if synack { flags::ACK } else { 0 },
            wnd: self.syn_window(),
            mss: Some(self.adv_mss.min(u32::from(u16::MAX)) as u16),
            ws: self.wscale_ok.then_some(self.rcv_wscale),
            ts,
            sack_perm: self.sack_ok != 0,
            foc,
            ..Default::default()
        };
        if synack && self.handshake.is_passive() {
            // A request's: Linux tcp_v4_send_synack
            return out.ctl(h);
        }
        self.tx_ctl(h, out)
    }

    /// Consume the active SYN's Fast Open option and record its format in
    /// `self.handshake` (Linux tcp_syn_options).
    fn take_active_foc(&mut self, foc: &mut Option<Foc>) -> Option<Foc> {
        let f = foc.take()?;
        self.handshake.mark_active_fastopen_opt(f.exp);
        Some(f)
    }

    /// Linux tcp_send_syn_data's transmit: the SYN carrying the head of
    /// the write queue and the cookie; the data then sits on the
    /// retransmit queue as sent at ISS + 1 (ACK|PSH), TCPOrigDataSent.
    /// False if it was not sent (the plain SYN follows)
    pub(super) fn syn_data_send(&mut self, syn_foc: &mut Option<Foc>, out: &mut Out) -> bool {
        let Some(mut skb) = self.wq.pop_front() else {
            return false;
        };
        let len = skb.len() as u32;
        let Some(mut c) = skb.tx_clone(out.gfp) else {
            self.wq.push_front(skb);
            return false;
        };
        self.handshake.syn_mstamp = self.tcp_mstamp;
        let mut h = Seg {
            seq: self.iss,
            flags: flags::SYN,
            wnd: self.syn_window(),
            mss: Some(self.adv_mss.min(u32::from(u16::MAX)) as u16),
            ws: self.wscale_ok.then_some(self.rcv_wscale),
            ts: self.ts_ok.then(|| (self.tsval(), self.ts_recent)),
            sack_perm: self.sack_ok != 0,
            foc: self.take_active_foc(syn_foc),
            ..Default::default()
        };
        h.set_len(len);
        if put_seg(&mut c, &h).is_none() || self.tx(c, out).is_err() {
            self.wq.push_front(skb);
            return false;
        }
        let t = skb.tcp_mut();
        t.flags = flags::ACK | flags::PSH;
        t.sacked = 0;
        t.set_pcount(1);
        t.set_gso_size(0);
        t.tx_delivered = self.delivered;
        t.tx_delivered_mstamp = self.tcp_mstamp.max(1);
        skb.tstamp = self.tcp_clock_cache as i64;
        self.packets_out += 1;
        self.rtx
            .insert_by(skb, |a, b| a.tcp().seq.before(b.tcp().seq));
        self.sent_move_tail(self.snd_nxt);
        let next = self.snd_nxt + len;
        self.snd_nxt = next;
        self.snd_max = next;
        if len > 0 {
            self.handshake.mark_active_syn_data();
        }
        self.stats.bytes_sent += u64::from(len);
        self.stats.segs_out = self.stats.segs_out.wrapping_add(1);
        self.stats.data_segs_out = self.stats.data_segs_out.wrapping_add(1);
        self.event_data_sent();
        self.net_stat(LINUX_MIB_TCPORIGDATASENT);
        true
    }

    /// A SYN or SYN-ACK again (Linux __tcp_retransmit_skb /
    /// tcp_rtx_synack)
    pub(super) fn syn_rtx(&mut self, out: &mut Out) -> Result<(), TxErr> {
        let r = self.syn_seg(out);
        let passive = self.handshake.is_passive();
        if r.is_ok() || !passive {
            self.tcp_stat(TCP_MIB_RETRANSSEGS);
            self.net_stat(LINUX_MIB_TCPSYNRETRANS);
        }
        if r.is_err() && !passive {
            self.net_stat(LINUX_MIB_TCPRETRANSFAIL);
        }
        r
    }

    /// The header of a segment of this connection at `seq` with flags
    /// `fl` and `len` payload bytes, `segs` packets on the wire: ACK
    /// field, window, timestamp; an ACK going out settles what was owed
    fn hdr(&mut self, seq: Seq, fl: u8, len: u32, segs: u32) -> Seg {
        let wnd = if fl & flags::ACK != 0 {
            self.select_window()
        } else {
            0
        };
        let ts = self.ts_ok.then(|| (self.tsval(), self.ts_recent));
        // Linux tcp_established_options / tcp_options_write: the blocks
        // that fit, a pending D-SACK sent once
        let sack = self.sack_blocks();
        if sack.n != 0 {
            self.dsack.on = false;
        }
        if fl & flags::ACK != 0 {
            self.ack_sent();
        }
        if len != 0 {
            self.event_data_sent();
        }
        // Linux __tcp_transmit_skb: OutSegs leaves out retransmissions
        // (hk's SND.MAX is Linux's snd_nxt)
        let end = seq + (len + u32::from(fl & flags::FIN != 0));
        if end.after(self.snd_max) || end == seq {
            self.tcp_add(TCP_MIB_OUTSEGS, u64::from(segs));
        }
        self.stats.segs_out = self.stats.segs_out.wrapping_add(segs);
        if len != 0 {
            self.stats.data_segs_out = self.stats.data_segs_out.wrapping_add(segs);
            self.stats.bytes_sent += u64::from(len);
        }
        let (fl, urg_ptr) = if self.snd_una != self.snd_up && seq.before(self.snd_up) {
            if self.snd_up.before(seq + 0x10000) {
                (fl | flags::URG, self.snd_up.distance(seq) as u16)
            } else if (seq + 0xFFFF).after(self.snd_nxt) {
                (fl | flags::URG, 0xFFFF)
            } else {
                (fl, 0)
            }
        } else {
            (fl, 0)
        };
        let mut h = Seg {
            seq,
            ack: if fl & flags::ACK != 0 {
                self.rcv_nxt
            } else {
                Seq::ZERO
            },
            flags: fl,
            wnd,
            urg_ptr,
            ts,
            sack,
            ..Default::default()
        };
        h.set_len(len);
        h
    }

    /// A segment with data is about to go out, new or a retransmission
    /// (Linux tcp_event_data_sent from __tcp_transmit_skb): the
    /// algorithm hears of a start from an empty flight, lsndtime, and a
    /// reply within the ATO makes the connection interactive
    fn event_data_sent(&mut self) {
        if self.in_flight() == 0 {
            self.ca_event(super::cong::CaEvent::TxStart);
        }
        self.lsndtime = self.clock;
        self.wstamp_ns = self.wstamp_ns.max(self.tcp_clock_cache);
        self.data_sent(self.clock);
    }

    /// Send `skb`'s payload (a queued skb) at `seq` with flags `fl`
    /// (Linux tcp_transmit_skb on a clone)
    fn transmit(&mut self, skb: &mut SkBuff, seq: Seq, fl: u8, out: &mut Out) -> Result<(), TxErr> {
        let c = skb.tx_clone(out.gfp).ok_or(TxErr::Failed)?;
        self.send_clone(c, &skb.tcp(), seq, fl, out)
    }

    /// A header-only segment at `seq` with flags `fl` (Linux
    /// tcp_send_ack, tcp_xmit_probe_skb). Without memory an owed ACK
    /// waits for the delayed ACK timer (Linux __tcp_send_ack:
    /// inet_csk_schedule_ack + TCP_DELACK_MAX)
    fn send_ctl(&mut self, seq: Seq, fl: u8, out: &mut Out) -> Result<(), TxErr> {
        let Some(mut skb) = SkBuff::alloc_tx(0, out.gfp) else {
            self.dack.pending = true;
            self.dack.at = Some(self.clock + DELACK_MAX);
            return Err(TxErr::Failed);
        };
        put_seg(&mut skb, &self.hdr(seq, fl, 0, 1)).ok_or(TxErr::Failed)?;
        self.tx(skb, out)
    }

    /// Our FIN was sent and acknowledged
    pub(super) fn fin_acked(&self) -> bool {
        self.fin_queued && self.snd_una == self.write_seq + 1
    }

    /// States that may send data or FIN
    pub(super) fn may_send(&self) -> bool {
        matches!(
            self.state,
            TcpState::Established
                | TcpState::CloseWait
                | TcpState::FinWait1
                | TcpState::Closing
                | TcpState::LastAck
        ) || (self.state == TcpState::SynReceived && self.handshake.is_passive_tfo())
    }

    /// Send the new data the peer's window and the congestion window
    /// allow, from `snd_nxt` on, ending with the FIN once all data went out;
    /// else an owed ACK (Linux tcp_write_xmit + tcp_send_ack / delayed
    /// ACK)
    pub fn output(&mut self, now: u64, out: &mut Out) {
        self.xmit(now, Push::Normal, out);
    }

    /// Send what the windows allow, no ACK check (Linux
    /// tcp_data_snd_check, as header prediction's pure ACK path runs it)
    pub(super) fn data_snd_check(&mut self, now: u64, out: &mut Out) {
        let _ = self.xmit_inner(now, Push::Normal, false, out);
    }

    /// New data was queued, with MSG_MORE if `more` (Linux tcp_push)
    pub fn push(&mut self, now: u64, more: bool, out: &mut Out) {
        if self.autocork(out) {
            return;
        }
        if more {
            self.output_more(now, out);
        } else {
            self.output(now, out);
        }
    }

    /// The last skb is small and more than it is still on this host: it
    /// waits for what the next send adds, until that leaves (Linux
    /// tcp_should_autocork and its caller's second look)
    fn autocork(&self, out: &Out) -> bool {
        let (Some(skb), Some(l)) = (self.wq.back(), out.link.as_deref()) else {
            return false;
        };
        if skb.len() >= self.size_goal() as usize || !self.cfg.autocork || self.rtx.is_empty() {
            return false;
        }
        let busy = || l.queued() >= skb.truesize();
        if !busy() {
            return false;
        }
        if l.throttle() {
            self.net_stat(LINUX_MIB_TCPAUTOCORKING);
        }
        busy()
    }

    /// `output` for a send with MSG_MORE
    pub fn output_more(&mut self, now: u64, out: &mut Out) {
        self.xmit(now, Push::More, out);
    }

    /// Data or a FIN not sent yet (Linux tcp_send_head)
    pub(super) fn send_head(&self) -> bool {
        self.snd_nxt != self.write_seq + u32::from(self.fin_queued)
    }

    pub(super) fn xmit(&mut self, now: u64, push: Push, out: &mut Out) {
        let _ = self.xmit_inner(now, push, true, out);
    }

    /// `xmit`; with nothing sent, the owed ACK goes out or is delayed
    /// only when `ack_check` (Linux tcp_ack_snd_check after
    /// tcp_data_snd_check). Err if a segment was stopped by something
    /// other than the windows: it stays at the send queue's head
    pub(super) fn xmit_inner(
        &mut self,
        now: u64,
        push: Push,
        ack_check: bool,
        out: &mut Out,
    ) -> Result<(), TxErr> {
        self.tick(now);
        // Linux runs tcp_write_xmit only with a send head
        // (tcp_push_pending_frames)
        let head = self.send_head();
        let mut sent = false;
        let mut res = Ok(());
        let mut deferred = false;
        let prior_packets = self.packets_out;
        let probed = match head && !push.one() && self.may_send() {
            true => self.mtu_probe(out),
            false => Probed::No,
        };
        sent |= probed == Probed::Sent;
        let max_segs = self.tso_autosize(self.cur_mss());
        while self.may_send() && probed != Probed::Wait {
            let fin = match self.next_seg(now, push, max_segs, &mut deferred, out) {
                Ok(Some(fin)) => fin,
                Ok(None) => break,
                Err(e) => {
                    res = Err(e);
                    break;
                }
            };
            sent = true;
            if fin || push.one() {
                break;
            }
        }
        if sent {
            // Linux tcp_event_new_data_sent: the RTO starts with the
            // first packet out, or replaces a loss probe
            let pending = self.live.tmr.get().map(|t| t.0);
            if prior_packets == 0 || matches!(pending, None | Some(Tmr::LossProbe | Tmr::Probe)) {
                self.rearm_rto(now);
            }
            // Linux tcp_write_xmit: one loss probe per tail episode (not
            // from the probe itself, nor from tcp_write_wakeup's segment)
            if !push.one() {
                self.schedule_loss_probe(now, false);
            }
        } else if self.state.synced() && ack_check {
            self.ack_snd_check(now, out);
        }
        // Linux tcp_write_xmit: cwnd-limited when the flight fills it
        let limited = deferred || self.in_flight() >= self.cong.snd_cwnd();
        if head && (sent || limited) && probed != Probed::Wait {
            self.cwnd_validate(limited);
        }
        self.check_persist(now);
        res
    }

    /// The bytes the peer's window leaves from SND.NXT (Linux
    /// tcp_wnd_end - seq)
    fn window(&self) -> u32 {
        let end = self.snd_una + self.snd_wnd;
        if end.after(self.snd_nxt) {
            end.distance(self.snd_nxt)
        } else {
            0
        }
    }

    /// Hold a partial segment (Linux tcp_nagle_check with Minshall's
    /// rule; cork and MSG_MORE hold all partial segments, urgent mode bypasses)
    fn nagle_hold(&self, push: Push) -> bool {
        if push.one() || push == Push::NagleOff || self.snd_una != self.snd_up {
            return false;
        }
        if self.opts.cork || push == Push::More {
            return true;
        }
        !self.opts.nodelay
            && self.snd_nxt != self.snd_una
            && self.snd_sml.after(self.snd_una)
            && self.snd_sml.before_eq(self.snd_nxt)
    }

    /// How much of the `len` bytes at the write queue's head go out now:
    /// Some(0) for a FIN alone, None to hold them (Linux
    /// tcp_write_xmit's tests). `tail`: nothing follows them; `fin`: a
    /// FIN does.
    fn split_point(
        &self,
        len: u32,
        (tail, fin): (bool, bool),
        push: Push,
        max_segs: u32,
        deferred: &mut bool,
    ) -> Option<u32> {
        let mss = self.cur_mss();
        let window = self.window();
        let mut quota = self.cwnd_test();
        if quota == 0 {
            // The loss probe goes out even with the window full
            // (push_one 2), the window probe whatever it is
            if !push.one() {
                return None;
            }
            quota = 1;
        }
        let quota = quota.min(max_segs);
        if push == Push::Force {
            // Linux tcp_write_wakeup: cut to one segment and the window
            let n = len.min(mss);
            let whole = n + u32::from(fin && n == len) <= window;
            let n = if whole { n } else { n.min(window) };
            return (n != 0 || (whole && fin && len == 0)).then_some(n);
        }
        // Linux tcp_snd_wnd_test: the first segment whole, its FIN
        // included, or nothing
        if len.min(mss) + u32::from(fin && len <= mss) > window {
            return None;
        }
        if len <= mss {
            // Nagle holds only the queue's tail; a short segment ahead
            // of it has no more data to wait for (TCP_NAGLE_PUSH)
            if len < mss && !fin && tail && self.nagle_hold(push) {
                return None;
            }
            return (len != 0 || fin).then_some(len);
        }
        if !push.one()
            && let Some(cwnd) = self.tso_should_defer(len, window, tail, max_segs)
        {
            *deferred |= cwnd;
            return None;
        }
        // Linux tcp_mss_split_point
        let max_len = mss.saturating_mul(quota);
        let needed = len.min(window);
        if (max_len <= window && !tail) || max_len <= needed {
            return Some(len.min(max_len));
        }
        let partial = needed % mss;
        Some(if partial != 0 && self.nagle_hold(push) {
            needed - partial
        } else {
            needed
        })
    }

    /// Send the next new segments `output` may send as one skb, if any:
    /// Some(it carried the FIN) (Linux tcp_write_xmit's loop body)
    fn next_seg(
        &mut self,
        now: u64,
        push: Push,
        max_segs: u32,
        deferred: &mut bool,
        out: &mut Out,
    ) -> Result<Option<bool>, TxErr> {
        if self.snd_nxt.after(self.write_seq) {
            // FIN already sent
            return Ok(None);
        }
        let avail = self.write_seq.distance(self.snd_nxt);
        let mss = self.cur_mss();
        let len = self.wq.front().map_or(0, |s| s.len() as u32);
        let tail = len == avail;
        let last = (tail, tail && self.fin_queued);
        let Some(n) = self.split_point(len, last, push, max_segs, deferred) else {
            return Ok(None);
        };
        let seq = self.snd_nxt;
        // A probe cut to the window leaves the FIN for later
        let cut = push == Push::Force && n + 1 > self.window();
        let fin = last.1 && n == avail && !cut;
        let mut fl = flags::ACK;
        if n > 0 && seq + n == self.write_seq {
            fl |= flags::PSH;
        }
        if fin {
            fl |= flags::FIN;
        }
        // Idle longer than an RTO: the window restarts
        self.slow_start_after_idle_check(now);
        if !self.send_new(n, mss, fl, out)? {
            return Ok(None);
        }
        let next = seq + (n + u32::from(fin));
        let (segs, _) = tso_segs(n as usize, mss);
        // Linux tcp_minshall_update
        if n < segs * mss {
            self.snd_sml = next;
        }
        self.new_data_sent(next, segs);
        Ok(Some(fin))
    }

    /// Send `n` bytes from the write queue's head (cut there if longer,
    /// Linux tcp_fragment) and move them to the retransmit queue, one
    /// packet more out (tcp_event_new_data_sent); a FIN in `fl` rides on
    /// them, or on an skb of its own once the data is gone (Linux
    /// tcp_send_fin). If it does not go out it stays where it was. False
    /// if this host's queues hold enough already
    fn send_new(&mut self, n: u32, mss: u32, fl: u8, out: &mut Out) -> Result<bool, TxErr> {
        let (mut skb, new) = match self.wq.pop_front() {
            Some(s) => (s, false),
            None => {
                let mut s = stream_alloc(out.gfp).ok_or(TxErr::Failed)?;
                s.tcp_mut().seq = self.write_seq;
                s.tcp_mut().end_seq = self.write_seq;
                (s, true)
            }
        };
        if skb.len() > n as usize {
            let Some(rest) = fragment(&mut skb, n as usize, out.gfp) else {
                self.wq.push_front(skb);
                return Err(TxErr::Failed);
            };
            // Linux tcp_fragment: sk_wmem_queued_add(buff->truesize)
            // before the rest's payload moves over
            self.wmem_queued += HEAD_TRUESIZE;
            self.wq.push_front(rest);
        }
        // Linux tcp_set_skb_tso_segs
        let (segs, size) = tso_segs(skb.len(), mss);
        skb.tcp_mut().set_pcount(segs);
        skb.tcp_mut().set_gso_size(size);
        if self.small_queue(skb.truesize(), 0, out) {
            self.requeue(skb);
            return Ok(false);
        }
        self.send_queued(skb, new, fl, out)?;
        Ok(true)
    }

    /// Send `skb`, taken off the write queue's head, or a FIN's `new`
    /// one, and move it to the retransmit queue
    fn send_queued(
        &mut self,
        mut skb: Box<SkBuff>,
        new: bool,
        fl: u8,
        out: &mut Out,
    ) -> Result<(), TxErr> {
        let (seq, segs) = (skb.tcp().seq, skb.tcp().pcount());
        if let Err(e) = self.transmit(&mut skb, seq, fl, out) {
            self.requeue(skb);
            return Err(e);
        }
        let t = skb.tcp_mut();
        t.flags |= fl;
        if fl & flags::FIN != 0 {
            t.end_seq += 1;
        }
        t.sacked = 0;
        // Linux tcp_rate_skb_sent
        t.tx_delivered = self.delivered;
        t.tx_delivered_mstamp = self.tcp_mstamp.max(1);
        // Linux __tcp_transmit_skb: skb_mstamp_ns
        skb.tstamp = self.tcp_clock_cache as i64;
        self.packets_out += segs;
        if new {
            // Linux tcp_send_fin's own skb, charged as it is queued
            self.wmem_queued += skb.truesize();
        }
        self.rtx
            .insert_by(skb, |a, b| a.tcp().seq.before(b.tcp().seq));
        self.sent_move_tail(seq);
        Ok(())
    }

    /// Send `skb`, `size` bytes off the write queue's head, as one
    /// segment whatever the MSS (Linux tcp_mtu_probe)
    pub(super) fn send_mtu_probe(
        &mut self,
        mut skb: Box<SkBuff>,
        size: u32,
        out: &mut Out,
    ) -> Result<(), TxErr> {
        skb.tcp_mut().set_pcount(1);
        skb.tcp_mut().set_gso_size(0);
        self.send_queued(skb, false, flags::ACK, out)?;
        self.new_data_sent(self.snd_nxt + size, 1);
        Ok(())
    }

    /// `segs` packets of new data went out, up to `next` (Linux
    /// tcp_event_new_data_sent)
    fn new_data_sent(&mut self, next: Seq, segs: u32) {
        self.net_add(LINUX_MIB_TCPORIGDATASENT, u64::from(segs));
        // Linux tcp_write_xmit: new data sent while reducing counts in PRR
        if self.in_cwnd_reduction() {
            self.prr_out += segs;
        }
        // All before it was SACKed: the SACKs to come begin here
        self.highest_sack.get_or_insert(self.snd_nxt);
        self.snd_nxt = next;
        self.snd_max = next;
    }

    /// Put an skb back at the head of the write queue (an empty FIN skb
    /// is just dropped)
    fn requeue(&mut self, skb: Box<SkBuff>) {
        if !skb.is_empty() {
            self.wq.push_front(skb);
        }
    }

    /// Send `c`, which shares the payload of a queued skb with control
    /// block `t`, at `seq` with `fl`
    fn send_clone(
        &mut self,
        mut c: Box<SkBuff>,
        t: &TcpSkbCb,
        seq: Seq,
        fl: u8,
        out: &mut Out,
    ) -> Result<(), TxErr> {
        let h = self.hdr(seq, fl, c.len() as u32, t.pcount());
        put_seg(&mut c, &h).ok_or(TxErr::Failed)?;
        set_gso(&mut c, t);
        self.tx(c, out)
    }

    /// A pure ACK of everything received (also the RFC 5961 challenge ACK)
    pub(super) fn send_ack(&mut self, out: &mut Out) {
        // Linux __tcp_send_ack: "If we have been reset, we may not send
        // again" (a reader may still empty the receive queue)
        if self.state == TcpState::Closed {
            return;
        }
        let _ = self.send_ctl(self.acceptable_seq(), flags::ACK, out);
    }

    /// The sequence number of a segment without data (Linux
    /// tcp_acceptable_seq): SND.NXT, or the window's end when the peer
    /// shrank it below by more than the window scale's rounding, so it
    /// is not dropped as out of window
    pub(super) fn acceptable_seq(&self) -> Seq {
        let end = self.snd_una + self.snd_wnd;
        let over = self.snd_nxt.distance(end);
        if end.after_eq(self.snd_nxt) || (self.wscale_ok && over < 1 << self.snd_wscale) {
            self.snd_nxt
        } else {
            end
        }
    }

    /// Cut the sent skb at `seq` after `len` bytes (Linux tcp_fragment,
    /// TCP_FRAG_IN_RTX_QUEUE): the rest keeps its tags and send time,
    /// both are segmented at `mss` and the packet counts follow; false
    /// without memory
    pub(super) fn rtx_fragment(&mut self, seq: Seq, len: usize, mss: u32) -> bool {
        let gfp = Gfp::ATOMIC;
        let Some(Some((mut rest, old, p1, tags))) = self.rtx_with(seq, |s| {
            let old = s.tcp().pcount();
            let rest = fragment(s, len, gfp)?;
            let (p1, g1) = tso_segs(s.len(), mss);
            s.tcp_mut().set_pcount(p1);
            s.tcp_mut().set_gso_size(g1);
            Some((rest, old, p1, s.tcp().sacked))
        }) else {
            return false;
        };
        let (p2, g2) = tso_segs(rest.len(), mss);
        rest.tcp_mut().set_pcount(p2);
        rest.tcp_mut().set_gso_size(g2);
        let diff = old as i32 - p1 as i32 - p2 as i32;
        if diff != 0 && self.snd_max.after_eq(rest.tcp().end_seq) {
            self.adjust_pcount(tags, diff);
        }
        self.wmem_queued += HEAD_TRUESIZE;
        let cut = rest.tcp().seq;
        self.rtx
            .insert_by(rest, |a, b| a.tcp().seq.before(b.tcp().seq));
        self.sent_add_after(seq, cut);
        true
    }

    /// Drop the first `n` bytes of the sent skb at `seq` (Linux
    /// tcp_trim_head): its seq moves, its truesize and the queue's
    /// shrink by them, the references to it follow, an skb of several
    /// segments is segmented again; returns the packets it no longer
    /// counts (its caller accounts for them), None without memory
    /// (skb_unclone: a copy on its way shares the fragments)
    pub(super) fn rtx_trim_head(&mut self, seq: Seq, n: usize) -> Option<u32> {
        let (new, diff, k) = self.rtx_with(seq, |s| {
            let k = n.min(s.len());
            if !s.eat(k) {
                return None;
            }
            s.set_truesize(s.truesize().saturating_sub(k));
            let old = s.tcp().pcount();
            if old > 1 {
                let (p, g) = tso_segs(s.len(), s.tcp().gso_size());
                s.tcp_mut().set_pcount(p);
                s.tcp_mut().set_gso_size(g);
            }
            let t = s.tcp_mut();
            t.seq += k as u32;
            Some((t.seq, old - t.pcount(), k))
        })??;
        self.wmem_queued = self.wmem_queued.saturating_sub(k);
        self.sent_moved(new);
        if self.highest_sack == Some(seq) {
            self.highest_sack = Some(new);
        }
        if self.rtx_hint == Some(seq) {
            self.rtx_hint = Some(new);
        }
        Some(diff)
    }

    /// Merge the skb after the one at `seq` into it (Linux
    /// tcp_collapse_retrans): its data with their truesize (skb_shift),
    /// FIN and PSH move over and it goes, one packet less out; false if
    /// it cannot take its fragments
    fn collapse_retrans(&mut self, seq: Seq) -> bool {
        let mut c = self.rtx.cursor_floor_mut(|s| s.tcp().seq.before_eq(seq));
        c.move_next();
        let Some(mut next) = c.remove_current() else {
            return false;
        };
        let len = next.len();
        let mut d = next.take_bytes();
        let moved = self.rtx_with(seq, |h| h.shift(&mut d, len)) == Some(true);
        next.set_bytes(d);
        if !moved {
            self.rtx
                .insert_by(next, |a, b| a.tcp().seq.before(b.tcp().seq));
            return false;
        }
        let nt = next.tcp();
        self.sent_gone(next.sent.take());
        self.rtx_with(seq, |h| {
            h.set_truesize(h.truesize() + len);
            let t = h.tcp_mut();
            t.end_seq = nt.end_seq;
            t.flags |= nt.flags & (flags::FIN | flags::PSH);
            t.sacked |= nt.sacked & tag::EVER_RETRANS;
        });
        if self.highest_sack == Some(nt.seq) {
            self.highest_sack = Some(seq);
        }
        if self.rtx_hint == Some(nt.seq) {
            self.rtx_hint = Some(seq);
        }
        self.adjust_pcount(nt.sacked, nt.pcount() as i32);
        next.set_truesize(next.truesize().saturating_sub(len));
        self.wmem_free(next);
        true
    }

    /// Merge the skbs after the one at `seq` into it while they fit in
    /// `space` bytes and the peer's window (Linux
    /// tcp_retrans_try_collapse with tcp_can_collapse: one segment, not
    /// SACKed; nothing goes after a FIN)
    fn retrans_try_collapse(&mut self, seq: Seq, space: i64) {
        let can = |s: &SkBuff| s.tcp().pcount() <= 1 && s.tcp().sacked & tag::SACKED_ACKED == 0;
        let Some(len) = self.rtx_with(seq, |s| s.len()) else {
            return;
        };
        let mut space = space - len as i64;
        let wnd_end = self.snd_una + self.snd_wnd;
        loop {
            if self.rtx_with(seq, |s| can(s) && !s.tcp().has(flags::FIN)) != Some(true) {
                return;
            }
            let Some(nseq) = self.rtx_next(seq) else {
                return;
            };
            let Some((ok, nlen, nend)) =
                self.rtx_with(nseq, |s| (can(s), s.len(), s.tcp().end_seq))
            else {
                return;
            };
            if !ok {
                return;
            }
            space -= nlen as i64;
            if space < 0 || nend.after(wnd_end) || !self.collapse_retrans(seq) {
                return;
            }
        }
    }

    /// Send the sent skb at `seq` again, up to `segs` segments of it
    /// (Linux __tcp_retransmit_skb: an acknowledged head is trimmed, an
    /// skb beyond a shrunk window waits unless it heads the queue,
    /// longer ones are cut, shorter ones merged with the next). Returns
    /// the seq it went out at
    pub(super) fn retransmit_raw(
        &mut self,
        seq: Seq,
        segs: u32,
        out: &mut Out,
    ) -> Result<Seq, TxErr> {
        const NO: TxErr = TxErr::Failed;
        // "Inconclusive MTU probe"
        self.mtup.probe = None;
        if self.in_host_queue(seq, out) {
            return Err(NO);
        }
        let mut seq = seq;
        let range = self.rtx_with(seq, |s| (s.tcp().seq, s.tcp().end_seq));
        let (start, end) = range.ok_or(NO)?;
        if start.before(self.snd_una) {
            if end.before(self.snd_una) {
                return Err(NO);
            }
            self.rtx_trim_head(seq, self.snd_una.distance(start) as usize)
                .ok_or(NO)?;
            seq = self.snd_una;
        }
        let cur_mss = self.cur_mss();
        let wnd_end = self.snd_una + self.snd_wnd;
        let mut avail = i64::from(wnd_end.diff(seq));
        if avail <= 0 {
            if seq != self.snd_una {
                return Err(NO);
            }
            avail = i64::from(cur_mss);
        }
        let mut len = i64::from(cur_mss) * i64::from(segs.max(1));
        if len > avail {
            len = avail / i64::from(cur_mss) * i64::from(cur_mss);
            if len == 0 {
                len = avail;
            }
        }
        let skb_len = self.rtx_with(seq, |s| s.len()).ok_or(NO)? as i64;
        if skb_len > len {
            if !self.rtx_fragment(seq, len as usize, cur_mss) {
                return Err(NO);
            }
        } else {
            let cut = self.rtx_with(seq, |s| {
                let old = s.tcp().pcount();
                let (p, g) = tso_segs(s.len(), cur_mss);
                s.tcp_mut().set_pcount(p);
                s.tcp_mut().set_gso_size(g);
                (s.tcp().sacked, old as i32 - p as i32)
            });
            let (tags, diff) = cut.ok_or(NO)?;
            if diff != 0 {
                self.adjust_pcount(tags, diff);
            }
            let avail = avail.min(i64::from(cur_mss));
            if skb_len < avail {
                self.retrans_try_collapse(seq, avail);
            }
        }
        let gfp = out.gfp;
        let copy = self.rtx_with(seq, |s| (s.tx_clone(gfp), s.tcp(), s.len()));
        let (clone, t, n) = copy.ok_or(NO)?;
        let fl = flags::ACK | (t.flags & (flags::FIN | flags::PSH));
        let pc = t.pcount();
        self.tcp_add(TCP_MIB_RETRANSSEGS, u64::from(pc));
        self.stats.total_retrans = self.stats.total_retrans.wrapping_add(pc);
        self.stats.bytes_retrans += n as u64;
        let r = match clone {
            Some(c) => self.send_clone(c, &t, seq, fl, out),
            None => Err(NO),
        };
        if r.is_err() {
            self.net_add(LINUX_MIB_TCPRETRANSFAIL, u64::from(pc));
        }
        let (delivered, stamp, ns) = (self.delivered, self.tcp_mstamp.max(1), self.tcp_clock_cache);
        self.rtx_with(seq, |s| {
            let t = s.tcp_mut();
            // Sent or not: "To avoid taking spuriously low RTT samples
            // based on a timestamp for a transmit that never happened"
            t.sacked |= tag::EVER_RETRANS;
            if r.is_ok() {
                t.tx_delivered = delivered;
                t.tx_delivered_mstamp = stamp;
                s.tstamp = ns as i64;
            }
        });
        if r.is_ok() {
            self.sent_move_tail(seq);
        }
        r.map(|()| seq)
    }

    /// Linux tcp_retransmit_skb: `retransmit_raw`, then the skb is a
    /// retransmission in flight; the first (attempted) retransmission of
    /// an episode stamps it (retrans_stamp: the skb's send time after the
    /// attempt) and each one
    /// counts towards undo. Returns the seq it went out at.
    pub(super) fn retransmit_skb(
        &mut self,
        seq: Seq,
        segs: u32,
        now: u64,
        out: &mut Out,
    ) -> Result<Seq, TxErr> {
        let segs = if self.snd_una != self.snd_up { 1 } else { segs };
        let r = self.retransmit_raw(seq, segs, out);
        let at = r.unwrap_or(seq);
        let sent = r.is_ok();
        let (tags, pc) = self
            .rtx_with(at, |s| {
                let old = s.tcp().sacked;
                if sent {
                    s.tcp_mut().sacked |= tag::RETRANS;
                }
                (old, s.tcp().pcount())
            })
            .unwrap_or((tag::SACKED_RETRANS, 1));
        if sent && tags & tag::SACKED_RETRANS == 0 {
            self.retrans_out += pc;
        }
        if self.rtx_stamp.is_none() {
            let sent = self.rtx_with(at, |s| skb_mstamp_us(s) / 1000);
            self.rtx_stamp = Some(sent.unwrap_or(now));
        }
        if self.undo_retrans < 0 {
            self.undo_retrans = 0;
        }
        self.undo_retrans += pc as i32;
        r
    }

    /// Linux tcp_xmit_retransmit_queue: resend what is marked lost and
    /// not retransmitted yet, oldest first, while the window allows
    pub(super) fn xmit_retransmit_queue(&mut self, out: &mut Out) {
        if self.packets_out == 0 || self.handshake.syn_unacked {
            return;
        }
        let now = self.clock;
        let head = self.rtx_head();
        let start = match self.rtx_hint {
            Some(h) => {
                let c = self.rtx.cursor_floor_mut(|s| s.tcp().seq.before_eq(h));
                c.current().map(|s| s.tcp().seq).or(head)
            }
            None => head,
        };
        let max_segs = i64::from(self.tso_autosize(self.cur_mss()));
        let mut hole = false;
        let mut rearm = false;
        let mut cur = start;
        while let Some(seq) = cur {
            if !hole {
                self.rtx_hint = Some(seq);
            }
            let segs = i64::from(self.cong.snd_cwnd()) - i64::from(self.in_flight());
            if segs <= 0 || self.retrans_out >= self.lost_out {
                break;
            }
            let Some(sacked) = self.rtx_with(seq, |s| s.tcp().sacked) else {
                break;
            };
            if sacked & tag::LOST == 0 {
                if !hole && sacked & (tag::SACKED_RETRANS | tag::SACKED_ACKED) == 0 {
                    hole = true;
                }
                cur = self.rtx_next(seq);
                continue;
            }
            let mib = if self.ca_state != CaState::Loss {
                LINUX_MIB_TCPFASTRETRANS
            } else {
                LINUX_MIB_TCPSLOWSTARTRETRANS
            };
            if sacked & (tag::SACKED_ACKED | tag::SACKED_RETRANS) != 0 {
                cur = self.rtx_next(seq);
                continue;
            }
            let truesize = self.rtx_with(seq, |s| s.truesize()).unwrap_or(0);
            if self.small_queue(truesize, 1, out) {
                break;
            }
            // "In case tcp_shift_skb_data() have aggregated large skbs, we
            // need to make sure not sending too big TSO packets"
            let segs = segs.min(max_segs) as u32;
            let Ok(at) = self.retransmit_skb(seq, segs, now, out) else {
                break;
            };
            let pc = self.rtx_with(at, |s| s.tcp().pcount()).unwrap_or(1);
            self.net_add(mib, u64::from(pc));
            if self.in_cwnd_reduction() {
                self.prr_out += pc;
            }
            if Some(at) == self.rtx_head() && self.live.tmr.get().is_none_or(|t| t.0 != Tmr::Reo) {
                rearm = true;
            }
            cur = self.rtx_next(at);
        }
        if rearm {
            self.arm_rtx(now);
        }
    }

    /// Zero-window or keepalive probe: an old sequence number that the
    /// peer answers with an ACK carrying its window (Linux
    /// tcp_xmit_probe_skb), counted in `mib` (TCPWinProbe or
    /// TCPKeepAlive)
    fn send_probe(&mut self, mib: usize, out: &mut Out) -> Result<(), TxErr> {
        self.net_stat(mib);
        self.send_ctl(self.snd_una - 1, flags::ACK, out)
    }

    /// Make the peer answer: one segment of what waits if the window
    /// takes some of it, else a probe counted in `mib` (Linux
    /// tcp_write_wakeup)
    pub(super) fn write_wakeup(
        &mut self,
        now: u64,
        mib: usize,
        out: &mut Out,
    ) -> Result<(), TxErr> {
        if self.may_send() && self.send_head() && self.window() != 0 {
            return self.xmit_inner(now, Push::Force, false, out);
        }
        self.send_probe(mib, out)
    }

    /// Something to send and nothing in flight, yet nothing went out
    /// (zero window, a partial segment held by cork/Nagle, or no
    /// memory): arm the probe timer (Linux tcp_check_probe_timer)
    pub(super) fn check_persist(&mut self, now: u64) {
        if self.may_send()
            && self.send_head()
            && self.snd_una == self.snd_max
            && self.live.tmr.get().is_none()
        {
            let t = self.rto_cur().max(RTO_MIN);
            self.live.tmr.set(Some((Tmr::Probe, now + t)));
        }
    }
}

/// RST answering segment `s` that has no connection (RFC 9293 3.10.7.1,
/// Linux tcp_v4_send_reset): seq = its ACK if any, else ACK its end
pub fn reset_for(s: &SegIn) -> Option<Seg> {
    if s.has(flags::RST) {
        return None;
    }
    let mut r = if s.has(flags::ACK) {
        Seg {
            seq: s.ack,
            flags: flags::RST,
            ..Default::default()
        }
    } else {
        Seg {
            seq: Seq::ZERO,
            ack: s.seq + s.seq_len(),
            flags: flags::RST | flags::ACK,
            ..Default::default()
        }
    };
    r.set_len(0);
    Some(r)
}

/// Internet checksum of a TCP segment with the IPv4 pseudo header
pub fn checksum(saddr: Ipv4Addr, daddr: Ipv4Addr, seg: View<'_>) -> u16 {
    let init = ipv4::pseudo_header_checksum(saddr, daddr, IPPROTO_TCP, seg.len() as u16);
    finish(init, csum_view(seg))
}

/// Endpoints of a segment on the wire (IPv4 or IPv6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Tuple {
    pub laddr: IpAddr,
    pub lport: u16,
    pub raddr: IpAddr,
    pub rport: u16,
}

impl Tuple {
    #[inline]
    pub const fn v4(laddr: Ipv4Addr, lport: u16, raddr: Ipv4Addr, rport: u16) -> Self {
        Self {
            laddr: IpAddr::V4(laddr),
            lport,
            raddr: IpAddr::V4(raddr),
            rport,
        }
    }

    #[inline]
    pub const fn v6(laddr: Ipv6Addr, lport: u16, raddr: Ipv6Addr, rport: u16) -> Self {
        Self {
            laddr: IpAddr::V6(laddr),
            lport,
            raddr: IpAddr::V6(raddr),
            rport,
        }
    }

    #[inline]
    pub const fn family(&self) -> Family {
        self.laddr.family()
    }

    #[inline]
    pub const fn v4_addrs(&self) -> Option<(Ipv4Addr, Ipv4Addr)> {
        match (self.laddr, self.raddr) {
            (IpAddr::V4(l), IpAddr::V4(r)) => Some((l, r)),
            _ => None,
        }
    }

    #[inline]
    pub const fn v6_addrs(&self) -> Option<(Ipv6Addr, Ipv6Addr)> {
        match (self.laddr, self.raddr) {
            (IpAddr::V6(l), IpAddr::V6(r)) => Some((l, r)),
            _ => None,
        }
    }

    /// Normalize IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to `IpAddr::V4`
    /// so dual-stack `IPV6_MAPPED` connections share the IPv4 `ehash` keyspace
    /// with wire IPv4 packets.
    #[inline]
    pub fn canonical(self) -> Self {
        let norm = |a: IpAddr| match a {
            IpAddr::V6(v6) => IpAddr::from_v4_mapped(v6),
            IpAddr::V4(_) => a,
        };
        Self {
            laddr: norm(self.laddr),
            lport: self.lport,
            raddr: norm(self.raddr),
            rport: self.rport,
        }
    }
}

/// The header of `h` into `b` (options in Linux's order and padding,
/// tcp_options_write: MSS, NOP NOP TS (SACK PERM TS when both), NOP NOP
/// SACK_PERM without TS, NOP WS, NOP NOP SACK and its blocks), checksum
/// 0; its length
fn put_hdr(h: &Seg, b: &mut [u8; HLEN_MAX]) -> usize {
    b[0..2].copy_from_slice(&h.sport.to_be_bytes());
    b[2..4].copy_from_slice(&h.dport.to_be_bytes());
    b[4..8].copy_from_slice(&h.seq.to_be_bytes());
    b[8..12].copy_from_slice(&h.ack.to_be_bytes());
    b[12..14].copy_from_slice(&[0, h.flags]);
    b[14..16].copy_from_slice(&h.wnd.to_be_bytes());
    b[16..18].fill(0);
    b[18..20].copy_from_slice(&h.urg_ptr.to_be_bytes());
    let mut n = HLEN;
    if let Some(m) = h.mss {
        b[n..n + 2].copy_from_slice(&[OPT_MSS, 4]);
        b[n + 2..n + 4].copy_from_slice(&m.to_be_bytes());
        n += 4;
    }
    let mut sack_perm = h.sack_perm;
    if let Some((v, e)) = h.ts {
        let lead = if sack_perm {
            sack_perm = false;
            [OPT_SACK_PERM, 2]
        } else {
            [OPT_NOP, OPT_NOP]
        };
        b[n..n + 2].copy_from_slice(&lead);
        b[n + 2..n + 4].copy_from_slice(&[OPT_TS, 10]);
        b[n + 4..n + 8].copy_from_slice(&v.to_be_bytes());
        b[n + 8..n + 12].copy_from_slice(&e.to_be_bytes());
        n += 12;
    }
    if sack_perm {
        b[n..n + 4].copy_from_slice(&[OPT_NOP, OPT_NOP, OPT_SACK_PERM, 2]);
        n += 4;
    }
    if let Some(w) = h.ws {
        b[n..n + 4].copy_from_slice(&[OPT_NOP, OPT_WS, 3, w]);
        n += 4;
    }
    let blocks = h.sack.blocks();
    if !blocks.is_empty() {
        let len = (SACK_BASE - 2 + SACK_PERBLOCK * blocks.len() as u32) as u8;
        b[n..n + 4].copy_from_slice(&[OPT_NOP, OPT_NOP, OPT_SACK, len]);
        n += 4;
        for &(start, end) in blocks {
            b[n..n + 4].copy_from_slice(&start.to_be_bytes());
            b[n + 4..n + 8].copy_from_slice(&end.to_be_bytes());
            n += 8;
        }
    }
    if let Some(f) = h.foc {
        n += put_foc(&f, &mut b[n..]);
    }
    b[12] = ((n / 4) as u8) << 4;
    n
}

/// A Fast Open option into `b`, NOP-padded to a word (Linux
/// tcp_options_write's OPTION_FAST_OPEN_COOKIE); its length
fn put_foc(f: &Foc, b: &mut [u8]) -> usize {
    let n = usize::from(f.len.min(16));
    let (len, at) = if f.exp {
        let len = 4 + n;
        b[..2].copy_from_slice(&[OPT_EXP, len as u8]);
        b[2..4].copy_from_slice(&FASTOPEN_MAGIC.to_be_bytes());
        (len, 4)
    } else {
        let len = 2 + n;
        b[..2].copy_from_slice(&[OPT_FASTOPEN, len as u8]);
        (len, 2)
    };
    b[at..at + n].copy_from_slice(&f.val[..n]);
    if len & 3 == 2 {
        b[len..len + 2].copy_from_slice(&[OPT_NOP, OPT_NOP]);
    }
    (len + 3) & !3
}

/// Linux tcp_parse_fastopen_option: on a SYN, an even cookie length of
/// 0 (a request) or 4..=16
fn parse_foc(c: &[u8], exp: bool) -> Option<Foc> {
    if c.len() & 1 != 0 || !(c.is_empty() || (4..=16).contains(&c.len())) {
        return None;
    }
    let mut f = Foc {
        len: c.len() as u8,
        exp,
        ..Foc::default()
    };
    f.val[..c.len()].copy_from_slice(c);
    Some(f)
}

/// The length of `h`'s header on the wire, options included
#[cfg(test)]
pub(super) fn hdr_len(h: &Seg) -> usize {
    put_hdr(h, &mut [0u8; HLEN_MAX])
}

/// Put the TCP header of `h` before `skb`'s payload (Linux
/// tcp_transmit_skb's skb_push and header write; the ports and checksum
/// come with the addresses, [`finish_hdr`]); None if the headroom is
/// short
pub fn put_seg(skb: &mut SkBuff, h: &Seg) -> Option<()> {
    let mut b = [0u8; HLEN_MAX];
    let n = put_hdr(h, &mut b);
    skb.push(n)?.copy_from_slice(&b[..n]);
    Some(())
}

/// A segment's header (at `skb`'s data) from `t.laddr:lport` to
/// `t.raddr:rport`, the checksum left to the device for IPv4 or computed
/// inline for IPv6 (Linux tcp_transmit_skb's th->source / th->dest and
/// __tcp_v4_send_check / __tcp_v6_send_check)
pub fn finish_hdr(skb: &mut SkBuff, t: &Tuple) -> Option<()> {
    let t = t.canonical();
    match (t.laddr, t.raddr) {
        (IpAddr::V4(laddr), IpAddr::V4(raddr)) => {
            let len = skb.len();
            let d = skb.head_mut()?;
            if d.len() < HLEN {
                return None;
            }
            d[0..2].copy_from_slice(&t.lport.to_be_bytes());
            d[2..4].copy_from_slice(&t.rport.to_be_bytes());
            let init = ipv4::pseudo_header_checksum(laddr, raddr, IPPROTO_TCP, len as u16);
            d[16..18].copy_from_slice(&pseudo(init).to_be_bytes());
            skb.csum_partial(16);
            {
                let m = skb.v4_or_init();
                m.saddr = laddr;
                m.daddr = raddr;
            }
            Some(())
        }
        (IpAddr::V6(laddr), IpAddr::V6(raddr)) => finish_hdr6(skb, laddr, t.lport, raddr, t.rport),
        _ => None,
    }
}

/// A header-only segment `h` from `t`, ready for IP (no socket: RSTs
/// for unknown tuples, a listener's stray-ACK reset), its checksum done
/// (Linux ip_send_unicast_reply)
pub fn build(h: &Seg, t: &Tuple, gfp: Gfp) -> Option<Box<SkBuff>> {
    let t = t.canonical();
    let mut skb = SkBuff::alloc_tx(0, gfp)?;
    put_seg(&mut skb, h)?;
    finish_hdr(&mut skb, &t)?;
    if t.family() == Family::Inet {
        skb.checksum_help().then_some(skb)
    } else {
        Some(skb)
    }
}

/// Complete an IPv6 TCP segment header (ports and IPv6 pseudo-header checksum).
pub fn finish_hdr6(
    skb: &mut SkBuff,
    laddr: crate::net::Ipv6Addr,
    lport: u16,
    raddr: crate::net::Ipv6Addr,
    rport: u16,
) -> Option<()> {
    let len = skb.len();
    let d = skb.head_mut()?;
    if d.len() < HLEN {
        return None;
    }
    d[0..2].copy_from_slice(&lport.to_be_bytes());
    d[2..4].copy_from_slice(&rport.to_be_bytes());
    d[16..18].fill(0);
    let init =
        crate::net::inet6::ipv6::pseudo_header_checksum(laddr, raddr, IPPROTO_TCP, len as u32);
    let ck = finish(init, csum_view(skb.view()));
    if let Some(h) = skb.head_mut() {
        h[16..18].copy_from_slice(&ck.to_be_bytes());
    }
    Some(())
}

/// Parse a received segment, its whole header in the linear part
pub fn parse_skb(skb: &SkBuff) -> Option<(Seg, usize)> {
    let (mut s, doff) = parse(skb.head())?;
    s.set_len((skb.len() - doff) as u32);
    Some((s, doff))
}

/// Parse a received segment (`b` = TCP header onwards, checksum already
/// verified): its header with ports and sequence space, and the header
/// length
pub fn parse(b: &[u8]) -> Option<(Seg, usize)> {
    if b.len() < HLEN {
        return None;
    }
    let doff = ((b[12] >> 4) as usize) * 4;
    if doff < HLEN || doff > b.len() {
        return None;
    }
    let be16 = |i: usize| u16::from_be_bytes([b[i], b[i + 1]]);
    let be32 = |i: usize| u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    let mut s = Seg {
        seq: Seq::new(be32(4)),
        ack: Seq::new(be32(8)),
        flags: b[13] & 0x3f,
        wnd: be16(14),
        urg_ptr: be16(18),
        sport: be16(0),
        dport: be16(2),
        ..Default::default()
    };
    s.set_len((b.len() - doff) as u32);
    parse_opts(&b[HLEN..doff], &mut s);
    Some((s, doff))
}

/// The options of a segment (Linux tcp_parse_options: parsing stops at
/// EOL, a length below 2 or past the header; an MSS of 0 is ignored;
/// MSS, window scale and SACK-permitted count only on a SYN; a scale
/// above 14 is 14; a SACK option needs a whole number of blocks, at
/// most four of them are read). Whether the connection may use them
/// (the sysctls, what was negotiated) the control block decides.
fn parse_opts(mut o: &[u8], s: &mut Seg) {
    let syn = s.has(flags::SYN);
    while let Some(&k) = o.first() {
        match k {
            OPT_EOL => return,
            OPT_NOP => o = &o[1..],
            _ => {
                let Some(&l) = o.get(1) else {
                    return;
                };
                let l = l as usize;
                if l < 2 || l > o.len() {
                    return;
                }
                match (k, l) {
                    (OPT_MSS, 4) if syn => {
                        let m = u16::from_be_bytes([o[2], o[3]]);
                        s.mss = (m != 0).then_some(m);
                    }
                    (OPT_WS, 3) if syn => s.ws = Some(o[2].min(super::cb::MAX_WSCALE)),
                    (OPT_TS, 10) => {
                        let v = u32::from_be_bytes([o[2], o[3], o[4], o[5]]);
                        let e = u32::from_be_bytes([o[6], o[7], o[8], o[9]]);
                        s.ts = Some((v, e));
                    }
                    (OPT_SACK_PERM, 2) if syn => s.sack_perm = true,
                    (OPT_FASTOPEN, _) if syn => s.foc = parse_foc(&o[2..l], false),
                    (OPT_EXP, _)
                        if syn && l >= 4 && u16::from_be_bytes([o[2], o[3]]) == FASTOPEN_MAGIC =>
                    {
                        s.foc = parse_foc(&o[4..l], true)
                    }
                    (OPT_SACK, _)
                        if l >= (SACK_BASE - 2 + SACK_PERBLOCK) as usize
                            && (l - 2).is_multiple_of(SACK_PERBLOCK as usize) =>
                    {
                        s.sack = Sacks::default();
                        for c in o[2..l].as_chunks::<8>().0 {
                            let be =
                                |i: usize| u32::from_be_bytes([c[i], c[i + 1], c[i + 2], c[i + 3]]);
                            if !s.sack.push((Seq::new(be(0)), Seq::new(be(4)))) {
                                break;
                            }
                        }
                    }
                    _ => {}
                }
                o = &o[l..];
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(o: &[u8], syn: bool) -> Seg {
        let mut s = Seg {
            flags: if syn { flags::SYN } else { flags::ACK },
            ..Default::default()
        };
        parse_opts(o, &mut s);
        s
    }

    #[test]
    fn header_bounds() {
        let mut h = [0u8; 24];
        h[13] = flags::SYN;
        // doff 4 words: below the minimum
        h[12] = 0x40;
        assert!(parse(&h).is_none());
        // doff 28 bytes > segment
        h[12] = 0x70;
        assert!(parse(&h).is_none());
        h[12] = 0x60;
        h[20..24].copy_from_slice(&[2, 4, 0, 0]);
        let (s, doff) = parse(&h).unwrap();
        assert_eq!((s.mss, s.data_len(), doff), (None, 0, 24));
        h[22..24].copy_from_slice(&[0x05, 0xb4]);
        assert_eq!(parse(&h).unwrap().0.mss, Some(1460));
        // An option running past the header is not read
        h[20..24].copy_from_slice(&[1, 2, 4, 5]);
        assert_eq!(parse(&h[..24]).unwrap().0.mss, None);
        assert!(parse(&h[..19]).is_none());
    }

    #[test]
    fn options() {
        let m = |o: &[u8]| opts(o, true).mss;
        assert_eq!(m(&[1, 1, 2, 4, 0x05, 0xb4]), Some(1460));
        assert_eq!(m(&[3, 3, 7, 2, 4, 0x02, 0x18]), Some(536));
        assert_eq!(m(&[0, 2, 4, 1, 1]), None);
        assert_eq!(m(&[2, 9, 0]), None);
        assert_eq!(m(&[8, 0]), None);
        assert_eq!(m(&[8, 1, 2, 4, 5, 0]), None);
        assert_eq!(m(&[2, 4, 5]), None);
        // MSS and window scale only on a SYN; scale capped at 14
        assert_eq!(opts(&[2, 4, 0x05, 0xb4], false).mss, None);
        assert_eq!(opts(&[1, 3, 3, 7], true).ws, Some(7));
        assert_eq!(opts(&[1, 3, 3, 30], true).ws, Some(14));
        assert_eq!(opts(&[1, 3, 3, 7], false).ws, None);
        let ts = [1, 1, 8, 10, 0, 0, 1, 2, 0, 0, 3, 4];
        assert_eq!(opts(&ts, false).ts, Some((0x102, 0x304)));
        // A truncated timestamp is ignored
        assert_eq!(opts(&ts[..11], false).ts, None);
    }

    #[test]
    fn syn_options_on_wire() {
        let seg = Seg {
            seq: Seq::new(1),
            flags: flags::SYN,
            wnd: 65535,
            mss: Some(1460),
            ws: Some(7),
            ts: Some((0x11223344, 0)),
            ..Default::default()
        };
        let t = Tuple::default();
        let skb = build(&seg, &t, Gfp::KERNEL).unwrap();
        let b = skb.data();
        assert_eq!(b.len(), 40);
        assert_eq!(b[12] >> 4, 10);
        assert_eq!(
            &b[20..40],
            &[
                2, 4, 5, 0xb4, 1, 1, 8, 10, 0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0, 1, 3, 3, 7
            ]
        );
        let (s, _) = parse(b).unwrap();
        assert_eq!(
            (s.mss, s.ws, s.ts),
            (Some(1460), Some(7), Some((0x11223344, 0)))
        );
    }

    /// SACK_PERM rides in the timestamp's NOPs, or has its own word;
    /// SACK blocks follow NOP NOP (Linux tcp_options_write)
    #[test]
    fn sack_options_on_wire() {
        let t = Tuple::default();
        let mut seg = Seg {
            seq: Seq::new(1),
            flags: flags::SYN,
            mss: Some(1460),
            ws: Some(7),
            ts: Some((5, 0)),
            sack_perm: true,
            ..Default::default()
        };
        let skb = build(&seg, &t, Gfp::KERNEL).unwrap();
        assert_eq!(
            &skb.data()[20..40],
            &[
                2, 4, 5, 0xb4, 4, 2, 8, 10, 0, 0, 0, 5, 0, 0, 0, 0, 1, 3, 3, 7
            ]
        );
        assert!(parse(skb.data()).unwrap().0.sack_perm);
        seg.ts = None;
        let skb = build(&seg, &t, Gfp::KERNEL).unwrap();
        assert_eq!(
            &skb.data()[20..32],
            &[2, 4, 5, 0xb4, 1, 1, 4, 2, 1, 3, 3, 7]
        );
        assert!(parse(skb.data()).unwrap().0.sack_perm);
        let mut a = Seg {
            seq: Seq::new(9),
            flags: flags::ACK,
            ts: Some((1, 2)),
            ..Default::default()
        };
        a.sack.push((Seq::new(100), Seq::new(200)));
        a.sack.push((Seq::new(300), Seq::new(400)));
        let skb = build(&a, &t, Gfp::KERNEL).unwrap();
        let b = skb.data();
        assert_eq!(b.len(), 20 + 12 + 4 + 16);
        assert_eq!(&b[32..36], &[1, 1, 5, 18]);
        let (s, _) = parse(b).unwrap();
        assert_eq!(
            s.sack.blocks(),
            &[
                (Seq::new(100), Seq::new(200)),
                (Seq::new(300), Seq::new(400))
            ]
        );
        assert!(!s.sack_perm);
    }

    #[test]
    fn sack_option_parsing() {
        let blk = |v: u32| v.to_be_bytes();
        let mut o = alloc::vec![1, 1, 5, 10];
        o.extend_from_slice(&blk(7));
        o.extend_from_slice(&blk(9));
        assert_eq!(opts(&o, false).sack.blocks(), &[(Seq::new(7), Seq::new(9))]);
        // A length that is not a whole number of blocks is ignored
        let mut bad = alloc::vec![5, 9];
        bad.extend_from_slice(&[0; 7]);
        assert_eq!(opts(&bad, false).sack.n, 0);
        // SACK_PERM counts only on a SYN
        assert!(opts(&[4, 2], true).sack_perm);
        assert!(!opts(&[4, 2], false).sack_perm);
    }

    #[test]
    fn reset_rules() {
        let mut s = Seg {
            seq: Seq::new(100),
            ack: Seq::new(7),
            flags: flags::SYN,
            ..Default::default()
        };
        s.set_len(3);
        let r = reset_for(&s).unwrap();
        assert_eq!(
            (r.seq, r.ack, r.flags),
            (Seq::ZERO, Seq::new(104), flags::RST | flags::ACK)
        );
        let a = Seg {
            flags: flags::ACK,
            ..s
        };
        let r = reset_for(&a).unwrap();
        assert_eq!((r.seq, r.flags), (Seq::new(7), flags::RST));
        let rst = Seg {
            flags: flags::RST,
            ..s
        };
        assert!(reset_for(&rst).is_none());
    }

    /// tcp_fragment: the rest takes the end, the FIN and PSH
    #[test]
    fn fragment_moves_the_tail() {
        let mut pf = crate::mm::alloc::page_frag::PageFrag::new();
        pf.refill(Gfp::KERNEL).unwrap();
        let f: Result<_, ()> = pf.fill(10, |b| {
            b.copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
            Ok(10)
        });
        let mut skb = stream_alloc(Gfp::KERNEL).unwrap();
        assert!(skb.add_frag(f.unwrap().unwrap(), Gfp::KERNEL).is_ok());
        skb.set_truesize(HEAD_TRUESIZE + 10);
        // A transmitted copy shares the bytes and keeps its own list
        let sent = skb.share_frags(Gfp::KERNEL).unwrap();
        skb.tcp_mut().seq = Seq::new(100);
        skb.tcp_mut().flags = flags::ACK | flags::PSH | flags::FIN;
        skb.tcp_mut().end_seq = Seq::new(111);
        let rest = fragment(&mut skb, 4, Gfp::KERNEL).unwrap();
        assert_eq!(
            (skb.view().bytes(0), skb.tcp().seq, skb.tcp().end_seq),
            (Some([1, 2, 3, 4]), Seq::new(100), Seq::new(104))
        );
        assert_eq!(skb.tcp().flags, flags::ACK);
        assert_eq!(
            (rest.view().bytes(0), rest.tcp().seq, rest.tcp().end_seq),
            (Some([5, 6, 7, 8, 9, 10]), Seq::new(104), Seq::new(111))
        );
        assert_eq!((skb.len(), rest.len(), sent.len()), (4, 6, 10));
        assert_eq!(
            (skb.truesize(), rest.truesize()),
            (HEAD_TRUESIZE + 4, HEAD_TRUESIZE + 6)
        );
        assert_eq!(sent.view().bytes(3), Some([4, 5]));
        assert!(rest.tcp().has(flags::FIN | flags::PSH));
    }
}
