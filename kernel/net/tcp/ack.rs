//! Delayed ACKs (RFC 1122 4.2.3.2, RFC 5681 4.2; Linux icsk_ack,
//! tcp_event_data_recv, __tcp_ack_snd_check, tcp_send_delayed_ack,
//! tcp_delack_timer_handler), I/O-free
//!
//! In-order data is acknowledged at once when more than one full
//! segment is unacknowledged, in quickack mode (the start of a
//! connection and after idle gaps: up to 16 ACKs), or when out-of-order
//! data is held; otherwise the ACK waits up to the adaptive ATO (40 ms
//! minimum, at most 200 ms / 500 ms, bounded by the smoothed RTT) for a
//! data segment to piggyback on. Interactive ("pingpong") connections
//! delay ACKs even in quickack mode; a FIN in ESTABLISHED makes the
//! connection one, so its ACK may ride on our reply or FIN.
//! Duplicates, FINs after our own and window-edge trims are
//! acknowledged immediately (`ack_now`); so are the first out-of-order
//! segments after a hole, then one ACK stands for many of them (SACK
//! compression, at most a millisecond of them).

use super::cb::{Out, TcpCb, TcpState};
use super::flags;
use crate::net::mib::LINUX_MIB_TCPACKCOMPRESSED;

/// Linux TCP_ATO_MIN / TCP_DELACK_MIN / TCP_DELACK_MAX (ms)
pub const ATO_MIN: u64 = 40;
pub const DELACK_MAX: u64 = 200;
/// A delayed ACK goes before the peer's smallest RTO (Linux
/// tcp_delack_max: tcp_rto_min less a tick)
const DELACK_CAP: u64 = super::cb::RTO_MIN - 1;
/// Linux TCP_MAX_QUICKACKS
pub const MAX_QUICKACKS: u32 = 16;
/// Smallest rcv_mss estimate (Linux TCP_MIN_MSS)
const MIN_MSS: u32 = 88;
/// Linux TCP_MSS_DEFAULT
const MSS_DEFAULT: u32 = 536;

/// A data segment received, as [`TcpCb::data_recv`] measures it
#[derive(Clone, Copy, Debug)]
pub(super) struct SegLen {
    /// Payload bytes
    pub len: u32,
    /// Those of one of its packets (Linux gso_size, or all)
    pub seg: u32,
    /// TCP header bytes, options included
    pub hlen: u32,
    /// Less the head of one whose data are in fragments
    pub truesize: u32,
    /// Linux TCPHDR_* flags
    pub flags: u8,
}

impl SegLen {
    /// `skb`'s, its header pulled
    pub fn of(skb: &crate::net::skb::SkBuff) -> Self {
        let len = skb.len() as u32;
        Self {
            len,
            seg: if skb.gso.is_gso() {
                u32::from(skb.gso.size)
            } else {
                len
            },
            hlen: u32::from(skb.tcp().doff) * 4,
            truesize: skb.paged_truesize() as u32,
            flags: skb.tcp().flags,
        }
    }
}

/// Delayed ACK state (Linux inet_connection_sock.icsk_ack); `quick`,
/// `pingpong` and `ato`, which /proc/net/tcp reads, are in `cb::Live`
#[derive(Clone, Debug, Default)]
pub struct Dack {
    /// An ACK is owed for received data
    pub pending: bool,
    /// A segment shorter than `rcv_mss`, or one with PSH, arrived since
    /// the last ACK (Linux ICSK_ACK_PUSHED)
    pub pushed: bool,
    /// And a shorter one after it (ICSK_ACK_PUSHED2)
    pub pushed2: bool,
    /// The last segment's size if it was shorter than `rcv_mss` but could
    /// be full-sized, else 0
    pub last_seg_size: u32,
    /// When data last arrived
    pub lrcvtime: u64,
    /// Estimated peer MSS
    pub rcv_mss: u32,
    /// Delayed ACK deadline
    pub at: Option<u64>,
    /// ACKs of out-of-order data held back (Linux compressed_ack), and
    /// when one goes for them, ns on the monotonic clock
    pub compressed: u8,
    pub comp_at: Option<u64>,
    /// The duplicate ACKs sent at RCV.NXT `dup_nxt`, up to three (Linux
    /// dup_ack_counter, compressed_ack_rcv_nxt)
    pub dups: u8,
    pub dup_nxt: u32,
}

impl Dack {
    /// Linux tcp_initialize_rcv_mss
    pub fn init(&mut self, mss: u32, rcv_wnd: u32) {
        self.rcv_mss = mss.min(rcv_wnd / 2).clamp(MIN_MSS, 536);
    }
}

impl TcpCb {
    /// Linux tcp_incr_quickack
    fn incr_quickack(&mut self, max: u32) {
        let q = (self.rcv_wnd_adv() / (2 * self.dack.rcv_mss.max(1))).max(2);
        self.live.quick.set(self.live.quick.get().max(q.min(max)));
    }

    /// Linux tcp_enter_quickack_mode
    pub(super) fn enter_quickack(&mut self) {
        self.incr_quickack(MAX_QUICKACKS);
        self.live.pingpong.set(false);
        self.live.ato.set(ATO_MIN);
    }

    fn in_quickack(&self) -> bool {
        self.live.quick.get() > 0 && !self.live.pingpong.get()
    }

    /// In-order data of `len` bytes in an skb of `truesize` arrived
    /// (Linux tcp_event_data_recv): owe an ACK, measure the segment,
    /// adapt the ATO, maybe grow the window
    pub(super) fn data_recv(&mut self, seg: SegLen, now: u64) {
        self.dack.pending = true;
        self.measure_rcv_mss(seg);
        self.rcv_rtt_measure();
        let ato = self.live.ato.get();
        let rto = self.live.rto.get();
        if ato == 0 {
            // The first data: start in quickack mode
            self.live.ato.set(ATO_MIN);
            self.incr_quickack(MAX_QUICKACKS);
        } else {
            let m = now.saturating_sub(self.dack.lrcvtime);
            if m <= ATO_MIN / 2 {
                self.live.ato.set(ato / 2 + ATO_MIN / 2);
            } else if m < ato {
                self.live.ato.set((ato / 2 + m).min(rto));
            } else if m > rto {
                // A long gap: the sender restarts, ACK quickly
                self.incr_quickack(MAX_QUICKACKS);
            }
        }
        self.dack.lrcvtime = now;
        self.stats.last_data_recv = now;
        self.data_grow(seg.len, seg.truesize);
    }

    /// Linux tcp_measure_rcv_mss: estimate the peer's MSS; when the
    /// estimate changes, measure the payload share of truesize and what
    /// window the buffer holds then
    fn measure_rcv_mss(&mut self, seg: SegLen) {
        let mut len = seg.seg;
        let lss = core::mem::take(&mut self.dack.last_seg_size);
        if len >= self.dack.rcv_mss {
            if len != self.dack.rcv_mss {
                let r = (u64::from(seg.len) << 8) / u64::from(seg.truesize.max(1));
                let r = r.clamp(1, 255) as u8;
                if r != core::mem::replace(&mut self.scaling_ratio, r) {
                    self.scaling_ratio_changed();
                }
            }
            self.dack.rcv_mss = len.min(self.adv_mss).max(MIN_MSS);
            // Likely the end of a write, whose sender may wait for the
            // ACK: the reader that takes it all sends one
            if seg.flags & flags::PSH != 0 {
                self.dack.pushed = true;
            }
            return;
        }
        // With its header, since SACK blocks take from the payload. A
        // segment that nothing cut short should be full-sized, also on a
        // link with a small MTU (Linux TCP_REMNANT)
        const REMNANT: u8 = flags::FIN | flags::SYN | flags::PSH | flags::URG;
        len += seg.hlen;
        let hlen = super::output::HLEN as u32;
        if len >= MSS_DEFAULT + hlen || (len >= MIN_MSS + hlen && seg.flags & REMNANT == 0) {
            len = len.saturating_sub(self.tcp_header_len());
            self.dack.last_seg_size = len;
            if len == lss {
                self.dack.rcv_mss = len;
                return;
            }
        }
        self.dack.pushed2 |= self.dack.pushed;
        self.dack.pushed = true;
    }

    /// An ACK went out (Linux tcp_event_ack_sent): nothing owed any more
    pub(super) fn ack_sent(&mut self) {
        let held = core::mem::take(&mut self.dack.compressed);
        self.net_add(LINUX_MIB_TCPACKCOMPRESSED, u64::from(held));
        self.dack.comp_at = None;
        if self.live.quick.get() > 0 && self.dack.pending {
            self.live.quick.set(self.live.quick.get() - 1);
            if self.live.quick.get() == 0 {
                self.live.ato.set(ATO_MIN);
            }
        }
        self.dack.pending = false;
        self.dack.pushed = false;
        self.dack.pushed2 = false;
        self.dack.at = None;
        self.ack_now = false;
        self.ack_nomem = false;
    }

    /// Data went out at `now` (Linux tcp_event_data_sent): a reply
    /// within the ATO of the last data received makes the connection
    /// interactive
    pub(super) fn data_sent(&mut self, now: u64) {
        if self.live.ato.get() != 0 && now.saturating_sub(self.dack.lrcvtime) < self.live.ato.get()
        {
            self.live.pingpong.set(true);
        }
    }

    /// After input, with no data segment carrying the ACK: send it now
    /// or arm the delayed ACK timer (Linux __tcp_ack_snd_check)
    pub(super) fn ack_snd_check(&mut self, now: u64, out: &mut Out) {
        if self.ack_now {
            self.send_ack(out);
            return;
        }
        if !self.dack.pending {
            return;
        }
        // More than a full segment unacknowledged, and the right edge
        // would advance by at least what arrived (else the reader's
        // tcp_cleanup_rbuf sends the ACK when it makes room), or the
        // reader waits for more than there is (SO_RCVLOWAT)
        let unacked = self.rcv_nxt.wrapping_sub(self.rcv_wup);
        let last = self.rcv_adv.wrapping_sub(self.rcv_wup);
        let short = (self.rcv_nxt.wrapping_sub(self.copied_seq) as i32) < self.opts.rcvlowat;
        if (unacked > self.dack.rcv_mss && (short || self.window_now() >= last))
            || self.in_quickack()
        {
            self.send_ack(out);
            return;
        }
        if self.ooo_empty() {
            self.delay_ack(now, out);
        } else if !self.compress_ack() {
            self.send_ack(out);
        }
    }

    /// Hold back the ACK of out-of-order data: false to send it, as the
    /// sender needs three duplicates to see a loss, and one for every
    /// tcp_comp_sack_nr held. One goes for all after a share of the RTT
    /// (Linux __tcp_ack_snd_check's end)
    fn compress_ack(&mut self) -> bool {
        const FASTRETRANS_THRESH: u8 = 3;
        if !self.is_sack() || self.dack.compressed >= self.cfg.comp_sack_nr {
            return false;
        }
        if self.dack.dup_nxt != self.rcv_nxt {
            self.dack.dup_nxt = self.rcv_nxt;
            self.dack.dups = 0;
        }
        if self.dack.dups < FASTRETRANS_THRESH {
            self.dack.dups += 1;
            return false;
        }
        self.dack.compressed = self.dack.compressed.saturating_add(1);
        if self.dack.comp_at.is_none() {
            // Both are eight times the RTT in us
            let mut rtt = self.rcv_rtt.rtt_us;
            if self.srtt_us != 0 {
                rtt = rtt.min(self.srtt_us);
            }
            let rtt = u64::from(rtt);
            let delay = (rtt + (rtt >> 2)) * u64::from(self.cfg.comp_sack_rtt_percent);
            let delay = delay.min(self.cfg.comp_sack_delay);
            self.dack.comp_at = Some(self.tcp_clock_cache.saturating_add(delay));
        }
        true
    }

    /// Send the ACK that stands for those held back, if any (Linux
    /// tcp_sack_compress_send_ack, tcp_compressed_ack_kick)
    pub(super) fn send_compressed_ack(&mut self, out: &mut Out) {
        self.dack.comp_at = None;
        if self.dack.compressed != 0 {
            // It is one of them: TCPAckCompressed counts those not sent
            self.dack.compressed -= 1;
            self.send_ack(out);
        }
    }

    /// Arm the delayed ACK timer (Linux tcp_send_delayed_ack): at once
    /// while no data has set the ATO (a FIN without any before it)
    fn delay_ack(&mut self, now: u64, out: &mut Out) {
        let mut ato = self.live.ato.get();
        if ato > ATO_MIN {
            let mut max = 500;
            if self.live.pingpong.get() || self.dack.pushed {
                max = DELACK_MAX;
            }
            if self.srtt_us != 0 {
                let rtt = super::timer::usecs_to_jiffies(u64::from(self.srtt_us >> 3));
                max = max.min(rtt.max(ATO_MIN));
            }
            ato = ato.min(max);
        }
        ato = ato.min(DELACK_CAP);
        let mut at = now + ato;
        if let Some(old) = self.dack.at {
            if old <= now + ato / 4 {
                self.send_ack(out);
                return;
            }
            at = at.min(old);
        }
        self.dack.at = Some(at);
    }

    /// The delayed ACK timer fired (Linux tcp_delack_timer_handler)
    pub(super) fn delack_timer(&mut self, out: &mut Out) {
        self.dack.at = None;
        if !self.dack.pending || !self.state.synced() {
            return;
        }
        if self.live.pingpong.get() {
            // Missed: leave interactive mode
            self.live.pingpong.set(false);
            self.live.ato.set(ATO_MIN);
        } else {
            self.live.ato.set(
                (self.live.ato.get() << 1)
                    .min(self.live.rto.get())
                    .min(DELACK_MAX),
            );
        }
        self.send_ack(out);
        self.net_stat(crate::net::mib::LINUX_MIB_DELAYEDACKS);
    }

    /// TCP_QUICKACK (Linux __tcp_sock_set_quickack): nonzero leaves
    /// interactive mode and sends an owed ACK if all data was read; zero (or an even value
    /// after the ACK) enters it
    pub fn set_quickack(&mut self, val: i32, out: &mut Out) {
        if val == 0 {
            self.live.pingpong.set(true);
            return;
        }
        self.live.pingpong.set(false);
        if matches!(self.state, TcpState::Established | TcpState::CloseWait) && self.dack.pending {
            self.dack.pushed = true;
            self.cleanup_rbuf(out);
            if val & 1 == 0 {
                self.live.pingpong.set(true);
            }
        }
    }

    /// TCP_QUICKACK as read back: not interactive
    pub fn quickack(&self) -> bool {
        !self.live.pingpong.get()
    }
}
