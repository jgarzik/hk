//! Buffer size and advertised window tuning (Linux tcp_input.c's
//! "Buffer size and advertised window tuning": tcp_grow_window,
//! tcp_init_buffer_space, tcp_clamp_window; tcp_output.c
//! tcp_select_initial_window; include/net/tcp.h tcp_win_from_space,
//! tcp_space, tcp_adjust_rcv_ssthresh; tcp.c tcp_set_window_clamp)
//!
//! Receive memory is counted as Linux counts it: the truesize of the
//! skbs on the receive and out-of-order queues (sk_rmem_alloc) against
//! the receive buffer (sk_rcvbuf). The window a buffer allows is its
//! space scaled by the share of payload in truesize, measured on the
//! segments received (scaling_ratio, tcp_measure_rcv_mss). The window
//! offered grows from the initial one up to `rcv_ssthresh`, which
//! segments with little overhead raise towards `window_clamp`
//! (tcp_grow_window); memory pressure pulls it back.

use super::cb::{MAX_WINDOW, MAX_WSCALE, SegIn, Seq, TcpCb, flags};
use super::mem;
use crate::net::mib::{
    LINUX_MIB_TCPFROMZEROWINDOWADV, LINUX_MIB_TCPTOZEROWINDOWADV, LINUX_MIB_TCPWANTZEROWINDOWADV,
};
use crate::util::error::KernelError;

/// `TcpCb.userlocks` bits (Linux SOCK_SNDBUF_LOCK, SOCK_RCVBUF_LOCK)
pub const SNDBUF_LOCK: u8 = 1;
pub const RCVBUF_LOCK: u8 = 2;

/// Linux TCP_RMEM_TO_WIN_SCALE
const RMEM_TO_WIN_SCALE: u32 = 8;
/// Linux SKB_TRUESIZE(4096): the page plus Linux's aligned sk_buff
/// (256) and skb_shared_info (320)
const SKB_TRUESIZE_4K: u32 = 4096 + 256 + 320;
/// Linux TCP_DEFAULT_SCALING_RATIO: 1200 bytes of payload per
/// SKB_TRUESIZE(4096) until segments are measured
pub const DEFAULT_SCALING_RATIO: u8 = ((1200 << RMEM_TO_WIN_SCALE) / SKB_TRUESIZE_4K) as u8;
/// Linux SOCK_MIN_RCVBUF / 2: the least TCP_WINDOW_CLAMP
const MIN_WINDOW_CLAMP: u32 = crate::net::core::sock::MIN_RCVBUF / 2;
/// Linux tcp_grow_window's segments: shorter ones do not grow it
const GROW_MIN_LEN: u32 = 128;
/// Linux TCP_INIT_CWND
const INIT_CWND: u32 = super::cong::INIT_CWND;
/// Linux MAX_TCP_HEADER (x86-64: L1_CACHE_ALIGN(128 + MAX_HEADER)),
/// SKB_DATA_ALIGN(sizeof(struct skb_shared_info)) and of struct
/// sk_buff: tcp_sndbuf_expand's worst case per segment
pub const MAX_TCP_HEADER: u32 = 320;
const SHINFO: u32 = 320;
const SKB: u32 = 256;

/// Linux rcv_rtt_est: the RTT as the receiver sees it (a window's
/// worth of data from the sender, or a timestamp echo), 8 x us; the
/// sequence and time a measurement started
#[derive(Clone, Copy, Debug, Default)]
pub struct RcvRtt {
    pub rtt_us: u32,
    seq: Seq,
    time: u64,
    /// The TSecr last sampled (Linux rcv_rtt_last_tsecr)
    last_tsecr: u32,
}

/// Linux rcvq_space: bytes the reader copied in the last receive RTT
/// (`space`), counted from `seq` (copied_seq) since `time` (us)
#[derive(Clone, Copy, Debug, Default)]
pub struct RcvqSpace {
    pub space: u32,
    seq: Seq,
    time: u64,
}

/// What Linux tcp_select_initial_window picks for `space` bytes of
/// window space rounded to `mss`: the initial window, our window scale,
/// the clamp (`clamp` 0: none yet)
pub(super) struct InitWin {
    pub rcv_wnd: u32,
    pub wscale: u8,
    pub clamp: u32,
}

/// Linux tcp_select_initial_window (also for a cookie's stateless
/// SYN-ACK): `rmem_max` is tcp_rmem[2]
pub(super) fn initial_window(
    space: i64,
    mss: u32,
    wscale_ok: bool,
    clamp: u32,
    rmem_max: u32,
) -> InitWin {
    let clamp = if clamp == 0 {
        MAX_WINDOW << MAX_WSCALE
    } else {
        clamp
    };
    let mut space = (space.max(0) as u32).min(clamp);
    if space > mss {
        space -= space % mss;
    }
    let rcv_wnd = space.min(MAX_WINDOW);
    let mut wscale = 0;
    if wscale_ok {
        let s = space
            .max(rmem_max)
            .max(crate::net::core::sock::BUF_MAX)
            .min(clamp)
            .max(1);
        let log = 31 - s.leading_zeros();
        wscale = log.saturating_sub(15).min(u32::from(MAX_WSCALE)) as u8;
    }
    InitWin {
        rcv_wnd,
        wscale,
        clamp: clamp.min(MAX_WINDOW << wscale),
    }
}

/// Linux tcp_win_from_space at a scaling ratio
pub(super) fn win_from_space(ratio: u8, space: i64) -> i64 {
    (space * i64::from(ratio)) >> RMEM_TO_WIN_SCALE
}

impl TcpCb {
    /// Linux tcp_win_from_space: the window `space` bytes of buffer
    /// hold (negative for an overcommitted buffer)
    pub(super) fn win_from_space(&self, space: i64) -> i64 {
        (space * i64::from(self.scaling_ratio)) >> RMEM_TO_WIN_SCALE
    }

    /// Linux tcp_space_from_win: the buffer a window of `win` takes
    pub(super) fn space_from_win(&self, win: u64) -> u64 {
        (win << RMEM_TO_WIN_SCALE) / u64::from(self.scaling_ratio.max(1))
    }

    /// Truesize received and queued (Linux sk_rmem_alloc)
    pub(super) fn rmem_alloc(&self) -> usize {
        self.rcvq_truesize + self.ooo.truesize()
    }

    /// Linux tcp_space: the window the unused buffer, less the
    /// socket's backlog, holds; negative past the buffer
    pub(super) fn space(&self) -> i64 {
        let backlog = self
            .live
            .backlog_len
            .load(core::sync::atomic::Ordering::Relaxed);
        self.win_from_space(i64::from(self.rcvbuf) - backlog as i64 - self.rmem_alloc() as i64)
    }

    /// Linux tcp_full_space: the window the whole buffer holds
    pub(super) fn full_space(&self) -> u32 {
        self.win_from_space(i64::from(self.rcvbuf)).max(0) as u32
    }

    /// The window last offered, from RCV.WUP (Linux tp->rcv_wnd)
    pub(super) fn rcv_wnd_adv(&self) -> u32 {
        self.rcv_adv.distance(self.rcv_wup)
    }

    /// Linux __tcp_adjust_rcv_ssthresh: no SO_RESERVE_MEM, nothing
    /// reserved to keep it up
    pub(super) fn adjust_rcv_ssthresh_to(&mut self, v: u32) {
        self.rcv_ssthresh = self.rcv_ssthresh.min(v);
    }

    /// Linux tcp_adjust_rcv_ssthresh: under memory pressure, four
    /// segments
    pub(super) fn adjust_rcv_ssthresh(&mut self) {
        self.adjust_rcv_ssthresh_to(4 * self.adv_mss);
    }

    /// Linux tcp_select_initial_window: the window of the SYN or
    /// SYN-ACK from `space` (whole segments of `mss` up to the 16-bit
    /// field) and our scale (enough for tcp_rmem[2] or net.core.rmem_max,
    /// within `window_clamp`), which then bounds the clamp; stored as
    /// the window offered from RCV.WUP (Linux tp->rcv_wnd), which
    /// `rcv_ssthresh` starts at
    pub(super) fn select_initial_window(&mut self, space: i64, mss: u32, wscale_ok: bool) {
        let w = initial_window(space, mss, wscale_ok, self.window_clamp, self.cfg.rmem_max);
        self.set_initial_window(w.rcv_wnd, w.wscale, w.clamp);
    }

    /// Offer `wnd` first, scaled by `wscale`, at most `clamp`
    pub(super) fn set_initial_window(&mut self, wnd: u32, wscale: u8, clamp: u32) {
        self.rcv_wscale = wscale;
        self.window_clamp = clamp;
        self.rcv_wup = Seq::ZERO;
        self.rcv_adv = Seq::new(wnd);
        self.rcv_mwnd_seq = Seq::new(wnd);
        self.rcv_ssthresh = wnd;
    }

    /// The initial window of a connecting socket (Linux
    /// tcp_connect_init): a fixed SO_RCVBUF bounds the clamp; our MSS
    /// rounds it
    pub(super) fn init_rwin(&mut self) {
        let full = self.full_space();
        if self.userlocks & RCVBUF_LOCK != 0 && (self.window_clamp > full || self.window_clamp == 0)
        {
            self.window_clamp = full;
        }
        self.select_initial_window(i64::from(full), self.adv_mss, self.wscale_ok);
    }

    /// Linux tcp_init_buffer_space (from tcp_init_transfer): the clamp
    /// fits the buffer, less 1/2^tcp_app_win of it for the application
    /// and one segment held back; `rcv_ssthresh` within it
    pub(super) fn init_buffer_space(&mut self) {
        if self.userlocks & SNDBUF_LOCK == 0 {
            self.sndbuf_expand();
        }
        let app_win = u32::from(self.cfg.app_win);
        let advmss = self.adv_mss;
        let maxwin = self.full_space();
        if self.window_clamp >= maxwin {
            self.window_clamp = maxwin;
            if app_win != 0 && maxwin > 4 * advmss {
                let w = maxwin.checked_shr(app_win).unwrap_or(0);
                self.window_clamp = (maxwin - w).max(4 * advmss);
            }
        }
        if app_win != 0 && self.window_clamp > 2 * advmss
            // u32 as Linux: a huge TCP_WINDOW_CLAMP wraps
            && self.window_clamp.wrapping_add(advmss) > maxwin
        {
            self.window_clamp = (2 * advmss).max(maxwin.saturating_sub(advmss));
        }
        self.rcv_ssthresh = self.rcv_ssthresh.min(self.window_clamp);
        self.rcvq_space = RcvqSpace {
            space: self
                .rcv_ssthresh
                .min(self.rcv_wnd_adv())
                .min(INIT_CWND * advmss),
            seq: self.copied_seq,
            time: self.tcp_mstamp,
        };
    }

    /// Linux tcp_rcv_rtt_update: `sample` us into the estimate; a
    /// window-based one (`win_dep`) only lowers it
    fn rcv_rtt_update(&mut self, sample: u32, win_dep: bool) {
        let mut new = self.rcv_rtt.rtt_us;
        let m = i64::from(sample);
        if new != 0 {
            if !win_dep {
                new = (i64::from(new) + m - i64::from(new >> 3)) as u32;
            } else if ((m << 3) as u32) < new {
                new = (m << 3) as u32;
            }
        } else {
            new = (m << 3) as u32;
        }
        self.rcv_rtt.rtt_us = new;
    }

    /// Linux tcp_rcv_rtt_measure (tcp_event_data_recv): a window's
    /// worth of data since the last measurement took one RTT
    pub(super) fn rcv_rtt_measure(&mut self) {
        if self.rcv_rtt.time != 0 {
            if self.rcv_nxt.before(self.rcv_rtt.seq) {
                return;
            }
            let d = self.tcp_mstamp.saturating_sub(self.rcv_rtt.time).max(1);
            self.rcv_rtt_update(d.min(u64::from(u32::MAX)) as u32, true);
        }
        self.rcv_rtt.seq = self.rcv_nxt + self.rcv_wnd_adv();
        self.rcv_rtt.time = self.tcp_mstamp;
    }

    /// The fast path's pure ACK: its TSecr is the last sampled (Linux
    /// tp->rcv_rtt_last_tsecr = tp->rx_opt.rcv_tsecr)
    pub(super) fn rcv_rtt_note_tsecr(&mut self) {
        if let Some(e) = self.rcv_tsecr {
            self.rcv_rtt.last_tsecr = e;
        }
    }

    /// Linux tcp_rcv_rtt_measure_ts (tcp_rcv_established, after
    /// tcp_ack): a segment of at least the MSS estimate echoing a new
    /// TSval samples the time since we sent it
    pub(super) fn rcv_rtt_measure_ts(&mut self, seq_len: u32) {
        let Some(tsecr) = self.rcv_tsecr else {
            return;
        };
        if tsecr == self.rcv_rtt.last_tsecr {
            return;
        }
        self.rcv_rtt.last_tsecr = tsecr;
        if seq_len >= self.dack.rcv_mss {
            // Linux tcp_rtt_tsopt_us: ms timestamps
            let delta = self.tsval().wrapping_sub(tsecr);
            if delta < i32::MAX as u32 / 1000 {
                self.rcv_rtt_update(delta.max(1) * 1000, false);
            }
        }
    }

    /// Linux tcp_rcv_space_adjust (after the reader copied): once per
    /// receive RTT, a reader that took more than last time, what it left
    /// queued not counted, gets a buffer for it (`rcvbuf_grow`)
    pub(super) fn rcv_space_adjust(&mut self) {
        self.tick(self.clock);
        let time = self.tcp_mstamp.saturating_sub(self.rcvq_space.time);
        let rtt = self.rcv_rtt.rtt_us;
        if time < u64::from(rtt >> 3) || rtt == 0 {
            return;
        }
        let inq = self.rcv_nxt.distance(self.copied_seq);
        let copied = self.copied_seq.distance(self.rcvq_space.seq);
        let copied = copied.wrapping_sub(inq) as i32;
        if copied > self.rcvq_space.space as i32 {
            self.rcvbuf_grow(copied as u32);
        }
        self.rcvq_space.seq = self.copied_seq;
        self.rcvq_space.time = self.tcp_mstamp;
    }

    /// `scaling_ratio` changed: the buffer holds another window (Linux
    /// tcp_measure_rcv_mss)
    pub(super) fn scaling_ratio_changed(&mut self) {
        self.window_clamp = self.win_from_space(i64::from(self.rcvbuf)).max(0) as u32;
        self.rcvq_space.space = self.rcvq_space.space.min(self.window_clamp);
    }

    /// Linux tcp_rcvbuf_grow: the reader takes `newval` bytes an RTT (or
    /// data queued out of order, `newval` as before): a window of twice
    /// that ("DRS is always one RTT late"), more as the sender's rate
    /// grows, or over a short RTT (tcp_rcvbuf_low_rtt) in its proportion,
    /// and what waits beyond a hole. The buffer for it, at most
    /// tcp_rmem[2], unless SO_RCVBUF or tcp_moderate_rcvbuf 0 fixed it;
    /// the clamp follows
    pub(super) fn rcvbuf_grow(&mut self, newval: u32) {
        let old = u64::from(core::mem::replace(&mut self.rcvq_space.space, newval).max(1));
        if !self.cfg.moderate_rcvbuf || self.userlocks & RCVBUF_LOCK != 0 {
            return;
        }
        let mut rcvwin = u64::from(newval) << 1;
        let rtt = u64::from(self.rcv_rtt.rtt_us >> 3);
        let low = u64::from(self.cfg.rcvbuf_low_rtt);
        // Linux computes with u32 and u64 that wrap on a huge `newval`
        rcvwin = rcvwin.wrapping_add(if rtt < low {
            rcvwin * rtt / low
        } else {
            (rcvwin << 1).wrapping_mul(u64::from(newval).wrapping_sub(old)) / old
        });
        if let Some(end) = self.ooo.last_end() {
            rcvwin = rcvwin.wrapping_add(u64::from(end.distance(self.rcv_nxt)));
        }
        let rcvbuf = self
            .space_from_win(rcvwin & u64::from(u32::MAX))
            .min(u64::from(self.cfg.rmem_max)) as u32;
        if rcvbuf > self.rcvbuf {
            self.rcvbuf = rcvbuf;
            self.window_clamp = self.win_from_space(i64::from(rcvbuf)).max(0) as u32;
        }
    }

    /// Linux tcp_collapse_credit_add: what the receive queues grew by
    /// since they held `rmem` counts towards the next collapse
    pub(super) fn collapse_credit_add(&mut self, rmem: usize) {
        let delta = self.rmem_alloc().saturating_sub(rmem);
        if self.collapse_credit < self.rcvbuf {
            let delta = delta.min(u32::MAX as usize) as u32;
            self.collapse_credit = self.collapse_credit.saturating_add(delta);
        }
    }

    /// Linux tcp_grow_window: an in-order or out-of-order skb of `len`
    /// payload bytes and `truesize` arrived (`uncharged`: the
    /// out-of-order one, its truesize counted already, as if not yet);
    /// while the buffer has room,
    /// raise `rcv_ssthresh` when skbs of this overhead would fit the
    /// window it allows
    pub(super) fn grow_window(&mut self, len: u32, truesize: u32, uncharged: bool) {
        // Linux grows an out-of-order skb's window before charging it
        // (skb_set_owner_r follows): its truesize is not counted yet
        let space = if uncharged {
            let backlog = self
                .live
                .backlog_len
                .load(core::sync::atomic::Ordering::Relaxed);
            let free = i64::from(self.rcvbuf) - backlog as i64 - self.rmem_alloc() as i64;
            self.win_from_space(free + i64::from(truesize))
        } else {
            self.space()
        };
        let room = i64::from(self.window_clamp).min(space) - i64::from(self.rcv_ssthresh);
        if room <= 0 {
            return;
        }
        if mem::under_pressure() {
            self.adjust_rcv_ssthresh();
            return;
        }
        let incr = if self.win_from_space(i64::from(truesize)) <= i64::from(len) {
            2 * self.adv_mss
        } else {
            self.grow_window_slow(len, truesize)
        };
        if incr != 0 {
            let incr = incr.max(2 * len);
            self.rcv_ssthresh += (room as u32).min(incr);
            self.live.quick.set(self.live.quick.get() | 1);
        }
    }

    /// Linux __tcp_grow_window: halving the window tcp_rmem[2] allows
    /// and the skb's share of it, the skb fits a smaller window than
    /// `rcv_ssthresh` reached: grow by two segments
    fn grow_window_slow(&self, len: u32, truesize: u32) -> u32 {
        let mut ts = self.win_from_space(i64::from(truesize)) >> 1;
        let mut window = self.win_from_space(i64::from(self.cfg.rmem_max)) >> 1;
        while i64::from(self.rcv_ssthresh) <= window {
            if ts <= i64::from(len) {
                return 2 * self.dack.rcv_mss;
            }
            ts >>= 1;
            window >>= 1;
        }
        0
    }

    /// Linux tcp_event_data_recv's tail: segments of at least 128
    /// bytes may grow the window
    pub(super) fn data_grow(&mut self, len: u32, truesize: u32) {
        if len >= GROW_MIN_LEN {
            self.grow_window(len, truesize, false);
        }
    }

    /// Linux tcp_clamp_window: the buffer is full; take more of
    /// tcp_rmem[2] while memory is plentiful (no fixed SO_RCVBUF), and
    /// still over: cut `rcv_ssthresh` to two segments
    pub(super) fn clamp_window(&mut self) {
        self.live.quick.set(0);
        let rmem2 = self.cfg.rmem_max;
        let rmem = self.rmem_alloc().min(u32::MAX as usize) as u32;
        if self.rcvbuf < rmem2
            && self.userlocks & RCVBUF_LOCK == 0
            && !mem::under_pressure()
            && mem::allocated() < mem::limit(0)
        {
            self.rcvbuf = rmem.min(rmem2);
        }
        if rmem > self.rcvbuf {
            self.rcv_ssthresh = self.window_clamp.min(2 * self.adv_mss);
        }
    }

    /// TCP_WINDOW_CLAMP (Linux tcp_set_window_clamp): 0 clears it on a
    /// closed socket only; a smaller clamp lowers `rcv_ssthresh`, a
    /// larger one lets it up to the window offered. Kept in `opts` too,
    /// for the next connection and a listener's children.
    pub fn set_window_clamp(&mut self, val: i32) -> Result<(), KernelError> {
        if val == 0 {
            if self.state != super::cb::TcpState::Closed {
                return Err(KernelError::InvalidArgument);
            }
            self.window_clamp = 0;
        } else {
            // Linux compares with an unsigned bound: a negative value
            // is taken as it is, a huge clamp
            let new = if val < 0 {
                val as u32
            } else {
                (val as u32).max(MIN_WINDOW_CLAMP)
            };
            let old = self.window_clamp;
            if new != old {
                self.window_clamp = new;
                if new < old {
                    self.adjust_rcv_ssthresh_to(new);
                } else {
                    let v = self.rcv_wnd_adv().min(new);
                    self.rcv_ssthresh = self.rcv_ssthresh.max(v);
                }
            }
        }
        self.opts.window_clamp = self.window_clamp;
        Ok(())
    }

    /// Linux tcp_sndbuf_expand: room for twice the segments the window
    /// (at least the initial one, the reordering degree) may hold, each
    /// taking its worst-case skb (a power-of-two head), up to
    /// tcp_wmem[2] (CUBIC and Reno have no sndbuf_expand hook: 2)
    pub(super) fn sndbuf_expand(&mut self) {
        let mss = self.peer_mss.max(self.live.mss.get());
        let per_mss = (mss + MAX_TCP_HEADER + SHINFO).next_power_of_two() + SKB;
        let nr_segs = INIT_CWND.max(self.cong.snd_cwnd()).max(self.reordering + 1);
        let sndmem = 2u64 * u64::from(nr_segs) * u64::from(per_mss);
        if u64::from(self.sndbuf) < sndmem {
            self.sndbuf = sndmem.min(u64::from(self.cfg.wmem_max)) as u32;
        }
    }

    /// Linux tcp_should_expand_sndbuf: not a set SO_SNDBUF, not under
    /// memory pressure or past tcp_mem[0], not with the window full
    fn should_expand_sndbuf(&self) -> bool {
        self.userlocks & SNDBUF_LOCK == 0
            && !mem::under_pressure()
            && mem::allocated() < mem::limit(0)
            && self.in_flight() < self.cong.snd_cwnd()
    }

    /// Linux tcp_check_space -> tcp_new_space (an ACK freed send
    /// space): a sender that found the buffer full may get a larger
    /// one; writers are told when it is writable
    /// (sk_stream_write_space clears SOCK_NOSPACE)
    pub(super) fn check_space(&mut self) {
        use core::sync::atomic::Ordering;
        if !self.live.nospace.load(Ordering::Acquire) {
            return;
        }
        if self.should_expand_sndbuf() {
            self.sndbuf_expand();
            self.cong.stamp = self.jiffies32();
        }
        if self.writable() {
            self.live.nospace.store(false, Ordering::Release);
        }
    }

    /// Linux sk_stream_moderate_sndbuf (memory refused a sender): the
    /// buffer shrinks to half what is queued, at least SOCK_MIN_SNDBUF,
    /// unless SO_SNDBUF was set
    pub(super) fn moderate_sndbuf(&mut self) {
        if self.userlocks & SNDBUF_LOCK != 0 {
            return;
        }
        let queued = self.wmem_queued.min(u32::MAX as usize) as u32;
        let val = self.sndbuf.min(queued >> 1);
        self.sndbuf = val.max(crate::net::core::sock::MIN_SNDBUF);
    }

    /// SO_RCVLOWAT's value for TCP (Linux tcp_set_rcvlowat): at most
    /// half the buffer (a fixed one, else tcp_rmem[2]); an unfixed
    /// buffer grows to hold it as window, which the clamp becomes
    pub fn set_rcvlowat(&mut self, val: i32) -> i32 {
        let locked = self.userlocks & RCVBUF_LOCK != 0;
        let cap = if locked {
            self.rcvbuf
        } else {
            self.cfg.rmem_max
        } >> 1;
        let val = val.min(cap.min(i32::MAX as u32) as i32);
        if !locked {
            let space = self.space_from_win(val.max(0) as u64);
            if space > u64::from(self.rcvbuf) {
                self.rcvbuf = space.min(u64::from(u32::MAX)) as u32;
                self.window_clamp = val as u32;
            }
        }
        self.opts.rcvlowat = val;
        val
    }

    /// TCP_WINDOW_CLAMP's value (Linux tp->window_clamp)
    pub fn window_clamp(&self) -> u32 {
        self.window_clamp
    }

    /// TCP_INFO tcpi_rcv_ssthresh
    pub(super) fn rcv_ssthresh(&self) -> u32 {
        self.rcv_ssthresh
    }

    /// Window currently offered (Linux tcp_receive_window)
    pub fn rcv_wnd(&self) -> u32 {
        if self.rcv_adv.before(self.rcv_nxt) {
            0
        } else {
            self.rcv_adv.distance(self.rcv_nxt)
        }
    }

    /// The window left of the furthest edge ever offered (Linux
    /// tcp_max_receive_window)
    pub(super) fn max_rcv_wnd(&self) -> u32 {
        self.rcv_mwnd_seq.diff(self.rcv_nxt).max(0) as u32
    }

    /// Window we would offer now (Linux __tcp_select_window): the free
    /// space up to `rcv_ssthresh`, within the clamp; below half the
    /// clamped space, receiver SWS avoidance (zero below an MSS
    /// estimate or 1/16 of the buffer's window); without scaling in
    /// multiples of the MSS estimate, with scaling rounded up to the
    /// scale unit
    pub(super) fn window_now(&mut self) -> u32 {
        let mut mss = i64::from(self.dack.rcv_mss);
        let mut free = self.space();
        let allowed = i64::from(self.full_space());
        let full = i64::from(self.window_clamp).min(allowed);
        if mss > full {
            mss = full;
            if mss <= 0 {
                return 0;
            }
        }
        let unit = 1i64 << self.rcv_wscale;
        if free < full >> 1 {
            self.live.quick.set(0);
            if mem::under_pressure() {
                self.adjust_rcv_ssthresh();
            }
            free &= !(unit - 1);
            if free < allowed >> 4 || free < mss {
                return 0;
            }
        }
        free = free.min(i64::from(self.rcv_ssthresh));
        if self.rcv_wscale != 0 {
            return ((free + unit - 1) & !(unit - 1)) as u32;
        }
        // Linux's window is an int: free - mss, negative while free is
        // below the MSS estimate, compares signed
        let window = i64::from(self.rcv_wnd_adv() as i32);
        if window <= free - mss || window > free {
            (free - free % mss) as u32
        } else if mss == full && free > window + (full >> 1) {
            free as u32
        } else {
            window as u32
        }
    }

    /// Window field for a segment (Linux tcp_select_window): the offered
    /// right edge moves left only when memory ran out (a scaled window
    /// rounds up to its unit); records Last.ACK.sent
    pub(super) fn select_window(&mut self) -> u16 {
        // Data dropped for memory (Linux ICSK_ACK_NOMEM): a zero window,
        // recorded, so the reader's progress opens it again
        // (cleanup_rbuf); what the peer sent within the window offered
        // before stays acceptable (`rcv_mwnd_seq`)
        if self.ack_nomem {
            self.pred_flags = 0;
            self.rcv_adv = self.rcv_nxt;
            self.rcv_wup = self.rcv_nxt;
            return 0;
        }
        let unit = 1u32 << self.rcv_wscale;
        let old = self.rcv_wnd_adv();
        let cur = self.rcv_wnd();
        let mut w = self.window_now();
        if w < cur {
            // Never shrink: a zero window wanted is not offered yet
            self.net_stat_if(w == 0, LINUX_MIB_TCPWANTZEROWINDOWADV);
            w = cur.div_ceil(unit) * unit;
        }
        let w = w.min(MAX_WINDOW << self.rcv_wscale);
        self.rcv_adv = self.rcv_nxt + w;
        self.rcv_wup = self.rcv_nxt;
        if self.rcv_adv.after(self.rcv_mwnd_seq) {
            self.rcv_mwnd_seq = self.rcv_adv;
        }
        let field = (w >> self.rcv_wscale) as u16;
        if field == 0 {
            // Linux: a zero window turns header prediction off
            self.pred_flags = 0;
            self.net_stat_if(old != 0, LINUX_MIB_TCPTOZEROWINDOWADV);
        } else if old == 0 {
            self.net_stat(LINUX_MIB_TCPFROMZEROWINDOWADV);
        }
        field
    }

    /// Window field of a SYN or SYN-ACK: the initial window, never
    /// scaled (RFC 7323 2.2; Linux min(rcv_wnd, 65535))
    pub(super) fn syn_window(&mut self) -> u16 {
        self.rcv_wnd_adv().min(MAX_WINDOW) as u16
    }

    /// The peer's window field of `s` in bytes
    pub(super) fn seg_wnd(&self, s: &SegIn) -> u32 {
        if s.has(flags::SYN) {
            u32::from(s.wnd)
        } else {
            u32::from(s.wnd) << self.snd_wscale
        }
    }
}
