//! TIME_WAIT entries (Linux inet_timewait_sock / tcp_timewait_sock,
//! tcp_minisocks.c, inet_timewait_sock.c)
//!
//! When a connection enters TIME_WAIT, or an orphan FIN_WAIT_2 (the
//! FIN_WAIT2 substate, Linux tcp_time_wait(sk, TCP_FIN_WAIT2, timeo):
//! data or a SYN after the half-duplex close is reset, the peer's FIN
//! makes it TIME_WAIT), its socket goes to CLOSED (the
//! user may still read queued data) and a `TimeWait` takes its place in
//! the ehash and as owner of its port: the tuple, the bind rules and a
//! `TwCb`, the few fields of the connection TIME_WAIT still needs
//! (Linux tcp_timewait_sock). Segments are handled on those fields
//! directly (`TwCb::rcv`, Linux tcp_timewait_state_process): a bare
//! in-window ACK restarts 2MSL, an in-window RST ends the entry (unless
//! tcp_rfc1337), a SYN beyond RCV.NXT or with a newer timestamp may take
//! the tuple over (TCP_TW_SYN: a listener gets it), anything else is
//! answered with an ACK (rate limited) and restarts 2MSL. Only that
//! ACK's skb is allocated (Linux tcp_v4_timewait_ack).
//!
//! Its 2MSL timer is embedded (Linux tw_timer, armed with a reference
//! to the entry: `time::timer::ArcTimer`) and runs in `ktimers/N`; it
//! only unhashes the entry (Linux tw_timer_handler).
//!
//! Locking: `inner` is a `crate::sync::Spinlock` in the place of a
//! socket's `TcpSock.lock` slock (thread context only; table and timer
//! locks may be taken under it). Linux reads and writes the tw fields
//! with READ_ONCE/WRITE_ONCE and no lock; hk keeps them under `inner`
//! (one event at a time), and transmits after unlocking.

use crate::util::error::KernelError;
use crate::util::kalloc::try_arc_cyclic;
use alloc::sync::{Arc, Weak};

use crate::sync::Spinlock;

use super::af_ops::TcpAfOps;
use super::cb::{OOW_RATELIMIT, PAWS_WRAP, Seg, SegIn, Seq, TIMEWAIT_LEN, TcpCb, TcpState, flags};
use super::output::Tuple;
use crate::net::NetNamespace;
use crate::net::core::skb::SkBuff;
use crate::net::inet::ipv4::IpParams;
use crate::net::inet::port::BindInfo;
use crate::net::mib::{
    LINUX_MIB_PAWS_TW_REJECTED, LINUX_MIB_TCPACKSKIPPEDFINWAIT2, LINUX_MIB_TCPACKSKIPPEDTIMEWAIT,
    NetMib,
};
use crate::net::uapi::Family;
use crate::sync::rcu::RcuPuts;
use crate::time::monotonic_ms;
use crate::time::timer::ArcTimer;
use crate::util::list::Link;
use alloc::boxed::Box;
use core::sync::atomic::{AtomicBool, Ordering};

/// Linux TCP_PAWS_MSL (60 s, ms): an RST passes PAWS once TS.Recent is
/// this old
const PAWS_MSL: u64 = 60_000;

/// What a TIME_WAIT entry keeps of its connection (Linux
/// tcp_timewait_sock: no queues, no congestion or RTT state)
#[derive(Clone, Debug)]
pub struct TwCb {
    /// TIME_WAIT, or an orphan's FIN_WAIT_2 (Linux tw_substate)
    substate: TcpState,
    /// Linux tw_rcv_nxt
    pub rcv_nxt: Seq,
    /// Linux tw_snd_nxt (hk's SND.MAX)
    pub(super) snd_nxt: Seq,
    /// Window offered at entry (Linux tw_rcv_wnd), its scale
    /// (tw_rcv_wscale)
    rcv_wnd: u32,
    rcv_wscale: u8,
    /// Timestamps negotiated (Linux: a nonzero tw_ts_recent_stamp)
    ts_ok: bool,
    /// Linux tw_ts_offset, tw_ts_recent, tw_ts_recent_stamp (ms)
    ts_off: u32,
    pub ts_recent: u32,
    ts_stamp: u64,
    /// Last out-of-window ACK (`u64::MAX` = none; Linux tw_last_oow_ack_time)
    last_oow: u64,
    /// When 2MSL ends (ms; Linux tw_timer's expiry)
    at: u64,
    /// When TIME_WAIT was entered (ms; Linux tw_entry_stamp)
    entry: u64,
}

/// What a connection that reuses a TIME_WAIT entry's tuple takes over
/// (Linux tcp_twsk_unique): its first sequence number, past anything the
/// old one sent, and TS.Recent with its age for PAWS
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reuse {
    pub seq: Seq,
    pub ts_recent: u32,
    pub ts_stamp: u64,
}

/// What a segment asks of its TIME_WAIT entry (Linux enum tcp_tw_status)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TwStatus {
    /// Nothing to send (TCP_TW_SUCCESS)
    Success,
    /// ACK it (TCP_TW_ACK_OOW)
    Ack,
    /// A new connection's SYN: a listener may take the tuple over with
    /// this ISN (Linux TCP_SKB_CB(skb)->tcp_tw_isn), else ACK it
    /// (TCP_TW_SYN)
    Syn(Seq),
    /// The entry ends (an in-window RST: inet_twsk_deschedule_put)
    Kill,
    /// Reset the sender and end the entry (TCP_TW_RST: data or a SYN
    /// after the half-duplex close of a FIN_WAIT2 entry)
    Rst,
}

/// Linux tcp_in_window: [seq, end) reaches into [s_win, e_win]
fn in_window(seq: Seq, end: Seq, s_win: Seq, e_win: Seq) -> bool {
    seq == s_win || (end.after(s_win) && seq.before(e_win)) || (seq == e_win && seq == end)
}

impl TwCb {
    /// The TIME_WAIT part of `c` (Linux tcp_time_wait's copy into the
    /// tcp_timewait_sock): in TIME_WAIT for 2MSL, or an orphan's
    /// FIN_WAIT_2 for what is left of tcp_fin_time, at least 3.5 RTO
    pub fn from_cb(c: &TcpCb) -> Self {
        let substate = if c.state == TcpState::FinWait2 {
            TcpState::FinWait2
        } else {
            TcpState::TimeWait
        };
        let rto = c.live.rto.get();
        let timeo = if substate == TcpState::TimeWait {
            TIMEWAIT_LEN
        } else {
            c.tw_timeo.max((rto << 2) - (rto >> 1))
        };
        Self {
            substate,
            rcv_nxt: c.rcv_nxt,
            snd_nxt: c.snd_max,
            rcv_wnd: c.rcv_wnd(),
            rcv_wscale: c.rcv_wscale,
            ts_ok: c.ts_ok,
            ts_off: c.ts_off,
            ts_recent: c.ts_recent,
            ts_stamp: c.ts_stamp,
            last_oow: u64::MAX,
            at: c.clock + timeo,
            entry: c.clock,
        }
    }

    /// Linux tcp_twsk_unique's decision: the connection had timestamps,
    /// and either connect() comes from a port of its own (`delay` None)
    /// or the entry is a TIME_WAIT older than `delay` ms
    /// (tcp_tw_reuse_delay) whose ports may be picked again
    pub fn reuse(&self, delay: Option<u64>, now: u64) -> Option<Reuse> {
        let old = |d| self.substate == TcpState::TimeWait && now > self.entry + d;
        (self.ts_ok && delay.is_none_or(old)).then(|| Reuse {
            seq: self.next_isn(),
            ts_recent: self.ts_recent,
            ts_stamp: self.ts_stamp,
        })
    }

    /// Past anything the old connection sent, 0 meaning none (Linux
    /// tw_snd_nxt + 65535 + 2)
    fn next_isn(&self) -> Seq {
        Seq::new((self.snd_nxt + (65535 + 2)).raw().max(1))
    }

    /// Linux tw_substate
    pub fn substate(&self) -> TcpState {
        self.substate
    }

    /// When 2MSL ends
    pub fn expires(&self) -> u64 {
        self.at
    }

    /// Restart 2MSL (Linux inet_twsk_reschedule)
    fn reschedule(&mut self, now: u64) {
        self.at = now + TIMEWAIT_LEN;
    }

    /// Linux tcp_paws_reject on the entry's TS.Recent: `tsval` older,
    /// and TS.Recent neither 0 nor too old to trust; an RST passes once
    /// TS.Recent is PAWS_MSL old
    fn paws_reject(&self, tsval: u32, rst: bool, now: u64) -> bool {
        let age = now.saturating_sub(self.ts_stamp);
        let ok = (self.ts_recent.wrapping_sub(tsval) as i32) <= 0
            || age >= PAWS_WRAP
            || self.ts_recent == 0;
        !ok && !(rst && age >= PAWS_MSL)
    }

    /// Linux tcp_timewait_state_process: `s` at `now`, `rfc1337` the
    /// namespace's tcp_rfc1337
    pub fn rcv(&mut self, s: &SegIn, now: u64, rfc1337: bool, mib: Option<&NetMib>) -> TwStatus {
        // Linux parses the timestamp only when the connection had them
        let ts = s.ts.filter(|_| self.ts_ok).map(|(v, _)| v);
        let rst = s.has(flags::RST);
        let paws = ts.is_some_and(|v| self.paws_reject(v, rst, now));
        if self.substate == TcpState::FinWait2 {
            return self.rcv_fw2(s, ts, paws, now, mib);
        }
        // In window: only a reset or a bare ACK
        if !paws && s.seq == self.rcv_nxt && (s.seq_len() == 0 || rst) {
            if rst {
                // TIME_WAIT assassination (RFC 1337)
                if !rfc1337 {
                    return TwStatus::Kill;
                }
            } else {
                self.reschedule(now);
            }
            if let Some(v) = ts {
                self.ts_recent = v;
                self.ts_stamp = now;
            }
            return TwStatus::Success;
        }
        // A new SYN that is no old duplicate (RFC 1122 4.2.2.13)
        if s.has(flags::SYN)
            && !s.has(flags::RST | flags::ACK)
            && !paws
            && (s.seq.after(self.rcv_nxt)
                || ts.is_some_and(|v| (self.ts_recent.wrapping_sub(v) as i32) < 0))
        {
            return TwStatus::Syn(self.next_isn());
        }
        if paws && let Some(m) = mib {
            m.net.inc(LINUX_MIB_PAWS_TW_REJECTED);
        }
        if rst {
            return TwStatus::Success;
        }
        // An ACK-less SYN may be a new connection's below RCV.NXT: it
        // does not restart 2MSL
        if paws || s.has(flags::ACK) {
            self.reschedule(now);
        }
        if self.oow_limited(s, now, mib, LINUX_MIB_TCPACKSKIPPEDTIMEWAIT) {
            TwStatus::Success
        } else {
            TwStatus::Ack
        }
    }

    /// tcp_timewait_state_process's FIN_WAIT2 substate: the checks of
    /// tcp_rcv_state_process again. Out of window: ACK (rate limited);
    /// RST: the entry ends; a SYN at or past RCV.NXT, or new data:
    /// reset; a duplicate: nothing; the FIN: true TIME_WAIT, for 2MSL
    fn rcv_fw2(
        &mut self,
        s: &SegIn,
        ts: Option<u32>,
        paws: bool,
        now: u64,
        mib: Option<&NetMib>,
    ) -> TwStatus {
        let end = s.seq + s.seq_len();
        let edge = self.rcv_nxt + self.rcv_wnd;
        if paws || !in_window(s.seq, end, self.rcv_nxt, edge) {
            return if self.oow_limited(s, now, mib, LINUX_MIB_TCPACKSKIPPEDFINWAIT2) {
                TwStatus::Success
            } else {
                TwStatus::Ack
            };
        }
        if s.has(flags::RST) {
            return TwStatus::Kill;
        }
        if s.has(flags::SYN) && s.seq.after_eq(self.rcv_nxt) {
            return TwStatus::Rst;
        }
        if !s.has(flags::ACK) || end.before_eq(self.rcv_nxt) || s.seq_len() == 0 {
            return TwStatus::Success;
        }
        if !s.has(flags::FIN) || end != self.rcv_nxt + 1 {
            return TwStatus::Rst;
        }
        self.substate = TcpState::TimeWait;
        self.rcv_nxt = end;
        if let Some(v) = ts {
            self.entry = now;
            self.ts_stamp = now;
            self.ts_recent = v;
        }
        self.reschedule(now);
        TwStatus::Ack
    }

    /// Linux tcp_oow_rate_limited with tw_last_oow_ack_time: segments
    /// with sequence space and no SYN are never limited; a skipped ACK
    /// counts in `skipped`
    fn oow_limited(&mut self, s: &SegIn, now: u64, mib: Option<&NetMib>, skipped: usize) -> bool {
        if s.seq_len() != 0 && !s.has(flags::SYN) {
            return false;
        }
        if self.last_oow != u64::MAX && now >= self.last_oow && now - self.last_oow < OOW_RATELIMIT
        {
            if let Some(m) = mib {
                m.net.inc(skipped);
            }
            return true;
        }
        self.last_oow = now;
        false
    }

    /// The ACK the entry sends at `now` (Linux tcp_v4_timewait_ack ->
    /// tcp_v4_send_ack): SND.NXT, RCV.NXT, the entry's window, a
    /// timestamp echoing TS.Recent when it has one
    pub fn ack(&self, now: u64) -> Seg {
        let ts = (self.ts_ok && self.ts_recent != 0)
            .then(|| ((now as u32).wrapping_add(self.ts_off), self.ts_recent));
        let mut h = Seg {
            seq: self.snd_nxt,
            ack: self.rcv_nxt,
            flags: flags::ACK,
            wnd: (self.rcv_wnd >> self.rcv_wscale).min(u32::from(u16::MAX)) as u16,
            ts,
            ..Default::default()
        };
        h.set_len(0);
        h
    }
}

pub struct TimeWait {
    pub tuple: Tuple,
    /// Socket address family (`Family::Inet` or `Family::Inet6`; Linux
    /// `tw_family`, used to filter `/proc/net/tcp` vs `/proc/net/tcp6` and
    /// `sock_diag`).
    pub sk_family: Family,
    /// Port owner record for the bind rules (`tw` set)
    pub bind: BindInfo,
    net: Arc<NetNamespace>,
    params: IpParams,
    oif: u32,
    /// The connection's fields, armed deadline in ms (`u64::MAX` = disarmed),
    /// and `killed` latch
    inner: Spinlock<(TwCb, u64, bool)>,
    /// 2MSL (Linux tw_timer)
    timer: ArcTimer<TimeWait>,
    /// Its ehash entry while hashed (a leaf: set before the hand-over,
    /// taken by whoever unhashes it), its bhash owner link (Linux
    /// tw_bind_node), and whether its socket took the port with bind()
    eh: Spinlock<Option<Arc<super::table::Eh>>>,
    pub(super) bind_link: Link,
    pub(super) by_bind: bool,
    /// Counted in its namespace's TIME_WAIT entries (from allocation to
    /// `uncount`)
    counted: AtomicBool,
    /// The tables' references, dropped a grace period after unhashing
    rcu_puts: RcuPuts,
    me: Weak<TimeWait>,
}

crate::rcu_puts!(TimeWait, rcu_puts);

impl Drop for TimeWait {
    /// One never killed (its hand-over failed after it was allocated)
    /// stops being counted here
    fn drop(&mut self) {
        self.uncount();
    }
}

/// What an entry copies from its socket (Linux inet_twsk_alloc and
/// tcp_time_wait: tw_family, the addresses and ports, the bind bucket's
/// owner flags, tw_tos, tw_mark, tw_bound_dev_if)
pub struct TwInit {
    pub sk_family: Family,
    pub tuple: Tuple,
    pub bind: BindInfo,
    /// The socket took its port with bind()
    pub by_bind: bool,
    pub params: IpParams,
    pub oif: u32,
}

impl TimeWait {
    /// Entry for `cb` (already in TIME_WAIT); register with [`start`]
    pub fn new(net: Arc<NetNamespace>, i: TwInit, cb: TwCb) -> Result<Arc<Self>, KernelError> {
        let TwInit {
            sk_family,
            tuple,
            bind,
            by_bind,
            params,
            oif,
        } = i;
        // Linux inet_twsk_alloc: none past tcp_max_tw_buckets; counted
        // from here until it is killed (`unhash`, Linux inet_twsk_kill)
        let tn = Arc::clone(&net.tcp_net);
        if tn.tw_full() {
            return Err(KernelError::NoBufferSpace);
        }
        tn.tw_add();
        let r = try_arc_cyclic(|me| Self {
            tuple: tuple.canonical(),
            sk_family,
            bind,
            net,
            params,
            oif,
            inner: Spinlock::new((cb, u64::MAX, false)),
            timer: ArcTimer::new(TimeWait::tw_timer),
            eh: Spinlock::new(None),
            bind_link: Link::new(),
            by_bind,
            counted: AtomicBool::new(true),
            rcu_puts: RcuPuts::new(),
            me: me.clone(),
        });
        if r.is_err() {
            tn.tw_sub();
        }
        r
    }

    /// Its ehash entry, before it replaces its socket there
    pub(super) fn set_eh(&self, eh: Arc<super::table::Eh>) {
        *self.eh.lock() = Some(eh);
    }

    /// Leave the tables (once: the entry is taken)
    fn unhash(self: &Arc<Self>) {
        let eh = self.eh.lock().take();
        self.net.tcp.tw_unhash(self, eh);
        self.uncount();
    }

    /// No longer counted in its namespace's TIME_WAIT entries (Linux
    /// inet_twsk_kill's tw_refcount decrement): once, whichever of the
    /// kill and the drop comes first
    fn uncount(&self) {
        if self.counted.swap(false, Ordering::AcqRel) {
            self.net.tcp_net.tw_sub();
        }
    }

    /// Its namespace
    pub fn net(&self) -> &Arc<NetNamespace> {
        &self.net
    }

    /// Milliseconds of 2MSL left at `now` (/proc/net/tcp)
    pub fn left(&self, now: u64) -> u64 {
        self.inner.lock().0.expires().saturating_sub(now)
    }

    /// Its connection's SO_MARK (Linux tw_mark)
    pub(super) fn mark(&self) -> u32 {
        self.params.mark
    }

    /// Its IPv4 transmit parameters (used by `IPV4_SPECIFIC::send_tw_ack`).
    pub(super) fn params(&self) -> IpParams {
        self.params
    }

    /// Bound output interface index (0 = any).
    pub(super) fn oif(&self) -> u32 {
        self.oif
    }

    /// TIME_WAIT or FIN_WAIT2 (/proc/net/tcp: Linux tw_substate)
    pub fn substate(&self) -> TcpState {
        self.inner.lock().0.substate()
    }

    /// A connect() wants this tuple, from a port of its own (`bound`) or
    /// one it is trying: what it takes over if it may have it (Linux
    /// tcp_twsk_unique; tcp_tw_reuse 1 allows it everywhere, 2 over
    /// loopback). The caller replaces the entry in ehash, then `kill`s it
    pub fn unique(&self, bound: bool, now: u64) -> Option<Reuse> {
        let s = &self.net.sysctl;
        let t = &self.tuple;
        let delay = if bound {
            None
        } else {
            let lo = || {
                self.bind.dev == crate::net::inet::route::LOOPBACK_IFINDEX
                    || t.raddr.is_loopback()
                    || t.laddr.is_loopback()
            };
            match s.tcp_tw_reuse.load(Ordering::Relaxed) {
                0 => return None,
                2 if !lo() => return None,
                _ => {}
            }
            Some(u64::from(s.tcp_tw_reuse_delay.load(Ordering::Relaxed)))
        };
        self.inner.lock().0.reuse(delay, now)
    }

    /// Arm the 2MSL timer
    pub fn start(&self) {
        let mut g = self.inner.lock();
        self.sync(&mut g, false);
    }

    /// Arm the timer for the entry's deadline, or stop it once the
    /// entry is `done` (the timer's reference goes)
    fn sync(&self, g: &mut (TwCb, u64, bool), done: bool) {
        let want = if done || g.2 {
            u64::MAX
        } else {
            g.0.expires().min(u64::MAX - 1)
        };
        if want == g.1 && (want == u64::MAX || self.timer.pending()) {
            return;
        }
        if want != u64::MAX {
            let me = self.me.upgrade().expect("timewait entry alive");
            self.timer.reset(&me, want.saturating_mul(1_000_000));
        } else {
            self.timer.stop();
        }
        g.1 = want;
    }

    /// Derive the network-layer operations from `(sk_family, tuple.laddr)`
    /// without storing a 16-byte trait-object fat pointer on every entry.
    fn af_ops(&self) -> &'static dyn TcpAfOps {
        match (self.sk_family, self.tuple.laddr.is_v4()) {
            (Family::Inet | Family::Unspec, _) => &super::af_ops::IPV4_SPECIFIC,
            (Family::Inet6, true) => &super::af_ops::IPV6_MAPPED,
            (Family::Inet6, false) => &super::af_ops::IPV6_SPECIFIC,
        }
    }

    /// A segment for this tuple (header in `skb.tcp`; Linux tcp_v4_rcv's
    /// do_time_wait). Handed back: a new connection's SYN (TCP_TW_SYN),
    /// which the caller gives to a listener, then [`kill`]s the entry,
    /// or, with no listener, answers with [`syn_ack`].
    pub fn rcv(self: &Arc<Self>, skb: Box<SkBuff>, now: u64) -> Option<Box<SkBuff>> {
        let (s, _) = super::output::parse_skb(&skb)?;
        let rfc1337 = self.net.sysctl.tcp_rfc1337.load(Ordering::Relaxed) != 0;
        let mut g = self.inner.lock();
        let st = g.0.rcv(&s, now, rfc1337, Some(&self.net.mib));
        match st {
            TwStatus::Syn(isn) => {
                let mut skb = skb;
                skb.tcp_mut().tw_isn = isn;
                return Some(skb);
            }
            TwStatus::Kill => {
                drop(g);
                self.kill();
            }
            TwStatus::Rst => {
                drop(g);
                // Linux do_time_wait's TCP_TW_RST: tcp_v4_send_reset /
                // tcp_v6_send_reset, inet_twsk_deschedule_put
                if let Some(r) = super::output::reset_for(&s) {
                    self.af_ops().send_reset(&self.net, &self.tuple, &r, &skb);
                }
                self.kill();
            }
            TwStatus::Ack => {
                let h = g.0.ack(now);
                self.sync(&mut g, false);
                drop(g);
                self.send_ack(&h);
            }
            TwStatus::Success => self.sync(&mut g, false),
        }
        None
    }

    /// ACK a takeover SYN no listener wanted (Linux do_time_wait's
    /// TCP_TW_SYN falling through to tcp_v4_timewait_ack)
    pub fn syn_ack(&self, now: u64) {
        let h = self.inner.lock().0.ack(now);
        self.send_ack(&h);
    }

    /// Transmit `h` (Linux tcp_v4_send_ack / tcp_v6_send_ack)
    fn send_ack(&self, h: &Seg) {
        self.af_ops().send_tw_ack(self, h);
    }
}

impl TimeWait {
    /// End the entry now (Linux inet_twsk_deschedule_put: an in-window
    /// RST, a takeover SYN went to a listener, or tcp_twsk_purge as its
    /// namespace goes):
    /// the timer stops, and the entry leaves the tables
    pub fn kill(self: &Arc<Self>) {
        let mut g = self.inner.lock();
        g.2 = true;
        self.sync(&mut g, true);
        drop(g);
        self.unhash();
    }

    /// 2MSL passed (`ktimers/N`; Linux tw_timer_handler ->
    /// inet_twsk_kill): the entry leaves the tables; the timer's
    /// reference goes with `tw`. Nothing is allocated.
    fn tw_timer(tw: Arc<TimeWait>) {
        let mut g = tw.inner.lock();
        // Rescheduled as this run started (Linux's mod_timer moves a
        // pending timer instead): wait for the new deadline
        if g.0.expires() > monotonic_ms() {
            tw.sync(&mut g, false);
            return;
        }
        tw.sync(&mut g, true);
        drop(g);
        tw.unhash();
    }
}
