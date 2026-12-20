//! Connection requests (Linux struct request_sock, inet_request_sock,
//! tcp_request_sock): what a SYN to a listener asked for and what our
//! SYN-ACK answered, from which the child is made (tcp_minisocks.c)

use super::buf::{DEFAULT_SCALING_RATIO, RCVBUF_LOCK, initial_window, win_from_space};
use super::cb::{
    Cfg, Foc, MAX_WINDOW, MSS_DEFAULT, OOW_RATELIMIT, Open, RTO_INIT, RTO_MAX, SegIn, TS_LEN,
    after, before, between, flags,
};
use crate::net::mib::*;

/// The options a request agreed on (Linux struct inet_request_sock's
/// tstamp_ok, wscale_ok and snd_wscale, sack_ok, ecn_ok)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReqOpts {
    pub ts: bool,
    pub wscale: Option<u8>,
    pub sack: bool,
    pub ecn: bool,
}

impl ReqOpts {
    /// Those of `syn` that the sysctls `c` allow (Linux
    /// tcp_parse_options; hk has no ECN)
    pub fn of(syn: &SegIn, c: &Cfg) -> Self {
        Self {
            ts: c.ts != 0 && syn.ts.is_some(),
            wscale: syn.ws.filter(|_| c.wscale),
            sack: c.sack && syn.sack_perm,
            ecn: false,
        }
    }
}

/// A listener's limits on its requests' windows and MSS: SO_RCVBUF and
/// whether it was set (`buf::RCVBUF_LOCK`), TCP_WINDOW_CLAMP, TCP_MAXSEG
#[derive(Clone, Copy, Debug, Default)]
pub struct Limits {
    pub rcvbuf: u32,
    pub userlocks: u8,
    pub window_clamp: u32,
    pub user_mss: u32,
}

/// A request, fixed once made
#[derive(Clone, Copy, Debug, Default)]
pub struct Request {
    /// The peer's ISN and ours (Linux rcv_isn, snt_isn)
    pub rcv_isn: u32,
    pub snt_isn: u32,
    /// Our timestamps' offset
    pub ts_off: u32,
    pub opts: ReqOpts,
    /// The SYN's TSval (Linux ts_recent), 0 without timestamps
    pub ts_recent: u32,
    /// The peer's MSS
    pub mss: u16,
    /// The MSS we advertise (Linux tcp_mss_clamp(dst_metric_advmss))
    pub adv_mss: u32,
    /// Our first window, its scale and clamp (Linux rsk_rcv_wnd,
    /// rcv_wscale, rsk_window_clamp)
    pub rcv_wnd: u32,
    pub rcv_wscale: u8,
    pub window_clamp: u32,
}

impl Request {
    /// The request `syn` makes with the opening values `o` (Linux
    /// tcp_openreq_init, tcp_openreq_init_rwin)
    pub fn new(syn: &SegIn, o: &Open, c: &Cfg, l: &Limits) -> Self {
        let opts = ReqOpts::of(syn, c);
        let mss = syn.mss.unwrap_or(MSS_DEFAULT as u16);
        Self::with(syn, opts, mss, o, c, l, None)
    }

    /// A SYN cookie's request: `opts` and `mss` are those the cookie can
    /// carry, `o.iss` the cookie. `rwin_mss` as in `init_rwin`
    pub fn with(
        syn: &SegIn,
        opts: ReqOpts,
        mss: u16,
        o: &Open,
        c: &Cfg,
        l: &Limits,
        rwin_mss: Option<u32>,
    ) -> Self {
        let mut r = Self {
            rcv_isn: syn.seq,
            snt_isn: o.iss,
            ts_off: if c.ts == 1 { o.ts_off } else { 0 },
            opts,
            ts_recent: syn.ts.filter(|_| opts.ts).map_or(0, |(v, _)| v),
            mss,
            adv_mss: super::cb::adv_mss(o.mss, l.user_mss),
            ..Self::default()
        };
        r.init_rwin(c, l, rwin_mss);
        r
    }

    /// Linux tcp_openreq_init_rwin: a fixed SO_RCVBUF bounds the clamp;
    /// the window is rounded to our MSS less the timestamp option, or
    /// to `mss` (cookie_v4_check: the request's)
    fn init_rwin(&mut self, c: &Cfg, l: &Limits, mss: Option<u32>) {
        let full = win_from_space(DEFAULT_SCALING_RATIO, i64::from(l.rcvbuf)).max(0) as u32;
        let mut clamp = l.window_clamp;
        if l.userlocks & RCVBUF_LOCK != 0 && (clamp > full || clamp == 0) {
            clamp = full;
        }
        let mss = mss.unwrap_or(self.adv_mss - if self.opts.ts { TS_LEN } else { 0 });
        let ws = self.opts.wscale.is_some();
        let w = initial_window(i64::from(full), mss, ws, clamp, c.rmem_max);
        (self.rcv_wnd, self.rcv_wscale, self.window_clamp) = (w.rcv_wnd, w.wscale, w.clamp);
    }

    /// Our SYN-ACK (Linux tcp_make_synack, tcp_synack_options): `tsval`
    /// our clock with the offset; the window is never scaled
    pub fn synack(&self, tsval: u32, foc: Option<Foc>) -> SegIn {
        let mut h = SegIn {
            seq: self.snt_isn,
            ack: self.rcv_isn.wrapping_add(1),
            flags: flags::SYN | flags::ACK,
            wnd: self.rcv_wnd.min(MAX_WINDOW) as u16,
            mss: Some(self.adv_mss.min(u32::from(u16::MAX)) as u16),
            ws: self.opts.wscale.map(|_| self.rcv_wscale),
            ts: self.opts.ts.then_some((tsval, self.ts_recent)),
            sack_perm: self.opts.sack,
            foc,
            ..SegIn::default()
        };
        h.set_len(0);
        h
    }
}

/// Linux tcp_in_window
fn in_window(s: &SegIn, start: u32, end: u32) -> bool {
    s.seq == start
        || (after(s.end_seq, start) && before(s.seq, end))
        || (s.seq == end && s.seq_len() == 0)
}

/// What changes while a request waits for its ACK
#[derive(Clone, Copy, Debug, Default)]
pub struct ReqState {
    /// SYN-ACK timeouts and retransmissions so far
    pub num_timeout: u32,
    pub num_retrans: u32,
    /// Its ACK came: without the data TCP_DEFER_ACCEPT waits for, or to
    /// a full accept queue (Linux inet_rsk(req)->acked)
    pub acked: bool,
    /// When the first SYN-ACK went out, us (Linux snt_synack; 0: none)
    pub snt_synack: u64,
    /// The first and last SYN-ACK's TSval (Linux snt_tsval_first, 0:
    /// none, and snt_tsval_last)
    tsval: (u32, u32),
    /// The last ACK to a segment out of window, ms (Linux
    /// last_oow_ack_time)
    last_oow: Option<u64>,
}

impl ReqState {
    /// The TSval of a SYN-ACK of `r` going out at `us` (Linux
    /// tcp_make_synack, tcp_synack_options)
    pub fn stamp(&mut self, r: &Request, us: u64) -> u32 {
        if self.snt_synack == 0 {
            self.snt_synack = us.max(1);
        }
        let mut v = r.tsval(us / 1000);
        if self.tsval.0 == 0 {
            v = if v == 0 { u32::MAX } else { v };
            self.tsval.0 = v;
        }
        self.tsval.1 = v;
        v
    }

    /// The ACK echoing `e` answers the first SYN-ACK: no timeout was
    /// needed (Linux tcp_try_undo_spurious_syn)
    pub fn spurious(&self, e: u32) -> bool {
        self.tsval.0 != 0 && e == self.tsval.0
    }

    /// The SYN-ACK timer's interval, ms (Linux tcp_reqsk_timeout)
    pub fn timeout(&self) -> u64 {
        (RTO_INIT << self.num_timeout.min(32)).min(RTO_MAX)
    }

    /// Linux __tcp_oow_rate_limited: an ACK to a segment out of window
    /// went out less than OOW_RATELIMIT ago (else note now)
    fn oow_recent(&mut self, now: u64) -> bool {
        let last = self.last_oow;
        if last.is_some_and(|t| now.saturating_sub(t) < OOW_RATELIMIT) {
            return true;
        }
        self.last_oow = Some(now);
        false
    }

    /// Linux tcp_oow_rate_limited: never for data without a SYN
    fn oow_limited(&mut self, s: &SegIn, now: u64) -> bool {
        (s.seq_len() == 0 || s.has(flags::SYN)) && self.oow_recent(now)
    }

    /// At a timeout, with `max` retransmissions allowed (Linux
    /// syn_ack_recalc): (expire, resend). With TCP_DEFER_ACCEPT `defer`,
    /// a request acked by a bare ACK lives on until the defer period
    /// ends and its SYN-ACK is resent only for the last chance before
    /// that, so the peer's next ACK may complete it
    pub fn recalc(&self, max: u32, defer: u32) -> (bool, bool) {
        let n = self.num_timeout;
        if defer == 0 {
            return (n >= max, true);
        }
        let expire = n >= max && (!self.acked || n >= defer);
        (expire, !self.acked || n + 1 >= defer)
    }
}

/// The SYN-ACK retransmissions left to a listener's requests, `max`
/// being allowed, with `qlen` requests waiting, `young` of them not
/// timed out yet, and the accept queue's limit `backlog` (Linux
/// reqsk_timer_handler): half of the room is kept for young requests,
/// old ones go early once they clog it
pub fn max_retries(mut max: u32, qlen: i32, young: i32, backlog: u32) -> u32 {
    let (qlen, mut young) = (i64::from(qlen), i64::from(young) << 1);
    if qlen << 1 <= i64::from(backlog.max(8)) {
        return max;
    }
    while max > 2 {
        if qlen < young {
            break;
        }
        max -= 1;
        young <<= 1;
    }
    max
}

/// What a segment to a request asks for (Linux tcp_check_req)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Not the ACK of our SYN-ACK: the listener answers it
    Listener,
    /// Dropped without an answer
    Drop,
    /// The SYN again: our SYN-ACK was lost
    SynAck,
    /// Out of window: acknowledge what we have
    Ack,
    /// A RST in the window but not at its start (RFC 5961 3.2)
    Challenge,
    /// The request dies; answered with a RST unless by one
    Reset,
    /// The handshake is complete
    Child,
}

impl Request {
    /// Our clock at `now` ms as a TSval (Linux tcp_rsk_tsval)
    pub fn tsval(&self, now: u64) -> u32 {
        (now as u32).wrapping_add(self.ts_off)
    }

    /// The receive window as a request offers it (Linux
    /// tcp_synack_window)
    pub fn window(&self) -> u32 {
        self.rcv_wnd.min(MAX_WINDOW)
    }

    /// Linux tcp_paws_reject: an older TSval than the SYN's, whose
    /// timestamp is at least a second old (so a RST always passes)
    fn paws_reject(&self, s: &SegIn) -> bool {
        self.ts_recent != 0
            && !s.has(flags::RST)
            && s.ts.is_some_and(|(v, _)| before(v, self.ts_recent))
    }

    /// `s` at `now` ms, its listener deferring `defer` timeouts for data
    /// (TCP_DEFER_ACCEPT); `mib` counts a TcpExt event
    pub fn check(
        &self,
        st: &mut ReqState,
        s: &SegIn,
        defer: u32,
        now: u64,
        mib: &mut dyn FnMut(usize),
    ) -> Verdict {
        let paws = self.paws_reject(s);
        let syn = s.has(flags::SYN);
        let rst = s.has(flags::RST);
        let ack = s.has(flags::ACK);
        if s.seq == self.rcv_isn && syn && !rst && !ack && !paws {
            if st.oow_limited(s, now) {
                mib(LINUX_MIB_TCPACKSKIPPEDSYNRECV);
                return Verdict::Drop;
            }
            return Verdict::SynAck;
        }
        if ack && !rst && s.ack != self.snt_isn.wrapping_add(1) {
            return Verdict::Listener;
        }
        // An echo of none of our SYN-ACKs
        let tsecr = self.opts.ts
            && s.ts
                .is_some_and(|(_, e)| e != 0 && !between(e, st.tsval.0, st.tsval.1));
        let nxt = self.rcv_isn.wrapping_add(1);
        let end = nxt.wrapping_add(self.window());
        if paws || tsecr || !in_window(s, nxt, end) {
            let mut v = Verdict::Drop;
            if !rst && st.oow_limited(s, now) {
                mib(LINUX_MIB_TCPACKSKIPPEDSYNRECV);
            } else if !rst {
                v = Verdict::Ack;
            }
            if paws {
                mib(LINUX_MIB_PAWSESTABREJECTED);
            } else if tsecr {
                mib(LINUX_MIB_TSECRREJECTED);
            }
            return v;
        }
        if rst && s.seq != nxt {
            if st.oow_recent(now) {
                mib(LINUX_MIB_TCPACKSKIPPEDCHALLENGE);
                return Verdict::Drop;
            }
            return Verdict::Challenge;
        }
        // The original SYN's number is before the window: only its data
        // counts
        if rst || (syn && s.seq != self.rcv_isn) {
            return Verdict::Reset;
        }
        if !ack {
            return Verdict::Drop;
        }
        if st.num_timeout < defer && s.end_seq == nxt {
            st.acked = true;
            mib(LINUX_MIB_TCPDEFERACCEPTDROP);
            return Verdict::Drop;
        }
        Verdict::Child
    }

    /// The bare ACK of a request (Linux tcp_v4_reqsk_send_ack): the
    /// timestamp only with one to echo
    pub fn ack(&self, now: u64) -> SegIn {
        let mut h = SegIn {
            seq: self.snt_isn.wrapping_add(1),
            ack: self.rcv_isn.wrapping_add(1),
            flags: flags::ACK,
            wnd: (self.window() >> self.rcv_wscale) as u16,
            ts: (self.ts_recent != 0).then(|| (self.tsval(now), self.ts_recent)),
            ..SegIn::default()
        };
        h.set_len(0);
        h
    }
}
