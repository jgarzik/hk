//! Connection requests (Linux struct request_sock, inet_request_sock,
//! tcp_request_sock): what a SYN to a listener asked for and what our
//! SYN-ACK answered, from which the child is made (tcp_minisocks.c)

use super::buf::{DEFAULT_SCALING_RATIO, RCVBUF_LOCK, initial_window, win_from_space};
use super::cb::{Cfg, Foc, MAX_WINDOW, MSS_DEFAULT, Open, SegIn, TS_LEN, flags};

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
