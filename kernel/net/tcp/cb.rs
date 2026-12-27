//! The TCP control block (RFC 9293 TCB): the protocol state machine
//!
//! `TcpCb` holds the whole protocol state of one connection: the 11
//! RFC 9293 states, the send and receive sequence spaces, the queues as
//! Linux keeps them (skbs, each with its TCP control block `skb.tcp`:
//! the write queue of unsent data, the retransmit queue of sent and
//! unacknowledged segments, the receive queue and the out-of-order
//! queue), RTT/RTO estimation, congestion state and the timer
//! deadlines. It never sleeps or takes a lock: user calls (`connect`,
//! `send`, `recv`, `close`, ...), segments (`input`, which takes the
//! received skb) and timer expiry (`on_timer`) change state, send
//! segments through the caller's [`Out`] (`Out::xmit`: skbs, their TCP
//! header on, but for ports and checksum, each handed to the `Link` as
//! it is made, Linux icsk_af_ops->queue_xmit, so the block learns its
//! fate at once; with no link they collect in `Out::segs`), and leave in
//! the `Out` what else must happen: wakeups, errors, shutdown bits,
//! "done" (leave the tables). Its timer deadlines are read after each
//! step (`deadlines`). The socket glue (`tcp/mod.rs`) runs every step
//! under the socket lock and applies its `Out` before the step ends;
//! host unit tests (`tcp/tests.rs`) drive two control blocks over a
//! simulated lossy network with a virtual clock.
//!
//! Time is in milliseconds on any monotonic clock chosen by the caller.
//! Sequence numbers compare modulo 2^32 (`before`/`after`).
//!
//! Options (RFC 7323): window scaling and timestamps are negotiated on
//! the SYN/SYN-ACK; timestamps give RTT samples on every ACK of new data
//! and PAWS (`input.rs`). The TS clock is the caller's ms clock plus a
//! per-connection keyed offset (`Open.ts_off`, Linux
//! secure_tcp_seq_and_ts_off over the four-tuple). SACK (RFC 2018,
//! RFC 2883 D-SACK) is negotiated likewise (`sack.rs`).
//! Delayed ACKs live in `ack.rs`, Nagle/cork in `output.rs`, keepalive
//! and the user timeout in `timer.rs`.

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::AtomicBool;

use super::ack::Dack;
use super::cong::Cong;
use super::mem;
use super::netns::TcpNet;
use super::recovery::{CaState, Rack};
use super::req::{Limits, ReqState, Request};
use super::sack::Dsack;
pub use super::seq::Seq;
use crate::mm::alloc::page_alloc::Gfp;
use crate::mm::alloc::page_frag::PageFrag;
use crate::net::mib::*;
use crate::net::skb::{NUM_SACKS, Sacks, SkBuff, SkbHead, SkbTree};
use crate::sync::{SoleCell, Word};
use crate::util::error::KernelError;

/// Linux tcp_clock_ns: the monotonic clock (host tests: the caller's
/// virtual ms clock, a us later at each entry within one ms, as a real
/// clock moves on; `last` is the previous reading)
#[cfg(not(test))]
fn clock_ns(_now: u64, _last: u64) -> u64 {
    crate::time::monotonic_ns()
}

#[cfg(test)]
fn clock_ns(now: u64, last: u64) -> u64 {
    now.saturating_mul(1_000_000).max(last + 1000)
}

/// A minimum RTT with no sample yet (Linux tcp_init_sock's
/// minmax_reset(.., ~0U))
fn min_rtt_none() -> crate::util::win_minmax::Minmax {
    let mut m = crate::util::win_minmax::Minmax::default();
    m.reset(0, !0);
    m
}

/// Linux tcp_skb_timestamp_us: when a sent skb last went out, us
pub(super) fn skb_mstamp_us(skb: &SkBuff) -> u64 {
    skb.tstamp as u64 / 1000
}

/// TCP header flags
pub mod flags {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;
    pub const URG: u8 = 0x20;
}

/// Connection states (RFC 9293 3.3.2; values are Linux's TCP_* order is
/// not kept: use `linux()` for /proc and TCP_INFO)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TcpState {
    #[default]
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
}

impl TcpState {
    /// Synchronized states (a SYN was received and acknowledged)
    pub fn synced(self) -> bool {
        !matches!(
            self,
            TcpState::Closed | TcpState::Listen | TcpState::SynSent | TcpState::SynReceived
        )
    }

    /// The state of Linux TCP_* number `v` (`linux()`'s inverse;
    /// anything else is CLOSED)
    pub fn from_linux(v: u8) -> Self {
        match v {
            1 => TcpState::Established,
            2 => TcpState::SynSent,
            3 => TcpState::SynReceived,
            4 => TcpState::FinWait1,
            5 => TcpState::FinWait2,
            6 => TcpState::TimeWait,
            8 => TcpState::CloseWait,
            9 => TcpState::LastAck,
            10 => TcpState::Listen,
            11 => TcpState::Closing,
            _ => TcpState::Closed,
        }
    }

    /// Linux TCP_* number (include/net/tcp_states.h)
    pub fn linux(self) -> u8 {
        match self {
            TcpState::Established => 1,
            TcpState::SynSent => 2,
            TcpState::SynReceived => 3,
            TcpState::FinWait1 => 4,
            TcpState::FinWait2 => 5,
            TcpState::TimeWait => 6,
            TcpState::Closed => 7,
            TcpState::CloseWait => 8,
            TcpState::LastAck => 9,
            TcpState::Listen => 10,
            TcpState::Closing => 11,
        }
    }
}

/// `TcpCb.sack_ok` bits (Linux TCP_SACK_SEEN, TCP_DSACK_SEEN)
pub const SACK_SEEN: u8 = 1;
pub const DSACK_SEEN: u8 = 4;

/// Default send MSS when the peer sends no MSS option (RFC 9293 3.7.1)
pub const MSS_DEFAULT: u32 = 536;
/// Smallest send MSS (Linux tcp_min_snd_mss)
pub const MSS_MIN: u32 = 48;
/// IPv4 + TCP header bytes (no options) per segment
pub const HDRS: u32 = 40;
/// IPv6 + TCP header bytes (no options) per segment
pub const HDRS6: u32 = 60;
/// Option bytes of a timestamp on a non-SYN segment (NOP NOP TS)
pub const TS_LEN: u32 = 12;
/// Largest window field
pub const MAX_WINDOW: u32 = 65535;
/// Largest window scale shift (RFC 7323 2.3)
pub const MAX_WSCALE: u8 = 14;
/// RFC 6298 initial RTO, Linux TCP_RTO_MIN / TCP_RTO_MAX (ms)
pub const RTO_INIT: u64 = 1000;
pub const RTO_MIN: u64 = 200;
pub const RTO_MAX: u64 = 120_000;
/// RTO after a retransmitted SYN when no RTT was measured (RFC 6298 5.7)
pub const RTO_FALLBACK: u64 = 3000;
/// 2*MSL (Linux TCP_TIMEWAIT_LEN, ms)
pub const TIMEWAIT_LEN: u64 = 60_000;
/// Retransmissions of an orphaned connection (Linux tcp_orphan_retries 0)
pub const ORPHAN_RETRIES: u32 = 8;
/// Linux tcp_invalid_ratelimit: at most one out-of-window / challenge
/// ACK per this many ms per connection
pub const OOW_RATELIMIT: u64 = 500;
/// Linux TCP_PAWS_WRAP (INT_MAX / USEC_PER_SEC s): TS.Recent older
/// than this (ms) is not trusted
pub const PAWS_WRAP: u64 = (i32::MAX as u64 / 1_000_000) * 1000;

/// Which queue a charge is for (Linux SK_MEM_SEND / SK_MEM_RECV)
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum MemKind {
    Send,
    Recv,
}

/// Per-namespace knobs a connection uses (sysctls, read at creation)
#[derive(Clone, Copy, Debug)]
pub struct Cfg {
    pub syn_retries: u32,
    /// tcp_syn_linear_timeouts: SYN timeouts before the RTO backs off,
    /// on top of `syn_retries`
    pub syn_linear_timeouts: u32,
    pub synack_retries: u32,
    pub retries2: u32,
    /// FIN_WAIT2 lifetime of an orphan (tcp_fin_timeout, ms)
    pub fin_timeout: u64,
    /// tcp_window_scaling
    pub wscale: bool,
    /// tcp_timestamps (0 off, 1 on with offset, 2 on without offset)
    pub ts: u8,
    /// tcp_sack: offer and accept SACK
    pub sack: bool,
    /// tcp_dsack: report duplicate segments in D-SACK blocks
    pub dsack: bool,
    /// tcp_autocorking: small sends wait for what is still on this host
    pub autocork: bool,
    /// tcp_reordering: initial reordering degree (packets);
    /// tcp_max_reordering: its bound
    pub reordering: u32,
    pub max_reordering: u32,
    /// tcp_recovery: RACK option bits (`recovery::RACK_*`)
    pub recovery: u8,
    /// tcp_early_retrans: 3 or 4 enable tail loss probes
    pub early_retrans: u8,
    /// tcp_rmem[0]: receive bytes a connection may always hold below
    /// the hard memory limit
    pub rmem_min: u32,
    /// tcp_rmem[2]: the receive buffer autotuning may reach, and what
    /// the window scale allows for
    pub rmem_max: u32,
    /// tcp_app_win: 1/2^app_win of the window is the application's
    /// buffer (0: none)
    pub app_win: u8,
    /// tcp_moderate_rcvbuf: tune the receive buffer to the reader
    pub moderate_rcvbuf: bool,
    /// tcp_rcvbuf_low_rtt (us): below it the buffer grows less
    pub rcvbuf_low_rtt: u32,
    /// tcp_wmem[0]: send bytes a connection may always queue below
    /// the hard memory limit; tcp_wmem[2]: the send buffer
    /// tcp_sndbuf_expand may reach
    pub wmem_min: u32,
    pub wmem_max: u32,
    /// tcp_keepalive_time / _intvl (ms), tcp_keepalive_probes
    pub keepidle: u64,
    pub keepintvl: u64,
    pub keepcnt: u32,
    /// tcp_frto: F-RTO (RFC 5682) after a timeout when nonzero
    pub frto: u8,
    /// tcp_min_rtt_wlen: the minimum RTT's window, s
    pub min_rtt_wlen: u32,
    /// tcp_slow_start_after_idle: restart and validate the window after
    /// idle (RFC 2861)
    pub slow_start_after_idle: bool,
    /// tcp_retries1: timeouts after which the path is suspected
    pub retries1: u32,
    /// tcp_mtu_probing: 1 once a black hole shows, 2 always (`mtup`)
    pub mtu_probing: u8,
    /// tcp_base_mss: the MSS probing starts from
    pub base_mss: u32,
    /// tcp_min_snd_mss: the smallest send MSS
    pub min_snd_mss: u32,
    /// tcp_mtu_probe_floor: the smallest a black hole makes it
    pub mtu_probe_floor: u32,
    /// tcp_probe_threshold: the search ends that close, bytes
    pub probe_threshold: i32,
    /// tcp_probe_interval: and begins anew after, s
    pub probe_interval: u32,
    /// tcp_comp_sack_nr: ACKs SACK compression holds back at most (0:
    /// none); tcp_comp_sack_rtt_percent, tcp_comp_sack_delay_ns: how
    /// long, the lesser
    pub comp_sack_nr: u8,
    pub comp_sack_rtt_percent: u32,
    pub comp_sack_delay: u64,
    /// tcp_orphan_retries (0: Linux's default, 8 while alive)
    pub orphan_retries: u32,
}

impl Default for Cfg {
    fn default() -> Self {
        Self {
            syn_retries: 6,
            syn_linear_timeouts: 4,
            synack_retries: 5,
            retries1: 3,
            retries2: 15,
            mtu_probing: 0,
            base_mss: 1024,
            min_snd_mss: MSS_MIN,
            mtu_probe_floor: MSS_MIN,
            probe_threshold: 8,
            probe_interval: 600,
            comp_sack_nr: 44,
            comp_sack_rtt_percent: 33,
            comp_sack_delay: 1_000_000,
            fin_timeout: 60_000,
            wscale: true,
            ts: 1,
            sack: true,
            dsack: true,
            autocork: true,
            reordering: 3,
            max_reordering: 300,
            recovery: 1,
            early_retrans: 3,
            rmem_min: 4096,
            rmem_max: 6 * 1024 * 1024,
            app_win: 31,
            moderate_rcvbuf: true,
            rcvbuf_low_rtt: 1000,
            wmem_min: 4096,
            wmem_max: 4 * 1024 * 1024,
            keepidle: 7_200_000,
            keepintvl: 75_000,
            keepcnt: 9,
            frto: 2,
            min_rtt_wlen: 300,
            slow_start_after_idle: true,
            orphan_retries: 0,
        }
    }
}

/// Per-socket TCP options (IPPROTO_TCP setsockopt, SO_KEEPALIVE),
/// inherited by a listener's children
#[derive(Clone, Copy, Debug, Default)]
pub struct Opts {
    /// TCP_NODELAY: no Nagle
    pub nodelay: bool,
    /// TCP_CORK: only full segments (partial ones after 200 ms)
    pub cork: bool,
    /// SO_KEEPALIVE
    pub keepalive: bool,
    /// TCP_KEEPIDLE / TCP_KEEPINTVL (s) and TCP_KEEPCNT; 0 = sysctl
    pub keepidle: u32,
    pub keepintvl: u32,
    pub keepcnt: u32,
    /// TCP_USER_TIMEOUT (ms; 0 = the retry counts decide)
    pub user_timeout: u32,
    /// TCP_MAXSEG (0 = none)
    pub user_mss: u32,
    /// TCP_SYNCNT (0 = sysctl)
    pub syncnt: u32,
    /// TCP_NOTSENT_LOWAT (0 = unlimited)
    pub notsent_lowat: u32,
    /// TCP_DEFER_ACCEPT in SYN-ACK retransmissions (Linux
    /// rskq_defer_accept): a listener's requests drop bare ACKs until
    /// data comes or that many timeouts pass; a connecting socket
    /// delays the handshake's last ACK
    pub defer_accept: u8,
    /// TCP_LINGER2: an orphan's FIN_WAIT_2 lifetime, ms (Linux
    /// tp->linger2: 0 for tcp_fin_timeout, negative for none: reset)
    pub linger2: i32,
    /// SO_RCVLOWAT as set (0: never, the same as 1): a reader waiting
    /// for that much needs the window's ACKs meanwhile
    pub rcvlowat: i32,
    /// TCP_WINDOW_CLAMP as set (0: none), for the next connection and
    /// a listener's children (Linux tp->window_clamp, copied to them)
    pub window_clamp: u32,
    /// TCP_FASTOPEN_NO_COOKIE: Fast Open without cookies (Linux
    /// tp->fastopen_no_cookie)
    pub tfo_no_cookie: bool,
    /// TCP_FASTOPEN_CONNECT: connect() defers the SYN to the first
    /// write when a cookie is known (Linux tp->fastopen_connect)
    pub tfo_connect: bool,
    /// TCP_CONGESTION (index into `cong::ALGOS`), and whether it was
    /// set (Linux icsk_ca_setsockopt)
    pub ca: usize,
    pub ca_set: bool,
}

/// The MSS we advertise on a route whose own is `mss` (Linux
/// tcp_mss_clamp): no more than TCP_MAXSEG's `user_mss`, if set
pub(super) fn adv_mss(mss: u32, user_mss: u32) -> u32 {
    let mss = mss.clamp(64, 65495);
    if user_mss != 0 {
        mss.min(user_mss)
    } else {
        mss
    }
}

/// Per-connection values for opening (ISN, timestamp offset, our MSS)
#[derive(Clone, Copy, Debug, Default)]
pub struct Open {
    pub iss: Seq,
    pub ts_off: u32,
    /// MSS we advertise: route MTU - 40
    pub mss: u32,
    /// What one skb may hold
    pub gso: GsoMax,
}

/// The largest skb a route's device takes from TCP (Linux
/// sk_gso_max_size and sk_gso_max_segs, sk_setup_caps)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GsoMax {
    pub size: u32,
    pub segs: u32,
}

impl Default for GsoMax {
    /// One segment per skb, until a route is known
    fn default() -> Self {
        Self { size: 0, segs: 1 }
    }
}

/// A segment's header (Linux struct tcphdr and the options
/// tcp_parse_options reads) and the sequence space it covers: parsed
/// from a received skb's data when TCP processes it, written into a
/// sent one's (`output::put_seg`); ports 0 in a segment the control
/// block builds (the socket's are put on as it is sent)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Seg {
    pub seq: Seq,
    /// `seq` + data length + SYN + FIN
    pub end_seq: Seq,
    pub ack: Seq,
    pub flags: u8,
    pub wnd: u16,
    pub urg_ptr: u16,
    /// MSS and window scale options (SYN and SYN-ACK)
    pub mss: Option<u16>,
    pub ws: Option<u8>,
    /// Timestamps option (TSval, TSecr)
    pub ts: Option<(u32, u32)>,
    /// SACK-permitted option (SYN and SYN-ACK)
    pub sack_perm: bool,
    /// SACK option blocks
    pub sack: Sacks,
    /// Fast Open option (SYN and SYN-ACK)
    pub foc: Option<Foc>,
    pub sport: u16,
    pub dport: u16,
}

/// A Fast Open cookie option (Linux struct tcp_fastopen_cookie): `len`
/// bytes of `val` (0: a cookie request), in the RFC 7413 option or the
/// experimental one (`exp`: kind 254, magic 0xF989)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Foc {
    pub len: u8,
    pub val: [u8; 16],
    pub exp: bool,
}

/// A received segment's header, checksummed and parsed (its payload is
/// the skb's data)
pub type SegIn = Seg;

impl Seg {
    pub fn has(&self, f: u8) -> bool {
        self.flags & f != 0
    }

    /// Sequence space occupied: data plus SYN and FIN
    pub fn seq_len(&self) -> u32 {
        self.end_seq.distance(self.seq)
    }

    /// Payload bytes
    pub fn data_len(&self) -> u32 {
        self.seq_len() - u32::from(self.has(flags::SYN)) - u32::from(self.has(flags::FIN))
    }

    /// Set `end_seq` for `len` payload bytes and the flags
    pub fn set_len(&mut self, len: u32) {
        self.end_seq =
            self.seq + (len + u32::from(self.has(flags::SYN)) + u32::from(self.has(flags::FIN)));
    }
}

/// What a call into the control block asks the caller to do
pub struct Out {
    /// What sends the segments, each as it is made, so that the control
    /// block learns its fate at once (Linux icsk_af_ops->queue_xmit)
    pub link: Option<Arc<dyn Link>>,
    /// The socket's owner sends: a segment for this host is received
    /// before the next is made (Linux: process context, where the
    /// local_bh_enable that ends __dev_queue_xmit runs the receive
    /// softirq), so none of the connection's waits in a CPU's receive
    /// queue when the owner lets go and another CPU may send. Not under
    /// `slock` (Linux: BH off), where it waits for that CPU's receive
    /// pass
    pub owner: bool,
    /// Without a `link`, the segments in order, for the caller to send
    /// later (a SYN-ACK before its connection can be found): skbs
    /// holding the TCP header and payload with headroom for the rest,
    /// the ports and checksum left to the socket (Linux:
    /// tcp_transmit_skb builds the header on the clone)
    pub segs: SkbHead<Box<SkBuff>>,
    /// The GFP segment buffers are allocated with (Linux passes it down
    /// to tcp_transmit_skb: GFP_ATOMIC from tcp_write_xmit, ACKs and
    /// retransmits; sk_allocation for connect's SYN)
    pub gfp: Gfp,
    /// Report this error (sk_err) and wake everyone
    pub err: Option<KernelError>,
    /// Socket shutdown bits to set (Linux sk_shutdown)
    pub shut: u8,
    /// Wakeups to make at the end of the locked step (`wake::*`)
    pub wake: u8,
    /// The connection is over (CLOSED): leave the tables
    pub done: bool,
    /// Entered TIME_WAIT: hand over to a timewait entry
    pub timewait: bool,
    /// The handshake completed (SYN_RECEIVED/SYN_SENT -> ESTABLISHED)
    pub established: bool,
    /// A Fast Open SYN-ACK's lesson for the destination's cookie cache
    /// (Linux tcp_fastopen_cache_set from tcp_rcv_fastopen_synack)
    pub fo_cache: Option<FoCache>,
    /// Pause active Fast Open in the namespace (Linux
    /// tcp_fastopen_active_disable: a middlebox seems to black-hole it)
    pub tfo_disable: bool,
}

/// Sends a connection's segments
pub trait Link: Send + Sync {
    /// Send `skb`, built as [`Out::segs`] says, carrying the neighbour
    /// confirmation `confirm`, which is cleared once it is routed
    /// (Linux ip_queue_xmit; sock_confirm_neigh)
    fn queue_xmit(&self, skb: Box<SkBuff>, confirm: &mut bool) -> Result<(), TxErr>;
    /// The owner is about to send a segment: `e` is what an error
    /// about it is checked against, which may come back before the
    /// owner's step ends ([`Link::rx_flush`]). Linux tcp_v4_err and
    /// tcp_v6_err read the socket's fields as its owner has them
    fn publish(&self, e: Edges);
    /// Receive what `queue_xmit` sent to this host itself, for a caller
    /// that holds no spin lock (Linux local_bh_enable in
    /// __dev_queue_xmit)
    fn rx_flush(&self);
    /// Bytes of its segments that are still on this host (Linux
    /// sk_wmem_alloc)
    fn queued(&self) -> usize;
    /// How many that may be (Linux sysctl_tcp_limit_output_bytes)
    fn queue_limit(&self) -> usize;
    /// Have `TcpCb::tsq_write` called when some of them leave (Linux
    /// TSQ_THROTTLED, smp_mb__after_atomic); false if that was asked for
    /// already
    fn throttle(&self) -> bool;
}

/// What an ICMP error about a segment is checked against (Linux
/// tcp_v4_err, tcp_v6_err: sk_state, snd_una and snd_nxt, and a connect
/// that TCP_FASTOPEN_CONNECT deferred)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Edges {
    pub state: TcpState,
    pub snd_una: Seq,
    pub snd_max: Seq,
    pub defer: bool,
}

/// Why a segment did not go out
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxErr {
    /// The device's queue is full: congestion on this host (Linux's
    /// positive errors, NET_XMIT_DROP)
    Dropped,
    /// Anything else: no memory, no route, the device down (Linux's
    /// negative ones)
    Failed,
}

/// One pass of a read (Linux tcp_recvmsg_locked's flags, len, copied and
/// the peek offset)
#[derive(Clone, Copy, Debug)]
pub struct Read {
    /// Readable bytes to pass over first (MSG_PEEK)
    pub skip: usize,
    /// The most bytes to hand over
    pub max: usize,
    /// Consume them (not MSG_PEEK)
    pub take: bool,
    /// SO_OOBINLINE
    pub oobinline: bool,
    /// Bytes this recvmsg copied before
    pub copied: usize,
}

/// What tcp_rcv_fastopen_synack teaches the cookie cache
#[derive(Clone, Copy, Debug)]
pub struct FoCache {
    pub mss: u16,
    pub cookie: Option<Foc>,
    pub syn_lost: bool,
    pub try_exp: u16,
}

/// A connecting socket's Fast Open decision (Linux
/// tcp_fastopen_cookie_check): `ok` to send data in the SYN with
/// `cookie` (None: without one), else a cookie request with it; the
/// cached MSS (0: none)
#[derive(Clone, Copy, Debug, Default)]
pub struct FoReq {
    pub ok: bool,
    pub cookie: Option<Foc>,
    pub mss: u16,
}

impl Default for Out {
    fn default() -> Self {
        Self {
            link: None,
            owner: false,
            segs: SkbHead::new(),
            gfp: Gfp::ATOMIC,
            err: None,
            shut: 0,
            wake: 0,
            done: false,
            timewait: false,
            established: false,
            fo_cache: None,
            tfo_disable: false,
        }
    }
}

impl Out {
    /// The owner sends a segment next: publish `e` for the error that
    /// may come back for it at once (`Link::publish`). Under `slock`
    /// an error waits for the lock, and the step's end publishes
    pub(super) fn sending(&self, e: Edges) {
        if let (true, Some(l)) = (self.owner, &self.link) {
            l.publish(e);
        }
    }

    /// Send `skb`
    pub fn xmit(&mut self, skb: Box<SkBuff>, confirm: &mut bool) -> Result<(), TxErr> {
        match &self.link {
            Some(l) => {
                let r = l.queue_xmit(skb, confirm);
                if self.owner {
                    l.rx_flush();
                }
                r
            }
            None => {
                self.segs.push_back(skb);
                Ok(())
            }
        }
    }

    /// Too much is in this host's queues, as `busy` finds on a second
    /// look too, after which it is sure that sending goes on when that
    /// changes
    pub(super) fn throttled(&self, busy: impl Fn(&dyn Link) -> bool) -> bool {
        self.link.as_deref().is_some_and(|l| {
            busy(l) && {
                l.throttle();
                busy(l)
            }
        })
    }

    /// The skb of a header-only segment `h` (SYN, ACK, RST), allocated
    /// with `gfp`
    pub fn ctl_skb(&self, mut h: Seg) -> Result<Box<SkBuff>, TxErr> {
        let mut skb = SkBuff::alloc_tx(0, self.gfp).ok_or(TxErr::Failed)?;
        h.set_len(0);
        super::output::put_seg(&mut skb, &h).ok_or(TxErr::Failed)?;
        Ok(skb)
    }

    /// Send a header-only segment on nobody's account: no congestion
    /// state hears of its loss (Linux ip_send_unicast_reply, a request's
    /// send_synack)
    pub fn ctl(&mut self, h: Seg) -> Result<(), TxErr> {
        let skb = self.ctl_skb(h)?;
        self.xmit(skb, &mut false)
    }
}

/// What an `Out` wakes the socket for
pub mod wake {
    /// State change: everyone (Linux sk_state_change)
    pub const STATE: u8 = 1;
    /// Data to read (Linux tcp_data_ready)
    pub const DATA: u8 = 2;
    /// Room to write (Linux tcp_new_space)
    pub const SPACE: u8 = 4;
    /// With STATE: the connection is established (Linux
    /// tcp_finish_connect / tcp_rcv_state_process: SIGIO POLL_OUT)
    pub const EST: u8 = 8;
    /// With STATE: the peer's FIN arrived (Linux tcp_fin: SIGIO POLL_IN,
    /// POLL_HUP once both directions are shut)
    pub const FIN: u8 = 16;
    /// An error was set under the lock (Linux sk_error_report)
    pub const ERR: u8 = 32;
    /// Urgent out-of-band data arrived (Linux sk_send_sigurg + POLLPRI)
    pub const PRI: u8 = 64;
}

/// Urgent data state bits in `TcpCb::urg_data` (Linux TCP_URG_*)
pub(super) const TCP_URG_NOTYET: u16 = 0x0100;
pub(super) const TCP_URG_VALID: u16 = 0x0200;
pub(super) const TCP_URG_READ: u16 = 0x0400;

/// Socket shutdown bits (same values as `net::sock`)
pub const RCV_SHUTDOWN: u8 = 1;
pub const SHUTDOWN_MASK: u8 = 3;

/// Active Fast Open option format carried on the SYN (Linux `syn_fastopen`
/// + `syn_fastopen_exp`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FastOpenOpt {
    /// No Fast Open option on the SYN (e.g. `TCP_FASTOPEN_NO_COOKIE`).
    #[default]
    None,
    /// Standard RFC 7413 option (kind 34).
    Standard,
    /// Experimental option (kind 254, magic 0xF989).
    Experimental,
}

/// Active Fast Open SYN payload lifecycle (Linux `syn_data` + `syn_data_acked`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SynData {
    /// SYN carried no payload.
    #[default]
    None,
    /// SYN carried payload data, not yet acknowledged (or retransmitted).
    Sent,
    /// SYN-ACK acknowledged the SYN payload.
    Acked,
}

/// Active (client-side) Fast Open state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ActiveFastOpen {
    /// Standard active open (no Fast Open).
    #[default]
    None,
    /// `TCP_FASTOPEN_CONNECT` deferred the SYN to the first write
    /// (Linux `DEFER_CONNECT`).
    Deferred,
    /// Fast Open SYN sent (with a Fast Open option and/or SYN data).
    Sent { opt: FastOpenOpt, data: SynData },
}

/// Active-open handshake state (mutually exclusive with passive-open state).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ActiveHandshake {
    pub fastopen: ActiveFastOpen,
    /// Blackhole recovery check is armed (Linux `syn_fastopen_ch`).
    pub blackhole_check: bool,
}

/// Passive (server-side) listener child handshake state (Linux `passive`,
/// `tp->fastopen_rsk`, and `reqsk_fastopen_remove`'s reset flag).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PassiveHandshake {
    /// Regular 3-way handshake child (no Fast Open).
    #[default]
    Normal,
    /// Fast Open child whose SYN-ACK is not yet acknowledged (in
    /// `SYN_RECEIVED` or `FIN_WAIT_1`): already accepted, may send/receive.
    FastOpenPending,
    /// Fast Open child whose SYN-ACK was acknowledged normally.
    FastOpenAcked,
    /// Fast Open child ended by a valid RST while pending (counted for 60 s
    /// on the listener's Fast Open queue).
    FastOpenReset,
}

/// Mutually exclusive active vs. passive handshake role and Fast Open state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenRole {
    /// Active open (including unopened/closed sockets and simultaneous open).
    Active(ActiveHandshake),
    /// Listener child (`open_req` / `fastopen_open`).
    Passive(PassiveHandshake),
}

impl Default for OpenRole {
    fn default() -> Self {
        Self::Active(ActiveHandshake::default())
    }
}

/// Structured handshake and Fast Open state for a [`TcpCb`].
///
/// Replaces the cluster of independent handshake/TFO booleans so impossible
/// combinations (such as passive-TFO + active `defer_connect`, or
/// `syn_data_acked` without `syn_data`) cannot be constructed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HandshakeState {
    /// When our SYN or SYN-ACK last went out, us (Linux: the SYN skb's
    /// `skb_mstamp_ns`, the request's `snt_synack`).
    pub(super) syn_mstamp: u64,
    /// Our SYN or SYN-ACK was retransmitted (Karn's algorithm).
    pub(super) syn_rtx: bool,
    /// Our SYN or SYN-ACK is not yet acknowledged (Linux: the SYN skb heads
    /// the retransmit queue).
    pub(super) syn_unacked: bool,
    /// Active vs. passive open role and Fast Open lifecycle.
    pub(super) role: OpenRole,
}

impl HandshakeState {
    /// True if this control block is a listener's passive child (not a
    /// simultaneous open).
    #[inline]
    pub const fn is_passive(&self) -> bool {
        matches!(self.role, OpenRole::Passive(_))
    }

    /// True if this is a passive Fast Open child whose SYN-ACK has not yet
    /// been acknowledged (Linux `tp->fastopen_rsk`).
    #[inline]
    pub const fn is_passive_tfo(&self) -> bool {
        matches!(
            self.role,
            OpenRole::Passive(PassiveHandshake::FastOpenPending)
        )
    }

    /// True if a passive Fast Open child was ended by a valid RST while
    /// pending (Linux `reqsk_fastopen_remove`'s reset path).
    #[inline]
    pub const fn is_tfo_reset(&self) -> bool {
        matches!(
            self.role,
            OpenRole::Passive(PassiveHandshake::FastOpenReset)
        )
    }

    /// True if `TCP_FASTOPEN_CONNECT` deferred the SYN to the first write
    /// (Linux `DEFER_CONNECT`).
    #[inline]
    pub const fn is_deferred(&self) -> bool {
        matches!(
            self.role,
            OpenRole::Active(ActiveHandshake {
                fastopen: ActiveFastOpen::Deferred,
                ..
            })
        )
    }

    /// True if an active SYN carried a Fast Open option (Linux `syn_fastopen`).
    #[inline]
    pub const fn syn_fastopen(&self) -> bool {
        matches!(
            self.role,
            OpenRole::Active(ActiveHandshake {
                fastopen: ActiveFastOpen::Sent {
                    opt: FastOpenOpt::Standard | FastOpenOpt::Experimental,
                    ..
                },
                ..
            })
        )
    }

    /// True if an active SYN carried the experimental Fast Open option
    /// (Linux `syn_fastopen_exp`).
    #[inline]
    pub const fn syn_fastopen_exp(&self) -> bool {
        matches!(
            self.role,
            OpenRole::Active(ActiveHandshake {
                fastopen: ActiveFastOpen::Sent {
                    opt: FastOpenOpt::Experimental,
                    ..
                },
                ..
            })
        )
    }

    /// True if an active SYN carried payload data (Linux `syn_data`).
    #[inline]
    pub const fn syn_data(&self) -> bool {
        matches!(
            self.role,
            OpenRole::Active(ActiveHandshake {
                fastopen: ActiveFastOpen::Sent {
                    data: SynData::Sent | SynData::Acked,
                    ..
                },
                ..
            })
        )
    }

    /// True if an active Fast Open SYN carried an option or payload data.
    #[inline]
    pub const fn active_fastopen_sent(&self) -> bool {
        self.syn_fastopen() || self.syn_data()
    }

    /// True if active Fast Open blackhole recovery check is armed
    /// (Linux `syn_fastopen_ch`).
    #[inline]
    pub const fn blackhole_check(&self) -> bool {
        matches!(
            self.role,
            OpenRole::Active(ActiveHandshake {
                blackhole_check: true,
                ..
            })
        )
    }

    /// Mark this connection as a normal passive child.
    #[inline]
    pub fn set_passive(&mut self) {
        self.role = OpenRole::Passive(PassiveHandshake::Normal);
    }

    /// Mark this passive child as a Fast Open child awaiting its ACK.
    #[inline]
    pub fn enter_passive_fastopen(&mut self) {
        self.role = OpenRole::Passive(PassiveHandshake::FastOpenPending);
    }

    /// Transition a pending passive Fast Open child to acknowledged.
    #[inline]
    pub fn ack_passive_fastopen(&mut self) {
        if let OpenRole::Passive(p @ PassiveHandshake::FastOpenPending) = &mut self.role {
            *p = PassiveHandshake::FastOpenAcked;
        }
    }

    /// Transition a pending passive Fast Open child to reset-aborted.
    #[inline]
    pub fn reset_passive_fastopen(&mut self) {
        if let OpenRole::Passive(p @ PassiveHandshake::FastOpenPending) = &mut self.role {
            *p = PassiveHandshake::FastOpenReset;
        }
    }

    /// Defer the active SYN until the first write (`TCP_FASTOPEN_CONNECT`).
    #[inline]
    pub fn set_deferred(&mut self) {
        debug_assert!(matches!(self.role, OpenRole::Active(_)));
        if let OpenRole::Active(a) = &mut self.role {
            a.fastopen = ActiveFastOpen::Deferred;
        }
    }

    /// Clear a deferred active SYN without disturbing already-sent Fast Open state.
    #[inline]
    pub fn clear_deferred(&mut self) {
        if let OpenRole::Active(a) = &mut self.role
            && a.fastopen == ActiveFastOpen::Deferred
        {
            a.fastopen = ActiveFastOpen::None;
        }
    }

    /// Arm the active Fast Open blackhole-recovery check.
    #[inline]
    pub fn arm_blackhole_check(&mut self) {
        debug_assert!(matches!(self.role, OpenRole::Active(_)));
        if let OpenRole::Active(a) = &mut self.role {
            a.blackhole_check = true;
        }
    }

    /// Record that the active SYN carried a Fast Open option.
    #[inline]
    pub fn mark_active_fastopen_opt(&mut self, exp: bool) {
        debug_assert!(matches!(self.role, OpenRole::Active(_)));
        let opt = if exp {
            FastOpenOpt::Experimental
        } else {
            FastOpenOpt::Standard
        };
        if let OpenRole::Active(a) = &mut self.role {
            let data = match a.fastopen {
                ActiveFastOpen::Sent { data, .. } => data,
                ActiveFastOpen::None | ActiveFastOpen::Deferred => SynData::None,
            };
            a.fastopen = ActiveFastOpen::Sent { opt, data };
        }
    }

    /// Record that the active SYN carried payload data.
    #[inline]
    pub fn mark_active_syn_data(&mut self) {
        debug_assert!(matches!(self.role, OpenRole::Active(_)));
        if let OpenRole::Active(a) = &mut self.role {
            let opt = match a.fastopen {
                ActiveFastOpen::Sent { opt, .. } => opt,
                ActiveFastOpen::None | ActiveFastOpen::Deferred => FastOpenOpt::None,
            };
            a.fastopen = ActiveFastOpen::Sent {
                opt,
                data: SynData::Sent,
            };
        }
    }

    /// Record that the peer's SYN-ACK acknowledged our active SYN payload.
    #[inline]
    pub fn mark_active_syn_data_acked(&mut self) {
        if let OpenRole::Active(ActiveHandshake {
            fastopen: ActiveFastOpen::Sent { data, .. },
            ..
        }) = &mut self.role
            && *data == SynData::Sent
        {
            *data = SynData::Acked;
        }
    }
}

/// What the retransmission timer is running for
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Tmr {
    /// Unacknowledged data/SYN/FIN (RFC 6298)
    Rtx,
    /// Zero-window probe (persist)
    Probe,
    /// RACK reordering window (Linux ICSK_TIME_REO_TIMEOUT)
    Reo,
    /// Tail loss probe (Linux ICSK_TIME_LOSS_PROBE)
    LossProbe,
}

/// The kind in the top three bits (0: none), the deadline (ms) below
impl Word for Option<(Tmr, u64)> {
    fn pack(self) -> u64 {
        match self {
            None => 0,
            Some((k, t)) => {
                let k = match k {
                    Tmr::Rtx => 1,
                    Tmr::Probe => 2,
                    Tmr::Reo => 3,
                    Tmr::LossProbe => 4,
                };
                k << 61 | t.min(TMR_AT)
            }
        }
    }

    fn unpack(w: u64) -> Self {
        let t = w & TMR_AT;
        match w >> 61 {
            1 => Some((Tmr::Rtx, t)),
            2 => Some((Tmr::Probe, t)),
            3 => Some((Tmr::Reo, t)),
            4 => Some((Tmr::LossProbe, t)),
            _ => None,
        }
    }
}

/// The deadline bits of a packed `Tmr`
const TMR_AT: u64 = (1 << 61) - 1;

/// The control block's fields /proc/net/tcp reads with no lock (Linux
/// get_tcp4_sock's racy reads: icsk_pending and icsk_timeout, the
/// keepalive timer, icsk_backoff, icsk_probes_out, icsk_rto, icsk_ack
/// ato / quick / pingpong, snd_cwnd, snd_ssthresh, mss_cache,
/// fastopenq.max_qlen). They are the block's own fields, not copies,
/// kept apart from it so a reader may load them while the socket
/// lock's holder stores them: the socket shares this with its block
/// (`TcpSock.live`), and the block with its `Cong`. One writer: the
/// block's holder.
#[derive(Debug, Default)]
pub struct Live {
    /// The retransmit or zero-window probe timer and its deadline
    pub(super) tmr: SoleCell<Option<(Tmr, u64)>>,
    /// TIME_WAIT 2MSL or orphan FIN_WAIT_2 deadline
    pub(super) wait_at: SoleCell<Option<u64>>,
    /// Keepalive deadline
    pub(super) keep_at: SoleCell<Option<u64>>,
    /// RTO before backoff (ms)
    pub(super) rto: SoleCell<u64>,
    /// Consecutive timeouts / probes (exponential backoff)
    pub(super) backoff: SoleCell<u32>,
    /// Retransmission timeouts since SND.UNA last moved (Linux
    /// icsk_retransmits): what tcp_write_timeout counts; a shrunk-window
    /// probe is not one
    pub(super) retransmits: SoleCell<u32>,
    /// Zero-window or keepalive probes without an answer
    pub(super) probes: SoleCell<u32>,
    /// Send MSS: payload per segment (min(peer's MSS option, path MTU -
    /// 40, TCP_MAXSEG) less option bytes)
    pub(super) mss: SoleCell<u32>,
    /// Delayed ACK (Linux icsk_ack): ACKs left to send at once
    /// (quickack mode), interactive (replies follow data, ACKs ride on
    /// them), the adaptive delay (ms; 0 until data arrives)
    pub(super) quick: SoleCell<u32>,
    pub(super) pingpong: SoleCell<bool>,
    pub(super) ato: SoleCell<u64>,
    /// `Cong`'s window and slow start threshold (packets)
    pub(super) cwnd: SoleCell<u32>,
    pub(super) ssthresh: SoleCell<u32>,
    /// TCP_FASTOPEN queue length. The socket's, not the connection's
    /// (Linux fastopenq, in the accept queue): a new block keeps it, a
    /// listener's child starts at 0
    pub(super) fastopen: SoleCell<u32>,
    /// A writer or poll found the send buffer full (Linux SOCK_NOSPACE,
    /// a socket flag: set lock-free by tcp_poll and under the lock by a
    /// waiting sender, cleared when an ACK makes the socket writable,
    /// sk_stream_write_space); the window validation reads it. Survives
    /// a new block, as the socket's.
    pub(super) nospace: AtomicBool,
    /// Truesize in the socket's backlog (Linux sk_backlog.len, which
    /// tcp_space reads): stored under `slock` as the backlog grows and
    /// when a release zeroes it, read by the block's holder. The
    /// socket's: survives a new block.
    pub(super) backlog_len: core::sync::atomic::AtomicUsize,
}

impl Live {
    /// A new connection's values; `fastopen` stays (`TcpCb::new`, then
    /// `Cong::new`)
    fn reset(&self) {
        self.tmr.set(None);
        self.wait_at.set(None);
        self.keep_at.set(None);
        self.rto.set(RTO_INIT);
        self.backoff.set(0);
        self.retransmits.set(0);
        self.probes.set(0);
        self.mss.set(MSS_DEFAULT);
        self.quick.set(0);
        self.pingpong.set(false);
        self.ato.set(0);
    }
}

/// The out-of-order queue (Linux tp->out_of_order_queue): received
/// skbs beyond RCV.NXT in an rbtree by sequence number, linked through
/// their own `rb` node, so queueing allocates nothing (Linux
/// tcp_data_queue_ofo). An skb wholly inside one held already is
/// dropped; one starting where another starts and reaching past it
/// replaces it, and the ones it covers after it go; partial overlaps
/// stay and are trimmed as they reach RCV.NXT (tcp_ofo_queue).
#[derive(Default)]
pub struct Ooo {
    tree: SkbTree,
    /// The skbs' truesize (their part of Linux sk_rmem_alloc)
    truesize: usize,
    /// Skbs dropped as covered since the owner last looked (Linux
    /// TCPOFOMerge)
    pub(super) merged: u64,
}

/// A contiguous range of the out-of-order queue (Linux
/// tcp_collapse_ofo_queue's head, start, end, range_truesize)
#[derive(Clone, Copy, Debug)]
pub(super) struct OooRange {
    /// Its first skb's sequence number
    pub head: Seq,
    pub start: Seq,
    pub end: Seq,
    pub head_truesize: usize,
    pub truesize: usize,
}

/// `skb`'s payload end (its `end_seq` less a FIN)
fn data_end(skb: &SkBuff) -> Seq {
    skb.tcp().seq + skb.len() as u32
}

impl Ooo {
    #[cfg(test)]
    pub fn bytes(&self) -> usize {
        self.tree.iter().map(|s| s.len()).sum()
    }

    /// The skbs' truesize, charged to the receive buffer
    pub fn truesize(&self) -> usize {
        self.truesize
    }

    #[cfg(test)]
    pub fn pieces(&self) -> usize {
        self.tree.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tree.is_empty()
    }

    /// Queue `skb` (payload at `skb.tcp.seq`, beyond RCV.NXT; Linux
    /// tcp_data_queue_ofo). Duplicate bytes go into `d` (Linux
    /// tcp_dsack_set / tcp_dsack_extend: wholly covered, a partial
    /// overlap with the one before, the ones it covers); returns what
    /// became of it and how many D-SACK blocks were started (each a
    /// TCPDSACKOfoSent)
    pub fn insert(&mut self, mut skb: Box<SkBuff>, mut d: Option<&mut Dsack>) -> (Ins, u64) {
        let (seq, end) = (skb.tcp().seq, data_end(&skb));
        let mut sets = 0;
        let mut c = self.tree.cursor_floor_mut(|x| x.tcp().seq.before_eq(seq));
        if let Some(prev) = c.current() {
            let pend = data_end(prev);
            if end.before_eq(pend) {
                // Wholly inside one held: drop
                self.merged += 1;
                if let Some(d) = d.as_deref_mut() {
                    d.on = false;
                    sets += u64::from(d.extend(seq, end));
                }
                return (Ins::Covered, sets);
            }
            if prev.tcp().seq == seq {
                // It covers `prev` (Linux rb_replace_node)
                let pseq = prev.tcp().seq;
                let ts = skb.truesize();
                let old = c.replace_current(skb);
                self.truesize = self.truesize + ts - old.truesize();
                self.merged += 1;
                if let Some(d) = d.as_deref_mut() {
                    sets += u64::from(d.extend(pseq, pend));
                }
                sets += self.drop_covered(seq, end, d);
                return (Ins::Queued, sets);
            }
            if seq.before(pend) {
                // Partial overlap with the one before
                if let Some(d) = d.as_deref_mut() {
                    d.on = false;
                    sets += u64::from(d.extend(seq, pend));
                }
            } else {
                // Linux tcp_ooo_try_coalesce. What it covers beyond
                // stays, as there: `take` drops it
                let mut s = Some(skb);
                let r = c.with_current_mut(|p| {
                    let s = s.take().expect("insert: taken once");
                    super::input::try_coalesce(p, s)
                });
                skb = match r {
                    Some(Ok(delta)) => {
                        self.truesize += delta;
                        return (Ins::Merged, sets);
                    }
                    Some(Err(s)) => s,
                    None => s.take().expect("insert: no current"),
                };
            }
        }
        self.truesize += skb.truesize();
        self.tree
            .insert_by(skb, |a, b| a.tcp().seq.before(b.tcp().seq));
        sets += self.drop_covered(seq, end, d);
        (Ins::Queued, sets)
    }

    /// Remove the skbs after the one at `seq` that [`seq`, `end`)
    /// covers, their bytes D-SACKed, and D-SACK the overlap with the
    /// first it does not cover (Linux tcp_data_queue_ofo merge_right)
    fn drop_covered(&mut self, seq: Seq, end: Seq, mut d: Option<&mut Dsack>) -> u64 {
        let mut sets = 0;
        let mut c = self.tree.cursor_floor_mut(|x| x.tcp().seq.before_eq(seq));
        c.move_next();
        while let Some(n) = c.current() {
            let (nseq, nend) = (n.tcp().seq, data_end(n));
            if end.before_eq(nseq) {
                break;
            }
            if nend.after(end) {
                if let Some(d) = d.as_deref_mut() {
                    sets += u64::from(d.extend(nseq, end));
                }
                break;
            }
            if let Some(gone) = c.remove_current() {
                self.truesize -= gone.truesize();
                self.merged += 1;
            }
            if let Some(d) = d.as_deref_mut() {
                sets += u64::from(d.extend(nseq, nend));
            }
        }
        sets
    }

    /// The end of the last skb's payload (Linux ooo_last_skb)
    pub(super) fn last_end(&self) -> Option<Seq> {
        self.tree.last().map(data_end)
    }

    /// The range of contiguous or overlapping skbs that starts with the
    /// first skb after `from` (None: the first skb), read in place
    /// (Linux tcp_collapse_ofo_queue's walk)
    pub(super) fn range_after(&mut self, from: Option<Seq>) -> Option<OooRange> {
        let mut c = match from {
            None => self.tree.cursor_front_mut(),
            Some(f) => {
                let mut c = self.tree.cursor_floor_mut(|x| x.tcp().seq.before_eq(f));
                if c.current().is_some() {
                    c.move_next();
                } else {
                    c = self.tree.cursor_front_mut();
                }
                c
            }
        };
        let head = c.current()?;
        let mut r = OooRange {
            head: head.tcp().seq,
            start: head.tcp().seq,
            end: data_end(head),
            head_truesize: head.truesize(),
            truesize: head.truesize(),
        };
        while let Some(n) = c.peek_next() {
            let (seq, end) = (n.tcp().seq, data_end(n));
            if seq.after(r.end) || end.before(r.start) {
                break;
            }
            r.truesize += n.truesize();
            if seq.before(r.start) {
                r.start = seq;
            }
            if end.after(r.end) {
                r.end = end;
            }
            c.move_next();
        }
        Some(r)
    }

    /// Unlink the skbs of range `r` (from its head up to its end), in
    /// sequence order, leaving the rest of the tree as it is
    pub(super) fn take_range(&mut self, r: &OooRange) -> SkbHead<Box<SkBuff>> {
        let mut q = SkbHead::new();
        let mut c = self
            .tree
            .cursor_floor_mut(|x| x.tcp().seq.before_eq(r.head));
        while let Some(s) = c.current() {
            if s.tcp().seq.after(r.end) {
                break;
            }
            let Some(s) = c.remove_current() else {
                break;
            };
            self.truesize -= s.truesize();
            q.push_back(s);
        }
        q
    }

    /// Queue the skbs of `q` (a range `take_range` gave, collapsed)
    pub(super) fn put_all(&mut self, mut q: SkbHead<Box<SkBuff>>) {
        while let Some(s) = q.pop_front() {
            self.truesize += s.truesize();
            self.tree
                .insert_by(s, |a, b| a.tcp().seq.before(b.tcp().seq));
        }
    }

    /// Drop the last skb unless `seq` lies after it: its truesize if
    /// one went (Linux tcp_prune_ofo_queue, from the highest sequence
    /// down, stopping where the incoming skb would land last)
    pub fn prune_after(&mut self, seq: Seq) -> Option<usize> {
        let mut c = self.tree.cursor_back_mut();
        match c.current() {
            Some(l) if seq.before_eq(l.tcp().seq) => {}
            _ => return None,
        }
        let gone = c.remove_current()?;
        self.truesize -= gone.truesize();
        Some(gone.truesize())
    }

    /// The first skb that reaches `nxt`, its payload trimmed to start
    /// there; skbs `nxt` already passed are dropped on the way (Linux
    /// tcp_ofo_queue). Bytes of each below `high` (RCV.NXT before the
    /// walk) are D-SACKed into `d`; returns how many blocks that started
    pub fn take(
        &mut self,
        nxt: Seq,
        high: Seq,
        mut d: Option<&mut Dsack>,
    ) -> (Option<Box<SkBuff>>, u64) {
        let mut sets = 0;
        loop {
            let Some(first) = self.tree.first() else {
                return (None, sets);
            };
            if first.tcp().seq.after(nxt) {
                return (None, sets);
            }
            let Some(mut skb) = self.tree.pop_first() else {
                return (None, sets);
            };
            self.truesize -= skb.truesize();
            let (seq, end) = (skb.tcp().seq, data_end(&skb));
            if seq.before(high)
                && let Some(d) = d.as_deref_mut()
            {
                let e = if end.before(high) { end } else { high };
                sets += u64::from(d.extend(seq, e));
            }
            if end.after(nxt) {
                let skip = nxt.distance(seq) as usize;
                // Without memory it is dropped, as tcp_prune_ofo_queue
                // drops what was SACKed: the peer keeps it until ACKed
                if skb.eat(skip) {
                    skb.tcp_mut().seq = nxt;
                    return (Some(skb), sets);
                }
            }
        }
    }
}

/// What became of an skb offered to the out-of-order queue
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ins {
    Queued,
    /// Its bytes were all held already
    Covered,
    /// Joined to the one it continues
    Merged,
}

/// The control block
pub struct TcpCb {
    pub state: TcpState,
    pub cfg: Cfg,
    pub opts: Opts,

    pub iss: Seq,
    pub snd_una: Seq,
    /// Next sequence number to send (Linux snd_nxt: never moves back)
    pub snd_nxt: Seq,
    /// Highest sequence number sent + 1
    pub snd_max: Seq,
    /// Peer's window in bytes (scaled)
    pub snd_wnd: u32,
    /// Linux snd_wl1: the sequence of the segment that last updated the
    /// window
    pub(super) snd_wl1: Seq,
    /// Largest window the peer offered (RFC 5961 ACK range)
    pub(super) max_wnd: u32,
    /// Unsent data (Linux sk_write_queue): skbs of up to an MSS each,
    /// filled by the sender
    pub(super) wq: SkbHead<Box<SkBuff>>,
    /// Sent, unacknowledged segments by sequence (Linux tcp_rtx_queue)
    pub(super) rtx: SkbTree,
    /// The same skbs by send time (Linux tsorted_sent_queue)
    pub(super) sent: super::tsorted::Sent,
    /// End of the data queued (Linux write_seq; the FIN is after it)
    pub(super) write_seq: Seq,
    /// Linux sk_sndbuf: the send buffer, in skb truesize (the socket's
    /// SO_SNDBUF, grown by tcp_sndbuf_expand)
    pub sndbuf: u32,
    /// Truesize of the write and retransmit queues' skbs (Linux
    /// sk_wmem_queued): each skb's head and its payload
    pub(super) wmem_queued: usize,
    /// The user closed the sending side: a FIN follows the queued data
    pub(super) fin_queued: bool,
    /// End of the last segment shorter than the MSS (Nagle, Minshall)
    pub(super) snd_sml: Seq,

    pub irs: Seq,
    pub rcv_nxt: Seq,
    /// Right edge of the window last advertised (it moves left only for
    /// the zero window of `ack_nomem`)
    pub(super) rcv_adv: Seq,
    /// The furthest right edge ever advertised: the peer may have sent
    /// that far (Linux rcv_mwnd_seq, RFC 7323 2.4)
    pub(super) rcv_mwnd_seq: Seq,
    /// RCV.NXT when that window was sent (RFC 7323 Last.ACK.sent)
    pub(super) rcv_wup: Seq,
    /// In-order data not yet read (Linux sk_receive_queue): skbs from
    /// `copied_seq` on (the first may start before it)
    pub(super) rcvq: SkbHead<Box<SkBuff>>,
    /// The next byte the reader takes (Linux copied_seq)
    pub(super) copied_seq: Seq,
    /// Send urgent pointer (Linux tp->snd_up): equals snd_una outside urgent mode
    pub(super) snd_up: Seq,
    /// Sequence number of the received urgent byte (Linux tp->urg_seq)
    pub(super) urg_seq: Seq,
    /// Urgent byte state (0, TCP_URG_NOTYET, TCP_URG_VALID | byte, TCP_URG_READ)
    pub(super) urg_data: u16,
    /// Bytes readable: RCV.NXT - copied_seq, less a received FIN
    pub(super) rcv_bytes: usize,
    pub(super) ooo: Ooo,
    /// A FIN seen beyond a hole: its sequence number
    pub(super) ooo_fin: Option<Seq>,
    /// The peer's FIN was taken (Linux SOCK_DONE): nothing more comes
    pub fin_rcvd: bool,
    /// Linux sk_rcvbuf: the receive buffer, in skb truesize (the
    /// socket's SO_RCVBUF, grown by tcp_rcv_space_adjust)
    pub rcvbuf: u32,
    /// Linux sk_userlocks (`buf::RCVBUF_LOCK`, `buf::SNDBUF_LOCK`):
    /// SO_RCVBUF / SO_SNDBUF were set, the buffers are not tuned
    pub userlocks: u8,
    /// Truesize of the receive and out-of-order queues' skbs (Linux
    /// sk_rmem_alloc): the receive queue's here, the out-of-order
    /// queue's in `ooo`
    pub(super) rcvq_truesize: usize,
    /// Payload per truesize byte of received skbs, in 1/256 (Linux
    /// scaling_ratio: tcp_win_from_space)
    pub(super) scaling_ratio: u8,
    /// Linux rcv_ssthresh: the window grows to it (tcp_grow_window)
    pub(super) rcv_ssthresh: u32,
    /// Linux window_clamp: the largest window offered
    pub(super) window_clamp: u32,
    /// Receive-side RTT estimate (Linux rcv_rtt_est, `buf::RcvRtt`)
    pub(super) rcv_rtt: super::buf::RcvRtt,
    /// What the reader copied in the last RTT (Linux rcvq_space,
    /// `buf::RcvqSpace`)
    pub(super) rcvq_space: super::buf::RcvqSpace,
    /// Memory queued since the last collapse (Linux
    /// rcv_collapse_credit)
    pub(super) collapse_credit: u32,
    /// A listener's child not accepted yet (Linux: no sk_socket)
    pub unaccepted: bool,
    /// The rate cwnd allows, bytes/s (Linux sk_pacing_rate, which hk
    /// computes but does not pace by: it sizes GSO skbs)
    pub(super) pacing_rate: u64,
    /// What one skb may hold, from the route (Linux sk_gso_max_*)
    pub(super) gso: GsoMax,
    /// When data last went out, ns (Linux tcp_wstamp_ns, not paced)
    pub(super) wstamp_ns: u64,
    /// No more data will be read (close or SHUT_RD): new data in
    /// FIN_WAIT_1/2 resets the connection (Linux tcp_rcv_state_process)
    pub rcv_shut: bool,

    /// Window scale shifts: the peer's (applied to its window field)
    /// and ours; 0 unless both SYNs carried the option
    pub snd_wscale: u8,
    pub rcv_wscale: u8,
    pub wscale_ok: bool,
    /// Timestamps negotiated
    pub ts_ok: bool,
    /// SACK negotiated (Linux rx_opt.sack_ok: `SACK_SEEN`, plus
    /// `DSACK_SEEN` once the peer sent a D-SACK); before the handshake
    /// completes, whether we offer or accept it
    pub sack_ok: u8,
    /// Out-of-order data reported to the peer, the newest block first
    /// (Linux selective_acks, rx_opt.num_sacks)
    pub(super) selective_acks: Sacks,
    /// A duplicate to report once (Linux rx_opt.dsack, duplicate_sack)
    pub(super) dsack: Dsack,
    /// TSval = clock + ts_off
    pub(super) ts_off: u32,
    /// TS.Recent and the clock when it was stored
    pub(super) ts_recent: u32,
    pub(super) ts_stamp: u64,
    /// Latest clock value seen (ms; stamps segments built without `now`)
    pub(super) clock: u64,
    /// The monotonic clock when last read, ns, and in us (Linux
    /// tcp_clock_cache, tcp_mstamp: refreshed at every entry, `tick`):
    /// send times and RTTs of loss detection and congestion control
    pub(super) tcp_clock_cache: u64,
    pub(super) tcp_mstamp: u64,

    pub(super) peer_mss: u32,
    /// Fixed IP + TCP header bytes (40 for IPv4, 60 for IPv6)
    pub hdr_len: u16,
    /// Path MTU - `hdr_len` (route, then ICMP frag needed / Packet Too Big)
    pub(super) path_mss: u32,
    /// Path MTU probing (`mtup`)
    pub(super) mtup: super::mtup::Mtup,
    /// Extra IP header option bytes (`IP_OPTIONS`, Linux `icsk_ext_hdr_len`)
    pub(super) ext_hdr_len: u32,
    /// MSS we advertise (our device MTU - `hdr_len`)
    pub adv_mss: u32,

    /// Linux srtt_us (8 x SRTT), mdev_us (4 x mean deviation),
    /// mdev_max_us (the round's maximum), rttvar_us, us; rtt_seq: the
    /// SND.NXT that ends the round
    pub(super) srtt_us: u32,
    pub(super) mdev_us: u32,
    pub(super) mdev_max_us: u32,
    pub(super) rttvar_us: u32,
    pub(super) rtt_seq: Seq,
    /// Structured handshake & Fast Open state
    pub handshake: HandshakeState,
    /// Header prediction (Linux pred_flags): the header length, flags
    /// (ACK only, PSH ignored) and window field word of the segment the
    /// fast path takes, 0 when off
    pub(super) pred_flags: u32,
    /// The first retransmission of the episode, ms (Linux
    /// retrans_stamp: the retry and user timeouts count from it, the
    /// timestamp echo is compared with it for undo)
    pub(super) rtx_stamp: Option<u64>,
    /// The first zero-window probe of a series, ms (Linux
    /// icsk_probes_tstamp)
    pub(super) probes_tstamp: Option<u64>,
    /// Last ACK received / last data sent (keepalive, cwnd restart)
    pub(super) rcv_tstamp: u64,
    pub(super) lsndtime: u64,

    pub(super) cong: Cong,

    /// Packets sent and not cumulatively acknowledged, of them SACKed
    /// (without SACK: duplicate ACKs), marked lost and retransmitted
    /// (Linux packets_out, sacked_out, lost_out, retrans_out)
    pub(super) packets_out: u32,
    pub(super) sacked_out: u32,
    pub(super) lost_out: u32,
    pub(super) retrans_out: u32,
    /// Packets delivered and marked lost, ever (Linux delivered, lost)
    pub(super) delivered: u32,
    pub(super) lost: u32,
    /// Reordering degree (packets) and times seen (Linux reordering,
    /// reord_seen)
    pub(super) reordering: u32,
    pub(super) reord_seen: u32,
    /// Congestion state (Linux icsk_ca_state)
    pub(super) ca_state: CaState,
    /// SND.NXT when the recovery or loss episode began (Linux high_seq)
    pub(super) high_seq: Seq,
    /// Undo (Linux undo_marker, None for 0; undo_retrans; prior_ssthresh,
    /// 0 for none; prior_cwnd), windows in packets
    pub(super) undo_marker: Option<Seq>,
    pub(super) undo_retrans: i32,
    pub(super) prior_ssthresh: u32,
    pub(super) prior_cwnd: u32,
    /// F-RTO runs for the current timeout (Linux tp->frto)
    pub(super) frto: bool,
    /// Proportional rate reduction (Linux prr_delivered, prr_out)
    pub(super) prr_delivered: u32,
    pub(super) prr_out: u32,
    /// Where retransmission resumes: the seq of that skb (Linux
    /// retransmit_skb_hint)
    pub(super) rtx_hint: Option<Seq>,
    /// The skb after the highest SACKed one, by seq; None: past the
    /// queue (Linux highest_sack)
    pub(super) highest_sack: Option<Seq>,
    /// RACK loss detection state (Linux rack)
    pub(super) rack: Rack,
    /// SND.NXT after a loss probe went out, until its episode ends
    /// (Linux tlp_high_seq, None for 0); the probe was a retransmission
    /// (tlp_retrans)
    pub(super) tlp_high_seq: Option<Seq>,
    pub(super) tlp_retrans: bool,
    /// Duplicates the peer D-SACKed (Linux dsack_dups)
    pub(super) dsack_dups: u32,
    /// The last ACK's SACK blocks, sorted, at the end (Linux
    /// recv_sack_cache)
    pub(super) recv_sack_cache: [(Seq, Seq); NUM_SACKS],
    /// The receiver reneged on SACKs; until the loss is recovered from
    /// (Linux is_sack_reneg)
    pub(super) is_sack_reneg: bool,
    /// The ACK being processed echoed this TSval (Linux
    /// rx_opt.saw_tstamp and rcv_tsecr)
    pub(super) rcv_tsecr: Option<u32>,
    /// The windowed minimum RTT, us (Linux rtt_min)
    pub(super) rtt_min: crate::util::win_minmax::Minmax,
    /// Delayed ACK state
    pub(super) dack: Dack,
    /// The fields /proc/net/tcp reads with no lock: timers, RTO and
    /// backoff, probes, MSS, the delayed ACK mode, cwnd / ssthresh
    pub live: Arc<Live>,

    /// Closed by the user (no file refers to it any more)
    pub orphan: bool,
    /// Last ICMP error (Linux sk_err_soft), reported if the connection
    /// times out; an acceptable ACK clears it
    pub soft_err: Option<KernelError>,
    /// The peer showed forward progress: the next segment out confirms
    /// the next hop's neighbour, which clears it (Linux
    /// sk_dst_pending_confirm, sk_dst_confirm)
    pub dst_pending_confirm: bool,
    /// The timeout of the timewait entry it is handed to (ms; Linux
    /// tcp_time_wait's timeo)
    pub(super) tw_timeo: u64,
    /// Input runs from the backlog, the socket owned (Linux
    /// sock_owned_by_user in tcp_rcv_state_process)
    pub owned: bool,
    /// An ACK must go out now (pure ACK if no data segment carries it)
    pub(super) ack_now: bool,
    /// Writers waiting for the connection (Linux sk_write_pending): the
    /// handshake's last ACK rides on their data
    pub(super) write_pending: u32,
    /// In-order data was dropped for memory: the next ACK offers a zero
    /// window (Linux ICSK_ACK_NOMEM)
    pub(super) ack_nomem: bool,
    /// When the last out-of-window / challenge ACK went out
    pub(super) last_oow: Option<u64>,
    /// Counters (TCP_INFO)
    pub(super) stats: Stats,
    /// Quanta held in the global TCP memory; counts the socket too
    held: mem::Held,
    /// The namespace's MIBs, counted in as Linux counts in
    /// sock_net(sk)->mib (None: not counted, unit tests)
    pub mib: Option<Arc<NetMib>>,
    /// The namespace's shared TCP state
    pub net: Arc<TcpNet>,
}

/// Counters for TCP_INFO; the u32 ones wrap, as Linux tcp_info's
#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub total_retrans: u32,
    pub segs_out: u32,
    pub segs_in: u32,
    pub data_segs_out: u32,
    pub data_segs_in: u32,
    pub bytes_acked: u64,
    pub bytes_received: u64,
    pub bytes_sent: u64,
    pub bytes_retrans: u64,
    pub last_data_recv: u64,
    pub rto_count: u32,
}

impl TcpCb {
    /// Initialize a pre-allocated `Box<MaybeUninit<TcpCb>>` in place so the
    /// ~1.2 KiB `TcpCb` never sits on the NAPI/syscall stack and callers can
    /// pre-allocate before mutating hash/bind tables.
    #[inline(never)]
    pub fn write_box(
        mut slot: Box<core::mem::MaybeUninit<Self>>,
        cfg: Cfg,
        live: Arc<Live>,
        net: Arc<TcpNet>,
    ) -> Box<Self> {
        slot.write(Self::new(cfg, live, net));
        // SAFETY: `slot` was just initialized above.
        unsafe { slot.assume_init() }
    }

    /// Allocate a closed control block directly on the heap via
    /// `try_box_uninit` so the ~1.2 KiB `TcpCb` never sits on the
    /// NAPI/syscall stack.
    #[inline(never)]
    pub fn try_new_box(
        cfg: Cfg,
        live: Arc<Live>,
        net: Arc<TcpNet>,
    ) -> Result<Box<Self>, KernelError> {
        let slot = crate::util::kalloc::try_box_uninit::<Self>()?;
        Ok(Self::write_box(slot, cfg, live, net))
    }

    /// A closed IPv6 control block (`hdr_len = HDRS6`, 40 IPv6 + 20 TCP).
    #[cfg(test)]
    #[inline(always)]
    pub fn new_v6(cfg: Cfg, live: Arc<Live>, net: Arc<TcpNet>) -> Self {
        let mut cb = Self::new(cfg, live, net);
        cb.set_ip_hdr_len(crate::net::inet6::ipv6::IPV6_HLEN as u16);
        cb
    }

    /// Fixed IP + TCP header length in bytes (40 for IPv4, 60 for IPv6).
    #[inline]
    pub fn hdr_len(&self) -> u32 {
        u32::from(self.hdr_len)
    }

    /// Configure the fixed IP header length (`20` for IPv4, `40` for IPv6);
    /// sets `hdr_len = ip_hlen + 20` and adjusts initial `path_mss`.
    #[inline]
    pub fn set_ip_hdr_len(&mut self, ip_hlen: u16) {
        self.hdr_len = ip_hlen + super::output::HLEN as u16;
        self.path_mss = self.path_mss.min(65535u32.saturating_sub(self.hdr_len()));
    }

    /// A closed control block, its lockless fields in `live` (reset,
    /// but for the socket's own: see `Live`)
    #[inline(always)]
    pub fn new(cfg: Cfg, live: Arc<Live>, net: Arc<TcpNet>) -> Self {
        live.reset();
        Self {
            state: Default::default(),
            cfg,
            opts: Default::default(),
            iss: Default::default(),
            snd_una: Default::default(),
            snd_nxt: Default::default(),
            snd_max: Default::default(),
            snd_wnd: Default::default(),
            snd_wl1: Default::default(),
            max_wnd: Default::default(),
            wq: Default::default(),
            rtx: Default::default(),
            sent: Default::default(),
            write_seq: Default::default(),
            sndbuf: 128 * 1024,
            wmem_queued: 0,
            fin_queued: Default::default(),
            snd_sml: Default::default(),
            irs: Default::default(),
            rcv_nxt: Default::default(),
            rcv_adv: Default::default(),
            rcv_mwnd_seq: Default::default(),
            rcv_wup: Default::default(),
            rcvq: Default::default(),
            copied_seq: Default::default(),
            snd_up: Seq::ZERO,
            urg_seq: Seq::ZERO,
            urg_data: 0,
            rcv_bytes: Default::default(),
            ooo: Default::default(),
            ooo_fin: Default::default(),
            fin_rcvd: false,
            rcvbuf: 128 * 1024,
            userlocks: 0,
            rcvq_truesize: 0,
            scaling_ratio: super::buf::DEFAULT_SCALING_RATIO,
            rcv_ssthresh: 0,
            window_clamp: 0,
            rcv_rtt: Default::default(),
            rcvq_space: Default::default(),
            collapse_credit: 0,
            unaccepted: false,
            pacing_rate: u64::MAX,
            gso: GsoMax::default(),
            wstamp_ns: 0,
            rcv_shut: Default::default(),
            snd_wscale: Default::default(),
            rcv_wscale: Default::default(),
            wscale_ok: Default::default(),
            ts_ok: Default::default(),
            sack_ok: Default::default(),
            selective_acks: Default::default(),
            dsack: Default::default(),
            ts_off: Default::default(),
            ts_recent: Default::default(),
            ts_stamp: Default::default(),
            clock: Default::default(),
            tcp_clock_cache: 0,
            tcp_mstamp: 0,
            peer_mss: MSS_DEFAULT,
            hdr_len: HDRS as u16,
            path_mss: 65495,
            mtup: Default::default(),
            ext_hdr_len: 0,
            adv_mss: MSS_DEFAULT,
            srtt_us: 0,
            mdev_us: 0,
            mdev_max_us: 0,
            rttvar_us: 0,
            rtt_seq: Seq::ZERO,
            handshake: HandshakeState::default(),
            pred_flags: 0,
            rtx_stamp: Default::default(),
            probes_tstamp: None,
            rcv_tstamp: Default::default(),
            lsndtime: Default::default(),
            cong: Cong::new(live.clone()),
            packets_out: 0,
            sacked_out: 0,
            lost_out: 0,
            retrans_out: 0,
            delivered: 0,
            lost: 0,
            reordering: cfg.reordering,
            reord_seen: 0,
            ca_state: CaState::Open,
            high_seq: Seq::ZERO,
            undo_marker: None,
            undo_retrans: -1,
            prior_ssthresh: 0,
            prior_cwnd: 0,
            frto: false,
            prr_delivered: 0,
            prr_out: 0,
            rtx_hint: None,
            highest_sack: None,
            rack: Rack::default(),
            tlp_high_seq: None,
            tlp_retrans: false,
            dsack_dups: 0,
            recv_sack_cache: [(Seq::ZERO, Seq::ZERO); NUM_SACKS],
            is_sack_reneg: false,
            rcv_tsecr: None,
            rtt_min: min_rtt_none(),
            dack: Default::default(),
            orphan: Default::default(),
            soft_err: Default::default(),
            dst_pending_confirm: false,
            tw_timeo: TIMEWAIT_LEN,
            owned: false,
            ack_now: Default::default(),
            write_pending: Default::default(),
            ack_nomem: Default::default(),
            last_oow: Default::default(),
            stats: Default::default(),
            held: Default::default(),
            mib: Default::default(),
            net,
            live,
        }
    }

    /// Advance the clock (every entry point with a time calls this)
    pub(super) fn tick(&mut self, now: u64) {
        self.clock = self.clock.max(now);
        // Linux tcp_mstamp_refresh
        let ns = clock_ns(now, self.tcp_clock_cache);
        if ns > self.tcp_clock_cache {
            self.tcp_clock_cache = ns;
            self.tcp_mstamp = ns / 1000;
        }
    }

    /// Our current TSval
    pub(super) fn tsval(&self) -> u32 {
        (self.clock as u32).wrapping_add(self.ts_off)
    }

    /// Common setup of both opens
    fn open(&mut self, o: &Open, now: u64) {
        self.tick(now);
        self.set_iss(o.iss);
        self.handshake.syn_unacked = true;
        self.ts_off = if self.cfg.ts == 1 { o.ts_off } else { 0 };
        self.assign_cc(self.opts.ca);
        self.set_adv_mss(o.mss);
        self.gso = o.gso;
        self.rcv_tstamp = now;
        self.lsndtime = now;
    }

    fn set_iss(&mut self, iss: Seq) {
        self.iss = iss;
        self.snd_una = iss;
        self.snd_up = iss;
        self.snd_nxt = iss + 1;
        self.snd_max = self.snd_nxt;
        self.write_seq = self.snd_nxt;
    }

    /// Active open (Linux tcp_connect): send SYN with our MSS, window
    /// scale and timestamp options as the sysctls allow
    #[cfg(test)]
    pub fn connect(&mut self, o: Open, now: u64, out: &mut Out) {
        self.connect_init(o, now);
        self.connect_send(None, now, out);
    }

    /// Linux tcp_connect_init: SYN_SENT with our options, nothing sent
    /// yet (a Fast Open connect may defer the SYN to the first write)
    pub fn connect_init(&mut self, o: Open, now: u64) {
        self.open(&o, now);
        self.wscale_ok = self.cfg.wscale;
        // Linux tcp_connect_init: no TS.Recent yet, the whole MSS
        self.window_clamp = self.opts.window_clamp;
        self.init_rwin();
        self.ts_ok = self.cfg.ts != 0;
        self.sack_ok = if self.cfg.sack { SACK_SEEN } else { 0 };
        self.set_state(TcpState::SynSent);
    }

    /// The tuple was a TIME_WAIT entry's (Linux tcp_twsk_unique): go on
    /// from its sequence numbers, with its TS.Recent
    pub fn tw_reuse(&mut self, r: &super::timewait::Reuse) {
        self.set_iss(r.seq);
        self.ts_recent = r.ts_recent;
        self.ts_stamp = r.ts_stamp;
    }

    /// Linux tcp_connect's transmit: the SYN, or with a Fast Open
    /// request `fo` tcp_send_syn_data: with a usable cookie the SYN
    /// carries it and the data queued (`fastopen_prep`), else it asks
    /// for a cookie; the SYN's retries carry no option
    pub fn connect_send(&mut self, fo: Option<FoReq>, now: u64, out: &mut Out) {
        self.tick(now);
        self.handshake.clear_deferred();
        let mut syn_foc = match fo {
            Some(f) if f.ok => f.cookie,
            Some(f) => f.cookie.map(|c| Foc { len: 0, ..c }),
            None => None,
        };
        let sent = fo.is_some_and(|f| f.ok)
            && self.wq.front().is_some()
            && self.syn_data_send(&mut syn_foc, out);
        if sent || self.syn_seg_foc(syn_foc, out).is_ok() {
            self.tcp_stat(TCP_MIB_OUTSEGS);
        }
        self.tcp_stat(TCP_MIB_ACTIVEOPENS);
        self.arm_rtx(now);
    }

    /// Nothing received out of order but a FIN (Linux: the ofo queue
    /// holds one skb, a FIN)
    pub fn ooo_fin_only(&self) -> bool {
        self.ooo.is_empty() && self.ooo_fin.is_some_and(|f| f.after(self.rcv_nxt))
    }

    /// Linux tcp_send_syn_data's sizing: the SYN's MSS is the cached one
    /// (TCP_MAXSEG clamping it); the data it may carry, at most `size`
    /// bytes: the path's segment less the largest option space
    /// (MAX_TCP_OPTION_SPACE), within one segment
    pub fn fastopen_prep(&mut self, mss: u16, size: usize) -> usize {
        let mut m = if mss != 0 {
            u32::from(mss)
        } else {
            self.adv_mss
        };
        if self.opts.user_mss != 0 {
            m = m.min(self.opts.user_mss);
        }
        self.peer_mss = m.max(64);
        self.update_mss();
        let space = self.path_mss.saturating_sub(40 + self.ext_hdr_len) as usize;
        space.min(size).min(self.live.mss.get() as usize)
    }

    /// The first SYN-ACK and its timer
    fn synack_send(&mut self, foc: Option<Foc>, now: u64, out: &mut Out) {
        if self.syn_seg_foc(foc, out).is_ok() {
            self.tcp_stat(TCP_MIB_OUTSEGS);
        }
        self.arm_rtx(now);
    }

    /// The request `syn` makes of a listener with this block's options
    /// and buffer
    pub(super) fn request(&self, syn: &SegIn, o: &Open) -> Request {
        Request::new(syn, o, &self.cfg, &self.limits())
    }

    /// What bounds a listener's requests
    fn limits(&self) -> Limits {
        Limits {
            rcvbuf: self.rcvbuf,
            userlocks: self.userlocks,
            window_clamp: self.opts.window_clamp,
            user_mss: self.opts.user_mss,
        }
    }

    /// Become the child of the request `r` in SYN_RECEIVED, nothing
    /// sent (Linux tcp_create_openreq_child); `o` holds what its route
    /// says now, `wnd` the window of the segment that makes it
    fn open_req(&mut self, r: &Request, o: &Open, wnd: u16, now: u64) {
        let iss = r.snt_isn;
        self.open(&Open { iss, ..*o }, now);
        self.ts_off = r.ts_off;
        self.wscale_ok = r.opts.wscale.is_some();
        self.ts_ok = r.opts.ts;
        self.sack_ok = if r.opts.sack { SACK_SEEN } else { 0 };
        self.set_initial_window(r.rcv_wnd, r.rcv_wscale, r.window_clamp);
        let mut syn = SegIn {
            seq: r.rcv_isn,
            flags: flags::SYN,
            wnd,
            mss: Some(r.mss),
            ws: r.opts.wscale,
            ts: r.opts.ts.then_some((r.ts_recent, 0)),
            sack_perm: r.opts.sack,
            ..SegIn::default()
        };
        syn.set_len(0);
        self.syn_rcvd(&syn, now);
        self.set_state(TcpState::SynReceived);
        self.handshake.set_passive();
        // Linux tcp_create_openreq_child: the request became a socket
        self.tcp_stat(TCP_MIB_PASSIVEOPENS);
    }

    /// A Fast Open child for `syn`, its payload `data` (Linux
    /// tcp_fastopen_create_child, tcp_fastopen_add_skb): a full socket
    /// in SYN_RECEIVED at once, the SYN's data queued and acknowledged by
    /// the SYN-ACK, its transfer state set up (tcp_init_transfer). `foc`
    /// is the cookie carried on the first SYN-ACK only (retransmissions
    /// carry none).
    pub fn fastopen_open(
        &mut self,
        syn: &SegIn,
        mut data: Box<SkBuff>,
        o: Open,
        foc: Option<Foc>,
        now: u64,
        out: &mut Out,
    ) {
        let r = self.request(syn, &o);
        self.open_req(&r, &o, syn.wnd, now);
        self.handshake.enter_passive_fastopen();
        self.init_transfer();
        // Linux keeps rcv_wnd, a length: the edge moves with RCV.NXT
        let wnd = self.rcv_wnd_adv();
        let len = data.len();
        if len != 0 {
            data.dev = None;
            let c = data.tcp_mut();
            c.seq = self.rcv_nxt;
            c.end_seq = self.rcv_nxt + len as u32;
            c.flags &= !flags::SYN;
            // sk_forced_mem_schedule, skb_set_owner_r
            let ts = data.truesize();
            self.mem_force(ts);
            self.rcvq_truesize += ts;
            self.stats.bytes_received = len as u64;
            self.rcv_nxt += len as u32;
            self.rcv_bytes += len;
            self.rcvq.push_back(data);
            out.wake |= wake::DATA;
        }
        self.rcv_wup = self.rcv_nxt;
        self.rcv_adv = self.rcv_nxt + wnd;
        self.rcv_mwnd_seq = self.rcv_adv;
        self.synack_send(foc, now, out);
    }

    /// The request `r` (its SYN-ACKs' history `st`) becomes the child
    /// for its ACK `s`, which it processes next (Linux
    /// tcp_v4_syn_recv_sock -> tcp_create_openreq_child, then
    /// tcp_child_process). A SYN cookie's has no history (snt_synack 0)
    pub fn child_open(&mut self, r: &Request, st: &ReqState, o: Open, s: &SegIn, now: u64) {
        self.open_req(r, &o, s.wnd, now);
        self.handshake.syn_rtx = st.num_retrans != 0 || st.snt_synack == 0;
        self.handshake.syn_mstamp = st.snt_synack;
        self.stats.total_retrans = st.num_retrans;
        self.stats.rto_count = st.num_timeout;
        // Linux undo_marker, unless the ACK echoes the first SYN-ACK
        // (tcp_try_undo_spurious_syn)
        if st.num_timeout != 0 && !s.ts.is_some_and(|(_, e)| st.spurious(e)) {
            self.undo_marker = Some(r.snt_isn);
        }
    }

    /// Record the peer's SYN: IRS, window, options (`wscale_ok`,
    /// `ts_ok` and `sack_ok` hold what we offered or accept)
    pub(super) fn syn_rcvd(&mut self, s: &SegIn, now: u64) {
        let wnd = self.rcv_wnd_adv();
        self.irs = s.seq;
        self.rcv_nxt = s.seq + 1;
        self.copied_seq = self.rcv_nxt;
        // The initial window, from RCV.NXT (Linux: rcv_wup moves, the
        // offered rcv_wnd stays)
        self.rcv_wup = self.rcv_nxt;
        self.rcv_adv = self.rcv_nxt + wnd;
        self.rcv_mwnd_seq = self.rcv_adv;
        self.snd_wnd = u32::from(s.wnd);
        self.max_wnd = self.snd_wnd;
        self.snd_wl1 = s.seq;
        self.peer_mss = s.mss.map_or(MSS_DEFAULT, |m| u32::from(m).max(64));
        match s.ws {
            Some(w) if self.wscale_ok => self.snd_wscale = w.min(MAX_WSCALE),
            _ => {
                // Linux tcp_rcv_synsent_state_process /
                // tcp_create_openreq_child without scaling
                self.wscale_ok = false;
                self.snd_wscale = 0;
                self.rcv_wscale = 0;
                self.window_clamp = self.window_clamp.min(MAX_WINDOW);
            }
        }
        match s.ts {
            Some((v, _)) if self.ts_ok => {
                self.ts_recent = v;
                self.ts_stamp = now;
            }
            _ => self.ts_ok = false,
        }
        if !s.sack_perm {
            self.sack_ok = 0;
        }
        self.mtup_init();
        self.update_mss();
        self.dack
            .init(self.adv_mss.min(self.live.mss.get()), self.rcv_wnd_adv());
    }

    /// Our MSS from the route (device MTU - 40); also the path limit
    fn set_adv_mss(&mut self, mss: u32) {
        self.path_mss = adv_mss(mss, 0);
        self.adv_mss = adv_mss(mss, self.opts.user_mss);
        self.mtup_init();
        self.update_mss();
    }

    /// Option bytes on every non-SYN segment
    pub(super) fn opt_len(&self) -> u32 {
        if self.ts_ok { TS_LEN } else { 0 }
    }

    /// Update IP option header length (`icsk_ext_hdr_len`) and resync MSS
    /// (Linux `do_ip_setsockopt(IP_OPTIONS)` -> `icsk_sync_mss`)
    pub(super) fn set_ext_hdr_len(&mut self, len: u32) {
        self.ext_hdr_len = len;
        self.update_mss();
    }

    /// Recompute the send MSS (Linux tcp_sync_mss): what the path MTU
    /// gives, at most half the peer's largest window, no more than MTU
    /// probing found to work
    pub(super) fn update_mss(&mut self) {
        let pmtu = self.path_mss + self.hdr_len();
        self.mtup.high = self.mtup.high.min(pmtu);
        let mut m = self.bound_half_wnd(self.mtu_to_mss(pmtu));
        if self.mtup.enabled {
            m = m.min(self.mtu_to_mss(self.mtup.low));
        }
        self.live.mss.set(m);
    }

    /// Linux tcp_bound_to_half_wnd: a packet of `size` bytes cut to half
    /// the peer's largest window (to all of a window up to
    /// TCP_MSS_DEFAULT), no less than 68 bytes with the header
    fn bound_half_wnd(&self, size: u32) -> u32 {
        let w = self.max_wnd;
        let cut = if w > MSS_DEFAULT { w >> 1 } else { w };
        if cut != 0 && size > cut {
            cut.max(68 - (super::output::HLEN as u32 + self.opt_len()))
        } else {
            size
        }
    }

    /// Bytes a write queue skb is filled to: the whole segments a GSO
    /// skb may hold, within half the peer's window (Linux
    /// tcp_xmit_size_goal)
    pub(super) fn size_goal(&self) -> u32 {
        let mss = self.live.mss.get().max(1);
        let segs = (self.bound_half_wnd(self.gso.size) / mss).min(self.gso.segs);
        mss * segs.max(1)
    }

    /// The path MTU to the peer is `mtu`, after an ICMP frag needed: if
    /// that is less than it was, shrink the MSS and resend what is in
    /// flight in the new size (Linux tcp_v4_mtu_reduced: tcp_sync_mss,
    /// tcp_simple_retransmit)
    pub fn pmtu(&mut self, mtu: u32, now: u64, out: &mut Out) {
        let m = mtu.saturating_sub(self.hdr_len()).max(68);
        if m >= self.path_mss {
            return;
        }
        let old = self.live.mss.get();
        self.path_mss = m;
        self.update_mss();
        if self.live.mss.get() < old && self.state.synced() && self.packets_out != 0 {
            self.tick(now);
            self.simple_retransmit(out);
        }
    }

    /// Queue up to `max` bytes for sending, stored by `fill` in page
    /// fragments from `pf` (Linux tcp_sendmsg_locked with sk_page_frag;
    /// the caller calls `output`): into the tail skb of the write queue
    /// while short of the size goal and of MAX_SKB_FRAGS, then into new ones
    /// (tcp_stream_alloc_skb with sk_allocation: socket calls own the
    /// socket, nothing atomic), each copy covered first
    /// (tcp_wmem_schedule) and charged as it lands. `fill` gets the room
    /// of each copy and returns the bytes it stored there, short or Err
    /// after a fault. Returns the bytes queued (0: no room or no
    /// memory), Err if a fault left none; what `fill` did not store is
    /// not queued.
    pub fn send_with(
        &mut self,
        pf: &mut PageFrag,
        max: usize,
        fill: impl FnMut(&mut [u8]) -> Result<usize, KernelError>,
    ) -> Result<usize, KernelError> {
        self.send_with_gfp(pf, max, Gfp::KERNEL, fill)
    }

    pub fn send_with_gfp(
        &mut self,
        pf: &mut PageFrag,
        max: usize,
        gfp: Gfp,
        mut fill: impl FnMut(&mut [u8]) -> Result<usize, KernelError>,
    ) -> Result<usize, KernelError> {
        let n = max;
        let (mut done, mut err, mut short) = (0, None, false);
        while done < n {
            let Some(room) = pf.refill(gfp) else {
                // Linux sk_page_frag_refill failed: wait_for_space
                self.alloc_failed();
                break;
            };
            let Some(mut skb) = self.wq_tail(pf, gfp) else {
                break;
            };
            let goal = self.size_goal() as usize;
            let mut k = self.wmem_schedule((n - done).min(goal - skb.len()).min(room));
            let got = match pf.fill(k, &mut fill) {
                Ok(None) => 0,
                Ok(Some(f)) => {
                    let got = f.len();
                    if skb.add_frag(f, gfp).is_ok() {
                        got
                    } else {
                        // The bytes are asked for again by the next call,
                        // as after a failed refill
                        self.alloc_failed();
                        k = 0;
                        0
                    }
                }
                Err(e) => {
                    err = Some(e);
                    0
                }
            };
            // Linux skb_copy_to_page_nocache: the copy joins the skb's
            // truesize and sk_wmem_queued
            skb.set_truesize(skb.truesize() + got);
            self.wmem_queued += got;
            skb.tcp_mut().end_seq += got as u32;
            self.write_seq += got as u32;
            done += got;
            if skb.is_empty() {
                self.wmem_free(skb);
            } else {
                self.wq.push_back(skb);
            }
            if k == 0 {
                break;
            }
            if got < k {
                short = true;
                break;
            }
        }
        if done < n {
            self.mem_settle();
        }
        match err {
            _ if done > 0 => Ok(done),
            Some(e) => Err(e),
            None if short => Err(KernelError::BadAddress),
            None => Ok(0),
        }
    }

    /// The skb new data from `pf` goes into: the write queue's tail
    /// while short of the MSS (Linux tcp_sendmsg_locked: size_goal -
    /// skb->len) with a fragment to spare, else, with the buffer not
    /// full (sk_stream_memory_free before a new segment), a new one
    /// charged its head (tcp_stream_alloc_skb: forced into empty
    /// queues, else sk_wmem_schedule); None without room or memory
    fn wq_tail(&mut self, pf: &PageFrag, gfp: Gfp) -> Option<Box<SkBuff>> {
        if let Some(t) = self.wq.pop_back() {
            if t.len() < self.size_goal() as usize && t.frag_room(pf) {
                return Some(t);
            }
            self.wq.push_back(t);
        }
        if !self.memory_free() {
            return None;
        }
        let Some(mut skb) = super::output::stream_alloc(gfp) else {
            self.alloc_failed();
            return None;
        };
        let ts = skb.truesize();
        if self.wq.is_empty() && self.rtx.is_empty() {
            self.mem_force(ts);
        } else if !self.mem_schedule(ts, MemKind::Send) {
            return None;
        }
        self.wmem_queued += ts;
        let t = skb.tcp_mut();
        t.seq = self.write_seq;
        t.end_seq = self.write_seq;
        t.flags = flags::ACK;
        Some(skb)
    }

    /// Queue up to `data.len()` bytes for sending; returns how many fit
    /// (host tests)
    #[cfg(test)]
    pub fn send(&mut self, data: &[u8]) -> usize {
        let mut at = 0;
        self.send_with(&mut PageFrag::new(), data.len(), |b| {
            b.copy_from_slice(&data[at..at + b.len()]);
            at += b.len();
            Ok(b.len())
        })
        .unwrap_or(0)
    }

    /// A send buffer could not be allocated (Linux tcp_stream_alloc_skb,
    /// sk_page_frag_refill): enter_memory_pressure,
    /// sk_stream_moderate_sndbuf
    fn alloc_failed(&mut self) {
        if mem::enter_pressure() {
            self.net_stat(LINUX_MIB_TCPMEMORYPRESSURES);
        }
        self.moderate_sndbuf();
    }

    /// Cover `copy` more bytes of payload (Linux tcp_wmem_schedule):
    /// refused, what tcp_wmem[0] leaves above the queued truesize is
    /// forced, so a connection with little queued progresses, and the
    /// copy shrinks to what the held quanta cover (sk_forward_alloc)
    fn wmem_schedule(&mut self, copy: usize) -> usize {
        if self.mem_schedule(copy, MemKind::Send) {
            return copy;
        }
        let left = (self.cfg.wmem_min as usize).saturating_sub(self.wmem_queued);
        if left > 0 {
            self.mem_force(left.min(copy));
        }
        let fwd = (self.held.get() * mem::QUANTUM).saturating_sub(self.mem_used());
        copy.min(fwd)
    }

    /// An skb leaves the send queues for good (Linux
    /// tcp_wmem_free_skb: sk_wmem_queued less its truesize)
    pub(super) fn wmem_free(&mut self, skb: Box<SkBuff>) {
        self.wmem_queued = self.wmem_queued.saturating_sub(skb.truesize());
    }

    /// Linux tcp_stream_memory_free with `wake` (1 for writability): the
    /// unsent bytes, doubled when waking, below TCP_NOTSENT_LOWAT
    fn notsent_ok(&self, wake: u32) -> bool {
        let lowat = self.opts.notsent_lowat as usize;
        lowat == 0 || (self.unsent() << wake) < lowat
    }

    /// Linux sk_stream_memory_free: the queues' truesize below
    /// SO_SNDBUF, and the unsent bytes below TCP_NOTSENT_LOWAT
    pub fn memory_free(&self) -> bool {
        self.wmem_queued < self.sndbuf as usize && self.notsent_ok(0)
    }

    /// Data bytes queued for sending, sent or not (SIOCOUTQ: Linux
    /// write_seq - snd_una, the SYN and FIN left out)
    pub fn sndq_len(&self) -> usize {
        let start = if self.snd_una.after(self.iss) {
            self.snd_una
        } else {
            self.iss + 1
        };
        if self.write_seq.after(start) {
            self.write_seq.distance(start) as usize
        } else {
            0
        }
    }

    /// Bytes not sent yet (Linux write_seq - snd_nxt, SIOCOUTQNSD)
    pub fn unsent(&self) -> usize {
        if self.write_seq.after(self.snd_max) {
            self.write_seq.distance(self.snd_max) as usize
        } else {
            0
        }
    }

    /// Linux sk_stream_is_writeable: free space (sk_stream_wspace) at
    /// least half of what is queued (sk_stream_min_wspace), and the
    /// buffer not full with half TCP_NOTSENT_LOWAT unsent at most
    /// (__sk_stream_memory_free with wake)
    pub fn writable(&self) -> bool {
        let q = self.wmem_queued;
        let free = (self.sndbuf as usize).saturating_sub(q);
        free >= q >> 1 && q < self.sndbuf as usize && self.notsent_ok(1)
    }

    /// Mark the latest queued byte as urgent out-of-band data (Linux tcp_mark_urg)
    pub fn mark_urg(&mut self) {
        self.snd_up = self.write_seq;
    }

    /// True if a valid unread urgent byte is pending (Linux EPOLLPRI condition)
    pub fn has_urg_valid(&self) -> bool {
        self.urg_data & TCP_URG_VALID != 0
    }

    /// True if the reader is positioned at the urgent mark (Linux SIOCATMARK)
    pub fn at_urg_mark(&self) -> bool {
        self.urg_data != 0 && self.urg_seq == self.copied_seq
    }

    /// Linux tcp_recv_urg: read (or peek) the single out-of-band urgent byte.
    /// Returns `(byte_if_present_and_wanted, return_len, msg_flags)` or an errno.
    pub fn recv_urg(
        &mut self,
        oobinline: bool,
        peek: bool,
        trunc: bool,
        len: usize,
        shut_rd: bool,
    ) -> Result<(Option<u8>, usize, i32), KernelError> {
        use crate::net::msg::{MSG_OOB, MSG_TRUNC};
        if oobinline || self.urg_data == 0 || self.urg_data == TCP_URG_READ {
            return Err(KernelError::InvalidArgument);
        }
        if self.state == TcpState::Closed && !self.fin_rcvd {
            return Err(KernelError::NotConnected);
        }
        if self.urg_data & TCP_URG_VALID != 0 {
            let c = (self.urg_data & 0xff) as u8;
            if !peek {
                self.urg_data = TCP_URG_READ;
            }
            if len > 0 {
                let byte = (!trunc).then_some(c);
                return Ok((byte, 1, MSG_OOB));
            }
            return Ok((None, 0, MSG_OOB | MSG_TRUNC));
        }
        if self.state == TcpState::Closed || shut_rd {
            return Ok((None, 0, 0));
        }
        Err(KernelError::WouldBlock)
    }

    /// True if a non-inline urgent byte currently sits inside `rcvq` (so
    /// normal non-inline readers see `rcvq_len() - 1` readable bytes).
    pub fn has_urg_in_rcvq(&self) -> bool {
        self.urg_data != 0
            && self.urg_seq.after_eq(self.copied_seq)
            && (self.urg_seq.distance(self.copied_seq) as usize) < self.rcv_bytes
    }

    /// Readable bytes visible to a normal reader (excluding 1 non-inline OOB
    /// byte if present in `rcvq`).
    pub fn readable_non_oob(&self, oobinline: bool) -> usize {
        if !oobinline && self.has_urg_in_rcvq() {
            self.rcv_bytes.saturating_sub(1)
        } else {
            self.rcv_bytes
        }
    }

    /// Like `recv_with`, honoring TCP urgent marks and `SO_OOBINLINE`
    /// (Linux tcp_recvmsg_locked). Returns `(bytes_copied, stopped_at_urg, skipped_oob)`.
    pub fn recv_with_urg(
        &mut self,
        r: Read,
        sink: impl FnMut(&[u8]) -> Result<usize, KernelError>,
        out: &mut Out,
    ) -> Result<(usize, bool, usize), KernelError> {
        let Read {
            mut skip,
            max,
            take,
            oobinline,
            copied: already_copied,
        } = r;
        if max == 0 {
            return Ok((0, false, 0));
        }
        let mut limit = max;
        let mut stop_at_urg = false;
        let mut skipped_oob = 0usize;
        if self.urg_data != 0 {
            let seq = self.copied_seq + skip as u32;
            if self.urg_seq.after_eq(seq) {
                let offset = self.urg_seq.distance(seq) as usize;
                if offset == 0 {
                    // Linux tcp_recvmsg_locked: if we already copied data in
                    // this recvmsg, stop at the urgent mark so SIOCATMARK == 1.
                    if already_copied > 0 {
                        return Ok((0, true, 0));
                    }
                    if !oobinline && self.rcv_bytes > skip {
                        if take {
                            self.consume(1);
                            self.rcv_space_adjust();
                            self.cleanup_rbuf(out);
                        } else {
                            skip += 1;
                            skipped_oob = 1;
                        }
                    }
                } else if offset <= limit {
                    limit = offset;
                    stop_at_urg = true;
                }
            }
        }
        let n = self.recv_with(skip, limit, take, sink, out)?;
        Ok((n, stop_at_urg && n == limit && n > 0, skipped_oob))
    }

    /// Bytes readable
    pub fn rcvq_len(&self) -> usize {
        self.rcv_bytes
    }

    /// Hand up to `max` readable bytes past `skip` to `sink` in pieces,
    /// skb by skb from `copied_seq` (Linux tcp_recvmsg_locked's copies
    /// to user memory); `sink` returns the bytes it stored, short or Err
    /// after a fault. With `take` only those are consumed (a faulting
    /// copy leaves the rest queued), the skbs read through are freed
    /// (sk_eat_skb), and the window may open: a window update goes out
    /// when it grew enough (Linux tcp_cleanup_rbuf). Returns the bytes
    /// stored, Err if a fault stored none.
    pub fn recv_with(
        &mut self,
        skip: usize,
        max: usize,
        take: bool,
        mut sink: impl FnMut(&[u8]) -> Result<usize, KernelError>,
        out: &mut Out,
    ) -> Result<usize, KernelError> {
        let want = max.min(self.rcv_bytes.saturating_sub(skip));
        let (mut done, mut err) = (0, None);
        let mut seq = self.copied_seq + skip as u32;
        'skbs: for skb in self.rcvq.iter() {
            if done == want {
                break;
            }
            if data_end(skb).before_eq(seq) {
                continue;
            }
            let off = seq.distance(skb.tcp().seq) as usize;
            for piece in skb.view().skip(off).first(want - done).pieces() {
                match sink(piece) {
                    Ok(k) => {
                        let k = k.min(piece.len());
                        done += k;
                        seq += k as u32;
                        if k < piece.len() {
                            break 'skbs;
                        }
                    }
                    Err(e) => {
                        err = Some(e);
                        break 'skbs;
                    }
                }
            }
        }
        if take && done > 0 {
            self.consume(done);
            self.rcv_space_adjust();
            self.cleanup_rbuf(out);
        }
        match err {
            Some(e) if done == 0 => Err(e),
            _ => Ok(done),
        }
    }

    /// The reader took `n` bytes: free the skbs it read through (Linux
    /// tcp_recvmsg's copied_seq update + sk_eat_skb)
    fn consume(&mut self, n: usize) {
        self.copied_seq += n as u32;
        self.rcv_bytes -= n;
        if self.urg_data != 0 && self.urg_seq.before(self.copied_seq) {
            self.urg_data = 0;
        }
        while self
            .rcvq
            .front()
            .is_some_and(|s| data_end(s).before_eq(self.copied_seq))
        {
            if let Some(skb) = self.rcvq.pop_front() {
                self.rcvq_truesize -= skb.truesize();
            }
        }
        self.mem_settle();
    }

    /// Copy (`take`: and consume) readable bytes at `skip` into `buf`
    /// (host tests)
    #[cfg(test)]
    pub fn recv(&mut self, buf: &mut [u8], skip: usize, take: bool, out: &mut Out) -> usize {
        let mut at = 0;
        let max = buf.len();
        self.recv_with(
            skip,
            max,
            take,
            |d| {
                buf[at..at + d.len()].copy_from_slice(d);
                at += d.len();
                Ok(d.len())
            },
            out,
        )
        .unwrap_or(0)
    }

    /// After reading (Linux tcp_cleanup_rbuf): send an owed ACK when
    /// more than a segment is unacknowledged or the reader emptied the
    /// queue after a pushed segment (in interactive mode, after two);
    /// advertise a window that doubled (or opened from zero) right away
    pub(super) fn cleanup_rbuf(&mut self, out: &mut Out) {
        let pushed = self.dack.pushed2 || (self.dack.pushed && !self.live.pingpong.get());
        if self.dack.pending
            && (self.rcv_nxt.distance(self.rcv_wup) > self.dack.rcv_mss
                || (pushed && self.rmem_alloc() == 0))
        {
            self.send_ack(out);
            return;
        }
        // No window to offer once the peer is done sending
        if !matches!(
            self.state,
            TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
        ) {
            return;
        }
        let cur = self.rcv_wnd();
        if 2 * cur > self.window_clamp {
            return;
        }
        let new = self.window_now();
        if new != 0 && new >= 2 * cur {
            self.ack_now = true;
            self.send_ack(out);
        }
    }

    /// Close the sending side (shutdown(SHUT_WR) / close): FIN after the
    /// queued data (Linux tcp_close_state + tcp_send_fin). Returns false
    /// if there is nothing to close (Linux: no FIN in SYN_SENT/CLOSED).
    /// SYN_RECEIVED goes to FIN_WAIT_1 at once, its FIN sent behind the
    /// unacknowledged SYN-ACK (Linux's new_state table)
    pub fn shutdown_wr(&mut self, now: u64, out: &mut Out) -> bool {
        let next = match self.state {
            TcpState::Established | TcpState::SynReceived => TcpState::FinWait1,
            TcpState::CloseWait => TcpState::LastAck,
            _ => return false,
        };
        self.set_state(next);
        self.fin_queued = true;
        self.output(now, out);
        true
    }

    /// The user closed the socket, without an SO_LINGER wait
    #[cfg(test)]
    pub fn close(&mut self, linger0: bool, now: u64, out: &mut Out) {
        self.close_start(linger0, now, out);
        self.adjudge(now, out);
    }

    /// Linux __tcp_close up to its wait for the linger time: unread data
    /// resets in any state, then `linger0` (SO_LINGER {1, 0}) aborts as
    /// tcp_disconnect, else the sending side closes (SYN_RECEIVED of a
    /// simultaneous open included: FIN_WAIT_1 and a FIN)
    pub fn close_start(&mut self, linger0: bool, now: u64, out: &mut Out) {
        self.rcv_shut = true;
        let unread = self.rcv_bytes != 0;
        match self.state {
            TcpState::Listen | TcpState::SynSent | TcpState::Closed => self.set_closed(out),
            TcpState::TimeWait => {}
            _ if unread => {
                self.net_stat(LINUX_MIB_TCPABORTONCLOSE);
                self.send_reset(out);
                self.set_closed(out);
            }
            _ if linger0 => {
                self.disconnect(out);
                self.net_stat(LINUX_MIB_TCPABORTONDATA);
            }
            _ => {
                self.shutdown_wr(now, out);
            }
        }
    }

    /// Linux __tcp_close's adjudge_to_death, the linger time over: the
    /// connection lives on as an orphan, in FIN_WAIT_2 for tcp_fin_time
    /// (it ends at once with TCP_LINGER2 negative)
    pub fn adjudge(&mut self, now: u64, out: &mut Out) {
        self.tick(now);
        self.orphan = true;
        if self.state == TcpState::FinWait2 && self.opts.linger2 < 0 {
            self.send_reset(out);
            self.set_closed(out);
            self.net_stat(LINUX_MIB_TCPABORTONLINGER);
        } else if self.state == TcpState::FinWait2 && self.orphan_fw2(now, false, out) {
            return;
        }
        // Too many orphans or past the memory limit, it goes now
        if self.state != TcpState::Closed && mem::check_oom(0, self.wmem_queued) {
            self.send_reset(out);
            self.set_closed(out);
            self.net_stat(LINUX_MIB_TCPABORTONMEMORY);
        }
    }

    /// Abort: RST to a synchronized peer, then CLOSED (Linux
    /// tcp_disconnect / tcp_send_active_reset)
    pub fn abort(&mut self, out: &mut Out) {
        if self.need_reset() {
            self.send_reset(out);
        }
        self.set_closed(out);
    }

    /// RST to the peer (Linux tcp_send_active_reset: counted before
    /// the buffer is allocated)
    fn send_reset(&mut self, out: &mut Out) {
        self.tcp_stat(TCP_MIB_OUTRSTS);
        let h = Seg {
            seq: self.acceptable_seq(),
            ack: self.rcv_nxt,
            flags: flags::RST | flags::ACK,
            ..Default::default()
        };
        let sent = self.tx_ctl(h, out).is_ok();
        self.tcp_stat_if(sent, TCP_MIB_OUTSEGS);
        if !sent {
            self.net_stat(LINUX_MIB_TCPABORTFAILED);
        }
    }

    /// The RST `r` answering a received segment (Linux tcp_v4_send_reset from
    /// tcp_v4_do_rcv or a request's send_reset)
    pub(super) fn reset_seg(&self, r: Seg, out: &mut Out) {
        let _ = out.ctl(r);
        self.tcp_stat(TCP_MIB_OUTSEGS);
        self.tcp_stat(TCP_MIB_OUTRSTS);
    }

    /// Linux tcp_disconnect's abort: CLOSED, RST to a synchronized peer
    /// or (CLOSING, LAST_ACK) one still owed data or the FIN, then
    /// ECONNRESET for a connection made or being made. The error is
    /// reported whether or not one was set; no state change wakeup.
    pub fn disconnect(&mut self, out: &mut Out) {
        let unsent = matches!(self.state, TcpState::Closing | TcpState::LastAck)
            && self.snd_max != self.write_seq + 1;
        let reset = unsent || self.state == TcpState::SynSent || self.need_reset();
        if unsent {
            self.send_reset(out);
        }
        self.abort(out);
        self.ca_disconnect();
        self.fin_rcvd = false;
        if reset {
            out.err = Some(KernelError::ConnectionReset);
        }
        out.wake = (out.wake & !wake::STATE) | wake::ERR;
    }

    /// Linux tcp_need_reset: an abort sends RST
    fn need_reset(&self) -> bool {
        matches!(
            self.state,
            TcpState::SynReceived
                | TcpState::Established
                | TcpState::FinWait1
                | TcpState::FinWait2
                | TcpState::CloseWait
        )
    }

    /// Drop the send queues (Linux tcp_write_queue_purge): nothing is
    /// queued for sending any more
    fn purge_wq(&mut self) {
        self.wq = SkbHead::new();
        self.rtx = SkbTree::new();
        self.sent = Default::default();
        self.wmem_queued = 0;
        // Linux tcp_write_queue_purge + tcp_clear_all_retrans_hints
        self.packets_out = 0;
        self.rtx_hint = None;
        self.highest_sack = None;
        if self.write_seq.after(self.snd_una) {
            self.write_seq = self.snd_una;
        }
    }

    /// Fail the connection with `err` (timeout, ICMP hard error, RST;
    /// Linux tcp_done_with_error)
    pub fn fail(&mut self, err: KernelError, out: &mut Out) {
        out.err = Some(err);
        self.done(out);
    }

    /// Linux tcp_done: a connection still opening is a failed attempt
    /// (a listener's child is Linux's request sock, counted where its
    /// RST or SYN arrives, tcp_check_req), then CLOSED
    fn done(&mut self, out: &mut Out) {
        let opening = match self.state {
            TcpState::SynSent => true,
            TcpState::SynReceived => !self.handshake.is_passive(),
            _ => false,
        };
        self.tcp_stat_if(opening, TCP_MIB_ATTEMPTFAILS);
        self.set_closed(out);
    }

    /// Enter CLOSED (Linux tcp_set_state(TCP_CLOSE) and the cleanup of
    /// tcp_done): queues and timers go, everyone wakes
    pub fn set_closed(&mut self, out: &mut Out) {
        self.set_state(TcpState::Closed);
        self.purge_wq();
        self.ooo = Ooo::default();
        self.stop_timers();
        self.mem_settle();
        out.shut |= SHUTDOWN_MASK;
        out.wake |= wake::STATE;
        out.done = true;
    }

    /// Entering TIME_WAIT: the glue hands it to a timewait entry at once,
    /// which owns the 2MSL timer and every later segment (Linux
    /// tcp_time_wait: a full socket never processes one in TIME_WAIT)
    pub(super) fn time_wait(&mut self, out: &mut Out) {
        self.set_state(TcpState::TimeWait);
        self.stop_timers();
        self.purge_wq();
        self.mem_settle();
        self.tw_timeo = TIMEWAIT_LEN;
        out.timewait = true;
        out.wake |= wake::STATE;
    }

    /// An orphan's FIN_WAIT_2 goes to a timewait entry in that substate
    /// for `timeo` ms (Linux tcp_time_wait(sk, TCP_FIN_WAIT2, timeo)),
    /// the socket then closing as for TIME_WAIT
    pub(super) fn fw2_time_wait(&mut self, timeo: u64, out: &mut Out) {
        self.stop_timers();
        self.purge_wq();
        self.mem_settle();
        self.tw_timeo = timeo;
        out.timewait = true;
    }

    /// Linux tcp_fin_time: TCP_LINGER2, or tcp_fin_timeout, at least
    /// 3.5 RTO
    pub(super) fn fin_time(&self) -> u64 {
        let rto = self.live.rto.get();
        let t = match self.opts.linger2 {
            0 => self.cfg.fin_timeout as i64,
            l => i64::from(l),
        };
        t.max(((rto << 2) - (rto >> 1)) as i64) as u64
    }

    /// An orphan in FIN_WAIT_2 (Linux __tcp_close; tcp_rcv_state_process
    /// FIN_WAIT1 with `fin` the segment's): with tcp_fin_time past
    /// TIME_WAIT's length the keepalive timer waits out the excess
    /// first, and with a FIN arriving (which must not be lost) or the
    /// socket owned (input from its backlog) all of it; else a timewait
    /// entry in the FIN_WAIT2 substate takes over (true)
    pub(super) fn orphan_fw2(&mut self, now: u64, fin: bool, out: &mut Out) -> bool {
        let tmo = self.fin_time();
        if tmo > TIMEWAIT_LEN {
            self.live.wait_at.set(Some(now + tmo - TIMEWAIT_LEN));
        } else if fin || self.owned {
            self.live.wait_at.set(Some(now + tmo));
        } else {
            self.fw2_time_wait(tmo, out);
            return true;
        }
        false
    }

    /// The socket's side after handing TIME_WAIT over: CLOSED, readable
    /// data kept
    pub fn tw_done(&mut self, out: &mut Out) {
        self.set_state(TcpState::Closed);
        self.stop_timers();
        out.shut |= SHUTDOWN_MASK;
        out.wake |= wake::STATE;
    }

    /// Change state (Linux tcp_set_state): CurrEstab counts
    /// connections in ESTABLISHED or CLOSE_WAIT; a reset of one of them
    /// is an EstabReset
    pub(super) fn set_state(&mut self, state: TcpState) {
        use TcpState::{CloseWait, Closed, Established, SynReceived};
        let old = self.state;
        let was = matches!(old, Established | CloseWait);
        match state {
            Established => self.tcp_stat_if(old != Established, TCP_MIB_CURRESTAB),
            CloseWait => self.tcp_stat_if(old == SynReceived, TCP_MIB_CURRESTAB),
            _ => {
                self.tcp_stat_if(state == Closed && was, TCP_MIB_ESTABRESETS);
                if was && let Some(m) = &self.mib {
                    m.tcp.dec(TCP_MIB_CURRESTAB);
                }
            }
        }
        self.state = state;
    }

    /// Linux TCP_INC_STATS
    pub(super) fn tcp_stat(&self, f: usize) {
        if let Some(m) = &self.mib {
            m.tcp.inc(f);
        }
    }

    /// Linux TCP_ADD_STATS
    pub(super) fn tcp_add(&self, f: usize, n: u64) {
        if let Some(m) = &self.mib {
            m.tcp.add(f, n);
        }
    }

    /// TCP_INC_STATS when `cond`
    pub(super) fn tcp_stat_if(&self, cond: bool, f: usize) {
        if cond {
            self.tcp_stat(f);
        }
    }

    /// Linux NET_INC_STATS (TcpExt)
    pub(super) fn net_stat(&self, f: usize) {
        if let Some(m) = &self.mib {
            m.net.inc(f);
        }
    }

    /// Linux NET_ADD_STATS
    pub(super) fn net_add(&self, f: usize, n: u64) {
        if let Some(m) = &self.mib {
            m.net.add(f, n);
        }
    }

    /// NET_INC_STATS when `cond`
    pub(super) fn net_stat_if(&self, cond: bool, f: usize) {
        if cond {
            self.net_stat(f);
        }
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

    /// Truesize in the queues (Linux sk_wmem_queued + sk_rmem_alloc)
    fn mem_used(&self) -> usize {
        self.wmem_queued + self.rmem_alloc()
    }

    /// `size` more bytes fit in the memory already held (Linux: an
    /// skb's truesize within sk_forward_alloc, header prediction's test)
    pub(super) fn rmem_fits(&self, size: usize) -> bool {
        mem::quanta(self.mem_used() + size) <= self.held.get()
    }

    /// Cover `size` more bytes before queueing them (Linux
    /// sk_wmem_schedule / sk_rmem_schedule): what the held quanta lack
    /// is added to the global count first, then checked, and taken back
    /// on failure (__sk_mem_raise_allocated), so racing connections
    /// never all pass one check
    pub(super) fn mem_schedule(&mut self, size: usize, kind: MemKind) -> bool {
        let need = mem::quanta(self.mem_used() + size);
        if need <= self.held.get() {
            return true;
        }
        let amt = need - self.held.get();
        mem::add(amt);
        if self.mem_raise(mem::allocated(), size, kind) {
            self.held.set(need);
            return true;
        }
        mem::sub(amt);
        false
    }

    /// May the total, `allocated` with this charge in it, stand (Linux
    /// __sk_mem_raise_allocated)? Under tcp_mem[0] always, leaving
    /// pressure; past [1] pressure starts; past [2] never, except a
    /// sender filling its own buffer (suppress_allocation for
    /// SOCK_STREAM: it cannot wait for memory it is not using). Between,
    /// when not under pressure, or for a connection under its
    /// tcp_rmem[0] / tcp_wmem[0] floor or using less than an even share
    /// of [2]. A sender refused has its buffer moderated
    /// (sk_stream_moderate_sndbuf).
    fn mem_raise(&mut self, allocated: usize, size: usize, kind: MemKind) -> bool {
        if allocated <= mem::limit(0) {
            if let Some(ms) = mem::leave_pressure() {
                self.net_add(LINUX_MIB_TCPMEMORYPRESSURESCHRONO, ms);
            }
            return true;
        }
        if allocated > mem::limit(1) && mem::enter_pressure() {
            self.net_stat(LINUX_MIB_TCPMEMORYPRESSURES);
        }
        if allocated <= mem::limit(2) {
            let floor = match kind {
                MemKind::Recv => self.rmem_alloc() < self.cfg.rmem_min as usize,
                MemKind::Send => self.wmem_queued < self.cfg.wmem_min as usize,
            };
            if floor {
                return true;
            }
            if !mem::under_pressure() || mem::limit(2) > mem::sockets() * self.held.get() {
                return true;
            }
        }
        // suppress_allocation
        if kind != MemKind::Send {
            return false;
        }
        self.moderate_sndbuf();
        self.wmem_queued + size >= self.sndbuf as usize
    }

    /// Charge `size` more bytes without a limit (Linux
    /// sk_forced_mem_schedule)
    pub(super) fn mem_force(&mut self, size: usize) {
        let need = mem::quanta(self.mem_used() + size);
        if need > self.held.get() {
            mem::add(need - self.held.get());
            self.held.set(need);
        }
    }

    /// Settle the held quanta on the queues (Linux sk_mem_uncharge +
    /// sk_mem_reclaim; up only for a charge already granted or forced,
    /// sk_forced_mem_schedule)
    pub(super) fn mem_settle(&mut self) {
        let now = mem::quanta(self.mem_used());
        if now >= self.held.get() {
            mem::add(now - self.held.get());
        } else {
            mem::sub(self.held.get() - now);
        }
        self.held.set(now);
    }

    /// Earliest deadline the caller must call `on_timer` at
    #[cfg(test)]
    pub fn next_timer(&self) -> Option<u64> {
        [
            self.live.tmr.get().map(|t| t.1),
            self.live.wait_at.get(),
            self.dack.at,
            self.dack.comp_at.map(|t| t.div_ceil(1_000_000)),
            self.live.keep_at.get(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Cancel every timer
    pub(super) fn stop_timers(&mut self) {
        self.live.tmr.set(None);
        self.live.wait_at.set(None);
        // Linux inet_csk_clear_xmit_timers: no ACK is owed any more
        self.dack.pending = false;
        self.dack.pushed = false;
        self.dack.pushed2 = false;
        self.dack.at = None;
        self.dack.compressed = 0;
        self.dack.comp_at = None;
        self.live.keep_at.set(None);
    }
}

#[cfg(test)]
mod handshake_tests {
    use super::*;

    impl HandshakeState {
        /// True if the peer's SYN-ACK acknowledged our SYN payload
        /// (Linux `syn_data_acked`)
        pub(crate) const fn syn_data_acked(&self) -> bool {
            matches!(
                self.role,
                OpenRole::Active(ActiveHandshake {
                    fastopen: ActiveFastOpen::Sent {
                        data: SynData::Acked,
                        ..
                    },
                    ..
                })
            )
        }
    }

    #[test]
    fn handshake_state_compact_size() {
        assert!(
            core::mem::size_of::<HandshakeState>() <= 16,
            "HandshakeState grew to {} bytes",
            core::mem::size_of::<HandshakeState>()
        );
    }

    #[test]
    fn active_fastopen_transitions() {
        let mut h = HandshakeState::default();
        assert!(!h.is_passive());
        assert!(!h.is_passive_tfo());
        assert!(!h.is_tfo_reset());
        assert!(!h.is_deferred());
        assert!(!h.syn_fastopen());
        assert!(!h.syn_data());
        assert!(!h.syn_data_acked());
        assert!(!h.blackhole_check());

        // TCP_FASTOPEN_CONNECT defers the SYN while preserving blackhole check
        h.arm_blackhole_check();
        h.set_deferred();
        assert!(h.is_deferred());
        assert!(h.blackhole_check());
        assert!(!h.active_fastopen_sent());

        // Sending SYN+data clears Deferred and transitions to Sent
        h.clear_deferred();
        assert!(!h.is_deferred());
        assert!(h.blackhole_check());
        h.mark_active_fastopen_opt(true);
        h.mark_active_syn_data();
        assert!(h.syn_fastopen());
        assert!(h.syn_fastopen_exp());
        assert!(h.syn_data());
        assert!(!h.syn_data_acked());
        assert!(h.active_fastopen_sent());

        // Calling clear_deferred after Sent must not clobber Sent state
        h.clear_deferred();
        assert!(h.syn_fastopen());
        assert!(h.syn_data());

        // SYN-ACK acknowledges SYN payload
        h.mark_active_syn_data_acked();
        assert!(h.syn_data_acked());
        assert!(h.blackhole_check());
    }

    #[test]
    fn active_no_cookie_syn_data() {
        let mut h = HandshakeState::default();
        h.mark_active_syn_data();
        assert!(!h.syn_fastopen());
        assert!(!h.syn_fastopen_exp());
        assert!(h.syn_data());
        assert!(!h.syn_data_acked());
        assert!(h.active_fastopen_sent());
        h.mark_active_syn_data_acked();
        assert!(h.syn_data_acked());
    }

    #[test]
    fn passive_fastopen_transitions() {
        let mut h = HandshakeState::default();
        h.set_passive();
        assert!(h.is_passive());
        assert!(!h.is_passive_tfo());
        assert!(!h.is_tfo_reset());
        assert!(!h.is_deferred());

        // Pending -> Acked
        h.enter_passive_fastopen();
        assert!(h.is_passive());
        assert!(h.is_passive_tfo());
        assert!(!h.is_tfo_reset());
        h.ack_passive_fastopen();
        assert!(h.is_passive());
        assert!(!h.is_passive_tfo());
        assert!(!h.is_tfo_reset());

        // Pending -> Reset
        let mut r = HandshakeState::default();
        r.enter_passive_fastopen();
        r.reset_passive_fastopen();
        assert!(r.is_passive());
        assert!(!r.is_passive_tfo());
        assert!(r.is_tfo_reset());
        // Ack after reset is a no-op
        r.ack_passive_fastopen();
        assert!(r.is_tfo_reset());
    }
}
