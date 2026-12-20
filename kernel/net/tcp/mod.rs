//! TCP (RFC 9293; Linux net/ipv4/tcp*.c)
//!
//! - `cb`, `input`, `output`, `ack`, `timer`, `cong`: the I/O-free
//!   control block (state machine, queues, options, delayed ACK, RTO,
//!   keepalive, congestion) and the wire format.
//! - this file: the socket (`TcpSock`, ProtoOps, IPPROTO_TCP options),
//!   segment demux (`tcp_rcv`), listeners and their queues, ICMP errors
//!   (`tcp_err`).
//! - `info`: TCP_INFO and /proc/net/tcp.
//! - `table`: ehash / lhash / bhash; `timewait`: TIME_WAIT entries.
//!
//! ## Locking (thread context only; see doc/LOCKING.md, Network)
//!
//! `TcpSock.lock` (`net::sock_lock::SockLock<Inner>`, Linux
//! socket_lock_t) guards the tcp_sock state (`Inner`: the I/O-free
//! `TcpCb`, tuple, port ownership, listener link, timer slot). Socket
//! calls own it (Linux lock_sock) across user copies and sleeps:
//! recvmsg copies straight from the receive queue to user memory and
//! sendmsg straight into the send queue, releasing it only while
//! asleep (Linux sk_wait_event). Segment input (softnet), timers
//! (`ktimers/N`, embedded: `timer.rs`) and ICMP errors take its `slock` (Linux bh_lock_sock):
//! if nobody owns the socket they run at once under it (Linux
//! tcp_v4_do_rcv), else input waits in the backlog (Linux
//! tcp_add_backlog) and timers and errors leave deferred flags; the
//! owner's release runs both (`SockHooks`: `backlog_rcv`, `release_cb`,
//! Linux tcp_release_cb) before it lets go.
//!
//! A locked step's `Out` is applied before the step ends, like Linux
//! transmitting under the socket lock: segments are transmitted (so
//! two CPUs never reorder one connection's segments), the error and
//! shutdown bits and the lockless view (`Snap`: state, queue sizes,
//! writability, send window edges, Linux's READ_ONCE fields that
//! tcp_poll, the waits and tcp_v4_err read) are published. The fields
//! /proc/net/tcp reads beyond `Snap` (timers, RTO, cwnd, ...) are the
//! block's own `cb::Live` cells, stored where they change and read with
//! no lock (`TcpSock.live`; Linux get_tcp4_sock's racy reads). Wakeups,
//! SIGIO included, run in the step: from the owner, or under `slock`
//! (unowned input, timers and errors; `release_cb`), as Linux. Transmitting never re-enters a socket lock: `lo`
//! queues to the receive backlog and `netif_rx_flush_local` runs only
//! with no lock held.
//!
//! Order: `TcpSock.lock` owner (sleeping) -> its `slock` (one
//! socket's at a time: a listener's SYN path takes none, its new child
//! is set up under the child's own) -> tables (`bhash` -> `ehash`,
//! `lhash`) -> `Inet.addr` ->
//! `TcpSock.queue` (listener SYN/accept queues, leaf) -> the
//! timer bases (the socket's timers); and either -> FIB / neighbour / device TX (transmit).

pub mod ack;
pub mod buf;
pub mod cb;
pub mod collapse;
pub mod cong;
pub mod cubic;
pub(crate) mod diag;
pub mod fastopen;
pub mod info;
pub mod input;
pub mod mem;
pub mod metrics;
pub mod netns;
pub mod output;
pub mod recovery;
pub mod req;
pub mod sack;
pub mod syncookies;
pub mod table;
#[cfg(test)]
mod tests;
pub mod timer;
pub mod timewait;

use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicU32, AtomicUsize, Ordering};

use crate::net::sock_lock::{BhGuard, SockGuard, SockHooks, SockLock};
use crate::sync::spin::Mutex;
use crate::sync::waitqueue::Relock;
use crate::util::kalloc::{try_arc, try_arc_cyclic};

use self::cb::{Cfg, Open, Out, Seg, SegIn, TcpCb, TxErr, flags};
use self::output::Tuple;
use self::req::{Limits, Request};
use self::table::Ent;
use self::timer::now_ms;
use self::timewait::{TimeWait, TwCb};
use crate::io::fasync::{POLL_HUP, POLL_IN, POLL_OUT};
use crate::io::poll::{
    POLLERR, POLLHUP, POLLIN, POLLOUT, POLLRDHUP, POLLRDNORM, POLLWRBAND, POLLWRNORM,
};
use crate::mm::page_alloc::Gfp;
use crate::net::KernelError;
use crate::net::af_inet::{self, IPPROTO_TCP as PROTO_TCP, Inet, SOL_IP, ipf};
use crate::net::icmp::{IcmpErr, code, icmp_type};
use crate::net::inet::fib::RouteType;
use crate::net::inet::port::BindInfo;
use crate::net::inet::route;
use crate::net::ipv4::{self, IPPROTO_TCP, IpParams, Ipv4Addr, pmtu};
use crate::net::mib::*;
use crate::net::msg::{
    MSG_DONTWAIT, MSG_ERRQUEUE, MSG_FASTOPEN, MSG_MORE, MSG_OOB, MSG_PEEK, MSG_TRUNC, MSG_WAITALL,
    RecvMsg, SendMsg,
};
use crate::net::skb::SkBuff;
use crate::net::sock::{RCV_SHUTDOWN, SEND_SHUTDOWN, SHUTDOWN_MASK, Sock, WakeHow, sf};
use crate::net::socket::{
    AF_INET, AF_UNSPEC, OptIn, OptOut, ProtoOps, SIOCINQ, SIOCOUTQ, SO_KEEPALIVE, SO_RCVLOWAT,
    SOCK_STREAM, SOL_SOCKET, shut_bits,
};
use crate::net::{NetNamespace, dev};
use crate::sync::rcu::RcuPuts;
use crate::task::percpu::current;
use crate::time::timer::ArcTimer;
use crate::util::hlist_nulls::NullsLink;
use crate::util::kalloc::with_gfp;
use crate::util::list::{Link, OwnedList, Owner};

pub use self::cb::TcpState;

/// IPPROTO_TCP options
pub const TCP_NODELAY: i32 = 1;
pub const TCP_MAXSEG: i32 = 2;
pub const TCP_CORK: i32 = 3;
pub const TCP_KEEPIDLE: i32 = 4;
pub const TCP_KEEPINTVL: i32 = 5;
pub const TCP_KEEPCNT: i32 = 6;
pub const TCP_SYNCNT: i32 = 7;
pub const TCP_LINGER2: i32 = 8;
pub const TCP_DEFER_ACCEPT: i32 = 9;
pub const TCP_WINDOW_CLAMP: i32 = 10;
pub const TCP_INFO: i32 = 11;
pub const TCP_QUICKACK: i32 = 12;
pub const TCP_CONGESTION: i32 = 13;
pub const TCP_USER_TIMEOUT: i32 = 18;
pub const TCP_FASTOPEN: i32 = 23;
pub const TCP_NOTSENT_LOWAT: i32 = 25;
pub const TCP_FASTOPEN_CONNECT: i32 = 30;
pub const TCP_FASTOPEN_KEY: i32 = 33;
pub const TCP_FASTOPEN_NO_COOKIE: i32 = 34;
/// Linux TCP_FIN_TIMEOUT_MAX (s): the largest TCP_LINGER2
const FIN_TIMEOUT_MAX: i32 = 120;
/// net.ipv4.tcp_fastopen server bits (Linux TFO_SERVER_ENABLE,
/// TFO_SERVER_COOKIE_NOT_REQD, TFO_SERVER_WO_SOCKOPT1)
const TFO_SERVER_ENABLE: i32 = 2;
/// Client bits (Linux TFO_CLIENT_ENABLE, TFO_CLIENT_NO_COOKIE)
const TFO_CLIENT_ENABLE: i32 = 1;
const TFO_CLIENT_NO_COOKIE: i32 = 4;
const TFO_SERVER_COOKIE_NOT_REQD: i32 = 0x200;
const TFO_SERVER_WO_SOCKOPT1: i32 = 0x400;
/// Linux MAX_TCP_KEEPIDLE / KEEPINTVL / KEEPCNT, MAX_TCP_SYNCNT
const MAX_KEEPIDLE: i32 = 32767;
const MAX_KEEPCNT: i32 = 127;
const MAX_SYNCNT: i32 = 127;

/// Work left for the owner's release (Linux sk_tsq_flags
/// TCP_*_DEFERRED)
mod deferred {
    /// A timer fired (Linux TCP_WRITE_TIMER_DEFERRED,
    /// TCP_DELACK_TIMER_DEFERRED)
    pub const TIMER: u32 = 1;
    /// ICMP frag needed: `TcpSock.mtu_info` (Linux
    /// TCP_MTU_REDUCED_DEFERRED)
    pub const MTU: u32 = 2;
    /// Another ICMP error: `TcpSock.err_soft` becomes the soft error
    /// (Linux sk_err_soft, written while owned)
    pub const ERR: u32 = 4;
}

/// Mark the connection orphaned (Linux sock_orphan with the
/// tcp_orphan_count increment): counted once until destroyed
fn orphan(g: &mut Inner) {
    g.cb.orphan = true;
    g.orphan.get_or_insert_with(mem::Orphan::new);
}

/// What `TcpSock.lock` protects
struct Inner {
    cb: Box<TcpCb>,
    /// Hashed in ehash under this tuple
    tuple: Option<Tuple>,
    /// Its ehash entry while hashed (set and taken with `tuple`)
    eh: Option<Arc<table::Eh>>,
    /// Owns its local port in bhash
    bound: bool,
    /// The listener of a child still in SYN_RECEIVED
    parent: Option<Weak<TcpSock>>,
    /// The listener whose Fast Open queue counts this child while it
    /// holds its request (Linux fastopen_rsk->rsk_listener)
    tfo_parent: Option<Weak<TcpSock>>,
    /// The deadline (ms) each of `TcpSock.timers` was last armed for
    armed: [Option<u64>; 3],
    /// What connect() makes of the socket (Linux sock->state, under
    /// lock_sock)
    ss: Ss,
    /// Disconnects (Linux sk_disconnects): a connect() that slept over
    /// one gives up
    disconnects: u32,
    /// A Fast Open sendmsg is connecting (Linux tp->fastopen_req)
    fastopen_req: bool,
    /// Counted as an orphan (`cb.orphan`) until destroyed
    orphan: Option<mem::Orphan>,
    /// The socket's SO_RCVBUF / SO_SNDBUF as `sync_caps` gave them to
    /// `cb`: what it tunes them from (`put_caps`)
    bufs: (u32, u32),
}

/// Linux socket_state
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ss {
    Unconnected,
    /// A connect() was started and its outcome not yet collected
    Connecting,
    Connected,
    /// Shut down while connecting
    Disconnecting,
}

/// A listener's queues (Linux request_sock_queue + accept queue):
/// children linked through their own `accept_link` (Linux
/// rskq_accept_head through req->dl_next), on one list at a time, which
/// their `accept_owner` names, so a child leaves either in O(1)
struct Accept {
    backlog: u32,
    /// Children in SYN_RECEIVED (hk keeps full child sockets where Linux
    /// has request socks; the count is bounded by the backlog)
    syn: OwnedList<AcceptLink>,
    /// Established, not yet accepted
    ready: OwnedList<AcceptLink>,
    /// Fast Open children still in SYN_RECEIVED (Linux fastopenq.qlen),
    /// counting the reset ones waiting on `tfo_rst`
    tfo_qlen: u32,
    /// When each accepted Fast Open child that a RST ended stops
    /// counting, ms (Linux fastopenq.rskq_rst_head: kept 60 s against
    /// spoofed RSTs)
    tfo_rst: alloc::collections::VecDeque<u64>,
}

crate::owned_adapter!(AcceptLink, TcpSock, accept_link, accept_owner);

impl Accept {
    /// Linux sk_acceptq_is_full
    fn full(&self) -> bool {
        self.ready.len() as u32 > self.backlog
    }

    /// Linux inet_csk_reqsk_queue_is_full: requests (SYN_RECEIVED
    /// children) at the backlog
    fn reqsk_full(&self) -> bool {
        self.syn.len() as u32 >= self.backlog
    }
}

/// A connection as lockless readers see it (Linux's fields tcp_poll,
/// the sk_wait_event conditions and tcp_v4_err read with READ_ONCE):
/// stored at the end of every locked step (the owner's, or under
/// `slock` when unowned: one writer at a time), read with no lock
#[derive(Default)]
struct Snap {
    /// `TcpState::linux()` (Linux sk_state)
    state: AtomicU8,
    /// Readable bytes (Linux tcp_inq)
    rcvq: AtomicUsize,
    /// Receive memory (Linux sk_rmem_alloc: the backlog limit reads it)
    rmem: AtomicUsize,
    /// Bytes queued for sending (Linux write_seq - snd_una)
    sndq: AtomicUsize,
    /// Linux sk_stream_is_writeable
    writable: AtomicBool,
    /// Linux snd_una / snd_nxt (the ICMP error sequence check)
    snd_una: AtomicU32,
    snd_max: AtomicU32,
    /// A Fast Open child holding its request (Linux tp->fastopen_rsk,
    /// which tcp_poll reads)
    tfo: AtomicBool,
    /// TCP_FASTOPEN_CONNECT deferred the SYN (Linux DEFER_CONNECT,
    /// which tcp_poll reads)
    defer: AtomicBool,
}

impl Snap {
    /// Publish `c` (Release: a reader that sees a new value sees the
    /// queue it describes)
    fn store(&self, c: &TcpCb) {
        self.rcvq.store(c.rcvq_len(), Ordering::Release);
        self.rmem.store(c.rmem_alloc(), Ordering::Release);
        self.sndq.store(c.sndq_len(), Ordering::Release);
        self.writable.store(c.writable(), Ordering::Release);
        self.snd_una.store(c.snd_una, Ordering::Release);
        self.snd_max.store(c.snd_max, Ordering::Release);
        self.tfo.store(c.tfo, Ordering::Release);
        self.defer.store(c.defer_connect, Ordering::Release);
        self.state.store(c.state.linux(), Ordering::Release);
    }
}

/// A TCP socket
pub struct TcpSock {
    pub sk: Sock,
    pub inet: Inet,
    lock: SockLock<Inner>,
    queue: Mutex<Option<Accept>>,
    /// Children ready to accept (Linux sk_ack_backlog): changed under
    /// `queue` with its `ready` list (sk_acceptq_added / removed),
    /// read lock-free by poll, accept's wait and /proc (READ_ONCE)
    ack_backlog: AtomicU32,
    snap: Snap,
    /// Its control block's fields /proc/net/tcp reads with no lock
    /// (`cb::Live`, shared with the block)
    live: Arc<cb::Live>,
    /// MTU of an ICMP frag needed met while owned (Linux tp->mtu_info)
    mtu_info: AtomicU32,
    /// errno of another ICMP error met while owned (Linux sk_err_soft)
    err_soft: AtomicI32,
    /// The retransmit, delayed ACK and keepalive timers (`timer::RTX`,
    /// `DELACK`, `KEEPALIVE`; Linux icsk_retransmit_timer,
    /// icsk_delack_timer, sk_timer), armed by `sync_timers` under the
    /// socket lock
    timers: [ArcTimer<TcpSock>; 3],
    /// Its lhash chain link (its ehash entry is `Inner.eh`), its bhash
    /// owner link (sk_bind_node) and whether it took the port with
    /// bind()/listen() (written under the bhash chain lock)
    lh_link: NullsLink,
    bind_link: Link,
    by_bind: AtomicBool,
    /// The tables' references, dropped a grace period after unhashing
    /// Counted in its namespace's INUSE_TCP (`table::tcp_inuse`)
    pub(super) inuse: AtomicBool,
    rcu_puts: RcuPuts,
    /// A child's place on its listener's SYN or accept queue
    accept_link: Link,
    /// The accept queue `accept_link` is on
    accept_owner: Owner,
    /// A listener's options as its children inherit them, for the
    /// lockless SYN path (Linux reads the listener's fields with no
    /// lock): copied at the end of every locked step in LISTEN; leaf
    listen_opts: Mutex<cb::Opts>,
    /// A listener's last SYN queue overflow, jiffies (Linux
    /// rx_opt.ts_recent_stamp of a listener: tcp_synq_overflow,
    /// written and read with no lock)
    synq_overflow_ts: AtomicU32,
    /// The SYN flood warning was printed (Linux
    /// queue->synflood_warned, once per socket)
    synflood_warned: AtomicBool,
    /// Its own Fast Open keys (TCP_FASTOPEN_KEY; Linux fastopenq.ctx);
    /// leaf
    fastopen_ctx: Mutex<Option<fastopen::Ctx>>,
    me: Weak<TcpSock>,
}

crate::rcu_puts!(TcpSock, rcu_puts);

/// The owner of a TCP socket
type Guard<'a> = SockGuard<'a, Inner, TcpSock>;

/// The wakeups of a locked step, made before it ends
#[must_use]
struct Wake {
    /// `cb::wake` bits
    w: u8,
    /// A listener a child became acceptable for
    ready: Option<Arc<TcpSock>>,
}

/// socket(AF_INET, SOCK_STREAM, 0)
pub fn create() -> Result<Arc<dyn ProtoOps>, KernelError> {
    let sk = Sock::new(
        crate::net::current_net_ns(),
        AF_INET,
        SOCK_STREAM,
        PROTO_TCP,
    );
    // Linux tcp_init_sock: tcp_rmem[1], tcp_wmem[1]
    let rmem = sk.net.sysctl.tcp_rmem[1].load(Ordering::Relaxed).max(1) as u32;
    let wmem = sk.net.sysctl.tcp_wmem[1].load(Ordering::Relaxed).max(1) as u32;
    sk.init_bufs(rmem, wmem);
    Ok(TcpSock::new(sk)?)
}

/// Connection knobs from the namespace's sysctls
pub(super) fn cfg(net: &NetNamespace) -> Cfg {
    let s = &net.sysctl;
    let secs = |v: &core::sync::atomic::AtomicI32| v.load(Ordering::Relaxed).max(1) as u64 * 1000;
    Cfg {
        syn_retries: u32::from(s.tcp_syn_retries.load(Ordering::Relaxed)),
        syn_linear_timeouts: u32::from(s.tcp_syn_linear_timeouts.load(Ordering::Relaxed)),
        synack_retries: u32::from(s.tcp_synack_retries.load(Ordering::Relaxed)),
        retries2: u32::from(s.tcp_retries2.load(Ordering::Relaxed)),
        fin_timeout: secs(&s.tcp_fin_timeout),
        wscale: s.tcp_window_scaling.load(Ordering::Relaxed) != 0,
        ts: s.tcp_timestamps.load(Ordering::Relaxed),
        sack: s.tcp_sack.load(Ordering::Relaxed) != 0,
        dsack: s.tcp_dsack.load(Ordering::Relaxed) != 0,
        reordering: s.tcp_reordering.load(Ordering::Relaxed).max(1) as u32,
        max_reordering: s.tcp_max_reordering.load(Ordering::Relaxed).max(1) as u32,
        recovery: s.tcp_recovery.load(Ordering::Relaxed),
        early_retrans: s.tcp_early_retrans.load(Ordering::Relaxed),
        rmem_min: s.tcp_rmem[0].load(Ordering::Relaxed).max(1) as u32,
        rmem_max: s.tcp_rmem[2].load(Ordering::Relaxed).max(1) as u32,
        app_win: s.tcp_app_win.load(Ordering::Relaxed),
        moderate_rcvbuf: s.tcp_moderate_rcvbuf.load(Ordering::Relaxed) != 0,
        rcvbuf_low_rtt: s.tcp_rcvbuf_low_rtt.load(Ordering::Relaxed).max(0) as u32,
        wmem_min: s.tcp_wmem[0].load(Ordering::Relaxed).max(1) as u32,
        wmem_max: s.tcp_wmem[2].load(Ordering::Relaxed).max(1) as u32,
        keepidle: secs(&s.tcp_keepalive_time),
        keepintvl: secs(&s.tcp_keepalive_intvl),
        keepcnt: u32::from(s.tcp_keepalive_probes.load(Ordering::Relaxed)),
        frto: s.tcp_frto.load(Ordering::Relaxed),
        min_rtt_wlen: s.tcp_min_rtt_wlen.load(Ordering::Relaxed).max(0) as u32,
        slow_start_after_idle: s.tcp_slow_start_after_idle.load(Ordering::Relaxed) != 0,
        orphan_retries: u32::from(s.tcp_orphan_retries.load(Ordering::Relaxed)),
    }
}

/// RFC 6528 initial sequence number: keyed hash of the tuple plus a
/// 64 ns clock (Linux secure_tcp_seq)
fn isn(t: &Tuple) -> u32 {
    let w = [
        (u64::from(t.laddr.0) << 32) | u64::from(t.raddr.0),
        (u64::from(t.lport) << 16) | u64::from(t.rport),
    ];
    let h = crate::net::inet::port::secure_hash(0x7463_7073_6571, &w) as u32;
    h.wrapping_add((crate::time::monotonic_ns() >> 6) as u32)
}

/// Timestamp offset of a connection (Linux secure_tcp_seq_and_ts_off:
/// keyed hash of the four-tuple, RFC 7323 7.1, so the clock leaks
/// neither uptime nor other connections' offsets)
fn ts_off(t: &Tuple) -> u32 {
    let w = [
        (u64::from(t.laddr.0) << 32) | u64::from(t.raddr.0),
        (u64::from(t.lport) << 16) | u64::from(t.rport),
    ];
    crate::net::inet::port::secure_hash(0x7463_7074_736f, &w) as u32
}

/// Opening values for `t`
fn open(net: &NetNamespace, t: &Tuple, oif: u32) -> Open {
    Open {
        iss: isn(t),
        ts_off: ts_off(t),
        ..route_open(net, t.raddr, t.laddr, oif)
    }
}

/// Transmit the header-only segment `seg` on `t`, allocated GFP_ATOMIC
/// (Linux tcp_v4_send_reset's ip_send_unicast_reply)
pub(super) fn xmit(net: &NetNamespace, t: &Tuple, seg: &Seg, p: IpParams, oif: u32) {
    if let Some(skb) = output::build(seg, t, Gfp::ATOMIC) {
        let _ = send(net, t, skb, p, oif);
    }
}

/// Route and send `skb` (its TCP header on) to `t` (route each time;
/// no cached dst)
fn send(
    net: &NetNamespace,
    t: &Tuple,
    skb: Box<SkBuff>,
    p: IpParams,
    oif: u32,
) -> Result<(), SendErr> {
    // Linux ip_route_connect's flow (tcp_v4_connect), the socket's
    // mark and owner with the connection's ports
    let k = route::OutKey {
        tos: p.tos & 0xfc,
        mark: p.mark,
        uid: p.uid,
        proto: IPPROTO_TCP,
        sport: t.lport,
        dport: t.rport,
        anysrc: p.anysrc,
    };
    let hop = ipv4::TxOpt::first_hop(&p.opt, t.raddr);
    let rt = route::output_key(net, hop, t.laddr, oif, &k).map_err(|_| SendErr::NoRoute)?;
    ipv4::ip_send_rt(net, &rt, skb, IPPROTO_TCP, p).map_err(|e| match e {
        // Linux NET_XMIT_DROP: no room in the device's queue
        KernelError::NoBufferSpace => SendErr::Tx(TxErr::Dropped),
        _ => SendErr::Tx(TxErr::Failed),
    })
}

/// Why `send` did not
enum SendErr {
    NoRoute,
    /// Routed, then this
    Tx(TxErr),
}

/// Linux ip_queue_xmit as __tcp_transmit_skb calls it: the segment's
/// header is completed with the connection's addresses, it carries the
/// socket's pending neighbour confirmation, cleared once it is routed
/// with it (skb_set_dst_pending_confirm from sk_dst_pending_confirm,
/// cleared by sock_confirm_neigh), and is charged to the socket until
/// the device is done with it (refcount_add to sk_wmem_alloc). Runs
/// under the socket lock, of which it needs nothing.
impl cb::Link for TcpSock {
    fn queue_xmit(&self, mut skb: Box<SkBuff>, confirm: &mut bool) -> Result<(), TxErr> {
        let t = self.cur_tuple().ok_or(TxErr::Failed)?;
        // Linux __ip_queue_xmit: ip_select_ident_segs(gso_segs)
        let mut p = self.inet.params_segs(skb.gso.segs.max(1));
        p.opt = ipv4::TxOpt::of(self.inet.options(), t.raddr);
        let k = self.sk.out_key(0, 0, 0);
        (p.mark, p.uid) = (k.mark, k.uid);
        p.confirm = *confirm;
        skb.set_owner_w(self.arc());
        output::finish_hdr(&mut skb, &t).ok_or(TxErr::Failed)?;
        let net = &self.sk.net;
        match send(net, &t, skb, p, self.oif()) {
            Ok(()) => {
                *confirm = false;
                Ok(())
            }
            Err(SendErr::Tx(e)) => {
                *confirm = false;
                Err(e)
            }
            Err(SendErr::NoRoute) => {
                net.mib.ip.inc(crate::net::mib::IPSTATS_MIB_OUTNOROUTES);
                Err(TxErr::Failed)
            }
        }
    }
}

/// Save echoed IPv4 options from an incoming TCP segment (Linux
/// `tcp_v4_save_options`): None if no options or echoing fails.
fn save_ip_opts(net: &NetNamespace, skb: &SkBuff) -> Option<crate::net::inet::options::IpOptions> {
    if skb.ip_opt.optlen == 0 {
        return None;
    }
    let iph = skb.network_view()?.head();
    let o = crate::net::inet::options::echo(iph, &skb.ip_opt, &|a| net.fib.addr_type(a)).ok()?;
    (o.m.optlen != 0).then_some(o)
}

/// What the route toward `daddr` decides: the MSS we advertise (its MTU
/// - 40) and the largest skb
fn route_open(net: &NetNamespace, daddr: Ipv4Addr, saddr: Ipv4Addr, oif: u32) -> Open {
    match route::output(net, daddr, saddr, oif) {
        Ok(rt) => Open {
            mss: rt.mtu.saturating_sub(cb::HDRS),
            gso: gso_max(&rt.dev),
            ..Open::default()
        },
        Err(_) => Open {
            mss: cb::MSS_DEFAULT,
            ..Open::default()
        },
    }
}

/// What bounds the requests of a listener with options `o` and buffers
/// `caps` (`TcpSock::child_caps`)
fn limits(o: &cb::Opts, caps: (u32, u32, u8)) -> Limits {
    Limits {
        rcvbuf: caps.0,
        userlocks: caps.2,
        window_clamp: o.window_clamp,
        user_mss: o.user_mss,
    }
}

/// The largest skb TCP gives `dev` (Linux sk_setup_caps): always of many
/// segments, which the stack cuts up for a device that cannot
fn gso_max(dev: &crate::net::NetDevice) -> cb::GsoMax {
    use crate::net::device::gso::{GSO_IPV4_MAX_SIZE_I, GSO_LEGACY_MAX_SIZE, GSO_MAX_SEGS_I};
    /// Linux MAX_TCP_HEADER (L1_CACHE_ALIGN(128 + MAX_HEADER))
    const MAX_TCP_HEADER: u32 = 320;
    // An IPv4 header's length field has 16 bits: no BIG TCP
    let size = dev.gso(GSO_IPV4_MAX_SIZE_I).min(GSO_LEGACY_MAX_SIZE);
    cb::GsoMax {
        size: size.saturating_sub(MAX_TCP_HEADER + 1),
        segs: dev.gso(GSO_MAX_SEGS_I).max(1),
    }
}

impl TcpSock {
    pub fn new(sk: Sock) -> Result<Arc<Self>, KernelError> {
        let live = try_arc(cb::Live::default())?;
        let mut cb = TcpCb::try_new_box(cfg(&sk.net), live.clone())?;
        cb.mib = Some(Arc::clone(&sk.net.mib));
        cb.net = Some(Arc::clone(&sk.net.tcp_net));
        // Linux tcp_init_sock: tcp_assign_congestion_control
        cb.opts.ca = sk.net.sysctl.tcp_ca.load(Ordering::Relaxed) as usize;
        cb.assign_cc(cb.opts.ca);
        let snap = Snap::default();
        snap.store(&cb);
        try_arc_cyclic(|me| Self {
            sk,
            inet: Inet::default(),
            lock: SockLock::new(Inner {
                cb,
                tuple: None,
                eh: None,
                bound: false,
                orphan: None,
                parent: None,
                tfo_parent: None,
                armed: [None; 3],
                ss: Ss::Unconnected,
                disconnects: 0,
                bufs: (0, 0),
                fastopen_req: false,
            }),
            queue: Mutex::new(None),
            ack_backlog: AtomicU32::new(0),
            snap,
            live,
            mtu_info: AtomicU32::new(0),
            err_soft: AtomicI32::new(0),
            timers: [
                ArcTimer::new(TcpSock::rtx_timer),
                ArcTimer::new(TcpSock::delack_timer),
                ArcTimer::new(TcpSock::keepalive_timer),
            ],
            lh_link: NullsLink::new(),
            bind_link: Link::new(),
            by_bind: AtomicBool::new(false),
            inuse: AtomicBool::new(false),
            rcu_puts: RcuPuts::new(),
            accept_link: Link::new(),
            accept_owner: Owner::new(),
            listen_opts: Mutex::new(cb::Opts::default()),
            synq_overflow_ts: AtomicU32::new(0),
            synflood_warned: AtomicBool::new(false),
            fastopen_ctx: Mutex::new(None),
            me: me.clone(),
        })
    }

    fn arc(&self) -> Arc<TcpSock> {
        self.me.upgrade().expect("tcp socket alive")
    }

    /// Own the socket (Linux lock_sock)
    #[track_caller]
    fn lock_sock(&self) -> Guard<'_> {
        let mut g = self.lock.lock(self);
        self.sync_caps(&mut g);
        g
    }

    /// The state under `slock` if nobody owns the socket (Linux
    /// bh_lock_sock + !sock_owned_by_user)
    fn bh_get<'a>(&self, b: &'a mut BhGuard<'_, Inner>) -> Option<&'a mut Inner> {
        let g = b.get()?;
        self.sync_caps(g);
        Some(g)
    }

    /// The buffers from SO_RCVBUF / SO_SNDBUF and whether they were
    /// set (Linux sk_rcvbuf, sk_sndbuf, sk_userlocks: socket fields the
    /// control block reads as its own)
    fn sync_caps(&self, g: &mut Inner) {
        g.bufs = (self.sk.rcvbuf(), self.sk.sndbuf());
        (g.cb.rcvbuf, g.cb.sndbuf) = g.bufs;
        g.cb.userlocks = self.userlocks();
    }

    /// The socket's buffer locks (`buf::RCVBUF_LOCK`, `SNDBUF_LOCK`)
    fn userlocks(&self) -> u8 {
        let mut l = 0;
        if self.sk.flag(sf::RCVBUF_LOCK) {
            l |= buf::RCVBUF_LOCK;
        }
        if self.sk.flag(sf::SNDBUF_LOCK) {
            l |= buf::SNDBUF_LOCK;
        }
        l
    }

    /// Store buffers the control block tuned in the socket (Linux
    /// WRITE_ONCE(sk->sk_rcvbuf / sk_sndbuf) under the socket lock)
    fn put_caps(&self, g: &mut Inner) {
        if g.cb.rcvbuf != g.bufs.0 {
            self.sk.tune_rcvbuf(g.bufs.0, g.cb.rcvbuf);
        }
        if g.cb.sndbuf != g.bufs.1 {
            self.sk.tune_sndbuf(g.bufs.1, g.cb.sndbuf);
        }
        g.bufs = (g.cb.rcvbuf, g.cb.sndbuf);
    }

    /// Linux READ_ONCE(sk->sk_state)
    pub fn state(&self) -> TcpState {
        TcpState::from_linux(self.snap.state.load(Ordering::Acquire))
    }

    pub(crate) fn bind_info(&self, addr: Ipv4Addr) -> BindInfo {
        BindInfo {
            addr,
            dev: self.sk.bound_dev_if(),
            reuse: self.sk.flag(sf::REUSEADDR),
            reuseport: self.sk.flag(sf::REUSEPORT),
            uid: self.sk.cred.euid,
            listen: self.sk.flag(sf::ACCEPTCONN),
            tw: false,
        }
    }

    /// The port of a socket about to listen (Linux inet_csk_listen_start's
    /// get_port): an unused one if it has none, else its own unless
    /// another socket on it conflicts with a listener
    fn listen_port(&self, me: &Arc<Self>, g: &mut Inner) -> Result<(), KernelError> {
        let a = self.inet.get();
        if a.sport == 0 {
            let range = self.sk.net.port_range.get();
            let p = self
                .sk
                .net
                .tcp
                .bind(me, &self.bind_info(a.rcv_saddr), 0, range)?;
            g.bound = true;
            self.inet.addr.lock().sport = p;
        } else if !self
            .sk
            .net
            .tcp
            .can_listen(me, &self.bind_info(a.rcv_saddr), a.sport)
        {
            return Err(KernelError::AddressInUse);
        }
        Ok(())
    }

    fn oif(&self) -> u32 {
        self.sk.bound_dev_if()
    }

    // --- after a control block step -----------------------------------------

    /// Bookkeeping under the lock after `cb` produced `out`: TIME_WAIT
    /// hand-over, leaving the tables, listener queues, timer. Returns a
    /// listener to wake (a child became acceptable).
    fn post(&self, g: &mut Inner, out: &mut Out) -> Option<Arc<TcpSock>> {
        if out.timewait {
            self.to_timewait(g, out);
        }
        let mut ready = None;
        if out.established && g.tuple.is_some() {
            // A child whose handshake completed is a socket now (Linux
            // makes it here: sk_clone_lock, inet_ehash_nolisten)
            self.sk.inuse_start();
            table::tcp_inuse(self, true);
        }
        if out.established
            && let Some(w) = g.parent.take()
        {
            // A child completing its handshake was queued on its
            // listener (`syn_recv_sock`): wake it (Linux
            // tcp_child_process -> sk_data_ready)
            ready = w.upgrade();
        }
        if let Some(f) = out.fo_cache.take() {
            self.fastopen_cache_set(&f);
        }
        if core::mem::take(&mut out.tfo_disable) {
            fastopen::active_disable(&self.sk.net, now_ms());
        }
        if out.done {
            self.fastopen_ofo_check(g);
        }
        if g.tfo_parent.is_some() && !(g.cb.tfo && g.cb.state != TcpState::Closed) {
            // Linux reqsk_fastopen_remove: the SYN-ACK was acknowledged
            // (in SYN_RECEIVED or FIN_WAIT_1) or the child died
            if let Some(p) = g.tfo_parent.take().and_then(|w| w.upgrade()) {
                if let Some(q) = p.queue.lock().as_mut() {
                    q.tfo_qlen = q.tfo_qlen.saturating_sub(1);
                    // An accepted child a RST ended keeps counting for
                    // 60 s (allocated GFP_ATOMIC; without memory it
                    // stops at once)
                    let accepted = !q.ready.contains(self);
                    if g.cb.tfo_reset
                        && accepted
                        && with_gfp(Gfp::ATOMIC, || q.tfo_rst.try_reserve(1)).is_ok()
                    {
                        q.tfo_rst.push_back(now_ms() + 60_000);
                        q.tfo_qlen += 1;
                    }
                }
                put_listener(p);
            }
        }
        if out.done {
            if let Some(p) = g.parent.take().and_then(|w| w.upgrade()) {
                p.child_gone(self);
                put_listener(p);
            }
            // Like Linux tcp_set_state(TCP_CLOSE): a port fixed by bind()
            // stays until close()
            let keep = !g.cb.orphan && self.inet.get().port_lock;
            // Linux inet_csk_destroy_sock: no longer an orphan
            // (tcp_v4_destroy_sock: tcp_cleanup_congestion_control)
            g.orphan = None;
            g.cb.cleanup_cc();
            self.unhash_conn(g);
            if !keep {
                self.unbind(g);
            }
        }
        self.sync_timers(g);
        // Linux inet_csk_destroy_sock of an orphan (tcp_done, tcp_close
        // in TCP_CLOSE, tcp_time_wait): with its timers stopped, its
        // last reference goes (sk_free)
        if g.cb.orphan && g.cb.state == TcpState::Closed {
            self.sk.free();
        }
        ready
    }

    /// Arm or stop the three timers for the control block's deadlines
    /// (Linux inet_csk_reset_xmit_timer / sk_reset_timer /
    /// inet_csk_clear_xmit_timer): a pending timer holds a reference to
    /// the socket, so a closed connection's timers are stopped here and
    /// release it
    fn sync_timers(&self, g: &mut Inner) {
        let want = g.cb.deadlines();
        for (k, t) in self.timers.iter().enumerate() {
            if want[k] == g.armed[k] && (want[k].is_none() || t.pending()) {
                continue;
            }
            match want[k] {
                Some(at) => {
                    t.reset(&self.arc(), at.saturating_mul(1_000_000));
                }
                None => {
                    t.stop();
                }
            }
            g.armed[k] = want[k];
        }
    }

    /// Hand TIME_WAIT to a timewait entry (Linux tcp_time_wait)
    fn to_timewait(&self, g: &mut Inner, out: &mut Out) {
        let Some(t) = g.tuple.take() else {
            // Not hashed: nothing to hand over, so close (Linux
            // tcp_time_wait without a tw falls back to tcp_done)
            g.cb.tw_done(out);
            out.done = true;
            return;
        };
        let mut bind = self.bind_info(t.laddr);
        bind.addr = self.inet.get().rcv_saddr;
        bind.tw = true;
        bind.listen = false;
        // GFP_ATOMIC under the socket lock (Linux inet_twsk_alloc: none
        // past tcp_max_tw_buckets)
        let twcb = TwCb::from_cb(&g.cb);
        let mut tw_params = self.inet.params();
        tw_params.opt = ipv4::TxOpt::of(self.inet.options(), t.raddr);
        let tw = with_gfp(Gfp::ATOMIC, || {
            TimeWait::new(
                Arc::clone(self.sk.net.passive()),
                t,
                bind,
                self.by_bind.load(Ordering::Relaxed),
                tw_params,
                self.oif(),
                twcb.clone(),
            )
        });
        // Its ehash entry, GFP_ATOMIC with it
        let tw = tw.and_then(|tw| {
            let eh = table::Eh::new(&self.sk.net, Ent::Tw(tw.clone()), Gfp::ATOMIC)?;
            Ok((tw, eh))
        });
        let Ok((tw, tw_eh)) = tw else {
            // Too many or out of memory: close without TIME_WAIT (Linux
            // tcp_time_wait falls back to tcp_done); `post` leaves the
            // tables
            self.sk.net.mib.net.inc(LINUX_MIB_TCPTIMEWAITOVERFLOW);
            g.tuple = Some(t);
            g.cb.tw_done(out);
            out.done = true;
            return;
        };
        tw.set_eh(tw_eh.clone());
        self.sk
            .net
            .tcp
            .tw_hashdance(&self.arc(), g.eh.take(), &tw, &tw_eh);
        g.bound = false;
        // Linux tcp_time_wait -> tcp_done -> inet_csk_destroy_sock
        g.orphan = None;
        // Linux __inet_twsk_schedule: up to 4 s is "killed"
        let killed = twcb.expires().saturating_sub(g.cb.clock) <= 4000;
        self.sk.net.mib.net.inc(if killed {
            LINUX_MIB_TIMEWAITKILLED
        } else {
            LINUX_MIB_TIMEWAITED
        });
        tw.start();
        g.cb.tw_done(out);
    }

    /// Leave ehash (Linux inet_unhash)
    fn unhash_conn(&self, g: &mut Inner) {
        g.tuple = None;
        if let Some(eh) = g.eh.take() {
            self.sk.net.tcp.unhash(&eh, self);
        }
    }

    /// Give up the local port (Linux inet_put_port: the number goes too)
    fn unbind(&self, g: &mut Inner) {
        if core::mem::take(&mut g.bound) {
            let mut a = self.inet.addr.lock();
            let port = core::mem::take(&mut a.sport);
            a.port_lock = false;
            drop(a);
            self.sk.net.tcp.unbind(&self.arc(), port);
        }
    }

    /// Apply `out` under the lock (Linux sets sk_err / sk_shutdown under
    /// the socket lock): publish the error, then the shutdown bits and
    /// (in `apply`) the state, so a lockless poller that sees the hangup
    /// sees the error too (Linux tcp_done_with_error's smp_wmb); then
    /// send the segments that had to wait for it (`Out::segs`). Returns
    /// the wakeups still to make, which follow all of it.
    fn emit(&self, out: &mut Out, confirm: &mut bool) -> u8 {
        if let Some(e) = out.err {
            self.sk.store_err(e as u32);
        }
        if out.shut != 0 {
            self.sk.or_shutdown(out.shut);
        }
        while let Some(skb) = out.segs.pop_front() {
            let _ = cb::Link::queue_xmit(self, skb, confirm);
        }
        if out.err.is_some() {
            out.wake | cb::wake::ERR
        } else {
            out.wake
        }
    }

    /// End of a locked step (owner, or `slock` unowned): post-process
    /// and apply `out` and publish the lockless view; the wakeups
    /// follow (`wake_up`)
    fn apply(&self, g: &mut Inner, out: &mut Out) -> Wake {
        self.put_caps(g);
        let ready = self.post(g, out);
        let w = self.emit(out, &mut g.cb.dst_pending_confirm);
        if g.cb.state == TcpState::Listen {
            *self.listen_opts.lock() = g.cb.opts;
        }
        self.snap.store(&g.cb);
        Wake { w, ready }
    }

    /// `apply`, then the wakeups, still locked (Linux wakes under the
    /// socket lock, either level)
    fn finish(&self, g: &mut Inner, out: &mut Out) {
        let w = self.apply(g, out);
        self.wake_up(w);
    }

    /// An `Out` whose segments go out as they are made
    fn out(&self) -> Out {
        Out {
            link: Some(self.arc()),
            ..Out::default()
        }
    }

    /// Own the socket, run `f` on it, apply the result and wake,
    /// release (which runs the backlog)
    fn step<R>(&self, f: impl FnOnce(&mut Inner, &mut Out) -> R) -> R {
        let mut out = self.out();
        let mut g = self.lock_sock();
        let r = f(&mut g, &mut out);
        self.finish(&mut g, &mut out);
        r
    }

    /// The wakeups of a step
    fn wake_up(&self, w: Wake) {
        self.wake(w.w);
        if let Some(l) = w.ready {
            l.sk.data_ready();
            put_listener(l);
        }
    }

    /// The wakeups `w` (`cb::wake`) asked for, each of them, in Linux's
    /// order within one segment: an establishing state change before the
    /// data it carried (tcp_finish_connect, then tcp_data_queue), the
    /// data before the FIN behind it (tcp_data_queue, then tcp_fin); an
    /// error is reported after the close's state change (Linux
    /// tcp_done_with_error: tcp_done, then sk_error_report)
    fn wake(&self, w: u8) {
        let fin = w & cb::wake::FIN != 0;
        if w & cb::wake::STATE != 0 && !fin {
            self.sk.state_change();
            self.state_async(w);
        }
        if w & cb::wake::ERR != 0 {
            self.sk.error_report();
        }
        if w & cb::wake::DATA != 0 {
            self.sk.data_ready();
        }
        if w & cb::wake::SPACE != 0 {
            self.sk.stream_write_space();
        }
        if fin {
            self.sk.state_change();
            self.state_async(w);
        }
    }

    /// The SIGIO of a state change (Linux tcp_finish_connect, tcp_fin)
    fn state_async(&self, w: u8) {
        if w & cb::wake::EST != 0 {
            self.sk.wake_async(WakeHow::Io, POLL_OUT);
        }
        if w & cb::wake::FIN != 0 {
            let band = if self.sk.shutdown() == SHUTDOWN_MASK {
                POLL_HUP
            } else {
                POLL_IN
            };
            self.sk.wake_async(WakeHow::WaitData, band);
        }
    }

    /// The address part of the socket as a tuple (after the connection
    /// left ehash, e.g. for a final RST)
    fn cur_tuple(&self) -> Option<Tuple> {
        let a = self.inet.get();
        (a.dport != 0).then_some(Tuple {
            laddr: a.saddr,
            lport: a.sport,
            raddr: a.daddr,
            rport: a.dport,
        })
    }

    // --- segment input --------------------------------------------------------

    /// Run attached cBPF/eBPF filter on a TCP segment with `dev` visible to
    /// `SKF_AD_IFINDEX` / `__sk_buff.ifindex` (Linux `tcp_v4_rcv` -> `tcp_filter()`).
    fn tcp_filter(
        &self,
        skb: &mut SkBuff,
        dev: Option<&Arc<crate::net::device::NetDevice>>,
    ) -> bool {
        if self.sk.filter.read().is_none() || skb.len() < 20 {
            return true;
        }
        let doff = (((skb.head()[12] >> 4) as usize) * 4)
            .max(20)
            .min(skb.len());
        skb.dev = dev.cloned();
        let keep = self.sk.filter_trim_cap(skb, doff, 0x0800);
        skb.dev = None;
        keep
    }

    /// A segment found for this socket under `t` in ehash or lhash
    /// (Linux tcp_v4_rcv's socket part): processed at once unless the
    /// socket is owned, else queued to the backlog for the owner.
    ///
    /// A request whose listener stopped listening is dropped and the
    /// segment handed back to be looked up again (Linux tcp_v4_rcv:
    /// inet_csk_reqsk_queue_drop_and_put, goto lookup).
    fn rcv(
        &self,
        mut skb: Box<SkBuff>,
        t: Tuple,
        dev: Option<&Arc<crate::net::device::NetDevice>>,
    ) -> Option<Box<SkBuff>> {
        if !self.tcp_filter(&mut skb, dev) {
            return None;
        }
        let mut b = self.lock.bh_lock();
        match self.bh_get(&mut b) {
            Some(g) => {
                let mut out = self.out();
                if g.tuple == Some(t) && self.req_dead(g) {
                    // Dropped silently: it leaves the tables, its timer
                    // stops (Linux inet_csk_reqsk_queue_drop_and_put)
                    g.cb.set_closed(&mut out);
                    self.finish(g, &mut out);
                    return Some(skb);
                }
                self.do_rcv(g, skb, t, now_ms(), &mut out);
                self.finish(g, &mut out);
            }
            None => self.add_backlog(b, skb),
        }
        None
    }

    /// A listener's child still in SYN_RECEIVED (Linux's request sock)
    /// whose listener is no longer listening (closed, or gone). A live
    /// one takes the listener's TCP_DEFER_ACCEPT as it is now (Linux
    /// tcp_check_req and reqsk_timer_handler read the listener's
    /// rskq_defer_accept)
    fn req_dead(&self, g: &mut Inner) -> bool {
        if !(g.cb.passive && g.cb.state == TcpState::SynReceived) || g.cb.tfo {
            return false;
        }
        match g.parent.as_ref().and_then(Weak::upgrade) {
            None => true,
            Some(p) => {
                let dead = !p.listening();
                g.cb.opts.defer_accept = p.listen_opts.lock().defer_accept;
                put_listener(p);
                dead
            }
        }
    }

    /// Linux tcp_add_backlog: over rcvbuf + sndbuf / 2 + 64 KiB of
    /// backlog and receive memory the segment is dropped (after `slock`;
    /// sk_rcvqueues_full)
    fn add_backlog(&self, mut b: BhGuard<'_, Inner>, skb: Box<SkBuff>) {
        let limit = (self.sk.rcvbuf() as usize)
            .saturating_add(self.sk.sndbuf() as usize / 2)
            .saturating_add(64 * 1024);
        let rmem = self.snap.rmem.load(Ordering::Relaxed);
        let r = b.add_backlog(skb, rmem, limit);
        // Linux sk_backlog.len, which tcp_space reads
        self.live
            .backlog_len
            .store(b.backlog_len(), Ordering::Relaxed);
        drop(b);
        if r.is_err() {
            self.sk.net.mib.net.inc(LINUX_MIB_TCPBACKLOGDROP);
        }
        drop(r);
    }

    /// A segment for this socket, `slock` held unowned or as the owner
    /// (Linux tcp_v4_do_rcv): a listener's goes to `listen_rcv`; a
    /// connection's is dropped if the socket left the tuple `t` it was
    /// found by between the lookup and taking its lock
    fn do_rcv(&self, g: &mut Inner, mut skb: Box<SkBuff>, t: Tuple, now: u64, out: &mut Out) {
        // The header, then the payload alone (Linux __skb_pull)
        let Some((s, doff)) = output::parse_skb(&skb) else {
            return;
        };
        let _ = skb.pull(doff);
        let s = &s;
        if g.cb.state == TcpState::Listen {
            let isn = skb.tcp().tw_isn;
            return self.conn_request(s, skb, t, now, isn);
        }
        if g.tuple != Some(t) {
            return;
        }
        g.cb.input(s, skb, now, out);
        if let Some(skb) = out.req_ack.take() {
            self.syn_recv_sock(g, s, skb, t, now, out);
        }
    }

    /// A request's completing ACK passed tcp_check_req (Linux
    /// tcp_v4_syn_recv_sock, inet_csk_complete_hashdance, then
    /// tcp_child_process): a full accept queue drops it (the request
    /// stays, its SYN-ACK is resent); it takes the listener's port
    /// (without a bind bucket it is dropped); it is queued as a full
    /// socket, or forgotten with a reset if the listener stopped
    /// listening (Linux inet_child_forget: tcp_disconnect from
    /// SYN_RECV), before it processes the segment
    fn syn_recv_sock(
        &self,
        g: &mut Inner,
        s: &SegIn,
        skb: Box<SkBuff>,
        t: Tuple,
        now: u64,
        out: &mut Out,
    ) {
        let Some(p) = g.parent.as_ref().and_then(Weak::upgrade) else {
            return;
        };
        let full = p.acceptq_full();
        if full {
            // Linux tcp_check_req listen_overflow: the request is acked
            g.cb.req_acked = true;
            self.listen_overflow();
        } else if !self.sk.net.tcp.inherit(&self.arc(), t.lport) {
            self.listen_drop();
        } else {
            g.bound = true;
            if p.child_ready(&self.arc()) {
                g.cb.req_full = true;
                g.cb.input(s, skb, now, out);
            } else {
                g.parent = None;
                orphan(g);
                g.cb.disconnect(out);
            }
        }
        put_listener(p);
    }

    // --- listener ---------------------------------------------------------------

    fn acceptq_full(&self) -> bool {
        self.queue.lock().as_ref().is_some_and(|q| q.full())
    }

    /// Listening: an accept queue exists (taken under the owner by
    /// close and disconnect before their children are stopped, Linux
    /// TCP_CLOSE set before inet_csk_listen_stop)
    fn listening(&self) -> bool {
        self.queue.lock().is_some()
    }

    /// Linux tcp_listendrop: a connection request was dropped
    fn listen_drop(&self) {
        self.sk.net.mib.net.inc(LINUX_MIB_LISTENDROPS);
    }

    /// The accept queue was full (Linux LISTENOVERFLOWS, then
    /// tcp_listendrop)
    fn listen_overflow(&self) {
        self.sk.net.mib.net.inc(LINUX_MIB_LISTENOVERFLOWS);
        self.listen_drop();
    }

    /// A segment for this listener (Linux tcp_v4_rcv's TCP_LISTEN
    /// case): handled with no socket lock, as Linux; a socket that left
    /// LISTEN meanwhile takes the locked path
    fn listen_rcv(
        &self,
        mut skb: Box<SkBuff>,
        t: Tuple,
        dev: Option<&Arc<crate::net::device::NetDevice>>,
    ) {
        if self.state() != TcpState::Listen {
            // Not a request: nothing comes back
            drop(self.rcv(skb, t, dev));
            return;
        }
        // Linux tcp_v4_rcv runs tcp_filter() before its TCP_LISTEN case too.
        if !self.tcp_filter(&mut skb, dev) {
            return;
        }
        // The header, then the payload alone (Linux __skb_pull)
        let Some((s, doff)) = output::parse_skb(&skb) else {
            return;
        };
        let _ = skb.pull(doff);
        let isn = skb.tcp().tw_isn;
        self.conn_request(&s, skb, t, now_ms(), isn);
    }

    /// A segment in LISTEN (Linux tcp_v4_do_rcv's TCP_LISTEN case,
    /// tcp_rcv_state_process, tcp_conn_request): an ACK may complete a
    /// SYN cookie (`cookie_check`), else is answered with RST; a SYN
    /// makes a child in SYN_RECEIVED that answers with SYN-ACK, or a
    /// cookie SYN-ACK when the SYN queue is full (`syn_flood_action`).
    /// Takes no lock of the listener but its queue's (the options and
    /// buffer sizes are read as published). `skb` holds the payload.
    /// `isn`: a TIME_WAIT takeover's ISN (Linux tcp_tw_isn), else 0; such
    /// a request is not limited by the SYN queue (Linux: "TW buckets are
    /// converted to open requests without limitations")
    fn conn_request(&self, s: &SegIn, skb: Box<SkBuff>, t: Tuple, now: u64, isn: u32) {
        let skb = if s.has(flags::SYN) {
            skb
        } else {
            match self.cookie_check(s, skb, t, now) {
                Some(skb) => skb,
                None => return,
            }
        };
        if s.has(flags::RST) {
            return;
        }
        if s.has(flags::ACK) {
            // A stray ACK (no request): RST (Linux tcp_rcv_state_process)
            if let Some(r) = output::reset_for(s) {
                send_reset(&self.sk.net, &t, &r, &skb);
            }
            return;
        }
        // Only a plain SYN opens (Linux drops SYN+FIN in LISTEN)
        if !s.has(flags::SYN) || s.has(flags::FIN) {
            return;
        }
        let syncookies = self.sk.net.sysctl.tcp_syncookies.load(Ordering::Relaxed);
        let (qlen, reqq_full, acceptq_full) = {
            let q = self.queue.lock();
            let Some(q) = q.as_ref() else {
                return;
            };
            (q.syn.len() as i32, q.reqsk_full(), q.full())
        };
        let mut want_cookie = false;
        if (syncookies == 2 || reqq_full) && isn == 0 {
            want_cookie = self.syn_flood_action(syncookies);
            if !want_cookie {
                self.listen_drop();
                return;
            }
        }
        if acceptq_full {
            self.listen_overflow();
            return;
        }
        // Linux: "Without syncookies last quarter of backlog is filled
        // with destinations, proven to be alive" (tcp_peer_is_proven:
        // hk keeps no tcp_metrics, so no peer is proven)
        let max = self
            .sk
            .net
            .sysctl
            .tcp_max_syn_backlog
            .load(Ordering::Relaxed);
        if !want_cookie && isn == 0 && syncookies == 0 && max.wrapping_sub(qlen) < (max >> 2) {
            self.listen_drop();
            return;
        }
        let opts = *self.listen_opts.lock();
        let caps = self.child_caps();
        let syn_opt = save_ip_opts(&self.sk.net, &skb);
        if want_cookie {
            return self.cookie_synack(s, t, &opts, caps, syn_opt, now);
        }
        let (tfo, alt, foc) = self.try_fastopen(s, &t, &opts);
        // The child's SYN-ACK carries the primary key's cookie only
        // when a backup key matched; without a child the plain
        // request's carries it whatever key matched
        let child_foc = foc.filter(|_| alt);
        if tfo && self.fastopen_child(s, skb, t, opts, caps, child_foc, syn_opt, now) {
            return;
        }
        self.child(s, t, opts, caps, now, isn, foc, syn_opt);
    }

    /// Linux tcp_try_fastopen: with TFO_SERVER_ENABLE, a SYN with data
    /// or a Fast Open option, and room in the listener's Fast Open
    /// queue: a cookie request gets a cookie for the SYN-ACK
    /// (TCPFastOpenCookieReqd); a valid cookie (or none needed,
    /// TFO_SERVER_COOKIE_NOT_REQD) makes a Fast Open child (true); an
    /// invalid one TCPFastOpenPassiveFail and the valid cookie. Returns
    /// that, whether a backup key matched (TCPFastOpenPassiveAltKey),
    /// and the primary key's cookie (Linux valid_foc), which the
    /// SYN-ACK carries unless a child made with the primary key answers
    fn try_fastopen(&self, s: &SegIn, t: &Tuple, opts: &cb::Opts) -> (bool, bool, Option<cb::Foc>) {
        let net = &self.sk.net;
        if s.foc.is_some_and(|f| f.len == 0) {
            net.mib.net.inc(LINUX_MIB_TCPFASTOPENCOOKIEREQD);
        }
        let tfo = net.sysctl.tcp_fastopen.load(Ordering::Relaxed);
        let syn_data = s.data_len() != 0;
        if tfo & TFO_SERVER_ENABLE == 0 || !(syn_data || s.foc.is_some()) || !self.fastopen_room() {
            return (false, false, None);
        }
        // tcp_fastopen_no_cookie (hk has no RTAX_FASTOPEN_NO_COOKIE
        // route metric)
        if tfo & TFO_SERVER_COOKIE_NOT_REQD != 0 || opts.tfo_no_cookie {
            return (true, false, None);
        }
        let Some(f) = s.foc else {
            return (false, false, None);
        };
        // The listener's keys, else its namespace's (tcp_fastopen_get_ctx)
        let ctx = (*self.fastopen_ctx.lock()).or_else(|| net.tcp.fastopen_ctx());
        let valid = ctx.map(|c| cb::Foc {
            exp: f.exp,
            ..fastopen::cookie(&c.key[0], t)
        });
        if f.len == 0 {
            return (false, false, valid);
        }
        match ctx.map_or(0, |c| c.check(t, &f)) {
            1 => (true, false, valid),
            2 => {
                net.mib.net.inc(LINUX_MIB_TCPFASTOPENPASSIVEALTKEY);
                (true, true, valid)
            }
            _ => {
                net.mib.net.inc(LINUX_MIB_TCPFASTOPENPASSIVEFAIL);
                (false, false, valid)
            }
        }
    }

    /// Linux tcp_fastopen_queue_check: TCP_FASTOPEN set and fewer Fast
    /// Open children than it allows (else TCPFastOpenListenOverflow)
    fn fastopen_room(&self) -> bool {
        let max = self.live.fastopen.get();
        if max == 0 {
            return false;
        }
        let now = now_ms();
        let full = self.queue.lock().as_mut().is_none_or(|q| {
            if q.tfo_qlen < max {
                return false;
            }
            // The oldest reset child's 60 s are over: its slot goes
            if q.tfo_rst.front().is_some_and(|&at| at <= now) {
                q.tfo_rst.pop_front();
                q.tfo_qlen -= 1;
                return false;
            }
            true
        });
        if full {
            self.sk.net.mib.net.inc(LINUX_MIB_TCPFASTOPENLISTENOVERFLOW);
        }
        !full
    }

    /// Make the Fast Open child of the SYN `s` (its payload `skb`) and
    /// queue it to be accepted at once (Linux tcp_fastopen_create_child:
    /// tcp_v4_syn_recv_sock hashes it and inherits the port; then
    /// tcp_conn_request sends its SYN-ACK, acknowledging the data,
    /// inet_csk_reqsk_queue_add queues it and the listener is woken).
    /// False if it could not be made (TCPFastOpenPassiveFail: a plain
    /// request follows)
    #[allow(clippy::too_many_arguments)]
    fn fastopen_child(
        &self,
        s: &SegIn,
        skb: Box<SkBuff>,
        t: Tuple,
        opts: cb::Opts,
        caps: (u32, u32, u8),
        foc: Option<cb::Foc>,
        syn_opt: Option<crate::net::inet::options::IpOptions>,
        now: u64,
    ) -> bool {
        let net = &self.sk.net;
        let fail = || {
            net.mib.net.inc(LINUX_MIB_TCPFASTOPENPASSIVEFAIL);
            false
        };
        let Some((c, eh)) = self.new_child(&t) else {
            return fail();
        };
        if let Some(ip_opt) = syn_opt {
            c.inet.set_options(Some(ip_opt));
        }
        let mut b = c.lock.bh_lock();
        // The child's buffers read as its own (sync_caps): what its
        // creation tunes is stored from them (put_caps)
        let Some(g) = c.bh_get(&mut b) else {
            return fail();
        };
        let mut out = Out::default();
        let o = open(net, &t, self.oif());
        self.init_child_cb(&mut g.cb, opts, caps);
        g.cb.ext_hdr_len = syn_opt.map_or(0, |ip_opt| u32::from(ip_opt.m.optlen));
        // A backup key's cookie: the SYN-ACK carries the primary's
        g.cb.synack_foc = foc;
        g.cb.fastopen_open(s, skb, o, now, &mut out);
        if !net.tcp.hash(t, &eh) {
            return fail();
        }
        g.tuple = Some(t);
        g.eh = Some(eh);
        if !net.tcp.inherit(&c, t.lport) {
            c.forget(g);
            return fail();
        }
        g.bound = true;
        let queued = match self.queue.lock().as_mut() {
            Some(q) => {
                q.tfo_qlen += 1;
                q.ready.push_back(c.clone());
                // Under `queue` (Linux sk_acceptq_added)
                self.ack_backlog
                    .store(q.ready.len() as u32, Ordering::Relaxed);
                true
            }
            None => false,
        };
        if !queued {
            c.forget(g);
            return fail();
        }
        g.tfo_parent = Some(self.me.clone());
        net.mib.net.inc(LINUX_MIB_TCPFASTOPENPASSIVE);
        // A full socket now (Linux sk_clone_lock): counted in use
        c.sk.inuse_start();
        table::tcp_inuse(&c, true);
        let _ = c.apply(g, &mut out);
        // Linux tcp_conn_request: sk->sk_data_ready(listener)
        self.sk.data_ready();
        true
    }

    /// The buffer limits a child inherits: receive, send, SO_RCVBUF set
    fn child_caps(&self) -> (u32, u32, u8) {
        (self.sk.rcvbuf(), self.sk.sndbuf(), self.userlocks())
    }

    /// Linux tcp_syn_flood_action: the SYN queue is full (or
    /// tcp_syncookies is 2); true if a cookie answers. The first time,
    /// a warning (not with tcp_syncookies 2; net_info_ratelimited)
    fn syn_flood_action(&self, syncookies: u8) -> bool {
        let want = syncookies != 0;
        let (mib, msg) = if want {
            (LINUX_MIB_TCPREQQFULLDOCOOKIES, "Sending cookies")
        } else {
            (LINUX_MIB_TCPREQQFULLDROP, "Dropping request")
        };
        self.sk.net.mib.net.inc(mib);
        if syncookies != 2
            && !self.synflood_warned.swap(true, Ordering::Relaxed)
            && crate::net::net_ratelimit()
        {
            let a = self.inet.get();
            crate::printkln!(
                "TCP: Possible SYN flooding on port {}:{}. {}.",
                a.rcv_saddr,
                a.sport,
                msg
            );
        }
        want
    }

    /// Answer the SYN `s` with a cookie SYN-ACK, keeping nothing (Linux
    /// tcp_conn_request with want_cookie: cookie_init_sequence, counting
    /// SyncookiesSent and noting the overflow, then tcp_v4_send_synack
    /// with TCP_SYNACK_COOKIE; `opts` and `caps` the listener's)
    fn cookie_synack(
        &self,
        s: &SegIn,
        t: Tuple,
        opts: &cb::Opts,
        caps: (u32, u32, u8),
        syn_opt: Option<crate::net::inet::options::IpOptions>,
        now: u64,
    ) {
        let net = &self.sk.net;
        let c = cfg(net);
        let (r, mss) = syncookies::request(s, &c, opts.user_mss);
        syncookies::synq_overflow(&self.synq_overflow_ts, now);
        net.mib.net.inc(LINUX_MIB_SYNCOOKIESSENT);
        let (isn, _) = syncookies::init_sequence(&t, s.seq, mss, now);
        let oif = self.oif();
        let o = Open {
            iss: isn,
            ts_off: ts_off(&t),
            ..route_open(net, t.raddr, t.laddr, oif)
        };
        let req = Request::with(s, r, mss, &o, &c, &limits(opts, caps), None);
        let ts = syncookies::init_timestamp(&r, now).wrapping_add(req.ts_off);
        let h = req.synack(ts, None);
        let mut p = self.inet.params();
        p.opt = ipv4::TxOpt::of(syn_opt, t.raddr);
        xmit(net, &t, &h, p, oif);
        net.mib.tcp.inc(TCP_MIB_OUTSEGS);
    }

    /// An ACK to the listener may complete a SYN cookie (Linux
    /// tcp_v4_cookie_check -> cookie_v4_check, cookie_tcp_check): with
    /// tcp_syncookies, after a recent SYN queue overflow, a valid cookie
    /// whose timestamp names only enabled options makes the child
    /// (`cookie_child`). Handed back when the listener answers the
    /// segment itself (no cookie, or one naming options turned off:
    /// RST); consumed when a child was made
    /// or the accept queue is full (dropped)
    fn cookie_check(&self, s: &SegIn, skb: Box<SkBuff>, t: Tuple, now: u64) -> Option<Box<SkBuff>> {
        let net = &self.sk.net;
        let on = net.sysctl.tcp_syncookies.load(Ordering::Relaxed) != 0;
        if !on || !s.has(flags::ACK) || s.has(flags::RST) {
            return Some(skb);
        }
        if syncookies::synq_no_recent_overflow(&self.synq_overflow_ts, now) {
            return Some(skb);
        }
        let mss = syncookies::check(&t, s.seq, s.ack, now);
        if mss == 0 {
            net.mib.net.inc(LINUX_MIB_SYNCOOKIESFAILED);
            return Some(skb);
        }
        net.mib.net.inc(LINUX_MIB_SYNCOOKIESRECV);
        let c = cfg(net);
        // tcp_parse_options: a timestamp only with tcp_timestamps; its
        // echo less our offset (secure_tcp_ts_off: 0 unless the sysctl
        // is 1)
        let mut ts = s.ts.filter(|_| c.ts != 0);
        let mut tsoff = 0;
        if let Some((v, e)) = ts
            && e != 0
        {
            tsoff = if c.ts == 1 { ts_off(&t) } else { 0 };
            ts = Some((v, e.wrapping_sub(tsoff)));
        }
        // Options turned off since: the listener answers (Linux
        // cookie_tcp_check fails, cookie_v4_check returns the listener,
        // whose tcp_rcv_state_process resets the ACK)
        let Some(r) = syncookies::timestamp_decode(ts, &c) else {
            return Some(skb);
        };
        // tcp_v4_syn_recv_sock: a full accept queue drops it
        if self.acceptq_full() {
            self.listen_overflow();
            return None;
        }
        // cookie_tcp_reqsk_alloc, cookie_v4_check: the SYN came a
        // sequence number before the ACK, whose TSval becomes ts_recent
        let o = Open {
            iss: s.ack.wrapping_sub(1),
            ts_off: tsoff,
            ..route_open(net, t.raddr, t.laddr, self.oif())
        };
        let syn = SegIn {
            seq: s.seq.wrapping_sub(1),
            ..*s
        };
        let opts = *self.listen_opts.lock();
        let lim = limits(&opts, self.child_caps());
        let req = Request::with(&syn, r, mss, &o, &c, &lim, Some(u32::from(mss)));
        self.cookie_child(s, skb, t, &req, o, now);
        None
    }

    /// Make the child of a valid cookie ACK `s` (Linux
    /// cookie_tcp_reqsk_alloc, tcp_get_cookie_sock: tcp_v4_syn_recv_sock
    /// hashes it and inherits the port, inet_csk_reqsk_queue_add queues
    /// it, then tcp_child_process feeds it the ACK, which completes the
    /// handshake and wakes the listener). A tuple already in ehash drops
    /// it silently (inet_ehash_nolisten's found_dup_sk)
    fn cookie_child(
        &self,
        s: &SegIn,
        skb: Box<SkBuff>,
        t: Tuple,
        req: &Request,
        o: Open,
        now: u64,
    ) {
        let opts = *self.listen_opts.lock();
        let caps = self.child_caps();
        let ack_opt = save_ip_opts(&self.sk.net, &skb);
        let Some((c, eh)) = self.new_child(&t) else {
            return;
        };
        if let Some(ip_opt) = ack_opt {
            c.inet.set_options(Some(ip_opt));
        }
        let mut b = c.lock.bh_lock();
        // The child's buffers read as its own (sync_caps): what its
        // creation tunes is stored from them (put_caps)
        let Some(g) = c.bh_get(&mut b) else {
            return;
        };
        self.init_child_cb(&mut g.cb, opts, caps);
        g.cb.ext_hdr_len = ack_opt.map_or(0, |ip_opt| u32::from(ip_opt.m.optlen));
        g.cb.cookie_open(req, o, s.wnd, now);
        if !self.sk.net.tcp.hash(t, &eh) {
            return;
        }
        g.tuple = Some(t);
        g.eh = Some(eh);
        if !self.sk.net.tcp.inherit(&c, t.lport) {
            self.listen_drop();
            c.forget(g);
            return;
        }
        g.bound = true;
        g.parent = Some(self.me.clone());
        if !self.child_ready(&c) {
            // Not listening any more (inet_csk_reqsk_queue_add fails)
            c.forget(g);
            return;
        }
        let mut out = c.out();
        g.cb.input(s, skb, now, &mut out);
        c.finish(g, &mut out);
    }

    /// Create, hash and queue a SYN_RECEIVED child and send its SYN-ACK
    /// (under the new child's `slock`: nobody owns it yet; `opts` and
    /// the buffer `caps` are the listener's; `isn` a TIME_WAIT
    /// takeover's, else 0 for a fresh one). The child is allocated
    /// GFP_ATOMIC before any lock is taken (Linux inet_reqsk_alloc,
    /// sk_clone_lock)
    #[allow(clippy::too_many_arguments)]
    fn child(
        &self,
        s: &SegIn,
        t: Tuple,
        opts: cb::Opts,
        caps: (u32, u32, u8),
        now: u64,
        isn: u32,
        foc: Option<cb::Foc>,
        syn_opt: Option<crate::net::inet::options::IpOptions>,
    ) {
        let Some((c, eh)) = self.new_child(&t) else {
            return;
        };
        if let Some(ip_opt) = syn_opt {
            c.inet.set_options(Some(ip_opt));
        }
        let mut out = Out::default();
        let mut o = open(&self.sk.net, &t, self.oif());
        // Linux tcp_conn_request: af_ops->init_seq only without tcp_tw_isn
        if isn != 0 {
            o.iss = isn;
        }
        let mut b = c.lock.bh_lock();
        // The child's buffers read as its own (sync_caps): what its
        // creation tunes is stored from them (put_caps)
        let Some(g) = c.bh_get(&mut b) else {
            return;
        };
        self.init_child_cb(&mut g.cb, opts, caps);
        g.cb.ext_hdr_len = syn_opt.map_or(0, |ip_opt| u32::from(ip_opt.m.optlen));
        g.cb.synack_foc = foc;
        g.cb.passive(s, o, now, &mut out);
        if !self.sk.net.tcp.hash(t, &eh) {
            self.listen_drop();
            return;
        }
        g.tuple = Some(t);
        g.eh = Some(eh);
        g.parent = Some(self.me.clone());
        let queued = match self.queue.lock().as_mut() {
            Some(q) => {
                q.syn.push_back(c.clone());
                true
            }
            None => false,
        };
        if !queued {
            // The listener closed meanwhile (Linux: the request finds
            // no listener)
            c.forget(g);
            return;
        }
        // SYN-ACK: nobody waits on a new child, no wakeup
        let _ = c.apply(g, &mut out);
    }

    /// A child for `t` and its ehash entry, allocated GFP_ATOMIC before
    /// any lock is taken (Linux inet_reqsk_alloc, sk_clone_lock), the
    /// listener's IP options and the tuple's addresses set; out of
    /// memory the segment is dropped (tcp_listendrop)
    fn new_child(&self, t: &Tuple) -> Option<(Arc<TcpSock>, Arc<table::Eh>)> {
        let Ok(c) = with_gfp(Gfp::ATOMIC, || TcpSock::new(Sock::clone_from(&self.sk))) else {
            self.listen_drop();
            return None;
        };
        c.inet.clone_opts(&self.inet);
        {
            let mut a = c.inet.addr.lock();
            a.rcv_saddr = t.laddr;
            a.saddr = t.laddr;
            a.sport = t.lport;
            a.daddr = t.raddr;
            a.dport = t.rport;
        }
        let Ok(eh) = table::Eh::new(&self.sk.net, Ent::Sk(c.clone()), Gfp::ATOMIC) else {
            self.listen_drop();
            return None;
        };
        Some((c, eh))
    }

    /// Configure a freshly created child's closed control block in place with
    /// the listener's options `opts` and buffer limits `caps`, avoiding a
    /// stack-allocated `TcpCb` on the NAPI RX path.
    fn init_child_cb(&self, cb: &mut TcpCb, opts: cb::Opts, caps: (u32, u32, u8)) {
        // TCP_SYNCNT of a listener bounds its SYN-ACK retries (Linux
        // reqsk_timer_handler)
        if opts.syncnt != 0 {
            cb.cfg.synack_retries = opts.syncnt;
        }
        cb.net = None;
        cb.opts = opts;
        cb.unaccepted = true;
        // Linux tcp_ca_openreq_child: the namespace's default unless the
        // listener chose one (icsk_ca_setsockopt)
        if !cb.opts.ca_set {
            cb.opts.ca = self.sk.net.sysctl.tcp_ca.load(Ordering::Relaxed) as usize;
        }
        cb.assign_cc(cb.opts.ca);
        (cb.rcvbuf, cb.sndbuf, cb.userlocks) = caps;
    }

    /// A new child its listener did not take leaves the tables
    /// unanswered (nobody waits on it: no wakeup)
    fn forget(&self, g: &mut Inner) {
        g.parent = None;
        g.cb.set_closed(&mut Out::default());
        let mut gone = Out {
            done: true,
            ..Out::default()
        };
        let _ = self.post(g, &mut gone);
    }

    /// A child completed its handshake (Linux inet_csk_complete_hashdance;
    /// under the child's lock). True: it was queued, the step wakes the
    /// listener under the child's lock (Linux tcp_child_process). False:
    /// not listening (Linux inet_csk_reqsk_queue_add); a request made
    /// before the listener closed and listened again is queued too, as
    /// in Linux (the request still names its listener).
    fn child_ready(&self, c: &Arc<TcpSock>) -> bool {
        let mut q = self.queue.lock();
        let Some(q) = q.as_mut() else {
            return false;
        };
        let r = q.syn.remove(c).unwrap_or_else(|| c.clone());
        q.ready.push_back(r);
        // Under `queue` (Linux sk_acceptq_added)
        self.ack_backlog
            .store(q.ready.len() as u32, Ordering::Relaxed);
        true
    }

    /// A child died before being accepted
    fn child_gone(&self, c: &TcpSock) {
        let gone = self.queue.lock().as_mut().and_then(|q| q.syn.remove(c));
        // The queue's reference goes after its lock (the caller holds
        // another)
        drop(gone);
    }

    /// TCP_SYNCNT or the sysctl
    fn syncnt(&self, o: &cb::Opts) -> u32 {
        match o.syncnt {
            0 => u32::from(self.sk.net.sysctl.tcp_syn_retries.load(Ordering::Relaxed)),
            v => v,
        }
    }

    /// The route of the connection's segments from `saddr`:`sport` to
    /// `daddr`:`dport` (Linux inet_sk_init_flowi4's flow: through its
    /// source route, with its mark, owner, TOS and device)
    fn route(
        &self,
        (saddr, sport): (Ipv4Addr, u16),
        (daddr, dport): (Ipv4Addr, u16),
    ) -> Result<route::Rtable, KernelError> {
        let opt = ipv4::TxOpt::of(self.inet.options(), daddr);
        let hop = ipv4::TxOpt::first_hop(&opt, daddr);
        let mut k = self.sk.out_key(IPPROTO_TCP, sport, dport);
        k.tos = self.inet.tos() & 0xfc;
        k.anysrc = self.inet.anysrc();
        route::output_key(&self.sk.net, hop, saddr, self.oif(), &k)
    }

    /// The path takes only `mtu` bytes: teach the route, and if the
    /// route's path MTU is now less than the segments were sized for,
    /// resend them smaller (Linux tcp_v4_mtu_reduced,
    /// inet_csk_update_pmtu)
    fn mtu_reduced(&self, g: &mut Inner, mtu: u32, now: u64, out: &mut Out) {
        if matches!(g.cb.state, TcpState::Listen | TcpState::Closed) {
            return;
        }
        let a = self.inet.get();
        let rt = || self.route((a.saddr, a.sport), (a.daddr, a.dport));
        let Ok(old) = rt() else {
            return;
        };
        route::update_pmtu(&self.sk.net, &old, mtu);
        let Ok(new) = rt() else {
            return;
        };
        let disc = self.inet.pmtudisc();
        // "Something is about to be wrong": a smaller path than the
        // route believes, and no fragments (Linux ip_dont_fragment)
        let df = disc == pmtu::DO || (disc == pmtu::WANT && !new.mtu_locked);
        if mtu < new.mtu && df {
            g.cb.soft_err = Some(KernelError::MessageTooLong);
        }
        if disc != pmtu::DONT {
            g.cb.pmtu(new.mtu, now, out);
        }
    }

    // --- user calls -----------------------------------------------------------

    /// Begin a connection to `daddr:dport`, the socket locked (Linux
    /// tcp_v4_connect: route, local address and port, ISN, SYN_SENT;
    /// the SYN follows from `connect_syn` or a Fast Open sendmsg)
    fn start_connect(&self, g: &mut Inner, daddr: Ipv4Addr, dport: u16) -> Result<(), KernelError> {
        let me = self.arc();
        {
            if g.cb.state != TcpState::Closed {
                return Err(KernelError::AlreadyConnected);
            }
            let a = self.inet.get();
            let ip_opt = self.inet.options();
            let rt = self
                .route((a.saddr, a.sport), (daddr, dport))
                .inspect_err(|e| self.sk.net.mib.route_err(e))?;
            if matches!(rt.rtype, RouteType::Broadcast | RouteType::Multicast) {
                return Err(KernelError::NetworkUnreachable);
            }
            let saddr = if a.saddr.is_unspecified() {
                rt.saddr
            } else {
                a.saddr
            };
            let want = Tuple {
                laddr: saddr,
                lport: a.sport,
                raddr: daddr,
                rport: dport,
            };
            let range = self.sk.net.port_range.get();
            // Pre-allocate both `Eh` and `Box<TcpCb>` before touching the hash/bind
            // tables or mutating `self.inet.addr` so OOM leaves socket state untouched.
            let eh = table::Eh::new(&self.sk.net, Ent::Sk(me.clone()), Gfp::KERNEL)?;
            let cb_slot = crate::util::kalloc::try_box_uninit::<TcpCb>()?;
            let (t, reuse) = self.sk.net.tcp.connect(&me, &eh, want, range)?;
            g.tuple = Some(t);
            g.eh = Some(eh);
            if a.sport == 0 {
                g.bound = true;
            }
            {
                let mut ad = self.inet.addr.lock();
                ad.saddr = saddr;
                if ad.rcv_saddr.is_unspecified() {
                    ad.rcv_saddr = saddr;
                }
                ad.sport = t.lport;
                ad.daddr = daddr;
                ad.dport = dport;
            }
            g.ss = Ss::Connecting;
            self.sk.clear_shutdown();
            // A new connection starts with no pending error (Linux
            // tcp_connect_init)
            self.sk.store_err(0);
            let mut c = cfg(&self.sk.net);
            c.syn_retries = self.syncnt(&g.cb.opts);
            let mut cb = TcpCb::write_box(cb_slot, c, Arc::clone(&self.live));
            cb.mib = Some(Arc::clone(&self.sk.net.mib));
            cb.net = Some(Arc::clone(&self.sk.net.tcp_net));
            cb.opts = g.cb.opts;
            cb.ext_hdr_len = ip_opt.map_or(0, |o| u32::from(o.m.optlen));
            (cb.rcvbuf, cb.sndbuf, cb.userlocks) = (g.cb.rcvbuf, g.cb.sndbuf, g.cb.userlocks);
            // Writers may wait across a disconnect by another thread
            cb.write_pending = g.cb.write_pending;
            g.cb = cb;
            let o = Open {
                iss: isn(&t),
                ts_off: ts_off(&t),
                mss: rt.mtu.saturating_sub(cb::HDRS),
                gso: gso_max(&rt.dev),
            };
            g.cb.connect_init(o, now_ms());
            if let Some(r) = reuse {
                g.cb.tw_reuse(&r);
            }
            Ok(())
        }
    }

    /// The rest of Linux tcp_v4_connect once SYN_SENT: TCP_FASTOPEN_CONNECT
    /// with a usable cookie defers the SYN to the first write
    /// (tcp_fastopen_defer_connect: true), without one the SYN asks for a
    /// cookie; else the plain SYN (tcp_connect)
    fn connect_syn(&self, g: &mut Inner, out: &mut Out) -> bool {
        let mut fo = None;
        if g.cb.opts.tfo_connect && !g.fastopen_req {
            let f = self.fastopen_cookie_check(g);
            if f.ok {
                g.cb.defer_connect = true;
                return true;
            }
            fo = Some(f);
        }
        // The SYN is allocated with sk_allocation (Linux tcp_connect)
        out.gfp = Gfp::KERNEL;
        g.cb.connect_send(fo, now_ms(), out);
        out.gfp = Gfp::ATOMIC;
        false
    }

    /// Linux tcp_fastopen_cookie_check: the destination's cached cookie
    /// and MSS (tcp_fastopen_cache_get); none while active Fast Open is
    /// paused; usable without one in no-cookie mode (TFO_CLIENT_NO_COOKIE,
    /// TCP_FASTOPEN_NO_COOKIE), else only with one
    fn fastopen_cookie_check(&self, g: &mut Inner) -> cb::FoReq {
        let net = &self.sk.net;
        let now = now_ms();
        let a = self.inet.get();
        let (mss, cookie) = metrics::cache_get(metrics::Key::of(net), a.saddr, a.daddr, now);
        let (pause, check) = fastopen::active_should_disable(net, now);
        g.cb.syn_fastopen_ch |= check;
        if pause {
            return cb::FoReq {
                ok: false,
                cookie: None,
                mss,
            };
        }
        let tfo = net.sysctl.tcp_fastopen.load(Ordering::Relaxed);
        if tfo & TFO_CLIENT_NO_COOKIE != 0 || g.cb.opts.tfo_no_cookie {
            return cb::FoReq {
                ok: true,
                cookie: None,
                mss,
            };
        }
        cb::FoReq {
            ok: cookie.len > 0,
            cookie: Some(cookie),
            mss,
        }
    }

    /// Linux tcp_fastopen_cache_set for this connection's addresses
    fn fastopen_cache_set(&self, f: &cb::FoCache) {
        let a = self.inet.get();
        let net = &self.sk.net;
        let k = metrics::Key::of(net);
        metrics::cache_set(
            k,
            a.saddr,
            a.daddr,
            f.mss,
            f.cookie,
            f.syn_lost,
            f.try_exp,
            now_ms(),
        );
    }

    /// Linux tcp_fastopen_active_disable_ofo_check, as the connection
    /// ends: no data received and only a FIN out of order pauses active
    /// Fast Open; data received on a checked connection not over
    /// loopback ends the pauses
    fn fastopen_ofo_check(&self, g: &Inner) {
        let c = &g.cb;
        if !c.syn_fastopen {
            return;
        }
        let net = &self.sk.net;
        if c.stats.data_segs_in == 0 {
            if c.ooo_fin_only() {
                fastopen::active_disable(net, now_ms());
            }
        } else if c.syn_fastopen_ch && net.tcp.tfo_disable_times.load(Ordering::Relaxed) != 0 {
            let a = self.inet.get();
            let lo = route::output(net, a.daddr, a.saddr, self.oif())
                .is_ok_and(|rt| rt.dev.is_loopback());
            if !lo {
                net.tcp.tfo_disable_times.store(0, Ordering::Relaxed);
            }
        }
    }

    /// Linux tcp_sendmsg_fastopen: with TFO_CLIENT_ENABLE, connect
    /// carrying the first bytes of `m` in the SYN (or send the SYN a
    /// TCP_FASTOPEN_CONNECT connect deferred), then wait for the
    /// connection unless non-blocking (__inet_stream_connect, whose
    /// SS_CONNECTING is EINPROGRESS here). Returns the bytes the SYN took
    /// and the connect's result
    fn sendmsg_fastopen(
        &self,
        g: &mut Guard<'_>,
        m: &mut SendMsg<'_>,
        flags: i32,
    ) -> (usize, Result<(), KernelError>) {
        let tfo = self.sk.net.sysctl.tcp_fastopen.load(Ordering::Relaxed);
        let unspec = m
            .addr
            .as_deref()
            .is_some_and(|a| af_inet::sa_family(a).is_ok_and(|f| f == AF_UNSPEC));
        if tfo & TFO_CLIENT_ENABLE == 0 || unspec {
            return (0, Err(KernelError::OperationNotSupported));
        }
        if g.fastopen_req {
            return (0, Err(KernelError::AlreadyInProgress));
        }
        g.fastopen_req = true;
        let mut out = self.out();
        let mut copied = 0;
        let r = if g.cb.defer_connect {
            copied = self.syn_data(g, &mut out, m);
            Err(KernelError::InProgress)
        } else {
            match g.ss {
                Ss::Unconnected if g.cb.state == TcpState::Closed => {
                    let r = m
                        .addr
                        .as_deref()
                        .map_or(Err(KernelError::InvalidArgument), |a| {
                            af_inet::sin_parse(a, false)
                        });
                    match r.and_then(|(d, p)| self.start_connect(g, d, p)) {
                        Ok(()) => {
                            copied = self.syn_data(g, &mut out, m);
                            Err(KernelError::InProgress)
                        }
                        Err(e) => Err(e),
                    }
                }
                Ss::Connecting => Err(KernelError::InProgress),
                Ss::Disconnecting => Err(KernelError::InvalidArgument),
                _ => Err(KernelError::AlreadyConnected),
            }
        };
        self.finish(g, &mut out);
        let r = match r {
            Err(KernelError::InProgress) => {
                self.connect_end(g, KernelError::InProgress, flags & MSG_DONTWAIT != 0)
            }
            r => r,
        };
        g.fastopen_req = false;
        g.cb.defer_connect = false;
        (copied, r)
    }

    /// Linux tcp_connect with a Fast Open request: the data the SYN can
    /// carry copied from `m` (only with a usable cookie,
    /// tcp_send_syn_data), then the SYN
    fn syn_data(&self, g: &mut Inner, out: &mut Out, m: &mut SendMsg<'_>) -> usize {
        let f = self.fastopen_cookie_check(g);
        let mut copied = 0;
        if f.ok {
            let space = g.cb.fastopen_prep(f.mss, m.data.len());
            let mut at = 0;
            let fill = |b: &mut [u8]| {
                let k = m.data.copy_at(at, b)?;
                at += k;
                Ok(k)
            };
            copied = current()
                .task_frag
                .with(|pf| g.cb.send_with(pf, space, fill))
                .unwrap_or(0);
        }
        out.gfp = Gfp::KERNEL;
        g.cb.connect_send(Some(f), now_ms(), out);
        out.gfp = Gfp::ATOMIC;
        copied
    }

    /// Linux __inet_stream_connect's switch on sock->state: the result,
    /// or with a handshake under way the errno for a caller that does
    /// not wait for its end
    fn connect_start(
        &self,
        g: &mut Inner,
        out: &mut Out,
        a: &[u8],
    ) -> Result<KernelError, Result<(), KernelError>> {
        match g.ss {
            Ss::Disconnecting => Err(Err(KernelError::InvalidArgument)),
            Ss::Connected => Err(Err(KernelError::AlreadyConnected)),
            Ss::Connecting if g.cb.defer_connect => Err(Err(KernelError::AlreadyConnected)),
            Ss::Connecting => Ok(KernelError::AlreadyInProgress),
            Ss::Unconnected if g.cb.state != TcpState::Closed => {
                Err(Err(KernelError::AlreadyConnected))
            }
            Ss::Unconnected => {
                af_inet::sin_parse(a, false)
                    .and_then(|(daddr, dport)| self.start_connect(g, daddr, dport))
                    .map_err(Err)?;
                // Deferred: connected as far as the caller sees (Linux:
                // DEFER_CONNECT returns 0)
                if self.connect_syn(g, out) {
                    return Err(Ok(()));
                }
                Ok(KernelError::InProgress)
            }
        }
    }

    /// The rest of Linux __inet_stream_connect: wait for the handshake
    /// (inet_wait_for_connect), the socket released while asleep.
    /// `pending` if it is still under way without time left, and so is
    /// the connect after a signal: a later call takes it up again. A
    /// connection that failed leaves the socket disconnected, its error
    /// (or ECONNABORTED) returned.
    fn connect_end(
        &self,
        g: &mut Guard<'_>,
        pending: KernelError,
        nonblock: bool,
    ) -> Result<(), KernelError> {
        let busy = |s: TcpState| matches!(s, TcpState::SynSent | TcpState::SynReceived);
        if busy(g.cb.state) {
            let timeo = self.sk.snd_timeo(nonblock);
            if timeo == 0 {
                // The socket is not released in between
                return Err(pending);
            }
            let dis = g.disconnects;
            // Linux's writebias: the rest of a Fast Open sendmsg's data
            // follows
            let bias = u32::from(g.fastopen_req);
            g.cb.write_pending += bias;
            let r = g.unlocked(|| {
                dev::netif_rx_flush_local();
                self.sk.wait(timeo, || !busy(self.state()))
            });
            g.cb.write_pending -= bias;
            match r {
                Err(KernelError::WouldBlock) => return Err(pending),
                Err(e) => return Err(e),
                Ok(_) => {}
            }
            if dis != g.disconnects {
                return Err(KernelError::BrokenPipe);
            }
        }
        if g.cb.state != TcpState::Closed {
            g.ss = Ss::Connected;
            return Ok(());
        }
        let e = self.sk.take_err().unwrap_or(KernelError::ConnectionAborted);
        let mut out = self.out();
        self.disconnect_locked(g, &mut out);
        self.finish(g, &mut out);
        self.reset_addrs();
        Err(e)
    }

    /// Readers can stop waiting: more than `more_than` bytes queued, or
    /// an end (read with no lock, Linux sk_wait_data)
    fn rx_ready(&self, more_than: usize) -> bool {
        self.snap.rcvq.load(Ordering::Acquire) > more_than
            || self.sk.has_err()
            || self.sk.shutdown() & RCV_SHUTDOWN != 0
            || self.state() == TcpState::Closed
    }

    /// Writers can stop waiting (read with no lock, Linux
    /// sk_stream_wait_memory)
    fn tx_ready(&self) -> bool {
        self.snap.writable.load(Ordering::Acquire)
            || self.sk.has_err()
            || !matches!(self.state(), TcpState::Established | TcpState::CloseWait)
            || self.sk.shutdown() & SEND_SHUTDOWN != 0
    }

    /// The queues of a listener that stopped listening (Linux
    /// inet_csk_listen_stop): children not yet accepted are aborted, a
    /// RST to each peer (inet_child_forget -> tcp_disconnect); requests
    /// (children in SYN_RECEIVED) are left alone: each is dropped
    /// silently when its timer fires, or when a segment comes, which is
    /// then looked up again (`req_dead`; Linux reqsk_timer_handler,
    /// tcp_v4_rcv)
    /// Take the listener's queues away (it stops listening): its ready
    /// count goes to 0 with them, under `queue`
    fn take_queue(&self) -> Option<Accept> {
        let mut g = self.queue.lock();
        self.ack_backlog.store(0, Ordering::Relaxed);
        g.take()
    }

    fn listen_stop(&self, mut q: Accept) {
        while q.syn.pop_front().is_some() {}
        while let Some(c) = q.ready.pop_front() {
            // Unaccepted, so never owned (Linux WARN_ON
            // sock_owned_by_user): its slock (bh_lock_sock(child))
            let mut b = c.lock.bh_lock();
            if let Some(g) = c.bh_get(&mut b) {
                let mut out = c.out();
                g.parent = None;
                orphan(g);
                g.cb.disconnect(&mut out);
                c.finish(g, &mut out);
            }
        }
    }

    /// Linux tcp_disconnect (connect(AF_UNSPEC)): abort, stop listening,
    /// back to an unconnected socket keeping a bind()-fixed address/port
    fn disconnect(&self) {
        self.step(|g, out| self.disconnect_locked(g, out));
        self.disconnect_done();
    }

    /// tcp_disconnect's part under the socket lock: stop listening (its
    /// unaccepted children aborted as the owner, Linux
    /// inet_csk_listen_stop under lock_sock), abort, clear the shutdown
    /// bits and the connect state, report the error (ECONNRESET for a
    /// connection; the report comes anyway)
    fn disconnect_locked(&self, g: &mut Inner, out: &mut Out) {
        if g.cb.state == TcpState::Listen {
            self.sk.set_flag(sf::ACCEPTCONN, false);
            self.sk
                .net
                .tcp
                .listen_del(self.inet.get().sport, &self.arc());
            let q = self.take_queue();
            if let Some(q) = q {
                self.listen_stop(q);
            }
        }
        self.fastopen_ofo_check(g);
        g.cb.disconnect(out);
        out.shut = 0;
        self.sk.clear_shutdown();
        g.ss = Ss::Unconnected;
        g.disconnects = g.disconnects.wrapping_add(1);
        // Linux tcp_disconnect
        self.sk.set_peek_off(-1);
    }

    /// tcp_disconnect's rest, after the unlock: the listener's queue
    /// and the connection's addresses
    fn disconnect_done(&self) {
        dev::netif_rx_flush_local();
        self.reset_addrs();
    }

    /// The peer gone, and the local address if bind() did not fix it
    /// (Linux tcp_disconnect: inet_dport, inet_bhash2_reset_saddr)
    fn reset_addrs(&self) {
        let mut ad = self.inet.addr.lock();
        ad.daddr = Ipv4Addr::default();
        ad.dport = 0;
        if !ad.addr_lock {
            ad.saddr = Ipv4Addr::default();
            ad.rcv_saddr = Ipv4Addr::default();
        }
    }

    /// SO_LINGER's time in ns, if close() waits; an exiting task does
    /// not (Linux inet_release: no linger time under PF_EXITING)
    fn linger_time(&self) -> Option<u64> {
        match self.sk.linger() {
            Some(s) if s != 0 && !crate::task::exit::current_exiting() => {
                Some(s.saturating_mul(1_000_000_000))
            }
            _ => None,
        }
    }

    /// Wait for the close handshake up to `ns` (Linux
    /// sk_stream_wait_close), the socket not an orphan yet
    fn linger_wait(&self, ns: u64) {
        let _ = self.sk.wait(ns, || {
            !matches!(
                self.state(),
                TcpState::FinWait1 | TcpState::Closing | TcpState::LastAck
            )
        });
    }
}

impl TcpSock {
    /// Linux tcp_write_timer: the retransmit timer
    fn rtx_timer(s: Arc<TcpSock>) {
        let _ = s.timer_fired();
    }

    /// Linux tcp_delack_timer: one that finds the socket owned is
    /// DelayedACKLocked
    fn delack_timer(s: Arc<TcpSock>) {
        if !s.timer_fired() {
            s.sk.net.mib.net.inc(LINUX_MIB_DELAYEDACKLOCKED);
        }
    }

    /// Linux tcp_keepalive_timer (keepalive, orphan FIN_WAIT_2)
    fn keepalive_timer(s: Arc<TcpSock>) {
        let _ = s.timer_fired();
    }

    /// A timer fired (`ktimers/N`): the control block's due work runs
    /// now unless the socket is owned, else at the owner's release
    /// (Linux TCP_*_TIMER_DEFERRED); the timer's reference to the socket
    /// goes with the caller's `Arc`. False if it was deferred.
    fn timer_fired(&self) -> bool {
        let mut b = self.lock.bh_lock();
        match self.bh_get(&mut b) {
            Some(g) => {
                let mut out = self.out();
                self.on_timer(g, now_ms(), &mut out);
                self.finish(g, &mut out);
                true
            }
            None => {
                b.defer(deferred::TIMER);
                false
            }
        }
    }

    /// The control block's due timer work; a dead request is dropped
    /// instead of resending its SYN-ACK (Linux reqsk_timer_handler)
    fn on_timer(&self, g: &mut Inner, now: u64, out: &mut Out) {
        if self.req_dead(g) {
            g.cb.set_closed(out);
        } else {
            g.cb.on_timer(now, out);
        }
    }
}

/// Put a listener reference taken under one of its children's slocks:
/// a grace period later, so its last drop never runs nested under
/// another socket's lock (a TCP socket's last drop runs in `rcuc/N`,
/// as the tables' references do; Linux sock_put of rsk_listener)
fn put_listener(p: Arc<TcpSock>) {
    crate::sync::rcu::put_rcu(p);
}

impl SockHooks<Inner> for TcpSock {
    /// A segment that waited for the owner (Linux sk_backlog_rcv ->
    /// tcp_v4_do_rcv; its checksum was checked on arrival)
    fn backlog_rcv(&self, g: &mut Inner, skb: Box<SkBuff>) {
        let Some(t) = seg_of(&skb).and_then(|s| tuple_of(&skb, &s)) else {
            return;
        };
        let mut out = self.out();
        // Linux sock_owned_by_user, as tcp_rcv_state_process sees it
        g.cb.owned = true;
        self.do_rcv(g, skb, t, now_ms(), &mut out);
        g.cb.owned = false;
        self.finish(g, &mut out);
    }

    /// Linux tcp_release_cb, under `slock`: the timers that fired, an
    /// MTU reduction (tcp_v4_mtu_reduced) and the soft error left while
    /// owned; then the lockless view of the owner's work is published
    /// and the wakeups made. With no deferred work it still publishes
    /// that view (Linux returns early: it writes sk_state and the other
    /// lockless fields in place, where steps that skip `apply`, such as
    /// listen() and TCP_CONGESTION, rely on this one). Wakeups made
    /// while still owned are Linux's too (release_sock runs the backlog
    /// and release_cb before sock_release_ownership).
    fn release_cb(&self, g: &mut Inner, flags: u32) {
        // The release emptied the backlog and zeroed its length
        self.live.backlog_len.store(0, Ordering::Relaxed);
        let mut out = self.out();
        let now = now_ms();
        if flags & deferred::TIMER != 0 {
            self.on_timer(g, now, &mut out);
        }
        if flags & deferred::MTU != 0 {
            self.mtu_reduced(g, self.mtu_info.load(Ordering::Relaxed), now, &mut out);
        }
        if flags & deferred::ERR != 0 {
            g.cb.soft_err = KernelError::from_errno(self.err_soft.load(Ordering::Relaxed));
        }
        self.finish(g, &mut out);
    }
}

// ============================================================================
// Segment demux (Linux tcp_v4_rcv)
// ============================================================================

/// The tuple (local first) of a received segment with header `s`
fn tuple_of(skb: &SkBuff, s: &Seg) -> Option<Tuple> {
    Some(Tuple {
        laddr: skb.daddr?,
        lport: s.dport,
        raddr: skb.saddr?,
        rport: s.sport,
    })
}

/// The header of a received segment, still at its data (Linux
/// tcp_hdr and tcp_parse_options; it was checked by `tcp_rcv`)
fn seg_of(skb: &SkBuff) -> Option<Seg> {
    output::parse_skb(skb).map(|(s, _)| s)
}

/// Receive a TCP segment (softnet or an inline loopback flush; thread
/// context). Lookups use the receiving device's namespace.
pub fn tcp_rcv(mut skb: Box<SkBuff>) {
    let (Some(net), Some(saddr), Some(daddr)) = (skb.net(), skb.saddr, skb.daddr) else {
        return;
    };
    // Unicast to us only (Linux: pkt_type != PACKET_HOST is dropped)
    if skb.ip_bcast {
        return;
    }
    let tcp = &net.mib.tcp;
    tcp.inc(TCP_MIB_INSEGS);
    if !skb.may_pull(output::HLEN) {
        return;
    }
    let doff = skb.head()[12] >> 4;
    if doff < 5 {
        // Linux bad_packet: doff below the header
        tcp.inc(TCP_MIB_INERRS);
        return;
    }
    if !skb.may_pull(usize::from(doff) * 4) {
        return;
    }
    if !skb.csum_unnecessary() && output::checksum(saddr, daddr, skb.view()) != 0 {
        tcp.inc(TCP_MIB_CSUMERRORS);
        tcp.inc(TCP_MIB_INERRS);
        return;
    }
    // The control block from the header, which stays until TCP
    // processes the segment (Linux tcp_v4_fill_cb)
    let Some((s, doff)) = output::parse_skb(&skb) else {
        return;
    };
    let cb = skb.tcp_mut();
    cb.doff = (doff / 4) as u8;
    cb.seq = s.seq;
    cb.end_seq = s.end_seq;
    cb.ack_seq = s.ack;
    cb.flags = s.flags;
    cb.tw_isn = 0;
    let Some(t) = tuple_of(&skb, &s) else {
        return;
    };
    // The device reference is not needed past here: it goes after the
    // socket locks (an skb may be queued or dropped under them)
    let dev = skb.dev.take();
    let dif = dev.as_ref().map_or(0, |d| d.ifindex());
    let now = now_ms();
    let skb = loop {
        match net.tcp.lookup(&t) {
            // A dead request hands the segment back, dropped from ehash
            Some(Ent::Sk(sk)) => {
                sk.sk.incoming_cpu_update();
                match sk.rcv(skb, t, dev.as_ref()) {
                    Some(again) => skb = again,
                    None => return,
                }
            }
            // A TIME_WAIT entry consumes it unless it is a new SYN: a
            // listener takes the tuple over, else the entry ACKs it
            // (Linux do_time_wait TCP_TW_SYN)
            Some(Ent::Tw(tw)) => match tw.rcv(skb, now) {
                Some(skb) => match net.tcp.listener(daddr, t.lport, dif) {
                    Some(l) => {
                        tw.kill();
                        return l.listen_rcv(skb, t, dev.as_ref());
                    }
                    None => {
                        tw.syn_ack(now);
                        return;
                    }
                },
                None => return,
            },
            None => break skb,
        }
    };
    if let Some(l) = net.tcp.listener(daddr, t.lport, dif) {
        return l.listen_rcv(skb, t, dev.as_ref());
    }
    // No socket: reset (never answer a RST)
    if let Some(r) = output::reset_for(&s) {
        send_reset(&net, &t, &r, &skb);
    }
}

/// RST `r` answering a segment on `t` with no socket to send it
/// (Linux tcp_v4_send_reset), echoing incoming IP options when present
fn send_reset(net: &NetNamespace, t: &Tuple, r: &Seg, skb: &SkBuff) {
    let p = IpParams {
        opt: ipv4::TxOpt::of(save_ip_opts(net, skb), t.raddr),
        ..Default::default()
    };
    xmit(net, t, r, p, 0);
    net.mib.tcp.inc(TCP_MIB_OUTSEGS);
    net.mib.tcp.inc(TCP_MIB_OUTRSTS);
}

/// A listener's child in its handshake (Linux: a request sock)
fn is_req(g: &Inner) -> bool {
    g.parent.is_some() && g.cb.state == TcpState::SynReceived && !g.cb.tfo
}

/// An ICMP error quoting one of our segments (Linux tcp_v4_err)
pub fn tcp_err(net: &NetNamespace, e: &IcmpErr<'_>) {
    let l4 = e.l4();
    if l4.len() < 8 {
        return;
    }
    let t = Tuple {
        laddr: e.inner_saddr(),
        lport: u16::from_be_bytes([l4[0], l4[1]]),
        raddr: e.inner_daddr(),
        rport: u16::from_be_bytes([l4[2], l4[3]]),
    };
    let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
    let s = match net.tcp.lookup(&t) {
        Some(Ent::Sk(s)) => s,
        Some(Ent::Tw(_)) => return,
        None => {
            // Linux tcp_v4_err: no socket for it
            net.mib.icmp.inc(ICMP_MIB_INERRORS);
            return;
        }
    };
    if e.redirect() {
        return s.redirected(seq, e);
    }
    // Frag needed teaches the route even for a socket that does no path
    // MTU discovery (IP_PMTUDISC_DONT)
    let Some((err, _)) = e.errno(pmtu::WANT) else {
        return;
    };
    let recverr = s.inet.flag(ipf::RECVERR);
    // A handshake's error goes to the IP_RECVERR queue before the
    // socket fails with it (Linux tcp_v4_err: ip_icmp_error, then
    // tcp_done_with_error, under bh_lock_sock)
    let queue = |syn_err: bool| {
        if syn_err && recverr {
            af_inet::ip_icmp_error(&s.sk, e, err, t.rport, &l4[..8]);
        }
    };
    let mut b = s.lock.bh_lock();
    match s.bh_get(&mut b) {
        Some(g) => {
            let mut out = s.out();
            queue(s.err_rcv(g, seq, e, err, recverr, &mut out));
            s.finish(g, &mut out);
        }
        None => queue(s.err_owned(&mut b, seq, e.info, err)),
    }
}

impl TcpSock {
    /// A redirect about segment `seq`, no error (Linux tcp_v4_err's
    /// do_redirect): the route learns it once `slock` is dropped, as the
    /// socket caches none. Nothing while a task owns the socket, nor
    /// for a request (tcp_req_err).
    fn redirected(&self, seq: u32, e: &IcmpErr<'_>) {
        let mut b = self.lock.bh_lock();
        let ours = match self.bh_get(&mut b) {
            Some(g) => self.err_fits(g, seq) && !is_req(g),
            None => {
                self.sk.net.mib.net.inc(LINUX_MIB_LOCKDROPPEDICMPS);
                false
            }
        };
        drop(b);
        if ours {
            self.inet.update_route(&self.sk, e);
        }
    }

    /// An error quoting `seq` is about a segment in flight; one outside
    /// the window is counted
    fn err_fits(&self, g: &Inner, seq: u32) -> bool {
        // Nothing sent yet: no error is about it
        if g.cb.state == TcpState::Closed || g.cb.defer_connect {
            return false;
        }
        let ok = g.cb.state == TcpState::Listen || cb::between(seq, g.cb.snd_una, g.cb.snd_max);
        if !ok {
            self.sk.net.mib.net.inc(LINUX_MIB_OUTOFWINDOWICMPS);
        }
        ok
    }

    /// tcp_v4_err on an unowned socket (`slock` held): true if the
    /// handshake failed with `err`, what `e` means here
    fn err_rcv(
        &self,
        g: &mut Inner,
        seq: u32,
        e: &IcmpErr<'_>,
        err: KernelError,
        recverr: bool,
        out: &mut Out,
    ) -> bool {
        if !self.err_fits(g, seq) {
            return false;
        }
        if e.frag_needed() {
            // Nothing for a request (Linux tcp_req_err)
            if !is_req(g) && self.inet.accept_pmtu() {
                self.mtu_reduced(g, e.info, now_ms(), out);
            }
            return false;
        }
        // RFC 6069 (Linux tcp_ld_RTO_revert)
        let unreach = e.ty == icmp_type::DEST_UNREACH && e.code <= code::HOST_UNREACH;
        if unreach && g.cb.state.synced() {
            // In the handshake the error ends the connection just below
            g.cb.rto_revert(seq, now_ms(), out);
            if g.cb.state == TcpState::Closed {
                return false;
            }
        }
        match g.cb.state {
            TcpState::SynSent | TcpState::SynReceived => {
                if g.parent.is_some() {
                    // A listener's child: drop it quietly (Linux tcp_req_err)
                    g.cb.set_closed(out);
                    return false;
                }
                g.cb.fail(err, out);
                return true;
            }
            _ if recverr => out.err = Some(err),
            _ => g.cb.soft_err = Some(err),
        }
        false
    }

    /// tcp_v4_err on an owned socket: the sequence check on the
    /// published window edges, then frag needed reduces the MTU and
    /// other errors become the soft error at the owner's release
    /// (Linux TCP_MTU_REDUCED_DEFERRED, sk_err_soft); true in the
    /// handshake (the IP_RECVERR queue still gets it)
    fn err_owned(&self, b: &mut BhGuard<'_, Inner>, seq: u32, info: u32, err: KernelError) -> bool {
        let mib = &self.sk.net.mib.net;
        if err != KernelError::MessageTooLong {
            mib.inc(LINUX_MIB_LOCKDROPPEDICMPS);
        }
        let state = self.state();
        if state == TcpState::Closed || self.snap.defer.load(Ordering::Acquire) {
            return false;
        }
        let una = self.snap.snd_una.load(Ordering::Acquire);
        let nxt = self.snap.snd_max.load(Ordering::Acquire);
        if state != TcpState::Listen && !cb::between(seq, una, nxt) {
            mib.inc(LINUX_MIB_OUTOFWINDOWICMPS);
            return false;
        }
        if err == KernelError::MessageTooLong {
            if state != TcpState::Listen && self.inet.accept_pmtu() {
                self.mtu_info.store(info, Ordering::Relaxed);
                b.defer(deferred::MTU);
            }
            return false;
        }
        self.err_soft.store(err as i32, Ordering::Relaxed);
        b.defer(deferred::ERR);
        matches!(state, TcpState::SynSent | TcpState::SynReceived)
    }
}

// ============================================================================
// recvmsg / sendmsg
// ============================================================================

/// Linux tcp_recvmsg
fn tcp_recvmsg(s: &TcpSock, m: &mut RecvMsg<'_>, flags: i32) -> Result<usize, KernelError> {
    if flags & MSG_ERRQUEUE != 0 {
        return af_inet::ip_recv_error(&s.sk, &s.inet, m);
    }
    let mut g = s.lock_sock();
    let r = recvmsg_locked(s, &mut g, m, flags);
    drop(g);
    dev::netif_rx_flush_local();
    r
}

/// Hand up to `want` readable bytes past `skip` (MSG_PEEK: the peek
/// offset and what was peeked already) to user memory at `copied`
/// (MSG_TRUNC: count or drop them), applying what consuming them sends
/// (window updates); SO_PEEK_OFF moves past what was peeked, back over
/// what was taken (Linux tcp_recvmsg_locked: sk_peek_offset_fwd/bwd)
fn recv_some(
    s: &TcpSock,
    g: &mut Guard<'_>,
    m: &mut RecvMsg<'_>,
    copied: usize,
    skip: usize,
    flags: i32,
) -> Result<usize, KernelError> {
    let peek = flags & MSG_PEEK != 0;
    let want = m.data.len() - copied;
    let mut out = s.out();
    let r = if flags & MSG_TRUNC != 0 {
        g.cb.recv_with(skip, want, !peek, |d| Ok(d.len()), &mut out)
    } else {
        let mut at = copied;
        g.cb.recv_with(
            skip,
            want,
            !peek,
            |d| {
                let n = m.data.put(at, d)?;
                at += n;
                Ok(n)
            },
            &mut out,
        )
    };
    s.finish(g, &mut out);
    if let Ok(n) = r {
        let n = n.min(i32::MAX as usize) as i32;
        if peek {
            s.sk.peek_offset_fwd(n);
        } else {
            s.sk.peek_offset_bwd(n);
        }
    }
    r
}

/// Linux tcp_recvmsg_locked (no urgent data): copy straight from the
/// receive queue to user memory as the owner; wait for data with the
/// socket released (sk_wait_data); the end conditions are tested owned,
/// with everything that arrived before them processed
fn recvmsg_locked(
    s: &TcpSock,
    g: &mut Guard<'_>,
    m: &mut RecvMsg<'_>,
    flags: i32,
) -> Result<usize, KernelError> {
    if g.cb.state == TcpState::Listen {
        return Err(KernelError::NotConnected);
    }
    if flags & MSG_OOB != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let len = m.data.len();
    let peek = flags & MSG_PEEK != 0;
    let mut timeo = s.sk.rcv_timeo(flags & MSG_DONTWAIT != 0);
    // Linux sock_rcvlowat
    let target = if flags & MSG_WAITALL != 0 {
        len
    } else {
        (s.sk.rcvlowat().max(0) as usize).min(len)
    }
    .max(1);
    // MSG_PEEK reads from SO_PEEK_OFF on (Linux sk_peek_offset)
    let base = s.sk.peek_offset(flags).max(0) as usize;
    let mut copied = 0;
    loop {
        let skip = if peek { base + copied } else { 0 };
        match recv_some(s, g, m, copied, skip, flags) {
            Ok(n) if n > 0 => copied += n,
            // Data, but no room for it (a zero-length read)
            Ok(_) if g.cb.rcvq_len() > skip => break,
            Ok(_) => {
                if !recv_wait(s, g, &mut timeo, copied, target, skip)? {
                    break;
                }
            }
            Err(_) if copied > 0 => break,
            Err(e) => return Err(e),
        }
        if copied >= len {
            break;
        }
    }
    Ok(copied)
}

/// The receive queue has nothing more for a reader with `copied`
/// bytes (Linux tcp_recvmsg_locked's tail): false to return them, an
/// error to return instead, true to look again after processing the
/// backlog or after waiting for data with the socket released
fn recv_wait(
    s: &TcpSock,
    g: &mut Guard<'_>,
    timeo: &mut u64,
    copied: usize,
    target: usize,
    skip: usize,
) -> Result<bool, KernelError> {
    if copied >= target && !g.backlog_pending() {
        return Ok(false);
    }
    let err = s.sk.has_err();
    let shut = s.sk.shutdown() & RCV_SHUTDOWN != 0;
    let closed = g.cb.state == TcpState::Closed;
    if copied > 0 {
        if *timeo == 0 || err || shut || closed {
            return Ok(false);
        }
    } else {
        // Linux SOCK_DONE: after the peer's FIN the end of the data comes
        // before an error
        if g.cb.fin_rcvd {
            return Ok(false);
        }
        if err && let Some(e) = s.sk.take_err() {
            return Err(e);
        }
        if shut {
            return Ok(false);
        }
        if closed {
            // Never connected, or the step that closed it published its
            // error first
            return Err(KernelError::NotConnected);
        }
        if *timeo == 0 {
            return Err(KernelError::WouldBlock);
        }
    }
    if copied >= target {
        // Do not sleep, just process the backlog
        g.flush_backlog();
        return Ok(true);
    }
    let r = g.unlocked(|| {
        dev::netif_rx_flush_local();
        s.sk.wait_data(*timeo, || s.rx_ready(skip))
    });
    match r {
        Ok(t) => *timeo = t,
        Err(_) if copied > 0 => return Ok(false),
        Err(e) => return Err(e),
    }
    Ok(true)
}

/// sk_stream_wait_connect: wait while the handshake runs, the socket
/// released while asleep
fn wait_connected(s: &TcpSock, g: &mut Guard<'_>, timeo: &mut u64) -> Result<(), KernelError> {
    loop {
        if let Some(e) = s.sk.take_err() {
            return Err(e);
        }
        if s.sk.shutdown() & SEND_SHUTDOWN != 0 {
            return Err(KernelError::BrokenPipe);
        }
        match g.cb.state {
            TcpState::Established | TcpState::CloseWait => return Ok(()),
            // Linux tcp_sendmsg_locked: tcp_passive_fastopen
            TcpState::SynReceived if g.cb.tfo => return Ok(()),
            TcpState::SynSent | TcpState::SynReceived => {
                let t = *timeo;
                g.cb.write_pending += 1;
                let r = g.unlocked(|| {
                    dev::netif_rx_flush_local();
                    s.sk.wait(t, || {
                        !matches!(s.state(), TcpState::SynSent | TcpState::SynReceived)
                    })
                });
                g.cb.write_pending -= 1;
                *timeo = r?;
            }
            _ => return Err(s.sk.take_err().unwrap_or(KernelError::BrokenPipe)),
        }
    }
}

/// One memory wait of a sender (Linux sk_stream_wait_memory with
/// vm_wait set), the socket released while asleep: EAGAIN without time
/// left, the signal errno of the whole send timeout if interrupted
fn wait_memory(s: &TcpSock, g: &mut Guard<'_>, timeo: &mut u64) -> Result<(), KernelError> {
    use crate::net::sock::TIMEO_FOREVER;
    s.sk.send_nospace(*timeo);
    // SOCK_NOSPACE, whether it waits or not
    s.live.nospace.store(true, Ordering::Release);
    if *timeo == 0 {
        return Err(KernelError::WouldBlock);
    }
    let vm_wait = u64::from(2 + crate::random::get_random_u32() % 200) * 1_000_000;
    let step = (*timeo).min(vm_wait);
    let r = g.unlocked(|| {
        dev::netif_rx_flush_local();
        s.sk.wait(step, || {
            s.sk.has_err() || s.sk.shutdown() & SEND_SHUTDOWN != 0
        })
    });
    let left = match r {
        Ok(left) => left,
        Err(KernelError::WouldBlock) => 0,
        Err(KernelError::Interrupted) if *timeo == TIMEO_FOREVER => {
            return Err(KernelError::RestartSys);
        }
        Err(e) => return Err(e),
    };
    if *timeo != TIMEO_FOREVER {
        *timeo -= step - left;
    }
    Ok(())
}

/// Linux sk_stream_wait_memory: wait for room in the send buffer, the
/// socket released while asleep
fn wait_space(s: &TcpSock, g: &mut Guard<'_>, timeo: &mut u64) -> Result<(), KernelError> {
    s.sk.send_nospace(*timeo);
    s.live.nospace.store(true, Ordering::Release);
    let t = *timeo;
    *timeo = g.unlocked(|| {
        dev::netif_rx_flush_local();
        s.sk.wait(t, || s.tx_ready())
    })?;
    Ok(())
}

/// Linux tcp_sendmsg
fn tcp_sendmsg(s: &TcpSock, m: &mut SendMsg<'_>, flags: i32) -> Result<usize, KernelError> {
    if flags & MSG_OOB != 0 {
        return Err(KernelError::OperationNotSupported);
    }
    let mut g = s.lock_sock();
    let r = sendmsg_locked(s, &mut g, m, flags);
    drop(g);
    dev::netif_rx_flush_local();
    r
}

/// Queue up to the rest of `m` from `sent` on, copied straight from
/// user memory into the send queue, and transmit what may go (MSG_MORE
/// holds a partial last segment, Linux tcp_push): the bytes queued and
/// whether none were for want of TCP memory while the send buffer had
/// room (Linux sk_stream_memory_free at the failed charge); Err if the
/// connection cannot send or the copy faulted first
fn send_some(
    s: &TcpSock,
    g: &mut Guard<'_>,
    m: &mut SendMsg<'_>,
    sent: usize,
    flags: i32,
) -> Result<(usize, bool), KernelError> {
    if s.sk.has_err() {
        return Err(s.sk.take_err().unwrap_or(KernelError::BrokenPipe));
    }
    // A passive Fast Open child sends in SYN_RECEIVED too (Linux
    // tcp_passive_fastopen)
    let fastopen = g.cb.state == TcpState::SynReceived && g.cb.tfo;
    if s.sk.shutdown() & SEND_SHUTDOWN != 0
        || !(fastopen || matches!(g.cb.state, TcpState::Established | TcpState::CloseWait))
    {
        return Err(KernelError::BrokenPipe);
    }
    let total = m.data.len();
    let mut at = sent;
    let fill = |b: &mut [u8]| {
        let k = m.data.copy_at(at, b)?;
        at += k;
        Ok(k)
    };
    let n = current()
        .task_frag
        .with(|pf| g.cb.send_with(pf, total - sent, fill))?;
    let mut out = s.out();
    if n > 0 && sent + n == total && flags & MSG_MORE != 0 {
        g.cb.output_more(now_ms(), &mut out);
    } else if n > 0 {
        g.cb.output(now_ms(), &mut out);
    }
    let no_mem = n == 0 && g.cb.memory_free();
    s.finish(g, &mut out);
    Ok((n, no_mem))
}

/// Linux tcp_sendmsg_locked: queue everything (blocking) or what fits
/// (non-blocking) as the owner, waiting for the handshake and for room
/// with the socket released
fn sendmsg_locked(
    s: &TcpSock,
    g: &mut Guard<'_>,
    m: &mut SendMsg<'_>,
    flags: i32,
) -> Result<usize, KernelError> {
    let mut sent = 0;
    if flags & MSG_FASTOPEN != 0 || g.cb.defer_connect {
        // Linux tcp_sendmsg_locked: the SYN's bytes count; still
        // connecting (non-blocking) they are the result
        let (n, r) = s.sendmsg_fastopen(g, m, flags);
        match r {
            Err(KernelError::InProgress) if n > 0 => return Ok(n),
            Err(e) => return Err(e),
            Ok(()) => sent = n,
        }
    }
    let mut timeo = s.sk.snd_timeo(flags & MSG_DONTWAIT != 0);
    if let Err(e) = wait_connected(s, g, &mut timeo) {
        return if sent > 0 { Ok(sent) } else { Err(e) };
    }
    let total = m.data.len();
    let r = loop {
        if sent == total {
            break Ok(());
        }
        let (n, no_mem) = match send_some(s, g, m, sent, flags) {
            Ok(r) => r,
            Err(e) => break Err(e),
        };
        sent += n;
        let w = if no_mem {
            // Room in the buffer but no TCP memory: nobody wakes us when
            // other connections free some, so sleep a random 2..201 ms
            // (Linux sk_stream_wait_memory vm_wait), cut short only by an
            // error or shutdown
            wait_memory(s, g, &mut timeo)
        } else if n == 0 {
            wait_space(s, g, &mut timeo)
        } else {
            Ok(())
        };
        if let Err(e) = w {
            break Err(e);
        }
    };
    match r {
        Err(_) if sent > 0 => Ok(sent),
        Err(e) => Err(e),
        Ok(()) => Ok(sent),
    }
}

// ============================================================================
// ProtoOps
// ============================================================================

impl crate::net::wmem::SkbSock for TcpSock {
    fn sk(&self) -> &Sock {
        &self.sk
    }

    /// Nothing waits for it (Linux tcp_wfree): writers wait for the
    /// send queues, which only ACKs empty (SOCK_USE_WRITE_QUEUE)
    fn wfree(&self) {}
}

impl ProtoOps for TcpSock {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn sk(&self) -> &Sock {
        &self.sk
    }

    /// Last close (Linux tcp_close)
    fn release(&self) {
        let linger0 = self.sk.linger() == Some(0);
        let linger = self.linger_time();
        // The linger time over (Linux adjudge_to_death)
        let adjudge = |g: &mut Inner, out: &mut Out| {
            orphan(g);
            g.cb.adjudge(now_ms(), out);
            if g.cb.state == TcpState::Closed {
                out.done = true;
            }
        };
        self.step(|g, out| {
            // As the owner, as every write of the shutdown bits (Linux
            // __tcp_close under lock_sock)
            self.sk.set_shutdown(SHUTDOWN_MASK);
            if g.cb.state == TcpState::Listen {
                orphan(g);
                self.sk.set_flag(sf::ACCEPTCONN, false);
                self.sk
                    .net
                    .tcp
                    .listen_del(self.inet.get().sport, &self.arc());
                g.cb.set_closed(out);
                // Its children stop as the owner (Linux tcp_close ->
                // inet_csk_listen_stop under lock_sock, after TCP_CLOSE)
                let q = self.take_queue();
                if let Some(q) = q {
                    self.listen_stop(q);
                }
                return;
            }
            g.cb.close_start(linger0, now_ms(), out);
            if linger.is_none() {
                adjudge(g, out);
            }
        });
        dev::netif_rx_flush_local();
        if let Some(ns) = linger {
            self.linger_wait(ns);
            self.step(adjudge);
            dev::netif_rx_flush_local();
        }
    }

    /// Linux inet_bind for TCP
    fn bind(&self, a: &[u8]) -> Result<(), KernelError> {
        let (addr, port, ty) = af_inet::bind_check(&self.sk, &self.inet, a)?;
        if matches!(ty, RouteType::Multicast | RouteType::Broadcast) {
            return Err(KernelError::AddressNotAvailable);
        }
        let me = self.arc();
        let mut g = self.lock_sock();
        if g.cb.state != TcpState::Closed || self.inet.get().sport != 0 {
            return Err(KernelError::InvalidArgument);
        }
        let no_port = port == 0 && self.inet.flag(ipf::BIND_NO_PORT);
        // Like Linux inet_bind: the address is set before the bhash entry
        // is published (conflict checks read it under bhash), reset if
        // that fails
        self.inet.set_saddrs(addr, addr);
        let p = if no_port {
            0
        } else {
            let range = self.sk.net.port_range.get();
            match self
                .sk
                .net
                .tcp
                .bind(&me, &self.bind_info(addr), port, range)
            {
                Ok(p) => p,
                Err(e) => {
                    self.inet
                        .set_saddrs(Ipv4Addr::default(), Ipv4Addr::default());
                    return Err(e);
                }
            }
        };
        g.bound = !no_port;
        let mut s = self.inet.addr.lock();
        s.sport = p;
        s.addr_lock = !addr.is_unspecified();
        s.port_lock = port != 0;
        Ok(())
    }

    /// Linux __inet_stream_connect under lock_sock
    fn connect(&self, a: &[u8], nonblock: bool) -> Result<(), KernelError> {
        if af_inet::sa_family(a)? == AF_UNSPEC {
            self.disconnect();
            return Ok(());
        }
        let mut g = self.lock_sock();
        let mut out = self.out();
        let next = self.connect_start(&mut g, &mut out, a);
        self.finish(&mut g, &mut out);
        let r = match next {
            Ok(pending) => self.connect_end(&mut g, pending, nonblock),
            Err(r) => r,
        };
        drop(g);
        dev::netif_rx_flush_local();
        r
    }

    /// Linux inet_listen (autobinds an unbound socket); a listening
    /// socket only gets its backlog updated
    fn listen(&self, backlog: i32) -> Result<(), KernelError> {
        // Linux __sys_listen: capped at net.core.somaxconn
        let backlog = (backlog as u32).min(self.sk.net.sysctl.somaxconn());
        let me = self.arc();
        let mut g = self.lock_sock();
        match g.cb.state {
            TcpState::Listen => {
                if let Some(q) = self.queue.lock().as_mut() {
                    q.backlog = backlog;
                }
                return Ok(());
            }
            // Linux inet_listen: SS_UNCONNECTED only
            TcpState::Closed if g.ss == Ss::Unconnected && g.tuple.is_none() => {}
            _ => return Err(KernelError::InvalidArgument),
        }
        // Linux inet_csk_listen_start: a listener to other sockets'
        // conflict checks before its own, so of two that share the port
        // at most one listens
        self.sk.set_flag(sf::ACCEPTCONN, true);
        let claimed = self.listen_port(&me, &mut g);
        if claimed.is_err() {
            self.sk.set_flag(sf::ACCEPTCONN, false);
            return claimed;
        }
        *self.queue.lock() = Some(Accept {
            backlog,
            syn: OwnedList::new(),
            ready: OwnedList::new(),
            tfo_qlen: 0,
            tfo_rst: alloc::collections::VecDeque::new(),
        });
        // Linux inet_listen: TFO_SERVER_WO_SOCKOPT1 gives a listener
        // without TCP_FASTOPEN a queue of its backlog
        let tfo = self.sk.net.sysctl.tcp_fastopen.load(Ordering::Relaxed);
        if tfo & TFO_SERVER_WO_SOCKOPT1 != 0
            && tfo & TFO_SERVER_ENABLE != 0
            && g.cb.live.fastopen.get() == 0
        {
            g.cb.live.fastopen.set(backlog);
            self.sk.net.tcp.fastopen_init_key_once();
        }
        g.cb.state = TcpState::Listen;
        // The options children copy, set before the listener can be
        // found: a SYN backlogged while this call owns the socket is
        // answered at its release, before `apply` would copy them
        // (Linux tcp_conn_request reads the listener itself)
        *self.listen_opts.lock() = g.cb.opts;
        let port = self.inet.get().sport;
        self.sk.net.tcp.listen_add(port, me);
        // Debug and LOCKDEP builds: a listener owns its port in bhash.
        // Checked here, as the owner (a close cannot race it), not on
        // the lockless SYN path, where one can
        if cfg!(any(debug_assertions, feature = "lockdep")) {
            assert!(
                self.sk.net.tcp.owns(port, &self.arc()),
                "tcp: listener on port {port} is no bhash owner"
            );
        }
        Ok(())
    }

    /// Linux inet_csk_accept: waits up to SO_RCVTIMEO
    fn accept(&self, nonblock: bool) -> Result<Arc<dyn ProtoOps>, KernelError> {
        if self.state() != TcpState::Listen {
            return Err(KernelError::InvalidArgument);
        }
        let mut timeo = self.sk.rcv_timeo(nonblock);
        loop {
            let c = self.queue.lock().as_mut().and_then(|q| {
                let c = q.ready.pop_front();
                // Under `queue` (Linux sk_acceptq_removed)
                self.ack_backlog
                    .store(q.ready.len() as u32, Ordering::Relaxed);
                c
            });
            if let Some(c) = c {
                // Linux __inet_accept, sock_graft
                let mut g = c.lock_sock();
                g.ss = Ss::Connected;
                g.cb.unaccepted = false;
                drop(g);
                return Ok(c);
            }
            if self.state() != TcpState::Listen {
                return Err(KernelError::InvalidArgument);
            }
            // Linux inet_csk_wait_for_connect: the queue's emptiness
            // read lock-free (reqsk_queue_empty)
            let ready = || {
                self.ack_backlog.load(Ordering::Relaxed) != 0 || self.state() != TcpState::Listen
            };
            timeo = self.sk.wait(timeo, ready)?;
        }
    }

    fn getname(&self, peer: bool) -> Result<Vec<u8>, KernelError> {
        let a = self.inet.get();
        if peer {
            if a.dport == 0 || matches!(self.state(), TcpState::Closed | TcpState::SynSent) {
                return Err(KernelError::NotConnected);
            }
            return Ok(af_inet::sin_bytes(a.daddr, a.dport));
        }
        let addr = if a.rcv_saddr.is_unspecified() {
            a.saddr
        } else {
            a.rcv_saddr
        };
        Ok(af_inet::sin_bytes(addr, a.sport))
    }

    /// Linux tcp_poll: the lockless view (READ_ONCE fields)
    fn poll(&self) -> u16 {
        let state = self.state();
        if state == TcpState::Listen {
            // Linux inet_csk_listen_poll: reqsk_queue_empty, lock-free
            let ready = self.ack_backlog.load(Ordering::Relaxed) != 0;
            return if ready { POLLIN | POLLRDNORM } else { 0 };
        }
        let mut mask = 0;
        let sh = self.sk.shutdown();
        if sh == SHUTDOWN_MASK || state == TcpState::Closed {
            mask |= POLLHUP;
        }
        if sh & RCV_SHUTDOWN != 0 {
            mask |= POLLIN | POLLRDNORM | POLLRDHUP;
        }
        let tfo = self.snap.tfo.load(Ordering::Acquire);
        if state != TcpState::SynSent && (state != TcpState::SynReceived || tfo) {
            let inq = self.snap.rcvq.load(Ordering::Acquire);
            if inq >= self.sk.rcvlowat().max(1) as usize {
                mask |= POLLIN | POLLRDNORM;
            }
            let writable = || self.snap.writable.load(Ordering::Acquire);
            if sh & SEND_SHUTDOWN != 0 || writable() {
                mask |= POLLOUT | POLLWRNORM | POLLWRBAND;
            } else {
                // SIGIO once there is room; room made before the bits
                // were set is seen by the second look (Linux tcp_poll:
                // SOCKWQ_ASYNC_NOSPACE and SOCK_NOSPACE)
                self.sk.set_nospace();
                self.live.nospace.store(true, Ordering::Release);
                if writable() {
                    mask |= POLLOUT | POLLWRNORM | POLLWRBAND;
                }
            }
        }
        if state == TcpState::SynSent && self.snap.defer.load(Ordering::Acquire) {
            // Linux tcp_poll: "Active TCP fastopen socket with
            // defer_connect: Return EPOLLOUT so application can call
            // write() in order for kernel to generate SYN+data"
            mask |= POLLOUT | POLLWRNORM;
        }
        // Read last, after the state and shutdown bits (Linux tcp_poll:
        // "Coupled with smp_wmb() in tcp_done_with_error()")
        if self.sk.err_pending() {
            mask |= POLLERR;
        }
        mask
    }

    /// Linux tcp_ioctl: SIOCINQ as the owner, SIOCOUTQ from the
    /// lockless view
    fn ioctl(&self, cmd: u32, arg: u64) -> Result<i64, KernelError> {
        if matches!(cmd, SIOCINQ | SIOCOUTQ) && self.state() == TcpState::Listen {
            return Err(KernelError::InvalidArgument);
        }
        let v = match cmd {
            SIOCINQ => self.lock_sock().cb.rcvq_len(),
            SIOCOUTQ => self.snap.sndq.load(Ordering::Acquire),
            _ => return Err(KernelError::NotTty),
        };
        crate::uaccess::ioctl_read(arg, || Ok(v as i32))
    }

    fn inq(&self) -> usize {
        self.snap.rcvq.load(Ordering::Acquire)
    }

    /// Linux inet_shutdown + tcp_shutdown: the state test and the
    /// shutdown change as the owner
    fn shutdown(&self, how: i32) -> Result<(), KernelError> {
        let bits = shut_bits(how)?;
        let (r, q) = self.step(|g, out| {
            // Linux inet_shutdown
            if g.ss == Ss::Connecting {
                g.ss = match g.cb.state {
                    TcpState::SynSent | TcpState::SynReceived | TcpState::Closed => {
                        Ss::Disconnecting
                    }
                    _ => Ss::Connected,
                };
            }
            match g.cb.state {
                TcpState::Closed => {
                    self.sk.or_shutdown(bits);
                    (Err(KernelError::NotConnected), false)
                }
                // Linux: a listener stops listening on SHUT_RD, a SYN_SENT
                // socket goes back to unconnected (disconnect)
                TcpState::Listen if bits & RCV_SHUTDOWN == 0 => (Ok(()), false),
                TcpState::Listen | TcpState::SynSent => {
                    self.disconnect_locked(g, out);
                    (Ok(()), true)
                }
                _ => {
                    self.sk.or_shutdown(bits);
                    if bits & RCV_SHUTDOWN != 0 {
                        g.cb.rcv_shut = true;
                    }
                    if bits & SEND_SHUTDOWN != 0 {
                        g.cb.shutdown_wr(now_ms(), out);
                    }
                    (Ok(()), false)
                }
            }
        });
        if q {
            self.disconnect_done();
        } else {
            dev::netif_rx_flush_local();
        }
        self.sk.state_change();
        r
    }

    fn setsockopt(&self, level: i32, opt: i32, v: OptIn) -> Option<Result<(), KernelError>> {
        match level {
            SOL_SOCKET if opt == SO_KEEPALIVE => Some(self.set_keepalive(v)),
            SOL_SOCKET if opt == SO_RCVLOWAT => Some(self.set_rcvlowat(v)),
            SOL_SOCKET => None,
            SOL_IP => Some(self.set_ip_opt(opt, v)),
            PROTO_TCP => Some(self.set_tcp_opt(opt, v)),
            _ => Some(Err(KernelError::NoProtocolOption)),
        }
    }

    fn getsockopt(&self, level: i32, opt: i32) -> Option<Result<OptOut, KernelError>> {
        match level {
            SOL_SOCKET => None,
            SOL_IP => Some(self.inet.getsockopt(opt)),
            PROTO_TCP => Some(self.get_tcp_opt(opt)),
            // Linux do_ip_getsockopt: other levels are EOPNOTSUPP
            _ => Some(Err(KernelError::OperationNotSupported)),
        }
    }

    fn sendmsg(&self, m: &mut SendMsg<'_>, flags: i32) -> Result<usize, KernelError> {
        tcp_sendmsg(self, m, flags)
    }

    fn recvmsg(&self, m: &mut RecvMsg<'_>, flags: i32) -> Result<usize, KernelError> {
        tcp_recvmsg(self, m, flags)
    }

    /// SO_PEEK_OFF (Linux inet_stream_ops: sk_set_peek_off, no lock)
    fn set_peek_off(&self, val: i32) -> Option<Result<(), KernelError>> {
        self.sk.set_peek_off(val);
        Some(Ok(()))
    }

    fn has_set_peek_off(&self) -> bool {
        true
    }
}

impl TcpSock {
    /// SOL_IP setsockopt (Linux `do_ip_setsockopt` + `icsk_sync_mss` on `IP_OPTIONS`)
    fn set_ip_opt(&self, opt: i32, v: OptIn) -> Result<(), KernelError> {
        self.inet.setsockopt(&self.sk, opt, v)?;
        if opt == af_inet::IP_OPTIONS {
            let ext = self.inet.options().map_or(0, |o| u32::from(o.m.optlen));
            self.step(|g, _| {
                g.cb.set_ext_hdr_len(ext);
            });
        }
        Ok(())
    }

    /// IPPROTO_TCP setsockopt (Linux do_tcp_setsockopt)
    fn set_tcp_opt(&self, opt: i32, v: OptIn) -> Result<(), KernelError> {
        if opt == TCP_CONGESTION {
            return self.set_congestion(v);
        }
        if opt == TCP_FASTOPEN_KEY {
            return self.set_fastopen_key(v);
        }
        let val = v.int()?;
        let bad = || Err(KernelError::InvalidArgument);
        let now = now_ms();
        self.step(|g, out| {
            match opt {
                TCP_NODELAY => {
                    g.cb.opts.nodelay = val != 0;
                    if val != 0 {
                        g.cb.output(now, out);
                    }
                }
                TCP_CORK => {
                    g.cb.opts.cork = val != 0;
                    if val == 0 {
                        g.cb.output(now, out);
                    }
                }
                TCP_QUICKACK => g.cb.set_quickack(val, out),
                TCP_MAXSEG if val != 0 && !(88..=65535).contains(&val) => return bad(),
                TCP_MAXSEG => g.cb.opts.user_mss = val as u32,
                TCP_KEEPIDLE if !(1..=MAX_KEEPIDLE).contains(&val) => return bad(),
                TCP_KEEPIDLE => {
                    g.cb.opts.keepidle = val as u32;
                    g.cb.arm_keepalive(now);
                }
                TCP_KEEPINTVL if !(1..=MAX_KEEPIDLE).contains(&val) => return bad(),
                TCP_KEEPINTVL => g.cb.opts.keepintvl = val as u32,
                TCP_KEEPCNT if !(1..=MAX_KEEPCNT).contains(&val) => return bad(),
                TCP_KEEPCNT => g.cb.opts.keepcnt = val as u32,
                TCP_SYNCNT if !(1..=MAX_SYNCNT).contains(&val) => return bad(),
                TCP_SYNCNT => g.cb.opts.syncnt = val as u32,
                TCP_USER_TIMEOUT if val < 0 => return bad(),
                TCP_USER_TIMEOUT => g.cb.opts.user_timeout = val as u32,
                TCP_DEFER_ACCEPT => g.cb.opts.defer_accept = info::secs_to_retrans(val),
                TCP_WINDOW_CLAMP => g.cb.set_window_clamp(val)?,
                TCP_LINGER2 => {
                    g.cb.opts.linger2 = if val < 0 {
                        -1
                    } else {
                        val.min(FIN_TIMEOUT_MAX) * 1000
                    };
                }
                TCP_FASTOPEN => {
                    if val < 0 || !matches!(g.cb.state, TcpState::Closed | TcpState::Listen) {
                        return bad();
                    }
                    self.sk.net.tcp.fastopen_init_key_once();
                    g.cb.live
                        .fastopen
                        .set((val as u32).min(self.sk.net.sysctl.somaxconn()));
                }
                TCP_FASTOPEN_CONNECT => {
                    if !(0..=1).contains(&val) {
                        return bad();
                    }
                    let tfo = self.sk.net.sysctl.tcp_fastopen.load(Ordering::Relaxed);
                    if tfo & TFO_CLIENT_ENABLE == 0 {
                        return Err(KernelError::OperationNotSupported);
                    }
                    if g.cb.state != TcpState::Closed {
                        return bad();
                    }
                    g.cb.opts.tfo_connect = val != 0;
                }
                TCP_FASTOPEN_NO_COOKIE => {
                    if !(0..=1).contains(&val)
                        || !matches!(g.cb.state, TcpState::Closed | TcpState::Listen)
                    {
                        return bad();
                    }
                    g.cb.opts.tfo_no_cookie = val != 0;
                }
                TCP_NOTSENT_LOWAT => {
                    g.cb.opts.notsent_lowat = val as u32;
                    out.wake |= cb::wake::SPACE;
                }
                _ => return Err(KernelError::NoProtocolOption),
            }
            Ok(())
        })
    }

    /// TCP_FASTOPEN_KEY: a primary key, or a primary and a backup
    /// (Linux tcp_fastopen_reset_cipher on the socket)
    fn set_fastopen_key(&self, v: OptIn) -> Result<(), KernelError> {
        if v.len != fastopen::KEY_LEN && v.len != fastopen::KEY_BUF_LEN {
            return Err(KernelError::InvalidArgument);
        }
        let b = v.bytes(fastopen::KEY_BUF_LEN)?;
        let k = |i: usize| -> [u8; fastopen::KEY_LEN] {
            b[i..i + fastopen::KEY_LEN].try_into().unwrap_or_default()
        };
        let backup = (b.len() == fastopen::KEY_BUF_LEN).then(|| k(fastopen::KEY_LEN));
        *self.fastopen_ctx.lock() = Some(fastopen::Ctx::new(&k(0), backup.as_ref()));
        Ok(())
    }

    /// TCP_CONGESTION: a NUL-terminated name of a built-in algorithm
    /// (Linux tcp_set_congestion_control: the current one is no change;
    /// ENOENT when none matches, EPERM for a restricted one without
    /// CAP_NET_ADMIN)
    fn set_congestion(&self, v: OptIn) -> Result<(), KernelError> {
        if v.len < 1 {
            return Err(KernelError::InvalidArgument);
        }
        let b = v.bytes(cong::NAME_MAX - 1)?;
        let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
        let name = core::str::from_utf8(&b[..n]).map_err(|_| KernelError::NotFound)?;
        let i = cong::find(name);
        let mut g = self.lock_sock();
        if i != Some(g.cb.cong.algo()) {
            let i = i.ok_or(KernelError::NotFound)?;
            if !cong::allowed(i) && !crate::task::capable(crate::task::CAP_NET_ADMIN) {
                return Err(KernelError::NotPermitted);
            }
            g.cb.opts.ca = i;
            g.cb.set_cc(i);
        }
        g.cb.opts.ca_set = true;
        Ok(())
    }

    /// IPPROTO_TCP getsockopt (Linux do_tcp_getsockopt)
    fn get_tcp_opt(&self, opt: i32) -> Result<OptOut, KernelError> {
        let g = self.lock_sock();
        let o = &g.cb.opts;
        let v = match opt {
            TCP_INFO => return Ok(OptOut::Bytes(self.info(&g))),
            TCP_CONGESTION => {
                let mut b = alloc::vec![0u8; cong::NAME_MAX];
                let name = g.cb.cong.name().as_bytes();
                b[..name.len()].copy_from_slice(name);
                return Ok(OptOut::Bytes(b));
            }
            TCP_MAXSEG => {
                // Linux: mss_cache, or the user's value when not connected
                let closed = matches!(g.cb.state, TcpState::Closed | TcpState::Listen);
                if closed && o.user_mss != 0 {
                    o.user_mss
                } else if closed {
                    cb::MSS_DEFAULT
                } else {
                    g.cb.live.mss.get()
                }
            }
            TCP_NODELAY => u32::from(o.nodelay),
            TCP_CORK => u32::from(o.cork),
            TCP_QUICKACK => u32::from(g.cb.quickack()),
            TCP_KEEPIDLE => g.cb.keep_idle() as u32 / 1000,
            TCP_KEEPINTVL => g.cb.keep_intvl() as u32 / 1000,
            TCP_KEEPCNT => g.cb.keep_cnt(),
            TCP_SYNCNT => self.syncnt(o),
            TCP_USER_TIMEOUT => o.user_timeout,
            TCP_DEFER_ACCEPT => info::retrans_to_secs(o.defer_accept),
            TCP_FASTOPEN => g.cb.live.fastopen.get(),
            TCP_FASTOPEN_NO_COOKIE => u32::from(o.tfo_no_cookie),
            TCP_FASTOPEN_CONNECT => u32::from(o.tfo_connect),
            TCP_FASTOPEN_KEY => {
                // Linux tcp_fastopen_get_cipher with the socket: its own
                // keys only (the namespace's go to the 0600 sysctl alone)
                let c = *self.fastopen_ctx.lock();
                return Ok(OptOut::Bytes(c.map_or_else(Vec::new, |c| c.bytes())));
            }
            TCP_NOTSENT_LOWAT => o.notsent_lowat,
            TCP_WINDOW_CLAMP => g.cb.window_clamp(),
            // Linux: the sysctl's when unset, -1 when negative
            TCP_LINGER2 => match o.linger2 {
                0 => self.sk.net.sysctl.tcp_fin_timeout.load(Ordering::Relaxed) as u32,
                l if l < 0 => l as u32,
                l => l as u32 / 1000,
            },
            _ => return Err(KernelError::NoProtocolOption),
        };
        Ok(OptOut::Int(v as i32))
    }

    /// SO_KEEPALIVE: the generic flag plus the keepalive timer (Linux
    /// sk_setsockopt -> tcp_set_keepalive)
    fn set_keepalive(&self, v: OptIn) -> Result<(), KernelError> {
        crate::net::socket::sock_setsockopt(self, SO_KEEPALIVE, v)?;
        let on = self.sk.flag(sf::KEEPALIVE);
        self.step(|g, _| g.cb.set_keepalive(on, now_ms()));
        Ok(())
    }

    /// SO_RCVLOWAT (Linux sock_setsockopt: negative is INT_MAX, then
    /// tcp_set_rcvlowat): at most half the buffer it may have, which
    /// grows to hold it; readers may have enough now (tcp_data_ready)
    fn set_rcvlowat(&self, v: OptIn) -> Result<(), KernelError> {
        let val = v.int()?;
        let val = if val < 0 { i32::MAX } else { val };
        self.step(|g, _| {
            let val = g.cb.set_rcvlowat(val);
            self.sk.set_rcvlowat(val);
        });
        self.sk.data_ready();
        Ok(())
    }
}
