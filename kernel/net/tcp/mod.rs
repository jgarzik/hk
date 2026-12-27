//! TCP (RFC 9293; Linux net/ipv4/tcp*.c)
//!
//! - `cb`, `input`, `output`, `ack`, `timer`, `cong`: the control
//!   block (state machine, queues, options, delayed ACK, RTO,
//!   keepalive, congestion) and the wire format.
//! - this file: `TcpSock`, segment demux (`tcp_rcv`), ICMP errors
//!   (`tcp_err`), and timer dispatch; `ops` (ProtoOps, sendmsg/recvmsg,
//!   IPPROTO_TCP options), `connect` (active open, Fast Open client),
//!   and `listen` (passive open, SYN cookies, Fast Open server).
//! - `req`, `reqsk`: a listener's connection requests until their
//!   handshake completes; `syncookies`: those it keeps nothing of.
//! - `info`: TCP_INFO and /proc/net/tcp.
//! - `table`: ehash / lhash / bhash; `timewait`: TIME_WAIT entries.
//!
//! ## Locking (thread context only; see doc/LOCKING.md, Network)
//!
//! `TcpSock.lock` (`net::core::sock_lock::SockLock<Inner>`, Linux
//! socket_lock_t) guards the tcp_sock state (`Inner`: the `TcpCb`,
//! tuple, port ownership, listener link, timer slot). Socket
//! calls own it (Linux lock_sock) across user copies and sleeps:
//! recvmsg copies straight from the receive queue to user memory and
//! sendmsg straight into the send queue, releasing it only while
//! asleep (Linux sk_wait_event). Segment input (softnet), timers
//! (`ktimers/N`, embedded: `timer.rs`) and ICMP errors take its `slock`
//! (Linux bh_lock_sock): if nobody owns the socket they run at once
//! under it (Linux tcp_v4_do_rcv), else input waits in the backlog
//! (Linux tcp_add_backlog) and timers and errors leave deferred flags;
//! the owner's release runs both (`SockHooks`: `backlog_rcv`,
//! `release_cb`, Linux tcp_release_cb) before it lets go.
//!
//! A locked step's `Out` is applied before the step ends, like Linux
//! transmitting under the socket lock: segments are transmitted (so
//! two CPUs never reorder one connection's segments), the error and
//! shutdown bits and the lockless view (`Snap`: state, queue sizes,
//! writability, Linux's READ_ONCE fields that tcp_poll and the waits
//! read) are published. What tcp_v4_err reads of an owned socket
//! (`ErrView`: state and send window edges) is published there too,
//! and by the owner before each segment it sends: the error for a
//! segment sent to this host comes back within the step. The fields
//! /proc/net/tcp reads beyond `Snap` (timers, RTO, cwnd, ...) are the
//! block's own `cb::Live` cells, stored where they change and read with
//! no lock (`TcpSock.live`; Linux get_tcp4_sock's racy reads). Wakeups,
//! SIGIO included, run in the step: from the owner, or under `slock`
//! (unowned input, timers and errors; `release_cb`), as Linux.
//! Transmitting never re-enters a socket lock: `lo` queues to the
//! receive backlog, which `netif_rx_flush_local` delivers with no spin
//! lock held. The owner runs it after each segment it sends
//! (`Out.owner`; Linux local_bh_enable in __dev_queue_xmit), so what
//! it sent to this host is received before it lets go, and input for
//! the owned socket waits in the socket's backlog.
//!
//! Order: `TcpSock.lock` owner (sleeping) -> its `slock` (one socket's
//! at a time: a listener's SYN path takes none, its new child is set up
//! under the child's own) -> `ReqSock.st` -> tables (`bhash` -> `ehash`,
//! `lhash`) -> `Inet.addr` -> `TcpSock.queue` (listener accept queue,
//! leaf) -> the timer bases (the socket's timers); and either -> FIB /
//! neighbour / device TX (transmit).

pub mod ack;
pub mod af_ops;
pub mod buf;
pub mod cb;
pub mod collapse;
pub mod cong;
mod connect;
pub mod cubic;
pub(crate) mod diag;
pub mod fastopen;
pub mod handshake;
pub mod info;
pub mod input;
mod listen;
pub mod mem;
pub mod metrics;
mod mtup;
pub mod netns;
pub mod ofo;
mod ops;
pub mod output;
pub mod recovery;
pub mod req;
pub mod reqsk;
pub mod sack;
pub mod seq;
pub mod syncookies;
pub mod table;
#[cfg(test)]
mod tests;
pub mod timer;
pub mod timewait;
mod tsorted;
pub mod tsq;

pub use tsorted::SentLink;

use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicU32, AtomicUsize, Ordering};

use crate::net::core::sock_lock::{BhGuard, SockGuard, SockHooks, SockLock};
use crate::sync::Spinlock;
use crate::util::kalloc::{try_arc, try_arc_cyclic};

use self::af_ops::{IPV4_SPECIFIC, IPV6_MAPPED, IPV6_SPECIFIC, TcpAfOps};
use self::cb::{Cfg, Out, Seg, TcpCb, TxErr};
use self::output::Tuple;
use self::req::Limits;
use self::table::Ent;
use self::timewait::{TimeWait, TwCb, TwInit};
use crate::io::fasync::{POLL_HUP, POLL_IN, POLL_OUT};
use crate::mm::alloc::page_alloc::Gfp;
use crate::net::core::skb::SkBuff;
use crate::net::core::skb_data::View;
use crate::net::core::sock::{RCV_SHUTDOWN, SEND_SHUTDOWN, SHUTDOWN_MASK, Sock, WakeHow, sf};
use crate::net::core::sock_reuseport::ReuseCb;
use crate::net::inet::af_inet::{self, Inet, ipf};
use crate::net::inet::icmp::{IcmpErr, code, icmp_type};
use crate::net::inet::ipv4::{self, Ipv4Addr, pmtu};
use crate::net::inet::port::BindInfo;
use crate::net::inet6::af_inet6::{self, Inet6, ip6f};
use crate::net::inet6::icmpv6::{self, Icmp6Err};
use crate::net::inet6::ipv6::{IPV6_MIN_MTU, Ipv6Addr};
use crate::net::mib::*;
use crate::net::socket::{AF_INET, AF_INET6, ProtoOps, SOCK_STREAM};
use crate::net::uapi::{Family, SOL_TCP as PROTO_TCP};
use crate::net::{IpAddr, NetNamespace};
use crate::sync::rcu::RcuPuts;
use crate::time::monotonic_ms;
use crate::time::timer::ArcTimer;
use crate::util::error::KernelError;
use crate::util::hlist_nulls::NullsLink;
use crate::util::kalloc::with_gfp;
use crate::util::list::{Link, OwnedList, Owner};

pub use self::cb::TcpState;
pub use self::seq::Seq;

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
/// What TCP_MAXSEG takes besides 0: Linux TCP_MIN_MSS to
/// MAX_TCP_WINDOW, the largest window that is not scaled
/// (tcp_sock_set_maxseg)
const MAXSEG: core::ops::RangeInclusive<i32> = 88..=32767;

/// Work left for the owner's release (Linux sk_tsq_flags
/// TCP_*_DEFERRED)
mod deferred {
    /// A timer fired (Linux TCP_WRITE_TIMER_DEFERRED,
    /// TCP_DELACK_TIMER_DEFERRED)
    pub const TIMER: u32 = 1;
    /// ICMP frag needed: the MTU is `sock_lock::Deferred.mtu_info`
    /// (Linux TCP_MTU_REDUCED_DEFERRED, tp->mtu_info)
    pub const MTU: u32 = 2;
    /// Another ICMP error: `sock_lock::Deferred.err_soft` becomes the
    /// soft error (Linux sk_err_soft, written while owned)
    pub const ERR: u32 = 4;
    /// Skbs of it were freed while it was throttled (Linux
    /// TCP_TSQ_DEFERRED)
    pub const TSQ: u32 = 8;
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
    /// The listener whose Fast Open queue counts this child while it
    /// holds its request (Linux fastopen_rsk->rsk_listener)
    tfo_parent: Option<Weak<TcpSock>>,
    /// The deadline (ns) each of `TcpSock.timers` was last armed for
    armed: [Option<u64>; 4],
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

/// A listener's accept queue (Linux rskq_accept_head): children linked
/// through their own `accept_link` (Linux through req->dl_next)
struct Accept {
    backlog: u32,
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
    /// A Fast Open child holding its request (Linux tp->fastopen_rsk,
    /// which tcp_poll reads)
    tfo: AtomicBool,
    /// TCP_FASTOPEN_CONNECT deferred the SYN (Linux DEFER_CONNECT,
    /// which tcp_poll reads)
    defer: AtomicBool,
    /// Valid unread urgent byte pending (POLLPRI)
    urg_valid: AtomicBool,
    /// Reader positioned at the urgent mark (SIOCATMARK)
    at_mark: AtomicBool,
    /// Unread OOB byte currently resides inside `rcvq` (subtract 1 for non-inline poll/rx_ready)
    urg_in_rcvq: AtomicBool,
}

impl Snap {
    /// Publish `c` (Release: a reader that sees a new value sees the
    /// queue it describes)
    fn store(&self, c: &TcpCb) {
        self.rcvq.store(c.rcvq_len(), Ordering::Release);
        self.rmem.store(c.rmem_alloc(), Ordering::Release);
        self.sndq.store(c.sndq_len(), Ordering::Release);
        self.writable.store(c.writable(), Ordering::Release);
        self.tfo
            .store(c.handshake.is_passive_tfo(), Ordering::Release);
        self.defer
            .store(c.handshake.is_deferred(), Ordering::Release);
        self.urg_valid.store(c.has_urg_valid(), Ordering::Release);
        self.at_mark.store(c.at_urg_mark(), Ordering::Release);
        self.urg_in_rcvq
            .store(c.has_urg_in_rcvq(), Ordering::Release);
        self.state.store(c.state.linux(), Ordering::Release);
    }
}

/// What an ICMP error is checked against while the socket is owned
/// (`TcpSock::err_owned`; Linux tcp_v4_err reads sk_state, snd_una and
/// snd_nxt with no lock): stored at the end of each locked step, and
/// by the owner before each segment it sends (`cb::Link::publish`),
/// whose error can come back before its step ends. Apart from `Snap`,
/// whose state a poller reads and which changes only with the error
/// and shutdown bits of the step.
#[derive(Default)]
struct ErrView {
    state: AtomicU8,
    snd_una: AtomicU32,
    snd_max: AtomicU32,
    defer: AtomicBool,
}

impl ErrView {
    fn store(&self, e: cb::Edges) {
        self.snd_una.store(e.snd_una.raw(), Ordering::Release);
        self.snd_max.store(e.snd_max.raw(), Ordering::Release);
        self.defer.store(e.defer, Ordering::Release);
        self.state.store(e.state.linux(), Ordering::Release);
    }

    fn load(&self) -> cb::Edges {
        cb::Edges {
            state: TcpState::from_linux(self.state.load(Ordering::Acquire)),
            snd_una: Seq::new(self.snd_una.load(Ordering::Acquire)),
            snd_max: Seq::new(self.snd_max.load(Ordering::Acquire)),
            defer: self.defer.load(Ordering::Acquire),
        }
    }
}

/// Family-neutral bound and connected address tuple of a `TcpSock`, guarded
/// by one leaf `Spinlock` so RCU/table lookups read a consistent snapshot.
#[derive(Clone, Copy, Debug)]
pub struct TcpAddr {
    /// Bound receive address (`IpAddr::V4` for `Family::Inet`, `IpAddr::V6`
    /// for `Family::Inet6`, including `::` and `::ffff:a.b.c.d`).
    pub rcv_saddr: IpAddr,
    /// Source address for output.
    pub saddr: IpAddr,
    /// Local port (0 = unbound).
    pub sport: u16,
    /// Bound link-local interface scope ID (0 when not link-local).
    pub lscope: u32,
    /// Connected peer address (unspecified when not connected).
    pub daddr: IpAddr,
    /// Remote port (0 = not connected).
    pub dport: u16,
    /// Connected peer link-local interface scope ID.
    pub rscope: u32,
    /// `bind()` fixed the address / the port (Linux `sk_userlocks`).
    pub addr_lock: bool,
    pub port_lock: bool,
}

impl TcpAddr {
    pub const fn new(family: Family) -> Self {
        let unspec = match family {
            Family::Inet6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            Family::Inet | Family::Unspec => IpAddr::V4(Ipv4Addr(0)),
        };
        Self {
            rcv_saddr: unspec,
            saddr: unspec,
            sport: 0,
            lscope: 0,
            daddr: unspec,
            dport: 0,
            rscope: 0,
            addr_lock: false,
            port_lock: false,
        }
    }
}

pub struct TcpSock {
    pub sk: Sock,
    /// Socket address family (`Family::Inet` for `AF_INET`, `Family::Inet6`
    /// for `AF_INET6`; Linux `sk->sk_family`). Distinct from
    /// `af_ops().wire_family()`, which is `Family::Inet` for `IPV6_MAPPED`.
    pub(crate) sk_family: Family,
    pub inet: Inet,
    /// IPv6 socket state (`Some` for `Family::Inet6` sockets).
    pub(crate) inet6: Option<Inet6>,
    /// Authoritative family-neutral addresses/ports (Spinlock leaf; never
    /// nested with `inet.addr`).
    pub(crate) addr: Spinlock<TcpAddr>,
    /// Network-layer operations (`icsk_af_ops`), swappable between
    /// `IPV6_SPECIFIC` and `IPV6_MAPPED` on dual-stack sockets (Spinlock leaf).
    af_ops: Spinlock<&'static dyn TcpAfOps>,
    lock: SockLock<Inner>,
    queue: Spinlock<Option<Accept>>,
    /// Children ready to accept (Linux sk_ack_backlog): changed under
    /// `queue` with its `ready` list (sk_acceptq_added / removed),
    /// read lock-free by poll, accept's wait and /proc (READ_ONCE)
    ack_backlog: AtomicU32,
    /// A listener's requests waiting for their ACK, and those of them
    /// whose SYN-ACK has not timed out yet (Linux request_sock_queue's
    /// qlen and young, atomic_t): each request counts itself in and out
    /// once, under its `st`; read by the SYN path and the SYN-ACK timers
    /// with no lock, as estimates
    req_qlen: AtomicI32,
    req_young: AtomicI32,
    snap: Snap,
    errv: ErrView,
    /// Its control block's fields /proc/net/tcp reads with no lock
    /// (`cb::Live`, shared with the block)
    live: Arc<cb::Live>,
    /// Its small queue state (`tsq`; Linux sk_tsq_flags, tsq_node)
    tsq_flags: AtomicU32,
    tsq_link: Link,
    /// The retransmit, delayed ACK, keepalive and compressed ACK timers
    /// (`timer::RTX`, `DELACK`, `KEEPALIVE`, `COMPRESSED`; Linux
    /// icsk_retransmit_timer, icsk_delack_timer, sk_timer,
    /// compressed_ack_timer), armed by `sync_timers` under the socket
    /// lock
    timers: [ArcTimer<TcpSock>; 4],
    /// Its lhash chain link (its ehash entry is `Inner.eh`), its bhash
    /// owner link (sk_bind_node) and whether it took the port with
    /// bind()/listen() (written under the bhash chain lock)
    lh_link: NullsLink,
    bind_link: Link,
    by_bind: AtomicBool,
    /// Full IPv6 `(laddr, raddr)` words for `table::Eh` lookups so `EhKey`
    /// stays 16 B (`Arc<Eh> <= 128 B` in `kmalloc-128`). Written by
    /// `Eh::set_key` before publishing `EhKey.ports` with `Release`; read
    /// by `Eh::matches` / `Eh::tuple` after `Acquire` on `EhKey.ports`.
    pub(super) eh_v6: [core::sync::atomic::AtomicU64; 4],
    /// Counted in its namespace's INUSE_TCP (`table::tcp_inuse`)
    pub(super) inuse: AtomicBool,
    /// The tables' references, dropped a grace period after unhashing
    rcu_puts: RcuPuts,
    /// A child's place on its listener's accept queue
    accept_link: Link,
    /// The accept queue `accept_link` is on
    accept_owner: Owner,
    /// A listener's options as its children inherit them, for the
    /// lockless SYN path (Linux reads the listener's fields with no
    /// lock): copied at the end of every locked step in LISTEN; leaf
    listen_opts: Spinlock<cb::Opts>,
    /// A listener's last SYN queue overflow, jiffies (Linux
    /// rx_opt.ts_recent_stamp of a listener: tcp_synq_overflow,
    /// written and read with no lock)
    synq_overflow_ts: AtomicU32,
    /// The SYN flood warning was printed (Linux
    /// queue->synflood_warned, once per socket)
    synflood_warned: AtomicBool,
    /// Its own Fast Open keys (TCP_FASTOPEN_KEY; Linux fastopenq.ctx);
    /// leaf
    fastopen_ctx: Spinlock<Option<fastopen::Ctx>>,
    /// A listener's SO_REUSEPORT group (Linux sk_reuseport_cb): joined
    /// and left under the socket lock and its lhash bucket's
    reuse: ReuseCb<TcpSock>,
    me: Weak<TcpSock>,
}

crate::rcu_puts!(TcpSock, rcu_puts);

/// The owner of a TCP socket
type Guard<'a> = SockGuard<'a, Inner, TcpSock>;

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

/// socket(AF_INET6, SOCK_STREAM, 0)
pub fn create6() -> Result<Arc<dyn ProtoOps>, KernelError> {
    let net = crate::net::current_net_ns();
    let sk = Sock::new(net.clone(), AF_INET6, SOCK_STREAM, PROTO_TCP);
    let rmem = sk.net.sysctl.tcp_rmem[1].load(Ordering::Relaxed).max(1) as u32;
    let wmem = sk.net.sysctl.tcp_wmem[1].load(Ordering::Relaxed).max(1) as u32;
    sk.init_bufs(rmem, wmem);
    let inet6 = Inet6::new(&net);
    Ok(TcpSock::new_in(
        sk,
        Family::Inet6,
        Some(inet6),
        &IPV6_SPECIFIC,
    )?)
}

/// Connection knobs from the namespace's sysctls
pub(crate) fn cfg(net: &NetNamespace) -> Cfg {
    let s = &net.sysctl;
    let secs = |v: &core::sync::atomic::AtomicI32| v.load(Ordering::Relaxed).max(1) as u64 * 1000;
    Cfg {
        syn_retries: u32::from(s.tcp_syn_retries.load(Ordering::Relaxed)),
        syn_linear_timeouts: u32::from(s.tcp_syn_linear_timeouts.load(Ordering::Relaxed)),
        synack_retries: u32::from(s.tcp_synack_retries.load(Ordering::Relaxed)),
        retries1: u32::from(s.tcp_retries1.load(Ordering::Relaxed)),
        retries2: u32::from(s.tcp_retries2.load(Ordering::Relaxed)),
        mtu_probing: s.tcp_mtu_probing.load(Ordering::Relaxed),
        base_mss: s.tcp_base_mss.load(Ordering::Relaxed).clamp(0, 65535) as u32,
        min_snd_mss: s.tcp_min_snd_mss.load(Ordering::Relaxed).max(1) as u32,
        mtu_probe_floor: s.tcp_mtu_probe_floor.load(Ordering::Relaxed).max(1) as u32,
        probe_threshold: s.tcp_probe_threshold.load(Ordering::Relaxed),
        probe_interval: s.tcp_probe_interval.load(Ordering::Relaxed).max(0) as u32,
        fin_timeout: secs(&s.tcp_fin_timeout),
        wscale: s.tcp_window_scaling.load(Ordering::Relaxed) != 0,
        ts: s.tcp_timestamps.load(Ordering::Relaxed),
        sack: s.tcp_sack.load(Ordering::Relaxed) != 0,
        dsack: s.tcp_dsack.load(Ordering::Relaxed) != 0,
        autocork: s.tcp_autocorking.load(Ordering::Relaxed) != 0,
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
        comp_sack_nr: s.tcp_comp_sack_nr.load(Ordering::Relaxed),
        comp_sack_rtt_percent: s.tcp_comp_sack_rtt_percent.load(Ordering::Relaxed).max(1) as u32,
        comp_sack_delay: s.tcp_comp_sack_delay_ns.load(Ordering::Relaxed),
        orphan_retries: u32::from(s.tcp_orphan_retries.load(Ordering::Relaxed)),
    }
}

/// Linux ip_queue_xmit as __tcp_transmit_skb calls it: dispatches through
/// `icsk_af_ops->queue_xmit`. Runs under the socket lock, of which it needs
/// nothing.
impl cb::Link for TcpSock {
    fn queue_xmit(&self, skb: Box<SkBuff>, confirm: &mut bool) -> Result<(), TxErr> {
        self.af_ops().queue_xmit(self, skb, confirm)
    }

    fn publish(&self, e: cb::Edges) {
        self.errv.store(e);
    }

    fn rx_flush(&self) {
        // The owner's: no spin lock is held that the receive path
        // could want
        crate::sync::might_sleep();
        crate::net::core::dev::netif_rx_flush_sent();
    }

    fn queued(&self) -> usize {
        self.sk.wmem()
    }

    fn queue_limit(&self) -> usize {
        // Linux compares unsigned: a negative limit is none
        let v = &self.sk.net.sysctl.tcp_limit_output_bytes;
        usize::try_from(v.load(Ordering::Relaxed)).unwrap_or(usize::MAX)
    }

    fn throttle(&self) -> bool {
        self.tsq_throttle()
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

impl TcpSock {
    pub fn new(sk: Sock) -> Result<Arc<Self>, KernelError> {
        Self::new_in(sk, Family::Inet, None, &IPV4_SPECIFIC)
    }

    /// Construct a `TcpSock` with explicit socket family, optional `Inet6`
    /// state, and network-layer `af_ops` (`icsk_af_ops`).
    pub(crate) fn new_in(
        sk: Sock,
        sk_family: Family,
        inet6: Option<Inet6>,
        af_ops: &'static dyn TcpAfOps,
    ) -> Result<Arc<Self>, KernelError> {
        let live = try_arc(cb::Live::default())?;
        let mut cb = TcpCb::try_new_box(cfg(&sk.net), live.clone(), Arc::clone(&sk.net.tcp_net))?;
        cb.set_ip_hdr_len(af_ops.hdr_len().saturating_sub(output::HLEN as u16));
        cb.mib = Some(Arc::clone(&sk.net.mib));
        // Linux tcp_init_sock: tcp_assign_congestion_control
        cb.opts.ca = sk.net.sysctl.tcp_ca.load(Ordering::Relaxed) as usize;
        cb.assign_cc(cb.opts.ca);
        let snap = Snap::default();
        snap.store(&cb);
        let errv = ErrView::default();
        errv.store(cb.edges());
        try_arc_cyclic(|me| Self {
            sk,
            sk_family,
            inet: Inet::default(),
            inet6,
            addr: Spinlock::new(TcpAddr::new(sk_family)),
            af_ops: Spinlock::new(af_ops),
            lock: SockLock::new(Inner {
                cb,
                tuple: None,
                eh: None,
                bound: false,
                orphan: None,
                tfo_parent: None,
                armed: [None; 4],
                ss: Ss::Unconnected,
                disconnects: 0,
                bufs: (0, 0),
                fastopen_req: false,
            }),
            queue: Spinlock::new(None),
            ack_backlog: AtomicU32::new(0),
            req_qlen: AtomicI32::new(0),
            req_young: AtomicI32::new(0),
            snap,
            errv,
            live,
            tsq_flags: AtomicU32::new(0),
            tsq_link: Link::new(),
            timers: [
                ArcTimer::new(TcpSock::rtx_timer),
                ArcTimer::new(TcpSock::delack_timer),
                ArcTimer::new(TcpSock::keepalive_timer),
                ArcTimer::new(TcpSock::compressed_ack_timer),
            ],
            lh_link: NullsLink::new(),
            bind_link: Link::new(),
            by_bind: AtomicBool::new(false),
            eh_v6: [const { core::sync::atomic::AtomicU64::new(0) }; 4],
            inuse: AtomicBool::new(false),
            rcu_puts: RcuPuts::new(),
            accept_link: Link::new(),
            accept_owner: Owner::new(),
            listen_opts: Spinlock::new(cb::Opts::default()),
            synq_overflow_ts: AtomicU32::new(0),
            synflood_warned: AtomicBool::new(false),
            fastopen_ctx: Spinlock::new(None),
            reuse: ReuseCb::new(),
            me: me.clone(),
        })
    }

    pub(crate) fn addr(&self) -> TcpAddr {
        *self.addr.lock()
    }

    pub(crate) fn af_ops(&self) -> &'static dyn TcpAfOps {
        *self.af_ops.lock()
    }

    pub(crate) fn set_af_ops(&self, ops: &'static dyn TcpAfOps) {
        *self.af_ops.lock() = ops;
    }

    /// Effective output interface for an IPv6 socket (`rscope`, else `lscope`,
    /// else `SO_BINDTODEVICE`).
    pub(crate) fn v6_oif(&self, a: &TcpAddr) -> u32 {
        if a.rscope != 0 {
            a.rscope
        } else if a.lscope != 0 {
            a.lscope
        } else {
            self.oif()
        }
    }

    /// Whether this socket takes the path MTU `mtu` from ICMP / ICMPv6
    /// (Linux tcp_v4_err: ip_sk_accept_pmtu; tcp_v6_err:
    /// ip6_sk_accept_pmtu, and nothing below the IPv6 minimum MTU)
    fn accept_pmtu(&self, mtu: u32) -> bool {
        if self.af_ops().wire_family() == Family::Inet6 {
            mtu >= IPV6_MIN_MTU && self.inet6.as_ref().is_none_or(Inet6::accept_pmtu)
        } else {
            self.inet.accept_pmtu()
        }
    }

    /// Current connection path MTU (`IPV6_MTU`), or `None` when not connected.
    pub(crate) fn current_mtu(&self) -> Option<u32> {
        let g = self.lock_sock();
        (!matches!(g.cb.state, TcpState::Closed | TcpState::Listen))
            .then(|| g.cb.path_mss + g.cb.hdr_len())
    }

    pub(crate) fn v6only(&self) -> bool {
        self.inet6.as_ref().is_some_and(Inet6::v6only)
    }

    /// Mirror `TcpAddr` fields to `self.inet.addr` (separate leaf lock, never
    /// nested with `self.addr` or table locks) so `sock_diag` bytecode and
    /// `af_inet` helpers see current IPv4/port state.
    pub(crate) fn sync_inet_addr(&self, a: &TcpAddr) {
        let mut ia = self.inet.addr.lock();
        ia.sport = a.sport;
        ia.dport = a.dport;
        ia.addr_lock = a.addr_lock;
        ia.port_lock = a.port_lock;
        ia.rcv_saddr = match a.rcv_saddr {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(v6) => v6.to_ipv4_mapped().unwrap_or_default(),
        };
        ia.saddr = match a.saddr {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(v6) => v6.to_ipv4_mapped().unwrap_or_default(),
        };
        ia.daddr = match a.daddr {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(v6) => v6.to_ipv4_mapped().unwrap_or_default(),
        };
    }

    pub(crate) fn arc(&self) -> Arc<TcpSock> {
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

    pub(crate) fn bind_info(&self, addr: IpAddr) -> BindInfo {
        BindInfo {
            addr,
            v6only: self.v6only(),
            dev: self.sk.bound_dev_if(),
            reuse: self.sk.flag(sf::REUSEADDR),
            reuseport: self.sk.flag(sf::REUSEPORT),
            uid: self.sk.cred.euid.raw(),
            listen: self.sk.flag(sf::ACCEPTCONN),
            tw: false,
        }
    }

    /// The port of a socket about to listen (Linux inet_csk_listen_start's
    /// get_port): an unused one if it has none, else its own unless
    /// another socket on it conflicts with a listener
    fn listen_port(&self, me: &Arc<Self>, g: &mut Inner) -> Result<(), KernelError> {
        let a = self.addr();
        if a.sport == 0 {
            let range = self.sk.net.port_range.get();
            let p = self
                .sk
                .net
                .tcp
                .bind(me, &self.bind_info(a.rcv_saddr), 0, range)?;
            g.bound = true;
            let snap = {
                let mut ad = self.addr.lock();
                ad.sport = p;
                *ad
            };
            self.sync_inet_addr(&snap);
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

    pub(crate) fn oif(&self) -> u32 {
        self.sk.bound_dev_if()
    }

    /// Bookkeeping under the lock after `cb` produced `out`: TIME_WAIT
    /// hand-over, leaving the tables, the Fast Open queue, timers
    fn post(&self, g: &mut Inner, out: &mut Out) {
        if out.timewait {
            self.to_timewait(g, out);
        }
        if let Some(f) = out.fo_cache.take() {
            self.fastopen_cache_set(&f);
        }
        if core::mem::take(&mut out.tfo_disable) {
            fastopen::active_disable(&self.sk.net, monotonic_ms());
        }
        if out.done {
            self.fastopen_ofo_check(g);
        }
        if g.tfo_parent.is_some()
            && !(g.cb.handshake.is_passive_tfo() && g.cb.state != TcpState::Closed)
        {
            // Linux reqsk_fastopen_remove: the SYN-ACK was acknowledged
            // (in SYN_RECEIVED or FIN_WAIT_1) or the child died
            if let Some(p) = g.tfo_parent.take().and_then(|w| w.upgrade()) {
                if let Some(q) = p.queue.lock().as_mut() {
                    q.tfo_qlen = q.tfo_qlen.saturating_sub(1);
                    // An accepted child a RST ended keeps counting for
                    // 60 s (allocated GFP_ATOMIC; without memory it
                    // stops at once)
                    let accepted = !q.ready.contains(self);
                    if g.cb.handshake.is_tfo_reset()
                        && accepted
                        && with_gfp(Gfp::ATOMIC, || q.tfo_rst.try_reserve(1)).is_ok()
                    {
                        q.tfo_rst.push_back(monotonic_ms() + 60_000);
                        q.tfo_qlen += 1;
                    }
                }
                put_listener(p);
            }
        }
        if out.done {
            // Like Linux tcp_set_state(TCP_CLOSE): a port fixed by bind()
            // stays until close()
            let keep = !g.cb.orphan && self.addr().port_lock;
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
    }

    /// Arm or stop the timers for the control block's deadlines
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
                    t.reset(&self.arc(), at);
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
        let a = self.addr();
        let mut bind = self.bind_info(a.rcv_saddr);
        bind.tw = true;
        bind.listen = false;
        // GFP_ATOMIC under the socket lock (Linux inet_twsk_alloc: none
        // past tcp_max_tw_buckets)
        let twcb = TwCb::from_cb(&g.cb);
        let af_ops = self.af_ops();
        let mut tw_params = self.inet.params();
        let tw_oif = if af_ops.wire_family() == Family::Inet6 {
            let k = self.sk.out_key(0, 0, 0);
            tw_params.mark = k.mark;
            tw_params.uid = k.uid;
            if let Some(ref i6) = self.inet6 {
                tw_params.tos = i6.tclass();
                tw_params.ttl = i6.explicit_unicast_hops().unwrap_or(0);
            }
            self.v6_oif(&a)
        } else {
            if let Some((_, r4)) = t.v4_addrs() {
                tw_params.opt = ipv4::TxOpt::of(self.inet.options(), r4);
            }
            self.oif()
        };
        let tw = with_gfp(Gfp::ATOMIC, || {
            TimeWait::new(
                Arc::clone(self.sk.net.passive()),
                TwInit {
                    sk_family: self.sk_family,
                    tuple: t,
                    bind,
                    by_bind: self.by_bind.load(Ordering::Relaxed),
                    params: tw_params,
                    oif: tw_oif,
                },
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
            let (port, snap) = {
                let mut a = self.addr.lock();
                let port = core::mem::take(&mut a.sport);
                a.port_lock = false;
                (port, *a)
            };
            self.sync_inet_addr(&snap);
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
    /// and apply `out` and publish the lockless view. Returns the
    /// wakeups to make (`wake`)
    fn apply(&self, g: &mut Inner, out: &mut Out) -> u8 {
        self.put_caps(g);
        self.post(g, out);
        let w = self.emit(out, &mut g.cb.dst_pending_confirm);
        if g.cb.state == TcpState::Listen {
            *self.listen_opts.lock() = g.cb.opts;
        }
        self.snap.store(&g.cb);
        self.errv.store(g.cb.edges());
        w
    }

    /// `apply`, then the wakeups, still locked (Linux wakes under the
    /// socket lock, either level)
    fn finish(&self, g: &mut Inner, out: &mut Out) {
        let w = self.apply(g, out);
        self.wake(w);
    }

    /// An `Out` whose segments go out as they are made, for a caller
    /// under `slock`
    fn out(&self) -> Out {
        Out {
            link: Some(self.arc()),
            ..Out::default()
        }
    }

    /// The same for the socket's owner, whose segments for this host
    /// are also received as they are made (`Out.owner`)
    fn owner_out(&self) -> Out {
        Out {
            owner: true,
            ..self.out()
        }
    }

    /// Own the socket, run `f` on it, apply the result and wake,
    /// release (which runs the backlog)
    fn step<R>(&self, f: impl FnOnce(&mut Inner, &mut Out) -> R) -> R {
        let mut out = self.owner_out();
        let mut g = self.lock_sock();
        let r = f(&mut g, &mut out);
        self.finish(&mut g, &mut out);
        r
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
        if w & cb::wake::PRI != 0 {
            self.sk.send_sigurg();
            if w & cb::wake::DATA == 0 {
                self.sk.data_ready();
            }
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

    /// The address part of the socket as a canonical wire tuple (after the
    /// connection left ehash, e.g. for a final RST)
    pub(crate) fn cur_tuple(&self) -> Option<Tuple> {
        let a = self.addr();
        (a.dport != 0).then(|| {
            Tuple {
                laddr: a.saddr,
                lport: a.sport,
                raddr: a.daddr,
                rport: a.dport,
            }
            .canonical()
        })
    }

    /// Run attached cBPF/eBPF filter on a TCP segment with `dev`
    /// visible to `SKF_AD_IFINDEX` / `__sk_buff.ifindex` (Linux
    /// `tcp_v4_rcv` / `tcp_v6_rcv` -> `tcp_filter()`).
    fn tcp_filter(
        &self,
        skb: &mut SkBuff,
        dev: Option<&Arc<crate::net::core::device::NetDevice>>,
    ) -> bool {
        if !self.sk.has_filter() || skb.len() < 20 {
            return true;
        }
        let doff = (((skb.head()[12] >> 4) as usize) * 4)
            .max(20)
            .min(skb.len());
        let proto = if skb.v6().is_some() {
            0x86DD
        } else if skb.v4().is_some() {
            0x0800
        } else {
            self.af_ops().filter_proto()
        };
        skb.dev = dev.cloned();
        let keep = self.sk.filter_trim_cap(skb, doff, proto);
        skb.dev = None;
        keep
    }

    /// A segment found for this socket under `t` in ehash or lhash
    /// (Linux tcp_v4_rcv's socket part): processed at once unless the
    /// socket is owned, else queued to the backlog for the owner
    fn rcv(
        &self,
        mut skb: Box<SkBuff>,
        t: Tuple,
        dev: Option<&Arc<crate::net::core::device::NetDevice>>,
    ) {
        if !self.tcp_filter(&mut skb, dev) {
            return;
        }
        let mut b = self.lock.bh_lock();
        match self.bh_get(&mut b) {
            Some(g) => {
                let mut out = self.out();
                self.do_rcv(g, skb, t, monotonic_ms(), &mut out);
                self.finish(g, &mut out);
            }
            None => self.add_backlog(b, skb),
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
            let ops: &'static dyn TcpAfOps =
                if self.sk_family == Family::Inet6 && t.family() == Family::Inet {
                    &IPV6_MAPPED
                } else {
                    self.af_ops()
                };
            return self.conn_request(s, skb, t, ops, now, isn);
        }
        if g.tuple != Some(t) {
            return;
        }
        g.cb.input(s, skb, now, out);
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

    /// Linux tcp_compressed_ack_kick
    fn compressed_ack_timer(s: Arc<TcpSock>) {
        let _ = s.timer_fired();
    }

    /// The due work, by the sysctls as they are now: a connection that
    /// hears nothing only runs from here, and changes such as
    /// tcp_mtu_probing or tcp_retries2 are meant for it too
    fn run_timers(&self, g: &mut Inner, now: u64, out: &mut Out) {
        let mut c = cfg(&self.sk.net);
        c.syn_retries = self.syncnt(&g.cb.opts);
        if g.cb.opts.syncnt != 0 {
            c.synack_retries = g.cb.opts.syncnt;
        }
        g.cb.cfg = c;
        g.cb.on_timer(now, out);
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
                self.run_timers(g, monotonic_ms(), &mut out);
                self.finish(g, &mut out);
                true
            }
            None => {
                b.defer(deferred::TIMER);
                false
            }
        }
    }
}

/// Put a listener reference taken under a Fast Open child's slock:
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
        let mut out = self.owner_out();
        // Linux sock_owned_by_user, as tcp_rcv_state_process sees it
        g.cb.owned = true;
        self.do_rcv(g, skb, t, monotonic_ms(), &mut out);
        g.cb.owned = false;
        self.finish(g, &mut out);
    }

    /// Linux tcp_release_cb, under `slock`: sending that waited for room
    /// in this host's queues, the timers that fired, an
    /// MTU reduction (tcp_v4_mtu_reduced) and the soft error left while
    /// owned; then the lockless view of the owner's work is published
    /// and the wakeups made. With no deferred work it still publishes
    /// that view (Linux returns early: it writes sk_state and the other
    /// lockless fields in place, where steps that skip `apply`, such as
    /// listen() and TCP_CONGESTION, rely on this one). Wakeups made
    /// while still owned are Linux's too (release_sock runs the backlog
    /// and release_cb before sock_release_ownership).
    fn release_cb(&self, g: &mut Inner, d: crate::net::core::sock_lock::Deferred) {
        // The release emptied the backlog and zeroed its length
        self.live.backlog_len.store(0, Ordering::Relaxed);
        let mut out = self.out();
        let now = monotonic_ms();
        if d.flags & deferred::TSQ != 0 {
            g.cb.tsq_write(now, &mut out);
        }
        if d.flags & deferred::TIMER != 0 {
            self.run_timers(g, now, &mut out);
        }
        if d.flags & deferred::MTU != 0 {
            self.mtu_reduced(g, d.mtu_info, now, &mut out);
        }
        if d.flags & deferred::ERR != 0 {
            g.cb.soft_err = KernelError::from_errno(d.err_soft);
        }
        self.finish(g, &mut out);
    }
}

/// The tuple (local first) of a received IPv4 or IPv6 segment with header `s`
fn tuple_of(skb: &SkBuff, s: &Seg) -> Option<Tuple> {
    if let Some(v4) = skb.v4() {
        return Some(Tuple::v4(v4.daddr, s.dport, v4.saddr, s.sport));
    }
    if let Some(v6) = skb.v6() {
        return Some(Tuple::v6(v6.daddr, s.dport, v6.saddr, s.sport));
    }
    None
}

/// The header of a received segment, still at its data (Linux
/// tcp_hdr and tcp_parse_options; it was checked by `tcp_rcv`)
fn seg_of(skb: &SkBuff) -> Option<Seg> {
    output::parse_skb(skb).map(|(s, _)| s)
}

/// Shared IPv4/IPv6 TCP demux after header parsing and checksum validation.
fn tcp_demux(
    net: &NetNamespace,
    mut skb: Box<SkBuff>,
    s: Seg,
    t: Tuple,
    dev: Option<Arc<crate::net::core::device::NetDevice>>,
    dif: u32,
    wire_ops: &'static dyn TcpAfOps,
) {
    let listener_ops = |l: &TcpSock| -> &'static dyn TcpAfOps {
        if wire_ops.wire_family() == Family::Inet && l.sk_family == Family::Inet6 {
            &IPV6_MAPPED
        } else {
            wire_ops
        }
    };
    let now = monotonic_ms();
    let skb = loop {
        match net.tcp.lookup(&t) {
            Some(Ent::Sk(sk)) => {
                sk.sk.incoming_cpu_update();
                return sk.rcv(skb, t, dev.as_ref());
            }
            // A request that is over hands it back, gone from ehash
            Some(Ent::Req(r)) => match r.rcv(skb, dev.as_ref()) {
                Some(again) => skb = again,
                None => return,
            },
            // A TIME_WAIT entry consumes it unless it is a new SYN: a
            // listener takes the tuple over, else the entry ACKs it
            // (Linux do_time_wait TCP_TW_SYN)
            Some(Ent::Tw(tw)) => match tw.rcv(skb, now) {
                Some(skb) => match net.tcp.listener(&t, dif) {
                    Some(l) => {
                        tw.kill();
                        return l.listen_rcv(skb, t, listener_ops(&l), dev.as_ref());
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
    if let Some(l) = net.tcp.listener(&t, dif) {
        return l.listen_rcv(skb, t, listener_ops(&l), dev.as_ref());
    }
    // No socket: reset (never answer a RST)
    if let Some(r) = output::reset_for(&s) {
        wire_ops.send_reset(net, &t, &r, &skb);
    }
}

/// Receive an IPv4 TCP segment (softnet or an inline loopback flush; thread
/// context). Lookups use the receiving device's namespace.
pub fn tcp_rcv(skb: Box<SkBuff>) {
    let (Some(net), Some(v4)) = (skb.net(), skb.v4()) else {
        return;
    };
    let (saddr, daddr, is_bcast) = (v4.saddr, v4.daddr, v4.bcast);
    // Unicast to us only (Linux: pkt_type != PACKET_HOST is dropped)
    if is_bcast {
        return;
    }
    let csum = |seg: View<'_>| output::checksum(saddr, daddr, seg);
    let tuple = |s: &Seg| Tuple::v4(daddr, s.dport, saddr, s.sport);
    rcv(&net, skb, csum, tuple, &IPV4_SPECIFIC);
}

/// Receive an IPv6 TCP segment (`skb` starts at the TCP header, with
/// `NetMeta::V6` and `dev` populated by `ipv6_rcv`; Linux `tcp_v6_rcv`).
pub fn tcp6_rcv(skb: Box<SkBuff>) {
    use crate::net::inet6::ipv6::{NEXTHDR_TCP, pseudo_header_checksum};
    let (Some(net), Some(v6)) = (skb.net(), skb.v6().copied()) else {
        return;
    };
    let (saddr, daddr) = (v6.saddr, v6.daddr);
    if daddr.is_multicast() || saddr.is_multicast() {
        return;
    }
    let csum = |seg: View<'_>| {
        let init = pseudo_header_checksum(saddr, daddr, NEXTHDR_TCP, seg.len() as u32);
        crate::net::core::csum::finish(init, crate::net::core::csum::csum_view(seg))
    };
    let tuple = |s: &Seg| Tuple::v6(daddr, s.dport, saddr, s.sport);
    rcv(&net, skb, csum, tuple, &IPV6_SPECIFIC);
}

/// A received segment's header (Linux tcp_v4_rcv and tcp_v6_rcv down to
/// their lookup): every segment is an InSegs; one shorter than its
/// header, or than the header length it states, is discarded; a stated
/// length below 20 bytes (Linux bad_packet) or a checksum that fails is
/// an InErrs too. `csum` folds the segment with its pseudo header.
fn hdr_ok(tcp: &Mib<TCP_MIB_MAX>, skb: &mut SkBuff, csum: impl FnOnce(View<'_>) -> u16) -> bool {
    tcp.inc(TCP_MIB_INSEGS);
    if !skb.may_pull(output::HLEN) {
        return false;
    }
    let doff = skb.head()[12] >> 4;
    if doff < 5 {
        tcp.inc(TCP_MIB_INERRS);
        return false;
    }
    if !skb.may_pull(usize::from(doff) * 4) {
        return false;
    }
    if !skb.csum_unnecessary() && csum(skb.view()) != 0 {
        tcp.inc(TCP_MIB_CSUMERRORS);
        tcp.inc(TCP_MIB_INERRS);
        return false;
    }
    true
}

/// tcp_v4_rcv / tcp_v6_rcv past the addresses: the header checked, the
/// control block filled from it, and the segment to its socket
fn rcv(
    net: &NetNamespace,
    mut skb: Box<SkBuff>,
    csum: impl FnOnce(View<'_>) -> u16,
    tuple: impl FnOnce(&Seg) -> Tuple,
    ops: &'static dyn TcpAfOps,
) {
    if !hdr_ok(&net.mib.tcp, &mut skb, csum) {
        return;
    }
    // The control block from the header, which stays until TCP
    // processes the segment (Linux tcp_v4_fill_cb)
    let Some((s, doff)) = output::parse_skb(&skb) else {
        return;
    };
    // The device reference is not needed past here: it goes after the
    // socket locks (an skb may be queued or dropped under them)
    let dev = skb.dev.take();
    let dif = dev.as_ref().map_or(0, |d| d.ifindex());
    let cb = skb.tcp_mut();
    cb.doff = (doff / 4) as u8;
    cb.seq = s.seq;
    cb.end_seq = s.end_seq;
    cb.ack_seq = s.ack;
    cb.flags = s.flags;
    cb.tw_isn = Seq::ZERO;
    cb.iif = dif;
    let t = tuple(&s);
    tcp_demux(net, skb, s, t, dev, dif, ops);
}

/// An ICMP or ICMPv6 error as TCP acts on it, whatever its family
/// (Linux tcp_v4_err and tcp_v6_err past their reading of type and
/// code)
struct TcpErr {
    /// Sequence number of the quoted segment
    seq: Seq,
    /// The errno it converts to
    err: KernelError,
    /// Frag needed or packet too big: what the path takes
    mtu: Option<u32>,
    /// RFC 6069: it lets a backed-off retransmit timer step back
    /// (Linux tcp_ld_RTO_revert)
    revert: bool,
    /// IP_RECVERR (IPV6_RECVERR): a connected socket fails with it
    recverr: bool,
}

/// RFC 6069 for IPv6 (Linux tcp_v6_err before tcp_ld_RTO_revert): only
/// "no route to destination" lets a backed-off retransmit timer step
/// back
fn revert6(e: &Icmp6Err<'_>) -> bool {
    e.ty == icmpv6::ty::DEST_UNREACH && e.code == icmpv6::code::NOROUTE
}

/// An ICMPv6 error quoting one of our IPv6 TCP segments (Linux `tcp_v6_err`).
pub fn tcp6_err(net: &NetNamespace, e: &Icmp6Err<'_>) {
    use icmpv6::ty;
    let t = Tuple::v6(e.inner_src, e.inner_sport, e.inner_dst, e.inner_dport);
    let seq = Seq::new(e.inner_seq);
    let s = match net.tcp.lookup(&t) {
        Some(Ent::Sk(s)) => s,
        Some(Ent::Tw(_)) => return,
        Some(Ent::Req(r)) => {
            let abort = matches!(e.ty, ty::DEST_UNREACH | ty::TIME_EXCEED | ty::PARAMPROB);
            return r.err(seq, abort);
        }
        None => {
            net.mib.icmp6.inc(ICMP6_MIB_INERRORS);
            return;
        }
    };
    let te = TcpErr {
        seq,
        err: e.err,
        mtu: e.toobig().then_some(e.info),
        revert: revert6(e),
        recverr: s.inet6.as_ref().is_some_and(|i6| i6.flag(ip6f::RECVERR)),
    };
    // Linux tcp_v6_err: the segment from its TCP header on; nothing
    // without IPV6_RECVERR
    s.icmp_err(&te, || {
        if let Some(i6) = &s.inet6 {
            af_inet6::ipv6_icmp_error(&s.sk, i6, e, e.inner_dport, e.l4());
        }
    });
}

/// An ICMP error quoting one of our segments (Linux tcp_v4_err)
pub fn tcp_err(net: &NetNamespace, e: &IcmpErr<'_>) {
    let l4 = e.l4();
    if l4.len() < 8 {
        return;
    }
    let t = Tuple::v4(
        e.inner_saddr(),
        u16::from_be_bytes([l4[0], l4[1]]),
        e.inner_daddr(),
        u16::from_be_bytes([l4[2], l4[3]]),
    );
    let seq = Seq::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
    let unreach = e.ty == icmp_type::DEST_UNREACH;
    let s = match net.tcp.lookup(&t) {
        Some(Ent::Sk(s)) => s,
        Some(Ent::Tw(_)) => return,
        Some(Ent::Req(r)) => {
            let abort = unreach && !e.frag_needed()
                || matches!(e.ty, icmp_type::PARAMETERPROB | icmp_type::TIME_EXCEEDED);
            return r.err(seq, abort);
        }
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
    let te = TcpErr {
        seq,
        err,
        mtu: e.frag_needed().then_some(e.info),
        revert: unreach && e.code <= code::HOST_UNREACH,
        // IP_RECVERR, for an AF_INET6 socket too
        recverr: s.inet.flag(ipf::RECVERR),
    };
    s.icmp_err(&te, || {
        af_inet::ip_icmp_error(&s.sk, e, err, t.rport, &l4[..8]);
    });
}

impl TcpSock {
    /// tcp_v4_err / tcp_v6_err under bh_lock_sock. A handshake's error
    /// goes to the error queue (`queue`) before the socket fails with
    /// it (Linux: ip_icmp_error, which asks for no IP_RECVERR, or
    /// ipv6_icmp_error, which asks for IPV6_RECVERR; then
    /// tcp_done_with_error); no other error is queued.
    fn icmp_err(&self, e: &TcpErr, queue: impl FnOnce()) {
        let mut b = self.lock.bh_lock();
        match self.bh_get(&mut b) {
            Some(g) => {
                let mut out = self.out();
                if self.err_rcv(g, e, &mut out) {
                    queue();
                }
                self.finish(g, &mut out);
            }
            None => {
                if self.err_owned(&mut b, e) {
                    queue();
                }
            }
        }
    }

    /// A redirect about segment `seq`, no error (Linux tcp_v4_err's
    /// do_redirect): the route learns it once `slock` is dropped, as the
    /// socket caches none. Nothing while a task owns the socket.
    fn redirected(&self, seq: Seq, e: &IcmpErr<'_>) {
        let mut b = self.lock.bh_lock();
        let ours = match self.bh_get(&mut b) {
            Some(g) => self.err_fits(g, seq),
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
    fn err_fits(&self, g: &Inner, seq: Seq) -> bool {
        // Nothing sent yet: no error is about it
        if g.cb.state == TcpState::Closed || g.cb.handshake.is_deferred() {
            return false;
        }
        let ok = g.cb.state == TcpState::Listen || seq.between(g.cb.snd_una, g.cb.snd_max);
        if !ok {
            self.sk.net.mib.net.inc(LINUX_MIB_OUTOFWINDOWICMPS);
        }
        ok
    }

    /// tcp_v4_err / tcp_v6_err on an unowned socket (`slock` held): true
    /// if the handshake failed with the error
    fn err_rcv(&self, g: &mut Inner, e: &TcpErr, out: &mut Out) -> bool {
        if !self.err_fits(g, e.seq) {
            return false;
        }
        if let Some(mtu) = e.mtu {
            if self.accept_pmtu(mtu) {
                self.mtu_reduced(g, mtu, monotonic_ms(), out);
            }
            return false;
        }
        if e.revert && g.cb.state.synced() {
            // In the handshake the error ends the connection just below
            g.cb.rto_revert(e.seq, monotonic_ms(), out);
            if g.cb.state == TcpState::Closed {
                return false;
            }
        }
        match g.cb.state {
            TcpState::SynSent | TcpState::SynReceived => {
                g.cb.fail(e.err, out);
                return true;
            }
            _ if e.recverr => out.err = Some(e.err),
            _ => g.cb.soft_err = Some(e.err),
        }
        false
    }

    /// tcp_v4_err / tcp_v6_err on an owned socket: the sequence check on the
    /// published window edges, then frag needed / Packet Too Big reduces the
    /// MTU and other errors become the soft error at the owner's release
    /// (Linux TCP_MTU_REDUCED_DEFERRED, sk_err_soft); true in the
    /// handshake (the error queue still gets it)
    fn err_owned(&self, b: &mut BhGuard<'_, Inner>, e: &TcpErr) -> bool {
        let mib = &self.sk.net.mib.net;
        if e.mtu.is_none() {
            mib.inc(LINUX_MIB_LOCKDROPPEDICMPS);
        }
        let v = self.errv.load();
        let state = v.state;
        if state == TcpState::Closed || v.defer {
            return false;
        }
        if state != TcpState::Listen && !e.seq.between(v.snd_una, v.snd_max) {
            mib.inc(LINUX_MIB_OUTOFWINDOWICMPS);
            return false;
        }
        if let Some(mtu) = e.mtu {
            if state != TcpState::Listen && self.accept_pmtu(mtu) {
                b.defer_mtu(deferred::MTU, mtu);
            }
            return false;
        }
        b.defer_err(deferred::ERR, e.err as i32);
        matches!(state, TcpState::SynSent | TcpState::SynReceived)
    }
}
