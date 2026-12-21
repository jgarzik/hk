//! Dual-stack AF_INET6 TCP sockets (RFC 9293; Linux `net/ipv6/tcp_ipv6.c`).
//!
//! Native IPv6 connections drive `net::tcp::cb::TcpCb` (full RFC 9293 state
//! machine, CUBIC, SACK, timestamps, window scaling, RTO/keepalive/delack)
//! over `net::ipv6::ip6_output` with IPv6 pseudo-header checksums.
//!
//! When `IPV6_V6ONLY == 0`, binding `[::]:P` also binds a shadow IPv4
//! `TcpSock` on `0.0.0.0:P` (enforcing Linux `bhash` port-conflict rules and
//! forwarding wakeups locklessly via `Sock::set_wake_peer`), so IPv4 clients
//! accepted on `[::]:P` and `connect(::ffff:a.b.c.d, P)` work seamlessly with
//! `sockaddr_in6` IPv4-mapped addresses.
//!
//! ## Locking (thread context only; see `doc/LOCKING.md`)
//!
//! `Tcp6Sock.op` (sleeping `sync::Mutex<()>`, syscall serialization) ->
//! `Tcp6Sock.inner` (`spin::Mutex`, never held across sleep, transmit, or
//! uaccess). `TCP6_TABLE` (`spin::Mutex`) is an independent leaf never nested
//! with `Tcp6Sock.inner`.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};

use crate::io::poll::{
    POLLERR, POLLHUP, POLLIN, POLLOUT, POLLPRI, POLLRDHUP, POLLRDNORM, POLLWRBAND, POLLWRNORM,
};
use crate::mm::page_alloc::Gfp;
use crate::net::NetNamespace;
use crate::net::af_inet::IPPROTO_TCP;
use crate::net::af_inet6::{
    Inet6, SOL_IPV6, encode_sin4, encode_sin6, ip6f, parse_sin6, parse_sin6_or_unspec, sin4_to_sin6,
};
use crate::net::csum::{csum_view, finish};
use crate::net::dev;
use crate::net::icmpv6::Icmp6Err;
use crate::net::inet6::ifaddr::ipv6_chk_addr;
use crate::net::inet6::route::{Flowi6, Rt6Info, ip6_route_output};
use crate::net::ipv4::Ipv4Addr;
use crate::net::ipv6::{self, IPV6_HLEN, Ipv6Addr, NEXTHDR_TCP, pseudo_header_checksum};
use crate::net::mib::*;
use crate::net::msg::{
    MSG_DONTWAIT, MSG_MORE, MSG_OOB, MSG_PEEK, MSG_TRUNC, MSG_WAITALL, RecvMsg, SendMsg,
};
use crate::net::skb::SkBuff;
use crate::net::sock::{RCV_SHUTDOWN, SEND_SHUTDOWN, SHUTDOWN_MASK, Sock, sf};
use crate::net::socket::{
    AF_INET6, OptIn, OptOut, ProtoOps, SIOCATMARK, SIOCINQ, SIOCOUTQ, SO_KEEPALIVE, SO_RCVLOWAT,
    SOCK_STREAM, SOL_SOCKET, shut_bits,
};
use crate::net::tcp::cb::{self, Live, Open, Out, Seg, SegIn, TcpCb, TcpState, flags, wake};
use crate::net::tcp::output::{self, HLEN};
use crate::net::tcp::req::{Limits, ReqState, Request};
use crate::net::tcp::timer::now_ms;
use crate::net::tcp::{
    self, TCP_CORK, TCP_DEFER_ACCEPT, TCP_FASTOPEN, TCP_INFO, TCP_KEEPCNT, TCP_KEEPIDLE,
    TCP_KEEPINTVL, TCP_LINGER2, TCP_MAXSEG, TCP_NODELAY, TCP_QUICKACK, TCP_SYNCNT,
    TCP_USER_TIMEOUT, TCP_WINDOW_CLAMP,
};
use crate::sync::spin::Mutex;
use crate::time::timer::ArcTimer;
use crate::util::error::KernelError;
use crate::util::kalloc::{try_arc, try_arc_cyclic};

/// Four-tuple + namespace key for IPv6 TCP connections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tuple6 {
    pub net_id: u64,
    pub laddr: Ipv6Addr,
    pub lport: u16,
    pub raddr: Ipv6Addr,
    pub rport: u16,
}

/// Snapshot entry for `/proc/net/tcp6` and `sock_diag`.
#[derive(Clone, Copy)]
pub struct Tcp6DiagRow {
    pub laddr: Ipv6Addr,
    pub lport: u16,
    pub raddr: Ipv6Addr,
    pub rport: u16,
    pub state: u8,
    pub txq: usize,
    pub rxq: usize,
    pub uid: u32,
    pub ino: u64,
}

/// Entry in the IPv6 TCP bind table (`TCP6_TABLE.bound`) so bind conflict
/// checking and port reservation happen atomically under `TCP6_TABLE` without
/// ever nesting `Tcp6Sock.inner`.
struct BoundEntry6 {
    net_id: u64,
    laddr: Ipv6Addr,
    lport: u16,
    reuseaddr: bool,
    reuseport: bool,
    listening: bool,
    sk: Weak<Tcp6Sock>,
}

/// Global table of IPv6 TCP listeners and active connections (leaf `spin::Mutex`).
struct Tcp6Tables {
    listeners: Vec<Weak<Tcp6Sock>>,
    conns: Vec<Weak<Tcp6Sock>>,
    /// Bound/listening/connected port reservations (Linux `bhash` analogue).
    bound: Vec<BoundEntry6>,
    /// Orphaned sockets finishing graceful FIN/ACK teardown after userspace close().
    orphans: Vec<Arc<Tcp6Sock>>,
}

impl Tcp6Tables {
    const fn new() -> Self {
        Self {
            listeners: Vec::new(),
            conns: Vec::new(),
            bound: Vec::new(),
            orphans: Vec::new(),
        }
    }
}

static TCP6_TABLE: Mutex<Tcp6Tables> = Mutex::new(Tcp6Tables::new());
static PORT6_ROVER: AtomicU16 = AtomicU16::new(32768);

fn bound_conflict(
    entries: &[BoundEntry6],
    net_id: u64,
    laddr: Ipv6Addr,
    port: u16,
    reuseaddr: bool,
    reuseport: bool,
    self_ptr: *const Tcp6Sock,
) -> bool {
    let reuse = reuseaddr || reuseport;
    for e in entries {
        if e.sk.strong_count() == 0 || e.sk.as_ptr() == self_ptr {
            continue;
        }
        if e.net_id != net_id || e.lport != port {
            continue;
        }
        let addr_overlap = laddr.is_unspecified() || e.laddr.is_unspecified() || e.laddr == laddr;
        if !addr_overlap {
            continue;
        }
        let other_reuse = e.reuseaddr || e.reuseport;
        if reuse && other_reuse && !e.listening {
            continue;
        }
        if reuseport && e.reuseport && e.listening {
            continue;
        }
        return true;
    }
    false
}

/// Atomically check port availability (or allocate an ephemeral port if
/// `req_port == 0`) and insert the reservation into `TCP6_TABLE.bound`.
fn tcp6_try_bind(
    s: &Arc<Tcp6Sock>,
    net: &NetNamespace,
    laddr: Ipv6Addr,
    req_port: u16,
    reuseaddr: bool,
    reuseport: bool,
) -> Result<u16, KernelError> {
    let self_ptr = Arc::as_ptr(s);
    let mut t = TCP6_TABLE.lock();
    t.bound.retain(|e| e.sk.strong_count() > 0);
    let port = if req_port != 0 {
        if bound_conflict(
            &t.bound, net.id, laddr, req_port, reuseaddr, reuseport, self_ptr,
        ) {
            return Err(KernelError::AddressInUse);
        }
        req_port
    } else {
        let (lo, hi) = net.port_range.get();
        let span = u32::from(hi.saturating_sub(lo)).saturating_add(1);
        let start = PORT6_ROVER.fetch_add(1, Ordering::Relaxed);
        let mut chosen = None;
        for i in 0..span {
            let p = lo + ((u32::from(start).wrapping_add(i)) % span) as u16;
            if !bound_conflict(&t.bound, net.id, laddr, p, false, false, self_ptr) {
                chosen = Some(p);
                break;
            }
        }
        chosen.ok_or(KernelError::AddressNotAvailable)?
    };
    if let Some(existing) = t.bound.iter_mut().find(|e| e.sk.as_ptr() == self_ptr) {
        existing.laddr = laddr;
        existing.lport = port;
        existing.reuseaddr = reuseaddr;
        existing.reuseport = reuseport;
    } else {
        crate::util::kalloc::with_gfp(Gfp::ATOMIC, || t.bound.try_reserve(1))
            .map_err(|_| KernelError::OutOfMemory)?;
        t.bound.push(BoundEntry6 {
            net_id: net.id,
            laddr,
            lport: port,
            reuseaddr,
            reuseport,
            listening: false,
            sk: Arc::downgrade(s),
        });
    }
    Ok(port)
}

fn tcp6_mark_listening(ptr: *const Tcp6Sock) {
    let mut t = TCP6_TABLE.lock();
    if let Some(e) = t.bound.iter_mut().find(|e| e.sk.as_ptr() == ptr) {
        e.listening = true;
    }
}

fn tcp6_add_listener(s: &Arc<Tcp6Sock>) {
    let mut t = TCP6_TABLE.lock();
    t.listeners.retain(|w| w.strong_count() > 0);
    if !t.listeners.iter().any(|w| w.as_ptr() == Arc::as_ptr(s)) {
        crate::util::kalloc::with_gfp(Gfp::ATOMIC, || {
            if t.listeners.try_reserve(1).is_ok() {
                t.listeners.push(Arc::downgrade(s));
            }
        });
    }
}

fn tcp6_add_conn(s: &Arc<Tcp6Sock>) {
    let mut t = TCP6_TABLE.lock();
    t.conns.retain(|w| w.strong_count() > 0);
    if !t.conns.iter().any(|w| w.as_ptr() == Arc::as_ptr(s)) {
        crate::util::kalloc::with_gfp(Gfp::ATOMIC, || {
            if t.conns.try_reserve(1).is_ok() {
                t.conns.push(Arc::downgrade(s));
            }
        });
    }
}

fn tcp6_add_orphan(s: Arc<Tcp6Sock>) {
    let mut t = TCP6_TABLE.lock();
    if t.orphans.len() < 256
        && !t
            .orphans
            .iter()
            .any(|o| core::ptr::eq(Arc::as_ptr(o), Arc::as_ptr(&s)))
    {
        crate::util::kalloc::with_gfp(Gfp::ATOMIC, || {
            if t.orphans.try_reserve(1).is_ok() {
                t.orphans.push(s);
            }
        });
    }
}

fn tcp6_remove(ptr: *const Tcp6Sock) {
    let removed = {
        let mut t = TCP6_TABLE.lock();
        t.listeners
            .retain(|w| w.strong_count() > 0 && w.as_ptr() != ptr);
        t.conns
            .retain(|w| w.strong_count() > 0 && w.as_ptr() != ptr);
        t.bound
            .retain(|e| e.sk.strong_count() > 0 && e.sk.as_ptr() != ptr);
        t.orphans
            .iter()
            .position(|o| core::ptr::eq(Arc::as_ptr(o), ptr))
            .map(|i| t.orphans.swap_remove(i))
    };
    drop(removed);
}

fn tcp6_find_conn(
    net_id: u64,
    laddr: Ipv6Addr,
    lport: u16,
    raddr: Ipv6Addr,
    rport: u16,
) -> Option<Arc<Tcp6Sock>> {
    let list: Vec<Arc<Tcp6Sock>> = {
        let t = TCP6_TABLE.lock();
        crate::util::kalloc::with_gfp(Gfp::ATOMIC, || {
            t.conns.iter().filter_map(Weak::upgrade).collect()
        })
    };
    for s in list {
        let hit = {
            let g = s.inner.lock();
            s.sk.net.id == net_id
                && g.lport == lport
                && g.rport == rport
                && g.laddr == laddr
                && g.raddr == raddr
                && g.cb.state != TcpState::Closed
        };
        if hit {
            return Some(s);
        }
    }
    None
}

fn tcp6_find_listener(
    net_id: u64,
    daddr: Ipv6Addr,
    dport: u16,
    ifindex: u32,
) -> Option<Arc<Tcp6Sock>> {
    let list: Vec<Arc<Tcp6Sock>> = {
        let t = TCP6_TABLE.lock();
        crate::util::kalloc::with_gfp(Gfp::ATOMIC, || {
            t.listeners.iter().filter_map(Weak::upgrade).collect()
        })
    };
    let mut best: Option<(i32, Arc<Tcp6Sock>)> = None;
    for s in list {
        if s.sk.net.id != net_id {
            continue;
        }
        let g = s.inner.lock();
        if g.cb.state != TcpState::Listen || g.lport != dport {
            continue;
        }
        if !g.laddr.is_unspecified() && g.laddr != daddr {
            continue;
        }
        let bound_if = s.sk.bound_dev_if();
        if bound_if != 0 && bound_if != ifindex {
            continue;
        }
        let mut score = 1i32;
        if !g.laddr.is_unspecified() {
            score += 2;
        }
        if bound_if != 0 {
            score += 4;
        }
        if best.as_ref().is_none_or(|(b, _)| score > *b) {
            best = Some((score, s.clone()));
        }
    }
    best.map(|(_, s)| s)
}

/// Snapshot all IPv6 TCP sockets in `net` for `/proc/net/tcp6` and `sock_diag`.
pub fn snapshot_diag(net: &NetNamespace) -> Vec<Tcp6DiagRow> {
    let all: Vec<Arc<Tcp6Sock>> = {
        let t = TCP6_TABLE.lock();
        crate::util::kalloc::with_gfp(Gfp::ATOMIC, || {
            t.listeners
                .iter()
                .chain(t.conns.iter())
                .filter_map(Weak::upgrade)
                .collect()
        })
    };
    let mut rows = Vec::new();
    for s in all {
        if s.sk.net.id != net.id {
            continue;
        }
        let row = {
            let g = s.inner.lock();
            if g.cb.state == TcpState::Closed {
                None
            } else {
                Some(Tcp6DiagRow {
                    laddr: g.laddr,
                    lport: g.lport,
                    raddr: g.raddr,
                    rport: g.rport,
                    state: g.cb.state.linux(),
                    txq: g.cb.sndq_len(),
                    rxq: g.cb.rcvq_len(),
                    uid: s.sk.cred.euid,
                    ino: s.sk.ino.load(Ordering::Relaxed),
                })
            }
        };
        if let Some(row) = row {
            rows.push(row);
        }
    }
    rows
}

/// Pending SYN-RECV half-open request on a `Tcp6Sock` listener.
struct PendingReq6 {
    laddr: Ipv6Addr,
    lport: u16,
    raddr: Ipv6Addr,
    rport: u16,
    scope_id: u32,
    req: Request,
    st: ReqState,
    retries: u32,
    expires_ms: u64,
}

fn next_pending_due(pending: &[PendingReq6]) -> Option<u64> {
    pending.iter().map(|p| p.expires_ms).min()
}

struct Tcp6Inner {
    cb: Box<TcpCb>,
    laddr: Ipv6Addr,
    lport: u16,
    raddr: Ipv6Addr,
    rport: u16,
    scope_id: u32,
    bound: bool,
    backlog: usize,
    pending: Vec<PendingReq6>,
    acceptq: VecDeque<Arc<dyn ProtoOps>>,
    /// Dual-stack IPv4 shadow listener (bound on `0.0.0.0:lport` when `!v6only`).
    v4_listener: Option<Arc<dyn ProtoOps>>,
    /// Dual-stack IPv4 delegated connection (`connect(::ffff:a.b.c.d)`).
    v4_conn: Option<Arc<dyn ProtoOps>>,
    /// Deferred timer deadline in ms.
    timer_due: Option<u64>,
}

/// Dual-stack `AF_INET6` `SOCK_STREAM` socket.
pub struct Tcp6Sock {
    pub sk: Sock,
    pub inet6: Inet6,
    op: crate::sync::Mutex<()>,
    inner: Mutex<Tcp6Inner>,
    timer: ArcTimer<Tcp6Sock>,
    me: Weak<Tcp6Sock>,
    inuse_counted: AtomicBool,
    cached_mtu: AtomicU32,
}

/// Wrapper around an accepted IPv4 `TcpSock` returned from a dual-stack `[::]`
/// listener so `getsockname`/`getpeername` report `::ffff:a.b.c.d` `sockaddr_in6`.
struct MappedTcp6Sock {
    inner: Arc<dyn ProtoOps>,
    inet6: Inet6,
}

impl ProtoOps for MappedTcp6Sock {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn sk(&self) -> &Sock {
        self.inner.sk()
    }

    fn release(&self) {
        self.inet6.release_mc(&self.inner.sk().net);
        self.inner.release();
    }

    fn getname(&self, peer: bool) -> Result<Vec<u8>, KernelError> {
        let sin4 = self.inner.getname(peer)?;
        Ok(sin4_to_sin6(&sin4))
    }

    fn poll(&self) -> u16 {
        self.inner.poll()
    }

    fn ioctl(&self, cmd: u32, arg: u64) -> Result<i64, KernelError> {
        self.inner.ioctl(cmd, arg)
    }

    fn shutdown(&self, how: i32) -> Result<(), KernelError> {
        self.inner.shutdown(how)
    }

    fn setsockopt(&self, level: i32, opt: i32, v: OptIn) -> Option<Result<(), KernelError>> {
        if level == SOL_IPV6 {
            return Some(self.inet6.setsockopt(self.inner.sk(), opt, v, true));
        }
        self.inner.setsockopt(level, opt, v)
    }

    fn getsockopt(&self, level: i32, opt: i32) -> Option<Result<OptOut, KernelError>> {
        if level == SOL_IPV6 {
            return Some(self.inet6.getsockopt(opt, None));
        }
        self.inner.getsockopt(level, opt)
    }

    fn sendmsg(&self, m: &mut SendMsg<'_>, flags: i32) -> Result<usize, KernelError> {
        self.inner.sendmsg(m, flags)
    }

    fn recvmsg(&self, m: &mut RecvMsg<'_>, flags: i32) -> Result<usize, KernelError> {
        self.inner.recvmsg(m, flags)
    }

    fn sigpipe(&self) -> bool {
        true
    }
}

/// Create a new `AF_INET6` `SOCK_STREAM` socket.
pub fn create() -> Result<Arc<dyn ProtoOps>, KernelError> {
    Ok(create_tcp6_arc()?)
}

impl Drop for Tcp6Sock {
    fn drop(&mut self) {
        if self.inuse_counted.swap(false, Ordering::AcqRel) {
            self.sk.net.mib.inuse_add(INUSE_TCP6, false);
        }
    }
}

impl Tcp6Sock {
    fn timer_fire(s: Arc<Tcp6Sock>) {
        s.on_timer();
    }

    fn arm_timer(&self, due_ms: Option<u64>) {
        match due_ms {
            Some(due) => {
                if let Some(me) = self.me.upgrade() {
                    let now = now_ms();
                    let delay_ms = due.saturating_sub(now).max(1);
                    let at_ns = crate::time::monotonic_ns().saturating_add(delay_ms * 1_000_000);
                    self.timer.reset(&me, at_ns);
                }
            }
            None => {
                self.timer.stop();
            }
        }
    }

    fn on_timer(&self) {
        let now = now_ms();
        let mut resend: Vec<(Seg, Ipv6Addr, u16, Ipv6Addr, u16, u32)> = Vec::new();
        let mut out = Out::default();
        let (is_listen, laddr, lport, raddr, rport, scope_id, due);
        {
            let mut g = self.inner.lock();
            if g.cb.state == TcpState::Closed {
                return;
            }
            if g.cb.state == TcpState::Listen {
                is_listen = true;
                let max_retries = if g.cb.opts.syncnt != 0 {
                    g.cb.opts.syncnt
                } else {
                    g.cb.cfg.synack_retries
                };
                let us = crate::time::monotonic_ns() / 1000;
                let mut i = 0;
                while i < g.pending.len() {
                    if g.pending[i].expires_ms <= now {
                        if g.pending[i].retries >= max_retries {
                            g.pending.swap_remove(i);
                            continue;
                        }
                        g.pending[i].retries += 1;
                        let backoff = (1000u64 << g.pending[i].retries.min(6)).min(120_000);
                        g.pending[i].expires_ms = now.saturating_add(backoff);
                        let p = &mut g.pending[i];
                        let ts = p.st.stamp(&p.req, us);
                        let synack = p.req.synack(ts, None);
                        crate::util::kalloc::with_gfp(Gfp::ATOMIC, || {
                            if resend.try_reserve(1).is_ok() {
                                resend
                                    .push((synack, p.laddr, p.lport, p.raddr, p.rport, p.scope_id));
                            }
                        });
                    }
                    i += 1;
                }
                due = next_pending_due(&g.pending);
                g.timer_due = due;
                laddr = g.laddr;
                lport = g.lport;
                raddr = g.raddr;
                rport = g.rport;
                scope_id = g.scope_id;
            } else {
                is_listen = false;
                g.cb.on_timer(now, &mut out);
                laddr = g.laddr;
                lport = g.lport;
                raddr = g.raddr;
                rport = g.rport;
                scope_id = g.scope_id;
                due = g.cb.next_timer();
                g.timer_due = due;
            }
        }
        if is_listen {
            self.arm_timer(due);
            for (synack, la, lp, ra, rp, sc) in resend {
                if let Some(pkt) = output::build6(&synack, la, lp, ra, rp, Gfp::ATOMIC) {
                    self.transmit_seg(pkt, la, lp, ra, rp, sc);
                }
            }
            return;
        }
        self.apply_out(out, laddr, lport, raddr, rport, scope_id, due);
    }

    fn route6(
        &self,
        saddr: Ipv6Addr,
        daddr: Ipv6Addr,
        scope_id: u32,
    ) -> Result<Rt6Info, KernelError> {
        let oif = if scope_id != 0 {
            scope_id
        } else {
            self.sk.bound_dev_if()
        };
        let fl = Flowi6 {
            saddr,
            daddr,
            oif,
            proto: NEXTHDR_TCP,
            tclass: self.inet6.tclass(),
            mark: self.sk.mark.load(Ordering::Relaxed),
            uid: self.sk.cred.fsuid,
            ..Flowi6::default()
        };
        ip6_route_output(&self.sk.net, &fl)
    }

    fn transmit_seg(
        &self,
        mut skb: Box<SkBuff>,
        laddr: Ipv6Addr,
        lport: u16,
        raddr: Ipv6Addr,
        rport: u16,
        scope_id: u32,
    ) {
        let Ok(rt) = self.route6(laddr, raddr, scope_id) else {
            return;
        };
        self.cached_mtu.store(rt.mtu, Ordering::Relaxed);
        let src = if laddr.is_unspecified() {
            rt.saddr
        } else {
            laddr
        };
        if output::finish_hdr6(&mut skb, src, lport, raddr, rport).is_none() {
            return;
        }
        let hops = self.inet6.unicast_hops(rt.hoplimit);
        let tclass = self.inet6.tclass();
        self.sk.net.mib.tcp.inc(TCP_MIB_OUTSEGS);
        let _ = ipv6::ip6_output(&self.sk.net, &rt, skb, NEXTHDR_TCP, hops, tclass, 0);
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_out(
        &self,
        mut out: Out,
        laddr: Ipv6Addr,
        lport: u16,
        raddr: Ipv6Addr,
        rport: u16,
        scope_id: u32,
        due: Option<u64>,
    ) {
        while let Some(skb) = out.segs.pop_front() {
            self.transmit_seg(skb, laddr, lport, raddr, rport, scope_id);
        }
        if let Some(err) = out.err {
            self.sk.set_err(err);
        }
        if out.shut != 0 {
            self.sk.or_shutdown(out.shut);
        }
        if out.done || out.timewait || self.inner.lock().cb.state == TcpState::Closed {
            tcp6_remove(core::ptr::from_ref(self));
            self.arm_timer(None);
        } else {
            self.arm_timer(due);
        }
        if out.wake & (wake::STATE | wake::FIN) != 0 {
            self.sk.state_change();
        }
        if out.wake & wake::DATA != 0 {
            self.sk.data_ready();
        }
        if out.wake & wake::PRI != 0 {
            self.sk.send_sigurg();
            if out.wake & wake::DATA == 0 {
                self.sk.data_ready();
            }
        }
        if out.wake & wake::SPACE != 0 {
            self.sk.stream_write_space();
        }
        if out.wake & wake::ERR != 0 {
            self.sk.error_report();
        }
    }

    fn v4_delegate(&self) -> Option<Arc<dyn ProtoOps>> {
        self.inner.lock().v4_conn.clone()
    }

    fn deliver_seg(&self, mut skb: Box<SkBuff>, saddr: Ipv6Addr, daddr: Ipv6Addr, ifindex: u32) {
        let Some((seg, doff)) = output::parse_skb(&skb) else {
            return;
        };
        if skb.pull(doff).is_none() {
            return;
        }
        let now = now_ms();
        let state = self.inner.lock().cb.state;
        if state == TcpState::Listen {
            self.handle_listen_seg(&seg, skb, saddr, daddr, ifindex, now);
            return;
        }

        let mut out = Out::default();
        let (laddr, lport, raddr, rport, scope_id, due);
        {
            let mut g = self.inner.lock();
            g.cb.input(&seg, skb, now, &mut out);
            laddr = g.laddr;
            lport = g.lport;
            raddr = g.raddr;
            rport = g.rport;
            scope_id = g.scope_id;
            due = g.cb.next_timer();
            g.timer_due = due;
        }
        self.apply_out(out, laddr, lport, raddr, rport, scope_id, due);
    }

    fn handle_listen_seg(
        &self,
        seg: &SegIn,
        skb: Box<SkBuff>,
        saddr: Ipv6Addr,
        daddr: Ipv6Addr,
        ifindex: u32,
        now: u64,
    ) {
        if seg.has(flags::RST) {
            // Linux tcp_check_req / tcp_v6_rcv: drop matching half-open SYN-RECV request on valid RST.
            let due = {
                let mut g = self.inner.lock();
                let before_len = g.pending.len();
                g.pending.retain(|p| {
                    if p.raddr == saddr
                        && p.rport == seg.sport
                        && p.laddr == daddr
                        && p.lport == seg.dport
                    {
                        let rcv_nxt = p.req.rcv_isn.wrapping_add(1);
                        let wnd_end = rcv_nxt.wrapping_add(p.req.rcv_wnd.max(1));
                        if seg.seq == rcv_nxt || cb::between(seg.seq, p.req.rcv_isn, wnd_end) {
                            return false;
                        }
                    }
                    true
                });
                (g.pending.len() != before_len).then(|| {
                    let d = next_pending_due(&g.pending);
                    g.timer_due = d;
                    d
                })
            };
            if let Some(d) = due {
                self.arm_timer(d);
            }
            return;
        }
        let scope_id = if saddr.needs_scope_id() { ifindex } else { 0 };
        if seg.has(flags::SYN) && !seg.has(flags::ACK) {
            let us = crate::time::monotonic_ns() / 1000;
            // Retransmitted SYN for an existing pending request: resend the same
            // SYN-ACK (preserving ISS) rather than creating a fresh ISS.
            let existing_synack = {
                let mut g = self.inner.lock();
                g.pending
                    .iter_mut()
                    .find(|p| {
                        p.raddr == saddr
                            && p.rport == seg.sport
                            && p.laddr == daddr
                            && p.lport == seg.dport
                    })
                    .map(|p| {
                        let ts = p.st.stamp(&p.req, us);
                        p.req.synack(ts, None)
                    })
            };
            if let Some(synack) = existing_synack {
                if let Some(pkt) =
                    output::build6(&synack, daddr, seg.dport, saddr, seg.sport, Gfp::ATOMIC)
                {
                    self.transmit_seg(pkt, daddr, seg.dport, saddr, seg.sport, scope_id);
                }
                return;
            }

            // New connection request -> send SYN-ACK.
            let Ok(rt) = self.route6(daddr, saddr, scope_id) else {
                return;
            };
            let adv_mss = rt.mtu.saturating_sub((IPV6_HLEN + HLEN) as u32).max(536);
            let iss = crate::random::get_random_u32();
            let ts_off = crate::random::get_random_u32();
            let open = Open {
                iss,
                ts_off,
                mss: adv_mss,
                gso: cb::GsoMax::default(),
            };
            let cfg = tcp::cfg(&self.sk.net);
            let limits = Limits {
                rcvbuf: self.sk.rcvbuf(),
                userlocks: 0,
                window_clamp: 0,
                user_mss: 0,
            };
            let req = Request::new(seg, &open, &cfg, &limits);
            let mut st = ReqState::default();
            let ts = st.stamp(&req, us);
            let synack = req.synack(ts, None);

            let due = {
                let mut g = self.inner.lock();
                if g.cb.state != TcpState::Listen {
                    return;
                }
                let limit = g.backlog.max(16) * 2;
                if g.pending.len() >= limit {
                    // Evict oldest half-open SYN request if queue is saturated.
                    g.pending.remove(0);
                }
                crate::util::kalloc::with_gfp(Gfp::ATOMIC, || {
                    if g.pending.try_reserve(1).is_ok() {
                        g.pending.push(PendingReq6 {
                            laddr: daddr,
                            lport: seg.dport,
                            raddr: saddr,
                            rport: seg.sport,
                            scope_id,
                            req,
                            st,
                            retries: 0,
                            expires_ms: now.saturating_add(1000),
                        });
                    }
                });
                let d = next_pending_due(&g.pending);
                g.timer_due = d;
                d
            };
            self.arm_timer(due);

            if let Some(pkt) =
                output::build6(&synack, daddr, seg.dport, saddr, seg.sport, Gfp::ATOMIC)
            {
                self.transmit_seg(pkt, daddr, seg.dport, saddr, seg.sport, scope_id);
            }
            return;
        }

        if seg.has(flags::ACK) {
            // Complete 3-way handshake if matching a pending request.
            let (matched, listener_opts, listener_due) = {
                let mut g = self.inner.lock();
                let pos = g.pending.iter().position(|p| {
                    p.raddr == saddr
                        && p.rport == seg.sport
                        && p.laddr == daddr
                        && p.lport == seg.dport
                        && seg.ack == p.req.snt_isn.wrapping_add(1)
                });
                let m = pos.map(|i| g.pending.swap_remove(i));
                let d = m.is_some().then(|| {
                    let d = next_pending_due(&g.pending);
                    g.timer_due = d;
                    d
                });
                (m, g.cb.opts, d)
            };
            if let Some(d) = listener_due {
                self.arm_timer(d);
            }
            let Some(p) = matched else {
                // Stray ACK -> send RST.
                let rst = Seg {
                    seq: seg.ack,
                    flags: flags::RST,
                    ..Default::default()
                };
                if let Some(pkt) =
                    output::build6(&rst, daddr, seg.dport, saddr, seg.sport, Gfp::ATOMIC)
                {
                    self.transmit_seg(pkt, daddr, seg.dport, saddr, seg.sport, scope_id);
                }
                return;
            };

            let Ok(child) = self.create_child_arc() else {
                return;
            };
            let child_dyn: Arc<dyn ProtoOps> = child.clone();
            let adv_mss = p.req.adv_mss.max(536);
            let open = Open {
                iss: p.req.snt_isn,
                ts_off: p.req.ts_off,
                mss: adv_mss,
                gso: cb::GsoMax::default(),
            };
            let mut out = Out::default();
            let due;
            {
                let mut cg = child.inner.lock();
                cg.laddr = p.laddr;
                cg.lport = p.lport;
                cg.raddr = p.raddr;
                cg.rport = p.rport;
                cg.scope_id = p.scope_id;
                cg.bound = true;
                cg.cb.opts = listener_opts;
                if !cg.cb.opts.ca_set {
                    cg.cb.opts.ca = self.sk.net.sysctl.tcp_ca.load(Ordering::Relaxed) as usize;
                }
                let ca = cg.cb.opts.ca;
                cg.cb.assign_cc(ca);
                cg.cb.rcvbuf = self.sk.rcvbuf();
                cg.cb.sndbuf = self.sk.sndbuf();
                cg.cb.userlocks = (if self.sk.flag(sf::RCVBUF_LOCK) {
                    crate::net::tcp::buf::RCVBUF_LOCK
                } else {
                    0
                }) | (if self.sk.flag(sf::SNDBUF_LOCK) {
                    crate::net::tcp::buf::SNDBUF_LOCK
                } else {
                    0
                });
                if self.sk.flag(sf::KEEPALIVE) {
                    cg.cb.set_keepalive(true, now);
                }
                let lowat = self.sk.rcvlowat();
                if lowat > 1 {
                    let v = cg.cb.set_rcvlowat(lowat);
                    child.sk.set_rcvlowat(v);
                }
                cg.cb.child_open(&p.req, &p.st, open, seg, now);
                cg.cb.input(seg, skb, now, &mut out);
                due = cg.cb.next_timer();
                cg.timer_due = due;
            }
            tcp6_add_conn(&child);
            child.apply_out(out, p.laddr, p.lport, p.raddr, p.rport, p.scope_id, due);

            let queued = {
                let mut lg = self.inner.lock();
                if lg.cb.state == TcpState::Listen && lg.acceptq.len() < lg.backlog.max(1) {
                    crate::util::kalloc::with_gfp(Gfp::ATOMIC, || {
                        if lg.acceptq.try_reserve(1).is_ok() {
                            lg.acceptq.push_back(child_dyn);
                            true
                        } else {
                            false
                        }
                    })
                } else {
                    false
                }
            };
            if queued {
                self.sk.data_ready();
            } else {
                child.release();
            }
        }
    }

    fn take_ready_child(&self) -> Option<Arc<dyn ProtoOps>> {
        if let Some(c) = self.inner.lock().acceptq.pop_front() {
            return Some(c);
        }
        let v4 = self.inner.lock().v4_listener.clone();
        if let Some(l4) = v4
            && let Ok(child4) = l4.accept(true)
        {
            let inet6 = Inet6::new(&self.sk.net);
            match try_arc(MappedTcp6Sock {
                inner: Arc::clone(&child4),
                inet6,
            }) {
                Ok(w) => return Some(w),
                Err(_) => {
                    child4.release();
                }
            }
        }
        None
    }

    fn has_ready_child(&self) -> bool {
        let (has6, v4) = {
            let g = self.inner.lock();
            (!g.acceptq.is_empty(), g.v4_listener.clone())
        };
        if has6 {
            return true;
        }
        v4.is_some_and(|l4| l4.poll() & (POLLIN | POLLRDNORM) != 0)
    }

    /// Create an accepted child socket inheriting the listener's credentials,
    /// socket flags/buffers, and IPv6 options (Linux `sk_clone_lock`).
    fn create_child_arc(&self) -> Result<Arc<Tcp6Sock>, KernelError> {
        crate::util::kalloc::with_gfp(Gfp::ATOMIC, || {
            let sk = Sock::clone_from(&self.sk);
            let inet6 = Inet6::new(&sk.net);
            inet6.clone_opts(&self.inet6);
            create_tcp6_from_sock(sk, inet6)
        })
    }
}

fn create_tcp6_arc() -> Result<Arc<Tcp6Sock>, KernelError> {
    let net = crate::net::current_net_ns();
    let sk = Sock::new(net.clone(), AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    let rmem = sk.net.sysctl.tcp_rmem[1].load(Ordering::Relaxed).max(1) as u32;
    let wmem = sk.net.sysctl.tcp_wmem[1].load(Ordering::Relaxed).max(1) as u32;
    sk.init_bufs(rmem, wmem);
    let inet6 = Inet6::new(&net);
    create_tcp6_from_sock(sk, inet6)
}

fn create_tcp6_from_sock(sk: Sock, inet6: Inet6) -> Result<Arc<Tcp6Sock>, KernelError> {
    let net = sk.net.clone();
    let live = try_arc(Live::default())?;
    let cfg = tcp::cfg(&net);
    let mut cb = TcpCb::try_new_box(cfg, Arc::clone(&live), Arc::clone(&net.tcp_net))?;
    cb.mib = Some(Arc::clone(&net.mib));
    cb.opts.ca = net.sysctl.tcp_ca.load(Ordering::Relaxed) as usize;
    cb.assign_cc(cb.opts.ca);
    net.mib.inuse_add(INUSE_TCP6, true);

    let sock = try_arc_cyclic(|me| Tcp6Sock {
        sk,
        inet6,
        op: crate::sync::Mutex::new(()),
        inner: Mutex::new(Tcp6Inner {
            cb,
            laddr: Ipv6Addr::UNSPECIFIED,
            lport: 0,
            raddr: Ipv6Addr::UNSPECIFIED,
            rport: 0,
            scope_id: 0,
            bound: false,
            backlog: 0,
            pending: Vec::new(),
            acceptq: VecDeque::new(),
            v4_listener: None,
            v4_conn: None,
            timer_due: None,
        }),
        timer: ArcTimer::new(Tcp6Sock::timer_fire),
        me: me.clone(),
        inuse_counted: AtomicBool::new(true),
        cached_mtu: AtomicU32::new(ipv6::IPV6_MIN_MTU),
    })?;
    Ok(sock)
}

impl ProtoOps for Tcp6Sock {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn sk(&self) -> &Sock {
        &self.sk
    }

    fn release(&self) {
        self.inet6.release_mc(&self.sk.net);
        let (v4l, v4c, acceptq, out, laddr, lport, raddr, rport, scope_id, due, keep_orphan) = {
            let mut g = self.inner.lock();
            let v4l = g.v4_listener.take();
            let v4c = g.v4_conn.take();
            let aq = core::mem::take(&mut g.acceptq);
            g.pending.clear();
            let mut out = Out::default();
            let keep_orphan = if g.cb.state != TcpState::Closed && g.cb.state != TcpState::Listen {
                let (linger_on, linger_secs) = self.sk.linger_opt();
                g.cb.close_start(linger_on && linger_secs == 0, now_ms(), &mut out);
                !out.done && !out.timewait && g.cb.state != TcpState::Closed
            } else {
                g.cb.set_closed(&mut out);
                false
            };
            let due = if keep_orphan { g.cb.next_timer() } else { None };
            g.timer_due = due;
            (
                v4l,
                v4c,
                aq,
                out,
                g.laddr,
                g.lport,
                g.raddr,
                g.rport,
                g.scope_id,
                due,
                keep_orphan,
            )
        };
        if keep_orphan && let Some(me) = self.me.upgrade() {
            tcp6_add_orphan(me);
            // Re-check state in case deliver_seg closed us concurrently before
            // orphan insertion, preventing a permanent Closed orphan leak.
            if self.inner.lock().cb.state == TcpState::Closed {
                tcp6_remove(core::ptr::from_ref(self));
            }
        } else {
            tcp6_remove(core::ptr::from_ref(self));
        }
        self.apply_out(out, laddr, lport, raddr, rport, scope_id, due);
        if let Some(s) = v4l {
            s.release();
        }
        if let Some(s) = v4c {
            s.release();
        }
        for c in acceptq {
            c.release();
        }
        self.sk.state_change();
        dev::netif_rx_flush_local();
    }

    fn bind(&self, addr: &[u8]) -> Result<(), KernelError> {
        let _op = self.op.lock();
        let sa = parse_sin6(addr)?;
        if self.inner.lock().bound {
            return Err(KernelError::InvalidArgument);
        }

        // IPv4-mapped bind (`::ffff:a.b.c.d`): forbidden if IPV6_V6ONLY is set.
        if let Some(v4) = sa.addr.to_ipv4_mapped() {
            if self.inet6.v6only() {
                return Err(KernelError::InvalidArgument);
            }
            let s4 = tcp::create()?;
            propagate_v4_opts(&self.sk, &*s4);
            if let Some(me) = self.me.upgrade() {
                let p: Arc<dyn ProtoOps> = me;
                s4.sk().set_wake_peer(Arc::downgrade(&p));
            }
            s4.bind(&encode_sin4(v4, sa.port))?;
            let bound_name = s4.getname(false)?;
            let bound_port = u16::from_be_bytes([bound_name[2], bound_name[3]]);
            let mut g = self.inner.lock();
            g.laddr = sa.addr;
            g.lport = bound_port;
            g.bound = true;
            g.v4_listener = Some(s4);
            return Ok(());
        }

        // Link-local bind requires a valid scope_id.
        let mut scope_id = sa.scope_id;
        if sa.addr.needs_scope_id() {
            if scope_id == 0 {
                return Err(KernelError::InvalidArgument);
            }
            if self.sk.net.dev_get_by_index(scope_id).is_none() {
                return Err(KernelError::NoDevice);
            }
        } else {
            scope_id = 0;
        }

        if !sa.addr.is_unspecified()
            && !self.inet6.flag(ip6f::FREEBIND)
            && !self.inet6.flag(ip6f::TRANSPARENT)
        {
            let dev = (scope_id != 0)
                .then(|| self.sk.net.dev_get_by_index(scope_id))
                .flatten();
            if !ipv6_chk_addr(&self.sk.net, sa.addr, dev.as_deref(), false) {
                return Err(KernelError::AddressNotAvailable);
            }
        }

        // Dual-stack wildcard `[::]:P` with `!v6only`: also bind a shadow IPv4 socket
        // on `0.0.0.0:P` so IPv4 port conflicts and IPv4 accept work transparently.
        let Some(me) = self.me.upgrade() else {
            return Err(KernelError::InvalidArgument);
        };
        let reuseaddr = self.sk.flag(sf::REUSEADDR);
        let reuseport = self.sk.flag(sf::REUSEPORT);
        let mut shadow_v4: Option<Arc<dyn ProtoOps>> = None;
        let port = if sa.addr.is_unspecified() && !self.inet6.v6only() {
            let s4 = tcp::create()?;
            propagate_v4_opts(&self.sk, &*s4);
            let p_dyn: Arc<dyn ProtoOps> = me.clone();
            s4.sk().set_wake_peer(Arc::downgrade(&p_dyn));
            s4.bind(&encode_sin4(Ipv4Addr(0), sa.port))?;
            let bound_name = s4.getname(false)?;
            let p = u16::from_be_bytes([bound_name[2], bound_name[3]]);
            match tcp6_try_bind(&me, &self.sk.net, sa.addr, p, reuseaddr, reuseport) {
                Ok(reserved) => {
                    shadow_v4 = Some(s4);
                    reserved
                }
                Err(e) => {
                    s4.release();
                    return Err(e);
                }
            }
        } else {
            tcp6_try_bind(&me, &self.sk.net, sa.addr, sa.port, reuseaddr, reuseport)?
        };

        {
            let mut g = self.inner.lock();
            g.laddr = sa.addr;
            g.lport = port;
            g.scope_id = scope_id;
            g.bound = true;
            g.v4_listener = shadow_v4;
        }
        Ok(())
    }

    fn listen(&self, backlog: i32) -> Result<(), KernelError> {
        let _op = self.op.lock();
        let somax = self.sk.net.sysctl.somaxconn.load(Ordering::Relaxed).max(1) as usize;
        let bl = if backlog <= 0 {
            1
        } else {
            (backlog as usize).min(somax)
        };

        let (state, already_bound, has_v4_conn, existing_v4_l) = {
            let g = self.inner.lock();
            (
                g.cb.state,
                g.bound,
                g.v4_conn.is_some(),
                g.v4_listener.clone(),
            )
        };
        // Linux inet_listen: only CLOSE or LISTEN sockets may call listen().
        if has_v4_conn || !matches!(state, TcpState::Closed | TcpState::Listen) {
            return Err(KernelError::InvalidArgument);
        }

        // Auto-bind outside `self.inner` so we never nest `self.inner` -> `TCP6_TABLE`.
        let Some(me) = self.me.upgrade() else {
            return Err(KernelError::InvalidArgument);
        };
        let mut new_v4_l: Option<Arc<dyn ProtoOps>> = None;
        let mut auto_port = 0u16;
        if !already_bound {
            let reuseaddr = self.sk.flag(sf::REUSEADDR);
            let reuseport = self.sk.flag(sf::REUSEPORT);
            if !self.inet6.v6only() {
                let s4 = tcp::create()?;
                propagate_v4_opts(&self.sk, &*s4);
                let p_dyn: Arc<dyn ProtoOps> = me.clone();
                s4.sk().set_wake_peer(Arc::downgrade(&p_dyn));
                s4.bind(&encode_sin4(Ipv4Addr(0), 0))?;
                let bn = s4.getname(false)?;
                let p = u16::from_be_bytes([bn[2], bn[3]]);
                match tcp6_try_bind(
                    &me,
                    &self.sk.net,
                    Ipv6Addr::UNSPECIFIED,
                    p,
                    reuseaddr,
                    reuseport,
                ) {
                    Ok(reserved) => {
                        auto_port = reserved;
                        new_v4_l = Some(s4);
                    }
                    Err(e) => {
                        s4.release();
                        return Err(e);
                    }
                }
            } else {
                auto_port = tcp6_try_bind(
                    &me,
                    &self.sk.net,
                    Ipv6Addr::UNSPECIFIED,
                    0,
                    reuseaddr,
                    reuseport,
                )?;
            }
        }

        let v4_l = existing_v4_l.or_else(|| new_v4_l.clone());
        if let Some(ref l4) = v4_l
            && let Err(e) = l4.listen(backlog)
        {
            if !already_bound {
                tcp6_remove(Arc::as_ptr(&me));
            }
            if let Some(s4) = new_v4_l {
                s4.release();
            }
            return Err(e);
        }

        {
            let mut g = self.inner.lock();
            if !g.bound {
                g.lport = auto_port;
                g.bound = true;
                if g.v4_listener.is_none() {
                    g.v4_listener = new_v4_l;
                }
            }
            g.backlog = bl;
            g.cb.state = TcpState::Listen;
        }
        self.sk.set_flag(sf::ACCEPTCONN, true);
        tcp6_mark_listening(Arc::as_ptr(&me));
        tcp6_add_listener(&me);
        Ok(())
    }

    fn accept(&self, nonblock: bool) -> Result<Arc<dyn ProtoOps>, KernelError> {
        if self.inner.lock().cb.state != TcpState::Listen {
            return Err(KernelError::InvalidArgument);
        }
        let mut timeo = self.sk.rcv_timeo(nonblock);
        loop {
            if let Some(child) = self.take_ready_child() {
                return Ok(child);
            }
            if self.inner.lock().cb.state != TcpState::Listen {
                return Err(KernelError::InvalidArgument);
            }
            timeo = self.sk.wait(timeo, || {
                self.has_ready_child() || self.inner.lock().cb.state != TcpState::Listen
            })?;
        }
    }

    fn connect(&self, addr: &[u8], nonblock: bool) -> Result<(), KernelError> {
        let _op = self.op.lock();
        let Some(sa) = parse_sin6_or_unspec(addr)? else {
            return Err(KernelError::InvalidArgument);
        };
        if sa.port == 0 {
            return Err(KernelError::InvalidArgument);
        }

        // Dual-stack connect to IPv4-mapped `::ffff:a.b.c.d`.
        if let Some(v4) = sa.addr.to_ipv4_mapped() {
            if self.inet6.v6only() {
                return Err(KernelError::NetworkUnreachable);
            }
            let (existing_conn, existing_listener, was_bound, la, lp) = {
                let mut g = self.inner.lock();
                (
                    g.v4_conn.clone(),
                    g.v4_listener.take(),
                    g.bound,
                    g.laddr,
                    g.lport,
                )
            };
            let (s4, is_new, reused_listener) = if let Some(s) = existing_conn {
                (s, false, false)
            } else if let Some(s) = existing_listener {
                // Reuse the IPv4 shadow socket bound by bind() instead of creating a duplicate.
                propagate_v4_opts(&self.sk, &*s);
                (s, false, true)
            } else {
                let s = tcp::create()?;
                propagate_v4_opts(&self.sk, &*s);
                if let Some(me) = self.me.upgrade() {
                    let p: Arc<dyn ProtoOps> = me;
                    s.sk().set_wake_peer(Arc::downgrade(&p));
                }
                if was_bound {
                    if let Some(lv4) = la.to_ipv4_mapped() {
                        if let Err(e) = s.bind(&encode_sin4(lv4, lp)) {
                            s.release();
                            return Err(e);
                        }
                    } else if la.is_unspecified()
                        && lp != 0
                        && let Err(e) = s.bind(&encode_sin4(Ipv4Addr(0), lp))
                    {
                        s.release();
                        return Err(e);
                    }
                }
                (s, true, false)
            };
            let res = s4.connect(&encode_sin4(v4, sa.port), nonblock);
            match res {
                Ok(()) | Err(KernelError::InProgress) | Err(KernelError::AlreadyInProgress) => {
                    self.inner.lock().v4_conn = Some(s4);
                    return res;
                }
                Err(e) => {
                    if reused_listener {
                        self.inner.lock().v4_listener = Some(s4);
                    } else if is_new {
                        s4.release();
                    }
                    return Err(e);
                }
            }
        }

        // Check existing connection state.
        {
            let g = self.inner.lock();
            match g.cb.state {
                TcpState::Established => return Err(KernelError::AlreadyConnected),
                TcpState::SynSent | TcpState::SynReceived => {
                    return Err(KernelError::AlreadyInProgress);
                }
                TcpState::Listen => return Err(KernelError::OperationNotSupported),
                _ => {}
            }
        }

        let daddr = if sa.addr.is_unspecified() {
            Ipv6Addr::LOOPBACK
        } else {
            sa.addr
        };
        let scope_id = if daddr.needs_scope_id() {
            if sa.scope_id == 0 {
                return Err(KernelError::InvalidArgument);
            }
            sa.scope_id
        } else {
            0
        };

        let cur_laddr = self.inner.lock().laddr;
        let rt = self.route6(cur_laddr, daddr, scope_id)?;
        let laddr = if cur_laddr.is_unspecified() {
            rt.saddr
        } else {
            cur_laddr
        };
        if laddr.is_unspecified() {
            return Err(KernelError::NetworkUnreachable);
        }
        let lport = {
            let p = self.inner.lock().lport;
            if p != 0 {
                p
            } else if let Some(me) = self.me.upgrade() {
                tcp6_try_bind(
                    &me,
                    &self.sk.net,
                    laddr,
                    0,
                    self.sk.flag(sf::REUSEADDR),
                    self.sk.flag(sf::REUSEPORT),
                )?
            } else {
                return Err(KernelError::InvalidArgument);
            }
        };

        let adv_mss = rt.mtu.saturating_sub((IPV6_HLEN + HLEN) as u32).max(536);
        let open = Open {
            iss: crate::random::get_random_u32(),
            ts_off: crate::random::get_random_u32(),
            mss: adv_mss,
            gso: cb::GsoMax::default(),
        };

        let mut out = Out::default();
        let due;
        {
            let mut g = self.inner.lock();
            g.laddr = laddr;
            g.lport = lport;
            g.raddr = daddr;
            g.rport = sa.port;
            g.scope_id = scope_id;
            g.bound = true;
            g.cb.connect(open, now_ms(), &mut out);
            due = g.cb.next_timer();
            g.timer_due = due;
        }
        if let Some(me) = self.me.upgrade() {
            tcp6_add_conn(&me);
        }
        self.apply_out(out, laddr, lport, daddr, sa.port, scope_id, due);
        dev::netif_rx_flush_local();

        if nonblock {
            let st = self.inner.lock().cb.state;
            if st == TcpState::Established {
                return Ok(());
            }
            return Err(KernelError::InProgress);
        }

        let mut timeo = self.sk.snd_timeo(false);
        while matches!(
            self.inner.lock().cb.state,
            TcpState::SynSent | TcpState::SynReceived
        ) {
            timeo = self.sk.wait(timeo, || {
                !matches!(
                    self.inner.lock().cb.state,
                    TcpState::SynSent | TcpState::SynReceived
                )
            })?;
        }
        if let Some(err) = self.sk.take_err() {
            return Err(err);
        }
        let st = self.inner.lock().cb.state;
        if st == TcpState::Established || st == TcpState::CloseWait {
            Ok(())
        } else {
            Err(KernelError::ConnectionRefused)
        }
    }

    fn getname(&self, peer: bool) -> Result<Vec<u8>, KernelError> {
        if let Some(s4) = self.v4_delegate() {
            let sin4 = s4.getname(peer)?;
            return Ok(sin4_to_sin6(&sin4));
        }
        let (addr, port, scope) = {
            let g = self.inner.lock();
            if peer {
                if g.cb.state == TcpState::Closed || g.cb.state == TcpState::Listen || g.rport == 0
                {
                    return Err(KernelError::NotConnected);
                }
                let scope = if g.raddr.needs_scope_id() {
                    g.scope_id
                } else {
                    0
                };
                (g.raddr, g.rport, scope)
            } else {
                let scope = if g.laddr.needs_scope_id() {
                    g.scope_id
                } else {
                    0
                };
                (g.laddr, g.lport, scope)
            }
        };
        Ok(encode_sin6(addr, port, 0, scope))
    }

    fn poll(&self) -> u16 {
        if let Some(s4) = self.v4_delegate() {
            return s4.poll();
        }
        let oobinline = self.sk.flag(sf::OOBINLINE);
        let (state, readable, urg_valid, writable, shut, has_err) = {
            let g = self.inner.lock();
            (
                g.cb.state,
                g.cb.readable_non_oob(oobinline) > 0,
                g.cb.has_urg_valid(),
                g.cb.writable(),
                self.sk.shutdown(),
                self.sk.has_err(),
            )
        };
        if state == TcpState::Listen {
            return if self.has_ready_child() {
                POLLIN | POLLRDNORM
            } else {
                0
            };
        }
        let mut mask = 0u16;
        if has_err {
            mask |= POLLERR;
        }
        if shut == SHUTDOWN_MASK || state == TcpState::Closed {
            mask |= POLLHUP;
        }
        if shut & RCV_SHUTDOWN != 0 {
            mask |= POLLIN | POLLRDNORM | POLLRDHUP;
        }
        if readable {
            mask |= POLLIN | POLLRDNORM;
        }
        if urg_valid {
            mask |= POLLPRI;
        }
        if matches!(state, TcpState::Established | TcpState::CloseWait)
            && writable
            && shut & SEND_SHUTDOWN == 0
        {
            mask |= POLLOUT | POLLWRNORM | POLLWRBAND;
        }
        mask
    }

    fn ioctl(&self, cmd: u32, arg: u64) -> Result<i64, KernelError> {
        if let Some(s4) = self.v4_delegate() {
            return s4.ioctl(cmd, arg);
        }
        match cmd {
            SIOCINQ => {
                let n = self.inner.lock().cb.rcvq_len().min(i32::MAX as usize) as i32;
                crate::uaccess::put_user(arg, n)?;
                Ok(0)
            }
            SIOCOUTQ => {
                let n = self.inner.lock().cb.sndq_len().min(i32::MAX as usize) as i32;
                crate::uaccess::put_user(arg, n)?;
                Ok(0)
            }
            SIOCATMARK => {
                let n = i32::from(self.inner.lock().cb.at_urg_mark());
                crate::uaccess::put_user(arg, n)?;
                Ok(0)
            }
            _ => Err(KernelError::NotTty),
        }
    }

    fn shutdown(&self, how: i32) -> Result<(), KernelError> {
        if let Some(s4) = self.v4_delegate() {
            return s4.shutdown(how);
        }
        let bits = shut_bits(how)?;
        let mut out = Out::default();
        let (laddr, lport, raddr, rport, scope_id, due);
        {
            let mut g = self.inner.lock();
            if matches!(g.cb.state, TcpState::Closed | TcpState::Listen) {
                return Err(KernelError::NotConnected);
            }
            self.sk.or_shutdown(bits);
            if bits & SEND_SHUTDOWN != 0 {
                g.cb.shutdown_wr(now_ms(), &mut out);
            }
            laddr = g.laddr;
            lport = g.lport;
            raddr = g.raddr;
            rport = g.rport;
            scope_id = g.scope_id;
            due = g.cb.next_timer();
            g.timer_due = due;
        }
        if bits & SEND_SHUTDOWN != 0 {
            self.apply_out(out, laddr, lport, raddr, rport, scope_id, due);
            dev::netif_rx_flush_local();
        }
        self.sk.state_change();
        Ok(())
    }

    fn setsockopt(&self, level: i32, opt: i32, v: OptIn) -> Option<Result<(), KernelError>> {
        if let Some(s4) = self.v4_delegate()
            && level != SOL_IPV6
        {
            if level == SOL_SOCKET {
                let r = s4
                    .setsockopt(level, opt, v)
                    .unwrap_or_else(|| crate::net::socket::sock_setsockopt(&*s4, opt, v));
                if r.is_ok() {
                    let _ = crate::net::socket::sock_setsockopt(self, opt, v);
                }
                return Some(r);
            }
            return s4.setsockopt(level, opt, v);
        }
        match level {
            SOL_IPV6 => {
                let bound = self.inner.lock().bound;
                Some(self.inet6.setsockopt(&self.sk, opt, v, bound))
            }
            IPPROTO_TCP => Some(self.setsockopt_tcp(opt, v)),
            SOL_SOCKET if opt == SO_KEEPALIVE => Some(self.set_keepalive(v)),
            SOL_SOCKET if opt == SO_RCVLOWAT => Some(self.set_rcvlowat(v)),
            SOL_SOCKET => None,
            _ => None,
        }
    }

    fn getsockopt(&self, level: i32, opt: i32) -> Option<Result<OptOut, KernelError>> {
        if let Some(s4) = self.v4_delegate()
            && level != SOL_IPV6
        {
            if level == SOL_SOCKET {
                return Some(
                    s4.getsockopt(level, opt)
                        .unwrap_or_else(|| crate::net::socket::sock_getsockopt(&*s4, opt)),
                );
            }
            return s4.getsockopt(level, opt);
        }
        match level {
            SOL_IPV6 => {
                let mtu = self.cached_mtu.load(Ordering::Relaxed);
                Some(self.inet6.getsockopt(opt, Some(mtu)))
            }
            IPPROTO_TCP => Some(self.getsockopt_tcp(opt)),
            _ => None,
        }
    }

    fn sendmsg(&self, m: &mut SendMsg<'_>, flags: i32) -> Result<usize, KernelError> {
        if let Some(s4) = self.v4_delegate() {
            return s4.sendmsg(m, flags);
        }
        let nonblock = flags & MSG_DONTWAIT != 0;
        let oob = flags & MSG_OOB != 0;
        let more = !oob && flags & MSG_MORE != 0;
        let total = m.data.len();
        if total == 0 {
            let st = self.inner.lock().cb.state;
            if !matches!(st, TcpState::Established | TcpState::CloseWait) {
                return Err(KernelError::BrokenPipe);
            }
            return Ok(0);
        }

        let mut sent = 0usize;
        let mut timeo = self.sk.snd_timeo(nonblock);

        while sent < total {
            if let Some(err) = self.sk.take_err() {
                return if sent > 0 { Ok(sent) } else { Err(err) };
            }
            if self.sk.shutdown() & SEND_SHUTDOWN != 0 {
                return if sent > 0 {
                    Ok(sent)
                } else {
                    Err(KernelError::BrokenPipe)
                };
            }
            let want = (total - sent).min(16384);
            let chunk = m.data.take_at(sent, want)?;
            let got = chunk.len();
            if got == 0 {
                break;
            }

            let mut out = Out::default();
            let (n, state, laddr, lport, raddr, rport, scope_id, due);
            {
                let mut g = self.inner.lock();
                state = g.cb.state;
                if matches!(state, TcpState::SynSent | TcpState::SynReceived) {
                    if nonblock {
                        return if sent > 0 {
                            Ok(sent)
                        } else {
                            Err(KernelError::WouldBlock)
                        };
                    }
                    drop(g);
                    timeo = self.sk.wait(timeo, || {
                        let st = self.inner.lock().cb.state;
                        !matches!(st, TcpState::SynSent | TcpState::SynReceived)
                            || self.sk.has_err()
                            || self.sk.shutdown() & SEND_SHUTDOWN != 0
                    })?;
                    continue;
                }
                if !matches!(state, TcpState::Established | TcpState::CloseWait) {
                    return if sent > 0 {
                        Ok(sent)
                    } else {
                        Err(KernelError::BrokenPipe)
                    };
                }
                let mut at = 0usize;
                let mut pf = crate::mm::page_frag::PageFrag::new();
                n =
                    g.cb.send_with_gfp(&mut pf, got, Gfp::ATOMIC, |dst| {
                        dst.copy_from_slice(&chunk[at..at + dst.len()]);
                        at += dst.len();
                        Ok(dst.len())
                    })
                    .unwrap_or(0);
                if n > 0 {
                    if oob {
                        g.cb.mark_urg();
                    }
                    g.cb.push(now_ms(), more, &mut out);
                }
                laddr = g.laddr;
                lport = g.lport;
                raddr = g.raddr;
                rport = g.rport;
                scope_id = g.scope_id;
                due = g.cb.next_timer();
                g.timer_due = due;
            }
            self.apply_out(out, laddr, lport, raddr, rport, scope_id, due);
            dev::netif_rx_flush_local();

            if n > 0 {
                sent += n;
                continue;
            }
            if nonblock {
                return if sent > 0 {
                    Ok(sent)
                } else {
                    Err(KernelError::WouldBlock)
                };
            }
            timeo = self.sk.wait(timeo, || {
                let g = self.inner.lock();
                g.cb.writable()
                    || !matches!(g.cb.state, TcpState::Established | TcpState::CloseWait)
                    || self.sk.shutdown() & SEND_SHUTDOWN != 0
                    || self.sk.has_err()
            })?;
        }
        Ok(sent)
    }

    fn recvmsg(&self, m: &mut RecvMsg<'_>, flags: i32) -> Result<usize, KernelError> {
        if let Some(s4) = self.v4_delegate() {
            return s4.recvmsg(m, flags);
        }
        let nonblock = flags & MSG_DONTWAIT != 0;
        let peek = flags & MSG_PEEK != 0;
        let waitall = flags & MSG_WAITALL != 0;
        let trunc = flags & MSG_TRUNC != 0;
        let oobinline = self.sk.flag(sf::OOBINLINE);
        let total = m.data.len();
        if self.inner.lock().cb.state == TcpState::Listen {
            return Err(KernelError::NotConnected);
        }
        if flags & MSG_OOB != 0 {
            let shut_rd = self.sk.shutdown() & RCV_SHUTDOWN != 0;
            let (byte, ret_len, mflags) = self
                .inner
                .lock()
                .cb
                .recv_urg(oobinline, peek, trunc, total, shut_rd)?;
            m.flags |= mflags;
            if let Some(b) = byte {
                m.data.put(0, &[b])?;
            }
            return Ok(ret_len);
        }
        if total == 0 {
            return Ok(0);
        }

        let target = if waitall { total } else { 1 };
        let mut timeo = self.sk.rcv_timeo(nonblock);
        let mut copied = 0usize;
        let mut urg_hole = 0usize;
        let mut scratch = crate::util::kmem::try_vec(total.min(16384), 0u8)?;

        loop {
            let want = (total - copied).min(scratch.len());
            let mut out = Out::default();
            let (
                n,
                stop_at_urg,
                skipped_oob,
                state,
                fin_rcvd,
                laddr,
                lport,
                raddr,
                rport,
                scope_id,
                due,
            );
            {
                let mut g = self.inner.lock();
                state = g.cb.state;
                fin_rcvd = g.cb.fin_rcvd;
                let mut at = 0usize;
                let r = g.cb.recv_with_urg(
                    if peek { copied + urg_hole } else { 0 },
                    want,
                    !peek,
                    oobinline,
                    copied,
                    |src| {
                        let k = src.len().min(want - at);
                        if !trunc {
                            scratch[at..at + k].copy_from_slice(&src[..k]);
                        }
                        at += k;
                        Ok(k)
                    },
                    &mut out,
                );
                (n, stop_at_urg, skipped_oob) = r.unwrap_or((0, false, 0));
                laddr = g.laddr;
                lport = g.lport;
                raddr = g.raddr;
                rport = g.rport;
                scope_id = g.scope_id;
                due = g.cb.next_timer();
                g.timer_due = due;
            }
            self.apply_out(out, laddr, lport, raddr, rport, scope_id, due);
            dev::netif_rx_flush_local();

            if n > 0 {
                if !trunc && let Err(e) = m.data.put(copied, &scratch[..n]) {
                    return if copied > 0 { Ok(copied) } else { Err(e) };
                }
                copied += n;
                urg_hole += skipped_oob;
                if stop_at_urg || copied >= target || peek {
                    return Ok(copied);
                }
                continue;
            }
            if stop_at_urg || copied > 0 {
                return Ok(copied);
            }
            if let Some(err) = self.sk.take_err() {
                return Err(err);
            }
            if state == TcpState::Closed && !fin_rcvd {
                return Err(KernelError::NotConnected);
            }
            if self.sk.shutdown() & RCV_SHUTDOWN != 0
                || matches!(
                    state,
                    TcpState::Closed
                        | TcpState::CloseWait
                        | TcpState::Closing
                        | TcpState::LastAck
                        | TcpState::TimeWait
                )
            {
                return Ok(0);
            }
            let logical_skip = if peek { copied } else { 0 };
            timeo = self.sk.wait_data(timeo, || {
                let g = self.inner.lock();
                g.cb.readable_non_oob(oobinline) > logical_skip
                    || self.sk.shutdown() & RCV_SHUTDOWN != 0
                    || self.sk.has_err()
                    || !matches!(
                        g.cb.state,
                        TcpState::Established
                            | TcpState::FinWait1
                            | TcpState::FinWait2
                            | TcpState::SynSent
                            | TcpState::SynReceived
                    )
            })?;
        }
    }

    fn sigpipe(&self) -> bool {
        true
    }
}

impl Tcp6Sock {
    fn setsockopt_tcp(&self, opt: i32, v: OptIn) -> Result<(), KernelError> {
        let val = v.int()?;
        let mut g = self.inner.lock();
        match opt {
            TCP_NODELAY => {
                g.cb.opts.nodelay = val != 0;
                Ok(())
            }
            TCP_CORK => {
                g.cb.opts.cork = val != 0;
                Ok(())
            }
            TCP_MAXSEG => {
                if !(88..=65535).contains(&val) {
                    return Err(KernelError::InvalidArgument);
                }
                g.cb.opts.user_mss = val as u32;
                Ok(())
            }
            TCP_KEEPIDLE => {
                if !(1..=32767).contains(&val) {
                    return Err(KernelError::InvalidArgument);
                }
                g.cb.opts.keepidle = val as u32;
                g.cb.arm_keepalive(now_ms());
                let due = g.cb.next_timer();
                g.timer_due = due;
                drop(g);
                self.arm_timer(due);
                Ok(())
            }
            TCP_KEEPINTVL => {
                if !(1..=32767).contains(&val) {
                    return Err(KernelError::InvalidArgument);
                }
                g.cb.opts.keepintvl = val as u32;
                Ok(())
            }
            TCP_KEEPCNT => {
                if !(1..=127).contains(&val) {
                    return Err(KernelError::InvalidArgument);
                }
                g.cb.opts.keepcnt = val as u32;
                Ok(())
            }
            TCP_SYNCNT => {
                if !(1..=127).contains(&val) {
                    return Err(KernelError::InvalidArgument);
                }
                g.cb.opts.syncnt = val as u32;
                Ok(())
            }
            TCP_LINGER2 | TCP_DEFER_ACCEPT | TCP_WINDOW_CLAMP | TCP_QUICKACK | TCP_USER_TIMEOUT
            | TCP_FASTOPEN => Ok(()),
            _ => Err(KernelError::NoProtocolOption),
        }
    }

    fn getsockopt_tcp(&self, opt: i32) -> Result<OptOut, KernelError> {
        let g = self.inner.lock();
        match opt {
            TCP_NODELAY => Ok(OptOut::Int(i32::from(g.cb.opts.nodelay))),
            TCP_CORK => Ok(OptOut::Int(i32::from(g.cb.opts.cork))),
            TCP_MAXSEG => {
                let m = if g.cb.opts.user_mss != 0 {
                    g.cb.opts.user_mss
                } else {
                    self.cached_mtu
                        .load(Ordering::Relaxed)
                        .saturating_sub((IPV6_HLEN + HLEN) as u32)
                        .max(536)
                };
                Ok(OptOut::Int(m as i32))
            }
            TCP_KEEPIDLE => Ok(OptOut::Int(if g.cb.opts.keepidle != 0 {
                g.cb.opts.keepidle as i32
            } else {
                (g.cb.cfg.keepidle / 1000) as i32
            })),
            TCP_KEEPINTVL => Ok(OptOut::Int(if g.cb.opts.keepintvl != 0 {
                g.cb.opts.keepintvl as i32
            } else {
                (g.cb.cfg.keepintvl / 1000) as i32
            })),
            TCP_KEEPCNT => Ok(OptOut::Int(if g.cb.opts.keepcnt != 0 {
                g.cb.opts.keepcnt as i32
            } else {
                g.cb.cfg.keepcnt as i32
            })),
            TCP_SYNCNT => Ok(OptOut::Int(if g.cb.opts.syncnt != 0 {
                g.cb.opts.syncnt as i32
            } else {
                g.cb.cfg.syn_retries as i32
            })),
            TCP_INFO => {
                let st = g.cb.state.linux();
                drop(g);
                let mut info = alloc::vec![0u8; 104];
                info[0] = st;
                Ok(OptOut::Bytes(info))
            }
            _ => Err(KernelError::NoProtocolOption),
        }
    }

    fn set_keepalive(&self, v: OptIn) -> Result<(), KernelError> {
        let on = v.int()? != 0;
        let due = {
            let mut g = self.inner.lock();
            self.sk.set_flag(sf::KEEPALIVE, on);
            g.cb.set_keepalive(on, now_ms());
            let d = g.cb.next_timer();
            g.timer_due = d;
            d
        };
        self.arm_timer(due);
        Ok(())
    }

    fn set_rcvlowat(&self, v: OptIn) -> Result<(), KernelError> {
        let val = v.int()?;
        let val = if val < 0 { i32::MAX } else { val };
        {
            let mut g = self.inner.lock();
            let v = g.cb.set_rcvlowat(val);
            self.sk.set_rcvlowat(v);
        }
        self.sk.data_ready();
        Ok(())
    }
}

fn propagate_v4_opts(parent: &Sock, child: &dyn ProtoOps) {
    let csk = child.sk();
    if parent.flag(sf::REUSEADDR) {
        csk.set_flag(sf::REUSEADDR, true);
    }
    if parent.flag(sf::REUSEPORT) {
        csk.set_flag(sf::REUSEPORT, true);
    }
    let bif = parent.bound_dev_if();
    if bif != 0 {
        csk.set_bound_dev_if(bif);
    }
}

/// Receive a native IPv6 TCP segment (`skb` starts at the TCP header).
pub fn tcp6_rcv(
    net: &NetNamespace,
    dev: &Arc<crate::net::device::NetDevice>,
    saddr: Ipv6Addr,
    daddr: Ipv6Addr,
    mut skb: Box<SkBuff>,
) {
    net.mib.tcp.inc(TCP_MIB_INSEGS);
    if !skb.may_pull(HLEN) {
        net.mib.tcp.inc(TCP_MIB_INERRS);
        return;
    }
    let doff = (skb.head()[12] >> 4) as usize * 4;
    if doff < HLEN || doff > skb.len() || !skb.may_pull(doff) {
        net.mib.tcp.inc(TCP_MIB_INERRS);
        return;
    }
    if !skb.csum_unnecessary() {
        let init = pseudo_header_checksum(saddr, daddr, NEXTHDR_TCP, skb.len() as u32);
        if finish(init, csum_view(skb.view())) != 0 {
            net.mib.tcp.inc(TCP_MIB_CSUMERRORS);
            net.mib.tcp.inc(TCP_MIB_INERRS);
            return;
        }
    }

    let sport = u16::from_be_bytes([skb.head()[0], skb.head()[1]]);
    let dport = u16::from_be_bytes([skb.head()[2], skb.head()[3]]);
    let ifindex = dev.ifindex();

    if let Some(conn) = tcp6_find_conn(net.id, daddr, dport, saddr, sport) {
        conn.deliver_seg(skb, saddr, daddr, ifindex);
        return;
    }
    if let Some(listener) = tcp6_find_listener(net.id, daddr, dport, ifindex) {
        listener.deliver_seg(skb, saddr, daddr, ifindex);
        return;
    }

    // No matching socket -> send RST unless incoming packet was already RST.
    let Some((seg, _)) = output::parse_skb(&skb) else {
        return;
    };
    if seg.has(flags::RST) {
        return;
    }
    let rst = if seg.has(flags::ACK) {
        Seg {
            seq: seg.ack,
            flags: flags::RST,
            ..Default::default()
        }
    } else {
        Seg {
            seq: 0,
            ack: seg.seq.wrapping_add(seg.seq_len()),
            flags: flags::RST | flags::ACK,
            ..Default::default()
        }
    };
    let scope_id = if saddr.needs_scope_id() { ifindex } else { 0 };
    let fl = Flowi6 {
        saddr: daddr,
        daddr: saddr,
        oif: scope_id,
        proto: NEXTHDR_TCP,
        ..Flowi6::default()
    };
    if let Ok(rt) = ip6_route_output(net, &fl)
        && let Some(pkt) = output::build6(&rst, daddr, dport, saddr, sport, Gfp::ATOMIC)
    {
        net.mib.tcp.inc(TCP_MIB_OUTRSTS);
        let _ = ipv6::ip6_output(net, &rt, pkt, NEXTHDR_TCP, rt.hoplimit, 0, 0);
    }
}

/// Handle an ICMPv6 error referencing a TCP6 connection (Linux `tcp_v6_err`).
pub fn tcp6_err(net: &NetNamespace, err: &Icmp6Err) {
    let Some(conn) = tcp6_find_conn(
        net.id,
        err.inner_src,
        err.inner_sport,
        err.inner_dst,
        err.inner_dport,
    ) else {
        return;
    };
    let recverr = conn.inet6.flag(ip6f::RECVERR);
    let mut out = Out::default();
    let (apply, hard_err, laddr, lport, raddr, rport, scope_id, due);
    {
        let mut g = conn.inner.lock();
        if matches!(g.cb.state, TcpState::Closed | TcpState::Listen) {
            return;
        }
        // RFC 5927 / Linux tcp_v6_err: reject ICMPv6 errors whose quoted TCP
        // sequence number falls outside [snd_una, snd_max].
        if !cb::between(err.inner_seq, g.cb.snd_una, g.cb.snd_max) {
            net.mib.net.inc(LINUX_MIB_OUTOFWINDOWICMPS);
            return;
        }
        if err.ty == crate::net::icmpv6::ty::PKT_TOOBIG {
            g.cb.pmtu(err.info.max(ipv6::IPV6_MIN_MTU), now_ms(), &mut out);
            apply = true;
            hard_err = false;
        } else {
            let kerr =
                KernelError::from_errno(err.errno as i32).unwrap_or(KernelError::HostUnreachable);
            match g.cb.state {
                TcpState::SynSent | TcpState::SynReceived => {
                    // Hard ICMPv6 error during handshake: fail socket and wake connect().
                    g.cb.fail(kerr, &mut out);
                    apply = true;
                    hard_err = false;
                }
                _ if recverr => {
                    apply = false;
                    hard_err = true;
                }
                _ => {
                    // Established/other states without IPV6_RECVERR: record soft error only.
                    g.cb.soft_err = Some(kerr);
                    apply = false;
                    hard_err = false;
                }
            }
        }
        laddr = g.laddr;
        lport = g.lport;
        raddr = g.raddr;
        rport = g.rport;
        scope_id = g.scope_id;
        due = g.cb.next_timer();
        g.timer_due = due;
    }
    if apply {
        conn.apply_out(out, laddr, lport, raddr, rport, scope_id, due);
    } else if hard_err {
        conn.sk.store_err(err.errno);
        conn.sk.error_report();
    }
}
