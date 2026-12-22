//! Dual-stack AF_INET6 UDP sockets (RFC 8200; Linux `net/ipv6/udp.c`).
//!
//! Supports native IPv6 datagrams (mandatory pseudo-header checksum with
//! `0 -> 0xffff`, `IPV6_PKTINFO`/`IPV6_HOPLIMIT`/`IPV6_TCLASS` cmsgs on RX
//! and TX, multicast delivery, `MSG_ERRQUEUE` with `SO_EE_ORIGIN_ICMP6`)
//! plus dual-stack IPv4 shadow sockets when `IPV6_V6ONLY == 0`.
//!
//! ## Locking (thread context only; see `doc/LOCKING.md`)
//!
//! `UDP6_TABLE`, `Udp6Sock.state`, `Udp6Sock.rxq`, and `Udp6Sock.errq` are
//! independent `Spinlock` leaves never nested with one another.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};

use crate::io::poll::{POLLERR, POLLIN, POLLOUT, POLLRDNORM, POLLWRBAND, POLLWRNORM};
use crate::mm::alloc::page_alloc::Gfp;
use crate::net::NetNamespace;
use crate::net::core::dev;
use crate::net::csum::{csum, csum_view, finish};
use crate::net::inet::af_inet::IPPROTO_UDP;
use crate::net::inet::ipv4::Ipv4Addr;
use crate::net::inet6::af_inet6::{
    Inet6, RxInfo6, SOL_IPV6, emit_rx_cmsg6, encode_sin4, encode_sin6, ip6f, parse_sin6,
    parse_sin6_or_unspec, parse_tx_cmsg6, sin4_to_sin6,
};
use crate::net::inet6::icmpv6::Icmp6Err;
use crate::net::inet6::ifaddr::ipv6_chk_addr;
use crate::net::inet6::ipv6::{self, Ipv6Addr, NEXTHDR_UDP, pseudo_header_checksum};
use crate::net::inet6::route::{Flowi6, ip6_route_output};
use crate::net::mib::*;
use crate::net::msg::{MSG_DONTWAIT, MSG_ERRQUEUE, MSG_OOB, MSG_PEEK, MSG_TRUNC, RecvMsg, SendMsg};
use crate::net::skb::SkBuff;
use crate::net::sock::{EE_ORIGIN_ICMP6, SHUTDOWN_MASK, Sock, sf};
use crate::net::socket::{
    AF_INET6, OptIn, OptOut, ProtoOps, SIOCINQ, SIOCOUTQ, SOCK_DGRAM, shut_bits,
};
use crate::net::udp::{SOL_UDP, UDP_HLEN};
use crate::sync::Spinlock;
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc_cyclic;

const UDP6_MAX_PAYLOAD: usize = 65535 - UDP_HLEN;

/// Snapshot entry for `/proc/net/udp6` and `sock_diag`.
#[derive(Clone, Copy)]
pub struct Udp6DiagRow {
    pub laddr: Ipv6Addr,
    pub lport: u16,
    pub raddr: Ipv6Addr,
    pub rport: u16,
    pub connected: bool,
    pub rxq_bytes: usize,
    pub uid: u32,
    pub ino: u64,
}

static UDP6_TABLE: Spinlock<Vec<Weak<Udp6Sock>>> = Spinlock::new(Vec::new());
static UDP6_ROVER: AtomicU16 = AtomicU16::new(32768);

fn udp6_register(s: &Arc<Udp6Sock>) {
    let mut t = UDP6_TABLE.lock();
    t.retain(|w| w.strong_count() > 0);
    if !t.iter().any(|w| w.as_ptr() == Arc::as_ptr(s)) {
        crate::util::kalloc::with_gfp(crate::mm::alloc::page_alloc::Gfp::ATOMIC, || {
            if t.try_reserve(1).is_ok() {
                t.push(Arc::downgrade(s));
            }
        });
    }
}

fn udp6_unregister(ptr: *const Udp6Sock) {
    let mut t = UDP6_TABLE.lock();
    t.retain(|w| w.strong_count() > 0 && w.as_ptr() != ptr);
}

fn udp6_snapshot_all() -> Vec<Arc<Udp6Sock>> {
    let t = UDP6_TABLE.lock();
    crate::util::kalloc::with_gfp(crate::mm::alloc::page_alloc::Gfp::ATOMIC, || {
        t.iter().filter_map(Weak::upgrade).collect()
    })
}

fn udp6_port_in_use(net_id: u64, laddr: Ipv6Addr, port: u16, reuse: bool) -> bool {
    for s in udp6_snapshot_all() {
        if s.sk.net.id != net_id {
            continue;
        }
        let st = s.state.lock();
        if !st.bound || st.lport != port {
            continue;
        }
        let overlap = laddr.is_unspecified() || st.laddr.is_unspecified() || st.laddr == laddr;
        if !overlap {
            continue;
        }
        let other_reuse = s.sk.flag(sf::REUSEADDR) || s.sk.flag(sf::REUSEPORT);
        if reuse && other_reuse {
            continue;
        }
        return true;
    }
    false
}

fn alloc_udp6_port(net: &NetNamespace, laddr: Ipv6Addr) -> Result<u16, KernelError> {
    let (lo, hi) = net.port_range.get();
    let span = u32::from(hi.saturating_sub(lo)).saturating_add(1);
    let start = UDP6_ROVER.fetch_add(1, Ordering::Relaxed);
    for i in 0..span {
        let p = lo + ((u32::from(start).wrapping_add(i)) % span) as u16;
        if !udp6_port_in_use(net.id, laddr, p, false) {
            return Ok(p);
        }
    }
    Err(KernelError::AddressNotAvailable)
}

/// Snapshot all IPv6 UDP sockets in `net` for `/proc/net/udp6` and `sock_diag`.
pub fn snapshot_diag(net: &NetNamespace) -> Vec<Udp6DiagRow> {
    let mut rows = Vec::new();
    for s in udp6_snapshot_all() {
        if s.sk.net.id != net.id {
            continue;
        }
        let row = {
            let st = s.state.lock();
            if !st.bound {
                None
            } else {
                Some(Udp6DiagRow {
                    laddr: st.laddr,
                    lport: st.lport,
                    raddr: st.raddr,
                    rport: st.rport,
                    connected: st.connected,
                    rxq_bytes: s.rxq_bytes.load(Ordering::Relaxed),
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

struct Udp6Pkt {
    data: Vec<u8>,
    info: RxInfo6,
}

struct Err6Pkt {
    err: Icmp6Err,
}

struct Udp6State {
    laddr: Ipv6Addr,
    lport: u16,
    lscope: u32,
    raddr: Ipv6Addr,
    rport: u16,
    rscope: u32,
    bound: bool,
    connected: bool,
    no_check6_tx: bool,
    no_check6_rx: bool,
    v4_shadow: Option<Arc<dyn ProtoOps>>,
}

/// Dual-stack `AF_INET6` `SOCK_DGRAM` UDP socket.
pub struct Udp6Sock {
    pub sk: Sock,
    pub inet6: Inet6,
    state: Spinlock<Udp6State>,
    rxq: Spinlock<VecDeque<Udp6Pkt>>,
    rxq_bytes: AtomicUsize,
    errq: Spinlock<VecDeque<Err6Pkt>>,
    me: Weak<Udp6Sock>,
    inuse_counted: AtomicBool,
}

pub fn create() -> Result<Arc<dyn ProtoOps>, KernelError> {
    let net = crate::net::current_net_ns();
    let sk = Sock::new(net.clone(), AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    let inet6 = Inet6::new(&net);
    net.mib.inuse_add(INUSE_UDP6, true);
    let sock = try_arc_cyclic(|me| Udp6Sock {
        sk,
        inet6,
        state: Spinlock::new(Udp6State {
            laddr: Ipv6Addr::UNSPECIFIED,
            lport: 0,
            lscope: 0,
            raddr: Ipv6Addr::UNSPECIFIED,
            rport: 0,
            rscope: 0,
            bound: false,
            connected: false,
            no_check6_tx: false,
            no_check6_rx: false,
            v4_shadow: None,
        }),
        rxq: Spinlock::new(VecDeque::new()),
        rxq_bytes: AtomicUsize::new(0),
        errq: Spinlock::new(VecDeque::new()),
        me: me.clone(),
        inuse_counted: AtomicBool::new(true),
    })?;
    Ok(sock)
}

impl Drop for Udp6Sock {
    fn drop(&mut self) {
        if self.inuse_counted.swap(false, Ordering::AcqRel) {
            self.sk.net.mib.inuse_add(INUSE_UDP6, false);
        }
    }
}

impl Udp6Sock {
    fn ensure_v4_shadow(&self) -> Result<Arc<dyn ProtoOps>, KernelError> {
        if let Some(s) = self.state.lock().v4_shadow.clone() {
            return Ok(s);
        }
        let s4 = crate::net::udp::create()?;
        if self.sk.flag(sf::REUSEADDR) {
            s4.sk().set_flag(sf::REUSEADDR, true);
        }
        if self.sk.flag(sf::REUSEPORT) {
            s4.sk().set_flag(sf::REUSEPORT, true);
        }
        if let Some(me) = self.me.upgrade() {
            let p: Arc<dyn ProtoOps> = me;
            s4.sk().set_wake_peer(Arc::downgrade(&p));
        }
        let mut st = self.state.lock();
        if let Some(existing) = st.v4_shadow.clone() {
            drop(st);
            s4.release();
            return Ok(existing);
        }
        st.v4_shadow = Some(Arc::clone(&s4));
        Ok(s4)
    }

    fn enqueue(&self, pkt: Udp6Pkt) {
        let len = pkt.data.len();
        let limit = self.sk.rcvbuf() as usize;
        let mut q = self.rxq.lock();
        if self.rxq_bytes.load(Ordering::Relaxed) + len > limit && !q.is_empty() {
            self.sk.drops.fetch_add(1, Ordering::Relaxed);
            self.sk.net.mib.udp6.inc(UDP_MIB_RCVBUFERRORS);
            return;
        }
        let pushed =
            crate::util::kalloc::with_gfp(crate::mm::alloc::page_alloc::Gfp::ATOMIC, || {
                if q.try_reserve(1).is_ok() {
                    q.push_back(pkt);
                    true
                } else {
                    false
                }
            });
        if !pushed {
            self.sk.drops.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.rxq_bytes.fetch_add(len, Ordering::Relaxed);
        drop(q);
        self.sk.data_ready();
    }

    fn has_readable(&self) -> bool {
        if !self.rxq.lock().is_empty() {
            return true;
        }
        let v4 = self.state.lock().v4_shadow.clone();
        v4.is_some_and(|s| s.poll() & (POLLIN | POLLRDNORM) != 0)
    }
}

impl ProtoOps for Udp6Sock {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn sk(&self) -> &Sock {
        &self.sk
    }

    fn release(&self) {
        self.inet6.release_mc(&self.sk.net);
        udp6_unregister(core::ptr::from_ref(self));
        let v4 = self.state.lock().v4_shadow.take();
        if let Some(s) = v4 {
            s.release();
        }
        self.rxq.lock().clear();
        self.errq.lock().clear();
        self.sk.state_change();
    }

    fn bind(&self, addr: &[u8]) -> Result<(), KernelError> {
        let sa = parse_sin6(addr)?;
        if self.state.lock().bound {
            return Err(KernelError::InvalidArgument);
        }

        if let Some(v4) = sa.addr.to_ipv4_mapped() {
            if self.inet6.v6only() {
                return Err(KernelError::InvalidArgument);
            }
            let s4 = self.ensure_v4_shadow()?;
            s4.bind(&encode_sin4(v4, sa.port))?;
            let bn = s4.getname(false)?;
            let p = u16::from_be_bytes([bn[2], bn[3]]);
            let mut st = self.state.lock();
            st.laddr = sa.addr;
            st.lport = p;
            st.bound = true;
            return Ok(());
        }

        let scope = if sa.addr.needs_scope_id() {
            if sa.scope_id == 0 {
                return Err(KernelError::InvalidArgument);
            }
            if self.sk.net.dev_get_by_index(sa.scope_id).is_none() {
                return Err(KernelError::NoDevice);
            }
            sa.scope_id
        } else {
            0
        };

        if !sa.addr.is_unspecified()
            && !sa.addr.is_multicast()
            && !self.inet6.flag(ip6f::FREEBIND)
            && !self.inet6.flag(ip6f::TRANSPARENT)
        {
            let dev = (scope != 0)
                .then(|| self.sk.net.dev_get_by_index(scope))
                .flatten();
            if !ipv6_chk_addr(&self.sk.net, sa.addr, dev.as_deref(), false) {
                return Err(KernelError::AddressNotAvailable);
            }
        }

        let reuse = self.sk.flag(sf::REUSEADDR) || self.sk.flag(sf::REUSEPORT);
        let port = if sa.addr.is_unspecified() && !self.inet6.v6only() {
            let s4 = self.ensure_v4_shadow()?;
            if let Err(e) = s4.bind(&encode_sin4(Ipv4Addr(0), sa.port)) {
                let old = self.state.lock().v4_shadow.take();
                if let Some(s) = old {
                    s.release();
                }
                return Err(e);
            }
            let bn = s4.getname(false)?;
            let p = u16::from_be_bytes([bn[2], bn[3]]);
            if udp6_port_in_use(self.sk.net.id, sa.addr, p, reuse) {
                let old = self.state.lock().v4_shadow.take();
                if let Some(s) = old {
                    s.release();
                }
                return Err(KernelError::AddressInUse);
            }
            p
        } else if sa.port == 0 {
            alloc_udp6_port(&self.sk.net, sa.addr)?
        } else {
            if udp6_port_in_use(self.sk.net.id, sa.addr, sa.port, reuse) {
                return Err(KernelError::AddressInUse);
            }
            sa.port
        };

        {
            let mut st = self.state.lock();
            st.laddr = sa.addr;
            st.lport = port;
            st.lscope = scope;
            st.bound = true;
        }
        if let Some(me) = self.me.upgrade() {
            udp6_register(&me);
        }
        Ok(())
    }

    fn connect(&self, addr: &[u8], _nonblock: bool) -> Result<(), KernelError> {
        let Some(sa) = parse_sin6_or_unspec(addr)? else {
            // AF_UNSPEC disconnects both IPv6 state and any IPv4 shadow socket.
            let v4 = {
                let mut st = self.state.lock();
                st.raddr = Ipv6Addr::UNSPECIFIED;
                st.rport = 0;
                st.rscope = 0;
                st.connected = false;
                st.v4_shadow.clone()
            };
            if let Some(s4) = v4 {
                let _ = s4.connect(&[0u8; 16], false);
            }
            return Ok(());
        };

        if let Some(v4) = sa.addr.to_ipv4_mapped() {
            if self.inet6.v6only() {
                return Err(KernelError::NetworkUnreachable);
            }
            let s4 = self.ensure_v4_shadow()?;
            s4.connect(&encode_sin4(v4, sa.port), false)?;
            let bn = s4.getname(false)?;
            let lp = u16::from_be_bytes([bn[2], bn[3]]);
            let lv4 = Ipv4Addr::from_be_bytes([bn[4], bn[5], bn[6], bn[7]]);
            let mut st = self.state.lock();
            if !st.bound {
                st.lport = lp;
                st.bound = true;
            }
            if st.laddr.is_unspecified() && !lv4.is_unspecified() {
                st.laddr = Ipv6Addr::from_ipv4_mapped(lv4);
            }
            st.raddr = sa.addr;
            st.rport = sa.port;
            st.connected = true;
            return Ok(());
        }

        let daddr = if sa.addr.is_unspecified() {
            Ipv6Addr::LOOPBACK
        } else {
            sa.addr
        };
        let scope = if daddr.needs_scope_id() {
            if sa.scope_id == 0 {
                return Err(KernelError::InvalidArgument);
            }
            sa.scope_id
        } else {
            0
        };
        let cur_laddr = self.state.lock().laddr;
        let rt = ip6_route_output(
            &self.sk.net,
            &Flowi6 {
                saddr: cur_laddr,
                daddr,
                oif: if scope != 0 {
                    scope
                } else {
                    self.sk.bound_dev_if()
                },
                proto: NEXTHDR_UDP,
                mark: self.sk.mark.load(Ordering::Relaxed),
                uid: self.sk.cred.fsuid,
                ..Flowi6::default()
            },
        )?;

        // Allocate ephemeral port outside `self.state` to avoid nesting
        // `Udp6Sock.state` -> `UDP6_TABLE`.
        let need_port = !self.state.lock().bound;
        let alloc_port = if need_port {
            Some(alloc_udp6_port(&self.sk.net, rt.saddr)?)
        } else {
            None
        };
        let mut st = self.state.lock();
        if !st.bound {
            st.lport = alloc_port.unwrap_or(0);
            st.laddr = rt.saddr;
            st.lscope = scope;
            st.bound = true;
        } else if st.laddr.is_unspecified() {
            st.laddr = rt.saddr;
        }
        st.raddr = daddr;
        st.rport = sa.port;
        st.rscope = scope;
        st.connected = true;
        drop(st);
        if let Some(me) = self.me.upgrade() {
            udp6_register(&me);
        }
        Ok(())
    }

    fn getname(&self, peer: bool) -> Result<Vec<u8>, KernelError> {
        let (addr, port, scope) = {
            let st = self.state.lock();
            if peer {
                if !st.connected {
                    return Err(KernelError::NotConnected);
                }
                let scope = if st.raddr.needs_scope_id() {
                    st.rscope
                } else {
                    0
                };
                (st.raddr, st.rport, scope)
            } else {
                let scope = if st.laddr.needs_scope_id() {
                    st.lscope
                } else {
                    0
                };
                (st.laddr, st.lport, scope)
            }
        };
        Ok(encode_sin6(addr, port, 0, scope))
    }

    fn poll(&self) -> u16 {
        let mut mask = POLLOUT | POLLWRNORM | POLLWRBAND;
        if self.has_readable() {
            mask |= POLLIN | POLLRDNORM;
        }
        let v4_err = self
            .state
            .lock()
            .v4_shadow
            .as_ref()
            .is_some_and(|s4| s4.poll() & POLLERR != 0);
        if !self.errq.lock().is_empty() || self.sk.has_err() || v4_err {
            mask |= POLLERR;
        }
        if self.sk.shutdown() == SHUTDOWN_MASK {
            mask |= crate::io::poll::POLLHUP;
        }
        mask
    }

    fn ioctl(&self, cmd: u32, arg: u64) -> Result<i64, KernelError> {
        match cmd {
            SIOCINQ => {
                let n6 = self.rxq.lock().front().map(|p| p.data.len());
                let n = match n6 {
                    Some(k) => k,
                    None => self
                        .state
                        .lock()
                        .v4_shadow
                        .as_ref()
                        .map_or(0, |s4| s4.inq()),
                }
                .min(i32::MAX as usize) as i32;
                crate::uaccess::put_user(arg, n)?;
                Ok(0)
            }
            SIOCOUTQ => {
                crate::uaccess::put_user(arg, 0i32)?;
                Ok(0)
            }
            _ => Err(KernelError::NotTty),
        }
    }

    fn shutdown(&self, how: i32) -> Result<(), KernelError> {
        let bits = shut_bits(how)?;
        self.sk.or_shutdown(bits);
        self.sk.state_change();
        Ok(())
    }

    fn setsockopt(&self, level: i32, opt: i32, v: OptIn) -> Option<Result<(), KernelError>> {
        match level {
            SOL_IPV6 => {
                let bound = self.state.lock().bound;
                Some(self.inet6.setsockopt(&self.sk, opt, v, bound))
            }
            SOL_UDP => {
                let r = (|| {
                    let val = v.int()?;
                    match opt {
                        101 => self.state.lock().no_check6_tx = val != 0,
                        102 => self.state.lock().no_check6_rx = val != 0,
                        1 | 103 | 104 => {}
                        _ => return Err(KernelError::NoProtocolOption),
                    }
                    Ok(())
                })();
                Some(r)
            }
            _ => None,
        }
    }

    fn getsockopt(&self, level: i32, opt: i32) -> Option<Result<OptOut, KernelError>> {
        match level {
            SOL_IPV6 => Some(self.inet6.getsockopt(opt, None)),
            SOL_UDP => {
                let st = self.state.lock();
                match opt {
                    101 => Some(Ok(OptOut::Int(i32::from(st.no_check6_tx)))),
                    102 => Some(Ok(OptOut::Int(i32::from(st.no_check6_rx)))),
                    _ => Some(Err(KernelError::NoProtocolOption)),
                }
            }
            _ => None,
        }
    }

    fn sendmsg(&self, m: &mut SendMsg<'_>, flags: i32) -> Result<usize, KernelError> {
        if flags & MSG_OOB != 0 {
            return Err(KernelError::OperationNotSupported);
        }
        let len = m.data.len();
        if len > UDP6_MAX_PAYLOAD {
            return Err(KernelError::MessageTooLong);
        }
        let tx_cmsg = parse_tx_cmsg6(&m.control)?;

        let (daddr, dport, dscope) = if let Some(ref addr) = m.addr {
            let sa = parse_sin6(addr)?;
            (sa.addr, sa.port, sa.scope_id)
        } else {
            let st = self.state.lock();
            if !st.connected {
                return Err(KernelError::DestAddrRequired);
            }
            (st.raddr, st.rport, st.rscope)
        };
        if dport == 0 {
            return Err(KernelError::InvalidArgument);
        }

        // Dual-stack IPv4-mapped send.
        if let Some(v4) = daddr.to_ipv4_mapped() {
            if self.inet6.v6only() {
                return Err(KernelError::NetworkUnreachable);
            }
            let s4 = self.ensure_v4_shadow()?;
            let prev = m.addr.replace(encode_sin4(v4, dport).to_vec());
            let r = s4.sendmsg(m, flags);
            m.addr = prev;
            if r.is_ok()
                && !self.state.lock().bound
                && let Ok(bn) = s4.getname(false)
            {
                let lp = u16::from_be_bytes([bn[2], bn[3]]);
                let mut st = self.state.lock();
                if !st.bound && lp != 0 {
                    st.lport = lp;
                    st.bound = true;
                }
            }
            return r;
        }

        let daddr = if daddr.is_unspecified() {
            Ipv6Addr::LOOPBACK
        } else {
            daddr
        };
        let oif = tx_cmsg
            .pktinfo_ifindex
            .or((dscope != 0).then_some(dscope))
            .or_else(|| {
                (daddr.is_multicast() && self.inet6.mcast_if() != 0).then(|| self.inet6.mcast_if())
            })
            .unwrap_or_else(|| self.sk.bound_dev_if());

        if daddr.needs_scope_id() && oif == 0 {
            return Err(KernelError::InvalidArgument);
        }

        // Ensure local port is bound without nesting `self.state` -> `UDP6_TABLE`.
        let (bound_now, cur_laddr) = {
            let st = self.state.lock();
            (st.bound, st.laddr)
        };
        if !bound_now {
            let p = alloc_udp6_port(&self.sk.net, cur_laddr)?;
            let mut registered = false;
            {
                let mut st = self.state.lock();
                if !st.bound {
                    st.lport = p;
                    st.bound = true;
                    registered = true;
                }
            }
            if registered && let Some(me) = self.me.upgrade() {
                udp6_register(&me);
            }
        }
        let (laddr_bound, sport, no_check) = {
            let st = self.state.lock();
            (st.laddr, st.lport, st.no_check6_tx)
        };

        // Validate explicit IPV6_PKTINFO source address against local addresses
        // unless FREEBIND or TRANSPARENT is enabled.
        if let Some(src_req) = tx_cmsg.pktinfo_addr
            && !src_req.is_unspecified()
            && !self.inet6.flag(ip6f::FREEBIND)
            && !self.inet6.flag(ip6f::TRANSPARENT)
        {
            let dev = (oif != 0)
                .then(|| self.sk.net.dev_get_by_index(oif))
                .flatten();
            if !ipv6_chk_addr(&self.sk.net, src_req, dev.as_deref(), false) {
                return Err(KernelError::InvalidArgument);
            }
        }

        let saddr_req = tx_cmsg.pktinfo_addr.unwrap_or(laddr_bound);
        let rt = ip6_route_output(
            &self.sk.net,
            &Flowi6 {
                saddr: saddr_req,
                daddr,
                oif,
                proto: NEXTHDR_UDP,
                sport,
                dport,
                tclass: tx_cmsg.tclass.unwrap_or_else(|| self.inet6.tclass()),
                mark: self.sk.mark.load(Ordering::Relaxed),
                uid: self.sk.cred.fsuid,
                ..Flowi6::default()
            },
        )?;

        let payload = if len > 0 {
            m.data.take(len)?
        } else {
            Vec::new()
        };
        let ulen = UDP_HLEN + len;
        let mut skb = SkBuff::alloc_tx(ulen, Gfp::KERNEL).ok_or(KernelError::OutOfMemory)?;
        let buf = skb.put(ulen).ok_or(KernelError::OutOfMemory)?;
        buf[0..2].copy_from_slice(&sport.to_be_bytes());
        buf[2..4].copy_from_slice(&dport.to_be_bytes());
        buf[4..6].copy_from_slice(&(ulen as u16).to_be_bytes());
        buf[6..8].fill(0);
        if len > 0 {
            buf[UDP_HLEN..].copy_from_slice(&payload);
        }
        if !no_check {
            let init = pseudo_header_checksum(rt.saddr, daddr, NEXTHDR_UDP, ulen as u32);
            let ck = finish(init, csum(buf));
            let ck = if ck == 0 { 0xffff } else { ck };
            buf[6..8].copy_from_slice(&ck.to_be_bytes());
        }

        let hops = tx_cmsg.hop_limit.unwrap_or_else(|| {
            if daddr.is_multicast() {
                self.inet6.mcast_hops()
            } else {
                self.inet6.unicast_hops(rt.hoplimit)
            }
        });
        let tclass = tx_cmsg.tclass.unwrap_or_else(|| self.inet6.tclass());

        // Multicast loopback when MC_LOOP is set (skip when rt.dev is already loopback
        // since ip6_output will loop it back once).
        if daddr.is_multicast()
            && !rt.dev.is_loopback()
            && self.inet6.flag(ip6f::MC_LOOP)
            && let Some(mut copy) = SkBuff::alloc_tx(ulen, Gfp::ATOMIC)
            && let Some(cbuf) = copy.put(ulen)
        {
            cbuf.copy_from_slice(skb.head());
            udp6_rcv(
                &self.sk.net,
                &rt.dev,
                rt.saddr,
                daddr,
                hops,
                tclass,
                0,
                NEXTHDR_UDP,
                copy,
            );
        }

        self.sk.net.mib.udp6.inc(UDP_MIB_OUTDATAGRAMS);
        ipv6::ip6_output(&self.sk.net, &rt, skb, NEXTHDR_UDP, hops, tclass, 0)?;
        dev::netif_rx_flush_local();
        Ok(len)
    }

    fn recvmsg(&self, m: &mut RecvMsg<'_>, flags: i32) -> Result<usize, KernelError> {
        if flags & MSG_ERRQUEUE != 0 {
            return self.recv_err(m);
        }
        if flags & MSG_OOB != 0 {
            return Err(KernelError::OperationNotSupported);
        }
        let nonblock = flags & MSG_DONTWAIT != 0;
        let peek = flags & MSG_PEEK != 0;
        let trunc = flags & MSG_TRUNC != 0;
        let mut timeo = self.sk.rcv_timeo(nonblock);

        loop {
            // Check native IPv6 queue first.
            let pkt = {
                let mut q = self.rxq.lock();
                if peek {
                    if let Some(p) = q.front() {
                        let copy = crate::util::kalloc::with_gfp(Gfp::ATOMIC, || {
                            let mut data = crate::util::kmem::try_vec(p.data.len(), 0u8)?;
                            data.copy_from_slice(&p.data);
                            Ok::<Udp6Pkt, KernelError>(Udp6Pkt { data, info: p.info })
                        });
                        Some(copy?)
                    } else {
                        None
                    }
                } else {
                    let p = q.pop_front();
                    if let Some(ref pk) = p {
                        self.rxq_bytes.fetch_sub(pk.data.len(), Ordering::Relaxed);
                    }
                    p
                }
            };
            if let Some(p) = pkt {
                let copy_len = p.data.len().min(m.data.len());
                if copy_len > 0 {
                    m.data.put(0, &p.data[..copy_len])?;
                }
                if copy_len < p.data.len() {
                    m.flags |= MSG_TRUNC;
                }
                if m.want_name {
                    let scope = if p.info.saddr.needs_scope_id() {
                        p.info.ifindex
                    } else {
                        0
                    };
                    m.name = Some(encode_sin6(p.info.saddr, p.info.sport, 0, scope));
                }
                emit_rx_cmsg6(&self.inet6, &p.info, &mut m.cmsg);
                return Ok(if trunc { p.data.len() } else { copy_len });
            }

            // Check dual-stack IPv4 shadow socket if present.
            let v4 = self.state.lock().v4_shadow.clone();
            if let Some(s4) = v4 {
                match s4.recvmsg(m, flags | MSG_DONTWAIT) {
                    Ok(n) => {
                        if let Some(sin4) = m.name.take() {
                            m.name = Some(sin4_to_sin6(&sin4));
                        }
                        return Ok(n);
                    }
                    Err(KernelError::WouldBlock) => {}
                    Err(e) => return Err(e),
                }
            }

            if let Some(err) = self.sk.take_err() {
                return Err(err);
            }
            if self.sk.shutdown() & crate::net::sock::RCV_SHUTDOWN != 0 {
                return Ok(0);
            }
            timeo = self.sk.wait_data(timeo, || {
                self.has_readable()
                    || self.sk.has_err()
                    || self.sk.shutdown() & crate::net::sock::RCV_SHUTDOWN != 0
            })?;
        }
    }
}

impl Udp6Sock {
    fn recv_err(&self, m: &mut RecvMsg<'_>) -> Result<usize, KernelError> {
        let Some(e) = self.errq.lock().pop_front() else {
            return Err(KernelError::WouldBlock);
        };
        // struct sock_extended_err (16 bytes) + struct sockaddr_in6 offender (28 bytes)
        let mut data = alloc::vec![0u8; 16 + 28];
        data[0..4].copy_from_slice(&e.err.errno.to_ne_bytes());
        data[4] = EE_ORIGIN_ICMP6;
        data[5] = e.err.ty;
        data[6] = e.err.code;
        data[8..12].copy_from_slice(&e.err.info.to_ne_bytes());
        let off = encode_sin6(e.err.offender, 0, 0, 0);
        data[16..44].copy_from_slice(&off);
        m.cmsg
            .put(SOL_IPV6, crate::net::inet6::af_inet6::IPV6_RECVERR, &data);
        if m.want_name {
            m.name = Some(encode_sin6(e.err.inner_dst, e.err.inner_dport, 0, 0));
        }
        m.flags |= MSG_ERRQUEUE;
        Ok(0)
    }
}

/// Deliver an incoming IPv6 UDP datagram (`skb` starts at the 8-byte UDP header;
/// `hdr_off` bytes of IPv6/extension headers were pulled and can be restored via `unpull`).
#[allow(clippy::too_many_arguments)]
pub fn udp6_rcv(
    net: &NetNamespace,
    dev: &Arc<crate::net::device::NetDevice>,
    saddr: Ipv6Addr,
    daddr: Ipv6Addr,
    hop_limit: u8,
    tclass: u8,
    hdr_off: usize,
    orig_nexthdr: u8,
    mut skb: Box<SkBuff>,
) {
    if !skb.may_pull(UDP_HLEN) {
        net.mib.udp6.inc(UDP_MIB_INERRORS);
        return;
    }
    let sport = u16::from_be_bytes([skb.head()[0], skb.head()[1]]);
    let dport = u16::from_be_bytes([skb.head()[2], skb.head()[3]]);
    let ulen = u16::from_be_bytes([skb.head()[4], skb.head()[5]]) as usize;
    let cksum = u16::from_be_bytes([skb.head()[6], skb.head()[7]]);
    if ulen < UDP_HLEN || ulen > skb.len() {
        net.mib.udp6.inc(UDP_MIB_INERRORS);
        return;
    }
    if ulen < skb.len() {
        skb.trim(ulen);
    }

    let csum_ok = if cksum == 0 {
        false
    } else if skb.csum_unnecessary() {
        true
    } else {
        let init = pseudo_header_checksum(saddr, daddr, NEXTHDR_UDP, ulen as u32);
        finish(init, csum_view(skb.view())) == 0
    };

    let payload_len = ulen - UDP_HLEN;
    let Ok(mut payload) = crate::util::kmem::try_vec(payload_len, 0u8) else {
        return;
    };
    if payload_len > 0 && !skb.view().copy_bits(UDP_HLEN, &mut payload) {
        return;
    }

    let info = RxInfo6 {
        saddr,
        daddr,
        sport,
        dport,
        ifindex: dev.ifindex(),
        hop_limit,
        tclass,
    };

    let cands = udp6_snapshot_all();
    let mut delivered = false;
    let mut csum_err_counted = false;
    let is_mcast = daddr.is_multicast();
    let mut best_unicast: Option<(i32, Arc<Udp6Sock>)> = None;

    for s in cands {
        if s.sk.net.id != net.id {
            continue;
        }
        let st = s.state.lock();
        if !st.bound || st.lport != dport {
            continue;
        }
        if !st.laddr.is_unspecified() && st.laddr != daddr {
            continue;
        }
        if st.connected && (st.raddr != saddr || st.rport != sport) {
            continue;
        }
        let bif = s.sk.bound_dev_if();
        if bif != 0 && bif != dev.ifindex() {
            continue;
        }
        let allow_zero = st.no_check6_rx;
        let score = 1
            + i32::from(!st.laddr.is_unspecified()) * 2
            + i32::from(st.connected) * 4
            + i32::from(bif != 0) * 4;
        drop(st);

        if !csum_ok && !(cksum == 0 && allow_zero) {
            net.mib.udp6.inc(UDP_MIB_CSUMERRORS);
            net.mib.udp6.inc(UDP_MIB_INERRORS);
            csum_err_counted = true;
            continue;
        }

        if is_mcast {
            s.enqueue(Udp6Pkt {
                data: payload.clone(),
                info,
            });
            delivered = true;
        } else if best_unicast.as_ref().is_none_or(|(b, _)| score > *b) {
            best_unicast = Some((score, s));
        }
    }

    if let Some((_, target)) = best_unicast {
        target.enqueue(Udp6Pkt {
            data: payload,
            info,
        });
        delivered = true;
    }

    if delivered {
        net.mib.udp6.inc(UDP_MIB_INDATAGRAMS);
    } else if !csum_ok {
        // Invalid checksum with no matching socket: drop without ICMPv6 error
        // (Linux __udp6_lib_rcv csum_error).
        if !csum_err_counted {
            net.mib.udp6.inc(UDP_MIB_CSUMERRORS);
            net.mib.udp6.inc(UDP_MIB_INERRORS);
        }
    } else {
        net.mib.udp6.inc(UDP_MIB_NOPORTS);
        if !is_mcast && hdr_off > 0 && skb.unpull(hdr_off).is_some() {
            let orig_len = skb.len().min(ipv6::IPV6_MIN_MTU as usize);
            if let Ok(mut orig) = crate::util::kalloc::with_gfp(Gfp::ATOMIC, || {
                crate::util::kmem::try_vec(orig_len, 0u8)
            }) && skb.view().copy_bits(0, &mut orig)
            {
                crate::net::inet6::icmpv6::icmpv6_send(
                    net,
                    dev,
                    &crate::net::inet6::icmpv6::Icmp6Send {
                        orig_saddr: saddr,
                        orig_daddr: daddr,
                        orig_nexthdr,
                        orig_pkt: &orig,
                        err_type: crate::net::inet6::icmpv6::ty::DEST_UNREACH,
                        err_code: crate::net::inet6::icmpv6::code::PORT_UNREACH,
                        info: 0,
                    },
                );
            }
        }
    }
}

/// Deliver an ICMPv6 error to matching IPv6 UDP sockets.
pub fn udp6_err(net: &NetNamespace, err: &Icmp6Err) {
    for s in udp6_snapshot_all() {
        if s.sk.net.id != net.id {
            continue;
        }
        let st = s.state.lock();
        if !st.bound || st.lport != err.inner_sport {
            continue;
        }
        if st.connected && (st.raddr != err.inner_dst || st.rport != err.inner_dport) {
            continue;
        }
        let connected = st.connected;
        drop(st);
        if s.inet6.flag(ip6f::RECVERR) {
            let mut eq = s.errq.lock();
            if eq.len() < 32 {
                crate::util::kalloc::with_gfp(crate::mm::alloc::page_alloc::Gfp::ATOMIC, || {
                    if eq.try_reserve(1).is_ok() {
                        eq.push_back(Err6Pkt { err: *err });
                    }
                });
            }
            drop(eq);
            s.sk.error_report();
        } else if connected {
            s.sk.store_err(err.errno);
            s.sk.error_report();
        }
    }
}
