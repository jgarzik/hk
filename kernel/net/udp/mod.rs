//! Dual-stack IPv4 / IPv6 UDP (Linux `net/ipv4/udp.c`, `net/ipv6/udp.c`,
//! `datagram.c`).
//!
//! Both `AF_INET` and `AF_INET6` UDP sockets live in the single hashed
//! `UDP_TABLE` (`table`: hash by local port, `hash2` by `(addr, port)`, and
//! `hash4` by 4-tuple for connected sockets), from bind/autobind until close
//! (or disconnect of an autobound port). Dual-stack `AF_INET6` sockets with
//! `IPV6_V6ONLY == 0` handle `::ffff:a.b.c.d` traffic on the same socket
//! and receive queue (`UdpRxq`).
//!
//! Binding follows Linux dual-stack `SO_REUSEADDR`/`SO_REUSEPORT` rules
//! atomically under one port slot lock; ephemeral ports come from
//! `ip_local_port_range` at a keyed-hash offset. Receive lookup scores
//! candidates like Linux `compute_score`, spreads a `SO_REUSEPORT` group by
//! flow hash, delivers multicast/broadcast datagrams to every matching
//! socket, and runs `SO_ATTACH_FILTER` / `SO_ATTACH_BPF` (`filter_trim_cap`)
//! before charging `SO_RCVBUF` and global `udp_mem`.
//!
//! ## Locking (thread context only)
//!
//! Order: `Sock.lock` (sleeping owner, Linux `lock_sock`:
//! bind/connect/disconnect/autobind/setsockopt/cork, socket calls only) -> the
//! table's slot locks (`table`) -> `Inet.addr` (Spinlock leaf);
//! `Sock.rxq` and `Sock.errq` are separate leaves. Receive and ICMP/ICMPv6
//! error lookups walk slots under RCU, reading each candidate's `Inet.addr`,
//! and queue under the guard with `GFP_ATOMIC`. A socket's table references
//! are released a grace period after it leaves (Linux `SOCK_RCU_FREE`),
//! possibly in `rcuc/N`: its drop takes no sleeping lock. Only `op` is held
//! across a sleep or a transmit: a corked datagram (`UDP_CORK`, `MSG_MORE`)
//! is appended to and sent under it, as Linux under `lock_sock`.

pub mod mem;
mod output;
mod proc;
mod rx;
mod rxq;
mod table;

use output::Cork;
use rx::queue_rcv;
use rxq::UdpRxq;

pub(crate) use proc::{diag_one, walk_diag, walk_diag6};
pub use proc::{proc_net_udp, proc_net_udp6};
pub use rx::{udp_err, udp_rcv, udp6_err, udp6_rcv};

/// Size the table and `udp_mem` (Linux `udp_init`)
pub fn init() {
    table::init();
    mem::init();
}

use crate::net::core::dgram;
use crate::net::core::skb::SkbCb;
use crate::net::core::sock::{SHUTDOWN_MASK, SOL_SOCKET, Sock, sf};
use crate::net::core::sock_reuseport::{self, ReuseCb};
use crate::net::inet::af_inet::{self, Inet, SOL_IP};
use crate::net::inet::ipv4::Ipv4Addr;
use crate::net::inet::port::{BindInfo, Flow};
use crate::net::inet::route;
use crate::net::inet6::af_inet6::{self, Inet6, SOL_IPV6, parse_sin6_or_unspec};
use crate::net::inet6::ipv6::{IPV6_MIN_MTU, Ipv6Addr, NEXTHDR_UDP};
use crate::net::inet6::route::ip6_route_output;
use crate::net::mib::*;
use crate::net::msg::{MSG_ERRQUEUE, MSG_MORE, MSG_OOB, MSG_PEEK, RecvMsg, SendMsg};
use crate::net::socket::{
    AF_INET, AF_INET6, AF_UNSPEC, OptIn, OptOut, ProtoOps, SIOCINQ, SIOCOUTQ, SOCK_DGRAM, shut_bits,
};
use crate::net::uapi::{Family, IPPROTO_UDP, RouteType};
use crate::net::{IpAddr, NetRef};
use crate::sync::rcu::RcuPuts;
use crate::util::error::KernelError;
use crate::util::hlist_nulls::NullsLink;
use crate::util::kalloc::try_arc_cyclic;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};

/// The largest IPv4 packet
const IP_MAX_MTU: usize = route::IP_MAX_MTU as usize;
/// UDP header length
pub const UDP_HLEN: usize = 8;
/// Largest IPv4 payload (65535 - IP and UDP headers)
const UDP_MAX: usize = 65507;
/// Largest IPv6 payload (65535 - UDP header)
const UDP6_MAX: usize = 65535 - UDP_HLEN;
/// Socket level of UDP options
const SOL_UDP: i32 = 17;
/// `SOL_UDP` options (Linux `include/uapi/linux/udp.h`)
const UDP_CORK: i32 = 1;
const UDP_ENCAP: i32 = 100;
const UDP_NO_CHECK6_TX: i32 = 101;
const UDP_NO_CHECK6_RX: i32 = 102;
const UDP_SEGMENT: i32 = 103;
const UDP_GRO: i32 = 104;
/// `UDP_ENCAP` types taken without XFRM: none, L2TP (Linux
/// `udp_lib_setsockopt`; `UDP_ENCAP_ESPINUDP` needs `CONFIG_XFRM`)
const UDP_ENCAP_L2TPINUDP: i32 = 3;
/// Linux `UDP_MAX_SEGMENTS`
const UDP_MAX_SEGMENTS: usize = 1 << 7;

/// `UdpSock.uflags` bits (Linux `UDP_FLAGS_*`)
pub(super) mod uf {
    pub const CORK: u32 = 1 << 0;
    pub const NO_CHECK6_TX: u32 = 1 << 1;
    pub const NO_CHECK6_RX: u32 = 1 << 2;
    pub const GRO_ENABLED: u32 = 1 << 3;
}

/// Socket state protected by `self.sk.lock` (Linux `lock_sock`).
#[derive(Default)]
pub(crate) struct UdpOp {
    cork: Option<Cork>,
    /// Its `hash2` hash (Linux `udp_portaddr_hash`): set when hashed and on
    /// rehash under the socket lock.
    pub(super) portaddr_hash: u32,
    /// Its `hash4` hash (Linux `udp_lrpa_hash`): set when hashed there under
    /// the socket lock.
    pub(super) lrpa_hash: u32,
}

/// UDP encapsulation receive callback (Linux `udp_sock.encap_rcv`).
///
/// Called with an owned `*mut HkSkb` whose data starts at the UDP payload,
/// plus peer/local address metadata. Return `0` if consumed (handler took
/// ownership of `skb`), `> 0` to pass back to normal UDP queueing, or `< 0`
/// on drop/error (handler freed `skb`).
#[derive(Clone, Copy)]
pub struct UdpEncapRcv {
    pub func: hk_abi::drv::HkUdpEncapFn,
    pub ctx: *mut core::ffi::c_void,
}

// SAFETY: module callback stays valid until cleared via `set_encap_rcv(None)`.
unsafe impl Send for UdpEncapRcv {}
// SAFETY: callback is invoked concurrently from softnet RX threads.
unsafe impl Sync for UdpEncapRcv {}

/// A UDP socket of either family (`AF_INET` or `AF_INET6`).
pub struct UdpSock {
    sk: Sock,
    family: Family,
    /// Family-neutral IP options and authoritative address tuple (`inet.addr`,
    /// Spinlock leaf).
    pub inet: Inet,
    /// IPv6 socket options and multicast memberships (`Some` iff `Family::Inet6`).
    inet6: Option<Inet6>,
    /// State guarded by `self.sk.lock` (Linux `lock_sock`): bind, connect,
    /// disconnect, autobind, `IPV6_V6ONLY`, hash slot indices, and the
    /// datagram being corked.
    op: crate::net::core::sock_lock::SockCell<UdpOp>,
    /// A datagram is corked (Linux `up->pending`): set and cleared under
    /// `op`, read without it by sends choosing a path
    pending: AtomicBool,
    /// `UDP_CORK`, `UDP_NO_CHECK6_*`, `UDP_GRO` (Linux `udp_flags`)
    uflags: AtomicU32,
    /// `UDP_SEGMENT` (Linux `gso_size`)
    gso_size: AtomicU16,
    /// `UDP_ENCAP` (Linux `encap_type`)
    encap_type: AtomicU16,
    /// Optional kernel tunnel encapsulation receive hook (VXLAN, WireGuard).
    encap_rcv: crate::sync::SpinRwLock<Option<UdpEncapRcv>>,
    /// Connected (Linux `TCP_ESTABLISHED` state for datagram sockets)
    connected: AtomicBool,
    rxq: UdpRxq,
    /// Link on its port's `hash` slot (Linux `sk_node`)
    link: NullsLink,
    /// Link on its `(address, port)` `hash2` slot (Linux `udp_portaddr_node`)
    link2: NullsLink,
    /// Link on its four-tuple's `hash4` slot while connected (Linux
    /// `udp_lrpa_node`)
    link4: NullsLink,
    /// Its `SO_REUSEPORT` group (Linux `sk_reuseport_cb`)
    reuse: ReuseCb<UdpSock>,
    /// The table reference's deferred release (Linux `SOCK_RCU_FREE`)
    rcu: RcuPuts,
    me: Weak<UdpSock>,
}

impl Drop for UdpSock {
    fn drop(&mut self) {
        // Return any UDP receive-memory pages queued after `release()`.
        self.rxq.clear(&self.sk);
    }
}

crate::sock_data!(UdpSock, sk, op, UdpOp);

/// `socket(AF_INET, SOCK_DGRAM, 0 | IPPROTO_UDP)`
pub fn create() -> Result<Arc<dyn ProtoOps>, KernelError> {
    let net = crate::net::current_net_ns();
    Ok(create_in(net, Family::Inet)?)
}

/// `socket(AF_INET6, SOCK_DGRAM, 0 | IPPROTO_UDP)`
pub fn create6() -> Result<Arc<dyn ProtoOps>, KernelError> {
    let net = crate::net::current_net_ns();
    Ok(create_in(net, Family::Inet6)?)
}

pub(crate) fn create_in(net: NetRef, family: Family) -> Result<Arc<UdpSock>, KernelError> {
    let (af, inet6) = match family {
        Family::Inet6 => (AF_INET6, Some(Inet6::new(&net))),
        Family::Inet | Family::Unspec => (AF_INET, None),
    };
    try_arc_cyclic(|me| UdpSock {
        sk: Sock::new(net, af, SOCK_DGRAM, i32::from(IPPROTO_UDP)),
        family,
        inet: Inet::new(family),
        inet6,
        op: crate::net::core::sock_lock::SockCell::new(UdpOp::default()),
        pending: AtomicBool::new(false),
        uflags: AtomicU32::new(0),
        gso_size: AtomicU16::new(0),
        encap_type: AtomicU16::new(0),
        encap_rcv: crate::sync::SpinRwLock::new(None),
        connected: AtomicBool::new(false),
        rxq: UdpRxq::default(),
        link: NullsLink::new(),
        link2: NullsLink::new(),
        link4: NullsLink::new(),
        reuse: ReuseCb::new(),
        rcu: RcuPuts::new(),
        me: me.clone(),
    })
}

impl UdpSock {
    fn arc(&self) -> Arc<UdpSock> {
        self.me.upgrade().expect("udp socket alive")
    }

    fn inet6(&self) -> &Inet6 {
        self.inet6
            .as_ref()
            .expect("AF_INET6 UDP socket missing Inet6 state")
    }

    fn v6only(&self) -> bool {
        self.inet6.as_ref().is_some_and(Inet6::v6only)
    }

    fn addr(&self) -> af_inet::InetAddr {
        self.inet.get()
    }

    fn unspec_addr(&self) -> IpAddr {
        IpAddr::unspec(self.family)
    }

    fn inuse_mib(&self) -> usize {
        match self.family {
            Family::Inet6 => INUSE_UDP6,
            Family::Inet | Family::Unspec => INUSE_UDP,
        }
    }

    pub(super) fn uflag(&self, f: u32) -> bool {
        self.uflags.load(Ordering::Relaxed) & f != 0
    }

    /// Install or clear a kernel UDP tunnel receive hook (VXLAN, WireGuard).
    pub fn set_encap_rcv(&self, encap: Option<UdpEncapRcv>) {
        *self.encap_rcv.write() = encap;
        self.encap_type
            .store(u16::from(encap.is_some()), Ordering::Release);
    }

    /// Configure `IPV6_V6ONLY` on an `AF_INET6` UDP socket (kernel callers).
    pub fn set_v6only(&self, on: bool) -> Result<(), KernelError> {
        let Some(i6) = self.inet6.as_ref() else {
            return Err(KernelError::OperationNotSupported);
        };
        i6.set_flag(af_inet6::ip6f::V6ONLY, on);
        Ok(())
    }

    fn set_uflag(&self, f: u32, on: bool) {
        if on {
            self.uflags.fetch_or(f, Ordering::Relaxed);
        } else {
            self.uflags.fetch_and(!f, Ordering::Relaxed);
        }
    }

    /// How this socket looks to the dual-stack bind rules (address `addr`).
    fn bind_info(&self, addr: IpAddr) -> BindInfo {
        BindInfo {
            addr,
            v6only: self.v6only(),
            dev: self.sk.bound_dev_if(),
            reuse: self.sk.flag(sf::REUSEADDR),
            reuseport: self.sk.flag(sf::REUSEPORT),
            uid: self.sk.cred.euid.raw(),
            ..Default::default()
        }
    }

    /// Claim `port` (0 = ephemeral) for receive address `addr`; caller
    /// holds `op`. Returns the port.
    fn get_port(&self, op: &mut UdpOp, addr: IpAddr, port: u16) -> Result<u16, KernelError> {
        let me = self.arc();
        let info = self.bind_info(addr);
        let flow_saddr = match addr {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .unwrap_or_else(|| Ipv4Addr(table::v6_fold(v6))),
        };
        let flow = Flow {
            proto: IPPROTO_UDP,
            saddr: flow_saddr,
            ..Default::default()
        };
        let p = table::get_port(&me, op, &info, port, flow)?;
        // Linux udp_lib_get_port
        self.sk.net.mib.inuse_add(self.inuse_mib(), true);
        Ok(p)
    }

    /// Own the socket lock (`Sock.lock`, Linux `lock_sock`).
    pub(super) fn lock_sock(
        &self,
    ) -> crate::net::core::sock_lock::SockGuard<'_, UdpOp, crate::net::core::sock_lock::NoHooks>
    {
        crate::net::core::sock_lock::lock_data(self, &crate::net::core::sock_lock::NoHooks)
    }

    /// Linux `inet_autobind`: an ephemeral port on the bound address
    fn autobind(&self) -> Result<(), KernelError> {
        let mut g = self.lock_sock();
        self.autobind_locked(&mut g)
    }

    /// `autobind` with `op` held
    fn autobind_locked(&self, op: &mut UdpOp) -> Result<(), KernelError> {
        let a = self.addr();
        if a.sport != 0 {
            return Ok(());
        }
        let p = self
            .get_port(op, a.rcv_saddr, 0)
            .map_err(|_| KernelError::WouldBlock)?;
        self.inet.addr.lock().sport = p;
        Ok(())
    }

    /// Linux `udp_lib_unhash`
    fn unhash(&self, op: &mut UdpOp) {
        if table::unhash(self, op) {
            self.sk.net.mib.inuse_add(self.inuse_mib(), false);
        }
    }

    /// Linux `__udp_disconnect`: the peer and bound device cleared; an
    /// address `bind()` did not fix reset (rehashed if the port stays),
    /// a port it did not fix released.
    fn disconnect(&self) {
        let mut g = self.lock_sock();
        table::unhash4_on_disconnect(self, &mut g);
        self.connected.store(false, Ordering::Release);
        self.sk.set_bound_dev_if(0);
        let unspec = self.unspec_addr();
        let (addr_lock, port_lock) = {
            let mut a = self.inet.addr.lock();
            a.daddr = unspec;
            a.dport = 0;
            if !a.addr_lock {
                a.rcv_saddr = unspec;
                a.saddr = unspec;
            }
            (a.addr_lock, a.port_lock)
        };
        if !addr_lock && port_lock {
            table::rehash(self, &mut g);
        }
        if !port_lock {
            self.unhash(&mut g);
        }
    }

    /// `IP_MTU`: path MTU towards the connected IPv4 peer.
    fn mtu4(&self) -> Result<i32, KernelError> {
        if !self.connected.load(Ordering::Acquire) {
            return Err(KernelError::NotConnected);
        }
        let a = self.addr();
        let daddr = match a.daddr {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(v6) => v6.to_ipv4_mapped().ok_or(KernelError::NotConnected)?,
        };
        let saddr = match a.saddr {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(v6) => v6.to_ipv4_mapped().unwrap_or_default(),
        };
        let rt = route::output(&self.sk.net, daddr, saddr, self.sk.bound_dev_if())
            .map_err(|_| KernelError::NotConnected)?;
        Ok(rt.mtu as i32)
    }

    /// `IPV6_MTU`: path MTU towards the connected peer (or `None` when unconnected).
    fn mtu6(&self) -> Option<u32> {
        if !self.connected.load(Ordering::Acquire) {
            return None;
        }
        let a = self.addr();
        let IpAddr::V6(daddr) = a.daddr else {
            return None;
        };
        if let Some(v4) = daddr.to_ipv4_mapped() {
            let s4 = match a.saddr {
                IpAddr::V6(s6) => s6.to_ipv4_mapped().unwrap_or_default(),
                IpAddr::V4(s4) => s4,
            };
            return route::output(&self.sk.net, v4, s4, self.sk.bound_dev_if())
                .ok()
                .map(|rt| rt.mtu);
        }
        let s6 = match a.saddr {
            IpAddr::V6(s) if !s.is_ipv4_mapped() => s,
            _ => Ipv6Addr::UNSPECIFIED,
        };
        let oif = self.sk.bound_dev_if();
        let k = self.sk.out_key(NEXTHDR_UDP, a.sport, a.dport);
        ip6_route_output(&self.sk.net, &k.flow6(daddr, s6, oif))
            .ok()
            .map(|rt| rt.mtu.max(IPV6_MIN_MTU))
    }

    /// Linux `udp_lib_setsockopt` for `SOL_UDP`
    fn udp_setsockopt(&self, opt: i32, v: OptIn) -> Result<(), KernelError> {
        let val = v.int()?;
        match opt {
            UDP_CORK => {
                self.set_uflag(uf::CORK, val != 0);
                if val == 0 {
                    let mut g = self.lock_sock();
                    let _ = self.push(&mut g.cork);
                }
            }
            UDP_ENCAP => match val {
                0 | UDP_ENCAP_L2TPINUDP => self.encap_type.store(val as u16, Ordering::Relaxed),
                _ => return Err(KernelError::NoProtocolOption),
            },
            UDP_NO_CHECK6_TX => self.set_uflag(uf::NO_CHECK6_TX, val != 0),
            UDP_NO_CHECK6_RX => self.set_uflag(uf::NO_CHECK6_RX, val != 0),
            UDP_SEGMENT => {
                if !(0..=i32::from(u16::MAX)).contains(&val) {
                    return Err(KernelError::InvalidArgument);
                }
                self.gso_size.store(val as u16, Ordering::Relaxed);
            }
            UDP_GRO => self.set_uflag(uf::GRO_ENABLED, val != 0),
            _ => return Err(KernelError::NoProtocolOption),
        }
        Ok(())
    }

    /// Linux `udp_lib_getsockopt`
    fn udp_getsockopt(&self, opt: i32) -> Result<OptOut, KernelError> {
        let v = match opt {
            UDP_CORK => i32::from(self.uflag(uf::CORK)),
            UDP_ENCAP => i32::from(self.encap_type.load(Ordering::Relaxed)),
            UDP_NO_CHECK6_TX => i32::from(self.uflag(uf::NO_CHECK6_TX)),
            UDP_NO_CHECK6_RX => i32::from(self.uflag(uf::NO_CHECK6_RX)),
            UDP_SEGMENT => i32::from(self.gso_size.load(Ordering::Relaxed)),
            UDP_GRO => i32::from(self.uflag(uf::GRO_ENABLED)),
            _ => return Err(KernelError::NoProtocolOption),
        };
        Ok(OptOut::Int(v))
    }

    /// Commit a validated IPv4 or IPv6 bind under `op` (Linux `__inet_bind` /
    /// `__inet6_bind`).
    fn bind_commit(
        &self,
        rcv_saddr: IpAddr,
        saddr: IpAddr,
        port: u16,
        scope_id: u32,
        v4_mapped: bool,
    ) -> Result<(), KernelError> {
        let mut g = self.lock_sock();
        if self.addr().sport != 0 {
            return Err(KernelError::InvalidArgument);
        }
        // Re-check IPV6_V6ONLY under `op` (serialized with setsockopt).
        if v4_mapped && self.v6only() {
            return Err(KernelError::InvalidArgument);
        }
        let no_port = port == 0 && self.inet.flag(af_inet::ipf::BIND_NO_PORT);
        let old_bif = self.sk.bound_dev_if();
        if scope_id != 0 {
            self.sk.set_bound_dev_if(scope_id);
        }
        self.inet.set_saddrs(rcv_saddr, saddr);
        let p = if no_port {
            0
        } else {
            match self.get_port(&mut g, rcv_saddr, port) {
                Ok(p) => p,
                Err(e) => {
                    let u = self.unspec_addr();
                    self.inet.set_saddrs(u, u);
                    if scope_id != 0 {
                        self.sk.set_bound_dev_if(old_bif);
                    }
                    return Err(e);
                }
            }
        };
        {
            let mut st = self.inet.addr.lock();
            st.sport = p;
            // Every address except `0.0.0.0` / `::` (so `::ffff:0.0.0.0` locks).
            st.addr_lock = !rcv_saddr.is_unspecified();
            st.port_lock = port != 0;
        }
        Ok(())
    }

    /// IPv4 bind (`Family::Inet`).
    fn bind4(&self, a: &[u8]) -> Result<(), KernelError> {
        let (addr, port, ty) = af_inet::bind_check(&self.sk, &self.inet, a)?;
        let saddr = if matches!(ty, RouteType::Multicast | RouteType::Broadcast) {
            Ipv4Addr::default()
        } else {
            addr
        };
        self.bind_commit(IpAddr::V4(addr), IpAddr::V4(saddr), port, 0, false)
    }

    /// Dual-stack IPv6 bind (`Family::Inet6`, including `::`, specific IPv6,
    /// link-local `scope_id`, and `::ffff:a.b.c.d` when `!IPV6_V6ONLY`).
    fn bind6(&self, a: &[u8]) -> Result<(), KernelError> {
        let b = af_inet6::bind_check(
            &self.sk,
            &self.inet,
            Some(self.inet6()),
            a,
            af_inet6::Bind6Opts {
                check_port: true,
                allow_multicast: true,
                v4_mapped: af_inet6::V4MappedBind::Allow,
            },
        )?;
        self.bind_commit(
            IpAddr::V6(b.addr),
            IpAddr::V6(b.saddr),
            b.port,
            b.scope_id,
            b.addr.is_ipv4_mapped(),
        )
    }

    /// Commit a routed IPv4, dual-stack v4-mapped, or native IPv6 connect
    /// under `op` (update tuple, rehash `hash2` if local address changed, mark
    /// connected, update `SO_REUSEPORT`, and insert on `hash4`).
    fn connect_commit(
        &self,
        g: &mut UdpOp,
        cur: &af_inet::InetAddr,
        new_laddr: IpAddr,
        daddr: IpAddr,
        dport: u16,
        new_bif: Option<u32>,
    ) {
        if let Some(bif) = new_bif {
            self.sk.set_bound_dev_if(bif);
        }
        let rehash = (!cur.addr_lock || cur.rcv_saddr.is_any()) && cur.rcv_saddr != new_laddr;
        if rehash {
            table::unhash4_on_disconnect(self, g);
        }
        {
            let mut s = self.inet.addr.lock();
            s.daddr = daddr;
            s.dport = dport;
            if !s.addr_lock || s.saddr.is_any() {
                s.saddr = new_laddr;
            }
            if rehash {
                s.rcv_saddr = new_laddr;
            }
        }
        if rehash {
            table::rehash(self, g);
        }
        self.connected.store(true, Ordering::Release);
        if !self.reuse.is_none() {
            self.reuse.set_conns(&sock_reuseport::lock());
        }
        table::hash4(self, g);
    }

    /// IPv4 connect (`Family::Inet`).
    fn connect4(&self, a: &[u8]) -> Result<(), KernelError> {
        if af_inet::sa_family(a)? == AF_UNSPEC {
            self.disconnect();
            return Ok(());
        }
        let (daddr, dport) = af_inet::sin_parse(a, false)?;
        let mut g = self.lock_sock();
        self.autobind_locked(&mut g)?;
        let cur = self.addr();
        let rt = self.route4(
            daddr,
            cur.saddr.as_v4().unwrap_or_default(),
            self.sk.bound_dev_if(),
            dport,
            self.inet.tos(),
            self.sk.mark.load(Ordering::Relaxed),
        )?;
        self.connect_commit(
            &mut g,
            &cur,
            IpAddr::V4(rt.saddr),
            IpAddr::V4(rt.daddr),
            dport,
            None,
        );
        Ok(())
    }

    /// Dual-stack IPv6 connect (`Family::Inet6`, native IPv6 or `::ffff:a.b.c.d`).
    fn connect6(&self, a: &[u8]) -> Result<(), KernelError> {
        let Some(sa) = parse_sin6_or_unspec(a)? else {
            self.disconnect();
            return Ok(());
        };

        // IPv4-mapped connect (`::ffff:a.b.c.d`).
        if let Some(v4) = sa.addr.to_ipv4_mapped() {
            if self.v6only() {
                return Err(KernelError::NetworkUnreachable);
            }
            let mut g = self.lock_sock();
            let cur = self.addr();
            // Reject if explicitly bound to a non-wildcard native IPv6 address.
            let cur_saddr4 = match cur.saddr {
                IpAddr::V6(v6) if v6.is_unspecified() => Ipv4Addr(0),
                IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                    Some(s4) => s4,
                    None if cur.addr_lock => return Err(KernelError::NetworkUnreachable),
                    None => Ipv4Addr(0),
                },
                IpAddr::V4(s4) => s4,
            };
            self.autobind_locked(&mut g)?;
            let rt = self.route4(
                v4,
                cur_saddr4,
                self.sk.bound_dev_if(),
                sa.port,
                self.inet.tos(),
                self.sk.mark.load(Ordering::Relaxed),
            )?;
            self.connect_commit(
                &mut g,
                &cur,
                IpAddr::V6(Ipv6Addr::from_ipv4_mapped(rt.saddr)),
                IpAddr::V6(Ipv6Addr::from_ipv4_mapped(rt.daddr)),
                sa.port,
                None,
            );
            return Ok(());
        }

        // Native IPv6 connect.
        let daddr = if sa.addr.is_unspecified() {
            Ipv6Addr::LOOPBACK
        } else {
            sa.addr
        };
        let mut g = self.lock_sock();
        let new_bif =
            af_inet6::connect_scope_dev(&self.sk, Some(self.inet6()), daddr, sa.scope_id)?;
        let cur = self.addr();
        let cur_saddr6 = match cur.saddr {
            IpAddr::V6(v6) if !v6.is_ipv4_mapped() => v6,
            // Linux ip6_dst_lookup_tail: no way from a v4-mapped source
            // to a native peer
            IpAddr::V6(_) if cur.addr_lock => {
                return Err(KernelError::AddressFamilyNotSupported);
            }
            _ => Ipv6Addr::UNSPECIFIED,
        };
        self.autobind_locked(&mut g)?;
        let sport = self.addr().sport;
        let oif = af_inet6::connect_oif(&self.sk, self.inet6(), daddr, new_bif);
        let mut k = self.sk.out_key(NEXTHDR_UDP, sport, sa.port);
        k.tos = self.inet6().tclass();
        let rt = ip6_route_output(&self.sk.net, &k.flow6(daddr, cur_saddr6, oif))?;
        self.connect_commit(
            &mut g,
            &cur,
            IpAddr::V6(rt.saddr),
            IpAddr::V6(daddr),
            sa.port,
            new_bif,
        );
        Ok(())
    }
}

impl ProtoOps for UdpSock {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn sk(&self) -> &Sock {
        &self.sk
    }

    fn release(&self) {
        if let Some(inet6) = &self.inet6 {
            inet6.release_mc(&self.sk.net);
        }
        // Linux udp_destroy_sock: udp_flush_pending_frames + unhash
        {
            let mut g = self.lock_sock();
            self.flush(&mut g.cork);
            self.unhash(&mut g);
        }
        self.sk.set_shutdown(SHUTDOWN_MASK);
        self.rxq.clear(&self.sk);
        self.sk.purge_err();
        // Linux sk_common_release's sock_put: the last reference
        self.sk.free();
    }

    /// Linux `inet_bind` / `inet6_bind` for UDP
    fn bind(&self, a: &[u8]) -> Result<(), KernelError> {
        match self.family {
            Family::Inet6 => self.bind6(a),
            Family::Inet | Family::Unspec => self.bind4(a),
        }
    }

    /// Linux `inet_dgram_connect` + `__ip4_datagram_connect` / `ip6_datagram_connect`
    fn connect(&self, a: &[u8], _nonblock: bool) -> Result<(), KernelError> {
        match self.family {
            Family::Inet6 => self.connect6(a),
            Family::Inet | Family::Unspec => self.connect4(a),
        }
    }

    fn getname(&self, peer: bool) -> Result<Vec<u8>, KernelError> {
        self.inet.getname(
            self.family,
            self.sk.bound_dev_if(),
            self.connected.load(Ordering::Acquire),
            peer,
        )
    }

    /// Linux `udp_poll` / `datagram_poll`
    fn poll(&self) -> u16 {
        dgram::poll(&self.sk, !self.sk.rxq_is_empty())
    }

    fn ioctl(&self, cmd: u32, arg: u64) -> Result<i64, KernelError> {
        let v = match cmd {
            SIOCINQ => self.inq(),
            SIOCOUTQ => 0,
            _ => return Err(KernelError::NotTty),
        };
        crate::uaccess::ioctl_read(arg, || Ok(v as i32))
    }

    /// Payload length of the first queued datagram (Linux `first_packet_length`)
    fn inq(&self) -> usize {
        self.sk.rxq_inq()
    }

    /// Linux `inet_shutdown` for datagram sockets: `ENOTCONN` when not
    /// connected (the shutdown bits are still set, waking pollers)
    fn shutdown(&self, how: i32) -> Result<(), KernelError> {
        let bits = shut_bits(how)?;
        self.sk.set_shutdown(bits);
        if !self.connected.load(Ordering::Acquire) {
            return Err(KernelError::NotConnected);
        }
        Ok(())
    }

    fn setsockopt(&self, level: i32, opt: i32, v: OptIn) -> Option<Result<(), KernelError>> {
        match level {
            SOL_SOCKET => None,
            SOL_UDP => Some(self.udp_setsockopt(opt, v)),
            SOL_IP => Some({
                let _g = self.lock_sock();
                self.inet.setsockopt(&self.sk, opt, v)
            }),
            SOL_IPV6 if self.family == Family::Inet6 => Some({
                let _g = self.lock_sock();
                let num = self.addr().sport != 0;
                self.inet6().setsockopt(&self.sk, &self.inet, opt, v, num)
            }),
            _ => Some(Err(KernelError::NoProtocolOption)),
        }
    }

    fn getsockopt(&self, level: i32, opt: i32, _v: OptIn) -> Option<Result<OptOut, KernelError>> {
        match level {
            SOL_SOCKET => None,
            SOL_UDP => Some(self.udp_getsockopt(opt)),
            SOL_IP if opt == af_inet::IP_MTU => Some(self.mtu4().map(OptOut::Int)),
            SOL_IP => Some(self.inet.getsockopt(opt)),
            SOL_IPV6 if self.family == Family::Inet6 && opt == af_inet6::IPV6_ADDRFORM => {
                Some(af_inet6::addrform(self.connected.load(Ordering::Acquire)))
            }
            SOL_IPV6 if self.family == Family::Inet6 => {
                let mtu = (opt == af_inet6::IPV6_MTU).then(|| self.mtu6()).flatten();
                Some(self.inet6().getsockopt(&self.inet, opt, mtu))
            }
            // Linux do_ip_getsockopt: other levels are EOPNOTSUPP
            _ => Some(Err(KernelError::OperationNotSupported)),
        }
    }

    /// Linux `udp_sendmsg` / `udpv6_sendmsg`
    fn sendmsg(&self, m: &mut SendMsg<'_>, flags: i32) -> Result<usize, KernelError> {
        if self.family == Family::Inet6 {
            return self.sendmsg6(m, flags);
        }
        // Linux inet_sendmsg -> inet_send_prepare: an unhashed socket gets an
        // ephemeral port before udp_sendmsg runs, a corked one too.
        self.autobind()?;
        if flags & MSG_OOB != 0 {
            return Err(KernelError::OperationNotSupported);
        }
        let len = m.data.len();
        if len > 0xffff {
            return Err(KernelError::MessageTooLong);
        }
        let corkreq = self.uflag(uf::CORK) || flags & MSG_MORE != 0;
        if let Some(n) = self.try_cork_append(m, len, flags, corkreq)? {
            return Ok(n);
        }
        let (daddr, dport) = self.dest4(m)?;
        self.sendmsg4_to(m, flags, daddr, dport)
    }

    /// Linux `udp_recvmsg` / `udpv6_recvmsg`
    fn recvmsg(&self, m: &mut RecvMsg<'_>, flags: i32) -> Result<usize, KernelError> {
        if flags & MSG_ERRQUEUE != 0 {
            return match self.family {
                Family::Inet6 => {
                    let inet6 = self.inet6();
                    crate::net::errqueue::recv_error(&self.sk, m, |rx, c| {
                        if rx.saddr.is_v4() {
                            self.inet.recv_cmsgs(&self.sk.net, c, rx, None);
                        }
                        inet6.recv_cmsgs(c, rx);
                    })
                }
                Family::Inet | Family::Unspec => af_inet::ip_recv_error(&self.sk, &self.inet, m),
            };
        }
        if flags & MSG_OOB != 0 {
            return Err(KernelError::OperationNotSupported);
        }
        let mut off = self.sk.peek_offset(flags);
        let Some(d) = self.rxq.recv(&self.sk, flags, &mut off)? else {
            return Ok(0);
        };
        let peeking = flags & MSG_PEEK != 0;
        let is_v6_pkt = matches!(d.cb, SkbCb::Inet(cb) if cb.info.saddr.is_v6());
        let r = self.deliver(m, &d, flags, off.max(0) as usize);
        if !peeking {
            let f = if r.is_ok() {
                UDP_MIB_INDATAGRAMS
            } else {
                self.sk.drops.fetch_add(1, Ordering::Relaxed);
                UDP_MIB_INERRORS
            };
            if is_v6_pkt {
                self.sk.net.mib.udp6.inc(f);
            } else {
                self.sk.net.mib.udp.inc(f);
            }
        }
        if let Ok(n) = r {
            let n = n as i32;
            self.sk.peek_offset_bwd(if peeking { -n } else { n });
        }
        r
    }

    /// Linux `sk_set_peek_off` via `udp_set_peek_off`
    fn peek_off(&self, set: Option<i32>) -> Result<i32, KernelError> {
        if let Some(val) = set {
            let _g = self.lock_sock();
            self.sk.set_peek_off(val);
        }
        Ok(self.sk.peek_off.load(Ordering::Relaxed))
    }

    fn set_incoming_cpu(&self, val: i32) {
        // `sock_setsockopt` already holds `Sock.lock`.
        if self.reuse.is_none() {
            return self.sk.set_incoming_cpu(val);
        }
        self.reuse
            .set_incoming_cpu(self, val, &sock_reuseport::lock());
    }
}

#[cfg(test)]
mod tests;
