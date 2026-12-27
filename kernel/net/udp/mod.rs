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
//! Order: `UdpSock.op` (sleeping `sync::Mutex`, Linux `lock_sock`:
//! bind/connect/disconnect/autobind/IPV6_V6ONLY, socket calls only) -> the
//! table's slot locks (`table`) -> `UdpSock.addr` (Spinlock leaf); `Inet.addr`
//! is a separate leaf never nested with `UdpSock.addr` or any table slot;
//! `UdpSock.rxq` and `Sock.errq` are separate leaves. Receive and ICMP/ICMPv6
//! error lookups walk slots under RCU, reading each candidate's `UdpSock.addr`,
//! and queue under the guard with `GFP_ATOMIC`. A socket's table references
//! are released a grace period after it leaves (Linux `SOCK_RCU_FREE`),
//! possibly in `rcuc/N`: its drop takes no sleeping lock. Only `op` is held
//! across a sleep or a transmit: a corked datagram (`UDP_CORK`, `MSG_MORE`)
//! is appended to and sent under it, as Linux under `lock_sock`.

pub mod mem;
mod rxq;
mod table;
use rxq::UdpRxq;
use table::{Key4, Key6};

/// Size the table and `udp_mem` (Linux `udp_init`)
pub fn init() {
    table::init();
    mem::init();
}

use crate::mm::alloc::page_alloc::Gfp;
use crate::net::core::csum::{csum_view, finish, pseudo};
use crate::net::core::dgram;
use crate::net::core::features;
use crate::net::core::gso::{Gso, GsoType};
use crate::net::core::skb::{SkBuff, SkbCb};
use crate::net::core::skb_data::View;
use crate::net::core::sock::{SHUTDOWN_MASK, SOL_SOCKET, Sock, sf};
use crate::net::core::sock_reuseport::{self, ReuseCb};
use crate::net::inet::af_inet::{self, Inet, RxInfo, SOL_IP};
use crate::net::inet::ipv4::{self, IpParams, Ipv4Addr, TxOpt, pmtu};
use crate::net::inet::port::{BindInfo, Flow};
use crate::net::inet::route;
use crate::net::inet6::af_inet6::{
    self, IPV6_V6ONLY, Inet6, SOL_IPV6, encode_sin6, ip6f, parse_sin6, parse_sin6_or_unspec,
    parse_tx_cmsg6,
};
use crate::net::inet6::icmpv6::Icmp6Err;
use crate::net::inet6::ifaddr::ipv6_chk_addr;
use crate::net::inet6::ipv6::{self, IPV6_MIN_MTU, Ipv6Addr, NEXTHDR_UDP};
use crate::net::inet6::route::ip6_route_output;
use crate::net::mib::*;
use crate::net::msg::{
    MSG_CONFIRM, MSG_ERRQUEUE, MSG_MORE, MSG_OOB, MSG_PEEK, MSG_PROBE, RecvMsg, SendMsg, cmsgs,
};
use crate::net::netlink::sock_diag::{FullSock, InetDiagEntry, InetWant, Pos, SkMemInfo};
use crate::net::sockcm::SockCm;
use crate::net::socket::{
    AF_INET, AF_INET6, AF_UNSPEC, OptIn, OptOut, ProtoOps, SIOCINQ, SIOCOUTQ, SOCK_DGRAM, shut_bits,
};
use crate::net::uapi::IPPROTO_UDP;
use crate::net::uapi::{Family, RouteType};
use crate::net::{EtherType, IpAddr, NetNamespace, NetRef};
use crate::sync::Spinlock;
use crate::sync::rcu::RcuPuts;
use crate::task::current::current;
use crate::util::error::KernelError;
use crate::util::hlist_nulls::NullsLink;
use crate::util::kalloc::try_arc_cyclic;
use alloc::boxed::Box;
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

/// Family-neutral bound and connected address tuple of a `UdpSock`, guarded
/// by one leaf `Spinlock` so RCU lookups read a consistent snapshot.
#[derive(Clone, Copy, Debug)]
pub(super) struct UdpAddr {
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

impl UdpAddr {
    const fn new(family: Family) -> Self {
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

/// What a datagram's bytes and IP parameters leave open
#[derive(Clone, Copy)]
struct Dgram {
    sport: u16,
    dport: u16,
    /// `UDP_SEGMENT` (0: one datagram)
    gso: u16,
    mark: u32,
    priority: u32,
    /// The MTU it is made for (Linux `cork->fragsize`)
    fragsize: usize,
    /// Built by `MSG_MORE` or `UDP_CORK` sends
    corked: bool,
}

/// A corked IPv4 datagram (Linux `up->pending`, `up->len`, `inet->cork` and
/// the `sk_write_queue` it fills).
struct Cork4 {
    rt: route::HeldRt,
    dport: u16,
    /// Linux `cork->tos` (the socket's or the `IP_TOS` cmsg's)
    tos: u8,
    /// Linux `cork->ttl` (an `IP_TTL` cmsg's; `None`: the socket's at send)
    ttl: Option<u8>,
    /// Linux `cork->mark` and `cork->priority`
    mark: u32,
    priority: u32,
    /// Linux `cork->fragsize`: the MTU when corked
    fragsize: usize,
    gso: u16,
    /// Bytes appended, the UDP header counted (Linux `up->len`)
    len: usize,
    data: Vec<u8>,
    /// `MSG_CONFIRM` of the send that corked it
    confirm: bool,
    /// Its options (Linux `cork->opt`, `ip_setup_cork`)
    opt: Option<ipv4::TxOpt>,
}

/// A corked native IPv6 datagram (Linux `up->pending == AF_INET6`,
/// `inet->cork.base` and `inet->cork.v6`).
struct Cork6 {
    rt: crate::net::inet6::route::Rt6Info,
    dport: u16,
    hops: u8,
    tclass: u8,
    mark: u32,
    priority: u32,
    fragsize: usize,
    gso: u16,
    /// Bytes appended, the UDP header counted (Linux `up->len`)
    len: usize,
    data: Vec<u8>,
}

/// Pending corked UDP datagram (IPv4 or native IPv6).
enum Cork {
    V4(Cork4),
    V6(Cork6),
}

/// Socket state protected by [`UdpSock::op`] (Linux `lock_sock`).
#[derive(Default)]
pub(super) struct UdpOp {
    cork: Option<Cork>,
    /// Its `hash2` hash (Linux `udp_portaddr_hash`): set when hashed and on
    /// rehash under the socket lock.
    pub(super) portaddr_hash: u32,
    /// Its `hash4` hash (Linux `udp_lrpa_hash`): set when hashed there under
    /// the socket lock.
    pub(super) lrpa_hash: u32,
}

/// A UDP socket of either family (`AF_INET` or `AF_INET6`).
pub struct UdpSock {
    sk: Sock,
    family: Family,
    pub inet: Inet,
    /// IPv6 socket options and multicast memberships (`Some` iff `Family::Inet6`).
    inet6: Option<Inet6>,
    /// Authoritative local/remote address tuple (Spinlock leaf).
    addr: Spinlock<UdpAddr>,
    /// Socket lock (Linux `lock_sock`, which sleeps): bind, connect,
    /// disconnect, autobind, `IPV6_V6ONLY`, hash slot indices, and the
    /// datagram being corked
    op: crate::sync::Mutex<UdpOp>,
    /// A datagram is corked (Linux `up->pending`): set and cleared under
    /// `op`, read without it by sends choosing a path
    pending: AtomicBool,
    /// `UDP_CORK`, `UDP_NO_CHECK6_*`, `UDP_GRO` (Linux `udp_flags`)
    uflags: AtomicU32,
    /// `UDP_SEGMENT` (Linux `gso_size`)
    gso_size: AtomicU16,
    /// `UDP_ENCAP` (Linux `encap_type`)
    encap_type: AtomicU16,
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

fn create_in(net: NetRef, family: Family) -> Result<Arc<UdpSock>, KernelError> {
    let (af, inet6) = match family {
        Family::Inet6 => (AF_INET6, Some(Inet6::new(&net))),
        Family::Inet | Family::Unspec => (AF_INET, None),
    };
    try_arc_cyclic(|me| UdpSock {
        sk: Sock::new(net, af, SOCK_DGRAM, i32::from(IPPROTO_UDP)),
        family,
        inet: Inet::default(),
        inet6,
        addr: Spinlock::new(UdpAddr::new(family)),
        op: crate::sync::Mutex::new(UdpOp::default()),
        pending: AtomicBool::new(false),
        uflags: AtomicU32::new(0),
        gso_size: AtomicU16::new(0),
        encap_type: AtomicU16::new(0),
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

    fn addr(&self) -> UdpAddr {
        *self.addr.lock()
    }

    fn unspec_addr(&self) -> IpAddr {
        match self.family {
            Family::Inet6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            Family::Inet | Family::Unspec => IpAddr::V4(Ipv4Addr(0)),
        }
    }

    fn inuse_mib(&self) -> usize {
        match self.family {
            Family::Inet6 => INUSE_UDP6,
            Family::Inet | Family::Unspec => INUSE_UDP,
        }
    }

    /// Mirror `UdpAddr` to `self.inet.addr` (separate leaf, never nested
    /// with `self.addr` or any table slot) so `Inet::params_segs`,
    /// `getsockopt(IP_PROTOCOL)` and sock_diag's bytecode stay exact.
    fn sync_inet_addr(&self, a: UdpAddr) {
        let mut ia = self.inet.addr.lock();
        ia.sport = a.sport;
        ia.dport = a.dport;
        ia.addr_lock = a.addr_lock;
        ia.port_lock = a.port_lock;
        ia.daddr = match a.daddr {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(v6) => v6.to_ipv4_mapped().unwrap_or_default(),
        };
        ia.rcv_saddr = match a.rcv_saddr {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(v6) => v6.to_ipv4_mapped().unwrap_or_default(),
        };
        ia.saddr = match a.saddr {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(v6) => v6.to_ipv4_mapped().unwrap_or_default(),
        };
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

    /// Linux `inet_autobind`: an ephemeral port on the bound address
    fn autobind(&self) -> Result<(), KernelError> {
        let mut g = self.op.lock();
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
        let cur = {
            let mut st = self.addr.lock();
            st.sport = p;
            *st
        };
        self.sync_inet_addr(cur);
        Ok(())
    }

    /// Linux `udp_lib_unhash`
    fn unhash(&self, op: &mut UdpOp) {
        if table::unhash(self, op) {
            self.sk.net.mib.inuse_add(self.inuse_mib(), false);
            let cur = self.addr();
            self.sync_inet_addr(cur);
        }
    }

    /// Linux `__udp_disconnect`: the peer and bound device cleared; an
    /// address `bind()` did not fix reset (rehashed if the port stays),
    /// a port it did not fix released.
    fn disconnect(&self) {
        let mut g = self.op.lock();
        table::unhash4_on_disconnect(self, &mut g);
        self.connected.store(false, Ordering::Release);
        self.sk.set_bound_dev_if(0);
        let unspec = self.unspec_addr();
        let (cur, addr_lock, port_lock) = {
            let mut a = self.addr.lock();
            a.daddr = unspec;
            a.dport = 0;
            a.rscope = 0;
            if !a.addr_lock {
                a.rcv_saddr = unspec;
                a.saddr = unspec;
                a.lscope = 0;
            }
            (*a, a.addr_lock, a.port_lock)
        };
        self.sync_inet_addr(cur);
        if !addr_lock && port_lock {
            table::rehash(self, &mut g);
        }
        if !port_lock {
            self.unhash(&mut g);
        }
    }

    /// Destination of an IPv4 send: `msg_name` or the connected peer.
    fn dest4(&self, m: &SendMsg<'_>) -> Result<(Ipv4Addr, u16), KernelError> {
        if let Some(a) = &m.addr {
            let (addr, port) = af_inet::sin_parse(a, true)?;
            if port == 0 {
                return Err(KernelError::InvalidArgument);
            }
            return Ok((addr, port));
        }
        if !self.connected.load(Ordering::Acquire) {
            return Err(KernelError::DestAddrRequired);
        }
        let a = self.addr();
        Ok((a.daddr.as_v4().unwrap_or_default(), a.dport))
    }

    /// Output IPv4 route checked for broadcast permission (`EACCES` without
    /// `SO_BROADCAST`).
    fn route4(
        &self,
        daddr: Ipv4Addr,
        saddr: Ipv4Addr,
        oif: u32,
        dport: u16,
        tos: u8,
        mark: u32,
    ) -> Result<route::Rtable, KernelError> {
        // Linux ip_route_connect / udp_sendmsg's flowi4_init_output
        let mut k = self.sk.out_key(IPPROTO_UDP, self.addr().sport, dport);
        (k.tos, k.mark) = (tos & 0xfc, mark);
        k.anysrc = self.inet.anysrc();
        let rt = route::output_key(&self.sk.net, daddr, saddr, oif, &k)
            .inspect_err(|e| self.sk.net.mib.route_err(e))?;
        if rt.rtype == RouteType::Broadcast && !self.sk.flag(sf::BROADCAST) {
            return Err(KernelError::PermissionDenied);
        }
        Ok(rt)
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
        let oif = if a.rscope != 0 {
            a.rscope
        } else {
            self.sk.bound_dev_if()
        };
        let k = self.sk.out_key(NEXTHDR_UDP, a.sport, a.dport);
        ip6_route_output(&self.sk.net, &k.flow6(daddr, s6, oif))
            .ok()
            .map(|rt| rt.mtu.max(IPV6_MIN_MTU))
    }

    /// Queue a local `EMSGSIZE` error of an IPv4 send, an `AF_INET6`
    /// socket's to a v4-mapped peer too: `IP_RECVERR` asks for it
    /// (Linux ip_local_error; udpv6_sendmsg hands such a send to
    /// udp_sendmsg)
    fn local_error4(&self, errno: KernelError, daddr: Ipv4Addr, dport: u16, mtu: u32) {
        af_inet::ip_local_error(&self.sk, &self.inet, errno, daddr, dport, mtu);
    }

    /// Copy datagram `skb` from offset `off` (Linux `udp_recvmsg` /
    /// `udpv6_recvmsg`): data (`MSG_TRUNC` when cut), source address
    /// (`sockaddr_in` for `AF_INET`, `sockaddr_in6` with `::ffff:a.b.c.d` for
    /// IPv4 senders on dual-stack `AF_INET6`), `SOL_SOCKET`, `UDP_GRO`, and
    /// `SOL_IP` / `SOL_IPV6` control messages.
    fn deliver(
        &self,
        m: &mut RecvMsg<'_>,
        skb: &SkBuff,
        flags: i32,
        off: usize,
    ) -> Result<usize, KernelError> {
        let SkbCb::Inet(cb) = skb.cb else {
            return Err(KernelError::InvalidArgument);
        };
        let data = skb.view();
        let ulen = data.len();
        let off = off.min(ulen);
        let mut copied = m.data.len();
        if copied > ulen - off {
            copied = ulen - off;
        } else if copied < ulen {
            m.flags |= crate::net::msg::MSG_TRUNC;
        }
        let n = m.data.put_view(0, data.skip(off).first(copied))?;
        if m.want_name {
            m.name = Some(match self.family {
                Family::Inet | Family::Unspec => af_inet::sin_bytes(cb.info.saddr_v4(), cb.sport),
                Family::Inet6 => {
                    let saddr = cb.info.saddr_v6();
                    let scope = if saddr.needs_scope_id() {
                        cb.info.ifindex
                    } else {
                        0
                    };
                    encode_sin6(saddr, cb.sport, 0, scope)
                }
            });
        }
        dgram::sock_cmsgs(&self.sk, m, skb.tstamp, skb.dropcount);
        if self.uflag(uf::GRO_ENABLED) && skb.gso.is_gso() {
            // Linux udp_cmsg_recv, before the IP/IPv6 ones
            let size = i32::from(skb.gso.size);
            m.cmsg.put(SOL_UDP, UDP_GRO, &size.to_ne_bytes());
        }
        match self.family {
            Family::Inet | Family::Unspec => {
                self.inet
                    .recv_cmsgs(&self.sk.net, &mut m.cmsg, &cb.info, Some(skb));
            }
            Family::Inet6 => {
                if cb.info.saddr.is_v4() {
                    self.inet
                        .recv_cmsgs(&self.sk.net, &mut m.cmsg, &cb.info, Some(skb));
                }
                self.inet6().recv_cmsgs(&mut m.cmsg, &cb.info);
            }
        }
        Ok(if flags & crate::net::msg::MSG_TRUNC != 0 {
            ulen
        } else {
            n
        })
    }

    pub(super) fn uflag(&self, f: u32) -> bool {
        self.uflags.load(Ordering::Relaxed) & f != 0
    }

    fn set_uflag(&self, f: u32, on: bool) {
        if on {
            self.uflags.fetch_or(f, Ordering::Relaxed);
        } else {
            self.uflags.fetch_and(!f, Ordering::Relaxed);
        }
    }

    /// May `len` bytes go out as `d` says, with options `opt` (Linux
    /// `udp_send_skb`'s checks of a GSO datagram)?
    fn gso_ok(&self, d: &Dgram, opt: &Option<TxOpt>, len: usize) -> Result<(), KernelError> {
        let gso = usize::from(d.gso);
        if gso == 0 {
            return Ok(());
        }
        let hlen = ipv4::IP_HLEN_MIN + TxOpt::len(opt) + UDP_HLEN;
        if hlen + len.min(gso) > d.fragsize {
            return Err(KernelError::MessageTooLong);
        }
        // Segments need their checksums
        if len > gso * UDP_MAX_SEGMENTS || self.sk.flag(sf::NO_CHECK) {
            return Err(KernelError::InvalidArgument);
        }
        Ok(())
    }

    /// Send `data` as an IPv4 datagram, or with `gso` as datagrams of `gso`
    /// bytes in one GSO skb (Linux `udp_send_skb`).
    fn send_out(
        &self,
        rt: &route::Rtable,
        d: Dgram,
        data: &[u8],
        p: IpParams,
    ) -> Result<(), KernelError> {
        self.gso_ok(&d, &p.opt, data.len())?;
        let mib = &self.sk.net.mib;
        let mtu = p.err_mtu(if d.gso != 0 { IP_MAX_MTU } else { d.fragsize });
        let r = self.xmit(rt, d, data, p);
        match r {
            Ok(sent) => {
                if sent {
                    mib.udp.inc(UDP_MIB_OUTDATAGRAMS);
                }
                Ok(())
            }
            Err(KernelError::MessageTooLong) => {
                let e = KernelError::MessageTooLong;
                let a = self.addr();
                self.local_error4(e, rt.daddr, a.dport, mtu);
                Err(e)
            }
            Err(e) => {
                if e == KernelError::NoBufferSpace {
                    mib.udp.inc(UDP_MIB_SNDBUFERRORS);
                }
                Err(e)
            }
        }
    }

    /// Queue a local `EMSGSIZE` error on `Sock::errq` for native IPv6.
    fn local_error6(&self, errno: KernelError, daddr: Ipv6Addr, dport: u16, mtu: u32) {
        af_inet6::ipv6_local_error(&self.sk, self.inet6(), errno, daddr, dport, mtu);
    }

    /// May `len` bytes go out as a native IPv6 GSO datagram (Linux
    /// `udp6_send_skb`'s checks of a GSO datagram)?
    fn gso_ok6(&self, gso: u16, fragsize: usize, len: usize) -> Result<(), KernelError> {
        let gso = usize::from(gso);
        if gso == 0 {
            return Ok(());
        }
        let hlen = ipv6::IPV6_HLEN + UDP_HLEN;
        if hlen + len.min(gso) > fragsize {
            return Err(KernelError::MessageTooLong);
        }
        // Segments need their checksums (Linux udp6_send_skb)
        if len > gso * UDP_MAX_SEGMENTS || self.uflag(uf::NO_CHECK6_TX) {
            return Err(KernelError::InvalidArgument);
        }
        Ok(())
    }

    /// Build and send one native IPv6 UDP datagram (or GSO skb when
    /// `d.gso > 0 && data.len() > d.gso`; Linux `udp_v6_send_skb`). The
    /// device's or neighbour's `ENOBUFS` is the sender's only with
    /// `IPV6_RECVERR` ([`af_inet::send_err`]); no memory for the datagram is
    /// `ENOBUFS` (Linux sock_alloc_send_skb through ip6_make_skb).
    fn send_out6(
        &self,
        rt: &crate::net::inet6::route::Rt6Info,
        d: Dgram,
        data: &[u8],
        hops: u8,
        tclass: u8,
    ) -> Result<(), KernelError> {
        let inet6 = self.inet6();
        let mib = &self.sk.net.mib;
        let nobufs = || {
            mib.ip6.inc(IPSTATS_MIB_OUTDISCARDS);
            mib.udp6.inc(UDP_MIB_SNDBUFERRORS);
            KernelError::NoBufferSpace
        };
        let err_mtu = rt.mtu.max(IPV6_MIN_MTU);
        if let Err(e) = self.gso_ok6(d.gso, d.fragsize, data.len()) {
            if e == KernelError::MessageTooLong {
                self.local_error6(e, rt.daddr, d.dport, err_mtu);
            }
            return Err(e);
        }
        if d.gso == 0
            && inet6.flag(ip6f::DONTFRAG)
            && ipv6::IPV6_HLEN + UDP_HLEN + data.len() > d.fragsize
        {
            let e = KernelError::MessageTooLong;
            self.local_error6(e, rt.daddr, d.dport, err_mtu);
            return Err(e);
        }

        let gso = Gso::new(GsoType::UdpL4, d.gso, data.len());
        let paged = gso.is_gso() && rt.dev.features() & features::SG != 0;
        let lin = if paged { 0 } else { data.len() };
        let mut skb = SkBuff::alloc_tx(UDP_HLEN + lin, Gfp::KERNEL).ok_or_else(nobufs)?;
        if !paged {
            skb.put_slice(data).ok_or_else(nobufs)?;
        } else if !current().task_frag.with(|f| skb.append_frags(f, data)) {
            return Err(nobufs());
        }
        skb.gso = gso;
        let ulen = UDP_HLEN + data.len();
        let h = skb.push(UDP_HLEN).ok_or_else(nobufs)?;
        h[0..2].copy_from_slice(&d.sport.to_be_bytes());
        h[2..4].copy_from_slice(&d.dport.to_be_bytes());
        h[4..6].copy_from_slice(&(ulen as u16).to_be_bytes());
        if self.uflag(uf::NO_CHECK6_TX) {
            h[6..8].fill(0);
        } else {
            let init = ipv6::pseudo_header_checksum(rt.saddr, rt.daddr, NEXTHDR_UDP, ulen as u32);
            h[6..8].copy_from_slice(&pseudo(init).to_be_bytes());
            skb.csum_partial(6);
        }
        if d.corked && !gso.is_gso() && !skb.checksum_help() {
            return Err(nobufs());
        }
        (skb.mark, skb.priority) = (d.mark, d.priority);

        match ipv6::ip6_output(
            &self.sk.net,
            rt,
            skb,
            ipv6::Ip6Tx {
                nexthdr: NEXTHDR_UDP,
                hop_limit: hops,
                tclass,
                flow_label: 0,
                mc_loop: inet6.flag(ip6f::MC_LOOP),
            },
        ) {
            Ok(()) => {
                mib.udp6.inc(UDP_MIB_OUTDATAGRAMS);
                Ok(())
            }
            Err(KernelError::MessageTooLong) => {
                let e = KernelError::MessageTooLong;
                self.local_error6(e, rt.daddr, d.dport, err_mtu);
                Err(e)
            }
            Err(e) => {
                // Linux ip6_send_skb, then udp_v6_send_skb and
                // udpv6_sendmsg's count of the ENOBUFS it returns
                mib.ip6.inc(IPSTATS_MIB_OUTDISCARDS);
                let e = af_inet::send_err(e, inet6.flag(ip6f::RECVERR));
                if e.is_none_or(|e| e == KernelError::NoBufferSpace) {
                    mib.udp6.inc(UDP_MIB_SNDBUFERRORS);
                }
                e.map_or(Ok(()), Err)
            }
        }
    }

    /// Append `data` (`ulen` bytes counted) to the corked IPv4 or IPv6
    /// datagram, sending it unless `more`.
    fn append(
        &self,
        g: &mut Option<Cork>,
        data: &[u8],
        ulen: usize,
        more: bool,
    ) -> Result<(), KernelError> {
        let Some(cork) = g.as_mut() else {
            return Err(KernelError::InvalidArgument);
        };
        match cork {
            Cork::V4(c) => {
                let mtu = if c.gso != 0 { IP_MAX_MTU } else { c.fragsize };
                let now = IpParams {
                    pmtudisc: self.inet.pmtudisc(),
                    opt: c.opt,
                    ..Default::default()
                };
                let max = if now.may_frag() { IP_MAX_MTU } else { mtu };
                let hlen = ipv4::IP_HLEN_MIN + TxOpt::len(&c.opt);
                if c.len + ulen > max.saturating_sub(hlen) {
                    let daddr = c.rt.daddr();
                    self.flush(g);
                    let e = KernelError::MessageTooLong;
                    let dport = self.addr().dport;
                    self.local_error4(e, daddr, dport, now.err_mtu(mtu));
                    return Err(e);
                }
                if crate::util::kmem::try_reserve(&mut c.data, data.len()).is_err() {
                    // Linux __ip_append_data's count, then udp_sendmsg's
                    // of the ENOBUFS it returns
                    let mib = &self.sk.net.mib;
                    mib.out_discard();
                    mib.udp.inc(UDP_MIB_SNDBUFERRORS);
                    self.flush(g);
                    return Err(KernelError::NoBufferSpace);
                }
                c.len += ulen;
                c.data.extend_from_slice(data);
            }
            Cork::V6(c) => {
                let max = if c.gso == 0 && self.inet6().flag(ip6f::DONTFRAG) {
                    c.fragsize.saturating_sub(ipv6::IPV6_HLEN)
                } else {
                    usize::from(u16::MAX)
                };
                if c.len + ulen > max {
                    let (daddr, dport, mtu) = (c.rt.daddr, c.dport, c.fragsize as u32);
                    self.flush(g);
                    let e = KernelError::MessageTooLong;
                    self.local_error6(e, daddr, dport, mtu);
                    return Err(e);
                }
                if crate::util::kmem::try_reserve(&mut c.data, data.len()).is_err() {
                    // Linux __ip6_append_data's count, then
                    // udpv6_sendmsg's of the ENOBUFS it returns
                    let mib = &self.sk.net.mib;
                    mib.ip6.inc(IPSTATS_MIB_OUTDISCARDS);
                    mib.udp6.inc(UDP_MIB_SNDBUFERRORS);
                    self.flush(g);
                    return Err(KernelError::NoBufferSpace);
                }
                c.len += ulen;
                c.data.extend_from_slice(data);
            }
        }
        if more {
            return Ok(());
        }
        self.push(g)
    }

    /// Send the corked IPv4 or IPv6 datagram (Linux `udp_push_pending_frames`
    /// / `udp_v6_push_pending_frames`).
    fn push(&self, g: &mut Option<Cork>) -> Result<(), KernelError> {
        let Some(cork) = g.take() else {
            return Ok(());
        };
        self.pending.store(false, Ordering::Relaxed);
        match cork {
            Cork::V4(c) => {
                let mut p = self.inet.params_segs(gso_segs(c.gso, c.data.len()));
                p.tos = c.tos;
                p.ttl = c.ttl.unwrap_or(p.ttl);
                p.confirm = c.confirm;
                p.opt = c.opt;
                let d = Dgram {
                    sport: self.addr().sport,
                    dport: c.dport,
                    gso: c.gso,
                    mark: c.mark,
                    priority: c.priority,
                    fragsize: c.fragsize,
                    corked: true,
                };
                let Some(rt) = c.rt.get(&self.sk.net) else {
                    self.gso_ok(&d, &p.opt, c.data.len())?;
                    let mib = &self.sk.net.mib;
                    mib.ip.inc(IPSTATS_MIB_OUTREQUESTS);
                    mib.udp.inc(UDP_MIB_OUTDATAGRAMS);
                    return Ok(());
                };
                self.send_out(&rt, d, &c.data, p)
            }
            Cork::V6(c) => {
                let d = Dgram {
                    sport: self.addr().sport,
                    dport: c.dport,
                    gso: c.gso,
                    mark: c.mark,
                    priority: c.priority,
                    fragsize: c.fragsize,
                    corked: true,
                };
                self.send_out6(&c.rt, d, &c.data, c.hops, c.tclass)
            }
        }
    }

    /// Drop the corked datagram (Linux `udp_flush_pending_frames`)
    fn flush(&self, g: &mut Option<Cork>) {
        *g = None;
        self.pending.store(false, Ordering::Relaxed);
    }

    /// The `UDP_SEGMENT` size of a send (Linux `udp_cmsg_send`).
    fn cmsg_gso(&self, control: &[u8]) -> Result<u16, KernelError> {
        let mut gso = self.gso_size.load(Ordering::Relaxed);
        for r in cmsgs(control) {
            let (level, ty, d) = r?;
            if level != SOL_UDP {
                continue;
            }
            if ty != UDP_SEGMENT || d.len() != 2 {
                return Err(KernelError::InvalidArgument);
            }
            gso = u16::from_ne_bytes([d[0], d[1]]);
        }
        Ok(gso)
    }

    /// Linux `udp_lib_setsockopt` for `SOL_UDP`
    fn udp_setsockopt(&self, opt: i32, v: OptIn) -> Result<(), KernelError> {
        let val = v.int()?;
        match opt {
            UDP_CORK => {
                self.set_uflag(uf::CORK, val != 0);
                if val == 0 {
                    let mut g = self.op.lock();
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

    /// Build and send one IPv4 UDP datagram.
    fn xmit(
        &self,
        rt: &route::Rtable,
        d: Dgram,
        data: &[u8],
        p: IpParams,
    ) -> Result<bool, KernelError> {
        let nobufs = || {
            self.sk.net.mib.out_discard();
            KernelError::NoBufferSpace
        };
        let gso = Gso::new(GsoType::UdpL4, d.gso, data.len());
        let paged = gso.is_gso() && rt.dev.features() & features::SG != 0;
        let lin = if paged { 0 } else { data.len() };
        let mut skb = SkBuff::alloc_tx(UDP_HLEN + lin, Gfp::KERNEL).ok_or_else(nobufs)?;
        if !paged {
            skb.put_slice(data).ok_or_else(nobufs)?;
        } else if !current().task_frag.with(|f| skb.append_frags(f, data)) {
            return Err(nobufs());
        }
        skb.gso = gso;
        let h = skb.push(UDP_HLEN).ok_or_else(nobufs)?;
        h[0..2].copy_from_slice(&d.sport.to_be_bytes());
        h[2..4].copy_from_slice(&d.dport.to_be_bytes());
        h[4..6].copy_from_slice(&((UDP_HLEN + data.len()) as u16).to_be_bytes());
        let saddr = rt.saddr;
        if self.sk.flag(sf::NO_CHECK) {
            h[6..8].fill(0);
        } else {
            let len = (UDP_HLEN + data.len()) as u16;
            let init = ipv4::pseudo_header_checksum(saddr, rt.daddr, IPPROTO_UDP, len);
            h[6..8].copy_from_slice(&pseudo(init).to_be_bytes());
            skb.csum_partial(6);
        }
        if d.corked && !gso.is_gso() && !skb.checksum_help() {
            return Err(nobufs());
        }
        {
            let m = skb.v4_or_init();
            m.saddr = saddr;
            m.daddr = rt.daddr;
        }
        (skb.mark, skb.priority) = (d.mark, d.priority);
        // Linux udp_send_skb: IP_RECVERR, whatever the socket's family
        let recverr = self.inet.flag(af_inet::ipf::RECVERR);
        match ipv4::ip_send_rt(&self.sk.net, rt, skb, IPPROTO_UDP, p) {
            Ok(()) => Ok(true),
            Err(KernelError::MessageTooLong) => Err(KernelError::MessageTooLong),
            Err(e) => {
                let mib = &self.sk.net.mib;
                mib.out_discard();
                match af_inet::send_err(e, recverr) {
                    Some(e) => Err(e),
                    None => {
                        mib.udp.inc(UDP_MIB_SNDBUFERRORS);
                        Ok(false)
                    }
                }
            }
        }
    }

    /// IPv4 bind (`Family::Inet`).
    fn bind4(&self, a: &[u8]) -> Result<(), KernelError> {
        let (addr, port, ty) = af_inet::bind_check(&self.sk, &self.inet, a)?;
        let mut g = self.op.lock();
        if self.addr().sport != 0 {
            return Err(KernelError::InvalidArgument);
        }
        let no_port = port == 0 && self.inet.flag(af_inet::ipf::BIND_NO_PORT);
        let saddr = if matches!(ty, RouteType::Multicast | RouteType::Broadcast) {
            Ipv4Addr::default()
        } else {
            addr
        };
        {
            let mut st = self.addr.lock();
            st.rcv_saddr = IpAddr::V4(addr);
            st.saddr = IpAddr::V4(saddr);
        }
        let p = if no_port {
            0
        } else {
            match self.get_port(&mut g, IpAddr::V4(addr), port) {
                Ok(p) => p,
                Err(e) => {
                    let mut st = self.addr.lock();
                    st.rcv_saddr = IpAddr::V4(Ipv4Addr::default());
                    st.saddr = IpAddr::V4(Ipv4Addr::default());
                    return Err(e);
                }
            }
        };
        let cur = {
            let mut s = self.addr.lock();
            s.sport = p;
            s.addr_lock = !addr.is_unspecified();
            s.port_lock = port != 0;
            *s
        };
        self.sync_inet_addr(cur);
        Ok(())
    }

    /// Dual-stack IPv6 bind (`Family::Inet6`, including `::`, specific IPv6,
    /// link-local `scope_id`, and `::ffff:a.b.c.d` when `!IPV6_V6ONLY`).
    fn bind6(&self, a: &[u8]) -> Result<(), KernelError> {
        let inet6 = self.inet6();
        let b = af_inet6::bind_check(
            &self.sk,
            &self.inet,
            Some(inet6),
            a,
            af_inet6::Bind6Opts {
                check_port: true,
                allow_multicast: true,
                v4_mapped: af_inet6::V4MappedBind::Allow,
            },
        )?;
        let mut g = self.op.lock();
        if self.addr().sport != 0 {
            return Err(KernelError::InvalidArgument);
        }
        // Re-check IPV6_V6ONLY under `op` (serialized with setsockopt).
        if b.addr.is_ipv4_mapped() && inet6.v6only() {
            return Err(KernelError::InvalidArgument);
        }
        let no_port = b.port == 0 && self.inet.flag(af_inet::ipf::BIND_NO_PORT);
        {
            let mut st = self.addr.lock();
            st.rcv_saddr = IpAddr::V6(b.addr);
            st.saddr = IpAddr::V6(b.saddr);
            st.lscope = b.scope_id;
        }
        let p = if no_port {
            0
        } else {
            match self.get_port(&mut g, IpAddr::V6(b.addr), b.port) {
                Ok(p) => p,
                Err(e) => {
                    let mut st = self.addr.lock();
                    st.rcv_saddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
                    st.saddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
                    st.lscope = 0;
                    return Err(e);
                }
            }
        };
        let cur = {
            let mut st = self.addr.lock();
            st.sport = p;
            // Every address except `::` (so `::ffff:0.0.0.0` locks).
            st.addr_lock = !b.addr.is_unspecified();
            st.port_lock = b.port != 0;
            *st
        };
        self.sync_inet_addr(cur);
        Ok(())
    }

    /// IPv4 connect (`Family::Inet`).
    fn connect4(&self, a: &[u8]) -> Result<(), KernelError> {
        if af_inet::sa_family(a)? == AF_UNSPEC {
            self.disconnect();
            return Ok(());
        }
        let (daddr, dport) = af_inet::sin_parse(a, false)?;
        let mut g = self.op.lock();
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
        let rehash = cur.rcv_saddr.is_unspecified();
        if rehash {
            table::unhash4_on_disconnect(self, &mut g);
        }
        let updated = {
            let mut s = self.addr.lock();
            s.daddr = IpAddr::V4(rt.daddr);
            s.dport = dport;
            if s.saddr.is_unspecified() {
                s.saddr = IpAddr::V4(rt.saddr);
            }
            if rehash {
                s.rcv_saddr = IpAddr::V4(rt.saddr);
            }
            *s
        };
        self.sync_inet_addr(updated);
        if rehash {
            table::rehash(self, &mut g);
        }
        self.connected.store(true, Ordering::Release);
        if !self.reuse.is_none() {
            self.reuse.set_conns(&sock_reuseport::lock());
        }
        table::hash4(self, &mut g);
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
            let mut g = self.op.lock();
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
            let new_laddr = IpAddr::V6(Ipv6Addr::from_ipv4_mapped(rt.saddr));
            let rehash = (!cur.addr_lock || cur.rcv_saddr.is_any()) && cur.rcv_saddr != new_laddr;
            if rehash {
                table::unhash4_on_disconnect(self, &mut g);
            }
            let updated = {
                let mut s = self.addr.lock();
                s.daddr = IpAddr::V6(Ipv6Addr::from_ipv4_mapped(rt.daddr));
                s.dport = sa.port;
                s.rscope = 0;
                if !s.addr_lock || s.saddr.is_any() {
                    s.saddr = new_laddr;
                }
                if rehash {
                    s.rcv_saddr = new_laddr;
                    s.lscope = 0;
                }
                *s
            };
            self.sync_inet_addr(updated);
            if rehash {
                table::rehash(self, &mut g);
            }
            self.connected.store(true, Ordering::Release);
            if !self.reuse.is_none() {
                self.reuse.set_conns(&sock_reuseport::lock());
            }
            table::hash4(self, &mut g);
            return Ok(());
        }

        // Native IPv6 connect.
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
        let mut g = self.op.lock();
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
        let oif = if scope != 0 {
            scope
        } else {
            self.sk.bound_dev_if()
        };
        let mut k = self.sk.out_key(NEXTHDR_UDP, sport, sa.port);
        k.tos = self.inet6().tclass();
        let rt = ip6_route_output(&self.sk.net, &k.flow6(daddr, cur_saddr6, oif))?;
        let new_laddr = IpAddr::V6(rt.saddr);
        let rehash =
            (!cur.addr_lock || cur.rcv_saddr.is_unspecified()) && cur.rcv_saddr != new_laddr;
        if rehash {
            table::unhash4_on_disconnect(self, &mut g);
        }
        let updated = {
            let mut s = self.addr.lock();
            s.daddr = IpAddr::V6(daddr);
            s.dport = sa.port;
            s.rscope = scope;
            if !s.addr_lock || s.saddr.is_unspecified() {
                s.saddr = new_laddr;
            }
            if rehash {
                s.rcv_saddr = new_laddr;
                s.lscope = if rt.saddr.needs_scope_id() { scope } else { 0 };
            }
            *s
        };
        self.sync_inet_addr(updated);
        if rehash {
            table::rehash(self, &mut g);
        }
        self.connected.store(true, Ordering::Release);
        if !self.reuse.is_none() {
            self.reuse.set_conns(&sock_reuseport::lock());
        }
        table::hash4(self, &mut g);
        Ok(())
    }

    /// Common IPv4 datagram send path (used by `Family::Inet` and by dual-stack
    /// `Family::Inet6` sending to `::ffff:a.b.c.d`).
    fn sendmsg4_to(
        &self,
        m: &mut SendMsg<'_>,
        flags: i32,
        daddr: Ipv4Addr,
        dport: u16,
    ) -> Result<usize, KernelError> {
        let len = m.data.len();
        if len > 0xffff {
            return Err(KernelError::MessageTooLong);
        }
        let corkreq = self.uflag(uf::CORK) || flags & MSG_MORE != 0;
        if self.pending.load(Ordering::Relaxed) {
            let mut g = self.op.lock();
            if g.cork.is_some() {
                if flags & MSG_PROBE != 0 {
                    self.append(&mut g.cork, &[], 0, corkreq)?;
                    return Ok(len);
                }
                let data = match m.data.take(len) {
                    Ok(d) => d,
                    Err(e) => {
                        self.flush(&mut g.cork);
                        return Err(e);
                    }
                };
                self.append(&mut g.cork, &data, len, corkreq)?;
                return Ok(len);
            }
        }
        if len > UDP_MAX {
            return Err(KernelError::MessageTooLong);
        }
        let gso = self.cmsg_gso(&m.control)?;
        let c = af_inet::tx_cmsgs(&self.sk, &m.control)?;
        let data = m.data.take(len)?;
        let a = self.addr();
        let oif = if c.oif != 0 {
            c.oif
        } else {
            self.sk.bound_dev_if()
        };
        let saddr = if !c.saddr.is_unspecified() {
            c.saddr
        } else {
            match a.saddr {
                IpAddr::V4(v4) => v4,
                IpAddr::V6(v6) if v6.is_unspecified() => Ipv4Addr(0),
                IpAddr::V6(v6) => v6.to_ipv4_mapped().ok_or(KernelError::InvalidArgument)?,
            }
        };
        let opt = c.opt(&self.inet, daddr);
        let hop = ipv4::TxOpt::first_hop(&opt, daddr);
        let rt = self.route4(
            hop,
            saddr,
            oif,
            dport,
            c.tos.unwrap_or_else(|| self.inet.tos()),
            c.sockc.mark,
        )?;
        if flags & MSG_CONFIRM != 0 && flags & MSG_PROBE != 0 {
            route::confirm_neigh(&rt, hop);
        }
        if flags & MSG_PROBE != 0 {
            return Ok(len);
        }
        if let Some(e) = self.sk.take_err() {
            return Err(e);
        }
        if !corkreq {
            let mut p = self.inet.params_segs(gso_segs(gso, data.len()));
            p.tos = c.tos.unwrap_or(p.tos);
            p.ttl = c.ttl.unwrap_or(p.ttl);
            p.confirm = flags & MSG_CONFIRM != 0;
            p.opt = opt;
            let d = Dgram {
                sport: a.sport,
                dport,
                gso,
                mark: c.sockc.mark,
                priority: c.sockc.priority,
                fragsize: p.mtu(&rt),
                corked: false,
            };
            self.send_out(&rt, d, &data, p)?;
            return Ok(len);
        }
        let now = IpParams {
            pmtudisc: self.inet.pmtudisc(),
            ..Default::default()
        };
        let mut g = self.op.lock();
        if g.cork.is_some() {
            return Err(KernelError::InvalidArgument);
        }
        g.cork = Some(Cork::V4(Cork4 {
            fragsize: now.mtu(&rt),
            rt: rt.hold(),
            dport,
            tos: c.tos.unwrap_or(self.inet.tos()),
            ttl: c.ttl,
            mark: c.sockc.mark,
            priority: c.sockc.priority,
            gso,
            len: 0,
            data: Vec::new(),
            confirm: flags & MSG_CONFIRM != 0,
            opt,
        }));
        self.pending.store(true, Ordering::Relaxed);
        self.append(&mut g.cork, &data, len + UDP_HLEN, corkreq)?;
        Ok(len)
    }

    /// Dual-stack IPv6 send (`Family::Inet6`: native IPv6 or `::ffff:a.b.c.d`).
    fn sendmsg6(&self, m: &mut SendMsg<'_>, flags: i32) -> Result<usize, KernelError> {
        if flags & MSG_OOB != 0 {
            return Err(KernelError::OperationNotSupported);
        }
        let len = m.data.len();
        if len > 0xffff {
            return Err(KernelError::MessageTooLong);
        }
        let corkreq = self.uflag(uf::CORK) || flags & MSG_MORE != 0;
        if self.pending.load(Ordering::Relaxed) {
            let mut g = self.op.lock();
            if g.cork.is_some() {
                if flags & MSG_PROBE != 0 {
                    self.append(&mut g.cork, &[], 0, corkreq)?;
                    return Ok(len);
                }
                let data = match m.data.take(len) {
                    Ok(d) => d,
                    Err(e) => {
                        self.flush(&mut g.cork);
                        return Err(e);
                    }
                };
                self.append(&mut g.cork, &data, len, corkreq)?;
                return Ok(len);
            }
        }
        let (daddr, dport, dscope) = if let Some(addr) = m.addr {
            let sa = parse_sin6(addr)?;
            (sa.addr, sa.port, sa.scope_id)
        } else {
            if !self.connected.load(Ordering::Acquire) {
                return Err(KernelError::DestAddrRequired);
            }
            let a = self.addr();
            (a.daddr.to_v6_mapped(), a.dport, a.rscope)
        };
        if dport == 0 {
            return Err(KernelError::InvalidArgument);
        }

        // A dual-stack socket sends to an IPv4-mapped address over IPv4
        if let Some(daddr4) = daddr.to_ipv4_mapped() {
            if self.v6only() {
                return Err(KernelError::NetworkUnreachable);
            }
            self.autobind()?;
            return self.sendmsg4_to(m, flags, daddr4, dport);
        }

        // Native IPv6 UDP transmit.
        if len > UDP6_MAX {
            return Err(KernelError::MessageTooLong);
        }
        let gso = self.cmsg_gso(&m.control)?;
        let tx_cmsg = parse_tx_cmsg6(&m.control)?;
        let mut sockc = SockCm::new(&self.sk);
        for r in cmsgs(&m.control) {
            let (level, ty, d) = r?;
            if level == SOL_SOCKET {
                sockc.set(ty, d)?;
            }
        }
        let daddr = if daddr.is_unspecified() {
            Ipv6Addr::LOOPBACK
        } else {
            daddr
        };
        let inet6 = self.inet6();
        let oif = tx_cmsg
            .pktinfo_ifindex
            .or((dscope != 0).then_some(dscope))
            .or_else(|| (daddr.is_multicast() && inet6.mcast_if() != 0).then(|| inet6.mcast_if()))
            .unwrap_or_else(|| self.sk.bound_dev_if());
        if daddr.needs_scope_id() && oif == 0 {
            return Err(KernelError::InvalidArgument);
        }
        if let Some(src_req) = tx_cmsg.pktinfo_addr
            && !src_req.is_unspecified()
            && !af_inet6::can_nonlocal_bind(&self.sk.net, &self.inet)
        {
            let dev = (oif != 0)
                .then(|| self.sk.net.dev_get_by_index(oif))
                .flatten();
            if !ipv6_chk_addr(&self.sk.net, src_req, dev.as_deref(), false) {
                return Err(KernelError::InvalidArgument);
            }
        }

        self.autobind()?;
        let a = self.addr();
        // Linux udpv6_sendmsg: IPV6_PKTINFO's address if it names
        // one, else the socket's; ip6_dst_lookup_tail: a v4-mapped
        // source has no way to a native destination
        let saddr_req = match (tx_cmsg.pktinfo_addr, a.saddr) {
            (Some(req), _) if !req.is_unspecified() => req,
            (_, IpAddr::V6(v6)) if v6.is_ipv4_mapped() => {
                return Err(KernelError::AddressFamilyNotSupported);
            }
            (_, IpAddr::V6(v6)) => v6,
            (_, IpAddr::V4(_)) => Ipv6Addr::UNSPECIFIED,
        };
        let tclass = tx_cmsg.tclass.unwrap_or_else(|| inet6.tclass());
        let mut k = self.sk.out_key(NEXTHDR_UDP, a.sport, dport);
        (k.tos, k.mark) = (tclass, sockc.mark);
        let rt = ip6_route_output(&self.sk.net, &k.flow6(daddr, saddr_req, oif))?;

        if flags & MSG_PROBE != 0 {
            return Ok(len);
        }
        if let Some(e) = self.sk.take_err() {
            return Err(e);
        }

        let payload = if len > 0 {
            m.data.take(len)?
        } else {
            Vec::new()
        };
        let hops = tx_cmsg.hop_limit.unwrap_or_else(|| {
            if daddr.is_multicast() {
                inet6.mcast_hops()
            } else {
                inet6.unicast_hops(rt.hoplimit)
            }
        });
        let fragsize = rt.mtu.max(IPV6_MIN_MTU) as usize;

        if !corkreq {
            let d = Dgram {
                sport: a.sport,
                dport,
                gso,
                mark: sockc.mark,
                priority: sockc.priority,
                fragsize,
                corked: false,
            };
            self.send_out6(&rt, d, &payload, hops, tclass)?;
            return Ok(len);
        }

        let mut g = self.op.lock();
        if g.cork.is_some() {
            return Err(KernelError::InvalidArgument);
        }
        g.cork = Some(Cork::V6(Cork6 {
            rt,
            dport,
            hops,
            tclass,
            mark: sockc.mark,
            priority: sockc.priority,
            fragsize,
            gso,
            len: 0,
            data: Vec::new(),
        }));
        self.pending.store(true, Ordering::Relaxed);
        self.append(&mut g.cork, &payload, len + UDP_HLEN, corkreq)?;
        Ok(len)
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
            let mut g = self.op.lock();
            self.flush(&mut g.cork);
            self.unhash(&mut g);
        }
        self.sk.set_shutdown(SHUTDOWN_MASK);
        self.rxq.clear();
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
        match self.family {
            Family::Inet | Family::Unspec => {
                if peer {
                    if !self.connected.load(Ordering::Acquire) {
                        return Err(KernelError::NotConnected);
                    }
                    let a = self.addr();
                    if a.dport == 0 {
                        return Err(KernelError::NotConnected);
                    }
                    return Ok(af_inet::sin_bytes(
                        a.daddr.as_v4().unwrap_or_default(),
                        a.dport,
                    ));
                }
                let a = self.addr();
                let addr = if a.rcv_saddr.is_unspecified() {
                    a.saddr.as_v4().unwrap_or_default()
                } else {
                    a.rcv_saddr.as_v4().unwrap_or_default()
                };
                Ok(af_inet::sin_bytes(addr, a.sport))
            }
            Family::Inet6 => {
                if peer {
                    if !self.connected.load(Ordering::Acquire) {
                        return Err(KernelError::NotConnected);
                    }
                    let a = self.addr();
                    if a.dport == 0 {
                        return Err(KernelError::NotConnected);
                    }
                    let raddr = a.daddr.to_v6_mapped();
                    let scope = if raddr.needs_scope_id() { a.rscope } else { 0 };
                    return Ok(encode_sin6(raddr, a.dport, 0, scope));
                }
                let a = self.addr();
                let laddr = if a.rcv_saddr.is_unspecified() {
                    a.saddr.to_v6_mapped()
                } else {
                    a.rcv_saddr.to_v6_mapped()
                };
                let scope = if laddr.needs_scope_id() { a.lscope } else { 0 };
                Ok(encode_sin6(laddr, a.sport, 0, scope))
            }
        }
    }

    /// Linux `udp_poll` / `datagram_poll`
    fn poll(&self) -> u16 {
        dgram::poll(&self.sk, self.rxq.readable())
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
        self.rxq.inq()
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
            SOL_IP => Some(self.inet.setsockopt(&self.sk, opt, v)),
            SOL_IPV6 if self.family == Family::Inet6 => {
                // IPV6_V6ONLY is fixed once the socket has its port,
                // which `op` keeps it from getting meanwhile
                let _g = (opt == IPV6_V6ONLY).then(|| self.op.lock());
                let num = self.addr().sport != 0;
                Some(self.inet6().setsockopt(&self.sk, &self.inet, opt, v, num))
            }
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
        if self.pending.load(Ordering::Relaxed) {
            let mut g = self.op.lock();
            if g.cork.is_some() {
                let corkreq = self.uflag(uf::CORK) || flags & MSG_MORE != 0;
                if flags & MSG_PROBE != 0 {
                    self.append(&mut g.cork, &[], 0, corkreq)?;
                    return Ok(len);
                }
                let data = match m.data.take(len) {
                    Ok(d) => d,
                    Err(e) => {
                        self.flush(&mut g.cork);
                        return Err(e);
                    }
                };
                self.append(&mut g.cork, &data, len, corkreq)?;
                return Ok(len);
            }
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
            let _g = self.op.lock();
            self.sk.set_peek_off(val);
        }
        Ok(self.sk.peek_off.load(Ordering::Relaxed))
    }

    fn set_incoming_cpu(&self, val: i32) {
        let _g = self.op.lock();
        if self.reuse.is_none() {
            return self.sk.set_incoming_cpu(val);
        }
        self.reuse
            .set_incoming_cpu(self, val, &sock_reuseport::lock());
    }
}

/// Receive an IPv4 UDP packet (from `ip_rcv`; thread context; the device's
/// namespace). Delivers to matching `AF_INET` or dual-stack `AF_INET6`
/// (`!IPV6_V6ONLY`) sockets via `UDP_TABLE`.
pub fn udp_rcv(skb: SkBuff) {
    let Some(net) = skb.net() else {
        return;
    };
    udp_rcv_in(&net, skb);
}

fn udp_rcv_in(net: &NetNamespace, mut skb: SkBuff) {
    let Some(v4) = skb.v4() else {
        return;
    };
    let (saddr, daddr, is_bcast) = (v4.saddr, v4.daddr, v4.bcast);
    let udp = &net.mib.udp;
    if !skb.may_pull(UDP_HLEN) {
        udp.inc(UDP_MIB_INERRORS);
        return;
    }
    let (b, len) = (skb.head(), skb.len());
    let ulen = u16::from_be_bytes([b[4], b[5]]) as usize;
    if ulen < UDP_HLEN || ulen > len {
        udp.inc(UDP_MIB_INERRORS);
        return;
    }
    let pkt = skb.view().first(ulen);
    if u16::from_be_bytes([b[6], b[7]]) != 0
        && !skb.csum_unnecessary()
        && !csum_ok(saddr, daddr, pkt)
    {
        udp.inc(UDP_MIB_CSUMERRORS);
        udp.inc(UDP_MIB_INERRORS);
        return;
    }
    let dif = skb.dev.as_ref().map_or(0, |d| d.ifindex());
    let k = Key4 {
        saddr,
        sport: u16::from_be_bytes([b[0], b[1]]),
        daddr,
        dport: u16::from_be_bytes([b[2], b[3]]),
        dif,
    };
    let mut info = RxInfo::of(net, &skb);
    info.dport = k.dport;
    if skb.trim(len - ulen).is_none() || skb.pull(UDP_HLEN).is_none() {
        udp.inc(UDP_MIB_INERRORS);
        return;
    }
    dgram::prepare(&mut skb, info, k.sport);
    if is_bcast || daddr.is_multicast() {
        return table::mcast_deliver4(net, skb, &k);
    }
    match table::lookup4(net, &k) {
        Some(s) => queue_rcv(net, &s, skb, false),
        None => {
            udp.inc(UDP_MIB_NOPORTS);
            crate::net::inet::icmp::port_unreach(net, &skb);
        }
    }
}

/// Receive an IPv6 UDP packet (from `ipv6_rcv`; `skb` starts at the 8-byte
/// UDP header with `NetMeta::V6` and `dev` populated). Delivers zero-copy
/// through `UDP_TABLE` and `UdpRxq`.
pub fn udp6_rcv(skb: Box<SkBuff>) {
    let Some(net) = skb.dev.as_ref().and_then(|d| d.net()) else {
        return;
    };
    udp6_rcv_in(&net, skb);
}

fn udp6_rcv_in(net: &NetNamespace, mut skb: Box<SkBuff>) {
    let Some(v6) = skb.v6().copied() else {
        return;
    };
    let (saddr, daddr) = (v6.saddr, v6.daddr);
    let udp6 = &net.mib.udp6;
    if !skb.may_pull(UDP_HLEN) {
        udp6.inc(UDP_MIB_INERRORS);
        return;
    }
    let (b, len) = (skb.head(), skb.len());
    let sport = u16::from_be_bytes([b[0], b[1]]);
    let dport = u16::from_be_bytes([b[2], b[3]]);
    let ulen = u16::from_be_bytes([b[4], b[5]]) as usize;
    let cksum = u16::from_be_bytes([b[6], b[7]]);
    if ulen < UDP_HLEN || ulen > len {
        udp6.inc(UDP_MIB_INERRORS);
        return;
    }
    let zero_csum = cksum == 0 && !skb.csum_unnecessary();
    if !zero_csum && !skb.csum_unnecessary() {
        let pkt = skb.view().first(ulen);
        let init = ipv6::pseudo_header_checksum(saddr, daddr, NEXTHDR_UDP, ulen as u32);
        if finish(init, csum_view(pkt)) != 0 {
            udp6.inc(UDP_MIB_CSUMERRORS);
            udp6.inc(UDP_MIB_INERRORS);
            return;
        }
    }

    let dif = skb.dev.as_ref().map_or(0, |d| d.ifindex());
    let k = Key6 {
        saddr,
        sport,
        daddr,
        dport,
        dif,
    };
    let mut info = RxInfo::of(net, &skb);
    info.dport = dport;
    if skb.trim(len - ulen).is_none() || skb.pull(UDP_HLEN).is_none() {
        udp6.inc(UDP_MIB_INERRORS);
        return;
    }
    dgram::prepare(&mut skb, info, sport);

    if daddr.is_multicast() {
        return table::mcast_deliver6(net, *skb, &k, zero_csum);
    }
    match table::lookup6(net, &k) {
        Some(s) => {
            if zero_csum && !s.uflag(uf::NO_CHECK6_RX) {
                udp6.inc(UDP_MIB_CSUMERRORS);
                udp6.inc(UDP_MIB_INERRORS);
                return;
            }
            queue_rcv(net, &s, *skb, true);
        }
        None if zero_csum => {
            udp6.inc(UDP_MIB_CSUMERRORS);
            udp6.inc(UDP_MIB_INERRORS);
        }
        None => {
            udp6.inc(UDP_MIB_NOPORTS);
            crate::net::inet6::icmpv6::port_unreach6(net, &skb);
        }
    }
}

/// Queue a datagram to `s`, counting a drop (Linux `__udp_queue_rcv_skb`).
fn queue_rcv(net: &NetNamespace, s: &UdpSock, mut skb: SkBuff, is_v6: bool) {
    if !skb.gso.is_gso() || s.uflag(uf::GRO_ENABLED) {
        return queue_rcv_one(net, s, skb, is_v6);
    }
    match skb.rcv_segments(Gfp::ATOMIC) {
        Ok(mut q) => {
            while let Some(d) = q.pop_front() {
                queue_rcv_one(net, s, *d, is_v6);
            }
        }
        Err(_) => {
            s.sk.drops.fetch_add(1, Ordering::Relaxed);
            if is_v6 {
                net.mib.udp6.inc(UDP_MIB_INERRORS);
            } else {
                net.mib.udp.inc(UDP_MIB_INERRORS);
            }
        }
    }
}

/// Queue one datagram, or with `UDP_GRO` one skb of several (Linux
/// `udp_queue_rcv_one_skb`).
fn queue_rcv_one(net: &NetNamespace, s: &UdpSock, mut skb: SkBuff, is_v6: bool) {
    let mib = if is_v6 { &net.mib.udp6 } else { &net.mib.udp };
    // Linux udp_queue_rcv_one_skb -> sk_filter_trim_cap(sk, skb, sizeof(udphdr)):
    // filter sees the UDP header at offset 0 and never trims below UDP_HLEN;
    // drops jump to `drop:` which increments UDP_MIB_INERRORS and sk_drops.
    if s.sk.has_filter() {
        let proto = if is_v6 {
            EtherType::Ipv6.to_be()
        } else {
            EtherType::Ipv4.to_be()
        };
        if skb.unpull(UDP_HLEN).is_none() {
            mib.inc(UDP_MIB_INERRORS);
            s.sk.drops.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let keep = s.sk.filter_trim_cap(&mut skb, UDP_HLEN, proto);
        if !keep || skb.pull(UDP_HLEN).is_none() {
            mib.inc(UDP_MIB_INERRORS);
            s.sk.drops.fetch_add(1, Ordering::Relaxed);
            return;
        }
    }
    if s.connected.load(Ordering::Acquire) {
        s.sk.incoming_cpu_update();
    }
    let rmem_min = net.sysctl.udp_rmem_min.load(Ordering::Relaxed) as usize;
    let Err(e) = s.rxq.enqueue(&s.sk, rmem_min, skb) else {
        return;
    };
    mib.inc(match e {
        dgram::QueueErr::RcvBuf => UDP_MIB_RCVBUFERRORS,
        dgram::QueueErr::NoMem => UDP_MIB_MEMERRORS,
    });
    mib.inc(UDP_MIB_INERRORS);
}

/// An ICMPv4 error about a datagram we sent (Linux `udp_err`): reaches both
/// `AF_INET` and dual-stack `AF_INET6` sockets.
pub fn udp_err(net: &NetNamespace, e: &crate::net::inet::icmp::IcmpErr<'_>) {
    crate::net::inet::icmp::update_route(net, e);
    let l4 = e.l4();
    let (sport, dport) = (
        u16::from_be_bytes([l4[0], l4[1]]),
        u16::from_be_bytes([l4[2], l4[3]]),
    );
    let k = Key4 {
        saddr: e.inner_daddr(),
        sport: dport,
        daddr: e.inner_saddr(),
        dport: sport,
        dif: e.rx.ifindex,
    };
    let Some(s) = table::lookup4(net, &k) else {
        net.mib.icmp.inc(ICMP_MIB_INERRORS);
        return;
    };
    s.inet.update_route(&s.sk, e);
    if e.redirect() {
        return;
    }
    let Some((err, hard)) = e.errno(s.inet.pmtudisc()) else {
        return;
    };
    // Linux __udp4_lib_err: IP_RECVERR, for an AF_INET6 socket too
    // (IPV6_RECVERR is __udp6_lib_err's)
    if s.inet.flag(af_inet::ipf::RECVERR) {
        af_inet::ip_icmp_error(&s.sk, e, err, dport, &l4[UDP_HLEN..]);
    } else if !hard || !s.connected.load(Ordering::Acquire) {
        return;
    }
    s.sk.set_err(err);
}

/// An ICMPv6 error about an IPv6 UDP datagram we sent (Linux
/// `__udp6_lib_err`), looked up locklessly under RCU in `UDP_TABLE`: a
/// packet too big is hard unless the socket does IPV6_PMTUDISC_DONT,
/// and nothing to one that takes no path MTU from the network.
pub fn udp6_err(net: &NetNamespace, e: &Icmp6Err<'_>) {
    // Linux udpv6_err_update_exception: learned before a socket is
    // looked for, so that what is learned tells nothing of which ports
    // are in use
    if e.toobig() {
        e.update_pmtu(net, e.ifindex, 0);
    }
    let k = Key6 {
        saddr: e.inner_dst,
        sport: e.inner_dport,
        daddr: e.inner_src,
        dport: e.inner_sport,
        dif: e.ifindex,
    };
    let Some(s) = table::lookup6(net, &k) else {
        net.mib.icmp6.inc(ICMP6_MIB_INERRORS);
        return;
    };
    let i6 = s.inet6();
    let mut hard = e.fatal;
    if e.toobig() {
        if !i6.accept_pmtu() {
            return;
        }
        e.sk_update_pmtu(&s.sk);
        hard = i6.pmtudisc() != pmtu::DONT;
    }
    if i6.flag(ip6f::RECVERR) {
        // What the datagram carried, as far as quoted
        af_inet6::ipv6_icmp_error(&s.sk, i6, e, e.inner_dport, &e.l4()[UDP_HLEN..]);
    } else if !hard || !s.connected.load(Ordering::Acquire) {
        return;
    }
    s.sk.set_err(e.err);
}

/// Verify a received IPv4 UDP checksum
fn csum_ok(saddr: Ipv4Addr, daddr: Ipv4Addr, pkt: View<'_>) -> bool {
    csum(saddr, daddr, pkt) == 0
}

/// How many datagrams `len` bytes make with `UDP_SEGMENT` `gso`
fn gso_segs(gso: u16, len: usize) -> u16 {
    Gso::new(GsoType::UdpL4, gso, len).segs.max(1)
}

/// What the checksum field adds to make `pkt` sum up with its IPv4 pseudo header
fn csum(saddr: Ipv4Addr, daddr: Ipv4Addr, pkt: View<'_>) -> u16 {
    let init = ipv4::pseudo_header_checksum(saddr, daddr, IPPROTO_UDP, pkt.len() as u16);
    finish(init, csum_view(pkt))
}

/// `/proc/net/udp` (Linux `udp4_seq_show`): every bound `AF_INET` socket of
/// `net` walked under RCU in `UDP_TABLE`.
pub fn proc_net_udp(
    net: &NetNamespace,
    m: &mut crate::fs::seq_file::SeqBuf,
) -> Result<(), KernelError> {
    use core::fmt::Write;
    m.setwidth(127);
    let _ = write!(
        m,
        "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops"
    );
    m.pad('\n');
    let raw = |a: Ipv4Addr| u32::from_ne_bytes(a.to_be_bytes());
    let g = crate::sync::rcu::read_lock();
    for (i, slot) in table::hash_slots().iter().enumerate() {
        for e in slot.head.iter_rcu(&g) {
            let s = e.get();
            if s.sk.net.id != net.id || s.family != Family::Inet {
                continue;
            }
            let a = s.addr();
            let st = if s.connected.load(Ordering::Acquire) {
                1
            } else {
                7
            };
            m.setwidth(127);
            let _ = write!(
                m,
                "{:5}: {:08X}:{:04X} {:08X}:{:04X} {:02X} {:08X}:{:08X} {:02X}:{:08X} {:08X} {:5} {:8} {} {} {:016x} {}",
                i,
                raw(a.rcv_saddr.as_v4().unwrap_or_default()),
                a.sport,
                raw(a.daddr.as_v4().unwrap_or_default()),
                a.dport,
                st,
                0,
                s.rxq.rmem(),
                0,
                0,
                0,
                s.sk.cred.euid,
                0,
                s.sk.ino.load(Ordering::Relaxed),
                2,
                0,
                s.sk.drops.load(Ordering::Relaxed)
            );
            m.pad('\n');
        }
    }
    Ok(())
}

/// `/proc/net/udp6` (Linux `udp6_seq_show`): every bound `AF_INET6` socket of
/// `net` walked under RCU in `UDP_TABLE`.
pub fn proc_net_udp6(
    net: &NetNamespace,
    m: &mut crate::fs::seq_file::SeqBuf,
) -> Result<(), KernelError> {
    use core::fmt::Write;
    let _ = writeln!(
        m,
        "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops"
    );
    let g = crate::sync::rcu::read_lock();
    for (i, slot) in table::hash_slots().iter().enumerate() {
        for e in slot.head.iter_rcu(&g) {
            let s = e.get();
            if s.sk.net.id != net.id || s.family != Family::Inet6 {
                continue;
            }
            let a = s.addr();
            let st: u8 = if s.connected.load(Ordering::Acquire) {
                1
            } else {
                7
            };
            let _ = write!(m, "{i:>4}: ");
            crate::net::inet6::proc::write_proc_sock_addr6(m, a.rcv_saddr.to_v6_mapped());
            let _ = write!(m, ":{:04X} ", a.sport);
            crate::net::inet6::proc::write_proc_sock_addr6(m, a.daddr.to_v6_mapped());
            let _ = writeln!(
                m,
                ":{:04X} {:02X} {:08X}:{:08X} 00:00000000 00000000 {:>5}        0 {} 2 0000000000000000 {}",
                a.dport,
                st,
                0u32,
                s.rxq.rmem(),
                s.sk.cred.euid,
                s.sk.ino.load(Ordering::Relaxed),
                s.sk.drops.load(Ordering::Relaxed),
            );
        }
    }
    Ok(())
}

/// As `inet_diag` shows a UDP socket (Linux `inet_sk_diag_fill`, `udp_diag_get_info`).
fn diag_entry(s: &UdpSock) -> InetDiagEntry<'_> {
    let a = s.addr();
    let rmem = s.rxq.rmem();
    let (saddr, daddr) = match s.family {
        Family::Inet6 => (
            IpAddr::V6(a.rcv_saddr.to_v6_mapped()),
            IpAddr::V6(a.daddr.to_v6_mapped()),
        ),
        Family::Inet | Family::Unspec => (
            IpAddr::V4(a.rcv_saddr.as_v4().unwrap_or_default()),
            IpAddr::V4(a.daddr.as_v4().unwrap_or_default()),
        ),
    };
    InetDiagEntry {
        state: if s.connected.load(Ordering::Acquire) {
            1
        } else {
            7
        },
        sport: a.sport,
        dport: a.dport,
        saddr,
        daddr,
        bound_if: s.sk.bound_dev_if(),
        mark: s.sk.mark.load(Ordering::Relaxed),
        rqueue: rmem as u32,
        full: Some(FullSock {
            sk: &s.sk,
            inet: &s.inet,
            mem: SkMemInfo::of(&s.sk, rmem, 0),
            raw: None,
            tcp: None,
        }),
        ..InetDiagEntry::default()
    }
}

fn walk_diag_family(
    net: &NetNamespace,
    family: Family,
    pos: &mut Pos,
    want: &InetWant,
    emit: &mut dyn FnMut(&InetDiagEntry<'_>) -> bool,
) {
    for slot in table::hash_slots().iter().skip(pos.slot) {
        crate::task::sched::cond_resched();
        let g = crate::sync::rcu::read_lock();
        let mine = slot
            .head
            .iter_rcu(&g)
            .map(|e| e.get())
            .filter(|s| s.sk.net.id == net.id && s.family == family);
        for (num, s) in mine.enumerate().skip(pos.num) {
            let e = diag_entry(s);
            if want.matches(&e) && !emit(&e) {
                pos.num = num;
                return;
            }
        }
        pos.next_slot();
    }
}

/// Walk the bound `AF_INET` UDP sockets of `net` from `pos` on, under RCU.
pub(crate) fn walk_diag(
    net: &NetNamespace,
    pos: &mut Pos,
    want: &InetWant,
    emit: &mut dyn FnMut(&InetDiagEntry<'_>) -> bool,
) {
    walk_diag_family(net, Family::Inet, pos, want, emit);
}

/// Walk the bound `AF_INET6` UDP sockets of `net` from `pos` on, under RCU.
pub(crate) fn walk_diag6(
    net: &NetNamespace,
    pos: &mut Pos,
    want: &InetWant,
    emit: &mut dyn FnMut(&InetDiagEntry<'_>) -> bool,
) {
    walk_diag_family(net, Family::Inet6, pos, want, emit);
}

/// Run `f` on the socket an IPv4 datagram from `src` to `dst` would reach
/// (Linux `udp_diag_dump_one`: `__udp4_lib_lookup`).
pub(crate) fn diag_one(
    net: &NetNamespace,
    src: (Ipv4Addr, u16),
    dst: (Ipv4Addr, u16),
    dif: u32,
    f: &mut dyn FnMut(&InetDiagEntry<'_>) -> Result<(), KernelError>,
) -> Option<Result<(), KernelError>> {
    let k = Key4 {
        saddr: src.0,
        sport: src.1,
        daddr: dst.0,
        dport: dst.1,
        dif,
    };
    table::lookup4(net, &k).map(|s| f(&diag_entry(&s)))
}

#[cfg(test)]
mod tests;
