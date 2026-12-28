//! AF_INET sockets (Linux net/ipv4/af_inet.c, ip_sockglue.c)
//!
//! `create` dispatches (type, protocol) to the transport (Linux inetsw:
//! TCP, UDP, ping, and raw sockets). `Inet` is the part every such socket
//! of either family has (Linux inet_sock): addresses, ports, IP-level
//! options; an AF_INET6 socket carries an `Inet6` (`inet6::af_inet6`)
//! beside it.
//!
//! ## Locking
//!
//! `Inet.addr` is a `crate::sync::Spinlock` leaf (thread context only); the
//! IP-level options are atomics.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicU8, AtomicU16, AtomicU32, Ordering};

use crate::sync::Spinlock;

use crate::net::IpAddr;
use crate::net::core::sock::{SOL_SOCKET, Sock};
use crate::net::inet::icmp::IcmpErr;
use crate::net::inet::ipv4::{self, IP_DEFAULT_TTL, IpParams, Ipv4Addr, pmtu};
use crate::net::inet::route;
use crate::net::msg::{Cmsg, cmsgs};
use crate::net::sockcm::SockCm;
use crate::net::socket::{
    AF_INET, AF_UNSPEC, OptIn, OptOut, ProtoOps, SOCK_DGRAM, SOCK_RAW, SOCK_STREAM,
};
use crate::net::uapi::{
    Family, IPPROTO_ICMP, IPPROTO_IP, IPPROTO_RAW, IPPROTO_TCP, IPPROTO_UDP, RouteType,
};
use crate::util::error::KernelError;

pub use crate::net::core::dgram::RxInfo;

pub const SOL_IP: i32 = 0;

/// IP-level options
const IP_TOS: i32 = 1;
pub const IP_TTL: i32 = 2;
const IP_HDRINCL: i32 = 3;
pub const IP_OPTIONS: i32 = 4;
const IP_RECVOPTS: i32 = 6;
const IP_RETOPTS: i32 = 7;
const IP_PKTINFO: i32 = 8;
const IP_MTU_DISCOVER: i32 = 10;
pub const IP_RECVERR: i32 = 11;
const IP_RECVTTL: i32 = 12;
const IP_RECVTOS: i32 = 13;
pub const IP_MTU: i32 = 14;
const IP_TRANSPARENT: i32 = 19;
const IP_FREEBIND: i32 = 15;
const IP_BIND_ADDRESS_NO_PORT: i32 = 24;
const IP_MULTICAST_TTL: i32 = 33;
const IP_MULTICAST_LOOP: i32 = 34;
pub const IP_PROTOCOL: i32 = 52;

/// sizeof(struct sockaddr_in)
pub const SIN_LEN: usize = 16;

/// socket(AF_INET, type, protocol) (Linux inet_create over inetsw)
pub fn create(stype: i32, protocol: i32) -> Result<Arc<dyn ProtoOps>, KernelError> {
    let proto = u8::try_from(protocol).ok();
    match stype {
        SOCK_STREAM => match proto {
            Some(IPPROTO_IP | IPPROTO_TCP) => crate::net::tcp::create(),
            _ => Err(KernelError::ProtocolNotSupported),
        },
        SOCK_DGRAM => match proto {
            Some(IPPROTO_IP | IPPROTO_UDP) => crate::net::udp::create(),
            Some(IPPROTO_ICMP) => crate::net::inet::ping::create(),
            _ => Err(KernelError::ProtocolNotSupported),
        },
        SOCK_RAW => crate::net::inet::raw::create(protocol),
        _ => Err(KernelError::SocketTypeNotSupported),
    }
}

/// Family-neutral bound and connected address tuple (network order kept as
/// host values for ports; Linux `inet_sock` + `ipv6_pinfo` address fields).
#[derive(Clone, Copy, Debug)]
pub struct InetAddr {
    /// Bound receive address (`IpAddr::V4` for `Family::Inet`, `IpAddr::V6`
    /// for `Family::Inet6`, including `::` and `::ffff:a.b.c.d`; Linux
    /// `inet_rcv_saddr` / `sk_v6_rcv_saddr`).
    pub rcv_saddr: IpAddr,
    /// Source address for output (Linux `inet_saddr` / `np->saddr`).
    pub saddr: IpAddr,
    /// Local port or protocol/identifier (0 = unbound; Linux `inet_num`).
    pub sport: u16,
    /// Connected peer address (unspecified when not connected; Linux
    /// `inet_daddr` / `sk_v6_daddr`).
    pub daddr: IpAddr,
    /// Remote port (0 = not connected; Linux `inet_dport`).
    pub dport: u16,
    /// `bind()` fixed the address / the port (Linux `sk_userlocks`).
    pub addr_lock: bool,
    pub port_lock: bool,
}

impl InetAddr {
    pub const fn new(family: Family) -> Self {
        let unspec = IpAddr::unspec(family);
        Self {
            rcv_saddr: unspec,
            saddr: unspec,
            sport: 0,
            daddr: unspec,
            dport: 0,
            addr_lock: false,
            port_lock: false,
        }
    }

    /// Receive address as IPv4 (`0.0.0.0` if native IPv6; unwraps `::ffff:a.b.c.d`).
    #[inline]
    pub fn rcv_saddr_v4(&self) -> Ipv4Addr {
        match self.rcv_saddr {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(v6) => v6.to_ipv4_mapped().unwrap_or_default(),
        }
    }

    /// Source address as IPv4 (`0.0.0.0` if native IPv6; unwraps `::ffff:a.b.c.d`).
    #[inline]
    pub fn saddr_v4(&self) -> Ipv4Addr {
        match self.saddr {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(v6) => v6.to_ipv4_mapped().unwrap_or_default(),
        }
    }

    /// Peer address as IPv4 (`0.0.0.0` if native IPv6; unwraps `::ffff:a.b.c.d`).
    #[inline]
    pub fn daddr_v4(&self) -> Ipv4Addr {
        match self.daddr {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(v6) => v6.to_ipv4_mapped().unwrap_or_default(),
        }
    }
}

impl Default for InetAddr {
    fn default() -> Self {
        Self::new(Family::Inet)
    }
}

/// IP part of a transport socket (Linux inet_sock)
pub struct Inet {
    pub addr: Spinlock<InetAddr>,
    /// Unicast TTL (-1 = sysctl default)
    ttl: AtomicI32,
    tos: AtomicU8,
    /// IP_PKTINFO / IP_RECVTTL / IP_RECVTOS / IP_RECVERR / ... (`ipf`)
    flags: AtomicU32,
    pmtudisc: AtomicU8,
    mc_ttl: AtomicU8,
    /// IP id counter of a connected socket (Linux inet_id)
    id: AtomicU16,
    /// IP_OPTIONS (Linux inet->inet_opt, RCU): copied out per packet
    /// under this leaf lock
    opt: Spinlock<Option<crate::net::inet::options::IpOptions>>,
}

/// `Inet.flags` bits
pub mod ipf {
    pub const PKTINFO: u32 = 1 << 0;
    pub const RECVTTL: u32 = 1 << 1;
    pub const RECVTOS: u32 = 1 << 2;
    pub const RECVERR: u32 = 1 << 3;
    pub const FREEBIND: u32 = 1 << 4;
    pub const BIND_NO_PORT: u32 = 1 << 5;
    pub const MC_LOOP: u32 = 1 << 6;
    pub const HDRINCL: u32 = 1 << 7;
    pub const TRANSPARENT: u32 = 1 << 8;
    pub const RECVOPTS: u32 = 1 << 9;
    pub const RETOPTS: u32 = 1 << 10;
}

impl Default for Inet {
    fn default() -> Self {
        Self::new(Family::Inet)
    }
}

/// The packet priority of a TOS (Linux rt_tos2priority, ip_tos2prio):
/// best effort, bulk, interactive or interactive bulk
pub fn rt_tos2priority(tos: u8) -> u32 {
    [0, 2, 6, 4][usize::from(tos >> 3 & 3)]
}

impl Inet {
    pub fn new(family: Family) -> Self {
        Self {
            addr: Spinlock::new(InetAddr::new(family)),
            ttl: AtomicI32::new(-1),
            tos: AtomicU8::new(0),
            flags: AtomicU32::new(ipf::MC_LOOP),
            pmtudisc: AtomicU8::new(pmtu::WANT),
            mc_ttl: AtomicU8::new(1),
            id: AtomicU16::new(crate::random::get_random_u32() as u16),
            opt: Spinlock::new(None),
        }
    }

    pub fn get(&self) -> InetAddr {
        *self.addr.lock()
    }

    /// Set the bound (receive) and source addresses (bind: before the
    /// port is published in a table, Linux inet_bind / inet6_bind order)
    pub fn set_saddrs(&self, rcv: IpAddr, saddr: IpAddr) {
        let mut a = self.addr.lock();
        a.rcv_saddr = rcv;
        a.saddr = saddr;
    }

    /// Format the local or peer address of a socket (Linux `inet_getname` /
    /// `inet6_getname`).
    pub fn getname(
        &self,
        family: Family,
        bound_if: u32,
        connected: bool,
        peer: bool,
    ) -> Result<Vec<u8>, KernelError> {
        let a = self.get();
        if peer {
            if !connected || a.dport == 0 {
                return Err(KernelError::NotConnected);
            }
            return Ok(encode_sockaddr(family, a.daddr, a.dport, bound_if));
        }
        let addr = if a.rcv_saddr.is_unspecified() {
            a.saddr
        } else {
            a.rcv_saddr
        };
        Ok(encode_sockaddr(family, addr, a.sport, bound_if))
    }

    pub fn flag(&self, f: u32) -> bool {
        self.flags.load(Ordering::Acquire) & f != 0
    }

    fn set_flag(&self, f: u32, on: bool) {
        if on {
            self.flags.fetch_or(f, Ordering::AcqRel);
        } else {
            self.flags.fetch_and(!f, Ordering::AcqRel);
        }
    }

    /// IP_HDRINCL and a raw socket's IPV6_HDRINCL: one bit (Linux
    /// INET_FLAGS_HDRINCL)
    pub fn set_hdrincl(&self, on: bool) {
        self.set_flag(ipf::HDRINCL, on);
    }

    /// IP_FREEBIND and IPV6_FREEBIND: one bit (Linux INET_FLAGS_FREEBIND)
    pub fn set_freebind(&self, on: bool) {
        self.set_flag(ipf::FREEBIND, on);
    }

    /// IP_TRANSPARENT and IPV6_TRANSPARENT: one bit (Linux
    /// INET_FLAGS_TRANSPARENT); turning it on needs CAP_NET_RAW or
    /// CAP_NET_ADMIN
    pub fn set_transparent(&self, on: bool) -> Result<(), KernelError> {
        use crate::task::{CAP_NET_ADMIN, CAP_NET_RAW, capable};
        if on && !capable(CAP_NET_RAW) && !capable(CAP_NET_ADMIN) {
            return Err(KernelError::NotPermitted);
        }
        self.set_flag(ipf::TRANSPARENT, on);
        Ok(())
    }

    /// TTL for output
    pub fn ttl(&self) -> u8 {
        match self.ttl.load(Ordering::Acquire) {
            -1 => IP_DEFAULT_TTL,
            t => t as u8,
        }
    }

    pub fn tos(&self) -> u8 {
        self.tos.load(Ordering::Acquire)
    }

    pub fn pmtudisc(&self) -> u8 {
        self.pmtudisc.load(Ordering::Acquire)
    }

    /// It takes path MTUs from ICMP (Linux ip_sk_accept_pmtu)
    pub fn accept_pmtu(&self) -> bool {
        !matches!(self.pmtudisc(), pmtu::INTERFACE | pmtu::OMIT)
    }

    /// Frag needed or a redirect for a packet of the datagram or raw
    /// socket `sk`: teach its route to the quoted destination (Linux
    /// ipv4_sk_update_pmtu, ipv4_sk_redirect; with no route cached,
    /// always its __ipv4_sk_update_pmtu); nothing for another error
    pub fn update_route(&self, sk: &Sock, e: &IcmpErr<'_>) {
        if !(e.redirect() || e.frag_needed() && self.accept_pmtu()) {
            return;
        }
        // Linux __build_flow_key
        let proto = if self.flag(ipf::HDRINCL) {
            IPPROTO_RAW
        } else {
            u8::try_from(sk.protocol).unwrap_or(0)
        };
        let mut k = sk.out_key(proto, 0, 0);
        k.tos = self.tos() & 0xfc;
        route::learn(&sk.net, e, sk.bound_dev_if(), &k);
    }

    /// It may bind an address that is not local (Linux
    /// inet_can_nonlocal_bind: IP_FREEBIND or IP_TRANSPARENT, which
    /// IPV6_FREEBIND and IPV6_TRANSPARENT set too)
    pub fn nonlocal_bind(&self) -> bool {
        self.flag(ipf::FREEBIND) || self.flag(ipf::TRANSPARENT)
    }

    /// Its routes may use a source address that is not local (Linux
    /// inet_sk_flowi_flags: FLOWI_FLAG_ANYSRC for IP_TRANSPARENT or
    /// IP_HDRINCL)
    pub fn anysrc(&self) -> bool {
        self.flag(ipf::TRANSPARENT) || self.flag(ipf::HDRINCL)
    }

    /// Its IP_OPTIONS (Linux inet_opt)
    pub fn options(&self) -> Option<crate::net::inet::options::IpOptions> {
        *self.opt.lock()
    }

    /// Replace its IP_OPTIONS (Linux `tcp_v4_syn_recv_sock` installing
    /// echoed SYN options onto an accepted child)
    pub fn set_options(&self, opt: Option<crate::net::inet::options::IpOptions>) {
        *self.opt.lock() = opt;
    }

    /// IP parameters of the next packet (Linux ip_select_ident_segs:
    /// a connected socket numbers its packets from its own counter)
    pub fn params(&self) -> IpParams {
        self.params_segs(1)
    }

    /// `params` for an skb that stands for `segs` packets
    pub fn params_segs(&self, segs: u16) -> IpParams {
        let connected = !self.get().daddr.is_any();
        IpParams {
            tos: self.tos(),
            ttl: self.ttl(),
            pmtudisc: self.pmtudisc(),
            id: connected.then(|| self.next_ids(segs)),
            icmp_type: None,
            confirm: false,
            anysrc: self.anysrc(),
            opt: None,
            mark: 0,
            uid: 0,
        }
    }

    /// The first of the next `n` IP IDs of a connected socket
    fn next_ids(&self, n: u16) -> u16 {
        self.id.fetch_add(n, Ordering::Relaxed)
    }

    /// A child (accept) inherits the options of its listener
    pub fn clone_opts(&self, p: &Inet) {
        self.ttl
            .store(p.ttl.load(Ordering::Relaxed), Ordering::Relaxed);
        self.tos.store(p.tos(), Ordering::Relaxed);
        self.flags
            .store(p.flags.load(Ordering::Relaxed), Ordering::Relaxed);
    }

    /// setsockopt(SOL_IP) (Linux do_ip_setsockopt subset)
    pub fn setsockopt(&self, sk: &Sock, opt: i32, v: OptIn) -> Result<(), KernelError> {
        let bool_flag = match opt {
            IP_PKTINFO => Some(ipf::PKTINFO),
            IP_RECVTTL => Some(ipf::RECVTTL),
            IP_RECVTOS => Some(ipf::RECVTOS),
            IP_RECVERR => Some(ipf::RECVERR),
            IP_BIND_ADDRESS_NO_PORT => Some(ipf::BIND_NO_PORT),
            IP_MULTICAST_LOOP => Some(ipf::MC_LOOP),
            IP_RECVOPTS => Some(ipf::RECVOPTS),
            IP_RETOPTS => Some(ipf::RETOPTS),
            _ => None,
        };
        if let Some(f) = bool_flag {
            let on = v.int_or_byte()? != 0;
            self.set_flag(f, on);
            // Linux: skb_errqueue_purge, what was queued goes with the
            // wish for it
            if f == ipf::RECVERR && !on {
                sk.purge_err();
            }
            return Ok(());
        }
        match opt {
            // Linux do_ip_setsockopt: at most 40 bytes, ip_options_get
            IP_OPTIONS => {
                let o = parse_ip_options(&sk.net, v)?;
                self.set_options(Some(o));
            }
            IP_FREEBIND => self.set_freebind(v.int_or_byte()? != 0),
            IP_TRANSPARENT => self.set_transparent(v.int_or_byte()? != 0)?,
            // Linux do_ip_setsockopt: raw sockets only
            IP_HDRINCL if sk.stype != SOCK_RAW => return Err(KernelError::NoProtocolOption),
            IP_HDRINCL => self.set_hdrincl(v.int_or_byte()? != 0),
            IP_TOS => {
                let raw = v.int_or_byte()? as u8;
                // Serialize `self.tos` and `sk.priority` under leaf `self.addr`
                // so concurrent IP_TOS calls cannot leave them out of sync.
                let _g = self.addr.lock();
                let t = if sk.stype == SOCK_STREAM {
                    // ECN bits belong to TCP
                    (raw & !3) | (self.tos() & 3)
                } else {
                    raw
                };
                // Linux __ip_sock_set_tos
                if self.tos.swap(t, Ordering::AcqRel) != t {
                    sk.priority.store(rt_tos2priority(t), Ordering::Release);
                }
            }
            IP_TTL => {
                let t = v.int_or_byte()?;
                if t != -1 && !(1..=255).contains(&t) {
                    return Err(KernelError::InvalidArgument);
                }
                self.ttl.store(t, Ordering::Release);
            }
            IP_MTU_DISCOVER => {
                let m = v.int_or_byte()?;
                if !(0..=5).contains(&m) {
                    return Err(KernelError::InvalidArgument);
                }
                self.pmtudisc.store(m as u8, Ordering::Release);
            }
            IP_MULTICAST_TTL => {
                let t = v.int_or_byte()?;
                let t = if t == -1 { 1 } else { t };
                if !(0..=255).contains(&t) {
                    return Err(KernelError::InvalidArgument);
                }
                self.mc_ttl.store(t as u8, Ordering::Release);
            }
            _ => return Err(KernelError::NoProtocolOption),
        }
        Ok(())
    }

    /// getsockopt(SOL_IP)
    pub fn getsockopt(&self, opt: i32) -> Result<OptOut, KernelError> {
        let v = match opt {
            IP_TOS => i32::from(self.tos()),
            IP_TTL => i32::from(self.ttl()),
            IP_PKTINFO => i32::from(self.flag(ipf::PKTINFO)),
            IP_RECVTTL => i32::from(self.flag(ipf::RECVTTL)),
            IP_RECVTOS => i32::from(self.flag(ipf::RECVTOS)),
            IP_RECVERR => i32::from(self.flag(ipf::RECVERR)),
            IP_FREEBIND => i32::from(self.flag(ipf::FREEBIND)),
            IP_BIND_ADDRESS_NO_PORT => i32::from(self.flag(ipf::BIND_NO_PORT)),
            IP_MTU_DISCOVER => i32::from(self.pmtudisc.load(Ordering::Acquire)),
            IP_MULTICAST_TTL => i32::from(self.mc_ttl.load(Ordering::Acquire)),
            IP_MULTICAST_LOOP => i32::from(self.flag(ipf::MC_LOOP)),
            IP_HDRINCL => i32::from(self.flag(ipf::HDRINCL)),
            IP_TRANSPARENT => i32::from(self.flag(ipf::TRANSPARENT)),
            IP_RECVOPTS => i32::from(self.flag(ipf::RECVOPTS)),
            IP_RETOPTS => i32::from(self.flag(ipf::RETOPTS)),
            // Linux: inet_num, which is the local port but for a raw
            // socket (`raw`)
            IP_PROTOCOL => i32::from(self.get().sport),
            // Linux: the options as given (ip_options_undo), cut to the
            // buffer
            IP_OPTIONS => {
                let Some(mut o) = self.options().filter(|o| o.m.optlen != 0) else {
                    return Ok(OptOut::Bytes(Vec::new()));
                };
                crate::net::inet::options::undo(&mut o);
                return Ok(OptOut::Bytes(o.bytes().to_vec()));
            }
            _ => return Err(KernelError::NoProtocolOption),
        };
        Ok(OptOut::Int(v))
    }

    /// Receive control messages for a datagram (Linux
    /// ip_cmsg_recv_offset): IP_PKTINFO, IP_TTL, IP_TOS, then the
    /// received options as they came (IP_RECVOPTS) and as a reply
    /// would carry them (IP_RETOPTS) when `skb` is the datagram
    pub fn recv_cmsgs(
        &self,
        net: &crate::net::NetNamespace,
        c: &mut Cmsg,
        info: &RxInfo,
        skb: Option<&crate::net::core::skb::SkBuff>,
    ) {
        if self.flag(ipf::PKTINFO) {
            let mut b = [0u8; 12];
            b[..4].copy_from_slice(&info.ifindex.to_ne_bytes());
            b[4..8].copy_from_slice(&info.spec_dst.to_be_bytes());
            b[8..12].copy_from_slice(&info.daddr_v4().to_be_bytes());
            c.put(SOL_IP, IP_PKTINFO, &b);
        }
        if self.flag(ipf::RECVTTL) {
            c.put(SOL_IP, IP_TTL, &i32::from(info.ttl).to_ne_bytes());
        }
        if self.flag(ipf::RECVTOS) {
            c.put(SOL_IP, IP_TOS, &[info.tos]);
        }
        let Some(skb) = skb else {
            return;
        };
        let Some(opt) = skb.v4().map(|m| m.opt).filter(|o| o.optlen != 0) else {
            return;
        };
        let Some(h) = skb.network_view().map(|v| v.head()) else {
            return;
        };
        let n = usize::from(opt.optlen);
        let hl = crate::net::inet::ipv4::IP_HLEN_MIN;
        if h.len() < hl + n {
            return;
        }
        if self.flag(ipf::RECVOPTS) {
            // Linux ip_cmsg_recv_opts
            c.put(SOL_IP, IP_RECVOPTS, &h[hl..hl + n]);
        }
        if self.flag(ipf::RETOPTS) {
            // Linux ip_cmsg_recv_retopts
            let at = |a| net.fib.addr_type(a);
            match crate::net::inet::options::echo(h, &opt, &at) {
                Ok(mut o) => {
                    crate::net::inet::options::undo(&mut o);
                    c.put(SOL_IP, IP_RETOPTS, o.bytes());
                }
                Err(_) => c.trunc = true,
            }
        }
    }
}

/// A struct sockaddr_in
pub fn sin_bytes(addr: Ipv4Addr, port: u16) -> Vec<u8> {
    let mut b = alloc::vec![0u8; SIN_LEN];
    b[..2].copy_from_slice(&AF_INET.to_ne_bytes());
    b[2..4].copy_from_slice(&port.to_be_bytes());
    b[4..8].copy_from_slice(&addr.to_be_bytes());
    b
}

/// Family field of a socket address (EINVAL if too short for it)
pub fn sa_family(a: &[u8]) -> Result<u16, KernelError> {
    if a.len() < 2 {
        return Err(KernelError::InvalidArgument);
    }
    Ok(u16::from_ne_bytes([a[0], a[1]]))
}

/// Parse a sockaddr_in: EINVAL if short, EAFNOSUPPORT unless AF_INET
/// (or AF_UNSPEC where `unspec_ok`, Linux compatibility games)
pub fn sin_parse(a: &[u8], unspec_ok: bool) -> Result<(Ipv4Addr, u16), KernelError> {
    if a.len() < SIN_LEN {
        return Err(KernelError::InvalidArgument);
    }
    let fam = sa_family(a)?;
    if fam != AF_INET && !(unspec_ok && fam == AF_UNSPEC) {
        return Err(KernelError::AddressFamilyNotSupported);
    }
    let port = u16::from_be_bytes([a[2], a[3]]);
    let addr = Ipv4Addr::from_be_bytes([a[4], a[5], a[6], a[7]]);
    Ok((addr, port))
}

/// Parse user-supplied `IP_OPTIONS` bytes (Linux `ip_options_get_from_user`)
/// without holding a socket lock so usercopy stays outside spin/socket locks.
pub fn parse_ip_options(
    net: &crate::net::NetNamespace,
    v: OptIn,
) -> Result<crate::net::inet::options::IpOptions, KernelError> {
    if v.len > crate::net::inet::options::MAX_OPTLEN {
        return Err(KernelError::InvalidArgument);
    }
    let user = v.bytes(crate::net::inet::options::MAX_OPTLEN)?;
    options_get(net, &user)
}

/// A sender's options from `user` bytes in `net` (Linux
/// ip_options_get; CAP_NET_RAW asked only where needed)
fn options_get(
    net: &crate::net::NetNamespace,
    user: &[u8],
) -> Result<crate::net::inet::options::IpOptions, KernelError> {
    let at = |a| net.fib.addr_type(a);
    let cap = || crate::task::capable(crate::task::CAP_NET_RAW);
    crate::net::inet::options::get(user, &cap, &at)
}

/// Ports below this require `CAP_NET_BIND_SERVICE` (Linux `PROT_SOCK`).
pub(crate) const PROT_SOCK: u16 = 1024;

/// bind() address/port checks shared by UDP and TCP (Linux `__inet_bind`):
/// AF_UNSPEC only with INADDR_ANY; EADDRNOTAVAIL for a non-local address
/// (unless IP_FREEBIND or IP_TRANSPARENT); EACCES for a privileged port.
/// Returns (address, port, address type).
pub fn bind_check(
    sk: &Sock,
    inet: &Inet,
    a: &[u8],
) -> Result<(Ipv4Addr, u16, RouteType), KernelError> {
    if a.len() < SIN_LEN {
        return Err(KernelError::InvalidArgument);
    }
    let fam = sa_family(a)?;
    let (addr, port) = sin_parse(a, true)?;
    if fam == AF_UNSPEC && !addr.is_unspecified() {
        return Err(KernelError::AddressFamilyNotSupported);
    }
    let ty = if addr.is_unspecified() {
        RouteType::Unicast
    } else {
        sk.net.fib.addr_type(addr)
    };
    let ok = addr.is_unspecified()
        || matches!(
            ty,
            RouteType::Local | RouteType::Multicast | RouteType::Broadcast
        )
        || inet.nonlocal_bind();
    if !ok {
        return Err(KernelError::AddressNotAvailable);
    }
    if port != 0 && port < PROT_SOCK && !crate::task::capable(crate::task::CAP_NET_BIND_SERVICE) {
        return Err(KernelError::PermissionDenied);
    }
    Ok((addr, port, ty))
}

/// Queue an ICMP error for a socket with IP_RECVERR (Linux `ip_icmp_error`,
/// ip_sockglue.c): the offending packet's destination and `port` become
/// msg_name, `payload` (its transport payload as quoted) the data.
pub fn ip_icmp_error(
    sk: &Sock,
    e: &crate::net::inet::icmp::IcmpErr<'_>,
    errno: KernelError,
    port: u16,
    payload: &[u8],
) {
    let ee = crate::net::errqueue::ExtErr {
        errno: errno as u32,
        origin: crate::net::errqueue::EE_ORIGIN_ICMP,
        ty: e.ty,
        code: e.code,
        info: e.info,
        addr: IpAddr::V4(e.inner_daddr()),
        port,
        offender: IpAddr::V4(e.from),
        rx: Some(e.rx),
    };
    // Linux ip_icmp_error: skb_clone(GFP_ATOMIC); no clone, no queued
    // error
    if let Some(skb) = crate::net::errqueue::err_skb(payload, ee) {
        sk.queue_err(skb);
    }
}

/// Queue a locally detected error (EMSGSIZE) if IP_RECVERR is on (Linux
/// ip_local_error)
pub fn ip_local_error(
    sk: &Sock,
    inet: &Inet,
    errno: KernelError,
    daddr: Ipv4Addr,
    port: u16,
    info: u32,
) {
    if !inet.flag(ipf::RECVERR) {
        return;
    }
    let ee = crate::net::errqueue::ExtErr {
        errno: errno as u32,
        origin: crate::net::errqueue::EE_ORIGIN_LOCAL,
        info,
        addr: IpAddr::V4(daddr),
        port,
        ..Default::default()
    };
    if let Some(skb) = crate::net::errqueue::err_skb(&[], ee) {
        sk.queue_err(skb);
    }
}

/// recvmsg(MSG_ERRQUEUE) (Linux ip_recv_error): EAGAIN when empty; the
/// data is the quoted payload, msg_name the original destination, and
/// an IP_RECVERR control message carries sock_extended_err + offender
pub fn ip_recv_error(
    sk: &Sock,
    inet: &Inet,
    m: &mut crate::net::msg::RecvMsg<'_>,
) -> Result<usize, KernelError> {
    crate::net::errqueue::recv_error(sk, m, |rx, c| {
        inet.recv_cmsgs(&sk.net, c, rx, None);
    })
}

/// Encode `(addr, port)` as `sockaddr_in` (`Family::Inet`) or `sockaddr_in6`
/// (`Family::Inet6`, mapping IPv4 into `::ffff:a.b.c.d` and setting
/// `sin6_scope_id` via `ipv6_iface_scope_id`).
pub fn encode_sockaddr(family: Family, addr: IpAddr, port: u16, bound_if: u32) -> Vec<u8> {
    match family {
        Family::Inet6 => {
            let v6 = addr.to_v6_mapped();
            let scope = crate::net::inet6::af_inet6::iface_scope_id(v6, bound_if);
            crate::net::inet6::af_inet6::encode_sin6(v6, port, 0, scope)
        }
        Family::Inet | Family::Unspec => sin_bytes(
            match addr {
                IpAddr::V4(v4) => v4,
                IpAddr::V6(v6) => v6.to_ipv4_mapped().unwrap_or_default(),
            },
            port,
        ),
    }
}

/// What the sender sees of a send that failed past building the
/// datagram (Linux `udp_send_skb`, `raw_sendmsg`): `ENOBUFS` (a full device
/// queue) is swallowed (`None`) unless `IP_RECVERR` asks for errors.
pub fn send_err(e: KernelError, recverr: bool) -> Option<KernelError> {
    (e != KernelError::NoBufferSpace || recverr).then_some(e)
}

/// Per-message parameters from `sendmsg` control data (Linux
/// `ip_cmsg_send`: `IP_RETOPTS`, `IP_PKTINFO`, `IP_TTL`, `IP_TOS`,
/// `IP_PROTOCOL`, and `__sock_cmsg_send`'s `SO_MARK` and `SO_PRIORITY`).
#[derive(Default)]
pub struct TxCmsg {
    pub oif: u32,
    pub saddr: Ipv4Addr,
    pub ttl: Option<u8>,
    pub tos: Option<u8>,
    /// `IP_PROTOCOL`: what an `IP_HDRINCL` packet is routed as
    pub protocol: Option<u8>,
    /// `SO_MARK` and `SO_PRIORITY` (Linux `ipc->sockc`)
    pub sockc: SockCm,
    /// `IP_RETOPTS`: options for this datagram (Linux `ipc->opt`)
    pub opt: Option<crate::net::inet::options::IpOptions>,
}

impl TxCmsg {
    /// The datagram's options to `daddr`: the message's, else the socket's.
    pub fn opt(&self, inet: &Inet, daddr: Ipv4Addr) -> Option<ipv4::TxOpt> {
        ipv4::TxOpt::of(self.opt.or_else(|| inet.options()), daddr)
    }
}

/// The parameters of a send on `sk` with control data `c` (Linux
/// `ip_cmsg_send`).
pub fn tx_cmsgs(sk: &Sock, c: &[u8]) -> Result<TxCmsg, KernelError> {
    let mut t = TxCmsg {
        sockc: SockCm::new(sk),
        ..Default::default()
    };
    for r in cmsgs(c) {
        let (level, ty, d) = r?;
        if level == SOL_SOCKET {
            t.sockc.set(ty, d)?;
            continue;
        }
        if level != SOL_IP {
            continue;
        }
        let int = |min| match <[u8; 4]>::try_from(d).map(i32::from_ne_bytes) {
            Ok(v) if (min..=255).contains(&v) => Ok(v as u8),
            _ => Err(KernelError::InvalidArgument),
        };
        match ty {
            IP_RETOPTS => {
                let n = d.len().min(crate::net::inet::options::MAX_OPTLEN);
                t.opt = Some(options_get(&sk.net, &d[..n])?);
            }
            IP_PKTINFO => {
                if d.len() != 12 {
                    return Err(KernelError::InvalidArgument);
                }
                t.oif = u32::from_ne_bytes([d[0], d[1], d[2], d[3]]);
                t.saddr = Ipv4Addr::from_be_bytes([d[4], d[5], d[6], d[7]]);
            }
            IP_TTL => {
                t.ttl = Some(int(1)?);
            }
            IP_TOS => {
                let v = if let [v] = d { *v } else { int(0)? };
                t.tos = Some(v);
                t.sockc.priority = rt_tos2priority(v);
            }
            IP_PROTOCOL => t.protocol = Some(int(1)?),
            _ => return Err(KernelError::InvalidArgument),
        }
    }
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Linux `udp_send_skb`: a send's `ENOBUFS` is the sender's only with
    /// `IP_RECVERR`; other errors always are.
    #[test]
    fn enobufs_swallowed() {
        let nb = KernelError::NoBufferSpace;
        assert_eq!(send_err(nb, false), None);
        assert_eq!(send_err(nb, true), Some(nb));
        let u = KernelError::HostUnreachable;
        assert_eq!(send_err(u, false), Some(u));
    }

    #[test]
    fn inet_addr_family_and_v4_views() {
        use crate::net::inet6::ipv6::Ipv6Addr;

        let a4 = InetAddr::new(Family::Inet);
        assert_eq!(a4.rcv_saddr, IpAddr::V4(Ipv4Addr(0)));
        assert_eq!(a4.saddr, IpAddr::V4(Ipv4Addr(0)));
        assert_eq!(a4.daddr, IpAddr::V4(Ipv4Addr(0)));
        assert_eq!(a4.rcv_saddr_v4(), Ipv4Addr(0));

        let a6 = InetAddr::new(Family::Inet6);
        assert_eq!(a6.rcv_saddr, IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        assert_eq!(a6.daddr, IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        assert_eq!(a6.rcv_saddr_v4(), Ipv4Addr(0));

        let lo4 = Ipv4Addr::new(127, 0, 0, 1);
        let mapped = IpAddr::V6(Ipv6Addr::from_ipv4_mapped(lo4));
        let mut a = InetAddr::new(Family::Inet6);
        a.rcv_saddr = mapped;
        a.saddr = IpAddr::V6(Ipv6Addr::LOOPBACK);
        a.daddr = mapped;
        assert_eq!(a.rcv_saddr_v4(), lo4);
        assert_eq!(a.saddr_v4(), Ipv4Addr(0));
        assert_eq!(a.daddr_v4(), lo4);
    }

    #[test]
    fn params_segs_connected_id_dual_stack() {
        use crate::net::inet6::ipv6::Ipv6Addr;

        let inet = Inet::new(Family::Inet6);
        // `::` and `::ffff:0.0.0.0` are both unconnected.
        assert!(inet.params().id.is_none());
        inet.addr.lock().daddr = IpAddr::V6(Ipv6Addr::from_ipv4_mapped(Ipv4Addr(0)));
        assert!(inet.params().id.is_none());

        // `::ffff:127.0.0.1` is connected and advances the IP ID counter.
        inet.addr.lock().daddr =
            IpAddr::V6(Ipv6Addr::from_ipv4_mapped(Ipv4Addr::new(127, 0, 0, 1)));
        let id1 = inet.params_segs(2).id.expect("connected id");
        let id2 = inet.params_segs(1).id.expect("connected id");
        assert_eq!(id2, id1.wrapping_add(2));
    }
}
