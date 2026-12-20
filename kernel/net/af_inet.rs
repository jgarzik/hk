//! AF_INET sockets (Linux net/ipv4/af_inet.c, ip_sockglue.c)
//!
//! `create` dispatches (type, protocol) to the transport (Linux inetsw:
//! TCP and UDP today; raw and ping sockets in P5). `Inet` is the
//! IPv4 part of a transport socket (Linux inet_sock): addresses, ports,
//! IP-level options. IPv6 will add a sibling family reusing the TCP/UDP
//! cores with its own address part.
//!
//! ## Locking
//!
//! `Inet.addr` is a `crate::sync::spin::Mutex` leaf (thread context only); the
//! IP-level options are atomics.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicU8, AtomicU16, AtomicU32, Ordering};

use crate::sync::spin::Mutex;

use crate::mm::page_alloc::Gfp;
use crate::net::icmp::IcmpErr;
use crate::net::inet::fib::RouteType;
use crate::net::inet::route;
use crate::net::ipv4::{IP_DEFAULT_TTL, IpParams, Ipv4Addr, pmtu};
use crate::net::msg::Cmsg;
use crate::net::skb::{SkBuff, SkbCb};
use crate::net::sock::Sock;
use crate::net::socket::{
    AF_INET, AF_UNSPEC, OptIn, OptOut, ProtoOps, SOCK_DGRAM, SOCK_RAW, SOCK_STREAM,
};
use crate::util::error::KernelError;

pub const IPPROTO_IP: i32 = 0;
pub const IPPROTO_ICMP: i32 = 1;
pub const IPPROTO_TCP: i32 = 6;
pub const IPPROTO_UDP: i32 = 17;
const IPPROTO_RAW: u8 = 255;
pub const SOL_IP: i32 = 0;

/// IP-level options
pub const IP_TOS: i32 = 1;
pub const IP_TTL: i32 = 2;
pub const IP_HDRINCL: i32 = 3;
pub const IP_OPTIONS: i32 = 4;
pub const IP_RECVOPTS: i32 = 6;
pub const IP_RETOPTS: i32 = 7;
pub const IP_PKTINFO: i32 = 8;
pub const IP_MTU_DISCOVER: i32 = 10;
pub const IP_RECVERR: i32 = 11;
pub const IP_RECVTTL: i32 = 12;
pub const IP_RECVTOS: i32 = 13;
pub const IP_MTU: i32 = 14;
pub const IP_TRANSPARENT: i32 = 19;
pub const IP_FREEBIND: i32 = 15;
pub const IP_BIND_ADDRESS_NO_PORT: i32 = 24;
pub const IP_MULTICAST_TTL: i32 = 33;
pub const IP_MULTICAST_LOOP: i32 = 34;
pub const IP_PROTOCOL: i32 = 52;

/// sizeof(struct sockaddr_in)
pub const SIN_LEN: usize = 16;

/// socket(AF_INET, type, protocol) (Linux inet_create over inetsw)
pub fn create(stype: i32, protocol: i32) -> Result<Arc<dyn ProtoOps>, KernelError> {
    match stype {
        SOCK_STREAM => match protocol {
            IPPROTO_IP | IPPROTO_TCP => crate::net::tcp::create(),
            _ => Err(KernelError::ProtocolNotSupported),
        },
        SOCK_DGRAM => match protocol {
            IPPROTO_IP | IPPROTO_UDP => crate::net::udp::create(),
            IPPROTO_ICMP => crate::net::ping::create(),
            _ => Err(KernelError::ProtocolNotSupported),
        },
        SOCK_RAW => crate::net::raw::create(protocol),
        _ => Err(KernelError::SocketTypeNotSupported),
    }
}

/// Addresses and ports (network order kept as host values)
#[derive(Clone, Copy, Debug, Default)]
pub struct InetAddr {
    /// Bound receive address (Linux inet_rcv_saddr)
    pub rcv_saddr: Ipv4Addr,
    /// Source address for output (Linux inet_saddr)
    pub saddr: Ipv4Addr,
    /// Local port (0 = unbound)
    pub sport: u16,
    pub daddr: Ipv4Addr,
    /// Remote port (0 = not connected)
    pub dport: u16,
    /// bind() fixed the address / the port (Linux sk_userlocks)
    pub addr_lock: bool,
    pub port_lock: bool,
}

/// IP part of a transport socket (Linux inet_sock)
pub struct Inet {
    pub addr: Mutex<InetAddr>,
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
    opt: Mutex<Option<crate::net::inet::options::IpOptions>>,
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
        Self {
            addr: Mutex::new(InetAddr::default()),
            ttl: AtomicI32::new(-1),
            tos: AtomicU8::new(0),
            flags: AtomicU32::new(ipf::MC_LOOP),
            pmtudisc: AtomicU8::new(pmtu::WANT),
            mc_ttl: AtomicU8::new(1),
            id: AtomicU16::new(crate::random::get_random_u32() as u16),
            opt: Mutex::new(None),
        }
    }
}

/// The packet priority of a TOS (Linux rt_tos2priority, ip_tos2prio):
/// best effort, bulk, interactive or interactive bulk
pub fn rt_tos2priority(tos: u8) -> u32 {
    [0, 2, 6, 4][usize::from(tos >> 3 & 3)]
}

impl Inet {
    pub fn get(&self) -> InetAddr {
        *self.addr.lock()
    }

    /// Set the bound (receive) and source addresses (bind: before the
    /// port is published in a table, Linux inet_bind order)
    pub fn set_saddrs(&self, rcv: Ipv4Addr, saddr: Ipv4Addr) {
        let mut a = self.addr.lock();
        a.rcv_saddr = rcv;
        a.saddr = saddr;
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

    pub fn set_hdrincl(&self, on: bool) {
        self.set_flag(ipf::HDRINCL, on);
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
    /// inet_can_nonlocal_bind: IP_FREEBIND or IP_TRANSPARENT)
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
        let connected = !self.get().daddr.is_unspecified();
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
    pub fn next_ids(&self, n: u16) -> u16 {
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
            IP_FREEBIND => Some(ipf::FREEBIND),
            IP_BIND_ADDRESS_NO_PORT => Some(ipf::BIND_NO_PORT),
            IP_MULTICAST_LOOP => Some(ipf::MC_LOOP),
            IP_RECVOPTS => Some(ipf::RECVOPTS),
            IP_RETOPTS => Some(ipf::RETOPTS),
            _ => None,
        };
        if let Some(f) = bool_flag {
            self.set_flag(f, v.int_or_byte()? != 0);
            return Ok(());
        }
        match opt {
            // Linux do_ip_setsockopt: at most 40 bytes, ip_options_get
            IP_OPTIONS => {
                let o = parse_ip_options(&sk.net, v)?;
                self.set_options(Some(o));
            }
            // Linux do_ip_setsockopt: turning it on needs CAP_NET_RAW or
            // CAP_NET_ADMIN
            IP_TRANSPARENT => {
                let on = v.int_or_byte()? != 0;
                if on
                    && !crate::task::capable(crate::task::CAP_NET_RAW)
                    && !crate::task::capable(crate::task::CAP_NET_ADMIN)
                {
                    return Err(KernelError::NotPermitted);
                }
                self.set_flag(ipf::TRANSPARENT, on);
            }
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
        skb: Option<&crate::net::skb::SkBuff>,
    ) {
        if self.flag(ipf::PKTINFO) {
            let mut b = [0u8; 12];
            b[..4].copy_from_slice(&info.ifindex.to_ne_bytes());
            b[4..8].copy_from_slice(&info.spec_dst.to_be_bytes());
            b[8..12].copy_from_slice(&info.daddr.to_be_bytes());
            c.put(SOL_IP, IP_PKTINFO, &b);
        }
        if self.flag(ipf::RECVTTL) {
            c.put(SOL_IP, IP_TTL, &i32::from(info.ttl).to_ne_bytes());
        }
        if self.flag(ipf::RECVTOS) {
            c.put(SOL_IP, IP_TOS, &[info.tos]);
        }
        let Some(skb) = skb.filter(|s| s.ip_opt.optlen != 0) else {
            return;
        };
        let Some(h) = skb.network_view().map(|v| v.head()) else {
            return;
        };
        let n = usize::from(skb.ip_opt.optlen);
        let hl = crate::net::ipv4::IP_HLEN_MIN;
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
            match crate::net::inet::options::echo(h, &skb.ip_opt, &at) {
                Ok(mut o) => {
                    crate::net::inet::options::undo(&mut o);
                    c.put(SOL_IP, IP_RETOPTS, o.bytes());
                }
                Err(_) => c.trunc = true,
            }
        }
    }
}

/// Per-datagram receive metadata kept for control messages
#[derive(Clone, Copy, Debug, Default)]
pub struct RxInfo {
    pub ifindex: u32,
    /// Local address the datagram was for (in_pktinfo.ipi_spec_dst)
    pub spec_dst: Ipv4Addr,
    /// Header destination (in_pktinfo.ipi_addr)
    pub daddr: Ipv4Addr,
    pub ttl: u8,
    pub tos: u8,
}

impl RxInfo {
    /// Metadata of a received IP packet; a broadcast's spec_dst is our
    /// address on the link (Linux ipv4_pktinfo_prepare)
    pub fn of(net: &crate::net::NetNamespace, skb: &crate::net::skb::SkBuff) -> Self {
        use crate::net::inet::ifaddr::{RT_SCOPE_LINK, inet_select_addr};
        let daddr = skb.daddr.unwrap_or_default();
        let saddr = skb.saddr.unwrap_or_default();
        let spec_dst = if skb.ip_bcast {
            skb.dev
                .as_ref()
                .and_then(|d| inet_select_addr(net, d, saddr, RT_SCOPE_LINK))
                .unwrap_or_default()
        } else {
            daddr
        };
        Self {
            ifindex: skb.dev.as_ref().map_or(0, |d| d.ifindex()),
            spec_dst,
            daddr,
            ttl: skb.ip_ttl,
            tos: skb.ip_tos,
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
pub fn options_get(
    net: &crate::net::NetNamespace,
    user: &[u8],
) -> Result<crate::net::inet::options::IpOptions, KernelError> {
    let at = |a| net.fib.addr_type(a);
    let cap = || crate::task::capable(crate::task::CAP_NET_RAW);
    crate::net::inet::options::get(user, &cap, &at)
}

/// Ports below this need CAP_NET_BIND_SERVICE (ip_unprivileged_port_start)
const PROT_SOCK: u16 = 1024;

/// bind() address/port checks shared by UDP and TCP (Linux
/// __inet_bind): AF_UNSPEC only with INADDR_ANY; EADDRNOTAVAIL for an
/// address that is not local (unless IP_FREEBIND or IP_TRANSPARENT); EACCES for a
/// privileged port. Returns (address, port, address type).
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

// ============================================================================
// Extended errors (Linux ip_sockglue.c ip_icmp_error / ip_local_error /
// ip_recv_error)
// ============================================================================

/// Queue an ICMP error for a socket with IP_RECVERR (Linux
/// ip_icmp_error): the offending packet's destination and `port` become
/// msg_name, `payload` (its transport payload as quoted) the data
pub fn ip_icmp_error(
    sk: &Sock,
    e: &crate::net::icmp::IcmpErr<'_>,
    errno: KernelError,
    port: u16,
    payload: &[u8],
) {
    let ee = crate::net::sock::ExtErr {
        errno: errno as u32,
        origin: crate::net::sock::EE_ORIGIN_ICMP,
        ty: e.ty,
        code: e.code,
        info: e.info,
        addr: e.inner_daddr(),
        port,
        offender: e.from,
        rx: Some(e.rx),
    };
    // Linux ip_icmp_error: skb_clone(GFP_ATOMIC); no clone, no queued
    // error
    if let Some(skb) = err_skb(payload, ee) {
        sk.queue_err(skb);
    }
}

/// An error-queue skb of `payload` with `ee` in its cb, allocated
/// GFP_ATOMIC before the queue lock (the receive path, or Linux
/// ip_local_error's alloc_skb(GFP_ATOMIC))
fn err_skb(payload: &[u8], ee: crate::net::sock::ExtErr) -> Option<Box<SkBuff>> {
    let mut skb = SkBuff::alloc(0, payload.len(), Gfp::ATOMIC)?;
    skb.put_slice(payload)?;
    skb.cb = SkbCb::Exterr(ee);
    Some(skb)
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
    let ee = crate::net::sock::ExtErr {
        errno: errno as u32,
        origin: crate::net::sock::EE_ORIGIN_LOCAL,
        info,
        addr: daddr,
        port,
        ..Default::default()
    };
    if let Some(skb) = err_skb(&[], ee) {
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
    use crate::net::msg::{MSG_ERRQUEUE, MSG_TRUNC};
    let skb = sk.dequeue_err().ok_or(KernelError::WouldBlock)?;
    let e = crate::net::sock::exterr(&skb);
    let n = m.data.put(0, skb.data())?;
    if n < skb.len() {
        m.flags |= MSG_TRUNC;
    }
    if m.want_name {
        m.name = Some(sin_bytes(e.addr, e.port));
    }
    let mut ee = [0u8; 32];
    ee[0..4].copy_from_slice(&e.errno.to_ne_bytes());
    ee[4] = e.origin;
    ee[5] = e.ty;
    ee[6] = e.code;
    ee[8..12].copy_from_slice(&e.info.to_ne_bytes());
    if e.origin == crate::net::sock::EE_ORIGIN_ICMP {
        ee[16..32].copy_from_slice(&sin_bytes(e.offender, 0)[..16]);
        if let Some(rx) = &e.rx {
            inet.recv_cmsgs(&sk.net, &mut m.cmsg, rx, None);
        }
    }
    m.cmsg.put(SOL_IP, IP_RECVERR, &ee);
    m.flags |= MSG_ERRQUEUE;
    Ok(n)
}
