//! AF_INET6 socket layer, `sockaddr_in6`, `SOL_IPV6` options, and IPv6
//! control messages (Linux `net/ipv6/af_inet6.c`, `ipv6_sockglue.c`).

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicU8, AtomicU32, Ordering};

use crate::net::core::dgram::RxInfo;
use crate::net::core::sock::{SOL_SOCKET, Sock};
use crate::net::errqueue::{EE_ORIGIN_ICMP6, EE_ORIGIN_LOCAL, ExtErr, err_skb};
use crate::net::inet::af_inet::{self, Inet, ipf};
use crate::net::inet::ipv4::pmtu;
use crate::net::inet6::icmpv6::Icmp6Err;
use crate::net::inet6::ipv6::{IPV6_DEFAULT_HOPLIMIT, Ipv6Addr};
use crate::net::msg::{Cmsg, cmsgs};
use crate::net::sockcm::SockCm;
use crate::net::socket::{
    AF_INET6, AF_UNSPEC, OptIn, OptOut, ProtoOps, SOCK_DGRAM, SOCK_RAW, SOCK_STREAM,
};
use crate::net::uapi::{IPPROTO_ICMPV6, IPPROTO_IP, IPPROTO_TCP, IPPROTO_UDP, RouteType};
use crate::net::{IpAddr, NetNamespace};
use crate::sync::Spinlock;
use crate::util::error::KernelError;

pub const SOL_IPV6: i32 = 41;
pub const SOL_ICMPV6: i32 = 58;
pub const SIN6_LEN: usize = 28;

// SOL_IPV6 socket options (Linux include/uapi/linux/in6.h)
pub const IPV6_ADDRFORM: i32 = 1;
const IPV6_2292PKTINFO: i32 = 2;
pub const IPV6_CHECKSUM: i32 = 7;
const IPV6_2292HOPLIMIT: i32 = 8;
const IPV6_UNICAST_HOPS: i32 = 16;
const IPV6_MULTICAST_IF: i32 = 17;
const IPV6_MULTICAST_HOPS: i32 = 18;
const IPV6_MULTICAST_LOOP: i32 = 19;
const IPV6_ADD_MEMBERSHIP: i32 = 20;
const IPV6_DROP_MEMBERSHIP: i32 = 21;
const IPV6_MTU_DISCOVER: i32 = 23;
pub const IPV6_MTU: i32 = 24;
pub const IPV6_RECVERR: i32 = 25;
pub const IPV6_V6ONLY: i32 = 26;
const IPV6_MULTICAST_ALL: i32 = 29;
pub const IPV6_HDRINCL: i32 = 36;
const IPV6_RECVPKTINFO: i32 = 49;
const IPV6_PKTINFO: i32 = 50;
const IPV6_RECVHOPLIMIT: i32 = 51;
const IPV6_HOPLIMIT: i32 = 52;
const IPV6_DONTFRAG: i32 = 62;
const IPV6_RECVTCLASS: i32 = 66;
pub const IPV6_TCLASS: i32 = 67;
const IPV6_AUTOFLOWLABEL: i32 = 70;
const IPV6_MINHOPCOUNT: i32 = 73;
const IPV6_RECVORIGDSTADDR: i32 = 74;
const IPV6_TRANSPARENT: i32 = 75;
const IPV6_UNICAST_IF: i32 = 76;
const IPV6_FREEBIND: i32 = 78;

/// `SOL_ICMPV6` option for filtering incoming ICMPv6 types on raw sockets.
pub const ICMPV6_FILTER: i32 = 1;

/// `Inet6.flags` bits.
pub mod ip6f {
    pub const V6ONLY: u32 = 1 << 0;
    pub const RECVPKTINFO: u32 = 1 << 1;
    pub const RECVHOPLIMIT: u32 = 1 << 2;
    pub const RECVTCLASS: u32 = 1 << 3;
    pub const RECVERR: u32 = 1 << 4;
    pub const MC_LOOP: u32 = 1 << 5;
    pub const DONTFRAG: u32 = 1 << 6;
    pub const RECVORIGDSTADDR: u32 = 1 << 7;
}

/// May a socket bind, or send from, an IPv6 address that is not local
/// (Linux ipv6_can_nonlocal_bind): net.ipv6.ip_nonlocal_bind, or the
/// socket's FREEBIND or TRANSPARENT bit, whichever family's option set
/// it
pub fn can_nonlocal_bind(net: &NetNamespace, inet: &Inet) -> bool {
    net.sysctl.ipv6_nonlocal_bind.load(Ordering::Relaxed) != 0 || inet.nonlocal_bind()
}

/// Decoded `struct sockaddr_in6`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SockAddrIn6 {
    pub port: u16,
    pub flowinfo: u32,
    pub addr: Ipv6Addr,
    pub scope_id: u32,
}

/// Parse a user `struct sockaddr_in6` (28 bytes; allows 24-byte RFC 2133 form).
pub fn parse_sin6(b: &[u8]) -> Result<SockAddrIn6, KernelError> {
    if b.len() < 24 {
        return Err(KernelError::InvalidArgument);
    }
    let family = u16::from_ne_bytes([b[0], b[1]]);
    if family != AF_INET6 {
        return Err(KernelError::AddressFamilyNotSupported);
    }
    let port = u16::from_be_bytes([b[2], b[3]]);
    let flowinfo = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
    let mut addr = [0u8; 16];
    addr.copy_from_slice(&b[8..24]);
    let scope_id = if b.len() >= SIN6_LEN {
        u32::from_ne_bytes([b[24], b[25], b[26], b[27]])
    } else {
        0
    };
    Ok(SockAddrIn6 {
        port,
        flowinfo,
        addr: Ipv6Addr::from_bytes(addr),
        scope_id,
    })
}

/// Parse `sockaddr_in6`, returning `Ok(None)` for `AF_UNSPEC` (disconnect).
pub fn parse_sin6_or_unspec(b: &[u8]) -> Result<Option<SockAddrIn6>, KernelError> {
    if b.len() < 2 {
        return Err(KernelError::InvalidArgument);
    }
    let family = u16::from_ne_bytes([b[0], b[1]]);
    if family == AF_UNSPEC {
        return Ok(None);
    }
    parse_sin6(b).map(Some)
}

/// Encode a `struct sockaddr_in6` (28 bytes).
pub fn encode_sin6(addr: Ipv6Addr, port: u16, flowinfo: u32, scope_id: u32) -> Vec<u8> {
    let mut out = alloc::vec![0u8; SIN6_LEN];
    out[0..2].copy_from_slice(&AF_INET6.to_ne_bytes());
    out[2..4].copy_from_slice(&port.to_be_bytes());
    out[4..8].copy_from_slice(&flowinfo.to_be_bytes());
    out[8..24].copy_from_slice(&addr.octets());
    out[24..28].copy_from_slice(&scope_id.to_ne_bytes());
    out
}

/// Per-send IPv6 cmsg parameters (Linux `ipcm6_cookie` + `flowi6` overrides
/// parsed by `ip6_datagram_send_ctl`).
#[derive(Default)]
pub struct TxCmsg6 {
    /// Effective output interface index (initial `oif` or validated `IPV6_PKTINFO` ifindex).
    pub oif: u32,
    /// Validated source address override from `IPV6_PKTINFO`.
    pub saddr: Option<Ipv6Addr>,
    pub hop_limit: Option<u8>,
    pub tclass: Option<u8>,
    pub dontfrag: Option<bool>,
    /// `SO_MARK`, `SO_PRIORITY`, `SO_TIMESTAMPING_OLD` (Linux `ipc6->sockc`).
    pub sockc: SockCm,
}

/// Parse and validate IPv6 and `SOL_SOCKET` control messages for a datagram
/// or raw send (Linux `ip6_datagram_send_ctl` + `__sock_cmsg_send`).
///
/// `oif` is the caller's initial outgoing interface (`sin6_scope_id` or
/// `sk.bound_dev_if`); an `IPV6_PKTINFO` ifindex must not conflict with it.
pub fn tx_cmsgs(
    sk: &Sock,
    inet: &Inet,
    control: &[u8],
    mut oif: u32,
) -> Result<TxCmsg6, KernelError> {
    let mut out = TxCmsg6 {
        oif,
        sockc: SockCm::new(sk),
        ..Default::default()
    };
    if control.is_empty() {
        return Ok(out);
    }
    for item in cmsgs(control) {
        let (level, ty, data) = item?;
        if level == SOL_SOCKET {
            out.sockc.set(ty, data)?;
            continue;
        }
        if level != SOL_IPV6 {
            continue;
        }
        match ty {
            IPV6_PKTINFO | IPV6_2292PKTINFO => {
                if data.len() < 20 {
                    return Err(KernelError::InvalidArgument);
                }
                let mut a = [0u8; 16];
                a.copy_from_slice(&data[0..16]);
                let ip = Ipv6Addr::from_bytes(a);
                let ifindex = i32::from_ne_bytes([data[16], data[17], data[18], data[19]]);
                if ifindex < 0 {
                    return Err(KernelError::InvalidArgument);
                }
                if ifindex > 0 {
                    let src_idx = ifindex as u32;
                    if oif != 0 && src_idx != oif {
                        return Err(KernelError::InvalidArgument);
                    }
                    oif = src_idx;
                    out.oif = oif;
                }
                let dev = if oif != 0 {
                    Some(sk.net.dev_get_by_index(oif).ok_or(KernelError::NoDevice)?)
                } else if ip.needs_scope_id() {
                    return Err(KernelError::InvalidArgument);
                } else {
                    None
                };
                if !ip.is_unspecified() {
                    if !can_nonlocal_bind(&sk.net, inet) {
                        // Linux ip6_datagram_send_ctl: link-local and loopback
                        // (scope <= LINKLOCAL) require the address on `dev`.
                        let strict_dev =
                            if ip.src_scope() <= crate::net::inet6::ipv6::scope::LINKLOCAL {
                                dev.as_deref()
                            } else {
                                None
                            };
                        if !crate::net::inet6::ifaddr::ipv6_chk_addr(&sk.net, ip, strict_dev, true)
                        {
                            return Err(KernelError::InvalidArgument);
                        }
                    }
                    out.saddr = Some(ip);
                }
            }
            IPV6_HOPLIMIT | IPV6_2292HOPLIMIT => {
                let Ok(b) = <[u8; 4]>::try_from(data) else {
                    return Err(KernelError::InvalidArgument);
                };
                let h = i32::from_ne_bytes(b);
                if !(-1..=255).contains(&h) {
                    return Err(KernelError::InvalidArgument);
                }
                out.hop_limit = (h >= 0).then_some(h as u8);
            }
            IPV6_TCLASS => {
                let Ok(b) = <[u8; 4]>::try_from(data) else {
                    return Err(KernelError::InvalidArgument);
                };
                let t = i32::from_ne_bytes(b);
                if !(-1..=255).contains(&t) {
                    return Err(KernelError::InvalidArgument);
                }
                out.tclass = (t >= 0).then_some(t as u8);
            }
            IPV6_DONTFRAG => {
                let Ok(b) = <[u8; 4]>::try_from(data) else {
                    return Err(KernelError::InvalidArgument);
                };
                let df = i32::from_ne_bytes(b);
                if !(0..=1).contains(&df) {
                    return Err(KernelError::InvalidArgument);
                }
                out.dontfrag = Some(df != 0);
            }
            _ => return Err(KernelError::InvalidArgument),
        }
    }
    Ok(out)
}

/// The two ECN bits of a traffic class (Linux INET_ECN_MASK)
const ECN_MASK: i32 = 3;

/// The receive flag an option switches (Linux ipv6_pinfo.rxopt)
fn rx_flag(opt: i32) -> Option<u32> {
    Some(match opt {
        IPV6_RECVPKTINFO | IPV6_2292PKTINFO => ip6f::RECVPKTINFO,
        IPV6_RECVHOPLIMIT | IPV6_2292HOPLIMIT => ip6f::RECVHOPLIMIT,
        IPV6_RECVTCLASS => ip6f::RECVTCLASS,
        IPV6_RECVORIGDSTADDR => ip6f::RECVORIGDSTADDR,
        _ => return None,
    })
}

/// `val` if it is within `lo..=hi`
fn ranged(val: i32, lo: i32, hi: i32) -> Result<i32, KernelError> {
    if (lo..=hi).contains(&val) {
        Ok(val)
    } else {
        Err(KernelError::InvalidArgument)
    }
}

/// IPV6_MULTICAST_IF's device: none, or one that exists and is the one
/// the socket is bound to, if it is bound to any
fn mcast_dev(sk: &Sock, idx: i32) -> Result<u32, KernelError> {
    if idx == 0 {
        return Ok(0);
    }
    let idx = u32::try_from(idx).map_err(|_| KernelError::NoDevice)?;
    if sk.net.dev_get_by_index(idx).is_none() {
        return Err(KernelError::NoDevice);
    }
    let bound = sk.bound_dev_if();
    if bound != 0 && bound != idx {
        return Err(KernelError::InvalidArgument);
    }
    Ok(idx)
}

/// IPV6_UNICAST_IF's value: an int exactly, an interface index in
/// network order, of a device that exists, on a socket bound to none
fn unicast_dev(sk: &Sock, v: OptIn, val: i32) -> Result<(), KernelError> {
    if v.len != size_of::<i32>() {
        return Err(KernelError::InvalidArgument);
    }
    let idx = u32::from_be(val.cast_unsigned());
    if idx == 0 {
        return Ok(());
    }
    if sk.net.dev_get_by_index(idx).is_none() {
        return Err(KernelError::AddressNotAvailable);
    }
    if sk.bound_dev_if() != 0 {
        return Err(KernelError::InvalidArgument);
    }
    Ok(())
}

/// IPV6_ADDRFORM of a UDP or TCP socket (Linux do_ipv6_getsockopt): the
/// family of one that has its peer
pub fn addrform(established: bool) -> Result<OptOut, KernelError> {
    if !established {
        return Err(KernelError::NotConnected);
    }
    Ok(OptOut::Int(i32::from(AF_INET6)))
}

/// Queue an ICMPv6 error for a socket with IPV6_RECVERR, and for no
/// other (Linux ipv6_icmp_error): the offending packet's destination
/// and `port` become msg_name, `payload` (the packet from there on, as
/// far as quoted) the data. What the reader's control messages say of
/// the packet received is of the error packet itself: its own
/// destination, hop limit and traffic class (Linux ipv6_recv_error
/// reads them from the queued skb's IPv6 header).
pub fn ipv6_icmp_error(sk: &Sock, inet6: &Inet6, e: &Icmp6Err<'_>, port: u16, payload: &[u8]) {
    if !inet6.flag(ip6f::RECVERR) {
        return;
    }
    let ee = ExtErr {
        errno: e.err as u32,
        origin: EE_ORIGIN_ICMP6,
        ty: e.ty,
        code: e.code,
        info: e.info,
        addr: IpAddr::V6(e.inner_dst),
        port,
        offender: IpAddr::V6(e.offender),
        rx: Some(RxInfo {
            ifindex: e.ifindex,
            daddr: IpAddr::V6(e.to),
            saddr: IpAddr::V6(e.offender),
            dport: port,
            ttl: e.hop_limit,
            tos: e.tclass,
            ..Default::default()
        }),
    };
    // Linux: skb_clone(GFP_ATOMIC); no clone, no queued error
    if let Some(skb) = err_skb(payload, ee) {
        sk.queue_err(skb);
    }
}

/// Queue a locally detected error (`EMSGSIZE`) if `IPV6_RECVERR` is on
/// (Linux `ipv6_local_error`).
pub fn ipv6_local_error(
    sk: &Sock,
    inet6: &Inet6,
    errno: KernelError,
    daddr: Ipv6Addr,
    port: u16,
    info: u32,
) {
    if !inet6.flag(ip6f::RECVERR) {
        return;
    }
    let ee = ExtErr {
        errno: errno as u32,
        origin: EE_ORIGIN_LOCAL,
        info,
        addr: IpAddr::V6(daddr),
        port,
        ..Default::default()
    };
    if let Some(skb) = err_skb(&[], ee) {
        sk.queue_err(skb);
    }
}

/// Shared IPv6 socket state (Linux `struct ipv6_pinfo`).
pub struct Inet6 {
    flags: AtomicU32,
    hop_limit: AtomicI32,
    mcast_hops: AtomicI32,
    mcast_if: AtomicU32,
    tclass: AtomicI32,
    pmtudisc: AtomicU8,
    /// Multicast groups joined by this socket (`(group, ifindex)`), released on drop.
    mc_groups: Spinlock<Vec<(Ipv6Addr, u32)>>,
}

impl Inet6 {
    pub fn new(net: &crate::net::NetNamespace) -> Self {
        let mut f = ip6f::MC_LOOP;
        if net.sysctl.ipv6_bindv6only.load(Ordering::Relaxed) != 0 {
            f |= ip6f::V6ONLY;
        }
        Self {
            flags: AtomicU32::new(f),
            hop_limit: AtomicI32::new(-1),
            mcast_hops: AtomicI32::new(-1),
            mcast_if: AtomicU32::new(0),
            tclass: AtomicI32::new(-1),
            pmtudisc: AtomicU8::new(1), // IPV6_PMTUDISC_WANT
            mc_groups: Spinlock::new(Vec::new()),
        }
    }

    /// Copy inherited IPv6 socket options from a listener to a new accepted child
    /// (Linux `inet6_sk` clone in `tcp_v6_syn_recv_sock`).
    pub fn clone_opts(&self, src: &Inet6) {
        self.flags
            .store(src.flags.load(Ordering::Acquire), Ordering::Release);
        self.hop_limit
            .store(src.hop_limit.load(Ordering::Acquire), Ordering::Release);
        self.mcast_hops
            .store(src.mcast_hops.load(Ordering::Acquire), Ordering::Release);
        self.mcast_if
            .store(src.mcast_if.load(Ordering::Acquire), Ordering::Release);
        self.tclass
            .store(src.tclass.load(Ordering::Acquire), Ordering::Release);
        self.pmtudisc
            .store(src.pmtudisc.load(Ordering::Acquire), Ordering::Release);
    }

    pub fn flag(&self, bit: u32) -> bool {
        self.flags.load(Ordering::Acquire) & bit != 0
    }

    pub fn set_flag(&self, bit: u32, on: bool) {
        if on {
            self.flags.fetch_or(bit, Ordering::AcqRel);
        } else {
            self.flags.fetch_and(!bit, Ordering::AcqRel);
        }
    }

    pub fn v6only(&self) -> bool {
        self.flag(ip6f::V6ONLY)
    }

    pub fn unicast_hops(&self, route_hops: u8) -> u8 {
        match self.hop_limit.load(Ordering::Acquire) {
            h if (1..=255).contains(&h) => h as u8,
            _ => route_hops,
        }
    }

    pub fn explicit_unicast_hops(&self) -> Option<u8> {
        match self.hop_limit.load(Ordering::Acquire) {
            h if (1..=255).contains(&h) => Some(h as u8),
            _ => None,
        }
    }

    pub fn pmtudisc(&self) -> u8 {
        self.pmtudisc.load(Ordering::Acquire)
    }

    /// It takes path MTUs from ICMPv6 (Linux ip6_sk_accept_pmtu)
    pub fn accept_pmtu(&self) -> bool {
        !matches!(self.pmtudisc(), pmtu::INTERFACE | pmtu::OMIT)
    }

    pub fn mcast_hops(&self) -> u8 {
        match self.mcast_hops.load(Ordering::Acquire) {
            h if (0..=255).contains(&h) => h as u8,
            _ => 1,
        }
    }

    pub fn mcast_if(&self) -> u32 {
        self.mcast_if.load(Ordering::Acquire)
    }

    pub fn tclass(&self) -> u8 {
        match self.tclass.load(Ordering::Acquire) {
            t if (0..=255).contains(&t) => t as u8,
            _ => 0,
        }
    }

    /// Emit requested IPv6 receive cmsgs (`IPV6_PKTINFO`, `IPV6_HOPLIMIT`,
    /// `IPV6_TCLASS`, `IPV6_ORIGDSTADDR`) from family-neutral [`RxInfo`].
    pub fn recv_cmsgs(&self, cmsg_out: &mut Cmsg, info: &crate::net::core::dgram::RxInfo) {
        let daddr = info.daddr_v6();
        if self.flag(ip6f::RECVPKTINFO) {
            let mut data = [0u8; 20];
            data[0..16].copy_from_slice(&daddr.octets());
            data[16..20].copy_from_slice(&(info.ifindex as i32).to_ne_bytes());
            cmsg_out.put(SOL_IPV6, IPV6_PKTINFO, &data);
        }
        if self.flag(ip6f::RECVHOPLIMIT) {
            let v = i32::from(info.ttl);
            cmsg_out.put(SOL_IPV6, IPV6_HOPLIMIT, &v.to_ne_bytes());
        }
        if self.flag(ip6f::RECVTCLASS) {
            let v = i32::from(info.tos);
            cmsg_out.put(SOL_IPV6, IPV6_TCLASS, &v.to_ne_bytes());
        }
        if self.flag(ip6f::RECVORIGDSTADDR) {
            let scope = if daddr.needs_scope_id() {
                info.ifindex
            } else {
                0
            };
            let sa = encode_sin6(daddr, info.dport, 0, scope);
            cmsg_out.put(SOL_IPV6, IPV6_RECVORIGDSTADDR, &sa);
        }
    }

    /// Leave every multicast group joined by this socket on release.
    pub fn release_mc(&self, net: &crate::net::NetNamespace) {
        let groups = core::mem::take(&mut *self.mc_groups.lock());
        for (mc, ifindex) in groups {
            if let Some(dev) = net.dev_get_by_index(ifindex) {
                dev.in6_dev().mc_leave(mc);
            }
        }
    }

    /// Handle common `SOL_IPV6` `setsockopt` options (Linux
    /// do_ipv6_setsockopt). `num` is whether the socket has its port
    /// (Linux inet_num). IPV6_FREEBIND and IPV6_TRANSPARENT are `inet`'s
    /// bits, shared with IP_FREEBIND and IP_TRANSPARENT.
    pub fn setsockopt(
        &self,
        sk: &Sock,
        inet: &Inet,
        opt: i32,
        v: OptIn,
        num: bool,
    ) -> Result<(), KernelError> {
        // Every option's value is read as an int, a shorter one as zero:
        // all but IPV6_DONTFRAG and IPV6_AUTOFLOWLABEL then refuse it
        let val = v.int_or_zero()?;
        let int = || {
            if v.len < size_of::<i32>() {
                return Err(KernelError::InvalidArgument);
            }
            Ok(val)
        };
        if let Some(f) = rx_flag(opt) {
            self.set_flag(f, int()? != 0);
            return Ok(());
        }
        let stream = sk.stype == SOCK_STREAM;
        match opt {
            IPV6_V6ONLY => {
                let on = int()? != 0;
                if num {
                    return Err(KernelError::InvalidArgument);
                }
                self.set_flag(ip6f::V6ONLY, on);
            }
            IPV6_RECVERR => {
                let on = int()? != 0;
                self.set_flag(ip6f::RECVERR, on);
                // Linux: skb_errqueue_purge, what was queued goes with
                // the wish for it
                if !on {
                    sk.purge_err();
                }
            }
            IPV6_DONTFRAG => self.set_flag(ip6f::DONTFRAG, val != 0),
            IPV6_MULTICAST_LOOP => self.set_mcast_opt(sk, opt, int()?)?,
            IPV6_MULTICAST_HOPS | IPV6_MULTICAST_IF if stream => {
                return Err(KernelError::NoProtocolOption);
            }
            IPV6_MULTICAST_HOPS | IPV6_MULTICAST_IF => self.set_mcast_opt(sk, opt, int()?)?,
            IPV6_UNICAST_HOPS => {
                let h = ranged(int()?, -1, 255)?;
                self.hop_limit.store(h, Ordering::Release);
            }
            IPV6_TCLASS => {
                // RFC 3542, 6.5: -1 is the default, 0. A connection's
                // ECN bits are not the option's to set
                let t = ranged(int()?, -1, 255)?.max(0);
                let ecn = i32::from(self.tclass()) & ECN_MASK;
                let t = if stream { t & !ECN_MASK | ecn } else { t };
                self.tclass.store(t, Ordering::Release);
            }
            IPV6_FREEBIND => inet.set_freebind(int()? != 0),
            IPV6_TRANSPARENT => inet.set_transparent(int()? != 0)?,
            IPV6_MTU_DISCOVER => {
                let d = ranged(int()?, 0, i32::from(pmtu::OMIT))?;
                self.pmtudisc.store(d as u8, Ordering::Release);
            }
            IPV6_ADD_MEMBERSHIP | IPV6_DROP_MEMBERSHIP => return self.set_member(sk, opt, v),
            // Checked as Linux does, and not kept
            IPV6_MINHOPCOUNT => drop(ranged(int()?, 0, 255)?),
            IPV6_UNICAST_IF => unicast_dev(sk, v, val)?,
            IPV6_MULTICAST_ALL => drop(int()?),
            IPV6_AUTOFLOWLABEL => {}
            _ => return Err(KernelError::NoProtocolOption),
        }
        Ok(())
    }

    fn set_mcast_opt(&self, sk: &Sock, opt: i32, val: i32) -> Result<(), KernelError> {
        match opt {
            IPV6_MULTICAST_LOOP => self.set_flag(ip6f::MC_LOOP, ranged(val, 0, 1)? != 0),
            IPV6_MULTICAST_HOPS => self
                .mcast_hops
                .store(ranged(val, -1, 255)?, Ordering::Release),
            IPV6_MULTICAST_IF => self.mcast_if.store(mcast_dev(sk, val)?, Ordering::Release),
            _ => unreachable!(),
        }
        Ok(())
    }

    fn parse_mc_req(
        sk: &Sock,
        v: OptIn,
    ) -> Result<(Ipv6Addr, Arc<crate::net::NetDevice>), KernelError> {
        if v.len < 20 {
            return Err(KernelError::InvalidArgument);
        }
        if sk.stype == SOCK_STREAM {
            return Err(KernelError::ProtocolError);
        }
        let raw = v.bytes(20)?;
        let mut a = [0u8; 16];
        a.copy_from_slice(&raw[0..16]);
        let mc = Ipv6Addr::from_bytes(a);
        if !mc.is_multicast() {
            return Err(KernelError::InvalidArgument);
        }
        let req_if = i32::from_ne_bytes([raw[16], raw[17], raw[18], raw[19]]);
        if req_if < 0 {
            return Err(KernelError::InvalidArgument);
        }
        let dev = if req_if > 0 {
            sk.net
                .dev_get_by_index(req_if as u32)
                .ok_or(KernelError::NoDevice)?
        } else {
            crate::net::inet6::route::ip6_route_output(
                &sk.net,
                &crate::net::inet6::route::Flowi6 {
                    daddr: mc,
                    ..crate::net::inet6::route::Flowi6::default()
                },
            )
            .map(|rt| rt.dev)
            .ok()
            .or_else(|| sk.net.loopback())
            .ok_or(KernelError::NoDevice)?
        };
        Ok((mc, dev))
    }

    fn mc_join(&self, mc: Ipv6Addr, dev: &crate::net::NetDevice) -> Result<(), KernelError> {
        let ifidx = dev.ifindex();
        // Join on Inet6Dev BEFORE inserting into mc_groups so a concurrent
        // DROP_MEMBERSHIP / release_mc can never call mc_leave before mc_join.
        dev.in6_dev().mc_join(mc);
        let mut gs = self.mc_groups.lock();
        if gs.contains(&(mc, ifidx)) {
            drop(gs);
            dev.in6_dev().mc_leave(mc);
            return Err(KernelError::AddressInUse);
        }
        let ok = crate::util::kalloc::with_gfp(crate::mm::alloc::page_alloc::Gfp::ATOMIC, || {
            if crate::util::kmem::try_reserve(&mut *gs, 1).is_ok() {
                gs.push((mc, ifidx));
                true
            } else {
                false
            }
        });
        drop(gs);
        if !ok {
            dev.in6_dev().mc_leave(mc);
            return Err(KernelError::OutOfMemory);
        }
        Ok(())
    }

    fn mc_drop(&self, mc: Ipv6Addr, dev: &crate::net::NetDevice) -> Result<(), KernelError> {
        let ifidx = dev.ifindex();
        let mut gs = self.mc_groups.lock();
        let Some(pos) = gs.iter().position(|x| *x == (mc, ifidx)) else {
            return Err(KernelError::AddressNotAvailable);
        };
        gs.swap_remove(pos);
        drop(gs);
        dev.in6_dev().mc_leave(mc);
        Ok(())
    }

    /// IPV6_ADD_MEMBERSHIP and IPV6_DROP_MEMBERSHIP (Linux
    /// ipv6_sock_mc_join, ipv6_sock_mc_drop): not a connection's
    fn set_member(&self, sk: &Sock, opt: i32, v: OptIn) -> Result<(), KernelError> {
        let (mc, dev) = Self::parse_mc_req(sk, v)?;
        if opt == IPV6_ADD_MEMBERSHIP {
            self.mc_join(mc, &dev)
        } else {
            self.mc_drop(mc, &dev)
        }
    }

    /// Handle common `SOL_IPV6` `getsockopt` options (Linux
    /// do_ipv6_getsockopt). `mtu` is the MTU of the way to the peer,
    /// none without one.
    pub fn getsockopt(
        &self,
        inet: &Inet,
        opt: i32,
        mtu: Option<u32>,
    ) -> Result<OptOut, KernelError> {
        let b = |f: u32| i32::from(self.flag(f));
        let b4 = |f: u32| i32::from(inet.flag(f));
        if let Some(f) = rx_flag(opt) {
            return Ok(OptOut::Int(b(f)));
        }
        Ok(OptOut::Int(match opt {
            IPV6_V6ONLY => b(ip6f::V6ONLY),
            IPV6_UNICAST_HOPS => match self.hop_limit.load(Ordering::Acquire) {
                h if h < 0 => i32::from(IPV6_DEFAULT_HOPLIMIT),
                h => h,
            },
            IPV6_MULTICAST_HOPS => i32::from(self.mcast_hops()),
            IPV6_MULTICAST_IF => self.mcast_if() as i32,
            IPV6_MULTICAST_LOOP => b(ip6f::MC_LOOP),
            IPV6_TCLASS => i32::from(self.tclass()),
            IPV6_RECVERR => b(ip6f::RECVERR),
            IPV6_FREEBIND => b4(ipf::FREEBIND),
            IPV6_TRANSPARENT => b4(ipf::TRANSPARENT),
            IPV6_DONTFRAG => b(ip6f::DONTFRAG),
            IPV6_MTU_DISCOVER => i32::from(self.pmtudisc.load(Ordering::Acquire)),
            IPV6_MTU => mtu.ok_or(KernelError::NotConnected)? as i32,
            IPV6_MULTICAST_ALL => 1,
            _ => return Err(KernelError::NoProtocolOption),
        }))
    }
}

/// Policy for binding an IPv6 socket to an IPv4-mapped address (`::ffff:a.b.c.d`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum V4MappedBind {
    /// Allow when `!IPV6_V6ONLY` and IPv4 address is valid/local (TCP, UDP).
    Allow,
    /// Reject with `EADDRNOTAVAIL` (Linux `rawv6_bind`: falls through to `ipv6_chk_addr`).
    RejectAddrNotAvail,
    /// Reject with `EINVAL` (Linux `ping_check_bind_addr`: not ANY/UNICAST).
    RejectInvalid,
}

/// Per-protocol options for [`bind_check`] (Linux `__inet6_bind` /
/// `rawv6_bind` / `ping_check_bind_addr`).
#[derive(Clone, Copy)]
pub struct Bind6Opts {
    /// Enforce `CAP_NET_BIND_SERVICE` for ports `1..PROT_SOCK` (TCP/UDP).
    pub check_port: bool,
    /// Allow binding to native IPv6 multicast addresses (UDP/raw).
    pub allow_multicast: bool,
    /// How to handle IPv4-mapped addresses `::ffff:a.b.c.d`.
    pub v4_mapped: V4MappedBind,
}

/// Validated IPv6 bind target returned by [`bind_check`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bind6 {
    /// Receive address (`rcv_saddr` / `laddr`).
    pub addr: Ipv6Addr,
    /// Source address (`saddr`: `UNSPECIFIED` for native IPv6 multicast,
    /// `addr` otherwise — including v4-mapped multicast per Linux
    /// `__inet6_bind`).
    pub saddr: Ipv6Addr,
    /// Requested port or ICMPv6 echo identifier.
    pub port: u16,
    /// Validated link-local interface index (`0` for non-link-local).
    pub scope_id: u32,
}

/// Interface scope ID reported for `addr` on a socket bound to `iface`
/// (Linux `ipv6_iface_scope_id`).
#[inline]
pub fn iface_scope_id(addr: Ipv6Addr, iface: u32) -> u32 {
    if addr.needs_scope_id() { iface } else { 0 }
}

/// Resolve the output device for connecting `sk` to an IPv6 destination
/// `daddr` with `scope_id` (Linux `__ip6_datagram_connect` /
/// `tcp_v6_connect`): returns `Some(new_bif)` when `sk.bound_dev_if` must be
/// updated, `None` when it stays unchanged.
pub fn connect_scope_dev(
    sk: &Sock,
    inet6: Option<&Inet6>,
    daddr: Ipv6Addr,
    scope_id: u32,
) -> Result<Option<u32>, KernelError> {
    if !daddr.needs_scope_id() {
        return Ok(None);
    }
    let bif = sk.bound_dev_if();
    if scope_id != 0 {
        if bif != 0 && bif != scope_id {
            return Err(KernelError::InvalidArgument);
        }
        return Ok(Some(scope_id));
    }
    if bif != 0 {
        return Ok(None);
    }
    if daddr.is_multicast()
        && let Some(mcast_if) = inet6.map(Inet6::mcast_if).filter(|&i| i != 0)
    {
        return Ok(Some(mcast_if));
    }
    Err(KernelError::InvalidArgument)
}

/// Initial outgoing interface for a datagram/raw IPv6 send (Linux
/// `udpv6_sendmsg` / `rawv6_sendmsg` / `ping_v6_sendmsg`): `sin6_scope_id`
/// only applies when `daddr` requires a scope, must not conflict with
/// `SO_BINDTODEVICE`, and otherwise falls back to `sk.bound_dev_if()`.
pub fn send_oif(sk: &Sock, daddr: Ipv6Addr, dscope: u32) -> Result<u32, KernelError> {
    let bif = sk.bound_dev_if();
    let scope = if daddr.needs_scope_id() { dscope } else { 0 };
    if scope != 0 && bif != 0 && scope != bif {
        return Err(KernelError::InvalidArgument);
    }
    Ok(if scope != 0 { scope } else { bif })
}

/// Outgoing interface for routing a native IPv6 `connect(2)` (Linux
/// `ip6_datagram_flow_key_init`): newly scoped device, else
/// `SO_BINDTODEVICE`, else `IPV6_MULTICAST_IF` for multicast destinations.
pub fn connect_oif(sk: &Sock, inet6: &Inet6, daddr: Ipv6Addr, new_bif: Option<u32>) -> u32 {
    new_bif
        .or_else(|| {
            let bif = sk.bound_dev_if();
            (bif != 0).then_some(bif)
        })
        .or_else(|| daddr.is_multicast().then(|| inet6.mcast_if()))
        .unwrap_or(0)
}

/// Validate a user `sockaddr_in6` for `bind(2)` (Linux `__inet6_bind`).
///
/// Checks address length/family, multicast policy, privileged port capability,
/// IPv4-mapped `IPV6_V6ONLY` and IPv4 address validity, link-local `scope_id`
/// against `SO_BINDTODEVICE`, and local address ownership (`ipv6_chk_addr`)
/// unless nonlocal bind is permitted.
pub fn bind_check(
    sk: &Sock,
    inet: &Inet,
    inet6: Option<&Inet6>,
    a: &[u8],
    opts: Bind6Opts,
) -> Result<Bind6, KernelError> {
    let sa = parse_sin6(a)?;
    if sa.addr.is_multicast() && !opts.allow_multicast {
        return Err(KernelError::InvalidArgument);
    }
    if opts.check_port
        && sa.port != 0
        && sa.port < af_inet::PROT_SOCK
        && !crate::task::capable(crate::task::CAP_NET_BIND_SERVICE)
    {
        return Err(KernelError::PermissionDenied);
    }
    if let Some(v4) = sa.addr.to_ipv4_mapped() {
        match opts.v4_mapped {
            V4MappedBind::Allow => {}
            V4MappedBind::RejectAddrNotAvail => return Err(KernelError::AddressNotAvailable),
            V4MappedBind::RejectInvalid => return Err(KernelError::InvalidArgument),
        }
        if inet6.is_none_or(Inet6::v6only) {
            return Err(KernelError::InvalidArgument);
        }
        // Linux inet_addr_valid_or_nonlocal: multicast/broadcast bind too.
        if !v4.is_unspecified() && !inet.nonlocal_bind() {
            let ty = sk.net.fib.addr_type(v4);
            if !matches!(
                ty,
                RouteType::Local | RouteType::Multicast | RouteType::Broadcast
            ) {
                return Err(KernelError::AddressNotAvailable);
            }
        }
        return Ok(Bind6 {
            addr: sa.addr,
            saddr: sa.addr,
            port: sa.port,
            scope_id: 0,
        });
    }

    let bif = sk.bound_dev_if();
    let (scope_id, scope_dev) = if sa.addr.needs_scope_id() {
        let idx = if sa.scope_id != 0 { sa.scope_id } else { bif };
        if idx == 0 {
            return Err(KernelError::InvalidArgument);
        }
        let dev = sk.net.dev_get_by_index(idx).ok_or(KernelError::NoDevice)?;
        (idx, Some(dev))
    } else {
        (0, None)
    };
    if !sa.addr.is_unspecified() && !sa.addr.is_multicast() && !can_nonlocal_bind(&sk.net, inet) {
        let dev = if scope_dev.is_some() {
            scope_dev
        } else if bif != 0 {
            Some(sk.net.dev_get_by_index(bif).ok_or(KernelError::NoDevice)?)
        } else {
            None
        };
        if !crate::net::inet6::ifaddr::ipv6_chk_addr(&sk.net, sa.addr, dev.as_deref(), false) {
            return Err(KernelError::AddressNotAvailable);
        }
    }
    let saddr = if sa.addr.is_multicast() {
        Ipv6Addr::UNSPECIFIED
    } else {
        sa.addr
    };
    Ok(Bind6 {
        addr: sa.addr,
        saddr,
        port: sa.port,
        scope_id,
    })
}

/// `socket(AF_INET6, type, protocol)` dispatcher (Linux `inet6_create`).
pub fn create(stype: i32, protocol: i32) -> Result<Arc<dyn ProtoOps>, KernelError> {
    let proto = u8::try_from(protocol).ok();
    match stype {
        SOCK_STREAM => match proto {
            Some(IPPROTO_IP | IPPROTO_TCP) => crate::net::tcp::create6(),
            _ => Err(KernelError::ProtocolNotSupported),
        },
        SOCK_DGRAM => match proto {
            Some(IPPROTO_IP | IPPROTO_UDP) => crate::net::udp::create6(),
            Some(IPPROTO_ICMPV6) => crate::net::inet::ping::create6(),
            _ => Err(KernelError::ProtocolNotSupported),
        },
        SOCK_RAW => crate::net::inet::raw::create6(protocol),
        _ => Err(KernelError::SocketTypeNotSupported),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::NetNamespace;

    #[test]
    fn bind_check_v4_mapped_errno_by_protocol() {
        crate::net::core::netns::net_ns_init();
        let net = NetNamespace::create(crate::ns::init_user_ns()).unwrap();
        let sk = Sock::new(
            net.clone(),
            crate::net::socket::AF_INET6,
            crate::net::socket::SOCK_DGRAM,
            0,
        );
        let inet = Inet::default();
        let inet6 = Inet6::new(&net);
        let mapped =
            Ipv6Addr::from_ipv4_mapped(crate::net::inet::ipv4::Ipv4Addr::new(127, 0, 0, 1));
        let sa = encode_sin6(mapped, 0, 0, 0);

        // Ping rejects v4-mapped addresses with EINVAL (Linux ping_check_bind_addr).
        assert_eq!(
            bind_check(
                &sk,
                &inet,
                Some(&inet6),
                &sa,
                Bind6Opts {
                    check_port: false,
                    allow_multicast: false,
                    v4_mapped: V4MappedBind::RejectInvalid,
                },
            ),
            Err(KernelError::InvalidArgument)
        );
        // Raw6 rejects v4-mapped addresses with EADDRNOTAVAIL.
        assert_eq!(
            bind_check(
                &sk,
                &inet,
                Some(&inet6),
                &sa,
                Bind6Opts {
                    check_port: false,
                    allow_multicast: true,
                    v4_mapped: V4MappedBind::RejectAddrNotAvail,
                },
            ),
            Err(KernelError::AddressNotAvailable)
        );
    }

    #[test]
    fn connect_scope_dev_and_iface_scope_id() {
        let net = crate::net::net_with_lo();
        let sk = Sock::new(
            net.clone(),
            crate::net::socket::AF_INET6,
            crate::net::socket::SOCK_DGRAM,
            0,
        );
        let inet6 = Inet6::new(&net);
        let ll = Ipv6Addr::from_segments([0xfe80, 0, 0, 0, 0, 0, 0, 1]);
        let ll_mc = Ipv6Addr::from_segments([0xff02, 0, 0, 0, 0, 0, 0, 1]);
        let global = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);

        assert_eq!(iface_scope_id(ll, 7), 7);
        assert_eq!(iface_scope_id(ll_mc, 7), 7);
        assert_eq!(iface_scope_id(global, 7), 0);
        assert_eq!(iface_scope_id(Ipv6Addr::LOOPBACK, 7), 0);

        // Non-scoped destination never mutates bound_dev_if.
        assert_eq!(connect_scope_dev(&sk, Some(&inet6), global, 7), Ok(None));

        // Link-local without scope_id and without bound_dev_if -> EINVAL.
        assert_eq!(
            connect_scope_dev(&sk, Some(&inet6), ll, 0),
            Err(KernelError::InvalidArgument)
        );
        // Link-local with scope_id -> installs that device.
        assert_eq!(connect_scope_dev(&sk, Some(&inet6), ll, 3), Ok(Some(3)));

        // When sk is already bound to device 3, unscoped or matching scope succeeds,
        // while a conflicting scope fails EINVAL.
        sk.set_bound_dev_if(3);
        assert_eq!(connect_scope_dev(&sk, Some(&inet6), ll, 0), Ok(None));
        assert_eq!(connect_scope_dev(&sk, Some(&inet6), ll, 3), Ok(Some(3)));
        assert_eq!(
            connect_scope_dev(&sk, Some(&inet6), ll, 4),
            Err(KernelError::InvalidArgument)
        );

        // Link-local multicast falls back to IPV6_MULTICAST_IF when unbound.
        sk.set_bound_dev_if(0);
        inet6.mcast_if.store(5, Ordering::Relaxed);
        assert_eq!(connect_scope_dev(&sk, Some(&inet6), ll_mc, 0), Ok(Some(5)));

        // Non-link-local multicast uses IPV6_MULTICAST_IF for connect routing
        // without mutating bound_dev_if.
        let global_mc = Ipv6Addr::from_segments([0xff0e, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(connect_scope_dev(&sk, Some(&inet6), global_mc, 0), Ok(None));
        assert_eq!(connect_oif(&sk, &inet6, global_mc, None), 5);
        assert_eq!(connect_oif(&sk, &inet6, global, None), 0);
        sk.set_bound_dev_if(3);
        assert_eq!(connect_oif(&sk, &inet6, global_mc, None), 3);
        assert_eq!(connect_oif(&sk, &inet6, ll, Some(7)), 7);

        // send_oif: ignores sin6_scope_id for global/loopback destinations,
        // enforces conflict check with bound_dev_if for scoped destinations.
        assert_eq!(send_oif(&sk, global, 9), Ok(3));
        assert_eq!(send_oif(&sk, Ipv6Addr::LOOPBACK, 9), Ok(3));
        assert_eq!(send_oif(&sk, ll, 3), Ok(3));
        assert_eq!(send_oif(&sk, ll, 0), Ok(3));
        assert_eq!(send_oif(&sk, ll, 9), Err(KernelError::InvalidArgument));
        sk.set_bound_dev_if(0);
        assert_eq!(send_oif(&sk, global, 9), Ok(0));
        assert_eq!(send_oif(&sk, ll, 9), Ok(9));
    }

    fn make_cmsg(level: i32, ty: i32, data: &[u8]) -> Vec<u8> {
        let mut c = Cmsg::new(128);
        c.put(level, ty, data);
        c.buf
    }

    #[test]
    fn tx_cmsgs_validates_pktinfo_and_sockcm() {
        let net = crate::net::net_with_lo();
        let lo_if = net.loopback().unwrap().ifindex();
        let sk = Sock::new(
            net.clone(),
            crate::net::socket::AF_INET6,
            crate::net::socket::SOCK_DGRAM,
            0,
        );
        let inet = Inet::new(crate::net::uapi::Family::Inet6);

        // SO_MARK (36) + IPV6_HOPLIMIT + IPV6_DONTFRAG parsed cleanly.
        let mut cm = Cmsg::new(128);
        cm.put(SOL_SOCKET, 36, &0x1234u32.to_ne_bytes());
        cm.put(SOL_IPV6, IPV6_HOPLIMIT, &33i32.to_ne_bytes());
        cm.put(SOL_IPV6, IPV6_DONTFRAG, &1i32.to_ne_bytes());
        let parsed = tx_cmsgs(&sk, &inet, &cm.buf, 0).unwrap();
        assert_eq!(parsed.sockc.mark, 0x1234);
        assert_eq!(parsed.hop_limit, Some(33));
        assert_eq!(parsed.dontfrag, Some(true));

        // IPV6_PKTINFO: local ::1 on lo accepted.
        let mut pi = [0u8; 20];
        pi[0..16].copy_from_slice(&Ipv6Addr::LOOPBACK.0);
        pi[16..20].copy_from_slice(&(lo_if as i32).to_ne_bytes());
        let pi_buf = make_cmsg(SOL_IPV6, IPV6_PKTINFO, &pi);
        let ok = tx_cmsgs(&sk, &inet, &pi_buf, 0).unwrap();
        assert_eq!(ok.oif, lo_if);
        assert_eq!(ok.saddr, Some(Ipv6Addr::LOOPBACK));

        // IPV6_PKTINFO: conflicting oif -> EINVAL.
        assert_eq!(
            tx_cmsgs(&sk, &inet, &pi_buf, lo_if + 1).err(),
            Some(KernelError::InvalidArgument)
        );

        // IPV6_PKTINFO: nonexistent device -> ENODEV.
        let mut bad_dev = [0u8; 20];
        bad_dev[16..20].copy_from_slice(&999i32.to_ne_bytes());
        assert_eq!(
            tx_cmsgs(&sk, &inet, &make_cmsg(SOL_IPV6, IPV6_PKTINFO, &bad_dev), 0).err(),
            Some(KernelError::NoDevice)
        );

        // IPV6_PKTINFO: link-local source without oif -> EINVAL.
        let ll = Ipv6Addr::from_segments([0xfe80, 0, 0, 0, 0, 0, 0, 1]);
        let mut ll_pi = [0u8; 20];
        ll_pi[0..16].copy_from_slice(&ll.0);
        assert_eq!(
            tx_cmsgs(&sk, &inet, &make_cmsg(SOL_IPV6, IPV6_PKTINFO, &ll_pi), 0).err(),
            Some(KernelError::InvalidArgument)
        );

        // IPV6_PKTINFO: non-local global source -> EINVAL unless FREEBIND.
        let foreign = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 99]);
        let mut foreign_pi = [0u8; 20];
        foreign_pi[0..16].copy_from_slice(&foreign.0);
        let foreign_buf = make_cmsg(SOL_IPV6, IPV6_PKTINFO, &foreign_pi);
        assert_eq!(
            tx_cmsgs(&sk, &inet, &foreign_buf, 0).err(),
            Some(KernelError::InvalidArgument)
        );
        inet.set_freebind(true);
        assert_eq!(
            tx_cmsgs(&sk, &inet, &foreign_buf, 0).unwrap().saddr,
            Some(foreign)
        );

        // Unknown SOL_IPV6 cmsg type -> EINVAL.
        assert_eq!(
            tx_cmsgs(
                &sk,
                &inet,
                &make_cmsg(SOL_IPV6, 250, &0i32.to_ne_bytes()),
                0
            )
            .err(),
            Some(KernelError::InvalidArgument)
        );

        // IPV6_PKTINFO: ::1 (scope LINKLOCAL) is rejected when specifying a
        // different device that does not own ::1 (Linux datagram.c:871).
        let dummy_if = {
            let r = crate::net::core::rtnl::lock();
            let dummy = crate::net::vdev::new_dummy(
                alloc::string::String::from("dummy0"),
                [0x02, 0, 0, 0, 0, 1],
            )
            .unwrap();
            net.passive().register_device(&r, Arc::clone(&dummy));
            dummy.ifindex()
        };
        let mut lo_on_dummy = [0u8; 20];
        lo_on_dummy[0..16].copy_from_slice(&Ipv6Addr::LOOPBACK.0);
        lo_on_dummy[16..20].copy_from_slice(&(dummy_if as i32).to_ne_bytes());
        inet.set_freebind(false);
        assert_eq!(
            tx_cmsgs(
                &sk,
                &inet,
                &make_cmsg(SOL_IPV6, IPV6_PKTINFO, &lo_on_dummy),
                0
            )
            .err(),
            Some(KernelError::InvalidArgument)
        );
    }
}
