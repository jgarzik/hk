//! AF_INET6 socket layer, `sockaddr_in6`, `SOL_IPV6` options, and IPv6
//! control messages (Linux `net/ipv6/af_inet6.c`, `ipv6_sockglue.c`).

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicU8, AtomicU32, Ordering};

use crate::net::inet::af_inet::{IPPROTO_IP, IPPROTO_TCP, IPPROTO_UDP};
use crate::net::inet::ipv4::Ipv4Addr;
use crate::net::inet6::ipv6::{IPV6_DEFAULT_HOPLIMIT, IPV6_MIN_MTU, Ipv6Addr};
use crate::net::msg::{Cmsg, cmsgs};
use crate::net::sock::Sock;
use crate::net::socket::{
    AF_INET, AF_INET6, AF_UNSPEC, OptIn, OptOut, ProtoOps, SOCK_DGRAM, SOCK_RAW, SOCK_STREAM,
};
use crate::sync::Spinlock;
use crate::util::error::KernelError;

pub const SOL_IPV6: i32 = 41;
pub const SOL_ICMPV6: i32 = 58;
pub const IPPROTO_ICMPV6: i32 = 58;
pub const SIN6_LEN: usize = 28;

// SOL_IPV6 socket options (Linux include/uapi/linux/in6.h)
pub const IPV6_ADDRFORM: i32 = 1;
pub const IPV6_2292PKTINFO: i32 = 2;
pub const IPV6_CHECKSUM: i32 = 7;
pub const IPV6_2292HOPLIMIT: i32 = 8;
pub const IPV6_UNICAST_HOPS: i32 = 16;
pub const IPV6_MULTICAST_IF: i32 = 17;
pub const IPV6_MULTICAST_HOPS: i32 = 18;
pub const IPV6_MULTICAST_LOOP: i32 = 19;
pub const IPV6_ADD_MEMBERSHIP: i32 = 20;
pub const IPV6_DROP_MEMBERSHIP: i32 = 21;
pub const IPV6_MTU_DISCOVER: i32 = 23;
pub const IPV6_MTU: i32 = 24;
pub const IPV6_RECVERR: i32 = 25;
pub const IPV6_V6ONLY: i32 = 26;
pub const IPV6_MULTICAST_ALL: i32 = 29;
pub const IPV6_HDRINCL: i32 = 36;
pub const IPV6_RECVPKTINFO: i32 = 49;
pub const IPV6_PKTINFO: i32 = 50;
pub const IPV6_RECVHOPLIMIT: i32 = 51;
pub const IPV6_HOPLIMIT: i32 = 52;
pub const IPV6_DONTFRAG: i32 = 62;
pub const IPV6_RECVTCLASS: i32 = 66;
pub const IPV6_TCLASS: i32 = 67;
pub const IPV6_AUTOFLOWLABEL: i32 = 70;
pub const IPV6_MINHOPCOUNT: i32 = 73;
pub const IPV6_RECVORIGDSTADDR: i32 = 74;
pub const IPV6_TRANSPARENT: i32 = 75;
pub const IPV6_UNICAST_IF: i32 = 76;
pub const IPV6_FREEBIND: i32 = 78;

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
    pub const FREEBIND: u32 = 1 << 6;
    pub const TRANSPARENT: u32 = 1 << 7;
    pub const HDRINCL: u32 = 1 << 8;
    pub const DONTFRAG: u32 = 1 << 9;
    pub const RECVORIGDSTADDR: u32 = 1 << 10;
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

/// Encode a `struct sockaddr_in` (16 bytes) for delegating to an IPv4 socket.
pub fn encode_sin4(addr: Ipv4Addr, port: u16) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..2].copy_from_slice(&AF_INET.to_ne_bytes());
    out[2..4].copy_from_slice(&port.to_be_bytes());
    out[4..8].copy_from_slice(&addr.to_be_bytes());
    out
}

/// Decode a 16-byte `struct sockaddr_in` returned by an inner IPv4 socket into
/// an IPv4-mapped `sockaddr_in6`.
pub fn sin4_to_sin6(sin4: &[u8]) -> Vec<u8> {
    if sin4.len() < 8 {
        return encode_sin6(Ipv6Addr::UNSPECIFIED, 0, 0, 0);
    }
    let port = u16::from_be_bytes([sin4[2], sin4[3]]);
    let v4 = Ipv4Addr::from_be_bytes([sin4[4], sin4[5], sin4[6], sin4[7]]);
    let v6 = if v4.is_unspecified() {
        Ipv6Addr::UNSPECIFIED
    } else {
        Ipv6Addr::from_ipv4_mapped(v4)
    };
    encode_sin6(v6, port, 0, 0)
}

/// Per-packet IPv6 receive metadata carried alongside datagrams for cmsgs.
#[derive(Clone, Copy, Debug, Default)]
pub struct RxInfo6 {
    pub saddr: Ipv6Addr,
    pub daddr: Ipv6Addr,
    pub sport: u16,
    pub dport: u16,
    pub ifindex: u32,
    pub hop_limit: u8,
    pub tclass: u8,
}

/// Per-send IPv6 cmsg overrides parsed from `SendMsg.control`.
#[derive(Clone, Copy, Debug, Default)]
pub struct TxCmsg6 {
    pub pktinfo_addr: Option<Ipv6Addr>,
    pub pktinfo_ifindex: Option<u32>,
    pub hop_limit: Option<u8>,
    pub tclass: Option<u8>,
}

/// Parse IPv6 control messages from `SendMsg.control`.
pub fn parse_tx_cmsg6(control: &[u8]) -> Result<TxCmsg6, KernelError> {
    let mut out = TxCmsg6::default();
    if control.is_empty() {
        return Ok(out);
    }
    for item in cmsgs(control) {
        let (level, ty, data) = item?;
        if level != SOL_IPV6 {
            continue;
        }
        match ty {
            IPV6_PKTINFO => {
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
                if !ip.is_unspecified() {
                    out.pktinfo_addr = Some(ip);
                }
                if ifindex > 0 {
                    out.pktinfo_ifindex = Some(ifindex as u32);
                }
            }
            IPV6_HOPLIMIT => {
                if data.len() < 4 {
                    return Err(KernelError::InvalidArgument);
                }
                let h = i32::from_ne_bytes([data[0], data[1], data[2], data[3]]);
                if !(-1..=255).contains(&h) {
                    return Err(KernelError::InvalidArgument);
                }
                if h >= 0 {
                    out.hop_limit = Some(h as u8);
                }
            }
            IPV6_TCLASS => {
                if data.len() < 4 {
                    return Err(KernelError::InvalidArgument);
                }
                let t = i32::from_ne_bytes([data[0], data[1], data[2], data[3]]);
                if !(-1..=255).contains(&t) {
                    return Err(KernelError::InvalidArgument);
                }
                if t >= 0 {
                    out.tclass = Some(t as u8);
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

/// Emit requested IPv6 receive cmsgs (`IPV6_PKTINFO`, `IPV6_HOPLIMIT`,
/// `IPV6_TCLASS`, `IPV6_ORIGDSTADDR`) into `cmsg_out`.
pub fn emit_rx_cmsg6(inet6: &Inet6, info: &RxInfo6, cmsg_out: &mut Cmsg) {
    if inet6.flag(ip6f::RECVPKTINFO) {
        let mut data = [0u8; 20];
        data[0..16].copy_from_slice(&info.daddr.octets());
        data[16..20].copy_from_slice(&(info.ifindex as i32).to_ne_bytes());
        cmsg_out.put(SOL_IPV6, IPV6_PKTINFO, &data);
    }
    if inet6.flag(ip6f::RECVHOPLIMIT) {
        let v = i32::from(info.hop_limit);
        cmsg_out.put(SOL_IPV6, IPV6_HOPLIMIT, &v.to_ne_bytes());
    }
    if inet6.flag(ip6f::RECVTCLASS) {
        let v = i32::from(info.tclass);
        cmsg_out.put(SOL_IPV6, IPV6_TCLASS, &v.to_ne_bytes());
    }
    if inet6.flag(ip6f::RECVORIGDSTADDR) {
        let scope = if info.daddr.needs_scope_id() {
            info.ifindex
        } else {
            0
        };
        let sa = encode_sin6(info.daddr, info.dport, 0, scope);
        cmsg_out.put(SOL_IPV6, IPV6_RECVORIGDSTADDR, &sa);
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
    checksum_off: AtomicI32,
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
            checksum_off: AtomicI32::new(-1),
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
        self.checksum_off
            .store(src.checksum_off.load(Ordering::Acquire), Ordering::Release);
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

    pub fn checksum_off(&self) -> i32 {
        self.checksum_off.load(Ordering::Acquire)
    }

    pub fn set_checksum_off(&self, off: i32) {
        self.checksum_off.store(off, Ordering::Release);
    }

    /// Emit requested IPv6 receive cmsgs (`IPV6_PKTINFO`, `IPV6_HOPLIMIT`,
    /// `IPV6_TCLASS`, `IPV6_ORIGDSTADDR`) from family-neutral [`RxInfo`].
    pub fn recv_cmsgs(&self, cmsg_out: &mut Cmsg, info: &crate::net::dgram::RxInfo) {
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

    /// Handle common `SOL_IPV6` `setsockopt` options.
    pub fn setsockopt(
        &self,
        sk: &Sock,
        opt: i32,
        v: OptIn,
        bound: bool,
    ) -> Result<(), KernelError> {
        match opt {
            IPV6_V6ONLY => {
                if bound {
                    return Err(KernelError::InvalidArgument);
                }
                let val = v.int_or_byte()?;
                self.set_flag(ip6f::V6ONLY, val != 0);
                Ok(())
            }
            IPV6_UNICAST_HOPS => {
                let h = v.int()?;
                if !(-1..=255).contains(&h) {
                    return Err(KernelError::InvalidArgument);
                }
                self.hop_limit.store(h, Ordering::Release);
                Ok(())
            }
            IPV6_MULTICAST_HOPS => {
                let h = v.int()?;
                if !(-1..=255).contains(&h) {
                    return Err(KernelError::InvalidArgument);
                }
                self.mcast_hops.store(h, Ordering::Release);
                Ok(())
            }
            IPV6_MULTICAST_IF => {
                let ifidx = v.int()?;
                if ifidx < 0 {
                    return Err(KernelError::InvalidArgument);
                }
                if ifidx > 0 && sk.net.dev_get_by_index(ifidx as u32).is_none() {
                    return Err(KernelError::NoDevice);
                }
                self.mcast_if.store(ifidx as u32, Ordering::Release);
                Ok(())
            }
            IPV6_MULTICAST_LOOP => {
                self.set_flag(ip6f::MC_LOOP, v.int_or_byte()? != 0);
                Ok(())
            }
            IPV6_TCLASS => {
                let t = v.int()?;
                if !(-1..=255).contains(&t) {
                    return Err(KernelError::InvalidArgument);
                }
                self.tclass.store(t, Ordering::Release);
                Ok(())
            }
            IPV6_RECVPKTINFO | IPV6_2292PKTINFO => {
                self.set_flag(ip6f::RECVPKTINFO, v.int_or_byte()? != 0);
                Ok(())
            }
            IPV6_RECVHOPLIMIT | IPV6_2292HOPLIMIT => {
                self.set_flag(ip6f::RECVHOPLIMIT, v.int_or_byte()? != 0);
                Ok(())
            }
            IPV6_RECVTCLASS => {
                self.set_flag(ip6f::RECVTCLASS, v.int_or_byte()? != 0);
                Ok(())
            }
            IPV6_RECVERR => {
                self.set_flag(ip6f::RECVERR, v.int_or_byte()? != 0);
                Ok(())
            }
            IPV6_RECVORIGDSTADDR => {
                self.set_flag(ip6f::RECVORIGDSTADDR, v.int_or_byte()? != 0);
                Ok(())
            }
            IPV6_FREEBIND => {
                self.set_flag(ip6f::FREEBIND, v.int_or_byte()? != 0);
                Ok(())
            }
            IPV6_TRANSPARENT => {
                if !crate::task::capable(crate::task::CAP_NET_ADMIN)
                    && !crate::task::capable(crate::task::CAP_NET_RAW)
                {
                    return Err(KernelError::NotPermitted);
                }
                self.set_flag(ip6f::TRANSPARENT, v.int_or_byte()? != 0);
                Ok(())
            }
            IPV6_HDRINCL => {
                self.set_flag(ip6f::HDRINCL, v.int_or_byte()? != 0);
                Ok(())
            }
            IPV6_DONTFRAG => {
                self.set_flag(ip6f::DONTFRAG, v.int_or_byte()? != 0);
                Ok(())
            }
            IPV6_MTU_DISCOVER => {
                let d = v.int()?;
                if !(0..=5).contains(&d) {
                    return Err(KernelError::InvalidArgument);
                }
                self.pmtudisc.store(d as u8, Ordering::Release);
                Ok(())
            }
            IPV6_CHECKSUM => {
                let off = v.int()?;
                if off >= 0 && (off & 1 != 0) {
                    return Err(KernelError::InvalidArgument);
                }
                self.checksum_off.store(off, Ordering::Release);
                Ok(())
            }
            IPV6_ADD_MEMBERSHIP | IPV6_DROP_MEMBERSHIP => {
                if v.len < 20 {
                    return Err(KernelError::InvalidArgument);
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
                let ifidx = dev.ifindex();
                if opt == IPV6_ADD_MEMBERSHIP {
                    // Join on Inet6Dev BEFORE inserting into mc_groups so a
                    // concurrent DROP_MEMBERSHIP / release_mc can never call
                    // mc_leave before mc_join.
                    dev.in6_dev().mc_join(mc);
                    let mut gs = self.mc_groups.lock();
                    if gs.contains(&(mc, ifidx)) {
                        drop(gs);
                        dev.in6_dev().mc_leave(mc);
                        return Err(KernelError::AddressInUse);
                    }
                    let ok = crate::util::kalloc::with_gfp(
                        crate::mm::alloc::page_alloc::Gfp::ATOMIC,
                        || {
                            if gs.try_reserve(1).is_ok() {
                                gs.push((mc, ifidx));
                                true
                            } else {
                                false
                            }
                        },
                    );
                    drop(gs);
                    if !ok {
                        dev.in6_dev().mc_leave(mc);
                        return Err(KernelError::OutOfMemory);
                    }
                } else {
                    let mut gs = self.mc_groups.lock();
                    let Some(pos) = gs.iter().position(|x| *x == (mc, ifidx)) else {
                        return Err(KernelError::AddressNotAvailable);
                    };
                    gs.swap_remove(pos);
                    drop(gs);
                    dev.in6_dev().mc_leave(mc);
                }
                Ok(())
            }
            IPV6_MULTICAST_ALL | IPV6_AUTOFLOWLABEL | IPV6_MINHOPCOUNT | IPV6_UNICAST_IF => {
                let _ = v.int()?;
                Ok(())
            }
            _ => Err(KernelError::NoProtocolOption),
        }
    }

    /// Handle common `SOL_IPV6` `getsockopt` options.
    pub fn getsockopt(&self, opt: i32, mtu: Option<u32>) -> Result<OptOut, KernelError> {
        let b = |f: u32| Ok(OptOut::Int(i32::from(self.flag(f))));
        match opt {
            IPV6_V6ONLY => b(ip6f::V6ONLY),
            IPV6_UNICAST_HOPS => {
                let h = self.hop_limit.load(Ordering::Acquire);
                Ok(OptOut::Int(if h < 0 {
                    i32::from(IPV6_DEFAULT_HOPLIMIT)
                } else {
                    h
                }))
            }
            IPV6_MULTICAST_HOPS => Ok(OptOut::Int(i32::from(self.mcast_hops()))),
            IPV6_MULTICAST_IF => Ok(OptOut::Int(self.mcast_if() as i32)),
            IPV6_MULTICAST_LOOP => b(ip6f::MC_LOOP),
            IPV6_TCLASS => Ok(OptOut::Int(i32::from(self.tclass()))),
            IPV6_RECVPKTINFO | IPV6_2292PKTINFO => b(ip6f::RECVPKTINFO),
            IPV6_RECVHOPLIMIT | IPV6_2292HOPLIMIT => b(ip6f::RECVHOPLIMIT),
            IPV6_RECVTCLASS => b(ip6f::RECVTCLASS),
            IPV6_RECVERR => b(ip6f::RECVERR),
            IPV6_RECVORIGDSTADDR => b(ip6f::RECVORIGDSTADDR),
            IPV6_FREEBIND => b(ip6f::FREEBIND),
            IPV6_TRANSPARENT => b(ip6f::TRANSPARENT),
            IPV6_HDRINCL => b(ip6f::HDRINCL),
            IPV6_DONTFRAG => b(ip6f::DONTFRAG),
            IPV6_MTU_DISCOVER => Ok(OptOut::Int(i32::from(
                self.pmtudisc.load(Ordering::Acquire),
            ))),
            IPV6_MTU => Ok(OptOut::Int(mtu.unwrap_or(IPV6_MIN_MTU) as i32)),
            IPV6_CHECKSUM => Ok(OptOut::Int(self.checksum_off())),
            IPV6_ADDRFORM => Ok(OptOut::Int(i32::from(AF_INET6))),
            IPV6_MULTICAST_ALL => Ok(OptOut::Int(1)),
            _ => Err(KernelError::NoProtocolOption),
        }
    }
}

/// `socket(AF_INET6, type, protocol)` dispatcher (Linux `inet6_create`).
pub fn create(stype: i32, protocol: i32) -> Result<Arc<dyn ProtoOps>, KernelError> {
    match stype {
        SOCK_STREAM => match protocol {
            IPPROTO_IP | IPPROTO_TCP => crate::net::inet6::tcp6::create(),
            _ => Err(KernelError::ProtocolNotSupported),
        },
        SOCK_DGRAM => match protocol {
            IPPROTO_IP | IPPROTO_UDP => crate::net::inet6::udp6::create(),
            IPPROTO_ICMPV6 => crate::net::inet::ping::create6(),
            _ => Err(KernelError::ProtocolNotSupported),
        },
        SOCK_RAW => crate::net::inet::raw::create6(protocol),
        _ => Err(KernelError::SocketTypeNotSupported),
    }
}
