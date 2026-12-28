//! Raw IPv4 and IPv6 sockets: `socket(AF_INET | AF_INET6, SOCK_RAW, protocol)`
//! (Linux `net/ipv4/raw.c`, `net/ipv6/raw.c`).
//!
//! Need `CAP_NET_RAW` (`EPERM`). A raw socket is bound to its protocol from
//! creation and receives a copy of every matching packet for us:
//! - IPv4 (`AF_INET`): receives from the IP header onward, filtered by
//!   bound/connected addresses, device, `ICMP_FILTER`, and `SO_ATTACH_FILTER`.
//!   Sends get an IPv4 header built by the kernel, or use the caller's with
//!   `IP_HDRINCL` (implied by `IPPROTO_RAW`).
//! - IPv6 (`AF_INET6`): receives the IPv6 upper-layer payload (without the
//!   40-byte IPv6 header, matching Linux `rawv6_rcv`), filtered by
//!   bound/connected addresses, device, `ICMPV6_FILTER`, and
//!   `SO_ATTACH_FILTER`. Supports `IPV6_CHECKSUM`, automatic ICMPv6 checksum
//!   filling, `IPV6_PKTINFO`/`IPV6_HOPLIMIT`/`IPV6_TCLASS` cmsgs, and
//!   `IPV6_HDRINCL`.
//!
//! Both families share one family-aware RCU hash table (`RAW_TABLE`) and
//! zero-copy delivery onto `Sock.rxq` (with `filter_trim_cap`, receive
//! memory accounting, and timestamps).
//!
//! ## Locking (thread context only)
//!
//! `Sock.lock` (sleeping owner, Linux `lock_sock`:
//! bind, connect, disconnect, setsockopt, and the IPv4 corked packet) ->
//! `RAW_TABLE.lock` (spin, Linux `raw_v4_hashinfo.lock`, one for every
//! namespace and family: chain writes) -> `Inet.addr`.
//! Delivery and ICMP-error fan-out walk a chain under RCU (Linux
//! `raw_v4_input`, `raw6_rcv`, `raw_icmp_error`), reading each candidate's
//! `Inet.addr` leaf (and `Raw6.icmp6_filter` leaf for ICMPv6) and queueing
//! (`Sock.rxq`, `Sock.errq`: leaves) with `GFP_ATOMIC` under the guard. A
//! socket's table reference is released a grace period after it leaves (Linux
//! `SOCK_RCU_FREE`), possibly in `rcuc/N`: its drop takes no sleeping lock.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};

use crate::mm::alloc::page_alloc::Gfp;
use crate::net::core::csum::{csum, finish};
use crate::net::core::dgram::{self, DeliverProto};
use crate::net::core::skb::{Ip6Meta, SkBuff};
use crate::net::core::sock::{SHUTDOWN_MASK, SOL_SOCKET, Sock, sf};
use crate::net::inet::af_inet::{self, Inet, RxInfo, SOL_IP, ipf};
use crate::net::inet::icmp::{self, IcmpErr, icmp_type};
use crate::net::inet::ipv4::{self, IP_HLEN_MIN, IPPROTO_ICMP, Ipv4Addr, ip_checksum, pmtu};
use crate::net::inet::route;
use crate::net::inet6::af_inet6::{
    self, ICMPV6_FILTER, IPV6_CHECKSUM, IPV6_HDRINCL, IPV6_MTU, Inet6, SOL_ICMPV6, SOL_IPV6, ip6f,
    parse_sin6, parse_sin6_or_unspec,
};
use crate::net::inet6::icmpv6::Icmp6Err;
use crate::net::inet6::ipv6::{
    self, IPV6_HLEN, IPV6_MIN_MTU, Ipv6Hdr, NEXTHDR_ICMP, pseudo_header_checksum,
};
use crate::net::inet6::route::{self as route6, Flowi6, ip6_route_output};
use crate::net::mib::{INUSE_RAW, INUSE_RAW6, IPSTATS_MIB_OUTDISCARDS, IPSTATS_MIB_OUTREQUESTS};
use crate::net::msg::{MSG_CONFIRM, MSG_ERRQUEUE, MSG_MORE, MSG_OOB, MSG_PROBE, RecvMsg, SendMsg};
use crate::net::netlink::sock_diag::{FullSock, InetDiagEntry, InetWant, Pos, SkMemInfo};
use crate::net::socket::{
    AF_INET, AF_INET6, AF_UNSPEC, OptIn, OptOut, ProtoOps, SIOCINQ, SIOCOUTQ, SOCK_RAW, shut_bits,
};
use crate::net::uapi::{
    Family, IPPROTO_ICMPV6, IPPROTO_MAX, IPPROTO_MH, IPPROTO_RAW, IPPROTO_UDP, RouteType,
};
use crate::net::{IpAddr, NetNamespace};
use crate::sync::rcu::RcuPuts;
use crate::sync::{Spinlock, UniqueOwner};
use crate::util::error::KernelError;
use crate::util::hash::hash_32;
use crate::util::kalloc::try_arc_with;
use crate::util::rcuhlist::{HNode, RcuHList};

/// Socket level of raw options and `ICMP_FILTER`
const SOL_RAW: i32 = 255;
const ICMP_FILTER: i32 = 1;

/// A packet under construction (Linux `inet->cork` and the
/// `sk_write_queue` it fills): the first send's route and parameters, the
/// payload of every send until one comes without `MSG_MORE`
pub(crate) struct Cork {
    rt: route::HeldRt,
    tos: u8,
    ttl: Option<u8>,
    mark: u32,
    priority: u32,
    /// Linux `cork->fragsize`: the MTU when corked
    fragsize: usize,
    confirm: bool,
    opt: Option<ipv4::TxOpt>,
    data: Vec<u8>,
}

/// What an `AF_INET6` raw socket has besides `Inet` (Linux `raw6_sock` +
/// `ipv6_pinfo`).
struct Raw6 {
    inet6: Inet6,
    /// `struct icmp6_filter`: 256-bit mask where bit `t` set = block type `t`
    /// (Spinlock leaf).
    icmp6_filter: Spinlock<[u32; 8]>,
    /// `IPV6_CHECKSUM`: byte offset where the kernel writes the checksum, or
    /// `-1` when disabled (Linux `raw6_sock` `checksum`/`offset`).
    csum: AtomicI32,
}

impl Raw6 {
    fn csum_offset(&self) -> Option<usize> {
        usize::try_from(self.csum.load(Ordering::Acquire)).ok()
    }
}

/// A dual-stack family-aware raw socket (`AF_INET` or `AF_INET6`).
struct RawSock {
    sk: Sock,
    family: Family,
    /// Family-neutral IP options and authoritative address/protocol tuple
    /// (`inet.addr`, Spinlock leaf; Linux `inet_sock`).
    inet: Inet,
    /// `ICMP_FILTER` (`AF_INET`): bit n set = drop ICMP type n
    filter: AtomicU32,
    /// `Some` for an `AF_INET6` socket
    v6: Option<Raw6>,
    /// IPv4 corked packet guarded by `self.sk.lock` (Linux `lock_sock`,
    /// `inet->cork` and `sk_write_queue`).
    op: crate::net::core::sock_lock::SockCell<Option<Cork>>,
    /// Protocol (Linux `inet_num`)
    num: u16,
    connected: AtomicBool,
    /// Link on its protocol's chain (Linux `sk_node`)
    node: HNode,
    /// The table reference's deferred release (Linux `SOCK_RCU_FREE`'s
    /// rcu head)
    rcu: RcuPuts,
}

crate::sock_data!(RawSock, sk, op, Option<Cork>);

/// `socket(AF_INET, SOCK_RAW, protocol)` (Linux `inet_create` for raw:
/// `EINVAL` outside `0..IPPROTO_MAX`, `EPROTONOSUPPORT` for 0, then `EPERM`
/// without `CAP_NET_RAW`).
pub fn create(protocol: i32) -> Result<Arc<dyn ProtoOps>, KernelError> {
    if !(0..IPPROTO_MAX).contains(&protocol) {
        return Err(KernelError::InvalidArgument);
    }
    if protocol == 0 {
        return Err(KernelError::ProtocolNotSupported);
    }
    if !crate::task::capable(crate::task::CAP_NET_RAW) {
        return Err(KernelError::NotPermitted);
    }
    let net = crate::net::current_net_ns();
    Ok(create_v4_in(net, protocol)?)
}

fn create_v4_in(net: crate::net::NetRef, protocol: i32) -> Result<Arc<RawSock>, KernelError> {
    let sk = Sock::new(net, AF_INET, SOCK_RAW, protocol);
    // INET_PROTOSW_REUSE
    sk.set_flag(sf::REUSEADDR, true);
    let inet = Inet::new(Family::Inet);
    if protocol == i32::from(IPPROTO_RAW) {
        inet.set_hdrincl(true);
    }
    // The "port" is the protocol (Linux inet_sport = htons(inet_num))
    inet.addr.lock().sport = protocol as u16;
    let s = try_arc_with(|| RawSock {
        sk,
        family: Family::Inet,
        inet,
        filter: AtomicU32::new(0),
        v6: None,
        op: crate::net::core::sock_lock::SockCell::new(None),
        num: protocol as u16,
        connected: AtomicBool::new(false),
        node: HNode::new(),
        rcu: RcuPuts::new(),
    })?;
    raw_hash_sk(&s);
    Ok(s)
}

/// `socket(AF_INET6, SOCK_RAW, protocol)` (Linux `inet6_create` for raw).
pub fn create6(protocol: i32) -> Result<Arc<dyn ProtoOps>, KernelError> {
    if !(0..=255).contains(&protocol) {
        return Err(KernelError::ProtocolNotSupported);
    }
    if !crate::task::capable(crate::task::CAP_NET_RAW) {
        return Err(KernelError::NotPermitted);
    }
    let net = crate::net::current_net_ns();
    Ok(create_v6_in(net, protocol)?)
}

fn create_v6_in(net: crate::net::NetRef, protocol: i32) -> Result<Arc<RawSock>, KernelError> {
    let (inet, inet6) = (Inet::new(Family::Inet6), Inet6::new(&net));
    if protocol == i32::from(IPPROTO_RAW) {
        // Linux inet6_create
        inet.set_hdrincl(true);
    }
    // The "port" is the protocol (Linux inet6_create: inet_sport = htons(inet_num))
    inet.addr.lock().sport = protocol as u16;
    // Linux rawv6_init_sk
    let csum = match u8::try_from(protocol).ok() {
        Some(IPPROTO_ICMPV6) => 2,
        Some(IPPROTO_MH) => 4,
        _ => -1,
    };
    let sk = Sock::new(net, AF_INET6, SOCK_RAW, protocol);
    // INET_PROTOSW_REUSE
    sk.set_flag(sf::REUSEADDR, true);
    let s = try_arc_with(|| RawSock {
        sk,
        family: Family::Inet6,
        inet,
        filter: AtomicU32::new(0),
        v6: Some(Raw6 {
            inet6,
            icmp6_filter: Spinlock::new([0; 8]),
            csum: AtomicI32::new(csum),
        }),
        op: crate::net::core::sock_lock::SockCell::new(None),
        num: protocol as u16,
        connected: AtomicBool::new(false),
        node: HNode::new(),
        rcu: RcuPuts::new(),
    })?;
    raw_hash_sk(&s);
    Ok(s)
}

impl RawSock {
    fn lock_sock(
        &self,
    ) -> crate::net::core::sock_lock::SockGuard<
        '_,
        Option<Cork>,
        crate::net::core::sock_lock::NoHooks,
    > {
        crate::net::core::sock_lock::lock_data(self, &crate::net::core::sock_lock::NoHooks)
    }

    fn deliver_proto(&self) -> DeliverProto<'_> {
        match &self.v6 {
            None => DeliverProto::V4(&self.inet),
            Some(v6) => DeliverProto::V6(&v6.inet6),
        }
    }

    /// Family-aware match (Linux `raw_v4_match` / `raw_v6_match`).
    fn matches(&self, raddr: IpAddr, laddr: IpAddr, dif: u32) -> bool {
        if self.family == Family::Inet6 && self.num == u16::from(IPPROTO_RAW) {
            return false;
        }
        let dev = self.sk.bound_dev_if();
        if dev != 0 && dev != dif {
            return false;
        }
        let a = self.inet.get();
        (a.daddr.is_unspecified() || a.daddr == raddr)
            && (a.rcv_saddr.is_unspecified() || a.rcv_saddr == laddr)
    }

    /// `ICMP_FILTER` drops this ICMPv4 type.
    fn filtered4(&self, ty: u8) -> bool {
        self.v6.is_none() && ty < 32 && self.filter.load(Ordering::Relaxed) & (1 << ty) != 0
    }

    /// `ICMPV6_FILTER` drops this ICMPv6 type.
    fn filtered6(&self, ty: u8) -> bool {
        let Some(v6) = &self.v6 else {
            return false;
        };
        let t = usize::from(ty);
        let f = v6.icmp6_filter.lock();
        (f[t >> 5] & (1u32 << (t & 31))) != 0
    }

    /// IPv4 destination (Linux `raw_sendmsg`: `AF_UNSPEC` is tolerated).
    fn dest4(&self, inet: &Inet, m: &SendMsg<'_>) -> Result<Ipv4Addr, KernelError> {
        let Some(a) = &m.addr else {
            if !self.connected.load(Ordering::Acquire) {
                return Err(KernelError::DestAddrRequired);
            }
            return Ok(inet.get().daddr_v4());
        };
        if a.len() < af_inet::SIN_LEN {
            return Err(KernelError::InvalidArgument);
        }
        let fam = af_inet::sa_family(a)?;
        if fam != AF_INET && fam != AF_UNSPEC {
            return Err(KernelError::AddressFamilyNotSupported);
        }
        Ok(Ipv4Addr::from_be_bytes([a[4], a[5], a[6], a[7]]))
    }

    /// A raw IPv6 socket's own options (Linux do_rawv6_setsockopt)
    fn set_raw6(&self, v6: &Raw6, level: i32, opt: i32, v: OptIn) -> Result<(), KernelError> {
        let val = v.int()?;
        match opt {
            IPV6_HDRINCL => self.inet.set_hdrincl(val != 0),
            // RFC 3542: not an ICMPv6 socket's to set among IPv6's
            // options; at the raw level it is (a Linux extension)
            IPV6_CHECKSUM if level == SOL_IPV6 && self.num == u16::from(IPPROTO_ICMPV6) => {
                return Err(KernelError::InvalidArgument);
            }
            IPV6_CHECKSUM if val > 0 && val & 1 != 0 => {
                return Err(KernelError::InvalidArgument);
            }
            // A negative offset: no checksum
            IPV6_CHECKSUM => v6
                .csum
                .store(if val < 0 { -1 } else { val }, Ordering::Release),
            _ => return Err(KernelError::NoProtocolOption),
        }
        Ok(())
    }

    /// Linux do_rawv6_getsockopt
    fn get_raw6(&self, v6: &Raw6, opt: i32) -> Result<OptOut, KernelError> {
        Ok(OptOut::Int(match opt {
            IPV6_HDRINCL => i32::from(self.inet.flag(ipf::HDRINCL)),
            IPV6_CHECKSUM => v6.csum.load(Ordering::Acquire),
            _ => return Err(KernelError::NoProtocolOption),
        }))
    }

    /// `IPV6_MTU`: the MTU of the way to the peer, none without one
    fn mtu6(&self) -> Option<u32> {
        if !self.connected.load(Ordering::Acquire) {
            return None;
        }
        let a = self.inet.get();
        let oif = self.sk.bound_dev_if();
        let k = self.sk.out_key(self.proto_byte(), 0, 0);
        ip6_route_output(
            &self.sk.net,
            &k.flow6(a.daddr.to_v6_mapped(), a.saddr.to_v6_mapped(), oif),
        )
        .ok()
        .map(|rt| rt.mtu)
    }

    /// The protocol its packets are routed as (Linux `sk_protocol`).
    fn proto_byte(&self) -> u8 {
        u8::try_from(self.sk.protocol).unwrap_or(0)
    }

    /// The IPv4 route of a send as `proto`, which has no ports (Linux
    /// `raw_sendmsg`'s `flowi4_init_output`).
    fn route4(
        &self,
        daddr: Ipv4Addr,
        saddr: Ipv4Addr,
        oif: u32,
        tos: u8,
        mark: u32,
        proto: u8,
    ) -> Result<route::Rtable, KernelError> {
        let mut k = self.sk.out_key(proto, 0, 0);
        (k.tos, k.mark) = (tos & 0xfc, mark);
        k.anysrc = self.v6.is_none() && self.inet.anysrc();
        let rt = route::output_key(&self.sk.net, daddr, saddr, oif, &k)?;
        if rt.rtype == RouteType::Broadcast && !self.sk.flag(sf::BROADCAST) {
            return Err(KernelError::PermissionDenied);
        }
        Ok(rt)
    }

    /// `IP_HDRINCL` send (Linux `raw_send_hdrinc`): at most the device MTU,
    /// a sane header length; source (if 0), total length, id (if 0)
    /// and checksum filled in.
    fn send_hdrinc(
        &self,
        inet: &Inet,
        rt: &route::Rtable,
        data: &[u8],
        confirm: bool,
        c: &af_inet::TxCmsg,
    ) -> Result<(), KernelError> {
        let mtu = self.hdrinc_size(inet, rt, data.len())?;
        // Linux raw_send_hdrinc's error path past the size checks
        self.xmit_hdrinc(rt, data, mtu, confirm, c).or_else(|e| {
            self.sk.net.mib.ip.inc(IPSTATS_MIB_OUTDISCARDS);
            self.send_err4(inet, e)
        })
    }

    /// A send that failed on the way out: `ENOBUFS` only with `IP_RECVERR`.
    fn send_err4(&self, inet: &Inet, e: KernelError) -> Result<(), KernelError> {
        af_inet::send_err(e, inet.flag(ipf::RECVERR)).map_or(Ok(()), Err)
    }

    /// Append `data` to the IPv4 packet being corked, `new` if there is none,
    /// and send it unless `more` (Linux `raw_sendmsg` with `ip_append_data`
    /// and `ip_push_pending_frames`): past the largest packet the socket
    /// may send, all of it is dropped.
    fn append4(
        &self,
        inet: &Inet,
        new: impl FnOnce() -> Cork,
        data: &[u8],
        more: bool,
    ) -> Result<(), KernelError> {
        let mut g = self.lock_sock();
        let c = g.get_or_insert_with(new);
        let now = ipv4::IpParams {
            pmtudisc: inet.pmtudisc(),
            opt: c.opt,
            ..Default::default()
        };
        let max = if now.may_frag() { 0xffff } else { c.fragsize };
        let hlen = IP_HLEN_MIN + ipv4::TxOpt::len(&c.opt);
        if c.data.len() + data.len() > max.saturating_sub(hlen) {
            let (daddr, mtu) = (c.rt.daddr(), now.err_mtu(c.fragsize));
            *g = None;
            let e = KernelError::MessageTooLong;
            let dport = inet.get().dport;
            af_inet::ip_local_error(&self.sk, inet, e, daddr, dport, mtu);
            return Err(e);
        }
        if crate::util::kmem::try_reserve(&mut c.data, data.len()).is_err() {
            self.sk.net.mib.out_discard();
            *g = None;
            return Err(KernelError::NoBufferSpace);
        }
        c.data.extend_from_slice(data);
        if more {
            return Ok(());
        }
        g.take().map_or(Ok(()), |c| self.push4(inet, c))
    }

    /// Send a corked IPv4 packet (Linux `ip_push_pending_frames`).
    fn push4(&self, inet: &Inet, c: Cork) -> Result<(), KernelError> {
        // Linux ip_append_data's error path, then ip_send_skb's
        let mib = &self.sk.net.mib;
        let Some(rt) = c.rt.get(&self.sk.net) else {
            mib.ip.inc(IPSTATS_MIB_OUTREQUESTS);
            return Ok(());
        };
        let nobufs = || {
            mib.out_discard();
            KernelError::NoBufferSpace
        };
        let mut skb = SkBuff::alloc_tx(c.data.len(), Gfp::KERNEL).ok_or_else(nobufs)?;
        skb.put_slice(&c.data).ok_or_else(nobufs)?;
        {
            let m = skb.v4_or_init();
            m.saddr = rt.saddr;
            m.daddr = rt.daddr;
        }
        (skb.mark, skb.priority) = (c.mark, c.priority);
        let mut p = inet.params();
        p.tos = c.tos;
        p.ttl = c.ttl.unwrap_or(p.ttl);
        p.confirm = c.confirm;
        p.opt = c.opt;
        let mtu = p.err_mtu(c.fragsize);
        match ipv4::ip_send_rt(&self.sk.net, &rt, skb, self.num as u8, p) {
            Err(KernelError::MessageTooLong) => {
                let e = KernelError::MessageTooLong;
                let dport = inet.get().dport;
                af_inet::ip_local_error(&self.sk, inet, e, rt.daddr, dport, mtu);
                Err(e)
            }
            r => r.or_else(|e| {
                mib.out_discard();
                self.send_err4(inet, e)
            }),
        }
    }

    /// Linux `__udp_disconnect`, shared by `raw_prot` and `rawv6_prot`: a raw
    /// socket's address and protocol are not locked by `bind()`, so disconnect
    /// clears them and unhashes it from `RAW_TABLE`.
    fn disconnect(&self) {
        let _g = self.lock_sock();
        self.connected.store(false, Ordering::Release);
        self.sk.set_bound_dev_if(0);
        {
            let mut a = self.inet.addr.lock();
            let u = IpAddr::unspec(self.family);
            a.daddr = u;
            a.dport = 0;
            a.rcv_saddr = u;
            a.saddr = u;
            a.sport = 0;
        }
        raw_unhash_sk(self);
    }

    /// `raw_send_hdrinc`'s size checks of a `len`-byte packet (a probe
    /// stops after them): the device MTU it may fill.
    fn hdrinc_size(
        &self,
        inet: &Inet,
        rt: &route::Rtable,
        len: usize,
    ) -> Result<usize, KernelError> {
        let mtu = rt.dev.mtu() as usize;
        if len > mtu {
            let e = KernelError::MessageTooLong;
            af_inet::ip_local_error(&self.sk, inet, e, rt.daddr, inet.get().dport, mtu as u32);
            return Err(e);
        }
        if len < IP_HLEN_MIN {
            return Err(KernelError::InvalidArgument);
        }
        Ok(mtu)
    }

    /// The header of an `IP_HDRINCL` packet completed, then out along
    /// `rt` (without `__ip_local_out`, so not in `OutRequests`, as Linux).
    fn xmit_hdrinc(
        &self,
        rt: &route::Rtable,
        data: &[u8],
        mtu: usize,
        confirm: bool,
        c: &af_inet::TxCmsg,
    ) -> Result<(), KernelError> {
        let ihl = ((data[0] & 0x0f) as usize) * 4;
        if ihl > data.len() || ihl < IP_HLEN_MIN {
            return Err(KernelError::InvalidArgument);
        }
        let mut skb =
            SkBuff::alloc_tx(data.len(), Gfp::KERNEL).ok_or(KernelError::NoBufferSpace)?;
        skb.put_slice(data).ok_or(KernelError::NoBufferSpace)?;
        skb.dst_pending_confirm = confirm;
        (skb.mark, skb.priority) = (c.sockc.mark, c.sockc.priority);
        let h = skb.head_mut().ok_or(KernelError::NoBufferSpace)?;
        if h[12..16] == [0; 4] {
            h[12..16].copy_from_slice(&rt.saddr.to_be_bytes());
        }
        h[2..4].copy_from_slice(&(data.len() as u16).to_be_bytes());
        if h[4..6] == [0, 0] {
            let (s, d) = (
                Ipv4Addr::from_be_bytes([h[12], h[13], h[14], h[15]]),
                Ipv4Addr::from_be_bytes([h[16], h[17], h[18], h[19]]),
            );
            let id = ipv4::select_ident(&self.sk.net, s, d, h[9], 1);
            h[4..6].copy_from_slice(&id.to_be_bytes());
        }
        h[10] = 0;
        h[11] = 0;
        let c = ip_checksum(&h[..ihl]);
        h[10..12].copy_from_slice(&c.to_be_bytes());
        let saddr = Ipv4Addr::from_be_bytes([h[12], h[13], h[14], h[15]]);
        if h[9] == IPPROTO_ICMP && data.len() >= ihl + icmp::ICMP_HLEN {
            self.sk.net.mib.icmp_out_count(h[ihl]);
        }
        ipv4::ip_output(&self.sk.net, rt, skb, saddr, mtu)
    }

    fn sendmsg4(&self, inet: &Inet, m: &mut SendMsg<'_>, flags: i32) -> Result<usize, KernelError> {
        let len = m.data.len();
        if len > 0xffff {
            return Err(KernelError::MessageTooLong);
        }
        if flags & MSG_OOB != 0 {
            return Err(KernelError::OperationNotSupported);
        }
        let daddr = self.dest4(inet, m)?;
        let c = af_inet::tx_cmsgs(&self.sk, &m.control)?;
        let a = inet.get();
        let oif = if c.oif != 0 {
            c.oif
        } else {
            self.sk.bound_dev_if()
        };
        let saddr = if c.saddr.is_unspecified() {
            a.saddr_v4()
        } else {
            c.saddr
        };
        let hdrincl = inet.flag(ipf::HDRINCL);
        if hdrincl && (c.opt.is_some() || inet.options().is_some()) {
            return Err(KernelError::InvalidArgument);
        }
        let opt = c.opt(inet, daddr);
        let hop = ipv4::TxOpt::first_hop(&opt, daddr);
        let tos = c.tos.unwrap_or_else(|| inet.tos());
        let proto = if hdrincl {
            c.protocol.unwrap_or(ipv4::IPPROTO_RAW)
        } else {
            self.proto_byte()
        };
        let rt = self.route4(hop, saddr, oif, tos, c.sockc.mark, proto)?;
        if flags & MSG_CONFIRM != 0 && flags & MSG_PROBE != 0 {
            route::confirm_neigh(&rt, hop);
            if len == 0 {
                return Ok(0);
            }
        }
        if hdrincl {
            if flags & MSG_PROBE != 0 {
                return self.hdrinc_size(inet, &rt, len).map(|_| len);
            }
            let data = m.data.take(len)?;
            if let Some(e) = self.sk.take_err() {
                return Err(e);
            }
            let confirm = flags & MSG_CONFIRM != 0;
            return self
                .send_hdrinc(inet, &rt, &data, confirm, &c)
                .map(|()| len);
        }
        let more = flags & MSG_MORE != 0;
        if flags & MSG_PROBE != 0 {
            let corked = if more { None } else { self.lock_sock().take() };
            return corked.map_or(Ok(()), |c| self.push4(inet, c)).map(|()| len);
        }
        let data = m
            .data
            .take(len)
            .inspect_err(|_| drop(self.lock_sock().take()))?;
        let now = ipv4::IpParams {
            pmtudisc: inet.pmtudisc(),
            ..Default::default()
        };
        let new = || Cork {
            fragsize: now.mtu(&rt),
            rt: rt.hold(),
            tos,
            ttl: c.ttl,
            mark: c.sockc.mark,
            priority: c.sockc.priority,
            confirm: flags & MSG_CONFIRM != 0,
            opt,
            data: Vec::new(),
        };
        self.append4(inet, new, &data, more).map(|()| len)
    }

    fn sendmsg6(&self, v6: &Raw6, m: &mut SendMsg<'_>, flags: i32) -> Result<usize, KernelError> {
        let inet6 = &v6.inet6;
        let len = m.data.len();
        if len > 65535 {
            return Err(KernelError::MessageTooLong);
        }
        if flags & MSG_OOB != 0 {
            return Err(KernelError::OperationNotSupported);
        }
        let (daddr_raw, dscope) = if let Some(a) = m.addr {
            let sa = parse_sin6(a)?;
            (sa.addr, sa.scope_id)
        } else {
            if !self.connected.load(Ordering::Acquire) {
                return Err(KernelError::DestAddrRequired);
            }
            let a = self.inet.get();
            (a.daddr.to_v6_mapped(), 0)
        };
        let daddr = if daddr_raw.is_unspecified() {
            crate::net::inet6::ipv6::Ipv6Addr::LOOPBACK
        } else {
            daddr_raw
        };
        let base_oif = af_inet6::send_oif(&self.sk, daddr, dscope)?;
        let tx_cmsg = af_inet6::tx_cmsgs(&self.sk, &self.inet, &m.control, base_oif)?;
        let a = self.inet.get();

        let proto = self.num as u8;
        let hdrincl = self.inet.flag(ipf::HDRINCL);
        if hdrincl {
            if flags & MSG_CONFIRM != 0 && flags & MSG_PROBE != 0 && len == 0 {
                let oif = if tx_cmsg.oif != 0 {
                    tx_cmsg.oif
                } else if daddr.is_multicast() {
                    inet6.mcast_if()
                } else {
                    0
                };
                if daddr.needs_scope_id() && oif == 0 {
                    return Err(KernelError::InvalidArgument);
                }
                let laddr = tx_cmsg.saddr.unwrap_or_else(|| a.saddr.to_v6_mapped());
                let tclass = tx_cmsg.tclass.unwrap_or_else(|| inet6.tclass());
                let mut k = self.sk.out_key(proto, 0, 0);
                (k.tos, k.mark) = (tclass, tx_cmsg.sockc.mark);
                let rt = ip6_route_output(&self.sk.net, &k.flow6(daddr, laddr, oif))?;
                route6::confirm_neigh(&rt);
                return Ok(0);
            }
            if len < IPV6_HLEN {
                return Err(KernelError::InvalidArgument);
            }
            let payload = m.data.take(len)?;
            let Some(hdr) =
                <Ipv6Hdr as crate::util::pod::FromBytes>::ref_from(&payload[..IPV6_HLEN])
            else {
                return Err(KernelError::InvalidArgument);
            };
            let oif = if tx_cmsg.oif != 0 {
                tx_cmsg.oif
            } else if hdr.dst().is_multicast() {
                inet6.mcast_if()
            } else {
                0
            };
            let rt = ip6_route_output(
                &self.sk.net,
                &Flowi6 {
                    saddr: hdr.src(),
                    daddr: hdr.dst(),
                    oif,
                    proto: hdr.nexthdr,
                    mark: tx_cmsg.sockc.mark,
                    ..Flowi6::default()
                },
            )?;
            let mtu = rt.dev.mtu();
            if len > mtu as usize {
                let e = KernelError::MessageTooLong;
                af_inet6::ipv6_local_error(&self.sk, inet6, e, rt.daddr, a.dport, mtu);
                return Err(e);
            }
            if flags & MSG_PROBE != 0 {
                if flags & MSG_CONFIRM != 0 {
                    route6::confirm_neigh(&rt);
                }
                return Ok(len);
            }
            if let Some(e) = self.sk.take_err() {
                return Err(e);
            }
            let nobufs = || {
                self.sk.net.mib.ip6.inc(IPSTATS_MIB_OUTDISCARDS);
                KernelError::NoBufferSpace
            };
            let mut skb = SkBuff::alloc_tx(len, Gfp::KERNEL).ok_or_else(nobufs)?;
            skb.put(len).ok_or_else(nobufs)?.copy_from_slice(&payload);
            skb.dst_pending_confirm = flags & MSG_CONFIRM != 0;
            (skb.mark, skb.priority) = (tx_cmsg.sockc.mark, tx_cmsg.sockc.priority);
            skb.mark_network_header();
            skb.dev = Some(Arc::clone(&rt.dev));
            skb.ip_protocol = hdr.nexthdr;
            skb.set_v6(Ip6Meta {
                saddr: hdr.src(),
                daddr: hdr.dst(),
                hop_limit: hdr.hop_limit,
                tclass: hdr.tclass(),
            });
            return match crate::net::inet6::ndisc::output(&rt.dev, rt.nexthop(), skb) {
                Ok(()) => Ok(len),
                Err(e) => {
                    self.sk.net.mib.ip6.inc(IPSTATS_MIB_OUTDISCARDS);
                    af_inet::send_err(e, inet6.flag(ip6f::RECVERR)).map_or(Ok(len), Err)
                }
            };
        }

        let oif = if tx_cmsg.oif != 0 {
            tx_cmsg.oif
        } else if daddr.is_multicast() {
            inet6.mcast_if()
        } else {
            0
        };
        if daddr.needs_scope_id() && oif == 0 {
            return Err(KernelError::InvalidArgument);
        }
        let laddr = tx_cmsg.saddr.unwrap_or_else(|| a.saddr.to_v6_mapped());
        let tclass = tx_cmsg.tclass.unwrap_or_else(|| inet6.tclass());
        let mut k = self.sk.out_key(proto, 0, 0);
        (k.tos, k.mark) = (tclass, tx_cmsg.sockc.mark);
        let rt = ip6_route_output(&self.sk.net, &k.flow6(daddr, laddr, oif))?;

        if flags & MSG_PROBE != 0 {
            if flags & MSG_CONFIRM != 0 {
                route6::confirm_neigh(&rt);
            }
            return Ok(len);
        }
        if let Some(e) = self.sk.take_err() {
            return Err(e);
        }

        let err_mtu = rt.mtu.max(IPV6_MIN_MTU);
        let dontfrag = tx_cmsg
            .dontfrag
            .unwrap_or_else(|| inet6.flag(ip6f::DONTFRAG));
        if dontfrag && IPV6_HLEN + len > err_mtu as usize {
            let e = KernelError::MessageTooLong;
            af_inet6::ipv6_local_error(&self.sk, inet6, e, rt.daddr, a.dport, err_mtu);
            return Err(e);
        }

        let mut payload = if len > 0 {
            m.data.take(len)?
        } else {
            Vec::new()
        };

        if let Some(off) = v6.csum_offset() {
            // Linux rawv6_push_pending_frames: the packet must reach
            // past its checksum; UDP zero checksum becomes 0xffff.
            let at = payload
                .get_mut(off..)
                .and_then(|p| p.first_chunk_mut::<2>())
                .ok_or(KernelError::InvalidArgument)?;
            *at = [0; 2];
            let init = pseudo_header_checksum(rt.saddr, daddr, proto, payload.len() as u32);
            let ck = finish(init, csum(&payload));
            let ck = if ck == 0 && proto == IPPROTO_UDP {
                0xffff
            } else {
                ck
            };
            payload[off..][..2].copy_from_slice(&ck.to_be_bytes());
        }

        let nobufs = || {
            self.sk.net.mib.ip6.inc(IPSTATS_MIB_OUTDISCARDS);
            KernelError::NoBufferSpace
        };
        let mut skb = SkBuff::alloc_tx(len, Gfp::KERNEL).ok_or_else(nobufs)?;
        skb.put(len).ok_or_else(nobufs)?.copy_from_slice(&payload);
        skb.dst_pending_confirm = flags & MSG_CONFIRM != 0;
        (skb.mark, skb.priority) = (tx_cmsg.sockc.mark, tx_cmsg.sockc.priority);
        let hops = tx_cmsg.hop_limit.unwrap_or_else(|| {
            if daddr.is_multicast() {
                inet6.mcast_hops()
            } else {
                inet6.unicast_hops(rt.hoplimit)
            }
        });
        match ipv6::ip6_output(
            &self.sk.net,
            &rt,
            skb,
            ipv6::Ip6Tx {
                nexthdr: proto,
                hop_limit: hops,
                tclass,
                flow_label: 0,
                mc_loop: inet6.flag(ip6f::MC_LOOP),
            },
        ) {
            Ok(()) => Ok(len),
            Err(KernelError::MessageTooLong) => {
                let e = KernelError::MessageTooLong;
                af_inet6::ipv6_local_error(&self.sk, inet6, e, rt.daddr, a.dport, err_mtu);
                Err(e)
            }
            Err(e) => {
                self.sk.net.mib.ip6.inc(IPSTATS_MIB_OUTDISCARDS);
                af_inet::send_err(e, inet6.flag(ip6f::RECVERR)).map_or(Ok(len), Err)
            }
        }
    }
}

impl ProtoOps for RawSock {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn sk(&self) -> &Sock {
        &self.sk
    }

    fn release(&self) {
        if let Some(Raw6 { inet6, .. }) = &self.v6 {
            inet6.release_mc(&self.sk.net);
        }
        raw_unhash_sk(self);
        self.sk.set_shutdown(SHUTDOWN_MASK);
        self.sk.rxq_purge();
        self.sk.purge_err();
        // Linux sk_common_release's sock_put: the last reference
        self.sk.free();
    }

    /// Linux `raw_bind` / `rawv6_bind`
    fn bind(&self, a: &[u8]) -> Result<(), KernelError> {
        let _g = self.lock_sock();
        if self.connected.load(Ordering::Acquire) {
            return Err(KernelError::InvalidArgument);
        }
        let (rcv_saddr, saddr, scope_id) = match &self.v6 {
            None => {
                if a.len() < af_inet::SIN_LEN {
                    return Err(KernelError::InvalidArgument);
                }
                let addr = Ipv4Addr::from_be_bytes([a[4], a[5], a[6], a[7]]);
                let ty = self.sk.net.fib.addr_type(addr);
                let ok = addr.is_unspecified()
                    || matches!(
                        ty,
                        RouteType::Local | RouteType::Multicast | RouteType::Broadcast
                    )
                    || self.inet.nonlocal_bind();
                if !ok {
                    return Err(KernelError::AddressNotAvailable);
                }
                let src = if matches!(ty, RouteType::Multicast | RouteType::Broadcast) {
                    IpAddr::unspec(Family::Inet)
                } else {
                    IpAddr::V4(addr)
                };
                (IpAddr::V4(addr), src, 0)
            }
            Some(Raw6 { inet6, .. }) => {
                let b = af_inet6::bind_check(
                    &self.sk,
                    &self.inet,
                    Some(inet6),
                    a,
                    af_inet6::Bind6Opts {
                        check_port: false,
                        allow_multicast: true,
                        v4_mapped: af_inet6::V4MappedBind::RejectAddrNotAvail,
                    },
                )?;
                (IpAddr::V6(b.addr), IpAddr::V6(b.saddr), b.scope_id)
            }
        };
        if scope_id != 0 {
            self.sk.set_bound_dev_if(scope_id);
        }
        self.inet.set_saddrs(rcv_saddr, saddr);
        Ok(())
    }

    /// Linux `ip4_datagram_connect` / `ip6_datagram_connect` (no port)
    fn connect(&self, a: &[u8], _nonblock: bool) -> Result<(), KernelError> {
        let _g = self.lock_sock();
        let (laddr, daddr, dport, new_bif) = match &self.v6 {
            None => {
                if af_inet::sa_family(a)? == AF_UNSPEC {
                    drop(_g);
                    self.disconnect();
                    return Ok(());
                }
                let (daddr, dport) = af_inet::sin_parse(a, false)?;
                let rt = self.route4(
                    daddr,
                    self.inet.get().saddr_v4(),
                    self.sk.bound_dev_if(),
                    self.inet.tos(),
                    self.sk.mark.load(Ordering::Relaxed),
                    self.proto_byte(),
                )?;
                (IpAddr::V4(rt.saddr), IpAddr::V4(rt.daddr), dport, None)
            }
            Some(v6) => {
                let Some(sa) = parse_sin6_or_unspec(a)? else {
                    drop(_g);
                    self.disconnect();
                    return Ok(());
                };
                if sa.addr.is_ipv4_mapped() {
                    return Err(KernelError::NetworkUnreachable);
                }
                let daddr = if sa.addr.is_unspecified() {
                    crate::net::inet6::ipv6::Ipv6Addr::LOOPBACK
                } else {
                    sa.addr
                };
                let new_bif =
                    af_inet6::connect_scope_dev(&self.sk, Some(&v6.inet6), daddr, sa.scope_id)?;
                let oif = af_inet6::connect_oif(&self.sk, &v6.inet6, daddr, new_bif);
                let mut k = self.sk.out_key(self.proto_byte(), 0, 0);
                k.tos = v6.inet6.tclass();
                let rt = ip6_route_output(
                    &self.sk.net,
                    &k.flow6(daddr, self.inet.get().saddr.to_v6_mapped(), oif),
                )?;
                (IpAddr::V6(rt.saddr), IpAddr::V6(daddr), sa.port, new_bif)
            }
        };
        if let Some(bif) = new_bif {
            self.sk.set_bound_dev_if(bif);
        }
        {
            let mut s = self.inet.addr.lock();
            if s.saddr.is_unspecified() {
                s.saddr = laddr;
            }
            if s.rcv_saddr.is_unspecified() {
                s.rcv_saddr = laddr;
            }
            s.daddr = daddr;
            s.dport = dport;
        }
        self.connected.store(true, Ordering::Release);
        Ok(())
    }

    fn getname(&self, peer: bool) -> Result<Vec<u8>, KernelError> {
        self.inet.getname(
            self.family,
            self.sk.bound_dev_if(),
            self.connected.load(Ordering::Acquire),
            peer,
        )
    }

    fn poll(&self) -> u16 {
        dgram::poll(&self.sk, !self.sk.rxq_is_empty())
    }

    fn ioctl(&self, cmd: u32, arg: u64) -> Result<i64, KernelError> {
        let v = match cmd {
            SIOCINQ => self.sk.rxq_inq(),
            SIOCOUTQ => 0,
            _ => return Err(KernelError::NotTty),
        };
        crate::uaccess::ioctl_read(arg, || Ok(v as i32))
    }

    fn inq(&self) -> usize {
        self.sk.rxq_inq()
    }

    fn shutdown(&self, how: i32) -> Result<(), KernelError> {
        self.sk.set_shutdown(shut_bits(how)?);
        if !self.connected.load(Ordering::Acquire) {
            return Err(KernelError::NotConnected);
        }
        Ok(())
    }

    fn setsockopt(&self, level: i32, opt: i32, v: OptIn) -> Option<Result<(), KernelError>> {
        if level == SOL_SOCKET {
            return None;
        }
        let inet = &self.inet;
        match &self.v6 {
            None => match level {
                SOL_RAW if opt != ICMP_FILTER => Some(Err(KernelError::NoProtocolOption)),
                SOL_RAW if self.num != u16::from(IPPROTO_ICMP) => {
                    Some(Err(KernelError::OperationNotSupported))
                }
                SOL_RAW => Some(v.bytes(4).map(|b| {
                    let mut f = self.filter.load(Ordering::Relaxed).to_ne_bytes();
                    f[..b.len()].copy_from_slice(&b);
                    self.filter.store(u32::from_ne_bytes(f), Ordering::Relaxed);
                })),
                SOL_IP => Some({
                    let _g = self.lock_sock();
                    inet.setsockopt(&self.sk, opt, v)
                }),
                _ => Some(Err(KernelError::NoProtocolOption)),
            },
            Some(v6) => match level {
                // Linux rawv6_setsockopt: its own options, at their own
                // level or among IPv6's
                SOL_RAW => Some(self.set_raw6(v6, level, opt, v)),
                SOL_IPV6 if matches!(opt, IPV6_HDRINCL | IPV6_CHECKSUM) => {
                    Some(self.set_raw6(v6, level, opt, v))
                }
                // Its port is its protocol (Linux inet_num), from the start
                SOL_IPV6 => Some({
                    let _g = self.lock_sock();
                    v6.inet6.setsockopt(&self.sk, inet, opt, v, true)
                }),
                SOL_ICMPV6 if opt == ICMPV6_FILTER => Some((|| {
                    if self.num != u16::from(NEXTHDR_ICMP) {
                        return Err(KernelError::OperationNotSupported);
                    }
                    let raw = v.bytes(32)?;
                    let mut f = [0u32; 8];
                    for (i, chunk) in raw.as_chunks::<4>().0.iter().take(8).enumerate() {
                        f[i] = u32::from_ne_bytes(*chunk);
                    }
                    *v6.icmp6_filter.lock() = f;
                    Ok(())
                })()),
                _ => Some(Err(KernelError::NoProtocolOption)),
            },
        }
    }

    fn getsockopt(&self, level: i32, opt: i32, _v: OptIn) -> Option<Result<OptOut, KernelError>> {
        if level == SOL_SOCKET {
            return None;
        }
        let inet = &self.inet;
        match &self.v6 {
            None => match level {
                SOL_RAW if opt != ICMP_FILTER => Some(Err(KernelError::NoProtocolOption)),
                SOL_RAW if self.num != u16::from(IPPROTO_ICMP) => {
                    Some(Err(KernelError::OperationNotSupported))
                }
                SOL_RAW => Some(Ok(OptOut::Bytes(
                    self.filter.load(Ordering::Relaxed).to_ne_bytes().to_vec(),
                ))),
                // Linux inet_num
                SOL_IP if opt == af_inet::IP_PROTOCOL => Some(Ok(OptOut::Int(i32::from(self.num)))),
                SOL_IP => Some(inet.getsockopt(opt)),
                _ => Some(Err(KernelError::OperationNotSupported)),
            },
            Some(v6) => match level {
                SOL_RAW => Some(self.get_raw6(v6, opt)),
                SOL_IPV6 if matches!(opt, IPV6_HDRINCL | IPV6_CHECKSUM) => {
                    Some(self.get_raw6(v6, opt))
                }
                SOL_IPV6 => {
                    let mtu = (opt == IPV6_MTU).then(|| self.mtu6()).flatten();
                    Some(v6.inet6.getsockopt(inet, opt, mtu))
                }
                SOL_ICMPV6 if opt == ICMPV6_FILTER => {
                    let f = *v6.icmp6_filter.lock();
                    let mut b = alloc::vec![0u8; 32];
                    for (i, w) in f.iter().enumerate() {
                        b[4 * i..4 * i + 4].copy_from_slice(&w.to_ne_bytes());
                    }
                    Some(Ok(OptOut::Bytes(b)))
                }
                _ => Some(Err(KernelError::NoProtocolOption)),
            },
        }
    }

    /// Linux `raw_sendmsg` / `rawv6_sendmsg`
    fn sendmsg(&self, m: &mut SendMsg<'_>, flags: i32) -> Result<usize, KernelError> {
        match &self.v6 {
            None => self.sendmsg4(&self.inet, m, flags),
            Some(v6) => self.sendmsg6(v6, m, flags),
        }
    }

    /// Linux `raw_recvmsg` / `rawv6_recvmsg`
    fn recvmsg(&self, m: &mut RecvMsg<'_>, flags: i32) -> Result<usize, KernelError> {
        if flags & MSG_OOB != 0 {
            return Err(KernelError::OperationNotSupported);
        }
        if flags & MSG_ERRQUEUE != 0 {
            return match &self.v6 {
                None => af_inet::ip_recv_error(&self.sk, &self.inet, m),
                Some(Raw6 { inet6, .. }) => {
                    crate::net::errqueue::recv_error(&self.sk, m, |rx, c| {
                        inet6.recv_cmsgs(c, rx);
                    })
                }
            };
        }
        let Some(d) = self.sk.rxq_recv(flags, true)? else {
            return Ok(0);
        };
        dgram::deliver(&self.sk, self.deliver_proto(), m, &d, flags)
    }
}

/// Chains of the global raw socket table (Linux `RAW_HTABLE_LOG`)
const RAW_HTABLE_LOG: u32 = 8;

crate::hadapter!(RawNode, RawSock, node);
crate::rcu_puts!(RawSock, rcu);

/// The data of the raw table's lock (Linux `raw_hashinfo.lock`): the
/// proof its holder writes the chains
///
/// # Invariants
/// One value exists, in [`RAW_TABLE`].
struct RawLocked(());

// SAFETY: one value exists (type invariant), reachable only through the
// table's lock
unsafe impl UniqueOwner for RawLocked {}

/// Raw sockets of every namespace and address family (`AF_INET` and
/// `AF_INET6`), hashed by namespace, family, and protocol (Linux
/// `struct raw_hashinfo`: hlist chains read under RCU, changed under the table
/// lock).
struct RawTable {
    hash: [RcuHList<RawNode, RawLocked>; 1 << RAW_HTABLE_LOG],
    lock: Spinlock<RawLocked>,
}

static RAW_TABLE: RawTable = RawTable {
    hash: [const { RcuHList::new() }; 1 << RAW_HTABLE_LOG],
    lock: Spinlock::new(RawLocked(())),
};

/// Family-aware hash slot: `hash_32` of the namespace's random mix, address
/// family, and protocol (Linux `raw_hashfunc`).
fn slot(net: &NetNamespace, family: Family, proto: u16) -> &'static RcuHList<RawNode, RawLocked> {
    let key = net.hash_mix ^ u32::from(proto) ^ (u32::from(family.as_u8()) << 16);
    &RAW_TABLE.hash[hash_32(key, RAW_HTABLE_LOG) as usize]
}

fn inuse_mib(family: Family) -> usize {
    match family {
        Family::Inet6 => INUSE_RAW6,
        Family::Inet | Family::Unspec => INUSE_RAW,
    }
}

/// `/proc/net/raw` of `net` (Linux `raw_seq_show` / `raw_sock_seq_show`):
/// its IPv4 raw sockets by chain, the protocol as the local port, addresses as
/// raw network-order hex, state ESTABLISHED (1) when connected, else
/// CLOSE (7); the pointer column 0 (kptr_restrict); generated under
/// RCU into a buffer that never grows.
pub fn proc_net_raw(
    net: &NetNamespace,
    m: &mut crate::fs::seq_file::SeqBuf,
) -> Result<(), KernelError> {
    use core::fmt::Write;
    let _ = writeln!(
        m,
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops"
    );
    let raw = |a: Ipv4Addr| u32::from_ne_bytes(a.to_be_bytes());
    let g = crate::sync::rcu::read_lock();
    for (i, head) in RAW_TABLE.hash.iter().enumerate() {
        for s in head
            .iter(&g)
            .filter(|s| s.sk.net.id == net.id && s.family == Family::Inet)
        {
            let a = s.inet.get();
            let st = if s.connected.load(Ordering::Acquire) {
                1
            } else {
                7
            };
            let _ = writeln!(
                m,
                "{:4}: {:08X}:{:04X} {:08X}:{:04X} {:02X} {:08X}:{:08X} {:02X}:{:08X} {:08X} {:5} {:8} {} {} {:016x} {}",
                i,
                raw(a.rcv_saddr_v4()),
                s.num,
                raw(a.daddr_v4()),
                0,
                st,
                0,
                s.sk.rmem(),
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
        }
    }
    Ok(())
}

/// `/proc/net/raw6` of `net` (Linux `raw6_seq_show`), generated under
/// RCU from `RAW_TABLE`.
pub fn proc_net_raw6(
    net: &NetNamespace,
    m: &mut crate::fs::seq_file::SeqBuf,
) -> Result<(), KernelError> {
    use core::fmt::Write;
    let _ = writeln!(
        m,
        "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops"
    );
    let g = crate::sync::rcu::read_lock();
    for (i, head) in RAW_TABLE.hash.iter().enumerate() {
        for s in head
            .iter(&g)
            .filter(|s| s.sk.net.id == net.id && s.family == Family::Inet6)
        {
            let a = s.inet.get();
            let (laddr, raddr) = (a.rcv_saddr.to_v6_mapped(), a.daddr.to_v6_mapped());
            let st_num: u8 = if s.connected.load(Ordering::Acquire) {
                1
            } else {
                7
            };
            let _ = write!(m, "{i:>4}: ");
            crate::net::inet6::proc::write_proc_sock_addr6(m, laddr);
            let _ = write!(m, ":{:04X} ", s.num);
            crate::net::inet6::proc::write_proc_sock_addr6(m, raddr);
            let _ = writeln!(
                m,
                ":0000 {:02X} 00000000:{:08X} 00:00000000 00000000 {:>5}        0 {} 2 0000000000000000 {}",
                st_num,
                s.sk.rmem(),
                s.sk.cred.euid,
                s.sk.ino.load(Ordering::Relaxed),
                s.sk.drops.load(Ordering::Relaxed),
            );
        }
    }
    Ok(())
}

/// As `inet_diag` shows a raw socket of either family (Linux
/// `inet_sk_diag_fill`, `raw_diag_get_info`).
fn diag_entry(s: &RawSock) -> InetDiagEntry<'_> {
    let a = s.inet.get();
    let rmem = s.sk.rmem();
    InetDiagEntry {
        state: if s.connected.load(Ordering::Acquire) {
            1
        } else {
            7
        },
        sport: s.num,
        saddr: a.rcv_saddr,
        daddr: a.daddr,
        bound_if: s.sk.bound_dev_if(),
        mark: s.sk.mark.load(Ordering::Relaxed),
        rqueue: rmem as u32,
        full: Some(FullSock {
            sk: &s.sk,
            inet: &s.inet,
            mem: SkMemInfo::of(&s.sk, rmem, 0),
            raw: Some(s.num as u8),
            tcp: None,
        }),
        ..InetDiagEntry::default()
    }
}

/// Walk the raw sockets of `net` and `family` from `pos` on, under RCU
/// (Linux `raw_diag_dump`).
fn walk_diag_family(
    net: &NetNamespace,
    family: Family,
    pos: &mut Pos,
    want: &InetWant,
    emit: &mut dyn FnMut(&InetDiagEntry<'_>) -> bool,
) {
    for head in RAW_TABLE.hash.iter().skip(pos.slot) {
        // A filter of 64 KiB may run for every socket
        crate::task::sched::cond_resched();
        let g = crate::sync::rcu::read_lock();
        let mine = head
            .iter(&g)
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

/// Walk IPv4 raw sockets of `net` from `pos` on, under RCU.
pub(crate) fn walk_diag(
    net: &NetNamespace,
    pos: &mut Pos,
    want: &InetWant,
    emit: &mut dyn FnMut(&InetDiagEntry<'_>) -> bool,
) {
    walk_diag_family(net, Family::Inet, pos, want, emit);
}

/// Walk IPv6 raw sockets of `net` from `pos` on, under RCU.
pub(crate) fn walk_diag6(
    net: &NetNamespace,
    pos: &mut Pos,
    want: &InetWant,
    emit: &mut dyn FnMut(&InetDiagEntry<'_>) -> bool,
) {
    walk_diag_family(net, Family::Inet6, pos, want, emit);
}

/// Run `f` on the first IPv4 socket of `proto` a packet from `raddr` to
/// `laddr` would reach (Linux `raw_diag_dump_one`: `raw_sock_get`).
pub(crate) fn diag_one(
    net: &NetNamespace,
    proto: u8,
    raddr: Ipv4Addr,
    laddr: Ipv4Addr,
    dif: u32,
    f: &mut dyn FnMut(&InetDiagEntry<'_>) -> Result<(), KernelError>,
) -> Option<Result<(), KernelError>> {
    let s = {
        let g = crate::sync::rcu::read_lock();
        let mut on = slot(net, Family::Inet, u16::from(proto))
            .iter_ref(&g)
            .filter(|s| {
                s.sk.net.id == net.id
                    && s.family == Family::Inet
                    && s.num == u16::from(proto)
                    && s.matches(IpAddr::V4(raddr), IpAddr::V4(laddr), dif)
            });
        on.next()?.get()
    };
    let e = diag_entry(&s);
    Some(f(&e))
}

/// Linux `raw_hash_sk`
fn raw_hash_sk(s: &Arc<RawSock>) {
    slot(&s.sk.net, s.family, s.num).add_head(s.clone(), &mut RAW_TABLE.lock.lock());
    s.sk.net.mib.inuse_add(inuse_mib(s.family), true);
}

/// Linux `raw_unhash_sk`: off its chain; the table's reference goes after
/// a grace period (Linux `SOCK_RCU_FREE`).
fn raw_unhash_sk(s: &RawSock) {
    let gone = slot(&s.sk.net, s.family, s.num).del_init(s, &mut RAW_TABLE.lock.lock());
    if let Some(g) = gone {
        s.sk.net.mib.inuse_add(inuse_mib(s.family), false);
        g.defer_put();
    }
}

/// Call `f` on each socket of `net` and `family` for `proto` matching the
/// addresses and device, under RCU (Linux `sk_for_each_rcu` + `raw_v4_match` /
/// `raw_v6_match`); returns whether any matched.
fn for_each_match(
    net: &NetNamespace,
    family: Family,
    proto: u8,
    raddr: IpAddr,
    laddr: IpAddr,
    dif: u32,
    mut f: impl FnMut(&RawSock),
) -> bool {
    let proto = u16::from(proto);
    let g = crate::sync::rcu::read_lock();
    let mut any = false;
    for s in slot(net, family, proto).iter_ref(&g) {
        if s.sk.net.id == net.id
            && s.family == family
            && s.num == proto
            && s.matches(raddr, laddr, dif)
        {
            any = true;
            f(&s);
        }
    }
    any
}

/// Give every matching IPv4 raw socket a copy of a packet for us (Linux
/// `raw_v4_input`; the skb starts at the transport header, the IP header is
/// marked). Returns whether any socket matched (even if it filtered the
/// packet or its buffer was full): then no protocol unreachable is sent.
pub fn raw_deliver(net: &NetNamespace, skb: &SkBuff) -> bool {
    let Some(nhoff) = skb.network_offset() else {
        return false;
    };
    let (saddr, daddr) = skb
        .v4()
        .map_or((Ipv4Addr(0), Ipv4Addr(0)), |m| (m.saddr, m.daddr));
    let dif = skb.dev.as_ref().map_or(0, |d| d.ifindex());
    let info = RxInfo::of(net, skb);
    let icmp = skb.ip_protocol == IPPROTO_ICMP;
    for_each_match(
        net,
        Family::Inet,
        skb.ip_protocol,
        IpAddr::V4(saddr),
        IpAddr::V4(daddr),
        dif,
        |s| {
            if icmp && skb.view().bytes(0).is_none_or(|[t]| s.filtered4(t)) {
                return;
            }
            // No clone, no delivery (Linux raw_v4_input: a failed
            // skb_clone(GFP_ATOMIC) skips the socket); the clone reads from
            // its IP header (Linux raw_rcv's skb_push)
            let Some(mut c) = skb.clone_arc_gfp(Gfp::ATOMIC) else {
                return;
            };
            let raw = Arc::get_mut(&mut c).expect("raw_deliver: unshared skb");
            if raw.unpull(nhoff).is_none() {
                return;
            }
            let _ = dgram::enqueue_arc(&s.sk, c, info, 0, 1);
        },
    )
}

/// Fan out a locally delivered IPv6 upper-layer payload to matching `AF_INET6`
/// `SOCK_RAW` sockets (`NetMeta::V6` and `ip_protocol` populated on `skb`,
/// Linux `raw6_local_deliver` / `rawv6_rcv`). Returns `true` if at least one
/// raw socket matched the packet.
pub fn raw6_rcv(net: &NetNamespace, skb: &SkBuff) -> bool {
    let Some(v6) = skb.v6() else {
        return false;
    };
    let (saddr, daddr) = (v6.saddr, v6.daddr);
    let dif = skb.dev.as_ref().map_or(0, |d| d.ifindex());
    let info = RxInfo::of(net, skb);
    let icmp6 = skb.ip_protocol == NEXTHDR_ICMP;
    for_each_match(
        net,
        Family::Inet6,
        skb.ip_protocol,
        IpAddr::V6(saddr),
        IpAddr::V6(daddr),
        dif,
        |s| {
            if icmp6
                && let Some([t]) = skb.view().bytes(0)
                && s.filtered6(t)
            {
                return;
            }
            let Some(c) = skb.clone_arc_gfp(Gfp::ATOMIC) else {
                return;
            };
            let _ = dgram::enqueue_arc(&s.sk, c, info, 0, 1);
        },
    )
}

/// An ICMP error about a packet of an IPv4 raw socket's protocol (Linux
/// `raw_icmp_error` + `raw_err`).
pub fn raw_err(net: &NetNamespace, e: &IcmpErr<'_>) {
    let (daddr, saddr) = (e.inner_daddr(), e.inner_saddr());
    for_each_match(
        net,
        Family::Inet,
        e.proto(),
        IpAddr::V4(daddr),
        IpAddr::V4(saddr),
        e.rx.ifindex,
        |s| err_one(s, e),
    );
}

/// An ICMPv6 error about a packet of an IPv6 raw socket's protocol
/// (Linux `raw6_icmp_error`).
pub fn raw6_err(net: &NetNamespace, e: &Icmp6Err<'_>) {
    for_each_match(
        net,
        Family::Inet6,
        e.proto,
        IpAddr::V6(e.inner_dst),
        IpAddr::V6(e.inner_src),
        e.ifindex,
        |s| err6_one(s, e),
    );
}

/// Linux `rawv6_err`: a socket hears of an error if it asked for them
/// or is connected, and then of the hard ones only
fn err6_one(s: &RawSock, e: &Icmp6Err<'_>) {
    let Some(Raw6 { inet6, .. }) = &s.v6 else {
        return;
    };
    let recverr = inet6.flag(ip6f::RECVERR);
    if !recverr && !s.connected.load(Ordering::Acquire) {
        return;
    }
    let hard = if e.toobig() {
        e.sk_update_pmtu(&s.sk);
        inet6.pmtudisc() == pmtu::DO
    } else {
        e.fatal
    };
    // The packet as the socket sent it: with its IPv6 header or without
    let payload = if s.inet.flag(ipf::HDRINCL) {
        e.inner
    } else {
        e.l4()
    };
    af_inet6::ipv6_icmp_error(&s.sk, inet6, e, 0, payload);
    if recverr || hard {
        s.sk.set_err(e.err);
    }
}

fn err_one(s: &RawSock, e: &IcmpErr<'_>) {
    if s.v6.is_some() {
        return;
    }
    let inet = &s.inet;
    inet.update_route(&s.sk, e);
    if e.redirect() {
        return;
    }
    let recverr = inet.flag(ipf::RECVERR);
    if !recverr && !s.connected.load(Ordering::Acquire) {
        return;
    }
    let (err, hard) = match (e.ty, e.code) {
        (icmp_type::SOURCE_QUENCH, _) => return,
        (icmp_type::PARAMETERPROB, _) => (KernelError::ProtocolError, true),
        (icmp_type::DEST_UNREACH, icmp::code::FRAG_NEEDED) => {
            (KernelError::MessageTooLong, inet.pmtudisc() != pmtu::DONT)
        }
        (icmp_type::DEST_UNREACH, c) if c <= icmp::code::MAX_UNREACH => icmp::unreach_err(c),
        _ => (KernelError::HostUnreachable, false),
    };
    if recverr {
        let payload = if inet.flag(ipf::HDRINCL) {
            e.inner
        } else {
            e.l4()
        };
        af_inet::ip_icmp_error(&s.sk, e, err, 0, payload);
    }
    if recverr || hard {
        s.sk.set_err(err);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bpf::classic::*;
    use crate::net::EtherType;
    use crate::net::core::filter::{Filter, jmp, stmt};
    use crate::net::core::skb::Ip4Meta;
    use crate::net::inet6::af_inet6::encode_sin6;
    use crate::net::inet6::ipv6::Ipv6Addr;
    use crate::net::socket::ProtoOps;

    fn make_v6_raw_skb(
        saddr: Ipv6Addr,
        daddr: Ipv6Addr,
        proto: u8,
        payload: &[u8],
    ) -> alloc::boxed::Box<SkBuff> {
        let mut skb = SkBuff::alloc(0, payload.len(), Gfp::KERNEL).unwrap();
        skb.put_slice(payload).unwrap();
        skb.ip_protocol = proto;
        skb.set_v6(Ip6Meta {
            saddr,
            daddr,
            hop_limit: 55,
            tclass: 0x28,
        });
        skb
    }

    fn make_v4_raw_skb(
        saddr: Ipv4Addr,
        daddr: Ipv4Addr,
        proto: u8,
        payload: &[u8],
    ) -> alloc::boxed::Box<SkBuff> {
        let total = IP_HLEN_MIN + payload.len();
        let mut skb = SkBuff::alloc(0, total, Gfp::KERNEL).unwrap();
        let hdr = skb.put(IP_HLEN_MIN).unwrap();
        hdr[0] = 0x45;
        hdr[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        hdr[8] = 64;
        hdr[9] = proto;
        hdr[12..16].copy_from_slice(&saddr.to_be_bytes());
        hdr[16..20].copy_from_slice(&daddr.to_be_bytes());
        skb.put_slice(payload).unwrap();
        skb.mark_network_header();
        skb.pull(IP_HLEN_MIN).unwrap();
        skb.ip_protocol = proto;
        *skb.v4_or_init() = Ip4Meta {
            saddr,
            daddr,
            ttl: 64,
            tos: 0,
            ..Default::default()
        };
        skb
    }

    /// `SO_ATTACH_FILTER` (`filter_trim_cap`) filters and trims incoming IPv6
    /// raw packets and receives `EtherType::Ipv6` (`0x86DD`) in `SKF_AD_PROTOCOL`.
    #[test]
    fn ipv6_raw_cbpf_filter_drop_pass_and_trim() {
        let net = NetNamespace::create(crate::ns::init_user_ns()).unwrap();
        let s = create_v6_in(net.clone(), 253).unwrap();

        // Filter: require SKF_AD_PROTOCOL == 0x86DD and byte[0] == 0xAA; if so,
        // trim to 4 bytes; otherwise drop (return 0).
        let prog = alloc::vec![
            stmt(LD | W | ABS, (SKF_AD_OFF + ad::PROTOCOL as i32) as u32),
            jmp(JMP | JEQ | K, u32::from(EtherType::Ipv6.to_be()), 0, 3),
            stmt(LD | B | ABS, 0),
            jmp(JMP | JEQ | K, 0xAA, 0, 1),
            stmt(RET | K, 4),
            stmt(RET | K, 0),
        ];
        s.sk.set_filter(Some(Arc::new(Filter::new(prog).unwrap())))
            .unwrap();

        let src = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
        let dst = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]);

        // Rejected packet (first byte 0x55): matched socket, dropped by cBPF,
        // nothing queued or charged to rmem.
        let drop_skb = make_v6_raw_skb(src, dst, 253, &[0x55, 1, 2, 3, 4, 5]);
        assert!(raw6_rcv(&net, &drop_skb));
        assert!(s.sk.rxq_is_empty());
        assert_eq!(s.sk.rmem(), 0);
        assert_eq!(s.sk.drops.load(Ordering::Relaxed), 0);

        // Accepted packet (first byte 0xAA): queued, trimmed to 4 bytes,
        // charged to rmem, stamped, and carries RxInfo metadata.
        let pass_skb = make_v6_raw_skb(src, dst, 253, &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        assert!(raw6_rcv(&net, &pass_skb));
        assert!(!s.sk.rxq_is_empty());
        assert_eq!(s.sk.rxq_inq(), 4);
        assert!(s.sk.rmem() >= pass_skb.truesize());

        let got =
            s.sk.rxq_recv(crate::net::msg::MSG_DONTWAIT, true)
                .unwrap()
                .unwrap();
        assert_eq!(got.len(), 4);
        let mut buf = [0u8; 4];
        assert!(got.view().copy_bits(0, &mut buf));
        assert_eq!(buf, [0xAA, 0xBB, 0xCC, 0xDD]);
        assert_eq!(s.sk.rmem(), 0);
        if let crate::net::core::skb::SkbCb::Inet(cb) = got.cb {
            assert_eq!(cb.info.saddr, IpAddr::V6(src));
            assert_eq!(cb.info.daddr, IpAddr::V6(dst));
            assert_eq!(cb.info.ttl, 55);
            assert_eq!(cb.info.tos, 0x28);
        } else {
            panic!("expected SkbCb::Inet");
        }

        s.release();
    }

    /// Dual-stack hashed lookup isolates IPv4 vs IPv6 raw sockets and separate
    /// network namespaces sharing the same protocol number.
    #[test]
    fn raw_dual_stack_and_netns_isolation() {
        let net_a = NetNamespace::create(crate::ns::init_user_ns()).unwrap();
        let net_b = NetNamespace::create(crate::ns::init_user_ns()).unwrap();
        let v4_a = create_v4_in(net_a.clone(), 253).unwrap();
        let v6_a = create_v6_in(net_a.clone(), 253).unwrap();
        let v6_b = create_v6_in(net_b.clone(), 253).unwrap();

        let src6 = Ipv6Addr::LOOPBACK;
        let dst6 = Ipv6Addr::LOOPBACK;
        let skb6 = make_v6_raw_skb(src6, dst6, 253, b"hello6");
        assert!(raw6_rcv(&net_a, &skb6));
        assert!(!v6_a.sk.rxq_is_empty());
        assert!(v4_a.sk.rxq_is_empty());
        assert!(v6_b.sk.rxq_is_empty());

        let src4 = Ipv4Addr::new(127, 0, 0, 1);
        let dst4 = Ipv4Addr::new(127, 0, 0, 1);
        let skb4 = make_v4_raw_skb(src4, dst4, 253, b"hello4");
        assert!(raw_deliver(&net_a, &skb4));
        assert!(!v4_a.sk.rxq_is_empty());
        assert_eq!(v4_a.sk.rxq_inq(), IP_HLEN_MIN + 6);
        assert!(v6_b.sk.rxq_is_empty());

        // /proc/net/raw shows only net_a's V4 socket; /proc/net/raw6 shows only net_a's V6 socket.
        let proc4 = alloc::string::String::from_utf8(
            crate::fs::seq_file::try_generate(|m| proc_net_raw(&net_a, m)).unwrap(),
        )
        .unwrap();
        let proc6 = alloc::string::String::from_utf8(
            crate::fs::seq_file::try_generate(|m| proc_net_raw6(&net_a, m)).unwrap(),
        )
        .unwrap();
        assert_eq!(proc4.lines().count(), 2);
        assert_eq!(proc6.lines().count(), 2);
        assert!(proc4.contains(":00FD"));
        assert!(proc6.contains(":00FD"));

        v4_a.release();
        v6_a.release();
        v6_b.release();
    }

    /// Zero-copy `Sock.rxq` charges `truesize` and enforces `SO_RCVBUF`
    /// overflow drops for IPv6 raw sockets.
    #[test]
    fn ipv6_raw_rxq_rmem_accounting_and_overflow() {
        let net = NetNamespace::create(crate::ns::init_user_ns()).unwrap();
        let s = create_v6_in(net.clone(), 253).unwrap();
        // Force smallest rcvbuf so the second packet overflows.
        s.sk.set_rcvbuf(0, false);

        let src = Ipv6Addr::LOOPBACK;
        let dst = Ipv6Addr::LOOPBACK;
        let big = alloc::vec![0x42u8; s.sk.rcvbuf() as usize + 128];
        let skb = make_v6_raw_skb(src, dst, 253, &big);

        // First packet admitted (rmem starts at 0 <= rcvbuf) and charges truesize.
        assert!(raw6_rcv(&net, &skb));
        let charged = s.sk.rmem();
        assert!(charged > s.sk.rcvbuf() as usize);
        assert_eq!(s.sk.drops.load(Ordering::Relaxed), 0);

        // Second packet dropped due to rmem > rcvbuf; drop counter increments.
        assert!(raw6_rcv(&net, &skb));
        assert_eq!(s.sk.rmem(), charged);
        assert_eq!(s.sk.drops.load(Ordering::Relaxed), 1);

        // Releasing clears the queue and uncharges rmem back to 0.
        s.release();
        assert_eq!(s.sk.rmem(), 0);
    }

    /// IPv6 raw sockets store addresses and protocol directly in `Inet.addr`,
    /// keep `saddr = ::` on multicast bind, and track `IPV6_CHECKSUM` atomically.
    #[test]
    fn ipv6_raw_uses_inet_addr_and_atomic_csum() {
        let net = crate::net::net_with_lo();
        let s = create_v6_in(net, i32::from(IPPROTO_ICMPV6)).unwrap();
        assert_eq!(s.inet.get().sport, u16::from(IPPROTO_ICMPV6));
        assert_eq!(s.v6.as_ref().unwrap().csum_offset(), Some(2));

        // Multicast bind sets rcv_saddr to multicast group and saddr to ::.
        let mcast = Ipv6Addr::from_segments([0xff02, 0, 0, 0, 0, 0, 0, 1]);
        let lo_if = s.sk.net.loopback().unwrap().ifindex();
        s.bind(&encode_sin6(mcast, 0, 0, lo_if)).unwrap();
        let a = s.inet.get();
        assert_eq!(a.rcv_saddr, IpAddr::V6(mcast));
        assert_eq!(a.saddr, IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        assert_eq!(s.sk.bound_dev_if(), lo_if);
        let got_name = parse_sin6(&s.getname(false).unwrap()).unwrap();
        assert_eq!(got_name.addr, mcast);
        assert_eq!(got_name.port, u16::from(IPPROTO_ICMPV6));
        assert_eq!(got_name.scope_id, lo_if);
        // Disconnect clears sk.bound_dev_if, addresses, sport, and unhashes from RAW_TABLE.
        s.connect(&[0u8; 2], false).unwrap();
        assert_eq!(s.sk.bound_dev_if(), 0);
        let cleared = parse_sin6(&s.getname(false).unwrap()).unwrap();
        assert_eq!(cleared.addr, Ipv6Addr::UNSPECIFIED);
        assert_eq!(cleared.port, 0);
        assert_eq!(cleared.scope_id, 0);
        assert!(!s.node.is_hashed());

        // IPV6_CHECKSUM set at SOL_RAW updates AtomicI32; negative disables.
        let m4 = crate::uaccess::UserMem::with(&4i32.to_ne_bytes(), 0);
        s.setsockopt(
            SOL_RAW,
            IPV6_CHECKSUM,
            OptIn {
                ptr: m4.addr(),
                len: 4,
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(s.v6.as_ref().unwrap().csum_offset(), Some(4));
        let m_off = crate::uaccess::UserMem::with(&(-1i32).to_ne_bytes(), 0);
        s.setsockopt(
            SOL_RAW,
            IPV6_CHECKSUM,
            OptIn {
                ptr: m_off.addr(),
                len: 4,
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(s.v6.as_ref().unwrap().csum_offset(), None);

        s.release();
    }

    /// IPv6 raw `bind` while connected, `IPV6_PKTINFO` local-address validation,
    /// `MSG_PROBE | MSG_CONFIRM`, `take_err()`, and `IPV6_DONTFRAG` + `IPV6_RECVERR`
    /// local error (both non-hdrincl and `IPV6_HDRINCL`).
    #[test]
    fn ipv6_raw_sendmsg_parity_and_bind_while_connected() {
        let _lo_guard = crate::net::core::dev::test_backlog_lock();
        let net = crate::net::net_with_lo();
        let s = create_v6_in(net, 253).unwrap();
        let dst = encode_sin6(Ipv6Addr::LOOPBACK, 0, 0, 0);

        let send = |data: &[u8], to: Option<Vec<u8>>, control: Vec<u8>, flags: i32| {
            let mut src = crate::fs::iov_iter::IovSource::kernel(data);
            let mut m = SendMsg {
                addr: to.as_deref(),
                data: crate::net::msg::Src::iter(&mut src),
                control,
            };
            s.sendmsg(&mut m, flags)
        };

        // IPV6_PKTINFO with non-local source rejected (EINVAL) unless FREEBIND.
        let foreign = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 77]);
        let mut pi = [0u8; 20];
        pi[0..16].copy_from_slice(&foreign.0);
        let mut cm = crate::net::msg::Cmsg::new(64);
        cm.put(SOL_IPV6, 50, &pi);
        assert_eq!(
            send(b"hello", Some(dst.clone()), cm.buf, 0),
            Err(KernelError::InvalidArgument)
        );

        // MSG_PROBE | MSG_CONFIRM with SO_MARK succeeds without queuing anything.
        let mut cm = crate::net::msg::Cmsg::new(64);
        cm.put(SOL_SOCKET, 36, &0x99u32.to_ne_bytes());
        assert_eq!(
            send(b"probe", Some(dst.clone()), cm.buf, MSG_PROBE | MSG_CONFIRM),
            Ok(5)
        );
        crate::net::core::dev::netif_rx_flush_local();
        assert!(s.sk.rxq_is_empty());

        // Pending socket error is returned and cleared by sendmsg6 (take_err).
        s.sk.set_err(KernelError::NetworkUnreachable);
        assert_eq!(
            send(b"x", Some(dst.clone()), Vec::new(), 0),
            Err(KernelError::NetworkUnreachable)
        );
        assert_eq!(s.sk.take_err(), None);

        // IPV6_DONTFRAG + IPV6_RECVERR on oversized payload -> EMSGSIZE + errqueue.
        s.v6.as_ref().unwrap().inet6.set_flag(ip6f::DONTFRAG, true);
        s.v6.as_ref().unwrap().inet6.set_flag(ip6f::RECVERR, true);
        let big = alloc::vec![0x55u8; 65500];
        assert_eq!(
            send(&big, Some(dst.clone()), Vec::new(), 0),
            Err(KernelError::MessageTooLong)
        );
        assert!(s.sk.err_pending());
        s.sk.purge_err();

        // Connected raw6 socket refuses bind() with EINVAL (Linux rawv6_bind).
        s.connect(&dst, false).unwrap();
        assert_eq!(s.bind(&dst), Err(KernelError::InvalidArgument));

        // Raw6 connect rejects IPv4-mapped addresses with ENETUNREACH.
        let v4_mapped = encode_sin6(
            Ipv6Addr::from_ipv4_mapped(Ipv4Addr::new(127, 0, 0, 1)),
            0,
            0,
            0,
        );
        assert_eq!(
            s.connect(&v4_mapped, false),
            Err(KernelError::NetworkUnreachable)
        );

        // IPV6_HDRINCL + MSG_PROBE | MSG_CONFIRM with zero-length payload
        // succeeds before the IPv6 header length check (Linux rawv6_sendmsg).
        s.inet.set_hdrincl(true);
        assert_eq!(
            send(&[], Some(dst.clone()), Vec::new(), MSG_PROBE | MSG_CONFIRM),
            Ok(0)
        );
        // Without MSG_CONFIRM, zero-length MSG_PROBE falls through to header check -> EINVAL.
        assert_eq!(
            send(&[], Some(dst), Vec::new(), MSG_PROBE),
            Err(KernelError::InvalidArgument)
        );

        s.release();
    }
}
