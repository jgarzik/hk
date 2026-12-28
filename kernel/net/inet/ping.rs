//! ICMP / ICMPv6 echo ("ping") sockets:
//! `socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)` and
//! `socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6)`
//! (Linux `net/ipv4/ping.c`, `net/ipv6/ping.c`).
//!
//! Creation is allowed only to tasks whose effective or supplementary group is
//! in `net.ipv4.ping_group_range` (default `"1 0"`: nobody, root included; no
//! `CAP_NET_RAW` bypass). The local "port" is the echo identifier: `bind` picks
//! it (`0` = next free from the per-namespace rover under `PING_TABLE.lock`),
//! the kernel writes it into every request, and echo replies are demultiplexed
//! by `(net, family, ident)` (plus bound address and device).
//! Both families share one family-aware RCU hash table (`PING_TABLE`) and
//! zero-copy delivery onto `Sock.rxq` (with `filter_trim_cap`, receive memory
//! accounting, and timestamps).
//!
//! ## Locking (thread context only)
//!
//! `Sock.lock` (sleeping owner, Linux `lock_sock`:
//! bind/connect/autobind/disconnect/setsockopt, socket calls only) -> `PING_TABLE.lock`
//! (spin, Linux `ping_table.lock`, one for every namespace and family:
//! identifier search and insert, removal, chain writes) -> `Inet.addr`;
//! `Sock.rxq` and `Sock.errq` are separate leaves. Receive
//! and error lookups walk a chain under RCU, take a reference to the match
//! under the guard and queue after dropping it. A socket's table reference is
//! released a grace period after it leaves (Linux `SOCK_RCU_FREE`), possibly
//! in `rcuc/N`: its drop takes no sleeping lock.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::mm::alloc::page_alloc::Gfp;
use crate::net::core::csum::{csum, finish};
use crate::net::core::dgram::{self, DeliverProto};
use crate::net::core::skb::SkBuff;
use crate::net::core::sock::{SHUTDOWN_MASK, SOL_SOCKET, Sock, sf};
use crate::net::inet::af_inet::{self, Inet, RxInfo, SOL_IP};
use crate::net::inet::icmp::{IcmpErr, icmp_type};
use crate::net::inet::ipv4::{self, IPPROTO_ICMP, Ipv4Addr, ip_checksum};
use crate::net::inet::route;
use crate::net::inet6::af_inet6::{
    self, IPV6_MTU, Inet6, SOL_IPV6, ip6f, parse_sin6, parse_sin6_or_unspec,
};
use crate::net::inet6::icmpv6::{ICMPV6_HLEN, Icmp6Err, ty as icmp6_ty};
use crate::net::inet6::ipv6::{
    self, IPV6_HLEN, IPV6_MIN_MTU, NEXTHDR_ICMP, pseudo_header_checksum,
};
use crate::net::inet6::route::{self as route6, ip6_route_output};
use crate::net::mib::IPSTATS_MIB_OUTDISCARDS;
use crate::net::msg::{MSG_CONFIRM, MSG_ERRQUEUE, MSG_OOB, MSG_PROBE, MSG_TRUNC, RecvMsg, SendMsg};
use crate::net::socket::{
    AF_INET, AF_INET6, AF_UNSPEC, OptIn, OptOut, ProtoOps, SOCK_DGRAM, shut_bits,
};
use crate::net::uapi::{Family, IPPROTO_ICMPV6, RouteType};
use crate::net::{IpAddr, NetNamespace};
use crate::sync::rcu::RcuPuts;
use crate::sync::{Spinlock, UniqueOwner};
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc_cyclic;
use crate::util::rcuhlist::{HNode, RcuHList};

/// ICMP / ICMPv6 echo header length (`struct icmphdr` / `struct icmp6hdr`).
const HDR: usize = 8;

/// Per-socket state protected by `self.sk.lock` (Linux `lock_sock`).
pub(crate) struct PingOp {
    hashed: bool,
}

/// A dual-stack family-aware ping socket (`AF_INET` or `AF_INET6`).
struct PingSock {
    sk: Sock,
    family: Family,
    /// Family-neutral IP options and authoritative address/identifier tuple
    /// (`inet.addr`, Spinlock leaf; Linux `inet_sock`).
    inet: Inet,
    /// IPv6 socket options and multicast memberships (`Some` iff `AF_INET6`).
    inet6: Option<Inet6>,
    /// State guarded by `self.sk.lock` (Linux `lock_sock`).
    op: crate::net::core::sock_lock::SockCell<PingOp>,
    connected: AtomicBool,
    me: Weak<PingSock>,
    /// Link on its identifier chain (Linux `sk_node`)
    node: HNode,
    /// Its table reference's release after a grace period (Linux
    /// `SOCK_RCU_FREE`'s rcu head)
    rcu: RcuPuts,
}

crate::sock_data!(PingSock, sk, op, PingOp);

/// Linux `ping_init_sock`: the effective group or a supplementary group
/// must be in `ping_group_range`.
fn group_ok(net: &NetNamespace) -> bool {
    let (lo, hi) = net.sysctl.ping_group();
    let ok = |g: crate::task::Gid| {
        let g = g.raw();
        lo <= g && g <= hi
    };
    crate::task::with_current_cred(|c| ok(c.egid) || c.groups.as_slice().iter().any(|&g| ok(g)))
}

/// `socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)`
pub fn create() -> Result<Arc<dyn ProtoOps>, KernelError> {
    let net = crate::net::current_net_ns();
    if !group_ok(&net) {
        return Err(KernelError::PermissionDenied);
    }
    Ok(create_v4_in(net)?)
}

fn create_v4_in(net: crate::net::NetRef) -> Result<Arc<PingSock>, KernelError> {
    // INET_PROTOSW_REUSE: identifiers are shared unless a socket clears
    // SO_REUSEADDR
    let sk = Sock::new(net, AF_INET, SOCK_DGRAM, i32::from(IPPROTO_ICMP));
    sk.set_flag(sf::REUSEADDR, true);
    try_arc_cyclic(|me| PingSock {
        sk,
        family: Family::Inet,
        inet: Inet::new(Family::Inet),
        inet6: None,
        op: crate::net::core::sock_lock::SockCell::new(PingOp { hashed: false }),
        connected: AtomicBool::new(false),
        me: me.clone(),
        node: HNode::new(),
        rcu: RcuPuts::new(),
    })
}

/// `socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6)`
pub fn create6() -> Result<Arc<dyn ProtoOps>, KernelError> {
    let net = crate::net::current_net_ns();
    if !group_ok(&net) {
        return Err(KernelError::PermissionDenied);
    }
    Ok(create_v6_in(net)?)
}

fn create_v6_in(net: crate::net::NetRef) -> Result<Arc<PingSock>, KernelError> {
    let inet6 = Inet6::new(&net);
    let sk = Sock::new(net, AF_INET6, SOCK_DGRAM, i32::from(IPPROTO_ICMPV6));
    // INET_PROTOSW_REUSE
    sk.set_flag(sf::REUSEADDR, true);
    try_arc_cyclic(|me| PingSock {
        sk,
        family: Family::Inet6,
        inet: Inet::new(Family::Inet6),
        inet6: Some(inet6),
        op: crate::net::core::sock_lock::SockCell::new(PingOp { hashed: false }),
        connected: AtomicBool::new(false),
        me: me.clone(),
        node: HNode::new(),
        rcu: RcuPuts::new(),
    })
}

impl PingSock {
    /// `IPV6_MTU`: the MTU of the way to the peer, none without one
    fn mtu6(&self) -> Option<u32> {
        if !self.connected.load(Ordering::Acquire) {
            return None;
        }
        let a = self.inet.get();
        let oif = self.sk.bound_dev_if();
        let k = self.sk.out_key(NEXTHDR_ICMP, 0, 0);
        ip6_route_output(
            &self.sk.net,
            &k.flow6(a.daddr.to_v6_mapped(), a.saddr.to_v6_mapped(), oif),
        )
        .ok()
        .map(|rt| rt.mtu)
    }

    fn arc(&self) -> Arc<PingSock> {
        self.me.upgrade().expect("ping socket alive")
    }

    fn deliver_proto(&self) -> DeliverProto<'_> {
        match &self.inet6 {
            None => DeliverProto::V4(&self.inet),
            Some(inet6) => DeliverProto::V6(inet6),
        }
    }

    fn ident(&self) -> u16 {
        self.inet.get().sport
    }

    fn set_ident(&self, id: u16) {
        self.inet.addr.lock().sport = id;
    }

    /// Claim echo identifier `ident` (`0` = pick); caller holds `op`.
    fn get_port(&self, op: &mut PingOp, ident: u16) -> Result<u16, KernelError> {
        let id = ping_get_port(&self.arc(), ident)?;
        op.hashed = true;
        Ok(id)
    }

    fn lock_sock(
        &self,
    ) -> crate::net::core::sock_lock::SockGuard<'_, PingOp, crate::net::core::sock_lock::NoHooks>
    {
        crate::net::core::sock_lock::lock_data(self, &crate::net::core::sock_lock::NoHooks)
    }

    /// Linux `inet_autobind` (`EAGAIN` when no identifier is free).
    fn autobind(&self) -> Result<(), KernelError> {
        let mut g = self.lock_sock();
        self.autobind_locked(&mut g)
    }

    /// `autobind` with `op` held.
    fn autobind_locked(&self, op: &mut PingOp) -> Result<(), KernelError> {
        if self.ident() != 0 {
            return Ok(());
        }
        let id = self.get_port(op, 0).map_err(|_| KernelError::WouldBlock)?;
        self.set_ident(id);
        Ok(())
    }

    fn unhash_locked(&self, op: &mut PingOp) {
        if core::mem::take(&mut op.hashed) {
            ping_unhash(self, self.ident());
        }
    }

    /// Linux `__udp_disconnect` (ping uses it too).
    fn disconnect(&self) {
        let mut g = self.lock_sock();
        self.connected.store(false, Ordering::Release);
        self.sk.set_bound_dev_if(0);
        let unspec = IpAddr::unspec(self.family);
        let unhash = {
            let mut a = self.inet.addr.lock();
            a.daddr = unspec;
            a.dport = 0;
            if !a.addr_lock {
                a.rcv_saddr = unspec;
                a.saddr = unspec;
            }
            !a.port_lock
        };
        if unhash {
            self.unhash_locked(&mut g);
            self.inet.addr.lock().sport = 0;
        }
    }

    /// IPv4 output route checked for broadcast permission.
    fn route4(
        &self,
        inet: &Inet,
        daddr: Ipv4Addr,
        saddr: Ipv4Addr,
        oif: u32,
        tos: u8,
        mark: u32,
    ) -> Result<route::Rtable, KernelError> {
        let proto = u8::try_from(self.sk.protocol).unwrap_or(0);
        let mut k = self.sk.out_key(proto, 0, 0);
        (k.tos, k.mark) = (tos & 0xfc, mark);
        k.anysrc = inet.anysrc();
        let rt = route::output_key(&self.sk.net, daddr, saddr, oif, &k)
            .inspect_err(|e| self.sk.net.mib.route_err(e))?;
        if rt.rtype == RouteType::Broadcast && !self.sk.flag(sf::BROADCAST) {
            return Err(KernelError::PermissionDenied);
        }
        Ok(rt)
    }

    /// Destination of an IPv4 send (Linux `ping_v4_sendmsg`; no port).
    fn dest4(&self, inet: &Inet, m: &SendMsg<'_>) -> Result<Ipv4Addr, KernelError> {
        match &m.addr {
            Some(a) => Ok(af_inet::sin_parse(a, false)?.0),
            None if self.connected.load(Ordering::Acquire) => Ok(inet.get().daddr_v4()),
            None => Err(KernelError::DestAddrRequired),
        }
    }

    /// Build IPv4 echo request: the user's type/code/sequence, our identifier,
    /// a fresh checksum.
    fn build4(&self, user: &[u8], ident: u16) -> Result<alloc::boxed::Box<SkBuff>, KernelError> {
        let mut skb =
            SkBuff::alloc_tx(user.len(), Gfp::KERNEL).ok_or(KernelError::NoBufferSpace)?;
        skb.put_slice(user).ok_or(KernelError::NoBufferSpace)?;
        let h = skb.head_mut().ok_or(KernelError::NoBufferSpace)?;
        h[2] = 0;
        h[3] = 0;
        h[4..6].copy_from_slice(&ident.to_be_bytes());
        let c = ip_checksum(h);
        h[2..4].copy_from_slice(&c.to_be_bytes());
        Ok(skb)
    }

    /// Validate echo request header for `family` (Linux `ping_common_sendmsg`
    /// + `ping_supported`: non-echo type or nonzero code is `EINVAL`).
    fn check_echo_req(family: Family, hdr: &[u8]) -> Result<(), KernelError> {
        let want = match family {
            Family::Inet6 => icmp6_ty::ECHO_REQUEST,
            Family::Inet | Family::Unspec => icmp_type::ECHO,
        };
        if hdr.len() < HDR || hdr[0] != want || hdr[1] != 0 {
            return Err(KernelError::InvalidArgument);
        }
        Ok(())
    }

    fn sendmsg4(&self, inet: &Inet, m: &mut SendMsg<'_>, flags: i32) -> Result<usize, KernelError> {
        self.autobind()?;
        let len = m.data.len();
        if len > 0xffff {
            return Err(KernelError::MessageTooLong);
        }
        if len < HDR {
            return Err(KernelError::InvalidArgument);
        }
        if flags & MSG_OOB != 0 {
            return Err(KernelError::OperationNotSupported);
        }
        let user = m.data.take(len)?;
        Self::check_echo_req(Family::Inet, &user)?;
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
        let opt = c.opt(inet, daddr);
        let hop = ipv4::TxOpt::first_hop(&opt, daddr);
        let tos = c.tos.unwrap_or_else(|| inet.tos());
        let rt = self.route4(inet, hop, saddr, oif, tos, c.sockc.mark)?;
        if flags & MSG_PROBE != 0 {
            if flags & MSG_CONFIRM != 0 {
                route::confirm_neigh(&rt, hop);
            }
            return Ok(len);
        }
        if let Some(e) = self.sk.take_err() {
            return Err(e);
        }
        let mut skb = self
            .build4(&user, a.sport)
            .inspect_err(|_| self.sk.net.mib.out_discard())?;
        {
            let m = skb.v4_or_init();
            m.saddr = rt.saddr;
            m.daddr = rt.daddr;
        }
        (skb.mark, skb.priority) = (c.sockc.mark, c.sockc.priority);
        let mut p = inet.params();
        p.tos = c.tos.unwrap_or(p.tos);
        p.ttl = c.ttl.unwrap_or(p.ttl);
        p.confirm = flags & MSG_CONFIRM != 0;
        p.opt = opt;
        let mtu = p.err_mtu(p.mtu(&rt));
        match ipv4::ip_send_rt(&self.sk.net, &rt, skb, IPPROTO_ICMP, p) {
            Err(KernelError::MessageTooLong) => {
                let e = KernelError::MessageTooLong;
                af_inet::ip_local_error(&self.sk, inet, e, rt.daddr, a.dport, mtu);
                Err(e)
            }
            r => r
                .inspect_err(|_| self.sk.net.mib.out_discard())
                .map(|()| len),
        }
    }

    fn sendmsg6(
        &self,
        inet6: &Inet6,
        m: &mut SendMsg<'_>,
        flags: i32,
    ) -> Result<usize, KernelError> {
        self.autobind()?;
        let len = m.data.len();
        if len > 0xffff {
            return Err(KernelError::MessageTooLong);
        }
        if len < ICMPV6_HLEN {
            return Err(KernelError::InvalidArgument);
        }
        if flags & MSG_OOB != 0 {
            return Err(KernelError::OperationNotSupported);
        }
        let mut payload = m.data.take(len)?;
        Self::check_echo_req(Family::Inet6, &payload)?;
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
        if daddr_raw.is_ipv4_mapped() {
            return Err(KernelError::InvalidArgument);
        }
        let daddr = if daddr_raw.is_unspecified() {
            crate::net::inet6::ipv6::Ipv6Addr::LOOPBACK
        } else {
            daddr_raw
        };
        let base_oif = af_inet6::send_oif(&self.sk, daddr, dscope)?;
        let tx_cmsg = af_inet6::tx_cmsgs(&self.sk, &self.inet, &m.control, base_oif)?;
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

        let a = self.inet.get();
        let (ident, laddr) = (a.sport, a.saddr.to_v6_mapped());
        let tclass = tx_cmsg.tclass.unwrap_or_else(|| inet6.tclass());
        let mut k = self.sk.out_key(NEXTHDR_ICMP, 0, 0);
        (k.tos, k.mark) = (tclass, tx_cmsg.sockc.mark);
        let rt = ip6_route_output(
            &self.sk.net,
            &k.flow6(daddr, tx_cmsg.saddr.unwrap_or(laddr), oif),
        )?;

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

        payload[2..4].fill(0);
        payload[4..6].copy_from_slice(&ident.to_be_bytes());
        let init = pseudo_header_checksum(rt.saddr, daddr, NEXTHDR_ICMP, len as u32);
        let ck = finish(init, csum(&payload));
        payload[2..4].copy_from_slice(&ck.to_be_bytes());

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
        self.sk.net.mib.icmp6_out_count(icmp6_ty::ECHO_REQUEST);
        match ipv6::ip6_output(
            &self.sk.net,
            &rt,
            skb,
            ipv6::Ip6Tx {
                nexthdr: NEXTHDR_ICMP,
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

/// IPv4 bind address check (Linux `ping_check_bind_addr`): `EINVAL` if short,
/// `EAFNOSUPPORT` unless `AF_INET` (or `AF_UNSPEC` with `INADDR_ANY`),
/// `EADDRNOTAVAIL` for multicast, broadcast or non-local addresses.
fn check_bind_addr4(sk: &Sock, inet: &Inet, a: &[u8]) -> Result<(Ipv4Addr, u16), KernelError> {
    if a.len() < af_inet::SIN_LEN {
        return Err(KernelError::InvalidArgument);
    }
    let fam = af_inet::sa_family(a)?;
    let (addr, port) = af_inet::sin_parse(a, true)?;
    if fam == AF_UNSPEC && !addr.is_unspecified() {
        return Err(KernelError::AddressFamilyNotSupported);
    }
    if addr.is_unspecified() {
        return Ok((addr, port));
    }
    match sk.net.fib.addr_type(addr) {
        RouteType::Multicast | RouteType::Broadcast => Err(KernelError::AddressNotAvailable),
        RouteType::Local => Ok((addr, port)),
        _ if inet.nonlocal_bind() => Ok((addr, port)),
        _ => Err(KernelError::AddressNotAvailable),
    }
}

impl ProtoOps for PingSock {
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
        {
            let mut g = self.lock_sock();
            self.unhash_locked(&mut g);
        }
        self.sk.set_shutdown(SHUTDOWN_MASK);
        self.sk.rxq_purge();
        self.sk.purge_err();
        // Linux sk_common_release's sock_put: the last reference
        self.sk.free();
    }

    /// Linux `ping_bind`
    fn bind(&self, a: &[u8]) -> Result<(), KernelError> {
        let (rcv_saddr, saddr, ident, scope_id) = match &self.inet6 {
            None => {
                let (addr, ident) = check_bind_addr4(&self.sk, &self.inet, a)?;
                (IpAddr::V4(addr), IpAddr::V4(addr), ident, 0)
            }
            Some(inet6) => {
                let b = af_inet6::bind_check(
                    &self.sk,
                    &self.inet,
                    Some(inet6),
                    a,
                    af_inet6::Bind6Opts {
                        check_port: false,
                        allow_multicast: false,
                        v4_mapped: af_inet6::V4MappedBind::RejectInvalid,
                    },
                )?;
                (IpAddr::V6(b.addr), IpAddr::V6(b.saddr), b.port, b.scope_id)
            }
        };
        let mut g = self.lock_sock();
        if self.inet.get().sport != 0 {
            return Err(KernelError::InvalidArgument);
        }
        let old_bif = self.sk.bound_dev_if();
        if scope_id != 0 {
            self.sk.set_bound_dev_if(scope_id);
        }
        // Address before the identifier table entry (Linux inet_bind)
        self.inet.set_saddrs(rcv_saddr, saddr);
        let id = match self.get_port(&mut g, ident) {
            Ok(id) => id,
            Err(e) => {
                let u = IpAddr::unspec(self.family);
                self.inet.set_saddrs(u, u);
                if scope_id != 0 {
                    self.sk.set_bound_dev_if(old_bif);
                }
                return Err(e);
            }
        };
        {
            let mut s = self.inet.addr.lock();
            s.sport = id;
            s.daddr = IpAddr::unspec(self.family);
            s.dport = 0;
            s.addr_lock = !rcv_saddr.is_unspecified();
            s.port_lock = ident != 0;
        }
        self.connected.store(false, Ordering::Release);
        Ok(())
    }

    /// Linux `inet_dgram_connect` + `__ip4_datagram_connect` / `ip6_datagram_connect`
    fn connect(&self, a: &[u8], _nonblock: bool) -> Result<(), KernelError> {
        let mut g = self.lock_sock();
        let (laddr, daddr, dport, new_bif) = match &self.inet6 {
            None => {
                if af_inet::sa_family(a)? == AF_UNSPEC {
                    drop(g);
                    self.disconnect();
                    return Ok(());
                }
                let (daddr, dport) = af_inet::sin_parse(a, false)?;
                self.autobind_locked(&mut g)?;
                let rt = self.route4(
                    &self.inet,
                    daddr,
                    self.inet.get().saddr_v4(),
                    self.sk.bound_dev_if(),
                    self.inet.tos(),
                    self.sk.mark.load(Ordering::Relaxed),
                )?;
                (IpAddr::V4(rt.saddr), IpAddr::V4(rt.daddr), dport, None)
            }
            Some(inet6) => {
                let Some(sa) = parse_sin6_or_unspec(a)? else {
                    drop(g);
                    self.disconnect();
                    return Ok(());
                };
                if sa.addr.is_ipv4_mapped() {
                    return Err(KernelError::InvalidArgument);
                }
                let daddr = if sa.addr.is_unspecified() {
                    crate::net::inet6::ipv6::Ipv6Addr::LOOPBACK
                } else {
                    sa.addr
                };
                let new_bif =
                    af_inet6::connect_scope_dev(&self.sk, Some(inet6), daddr, sa.scope_id)?;
                self.autobind_locked(&mut g)?;
                let oif = af_inet6::connect_oif(&self.sk, inet6, daddr, new_bif);
                let mut k = self.sk.out_key(NEXTHDR_ICMP, 0, 0);
                k.tos = inet6.tclass();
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
        match &self.inet6 {
            None => match level {
                SOL_IP => Some({
                    let _g = self.lock_sock();
                    inet.setsockopt(&self.sk, opt, v)
                }),
                _ => Some(Err(KernelError::NoProtocolOption)),
            },
            // Linux ipv6_setsockopt: SOL_IP is ip_setsockopt's
            Some(inet6) => match level {
                SOL_IP => Some({
                    let _g = self.lock_sock();
                    inet.setsockopt(&self.sk, opt, v)
                }),
                SOL_IPV6 => Some({
                    let _g = self.lock_sock();
                    let num = self.inet.get().sport != 0;
                    inet6.setsockopt(&self.sk, inet, opt, v, num)
                }),
                _ => Some(Err(KernelError::NoProtocolOption)),
            },
        }
    }

    fn getsockopt(&self, level: i32, opt: i32, _v: OptIn) -> Option<Result<OptOut, KernelError>> {
        if level == SOL_SOCKET {
            return None;
        }
        let inet = &self.inet;
        match &self.inet6 {
            None => match level {
                SOL_IP => Some(inet.getsockopt(opt)),
                _ => Some(Err(KernelError::OperationNotSupported)),
            },
            Some(inet6) => match level {
                SOL_IP => Some(inet.getsockopt(opt)),
                SOL_IPV6 => {
                    let mtu = (opt == IPV6_MTU).then(|| self.mtu6()).flatten();
                    Some(inet6.getsockopt(inet, opt, mtu))
                }
                _ => Some(Err(KernelError::NoProtocolOption)),
            },
        }
    }

    /// Linux `ping_v4_sendmsg` / `ping_v6_sendmsg`
    fn sendmsg(&self, m: &mut SendMsg<'_>, flags: i32) -> Result<usize, KernelError> {
        match &self.inet6 {
            None => self.sendmsg4(&self.inet, m, flags),
            Some(inet6) => self.sendmsg6(inet6, m, flags),
        }
    }

    /// Linux `ping_recvmsg`: ICMP/ICMPv6 header + payload, source address
    /// with port 0.
    fn recvmsg(&self, m: &mut RecvMsg<'_>, flags: i32) -> Result<usize, KernelError> {
        if flags & MSG_OOB != 0 {
            return Err(KernelError::OperationNotSupported);
        }
        if flags & MSG_ERRQUEUE != 0 {
            return match &self.inet6 {
                None => af_inet::ip_recv_error(&self.sk, &self.inet, m),
                Some(inet6) => crate::net::errqueue::recv_error(&self.sk, m, |rx, c| {
                    inet6.recv_cmsgs(c, rx);
                }),
            };
        }
        let Some(d) = self.sk.rxq_recv(flags, true)? else {
            return Ok(0);
        };
        // Linux ping_recvmsg returns what it copied for IPv4, MSG_TRUNC or not;
        // for IPv6 preserve MSG_TRUNC length reporting.
        let deliver_flags = match self.family {
            Family::Inet6 => flags,
            Family::Inet | Family::Unspec => flags & !MSG_TRUNC,
        };
        dgram::deliver(&self.sk, self.deliver_proto(), m, &d, deliver_flags)
    }
}

/// Chains of the global identifier table (Linux `PING_HTABLE_SIZE`).
const PING_HTABLE_SIZE: usize = 64;

crate::hadapter!(PingNode, PingSock, node);
crate::rcu_puts!(PingSock, rcu);

/// The data of the ping table's lock (Linux `ping_table.lock`): the proof
/// its holder writes the chains.
///
/// # Invariants
/// One value exists, in [`PING_TABLE`].
pub struct PingLocked(());

// SAFETY: one value exists (type invariant), reachable only through the
// table's lock
unsafe impl UniqueOwner for PingLocked {}

/// Bound ping sockets of every namespace and address family (`AF_INET` and
/// `AF_INET6`), hashed by echo identifier, family, and namespace (Linux
/// `struct ping_table`: hlist chains read under RCU, changed under the table
/// lock).
struct PingTable {
    hash: [RcuHList<PingNode, PingLocked>; PING_HTABLE_SIZE],
    /// Linux `ping_table.lock`: an identifier search and the insert it
    /// decides are one step; removals too.
    lock: Spinlock<PingLocked>,
}

static PING_TABLE: PingTable = PingTable {
    hash: [const { RcuHList::new() }; PING_HTABLE_SIZE],
    lock: Spinlock::new(PingLocked(())),
};

/// A namespace's part of the ping table (Linux `net->ipv4.ping_port_rover`).
pub struct PingNet {
    /// Last identifier handed out, protected by `PING_TABLE.lock`.
    rover: crate::sync::LockedBy<u16, PingLocked>,
}

impl Default for PingNet {
    fn default() -> Self {
        Self {
            rover: crate::sync::LockedBy::new(0),
        }
    }
}

/// `/proc/net/icmp` of `net` (Linux `ping_v4_seq_show` /
/// `ping_v4_format_sock`): its bound IPv4 ping sockets by chain, the echo
/// identifier as the local port, addresses as raw network-order hex,
/// state ESTABLISHED (1) when connected, else CLOSE (7), lines padded
/// to 127 columns; the pointer column 0 (kptr_restrict); generated
/// under RCU into a buffer that never grows.
pub fn proc_net_icmp(
    net: &NetNamespace,
    m: &mut crate::fs::seq_file::SeqBuf,
) -> Result<(), KernelError> {
    use core::fmt::Write;
    m.setwidth(127);
    let _ = write!(
        m,
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops"
    );
    m.pad('\n');
    let raw = |a: crate::net::Ipv4Addr| u32::from_ne_bytes(a.to_be_bytes());
    let g = crate::sync::rcu::read_lock();
    for (i, head) in PING_TABLE.hash.iter().enumerate() {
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
            m.setwidth(127);
            let _ = write!(
                m,
                "{:5}: {:08X}:{:04X} {:08X}:{:04X} {:02X} {:08X}:{:08X} {:02X}:{:08X} {:08X} {:5} {:8} {} {} {:016x} {}",
                i,
                raw(a.rcv_saddr_v4()),
                a.sport,
                raw(a.daddr_v4()),
                a.dport,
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
            m.pad('\n');
        }
    }
    Ok(())
}

/// Family-aware `ping_hashslot`: the identifier plus the namespace's random
/// mix and address family.
fn slot(net: &NetNamespace, family: Family, ident: u16) -> &'static RcuHList<PingNode, PingLocked> {
    let mix = (net.hash_mix as usize).wrapping_add(usize::from(family.as_u8()));
    &PING_TABLE.hash[usize::from(ident).wrapping_add(mix) % PING_HTABLE_SIZE]
}

/// Some socket of `(net, family)` other than `s` on its chain holds `ident`
/// and they may not share it (shared only when both set `SO_REUSEADDR`).
fn busy(
    o: &PingLocked,
    net: &NetNamespace,
    family: Family,
    ident: u16,
    s: Option<&PingSock>,
) -> bool {
    slot(net, family, ident).iter_locked(o).any(|x| {
        let mine = s.is_some_and(|s| core::ptr::eq(x.item(), s));
        let shared = s.is_some_and(|s| s.sk.flag(sf::REUSEADDR) && x.sk.flag(sf::REUSEADDR));
        x.sk.net.id == net.id && x.family == family && !mine && x.ident() == ident && !shared
    })
}

/// Hash `s` under `ident` (`0` = the next unused one after its namespace's
/// rover) and set it as its identifier, all under the table lock (Linux
/// `ping_get_port`); `EADDRINUSE` if taken or none is free.
fn ping_get_port(s: &Arc<PingSock>, ident: u16) -> Result<u16, KernelError> {
    let net = &*s.sk.net;
    let family = s.family;
    let mut o = PING_TABLE.lock.lock();
    let id = if ident == 0 {
        let start = *net.ping.rover.access(&o);
        let id = (1..=u16::MAX)
            .map(|i| start.wrapping_add(i))
            .find(|&p| p != 0 && !busy(&o, net, family, p, None))
            .ok_or(KernelError::AddressInUse)?;
        *net.ping.rover.access_mut(&mut o) = id;
        id
    } else {
        if busy(&o, net, family, ident, Some(s)) {
            return Err(KernelError::AddressInUse);
        }
        ident
    };
    s.set_ident(id);
    if !s.node.is_hashed() {
        slot(net, family, id).add_head(s.clone(), &mut o);
    }
    Ok(id)
}

/// Linux `ping_unhash`: off its chain; the table's reference goes after
/// a grace period (Linux `SOCK_RCU_FREE`).
fn ping_unhash(s: &PingSock, ident: u16) {
    let gone = slot(&s.sk.net, s.family, ident).del_init(s, &mut PING_TABLE.lock.lock());
    if let Some(g) = gone {
        g.defer_put();
    }
}

/// Socket of `(net, family)` for identifier `ident` of a packet to `daddr`
/// received on `dif` (Linux `ping_lookup`: the first match, under RCU), with
/// a reference taken under the guard (`sock_hold`). Who sent the packet
/// plays no part, connected socket or not: a reply may come from another
/// address than the request went to, an error from a router on the way.
fn ping_lookup(
    net: &NetNamespace,
    family: Family,
    ident: u16,
    daddr: IpAddr,
    dif: u32,
) -> Option<Arc<PingSock>> {
    let g = crate::sync::rcu::read_lock();
    let s = slot(net, family, ident).iter_ref(&g).find(|s| {
        if s.sk.net.id != net.id || s.family != family {
            return false;
        }
        let dev = s.sk.bound_dev_if();
        if dev != 0 && dev != dif {
            return false;
        }
        let a = s.inet.get();
        if a.sport == 0 || a.sport != ident {
            return false;
        }
        if !a.rcv_saddr.is_unspecified() && a.rcv_saddr != daddr {
            return false;
        }
        true
    })?;
    Some(s.get())
}

/// Shared IPv4/IPv6 echo-reply delivery onto `Sock.rxq` (Linux
/// `ping_rcv` -> `ping_queue_rcv_skb` -> `sock_queue_rcv_skb`).
fn ping_rcv_common(net: &NetNamespace, family: Family, skb: &SkBuff) {
    if skb.len() < HDR {
        return;
    }
    let Some(ident) = skb.view().be16(4) else {
        return;
    };
    let daddr = match family {
        Family::Inet => IpAddr::V4(skb.v4().map_or(Ipv4Addr(0), |m| m.daddr)),
        Family::Inet6 => {
            let Some(m) = skb.v6() else {
                return;
            };
            IpAddr::V6(m.daddr)
        }
        Family::Unspec => return,
    };
    let dif = skb.dev.as_ref().map_or(0, |d| d.ifindex());
    let Some(s) = ping_lookup(net, family, ident, daddr, dif) else {
        return;
    };
    let info = RxInfo::of(net, skb);
    // A clone that cannot be allocated drops the reply (Linux ping_rcv:
    // skb_clone(GFP_ATOMIC) failure)
    if let Some(c) = skb.clone_arc_gfp(Gfp::ATOMIC) {
        let _ = dgram::enqueue_arc(&s.sk, c, info, 0, 1);
    }
}

/// An ICMPv4 echo reply arrived (Linux `ping_rcv`; the skb starts at the ICMP
/// message).
pub fn ping_rcv(net: &NetNamespace, skb: &SkBuff) {
    ping_rcv_common(net, Family::Inet, skb);
}

/// An ICMPv6 echo reply arrived (`skb` starts at `Icmp6Hdr`, with `NetMeta::V6`
/// populated by `ipv6_rcv`).
pub fn ping6_rcv(net: &NetNamespace, skb: &SkBuff) {
    ping_rcv_common(net, Family::Inet6, skb);
}

/// An ICMPv4 error about one of our echo requests (Linux `ping_err`).
pub fn ping_err(net: &NetNamespace, e: &IcmpErr<'_>) {
    let l4 = e.l4();
    if l4[0] != icmp_type::ECHO || l4[1] != 0 {
        return;
    }
    let ident = u16::from_be_bytes([l4[4], l4[5]]);
    let to = IpAddr::V4(e.rx.daddr_v4());
    let Some(s) = ping_lookup(net, Family::Inet, ident, to, e.rx.ifindex) else {
        return;
    };
    if s.inet6.is_some() {
        return;
    }
    let inet = &s.inet;
    inet.update_route(&s.sk, e);
    // Source quench and redirects are no errors, but ping wants to see
    // them
    let r = if e.ty == icmp_type::SOURCE_QUENCH || e.redirect() {
        Some((KernelError::RemoteIo, false))
    } else {
        e.errno(inet.pmtudisc())
    };
    let Some((err, hard)) = r else {
        return;
    };
    if inet.flag(af_inet::ipf::RECVERR) {
        af_inet::ip_icmp_error(&s.sk, e, err, 0, l4);
    } else if !hard || !s.connected.load(Ordering::Acquire) {
        return;
    }
    s.sk.set_err(err);
}

/// An ICMPv6 error about one of our echo requests (Linux `ping_err`
/// from icmpv6_err): its socket is found by the request's identifier
/// and the address the error itself was sent to.
pub fn ping6_err(net: &NetNamespace, e: &Icmp6Err<'_>) {
    let l4 = e.l4();
    if l4[0] != icmp6_ty::ECHO_REQUEST || l4[1] != 0 {
        return;
    }
    let ident = u16::from_be_bytes([l4[4], l4[5]]);
    let to = IpAddr::V6(e.to);
    let Some(s) = ping_lookup(net, Family::Inet6, ident, to, e.ifindex) else {
        return;
    };
    let Some(inet6) = &s.inet6 else {
        return;
    };
    if inet6.flag(ip6f::RECVERR) {
        af_inet6::ipv6_icmp_error(&s.sk, inet6, e, 0, l4);
    } else if !e.fatal || !s.connected.load(Ordering::Acquire) {
        return;
    }
    s.sk.set_err(e.err);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bpf::classic::*;
    use crate::net::EtherType;
    use crate::net::core::filter::{Filter, jmp, stmt};
    use crate::net::core::skb::{Ip4Meta, Ip6Meta};
    use crate::net::inet6::af_inet6::encode_sin6;
    use crate::net::inet6::ipv6::Ipv6Addr;
    use crate::net::socket::ProtoOps;

    fn make_echo6_reply(
        saddr: Ipv6Addr,
        daddr: Ipv6Addr,
        ident: u16,
        seq: u16,
        payload: &[u8],
    ) -> alloc::boxed::Box<SkBuff> {
        let len = ICMPV6_HLEN + payload.len();
        let mut skb = SkBuff::alloc(0, len, Gfp::KERNEL).unwrap();
        let mut hdr = [0u8; ICMPV6_HLEN];
        hdr[0] = icmp6_ty::ECHO_REPLY;
        hdr[4..6].copy_from_slice(&ident.to_be_bytes());
        hdr[6..8].copy_from_slice(&seq.to_be_bytes());
        skb.put_slice(&hdr).unwrap();
        skb.put_slice(payload).unwrap();
        skb.ip_protocol = NEXTHDR_ICMP;
        skb.set_v6(Ip6Meta {
            saddr,
            daddr,
            hop_limit: 42,
            tclass: 0x10,
        });
        skb
    }

    fn make_echo4_reply(
        saddr: Ipv4Addr,
        daddr: Ipv4Addr,
        ident: u16,
        seq: u16,
        payload: &[u8],
    ) -> alloc::boxed::Box<SkBuff> {
        let len = HDR + payload.len();
        let mut skb = SkBuff::alloc(0, len, Gfp::KERNEL).unwrap();
        let mut hdr = [0u8; HDR];
        hdr[0] = icmp_type::ECHO_REPLY;
        hdr[4..6].copy_from_slice(&ident.to_be_bytes());
        hdr[6..8].copy_from_slice(&seq.to_be_bytes());
        skb.put_slice(&hdr).unwrap();
        skb.put_slice(payload).unwrap();
        skb.ip_protocol = IPPROTO_ICMP;
        *skb.v4_or_init() = Ip4Meta {
            saddr,
            daddr,
            ttl: 64,
            tos: 0,
            ..Default::default()
        };
        skb
    }

    /// `SO_ATTACH_FILTER` (`filter_trim_cap`) filters incoming IPv6 ping echo
    /// replies and exposes `EtherType::Ipv6` (`0x86DD`) to `SKF_AD_PROTOCOL`.
    #[test]
    fn ipv6_ping_cbpf_filter_blocks_and_accepts() {
        let net = NetNamespace::create(crate::ns::init_user_ns()).unwrap();
        let s = create_v6_in(net.clone()).unwrap();
        s.bind(&encode_sin6(Ipv6Addr::UNSPECIFIED, 0x2233, 0, 0))
            .unwrap();

        // Accept only EtherType::Ipv6 and ICMPv6 sequence number == 7 (bytes 6..8).
        let prog = alloc::vec![
            stmt(LD | W | ABS, (SKF_AD_OFF + ad::PROTOCOL as i32) as u32),
            jmp(JMP | JEQ | K, u32::from(EtherType::Ipv6.to_be()), 0, 3),
            stmt(LD | H | ABS, 6),
            jmp(JMP | JEQ | K, 7, 0, 1),
            stmt(RET | K, 0x7fff_ffff),
            stmt(RET | K, 0),
        ];
        s.sk.set_filter(Some(Arc::new(Filter::new(prog).unwrap())))
            .unwrap();

        let src = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 10]);
        let dst = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 20]);

        // seq=6 -> dropped by cBPF filter, rmem unchanged, drops unchanged.
        let blocked = make_echo6_reply(src, dst, 0x2233, 6, b"no");
        ping6_rcv(&net, &blocked);
        assert!(s.sk.rxq_is_empty());
        assert_eq!(s.sk.rmem(), 0);
        assert_eq!(s.sk.drops.load(Ordering::Relaxed), 0);

        // seq=7 -> accepted, charged to rmem, carries RxInfo with hop_limit=42.
        let passed = make_echo6_reply(src, dst, 0x2233, 7, b"ok!!");
        ping6_rcv(&net, &passed);
        assert!(!s.sk.rxq_is_empty());
        assert_eq!(s.sk.rxq_inq(), ICMPV6_HLEN + 4);
        assert!(s.sk.rmem() >= passed.truesize());

        let got =
            s.sk.rxq_recv(crate::net::msg::MSG_DONTWAIT, true)
                .unwrap()
                .unwrap();
        assert_eq!(s.sk.rmem(), 0);
        if let crate::net::core::skb::SkbCb::Inet(cb) = got.cb {
            assert_eq!(cb.info.saddr, IpAddr::V6(src));
            assert_eq!(cb.info.daddr, IpAddr::V6(dst));
            assert_eq!(cb.info.ttl, 42);
            assert_eq!(cb.info.tos, 0x10);
        } else {
            panic!("expected SkbCb::Inet");
        }

        s.release();
    }

    /// Dual-stack hashed lookup isolates IPv4 vs IPv6 ping sockets and separate
    /// network namespaces sharing the same echo identifier; atomic identifier
    /// collision checking rejects duplicate binds when `SO_REUSEADDR` is off.
    #[test]
    fn ping_dual_stack_netns_isolation_and_atomic_ident() {
        let net_a = NetNamespace::create(crate::ns::init_user_ns()).unwrap();
        let net_b = NetNamespace::create(crate::ns::init_user_ns()).unwrap();

        let v4_a = create_v4_in(net_a.clone()).unwrap();
        let v6_a = create_v6_in(net_a.clone()).unwrap();
        let v6_b = create_v6_in(net_b.clone()).unwrap();

        // Clear SO_REUSEADDR on v4_a and v6_a: different families must still
        // bind the same echo identifier without conflict.
        v4_a.sk.set_flag(sf::REUSEADDR, false);
        v6_a.sk.set_flag(sf::REUSEADDR, false);
        v6_b.sk.set_flag(sf::REUSEADDR, false);

        v4_a.bind(&af_inet::sin_bytes(Ipv4Addr::default(), 0x4455))
            .unwrap();
        v6_a.bind(&encode_sin6(Ipv6Addr::UNSPECIFIED, 0x4455, 0, 0))
            .unwrap();
        v6_b.bind(&encode_sin6(Ipv6Addr::UNSPECIFIED, 0x4455, 0, 0))
            .unwrap();

        // Same family + same netns + SO_REUSEADDR off -> EADDRINUSE.
        let v6_dup = create_v6_in(net_a.clone()).unwrap();
        v6_dup.sk.set_flag(sf::REUSEADDR, false);
        assert_eq!(
            v6_dup.bind(&encode_sin6(Ipv6Addr::UNSPECIFIED, 0x4455, 0, 0)),
            Err(KernelError::AddressInUse)
        );
        // Ephemeral bind picks a distinct nonzero identifier atomically.
        v6_dup
            .bind(&encode_sin6(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
            .unwrap();
        assert_ne!(v6_dup.ident(), 0);
        assert_ne!(v6_dup.ident(), 0x4455);

        // IPv6 reply in net_a reaches only v6_a.
        let r6 = make_echo6_reply(Ipv6Addr::LOOPBACK, Ipv6Addr::LOOPBACK, 0x4455, 1, b"v6");
        ping6_rcv(&net_a, &r6);
        assert!(!v6_a.sk.rxq_is_empty());
        assert!(v4_a.sk.rxq_is_empty());
        assert!(v6_b.sk.rxq_is_empty());

        // IPv4 reply in net_a reaches only v4_a.
        let r4 = make_echo4_reply(
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(127, 0, 0, 1),
            0x4455,
            1,
            b"v4",
        );
        ping_rcv(&net_a, &r4);
        assert!(!v4_a.sk.rxq_is_empty());
        assert!(v6_b.sk.rxq_is_empty());

        // /proc/net/icmp only reports IPv4 ping sockets in net_a.
        let icmp_proc = alloc::string::String::from_utf8(
            crate::fs::seq_file::try_generate(|m| proc_net_icmp(&net_a, m)).unwrap(),
        )
        .unwrap();
        assert_eq!(icmp_proc.lines().count(), 2);
        assert!(icmp_proc.contains(":4455"));

        v4_a.release();
        v6_a.release();
        v6_b.release();
        v6_dup.release();
    }

    /// Zero-copy `Sock.rxq` charges `truesize` and enforces `SO_RCVBUF`
    /// overflow drops for IPv6 ping sockets.
    #[test]
    fn ipv6_ping_rxq_rmem_accounting_and_overflow() {
        let net = NetNamespace::create(crate::ns::init_user_ns()).unwrap();
        let s = create_v6_in(net.clone()).unwrap();
        s.bind(&encode_sin6(Ipv6Addr::UNSPECIFIED, 0x7788, 0, 0))
            .unwrap();
        s.sk.set_rcvbuf(0, false);

        let big = alloc::vec![0x33u8; s.sk.rcvbuf() as usize + 128];
        let skb = make_echo6_reply(Ipv6Addr::LOOPBACK, Ipv6Addr::LOOPBACK, 0x7788, 1, &big);

        ping6_rcv(&net, &skb);
        let charged = s.sk.rmem();
        assert!(charged > s.sk.rcvbuf() as usize);
        assert_eq!(s.sk.drops.load(Ordering::Relaxed), 0);

        ping6_rcv(&net, &skb);
        assert_eq!(s.sk.rmem(), charged);
        assert_eq!(s.sk.drops.load(Ordering::Relaxed), 1);

        s.release();
        assert_eq!(s.sk.rmem(), 0);
    }

    /// IPv6 ping sockets store addresses, identifier, and locks directly in
    /// `Inet.addr`, and `disconnect` clears peer/ephemeral state consistently.
    #[test]
    fn ipv6_ping_uses_inet_addr() {
        let net = crate::net::net_with_lo();
        let s = create_v6_in(net).unwrap();
        let lo6 = Ipv6Addr::LOOPBACK;

        // Bind to [::1]:0x1234 -> populates Inet.addr directly.
        s.bind(&encode_sin6(lo6, 0x1234, 0, 0)).unwrap();
        let a = s.inet.get();
        assert_eq!(a.rcv_saddr, IpAddr::V6(lo6));
        assert_eq!(a.saddr, IpAddr::V6(lo6));
        assert_eq!(a.sport, 0x1234);
        assert!(a.addr_lock);
        assert!(a.port_lock);

        // Second bind fails EINVAL because sport != 0.
        assert_eq!(
            s.bind(&encode_sin6(lo6, 0x1235, 0, 0)),
            Err(KernelError::InvalidArgument)
        );

        // Connect and disconnect: peer cleared, locked local addr/port kept.
        s.connect(&encode_sin6(lo6, 0, 0, 0), false).unwrap();
        assert_eq!(s.inet.get().daddr, IpAddr::V6(lo6));
        s.connect(&[0u8; 2], false).unwrap();
        let after = s.inet.get();
        assert_eq!(after.daddr, IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        assert_eq!(after.rcv_saddr, IpAddr::V6(lo6));
        assert_eq!(after.sport, 0x1234);

        s.release();
    }

    /// IPv6 ping `sendmsg6` parity: non-echo type/code -> `EINVAL`,
    /// `MSG_PROBE | MSG_CONFIRM`, `take_err()`, `SO_MARK` cmsg, and
    /// `IPV6_DONTFRAG` + `IPV6_RECVERR` local error.
    #[test]
    fn ipv6_ping_sendmsg_parity() {
        let _lo_guard = crate::net::core::dev::test_backlog_lock();
        let net = crate::net::net_with_lo();
        let s = create_v6_in(net).unwrap();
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

        // Non-echo type (129 = echo reply) and nonzero code -> EINVAL (not EPROTONOSUPPORT).
        let bad_type = [icmp6_ty::ECHO_REPLY, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(
            send(&bad_type, Some(dst.clone()), Vec::new(), 0),
            Err(KernelError::InvalidArgument)
        );
        let bad_code = [icmp6_ty::ECHO_REQUEST, 1, 0, 0, 0, 0, 0, 1];
        assert_eq!(
            send(&bad_code, Some(dst.clone()), Vec::new(), 0),
            Err(KernelError::InvalidArgument)
        );

        // V4-mapped destination -> EINVAL.
        let echo = [icmp6_ty::ECHO_REQUEST, 0, 0, 0, 0, 0, 0, 1];
        let mapped = encode_sin6(
            Ipv6Addr::from_ipv4_mapped(Ipv4Addr::new(127, 0, 0, 1)),
            0,
            0,
            0,
        );
        assert_eq!(
            send(&echo, Some(mapped), Vec::new(), 0),
            Err(KernelError::InvalidArgument)
        );

        // MSG_PROBE | MSG_CONFIRM with SO_MARK cmsg succeeds without queuing anything.
        let mut cm = crate::net::msg::Cmsg::new(64);
        cm.put(SOL_SOCKET, 36, &0x42u32.to_ne_bytes());
        assert_eq!(
            send(&echo, Some(dst.clone()), cm.buf, MSG_PROBE | MSG_CONFIRM),
            Ok(echo.len())
        );
        crate::net::core::dev::netif_rx_flush_local();
        assert!(s.sk.rxq_is_empty());

        // Pending socket error is returned and cleared by sendmsg6 (take_err).
        s.sk.set_err(KernelError::HostUnreachable);
        assert_eq!(
            send(&echo, Some(dst.clone()), Vec::new(), 0),
            Err(KernelError::HostUnreachable)
        );
        assert_eq!(s.sk.take_err(), None);

        // IPV6_DONTFRAG + IPV6_RECVERR on oversized payload -> EMSGSIZE + errqueue entry.
        s.inet6.as_ref().unwrap().set_flag(ip6f::DONTFRAG, true);
        s.inet6.as_ref().unwrap().set_flag(ip6f::RECVERR, true);
        let mut big = alloc::vec![0u8; 65500];
        big[0] = icmp6_ty::ECHO_REQUEST;
        assert_eq!(
            send(&big, Some(dst), Vec::new(), 0),
            Err(KernelError::MessageTooLong)
        );
        assert!(s.sk.err_pending());

        s.release();
    }
}
