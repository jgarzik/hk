//! UDP datagram output, corking, GSO segmentation, and skb building
//! (Linux `net/ipv4/udp.c`, `net/ipv6/udp.c`).

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::{
    IP_MAX_MTU, SOL_UDP, UDP_HLEN, UDP_MAX, UDP_MAX_SEGMENTS, UDP_SEGMENT, UDP6_MAX, UdpSock, uf,
};
use crate::mm::alloc::page_alloc::Gfp;
use crate::net::IpAddr;
use crate::net::core::csum::pseudo;
use crate::net::core::features;
use crate::net::core::gso::{Gso, GsoType};
use crate::net::core::skb::SkBuff;
use crate::net::core::sock::sf;
use crate::net::inet::af_inet;
use crate::net::inet::ipv4::{self, IpParams, Ipv4Addr, TxOpt};
use crate::net::inet::route;
use crate::net::inet6::af_inet6::{self, ip6f, parse_sin6};
use crate::net::inet6::ipv6::{self, IPV6_MIN_MTU, Ipv6Addr, NEXTHDR_UDP};
use crate::net::inet6::route::{self as route6, ip6_route_output};
use crate::net::mib::*;
use crate::net::msg::{MSG_CONFIRM, MSG_MORE, MSG_OOB, MSG_PROBE, SendMsg, cmsgs};
use crate::net::uapi::{IPPROTO_UDP, RouteType};
use crate::task::current::current;
use crate::util::error::KernelError;

/// What a datagram's bytes and IP parameters leave open.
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
    /// `MSG_CONFIRM`: confirm next-hop neighbour on transmit
    confirm: bool,
}

/// Family-specific route and IP header parameters of a corked UDP datagram.
enum CorkRoute {
    V4 {
        rt: route::HeldRt,
        /// Linux `cork->tos` (the socket's or the `IP_TOS` cmsg's)
        tos: u8,
        /// Linux `cork->ttl` (an `IP_TTL` cmsg's; `None`: the socket's at send)
        ttl: Option<u8>,
        /// Its options (Linux `cork->opt`, `ip_setup_cork`)
        opt: Option<ipv4::TxOpt>,
    },
    V6 {
        rt: route6::Rt6Info,
        hops: u8,
        tclass: u8,
        dontfrag: bool,
    },
}

/// A corked UDP datagram (Linux `up->pending`, `up->len`, `inet->cork`, and
/// the `sk_write_queue` it fills).
pub(super) struct Cork {
    route: CorkRoute,
    dport: u16,
    /// Linux `cork->mark` and `cork->priority`
    mark: u32,
    priority: u32,
    /// Linux `cork->fragsize`: the MTU when corked
    fragsize: usize,
    gso: u16,
    /// `MSG_CONFIRM` of the send that corked it
    confirm: bool,
    /// Bytes appended, the UDP header counted (Linux `up->len`)
    len: usize,
    data: Vec<u8>,
}

/// How many datagrams `len` bytes make with `UDP_SEGMENT` `gso`.
fn gso_segs(gso: u16, len: usize) -> u16 {
    Gso::new(GsoType::UdpL4, gso, len).segs.max(1)
}

impl UdpSock {
    /// Destination of an IPv4 send: `msg_name` or the connected peer.
    pub(super) fn dest4(&self, m: &SendMsg<'_>) -> Result<(Ipv4Addr, u16), KernelError> {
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
    pub(super) fn route4(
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

    /// Queue a local `EMSGSIZE` error of an IPv4 send, an `AF_INET6`
    /// socket's to a v4-mapped peer too: `IP_RECVERR` asks for it
    /// (Linux ip_local_error; udpv6_sendmsg hands such a send to
    /// udp_sendmsg).
    fn local_error4(&self, errno: KernelError, daddr: Ipv4Addr, dport: u16, mtu: u32) {
        af_inet::ip_local_error(&self.sk, &self.inet, errno, daddr, dport, mtu);
    }

    /// Queue a local `EMSGSIZE` error on `Sock::errq` for native IPv6.
    fn local_error6(&self, errno: KernelError, daddr: Ipv6Addr, dport: u16, mtu: u32) {
        af_inet6::ipv6_local_error(&self.sk, self.inet6(), errno, daddr, dport, mtu);
    }

    /// May `len` bytes go out as a UDP GSO datagram with network+UDP header
    /// length `hlen` (Linux `udp_send_skb` / `udp6_send_skb`)?
    fn gso_ok(
        gso: u16,
        hlen: usize,
        fragsize: usize,
        len: usize,
        no_check: bool,
    ) -> Result<(), KernelError> {
        let gso = usize::from(gso);
        if gso == 0 {
            return Ok(());
        }
        if hlen + len.min(gso) > fragsize {
            return Err(KernelError::MessageTooLong);
        }
        // Segments need their checksums
        if len > gso * UDP_MAX_SEGMENTS || no_check {
            return Err(KernelError::InvalidArgument);
        }
        Ok(())
    }

    /// Build a UDP skb (linear or paged GSO) with its 8-byte header, checksum
    /// offload or zeroed checksum, mark, priority, and `MSG_CONFIRM` bit.
    fn build_skb(
        dev: &crate::net::NetDevice,
        d: Dgram,
        data: &[u8],
        pseudo_init: Option<u32>,
    ) -> Option<Box<SkBuff>> {
        let gso = Gso::new(GsoType::UdpL4, d.gso, data.len());
        let paged = gso.is_gso() && dev.features() & features::SG != 0;
        let lin = if paged { 0 } else { data.len() };
        let mut skb = SkBuff::alloc_tx(UDP_HLEN + lin, Gfp::KERNEL)?;
        if !paged {
            skb.put_slice(data)?;
        } else if !current().task_frag.with(|f| skb.append_frags(f, data)) {
            return None;
        }
        skb.gso = gso;
        let ulen = UDP_HLEN + data.len();
        let h = skb.push(UDP_HLEN)?;
        h[0..2].copy_from_slice(&d.sport.to_be_bytes());
        h[2..4].copy_from_slice(&d.dport.to_be_bytes());
        h[4..6].copy_from_slice(&(ulen as u16).to_be_bytes());
        match pseudo_init {
            None => h[6..8].fill(0),
            Some(init) => {
                h[6..8].copy_from_slice(&pseudo(init).to_be_bytes());
                skb.csum_partial(6);
            }
        }
        if d.corked && !gso.is_gso() && !skb.checksum_help() {
            return None;
        }
        skb.dst_pending_confirm = d.confirm;
        (skb.mark, skb.priority) = (d.mark, d.priority);
        Some(skb)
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
        let hlen = ipv4::IP_HLEN_MIN + TxOpt::len(&p.opt) + UDP_HLEN;
        Self::gso_ok(
            d.gso,
            hlen,
            d.fragsize,
            data.len(),
            self.sk.flag(sf::NO_CHECK),
        )?;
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

    /// Build and send one native IPv6 UDP datagram (or GSO skb when
    /// `d.gso > 0 && data.len() > d.gso`; Linux `udp_v6_send_skb`). The
    /// device's or neighbour's `ENOBUFS` is the sender's only with
    /// `IPV6_RECVERR` ([`af_inet::send_err`]); no memory for the datagram is
    /// `ENOBUFS` (Linux sock_alloc_send_skb through ip6_make_skb).
    fn send_out6(
        &self,
        rt: &route6::Rt6Info,
        d: Dgram,
        data: &[u8],
        hops: u8,
        tclass: u8,
        dontfrag: bool,
    ) -> Result<(), KernelError> {
        let inet6 = self.inet6();
        let mib = &self.sk.net.mib;
        let nobufs = || {
            mib.ip6.inc(IPSTATS_MIB_OUTDISCARDS);
            mib.udp6.inc(UDP_MIB_SNDBUFERRORS);
            KernelError::NoBufferSpace
        };
        let err_mtu = rt.mtu.max(IPV6_MIN_MTU);
        if let Err(e) = Self::gso_ok(
            d.gso,
            ipv6::IPV6_HLEN + UDP_HLEN,
            d.fragsize,
            data.len(),
            self.uflag(uf::NO_CHECK6_TX),
        ) {
            if e == KernelError::MessageTooLong {
                self.local_error6(e, rt.daddr, d.dport, err_mtu);
            }
            return Err(e);
        }
        if d.gso == 0 && dontfrag && ipv6::IPV6_HLEN + UDP_HLEN + data.len() > d.fragsize {
            let e = KernelError::MessageTooLong;
            self.local_error6(e, rt.daddr, d.dport, err_mtu);
            return Err(e);
        }

        let ulen = UDP_HLEN + data.len();
        let pseudo_init = (!self.uflag(uf::NO_CHECK6_TX))
            .then(|| ipv6::pseudo_header_checksum(rt.saddr, rt.daddr, NEXTHDR_UDP, ulen as u32));
        let skb = Self::build_skb(&rt.dev, d, data, pseudo_init).ok_or_else(nobufs)?;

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
        let ulen = (UDP_HLEN + data.len()) as u16;
        let pseudo_init = (!self.sk.flag(sf::NO_CHECK))
            .then(|| ipv4::pseudo_header_checksum(rt.saddr, rt.daddr, IPPROTO_UDP, ulen));
        let mut skb = Self::build_skb(&rt.dev, d, data, pseudo_init).ok_or_else(nobufs)?;
        {
            let m = skb.v4_or_init();
            m.saddr = rt.saddr;
            m.daddr = rt.daddr;
        }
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

    /// If a corked datagram is already pending, append `m` to it (or handle
    /// `MSG_PROBE`) and return `Ok(Some(len))`; else return `Ok(None)`.
    pub(super) fn try_cork_append(
        &self,
        m: &mut SendMsg<'_>,
        len: usize,
        flags: i32,
        corkreq: bool,
    ) -> Result<Option<usize>, KernelError> {
        if !self.pending.load(Ordering::Relaxed) {
            return Ok(None);
        }
        let mut g = self.op.lock();
        if g.cork.is_none() {
            return Ok(None);
        }
        if flags & MSG_PROBE != 0 {
            self.append(&mut g.cork, &[], 0, corkreq)?;
            return Ok(Some(len));
        }
        let data = match m.data.take(len) {
            Ok(d) => d,
            Err(e) => {
                self.flush(&mut g.cork);
                return Err(e);
            }
        };
        self.append(&mut g.cork, &data, len, corkreq)?;
        Ok(Some(len))
    }

    /// Install a new corked datagram under `op` and append its first chunk.
    fn start_cork(
        &self,
        cork: Cork,
        data: &[u8],
        len: usize,
        corkreq: bool,
    ) -> Result<usize, KernelError> {
        let mut g = self.op.lock();
        if g.cork.is_some() {
            return Err(KernelError::InvalidArgument);
        }
        g.cork = Some(cork);
        self.pending.store(true, Ordering::Relaxed);
        self.append(&mut g.cork, data, len + UDP_HLEN, corkreq)?;
        Ok(len)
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
        let Some(c) = g.as_mut() else {
            return Err(KernelError::InvalidArgument);
        };
        let is_v6 = matches!(c.route, CorkRoute::V6 { .. });
        let max = match &c.route {
            CorkRoute::V4 { opt, .. } => {
                let mtu = if c.gso != 0 { IP_MAX_MTU } else { c.fragsize };
                let now = IpParams {
                    pmtudisc: self.inet.pmtudisc(),
                    opt: *opt,
                    ..Default::default()
                };
                let limit = if now.may_frag() { IP_MAX_MTU } else { mtu };
                let hlen = ipv4::IP_HLEN_MIN + TxOpt::len(opt);
                limit.saturating_sub(hlen)
            }
            CorkRoute::V6 { dontfrag, .. } => {
                if c.gso == 0 && *dontfrag {
                    c.fragsize.saturating_sub(ipv6::IPV6_HLEN)
                } else {
                    usize::from(u16::MAX)
                }
            }
        };
        if c.len + ulen > max {
            let e = KernelError::MessageTooLong;
            match &c.route {
                CorkRoute::V4 { rt, opt, .. } => {
                    let mtu = if c.gso != 0 { IP_MAX_MTU } else { c.fragsize };
                    let now = IpParams {
                        pmtudisc: self.inet.pmtudisc(),
                        opt: *opt,
                        ..Default::default()
                    };
                    let (daddr, err_mtu) = (rt.daddr(), now.err_mtu(mtu));
                    self.flush(g);
                    self.local_error4(e, daddr, self.addr().dport, err_mtu);
                }
                CorkRoute::V6 { rt, .. } => {
                    let (daddr, dport, err_mtu) = (rt.daddr, c.dport, c.fragsize as u32);
                    self.flush(g);
                    self.local_error6(e, daddr, dport, err_mtu);
                }
            }
            return Err(e);
        }
        if crate::util::kmem::try_reserve(&mut c.data, data.len()).is_err() {
            // Linux __ip_append_data / __ip6_append_data, then udp{,v6}_sendmsg
            let mib = &self.sk.net.mib;
            if is_v6 {
                mib.ip6.inc(IPSTATS_MIB_OUTDISCARDS);
                mib.udp6.inc(UDP_MIB_SNDBUFERRORS);
            } else {
                mib.out_discard();
                mib.udp.inc(UDP_MIB_SNDBUFERRORS);
            }
            self.flush(g);
            return Err(KernelError::NoBufferSpace);
        }
        c.len += ulen;
        c.data.extend_from_slice(data);
        if more {
            return Ok(());
        }
        self.push(g)
    }

    /// Send the corked IPv4 or IPv6 datagram (Linux `udp_push_pending_frames`
    /// / `udp_v6_push_pending_frames`).
    pub(super) fn push(&self, g: &mut Option<Cork>) -> Result<(), KernelError> {
        let Some(c) = g.take() else {
            return Ok(());
        };
        self.pending.store(false, Ordering::Relaxed);
        let d = Dgram {
            sport: self.addr().sport,
            dport: c.dport,
            gso: c.gso,
            mark: c.mark,
            priority: c.priority,
            fragsize: c.fragsize,
            corked: true,
            confirm: c.confirm,
        };
        match c.route {
            CorkRoute::V4 { rt, tos, ttl, opt } => {
                let mut p = self.inet.params_segs(gso_segs(c.gso, c.data.len()));
                p.tos = tos;
                p.ttl = ttl.unwrap_or(p.ttl);
                p.confirm = c.confirm;
                p.opt = opt;
                let Some(rt) = rt.get(&self.sk.net) else {
                    let hlen = ipv4::IP_HLEN_MIN + TxOpt::len(&p.opt) + UDP_HLEN;
                    Self::gso_ok(
                        d.gso,
                        hlen,
                        d.fragsize,
                        c.data.len(),
                        self.sk.flag(sf::NO_CHECK),
                    )?;
                    let mib = &self.sk.net.mib;
                    mib.ip.inc(IPSTATS_MIB_OUTREQUESTS);
                    mib.udp.inc(UDP_MIB_OUTDATAGRAMS);
                    return Ok(());
                };
                self.send_out(&rt, d, &c.data, p)
            }
            CorkRoute::V6 {
                rt,
                hops,
                tclass,
                dontfrag,
            } => self.send_out6(&rt, d, &c.data, hops, tclass, dontfrag),
        }
    }

    /// Drop the corked datagram (Linux `udp_flush_pending_frames`).
    pub(super) fn flush(&self, g: &mut Option<Cork>) {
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

    /// Common IPv4 datagram send path (used by `Family::Inet` and by dual-stack
    /// `Family::Inet6` sending to `::ffff:a.b.c.d`).
    pub(super) fn sendmsg4_to(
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
        if let Some(n) = self.try_cork_append(m, len, flags, corkreq)? {
            return Ok(n);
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
        let confirm = flags & MSG_CONFIRM != 0;
        if !corkreq {
            let mut p = self.inet.params_segs(gso_segs(gso, data.len()));
            p.tos = c.tos.unwrap_or(p.tos);
            p.ttl = c.ttl.unwrap_or(p.ttl);
            p.confirm = confirm;
            p.opt = opt;
            let d = Dgram {
                sport: a.sport,
                dport,
                gso,
                mark: c.sockc.mark,
                priority: c.sockc.priority,
                fragsize: p.mtu(&rt),
                corked: false,
                confirm,
            };
            self.send_out(&rt, d, &data, p)?;
            return Ok(len);
        }
        let now = IpParams {
            pmtudisc: self.inet.pmtudisc(),
            ..Default::default()
        };
        self.start_cork(
            Cork {
                route: CorkRoute::V4 {
                    rt: rt.hold(),
                    tos: c.tos.unwrap_or_else(|| self.inet.tos()),
                    ttl: c.ttl,
                    opt,
                },
                dport,
                mark: c.sockc.mark,
                priority: c.sockc.priority,
                fragsize: now.mtu(&rt),
                gso,
                confirm,
                len: 0,
                data: Vec::new(),
            },
            &data,
            len,
            corkreq,
        )
    }

    /// Dual-stack IPv6 send (`Family::Inet6`: native IPv6 or `::ffff:a.b.c.d`).
    pub(super) fn sendmsg6(&self, m: &mut SendMsg<'_>, flags: i32) -> Result<usize, KernelError> {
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
        let (daddr, dport, dscope) = if let Some(addr) = m.addr {
            let sa = parse_sin6(addr)?;
            (sa.addr, sa.port, sa.scope_id)
        } else {
            if !self.connected.load(Ordering::Acquire) {
                return Err(KernelError::DestAddrRequired);
            }
            let a = self.addr();
            (a.daddr.to_v6_mapped(), a.dport, 0)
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
        let base_oif = if dscope != 0 {
            dscope
        } else {
            self.sk.bound_dev_if()
        };
        let tx_cmsg = af_inet6::tx_cmsgs(&self.sk, &self.inet, &m.control, base_oif)?;
        let daddr = if daddr.is_unspecified() {
            Ipv6Addr::LOOPBACK
        } else {
            daddr
        };
        let inet6 = self.inet6();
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

        self.autobind()?;
        let a = self.addr();
        // Linux udpv6_sendmsg: IPV6_PKTINFO's address if it names
        // one, else the socket's; ip6_dst_lookup_tail: a v4-mapped
        // source has no way to a native destination
        let saddr_req = match (tx_cmsg.saddr, a.saddr) {
            (Some(req), _) => req,
            (None, IpAddr::V6(v6)) if v6.is_ipv4_mapped() => {
                return Err(KernelError::AddressFamilyNotSupported);
            }
            (None, IpAddr::V6(v6)) => v6,
            (None, IpAddr::V4(_)) => Ipv6Addr::UNSPECIFIED,
        };
        let tclass = tx_cmsg.tclass.unwrap_or_else(|| inet6.tclass());
        let mut k = self.sk.out_key(NEXTHDR_UDP, a.sport, dport);
        (k.tos, k.mark) = (tclass, tx_cmsg.sockc.mark);
        let rt = ip6_route_output(&self.sk.net, &k.flow6(daddr, saddr_req, oif))?;

        if flags & MSG_PROBE != 0 {
            if flags & MSG_CONFIRM != 0 {
                route6::confirm_neigh(&rt);
            }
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
        let dontfrag = tx_cmsg
            .dontfrag
            .unwrap_or_else(|| inet6.flag(ip6f::DONTFRAG));
        let confirm = flags & MSG_CONFIRM != 0;
        let fragsize = rt.mtu.max(IPV6_MIN_MTU) as usize;

        if !corkreq {
            let d = Dgram {
                sport: a.sport,
                dport,
                gso,
                mark: tx_cmsg.sockc.mark,
                priority: tx_cmsg.sockc.priority,
                fragsize,
                corked: false,
                confirm,
            };
            self.send_out6(&rt, d, &payload, hops, tclass, dontfrag)?;
            return Ok(len);
        }

        self.start_cork(
            Cork {
                route: CorkRoute::V6 {
                    rt,
                    hops,
                    tclass,
                    dontfrag,
                },
                dport,
                mark: tx_cmsg.sockc.mark,
                priority: tx_cmsg.sockc.priority,
                fragsize,
                gso,
                confirm,
                len: 0,
                data: Vec::new(),
            },
            &payload,
            len,
            corkreq,
        )
    }
}
