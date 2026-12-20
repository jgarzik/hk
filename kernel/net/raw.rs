//! Raw IPv4 sockets: socket(AF_INET, SOCK_RAW, protocol) (Linux
//! net/ipv4/raw.c)
//!
//! Need CAP_NET_RAW (EPERM). A raw socket is bound to its protocol from
//! creation and receives a copy of every matching packet for us, IP
//! header included (bound/connected addresses and device filter it;
//! ICMP sockets also by ICMP_FILTER). Sends get an IP header built by
//! the kernel, or use the caller's with IP_HDRINCL (implied by
//! IPPROTO_RAW; its source address is taken as given, length, checksum
//! and a zero id are filled in). ICMP errors about the protocol are
//! reported like Linux raw_err.
//!
//! ## Locking (thread context only)
//!
//! `RawSock.op` (socket lock, sleeping `sync::Mutex` as Linux
//! lock_sock: bind, connect, disconnect and the packet being corked) ->
//! `RAW_TABLE.lock` (spin, Linux raw_v4_hashinfo.lock, one for every
//! namespace: chain writes) -> `Inet.addr`. Delivery and ICMP-error
//! fan-out walk a chain under RCU (Linux raw_v4_input, raw_icmp_error),
//! reading each candidate's `Inet.addr` and queueing (`RxQueue`,
//! `Sock.errq`: leaves) with GFP_ATOMIC under the guard. A socket's
//! table reference is released a grace period after it leaves (Linux
//! SOCK_RCU_FREE), possibly in `rcuc/N`: its drop takes no sleeping
//! lock. `RawSock.filter` is an atomic.

use crate::mm::page_alloc::Gfp;
use crate::net::mib::INUSE_RAW;
use crate::net::netlink::sock_diag::{FullSock, InetDiagEntry, InetWant, Pos, SkMemInfo};
use crate::util::kalloc::try_arc_with;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::sync::UniqueOwner;
use crate::sync::rcu::RcuPuts;
use crate::sync::spin::Mutex;
use crate::util::rcuhlist::{HNode, RcuHList};

use crate::net::af_inet::{self, Inet, RxInfo, SOL_IP, ipf};
use crate::net::dgram::{self, RxQueue};
use crate::net::icmp::{self, IcmpErr, icmp_type};
use crate::net::inet::fib::RouteType;
use crate::net::inet::route;
use crate::net::ipv4::{self, IP_HLEN_MIN, IPPROTO_ICMP, Ipv4Addr, ip_checksum, pmtu};
use crate::net::mib::{IPSTATS_MIB_OUTDISCARDS, IPSTATS_MIB_OUTREQUESTS};
use crate::net::msg::{MSG_CONFIRM, MSG_ERRQUEUE, MSG_MORE, MSG_OOB, MSG_PROBE, RecvMsg, SendMsg};
use crate::net::skb::SkBuff;
use crate::net::sock::{SHUTDOWN_MASK, Sock, sf};
use crate::net::socket::{
    AF_INET, AF_UNSPEC, OptIn, OptOut, ProtoOps, SIOCINQ, SIOCOUTQ, SOCK_RAW, SOL_SOCKET, shut_bits,
};
use crate::net::{NetNamespace, udp};
use crate::util::error::KernelError;

/// Socket level of raw options and ICMP_FILTER
pub const SOL_RAW: i32 = 255;
const ICMP_FILTER: i32 = 1;
const IPPROTO_RAW: i32 = 255;
/// Linux IPPROTO_MAX
const IPPROTO_MAX: i32 = 263;

/// A packet under construction (Linux inet->cork and the
/// sk_write_queue it fills): the first send's route and parameters, the
/// payload of every send until one comes without MSG_MORE
struct Cork {
    rt: route::HeldRt,
    tos: u8,
    ttl: Option<u8>,
    mark: u32,
    priority: u32,
    /// Linux cork->fragsize: the MTU when corked
    fragsize: usize,
    confirm: bool,
    opt: Option<ipv4::TxOpt>,
    data: Vec<u8>,
}

/// A raw socket
pub struct RawSock {
    sk: Sock,
    pub inet: Inet,
    /// Socket lock (Linux lock_sock, which sleeps), holding the corked
    /// packet (Linux inet->cork and sk_write_queue)
    op: crate::sync::Mutex<Option<Cork>>,
    /// Protocol (Linux inet_num)
    num: u16,
    connected: AtomicBool,
    /// ICMP_FILTER: bit n set = drop ICMP type n
    filter: AtomicU32,
    rxq: RxQueue,
    /// Link on its protocol's chain (Linux sk_node)
    node: HNode,
    /// The table reference's deferred release (Linux SOCK_RCU_FREE's
    /// rcu head)
    rcu: RcuPuts,
}

/// socket(AF_INET, SOCK_RAW, protocol) (Linux inet_create for raw:
/// EINVAL outside 0..IPPROTO_MAX, EPROTONOSUPPORT for 0, then EPERM
/// without CAP_NET_RAW)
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
    let sk = Sock::new(net.clone(), AF_INET, SOCK_RAW, protocol);
    // INET_PROTOSW_REUSE
    sk.set_flag(sf::REUSEADDR, true);
    let s = try_arc_with(|| RawSock {
        sk,
        inet: Inet::default(),
        op: crate::sync::Mutex::new(None),
        num: protocol as u16,
        connected: AtomicBool::new(false),
        filter: AtomicU32::new(0),
        rxq: RxQueue::default(),
        node: HNode::new(),
        rcu: RcuPuts::new(),
    })?;
    if protocol == IPPROTO_RAW {
        s.inet.set_hdrincl(true);
    }
    // The "port" is the protocol (Linux inet_sport = htons(inet_num))
    s.inet.addr.lock().sport = protocol as u16;
    raw_hash_sk(&s);
    Ok(s)
}

impl RawSock {
    /// Linux raw_v4_match
    fn matches(&self, raddr: Ipv4Addr, laddr: Ipv4Addr, dif: u32) -> bool {
        let a = self.inet.get();
        let dev = self.sk.bound_dev_if();
        (a.daddr.is_unspecified() || a.daddr == raddr)
            && (a.rcv_saddr.is_unspecified() || a.rcv_saddr == laddr)
            && (dev == 0 || dev == dif)
    }

    /// ICMP_FILTER drops this ICMP type
    fn filtered(&self, ty: u8) -> bool {
        ty < 32 && self.filter.load(Ordering::Relaxed) & (1 << ty) != 0
    }

    /// Destination (Linux raw_sendmsg: AF_UNSPEC is tolerated)
    fn dest(&self, m: &SendMsg<'_>) -> Result<Ipv4Addr, KernelError> {
        let Some(a) = &m.addr else {
            if !self.connected.load(Ordering::Acquire) {
                return Err(KernelError::DestAddrRequired);
            }
            return Ok(self.inet.get().daddr);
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

    /// The protocol its packets are routed as (Linux sk_protocol)
    fn proto(&self) -> u8 {
        u8::try_from(self.sk.protocol).unwrap_or(0)
    }

    /// The route of a send as `proto`, which has no ports (Linux
    /// raw_sendmsg's flowi4_init_output)
    fn route(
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
        k.anysrc = self.inet.anysrc();
        let rt = route::output_key(&self.sk.net, daddr, saddr, oif, &k)?;
        if rt.rtype == RouteType::Broadcast && !self.sk.flag(sf::BROADCAST) {
            return Err(KernelError::PermissionDenied);
        }
        Ok(rt)
    }

    /// IP_HDRINCL send (Linux raw_send_hdrinc): at most the device MTU,
    /// a sane header length; source (if 0), total length, id (if 0)
    /// and checksum filled in
    fn send_hdrinc(
        &self,
        rt: &route::Rtable,
        data: &[u8],
        confirm: bool,
        c: &udp::TxCmsg,
    ) -> Result<(), KernelError> {
        let mtu = self.hdrinc_size(rt, data.len())?;
        // Linux raw_send_hdrinc's error path past the size checks
        self.xmit_hdrinc(rt, data, mtu, confirm, c).or_else(|e| {
            self.sk.net.mib.ip.inc(IPSTATS_MIB_OUTDISCARDS);
            self.send_err(e)
        })
    }

    /// A send that failed on the way out: ENOBUFS only with IP_RECVERR
    fn send_err(&self, e: KernelError) -> Result<(), KernelError> {
        udp::send_err(e, self.inet.flag(ipf::RECVERR)).map_or(Ok(()), Err)
    }

    /// Append `data` to the packet being corked, `new` if there is none,
    /// and send it unless `more` (Linux raw_sendmsg with ip_append_data
    /// and ip_push_pending_frames): past the largest packet the socket
    /// may send, all of it is dropped
    fn append(
        &self,
        new: impl FnOnce() -> Cork,
        data: &[u8],
        more: bool,
    ) -> Result<(), KernelError> {
        let mut g = self.op.lock();
        let c = g.get_or_insert_with(new);
        let now = ipv4::IpParams {
            pmtudisc: self.inet.pmtudisc(),
            opt: c.opt,
            ..Default::default()
        };
        let max = if now.may_frag() { 0xffff } else { c.fragsize };
        let hlen = IP_HLEN_MIN + ipv4::TxOpt::len(&c.opt);
        if c.data.len() + data.len() > max.saturating_sub(hlen) {
            let (daddr, mtu) = (c.rt.daddr(), now.err_mtu(c.fragsize));
            *g = None;
            let e = KernelError::MessageTooLong;
            let dport = self.inet.get().dport;
            af_inet::ip_local_error(&self.sk, &self.inet, e, daddr, dport, mtu);
            return Err(e);
        }
        if c.data.try_reserve(data.len()).is_err() {
            self.sk.net.mib.out_discard();
            *g = None;
            return Err(KernelError::NoBufferSpace);
        }
        c.data.extend_from_slice(data);
        if more {
            return Ok(());
        }
        g.take().map_or(Ok(()), |c| self.push(c))
    }

    /// Send a corked packet (Linux ip_push_pending_frames)
    fn push(&self, c: Cork) -> Result<(), KernelError> {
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
        skb.saddr = Some(rt.saddr);
        skb.daddr = Some(rt.daddr);
        (skb.mark, skb.priority) = (c.mark, c.priority);
        let mut p = self.inet.params();
        p.tos = c.tos;
        p.ttl = c.ttl.unwrap_or(p.ttl);
        p.confirm = c.confirm;
        p.opt = c.opt;
        let mtu = p.err_mtu(c.fragsize);
        match ipv4::ip_send_rt(&self.sk.net, &rt, skb, self.num as u8, p) {
            Err(KernelError::MessageTooLong) => {
                let e = KernelError::MessageTooLong;
                let dport = self.inet.get().dport;
                af_inet::ip_local_error(&self.sk, &self.inet, e, rt.daddr, dport, mtu);
                Err(e)
            }
            r => r.or_else(|e| {
                mib.out_discard();
                self.send_err(e)
            }),
        }
    }

    /// Linux __udp_disconnect, as raw_prot's disconnect: a raw socket's
    /// address and protocol are not locked by bind(), so it leaves the
    /// table and hears nothing more
    fn disconnect(&self) {
        let _g = self.op.lock();
        self.connected.store(false, Ordering::Release);
        self.sk.set_bound_dev_if(0);
        {
            let mut a = self.inet.addr.lock();
            a.daddr = Ipv4Addr::default();
            a.dport = 0;
            a.rcv_saddr = Ipv4Addr::default();
            a.saddr = Ipv4Addr::default();
            a.sport = 0;
        }
        raw_unhash_sk(self);
    }

    /// raw_send_hdrinc's size checks of a `len`-byte packet (a probe
    /// stops after them): the device MTU it may fill
    fn hdrinc_size(&self, rt: &route::Rtable, len: usize) -> Result<usize, KernelError> {
        let mtu = rt.dev.mtu() as usize;
        if len > mtu {
            let e = KernelError::MessageTooLong;
            af_inet::ip_local_error(
                &self.sk,
                &self.inet,
                e,
                rt.daddr,
                self.inet.get().dport,
                mtu as u32,
            );
            return Err(e);
        }
        if len < IP_HLEN_MIN {
            return Err(KernelError::InvalidArgument);
        }
        Ok(mtu)
    }

    /// The header of an IP_HDRINCL packet completed, then out along
    /// `rt` (without __ip_local_out, so not in OutRequests, as Linux)
    fn xmit_hdrinc(
        &self,
        rt: &route::Rtable,
        data: &[u8],
        mtu: usize,
        confirm: bool,
        c: &udp::TxCmsg,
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
}

impl ProtoOps for RawSock {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn sk(&self) -> &Sock {
        &self.sk
    }

    fn release(&self) {
        raw_unhash_sk(self);
        self.sk.set_shutdown(SHUTDOWN_MASK);
        self.rxq.clear();
        self.sk.purge_err();
        // Linux sk_common_release's sock_put: the last reference
        self.sk.free();
    }

    /// Linux raw_bind: an address only (local, multicast or broadcast)
    fn bind(&self, a: &[u8]) -> Result<(), KernelError> {
        let _g = self.op.lock();
        if a.len() < af_inet::SIN_LEN || self.connected.load(Ordering::Acquire) {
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
        let mut s = self.inet.addr.lock();
        s.rcv_saddr = addr;
        s.saddr = if matches!(ty, RouteType::Multicast | RouteType::Broadcast) {
            Ipv4Addr::default()
        } else {
            addr
        };
        Ok(())
    }

    /// Linux ip4_datagram_connect (no port)
    fn connect(&self, a: &[u8], _nonblock: bool) -> Result<(), KernelError> {
        if af_inet::sa_family(a)? == AF_UNSPEC {
            self.disconnect();
            return Ok(());
        }
        let (daddr, dport) = af_inet::sin_parse(a, false)?;
        let _g = self.op.lock();
        let rt = self.route(
            daddr,
            self.inet.get().saddr,
            self.sk.bound_dev_if(),
            self.inet.tos(),
            self.sk.mark.load(Ordering::Relaxed),
            self.proto(),
        )?;
        let mut s = self.inet.addr.lock();
        if s.saddr.is_unspecified() {
            s.saddr = rt.saddr;
        }
        if s.rcv_saddr.is_unspecified() {
            s.rcv_saddr = rt.saddr;
        }
        s.daddr = rt.daddr;
        s.dport = dport;
        drop(s);
        self.connected.store(true, Ordering::Release);
        Ok(())
    }

    fn getname(&self, peer: bool) -> Result<Vec<u8>, KernelError> {
        let a = self.inet.get();
        if peer {
            // Linux inet_getname: a peer without a port is none
            if a.dport == 0 || !self.connected.load(Ordering::Acquire) {
                return Err(KernelError::NotConnected);
            }
            return Ok(af_inet::sin_bytes(a.daddr, a.dport));
        }
        let addr = if a.rcv_saddr.is_unspecified() {
            a.saddr
        } else {
            a.rcv_saddr
        };
        Ok(af_inet::sin_bytes(addr, a.sport))
    }

    fn poll(&self) -> u16 {
        dgram::poll(&self.sk, self.rxq.readable())
    }

    fn ioctl(&self, cmd: u32, arg: u64) -> Result<i64, KernelError> {
        let v = match cmd {
            SIOCINQ => self.rxq.inq(),
            SIOCOUTQ => 0,
            _ => return Err(KernelError::NotTty),
        };
        crate::uaccess::ioctl_read(arg, || Ok(v as i32))
    }

    fn inq(&self) -> usize {
        self.rxq.inq()
    }

    fn shutdown(&self, how: i32) -> Result<(), KernelError> {
        self.sk.set_shutdown(shut_bits(how)?);
        if !self.connected.load(Ordering::Acquire) {
            return Err(KernelError::NotConnected);
        }
        Ok(())
    }

    /// SOL_RAW ICMP_FILTER (EOPNOTSUPP unless IPPROTO_ICMP; a short
    /// value replaces only its leading bytes), else IP options
    fn setsockopt(&self, level: i32, opt: i32, v: OptIn) -> Option<Result<(), KernelError>> {
        match level {
            SOL_SOCKET => None,
            SOL_RAW if opt != ICMP_FILTER => Some(Err(KernelError::NoProtocolOption)),
            SOL_RAW if self.num != u16::from(IPPROTO_ICMP) => {
                Some(Err(KernelError::OperationNotSupported))
            }
            SOL_RAW => Some(v.bytes(4).map(|b| {
                let mut f = self.filter.load(Ordering::Relaxed).to_ne_bytes();
                f[..b.len()].copy_from_slice(&b);
                self.filter.store(u32::from_ne_bytes(f), Ordering::Relaxed);
            })),
            SOL_IP => Some(self.inet.setsockopt(&self.sk, opt, v)),
            _ => Some(Err(KernelError::NoProtocolOption)),
        }
    }

    fn getsockopt(&self, level: i32, opt: i32) -> Option<Result<OptOut, KernelError>> {
        match level {
            SOL_SOCKET => None,
            SOL_RAW if opt != ICMP_FILTER => Some(Err(KernelError::NoProtocolOption)),
            SOL_RAW if self.num != u16::from(IPPROTO_ICMP) => {
                Some(Err(KernelError::OperationNotSupported))
            }
            SOL_RAW => Some(Ok(OptOut::Bytes(
                self.filter.load(Ordering::Relaxed).to_ne_bytes().to_vec(),
            ))),
            // Linux inet_num
            SOL_IP if opt == af_inet::IP_PROTOCOL => Some(Ok(OptOut::Int(i32::from(self.num)))),
            SOL_IP => Some(self.inet.getsockopt(opt)),
            _ => Some(Err(KernelError::OperationNotSupported)),
        }
    }

    /// Linux raw_sendmsg
    fn sendmsg(&self, m: &mut SendMsg<'_>, flags: i32) -> Result<usize, KernelError> {
        let len = m.data.len();
        if len > 0xffff {
            return Err(KernelError::MessageTooLong);
        }
        if flags & MSG_OOB != 0 {
            return Err(KernelError::OperationNotSupported);
        }
        let daddr = self.dest(m)?;
        let c = udp::tx_cmsgs(&self.sk, &m.control)?;
        let a = self.inet.get();
        let oif = if c.oif != 0 {
            c.oif
        } else {
            self.sk.bound_dev_if()
        };
        let saddr = if c.saddr.is_unspecified() {
            a.saddr
        } else {
            c.saddr
        };
        // Linux raw_sendmsg: options (an IP_RETOPTS control message or
        // the socket's IP_OPTIONS, even set empty) with IP_HDRINCL are
        // EINVAL, as raw headers are not mangled; a source route goes
        // to its first hop
        let hdrincl = self.inet.flag(ipf::HDRINCL);
        if hdrincl && (c.opt.is_some() || self.inet.options().is_some()) {
            return Err(KernelError::InvalidArgument);
        }
        let opt = c.opt(&self.inet, daddr);
        let hop = ipv4::TxOpt::first_hop(&opt, daddr);
        let tos = c.tos.unwrap_or_else(|| self.inet.tos());
        // An IP_HDRINCL packet may be of any protocol
        let proto = if hdrincl {
            c.protocol.unwrap_or(ipv4::IPPROTO_RAW)
        } else {
            self.proto()
        };
        let rt = self.route(hop, saddr, oif, tos, c.sockc.mark, proto)?;
        // Linux raw_sendmsg's do_confirm: fl4.daddr, the first hop
        if flags & MSG_CONFIRM != 0 && flags & MSG_PROBE != 0 {
            route::confirm_neigh(&rt, hop);
            if len == 0 {
                return Ok(0);
            }
        }
        if hdrincl {
            // Linux raw_send_hdrinc: a probe returns after the size
            // checks
            if flags & MSG_PROBE != 0 {
                return self.hdrinc_size(&rt, len).map(|_| len);
            }
            let data = m.data.take(len)?;
            if let Some(e) = self.sk.take_err() {
                return Err(e);
            }
            let confirm = flags & MSG_CONFIRM != 0;
            return self.send_hdrinc(&rt, &data, confirm, &c).map(|()| len);
        }
        let more = flags & MSG_MORE != 0;
        // Linux ip_append_data: a probe adds nothing, and sends what is
        // corked unless more is to come
        if flags & MSG_PROBE != 0 {
            let corked = if more { None } else { self.op.lock().take() };
            return corked.map_or(Ok(()), |c| self.push(c)).map(|()| len);
        }
        // Linux: a fault copying drops what is corked too
        let data = m
            .data
            .take(len)
            .inspect_err(|_| drop(self.op.lock().take()))?;
        let now = ipv4::IpParams {
            pmtudisc: self.inet.pmtudisc(),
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
        self.append(new, &data, more).map(|()| len)
    }

    /// Linux raw_recvmsg: the packet from its IP header, source address
    /// with port 0
    fn recvmsg(&self, m: &mut RecvMsg<'_>, flags: i32) -> Result<usize, KernelError> {
        if flags & MSG_OOB != 0 {
            return Err(KernelError::OperationNotSupported);
        }
        if flags & MSG_ERRQUEUE != 0 {
            return af_inet::ip_recv_error(&self.sk, &self.inet, m);
        }
        let Some(d) = self.rxq.recv(&self.sk, flags)? else {
            return Ok(0);
        };
        dgram::deliver(&self.sk, &self.inet, m, &d, flags)
    }
}

// ============================================================================
// Table (per namespace) and delivery
// ============================================================================

/// Chains of the raw table (Linux RAW_HTABLE_LOG)
const RAW_HTABLE_LOG: u32 = 8;

crate::hadapter!(RawNode, RawSock, node);
crate::rcu_puts!(RawSock, rcu);

/// The data of the raw table's lock (Linux raw_hashinfo.lock): the
/// proof its holder writes the chains
///
/// # Invariants
/// One value exists, in [`RAW_TABLE`].
pub struct RawLocked(());

// SAFETY: one value exists (type invariant), reachable only through the
// table's lock
unsafe impl UniqueOwner for RawLocked {}

/// Raw sockets of every namespace, hashed by protocol and namespace
/// (Linux struct raw_hashinfo: hlist chains read under RCU, changed
/// under the table lock)
struct RawTable {
    hash: [RcuHList<RawNode, RawLocked>; 1 << RAW_HTABLE_LOG],
    lock: Mutex<RawLocked>,
}

static RAW_TABLE: RawTable = RawTable {
    hash: [const { RcuHList::new() }; 1 << RAW_HTABLE_LOG],
    lock: Mutex::new(RawLocked(())),
};

/// Linux raw_hashfunc: hash_32 of the namespace's random mix and the
/// protocol
fn slot(net: &NetNamespace, proto: u16) -> &'static RcuHList<RawNode, RawLocked> {
    let h = (net.hash_mix ^ u32::from(proto)).wrapping_mul(0x61C8_8647) >> (32 - RAW_HTABLE_LOG);
    &RAW_TABLE.hash[h as usize]
}

/// `/proc/net/raw` of `net` (Linux raw_seq_show / raw_sock_seq_show):
/// its sockets by chain, the protocol as the local port, addresses as
/// raw network-order hex, state ESTABLISHED (1) when connected, else
/// CLOSE (7); the pointer column 0 (kptr_restrict); generated under
/// RCU into a buffer that never grows
pub fn proc_net_raw(net: &NetNamespace) -> Vec<u8> {
    use core::fmt::Write;
    crate::fs::proc::seq::generate(|m| {
        let _ = writeln!(
            m,
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops"
        );
        let raw = |a: Ipv4Addr| u32::from_ne_bytes(a.to_be_bytes());
        let g = crate::sync::rcu::read_lock();
        for (i, head) in RAW_TABLE.hash.iter().enumerate() {
            for s in head.iter(&g).filter(|s| s.sk.net.id == net.id) {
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
                    raw(a.rcv_saddr),
                    s.num,
                    raw(a.daddr),
                    0,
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
            }
        }
    })
}

/// As inet_diag shows it (Linux inet_sk_diag_fill, raw_diag_get_info)
fn diag_entry(s: &RawSock) -> InetDiagEntry<'_> {
    let a = s.inet.get();
    let rmem = s.rxq.rmem();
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

/// Walk the raw sockets of `net` from `pos` on, under RCU (Linux
/// raw_diag_dump)
pub(crate) fn walk_diag(
    net: &NetNamespace,
    pos: &mut Pos,
    want: &InetWant,
    emit: &mut dyn FnMut(&InetDiagEntry<'_>) -> bool,
) {
    for head in RAW_TABLE.hash.iter().skip(pos.slot) {
        // A filter of 64 KiB may run for every socket
        crate::task::percpu::cond_resched();
        let g = crate::sync::rcu::read_lock();
        let mine = head.iter(&g).filter(|s| s.sk.net.id == net.id);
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

/// Run `f` on the first socket of `proto` a packet from `raddr` to
/// `laddr` would reach (Linux raw_diag_dump_one: raw_sock_get)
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
        let mut on = slot(net, u16::from(proto)).iter_ref(&g).filter(|s| {
            s.sk.net.id == net.id && s.num == u16::from(proto) && s.matches(raddr, laddr, dif)
        });
        on.next()?.get()
    };
    Some(f(&diag_entry(&s)))
}

/// Linux raw_hash_sk
fn raw_hash_sk(s: &Arc<RawSock>) {
    slot(&s.sk.net, s.num).add_head(s.clone(), &mut RAW_TABLE.lock.lock());
    s.sk.net.mib.inuse_add(INUSE_RAW, true);
}

/// Linux raw_unhash_sk: off its chain; the table's reference goes after
/// a grace period (Linux SOCK_RCU_FREE)
fn raw_unhash_sk(s: &RawSock) {
    let gone = slot(&s.sk.net, s.num).del_init(s, &mut RAW_TABLE.lock.lock());
    if let Some(g) = gone {
        s.sk.net.mib.inuse_add(INUSE_RAW, false);
        g.defer_put();
    }
}

/// Call `f` on each socket of `net` for `proto` matching the addresses
/// and device, under RCU (Linux sk_for_each_rcu + raw_v4_match);
/// whether any matched
fn for_each_match(
    net: &NetNamespace,
    proto: u8,
    raddr: Ipv4Addr,
    laddr: Ipv4Addr,
    dif: u32,
    mut f: impl FnMut(&RawSock),
) -> bool {
    let proto = u16::from(proto);
    let g = crate::sync::rcu::read_lock();
    let mut any = false;
    for s in slot(net, proto).iter_ref(&g) {
        if s.sk.net.id == net.id && s.num == proto && s.matches(raddr, laddr, dif) {
            any = true;
            f(&s);
        }
    }
    any
}

/// Give every matching raw socket a copy of a packet for us (Linux
/// raw_v4_input; the skb starts at the transport header, the IP header is
/// marked). Returns whether any socket matched (even if it filtered the
/// packet or its buffer was full): then no protocol unreachable is sent.
pub fn raw_deliver(net: &NetNamespace, skb: &SkBuff) -> bool {
    let Some(nhoff) = skb.network_offset() else {
        return false;
    };
    let (saddr, daddr) = (skb.saddr.unwrap_or_default(), skb.daddr.unwrap_or_default());
    let dif = skb.dev.as_ref().map_or(0, |d| d.ifindex());
    let info = RxInfo::of(net, skb);
    let icmp = skb.ip_protocol == IPPROTO_ICMP;
    for_each_match(net, skb.ip_protocol, saddr, daddr, dif, |s| {
        if icmp && skb.view().bytes(0).is_none_or(|[t]| s.filtered(t)) {
            return;
        }
        // No clone, no delivery (Linux raw_v4_input: a failed
        // skb_clone(GFP_ATOMIC) skips the socket); the clone reads from
        // its IP header (Linux raw_rcv's skb_push)
        let Some(mut c) = skb.clone_gfp(Gfp::ATOMIC) else {
            return;
        };
        if c.unpull(nhoff).is_none() {
            return;
        }
        if !s.sk.filter_trim_cap(&mut c, 1, 0x0800) {
            return;
        }
        dgram::prepare(&mut c, info, 0);
        let _ = s.rxq.enqueue(&s.sk, c);
    })
}

/// An ICMP error about a packet of a raw socket's protocol (Linux
/// raw_icmp_error + raw_err)
pub fn raw_err(net: &NetNamespace, e: &IcmpErr<'_>) {
    let (daddr, saddr) = (e.inner_daddr(), e.inner_saddr());
    for_each_match(net, e.proto(), daddr, saddr, e.rx.ifindex, |s| {
        err_one(s, e)
    });
}

fn err_one(s: &RawSock, e: &IcmpErr<'_>) {
    s.inet.update_route(&s.sk, e);
    if e.redirect() {
        return;
    }
    let recverr = s.inet.flag(ipf::RECVERR);
    if !recverr && !s.connected.load(Ordering::Acquire) {
        return;
    }
    let (err, hard) = match (e.ty, e.code) {
        (icmp_type::SOURCE_QUENCH, _) => return,
        (icmp_type::PARAMETERPROB, _) => (KernelError::ProtocolError, true),
        (icmp_type::DEST_UNREACH, icmp::code::FRAG_NEEDED) => {
            (KernelError::MessageTooLong, s.inet.pmtudisc() != pmtu::DONT)
        }
        (icmp_type::DEST_UNREACH, c) if c <= icmp::code::MAX_UNREACH => icmp::unreach_err(c),
        _ => (KernelError::HostUnreachable, false),
    };
    if recverr {
        let payload = if s.inet.flag(ipf::HDRINCL) {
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
