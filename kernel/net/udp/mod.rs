//! UDP (Linux net/ipv4/udp.c, datagram.c)
//!
//! Sockets live in the UDP table (`table`: Linux udp_table's hash by
//! port, hash2 by local address and port, and hash4 by 4-tuple for
//! connected sockets), from bind/autobind until close (or disconnect of
//! an autobound port). Binding follows Linux SO_REUSEADDR/SO_REUSEPORT
//! rules (`inet::port::conflict`); ephemeral ports come from
//! `ip_local_port_range` at a keyed-hash offset.
//! Receive lookup scores candidates like Linux compute_score, spreads a
//! SO_REUSEPORT group by flow hash, and delivers broadcasts to every
//! matching socket. The receive queue is bounded by SO_RCVBUF (drops
//! counted); checksums are verified on receive.
//!
//! ## Locking (thread context only)
//!
//! Order: `UdpSock.op` (sleeping `sync::Mutex`, Linux lock_sock:
//! bind/connect/disconnect/autobind, socket calls only) -> the table's
//! slot locks (`table`) -> `Inet.addr` (Mutex leaf); `UdpSock.rxq` is a
//! separate leaf. Receive and ICMP-error lookups walk slots under RCU,
//! reading each candidate's `Inet.addr`, and queue under the guard with
//! GFP_ATOMIC. A socket's table references are released a grace period
//! after it leaves (Linux SOCK_RCU_FREE), possibly in `rcuc/N`: its
//! drop takes no sleeping lock. Only `op` is held across a sleep or a
//! transmit: a corked datagram (UDP_CORK, MSG_MORE) is appended to and
//! sent under it, as Linux under lock_sock.

pub mod mem;
mod rxq;
mod table;
use rxq::UdpRxq;
use table::Key;

/// Size the table and udp_mem (Linux udp_init)
pub fn init() {
    table::init();
    mem::init();
}

use crate::mm::alloc::page_alloc::Gfp;
use crate::net::mib::INUSE_UDP;
use crate::net::netlink::sock_diag::{FullSock, InetDiagEntry, InetWant, Pos, SkMemInfo};
use crate::util::kalloc::try_arc_cyclic;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};

use crate::net::core::sock_reuseport::{self, ReuseCb};
use crate::sync::rcu::RcuPuts;
use crate::util::hlist_nulls::NullsLink;

use crate::net::core::features;
use crate::net::csum::{csum_view, finish, pseudo};
use crate::net::dgram;
use crate::net::gso::{Gso, GsoType};
use crate::net::inet::af_inet::{
    self, IP_PKTINFO, IP_TOS, IP_TTL, IPPROTO_UDP, Inet, InetAddr, RxInfo, SOL_IP, rt_tos2priority,
};
use crate::net::inet::ipv4::{self, IpParams, Ipv4Addr, TxOpt};
use crate::net::inet::port::{BindInfo, Flow};
use crate::net::inet::route;
use crate::net::mib::*;
use crate::net::msg::{
    MSG_CONFIRM, MSG_ERRQUEUE, MSG_MORE, MSG_OOB, MSG_PEEK, MSG_PROBE, RecvMsg, SendMsg, cmsgs,
};
use crate::net::skb::SkBuff;
use crate::net::skb::data::View;
use crate::net::sock::{SHUTDOWN_MASK, Sock, sf};
use crate::net::sockcm::SockCm;
use crate::net::socket::{
    AF_INET, AF_UNSPEC, OptIn, OptOut, ProtoOps, SIOCINQ, SIOCOUTQ, SOCK_DGRAM, SOL_SOCKET,
    shut_bits,
};
use crate::net::uapi::RouteType;
use crate::task::current::current;
use crate::util::error::KernelError;

/// The largest IPv4 packet
const IP_MAX_MTU: usize = route::IP_MAX_MTU as usize;
/// UDP header length
pub const UDP_HLEN: usize = 8;
/// Largest payload (65535 - IP and UDP headers)
pub const UDP_MAX: usize = 65507;
/// Socket level of UDP options
pub const SOL_UDP: i32 = 17;
/// SOL_UDP options (Linux include/uapi/linux/udp.h)
const UDP_CORK: i32 = 1;
const UDP_ENCAP: i32 = 100;
const UDP_NO_CHECK6_TX: i32 = 101;
const UDP_NO_CHECK6_RX: i32 = 102;
const UDP_SEGMENT: i32 = 103;
const UDP_GRO: i32 = 104;
/// UDP_ENCAP types taken without XFRM: none, L2TP (Linux
/// udp_lib_setsockopt; UDP_ENCAP_ESPINUDP needs CONFIG_XFRM)
const UDP_ENCAP_L2TPINUDP: i32 = 3;
/// Linux UDP_MAX_SEGMENTS
const UDP_MAX_SEGMENTS: usize = 1 << 7;

/// `UdpSock.uflags` bits (Linux UDP_FLAGS_*)
mod uf {
    pub const CORK: u32 = 1 << 0;
    pub const NO_CHECK6_TX: u32 = 1 << 1;
    pub const NO_CHECK6_RX: u32 = 1 << 2;
    pub const GRO_ENABLED: u32 = 1 << 3;
}

/// What a datagram's bytes and IP parameters leave open
#[derive(Clone, Copy)]
struct Dgram {
    sport: u16,
    dport: u16,
    /// UDP_SEGMENT (0: one datagram)
    gso: u16,
    mark: u32,
    priority: u32,
    /// The MTU it is made for (Linux cork->fragsize)
    fragsize: usize,
    /// Built by MSG_MORE or UDP_CORK sends
    corked: bool,
}

/// A corked datagram (Linux up->pending, up->len, inet->cork and the
/// sk_write_queue it fills): where it goes (the route and destination
/// port of inet->cork.fl), what the cork fixed, and its payload. The
/// source port, TTL without IP_TTL cmsg, PMTU mode and IP ID are the
/// socket's when it is sent, as Linux udp_send_skb and __ip_make_skb
/// read them.
struct Cork {
    rt: route::HeldRt,
    dport: u16,
    /// Linux cork->tos (the socket's or the IP_TOS cmsg's)
    tos: u8,
    /// Linux cork->ttl (an IP_TTL cmsg's; None: the socket's at send)
    ttl: Option<u8>,
    /// Linux cork->mark and cork->priority
    mark: u32,
    priority: u32,
    /// Linux cork->fragsize: the MTU when corked
    fragsize: usize,
    gso: u16,
    /// Bytes appended, the UDP header counted (Linux up->len)
    len: usize,
    data: Vec<u8>,
    /// MSG_CONFIRM of the send that corked it (Linux __ip_append_data
    /// marks the queue's first skb)
    confirm: bool,
    /// Its options (Linux cork->opt, ip_setup_cork)
    opt: Option<ipv4::TxOpt>,
}

/// Socket state protected by [`UdpSock::op`] (Linux `lock_sock`).
#[derive(Default)]
pub(super) struct UdpOp {
    cork: Option<Cork>,
    /// Its hash2 hash (Linux `udp_portaddr_hash`): set when hashed and on
    /// rehash under the socket lock.
    pub(super) portaddr_hash: u32,
    /// Its hash4 hash (Linux `udp_lrpa_hash`): set when hashed there under
    /// the socket lock.
    pub(super) lrpa_hash: u32,
}

/// A UDP socket
pub struct UdpSock {
    sk: Sock,
    pub inet: Inet,
    /// Socket lock (Linux lock_sock, which sleeps): bind, connect,
    /// disconnect, autobind, hash slot indices, and the datagram being corked
    op: crate::sync::Mutex<UdpOp>,
    /// A datagram is corked (Linux up->pending): set and cleared under
    /// `op`, read without it by sends choosing a path
    pending: AtomicBool,
    /// UDP_CORK, UDP_NO_CHECK6_*, UDP_GRO (Linux udp_flags)
    uflags: AtomicU32,
    /// UDP_SEGMENT (Linux gso_size)
    gso_size: AtomicU16,
    /// UDP_ENCAP (Linux encap_type)
    encap_type: AtomicU16,
    /// Connected (Linux TCP_ESTABLISHED state for datagram sockets)
    connected: AtomicBool,
    rxq: UdpRxq,
    /// Link on its port's hash slot (Linux sk_node)
    link: NullsLink,
    /// Link on its (address, port) hash2 slot (Linux udp_portaddr_node)
    link2: NullsLink,
    /// Link on its four-tuple's hash4 slot while connected (Linux
    /// udp_lrpa_node)
    link4: NullsLink,
    /// Its SO_REUSEPORT group (Linux sk_reuseport_cb)
    reuse: ReuseCb<UdpSock>,
    /// The table reference's deferred release (Linux SOCK_RCU_FREE)
    rcu: RcuPuts,
    me: Weak<UdpSock>,
}

/// socket(AF_INET, SOCK_DGRAM, 0)
pub fn create() -> Result<Arc<dyn ProtoOps>, KernelError> {
    let net = crate::net::current_net_ns();
    Ok(try_arc_cyclic(|me| UdpSock {
        sk: Sock::new(net, AF_INET, SOCK_DGRAM, IPPROTO_UDP),
        inet: Inet::default(),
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
    })?)
}

impl UdpSock {
    fn arc(&self) -> Arc<UdpSock> {
        self.me.upgrade().expect("udp socket alive")
    }

    /// How this socket looks to the bind rules (address `addr`)
    fn bind_info(&self, addr: Ipv4Addr) -> BindInfo {
        BindInfo {
            addr,
            dev: self.sk.bound_dev_if(),
            reuse: self.sk.flag(sf::REUSEADDR),
            reuseport: self.sk.flag(sf::REUSEPORT),
            uid: self.sk.cred.euid,
            ..Default::default()
        }
    }

    /// Claim `port` (0 = ephemeral) for receive address `addr`; caller
    /// holds `op`. Returns the port.
    fn get_port(&self, op: &mut UdpOp, addr: Ipv4Addr, port: u16) -> Result<u16, KernelError> {
        let me = self.arc();
        let info = self.bind_info(addr);
        let flow = Flow {
            proto: IPPROTO_UDP as u8,
            saddr: addr,
            ..Default::default()
        };
        let p = table::get_port(&me, op, &info, port, flow)?;
        // Linux udp_lib_get_port
        self.sk.net.mib.inuse_add(INUSE_UDP, true);
        Ok(p)
    }

    /// Linux inet_autobind: an ephemeral port on the bound address
    fn autobind(&self) -> Result<(), KernelError> {
        let mut g = self.op.lock();
        self.autobind_locked(&mut g)
    }

    /// `autobind` with `op` held
    fn autobind_locked(&self, op: &mut UdpOp) -> Result<(), KernelError> {
        let a = self.inet.get();
        if a.sport != 0 {
            return Ok(());
        }
        let p = self
            .get_port(op, a.rcv_saddr, 0)
            .map_err(|_| KernelError::WouldBlock)?;
        self.inet.addr.lock().sport = p;
        Ok(())
    }

    /// Linux udp_lib_unhash
    fn unhash(&self, op: &mut UdpOp) {
        if table::unhash(self, op) {
            self.sk.net.mib.inuse_add(INUSE_UDP, false);
        }
    }

    /// Linux __udp_disconnect: the peer and bound device cleared; an
    /// address bind() did not fix reset (rehashed if the port stays),
    /// a port it did not fix released
    fn disconnect(&self) {
        let mut g = self.op.lock();
        // Before the peer is cleared, and whatever is bound: neither
        // `rehash` nor `unhash` runs for a socket bound to an address
        // and a port (Linux udp_unhash4_on_disconnect)
        table::unhash4_on_disconnect(self, &mut g);
        self.connected.store(false, Ordering::Release);
        self.sk.set_bound_dev_if(0);
        let (addr_lock, port_lock) = {
            let mut a = self.inet.addr.lock();
            a.daddr = Ipv4Addr::default();
            a.dport = 0;
            if !a.addr_lock {
                a.rcv_saddr = Ipv4Addr::default();
                a.saddr = Ipv4Addr::default();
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

    /// Destination of a send: msg_name or the connected peer
    fn dest(&self, m: &SendMsg<'_>) -> Result<(Ipv4Addr, u16, bool), KernelError> {
        if let Some(a) = &m.addr {
            let (addr, port) = af_inet::sin_parse(a, true)?;
            if port == 0 {
                return Err(KernelError::InvalidArgument);
            }
            return Ok((addr, port, false));
        }
        if !self.connected.load(Ordering::Acquire) {
            return Err(KernelError::DestAddrRequired);
        }
        let a = self.inet.get();
        Ok((a.daddr, a.dport, true))
    }

    /// Output route checked for broadcast permission (EACCES without
    /// SO_BROADCAST)
    fn route(
        &self,
        daddr: Ipv4Addr,
        saddr: Ipv4Addr,
        oif: u32,
        dport: u16,
        tos: u8,
        mark: u32,
    ) -> Result<route::Rtable, KernelError> {
        // Linux ip_route_connect / udp_sendmsg's flowi4_init_output
        let mut k = self
            .sk
            .out_key(IPPROTO_UDP as u8, self.inet.get().sport, dport);
        (k.tos, k.mark) = (tos & 0xfc, mark);
        k.anysrc = self.inet.anysrc();
        let rt = route::output_key(&self.sk.net, daddr, saddr, oif, &k)
            .inspect_err(|e| self.sk.net.mib.route_err(e))?;
        if rt.rtype == RouteType::Broadcast && !self.sk.flag(sf::BROADCAST) {
            return Err(KernelError::PermissionDenied);
        }
        Ok(rt)
    }

    /// IP_MTU: path MTU towards the connected peer (Linux: ENOTCONN
    /// without a cached route)
    fn mtu(&self) -> Result<i32, KernelError> {
        if !self.connected.load(Ordering::Acquire) {
            return Err(KernelError::NotConnected);
        }
        let a = self.inet.get();
        let rt = route::output(&self.sk.net, a.daddr, a.saddr, self.sk.bound_dev_if())
            .map_err(|_| KernelError::NotConnected)?;
        Ok(rt.mtu as i32)
    }

    /// Copy datagram `skb` from offset `off` (Linux udp_recvmsg): data
    /// (MSG_TRUNC when the buffer is shorter than the rest, or is not
    /// past it and shorter than the datagram), source address, SOL_SOCKET
    /// and IP control messages. Returns the length recvmsg reports (the
    /// datagram's with MSG_TRUNC in `flags`).
    fn deliver(
        &self,
        m: &mut RecvMsg<'_>,
        skb: &SkBuff,
        flags: i32,
        off: usize,
    ) -> Result<usize, KernelError> {
        let crate::net::skb::SkbCb::Inet(cb) = skb.cb else {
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
            m.name = Some(af_inet::sin_bytes(cb.info.saddr_v4(), cb.sport));
        }
        dgram::sock_cmsgs(&self.sk, m, skb.tstamp, skb.dropcount);
        if self.uflag(uf::GRO_ENABLED) && skb.gso.is_gso() {
            // Linux udp_cmsg_recv, before the IP ones
            let size = i32::from(skb.gso.size);
            m.cmsg.put(SOL_UDP, UDP_GRO, &size.to_ne_bytes());
        }
        self.inet
            .recv_cmsgs(&self.sk.net, &mut m.cmsg, &cb.info, Some(skb));
        Ok(if flags & crate::net::msg::MSG_TRUNC != 0 {
            ulen
        } else {
            n
        })
    }

    fn uflag(&self, f: u32) -> bool {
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
    /// udp_send_skb's checks of a GSO datagram)?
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

    /// Send `data` as a datagram, or with `gso` as datagrams of `gso`
    /// bytes in one GSO skb (Linux udp_send_skb), counting it once; EMSGSIZE
    /// past the MTU also queued with IP_RECVERR (Linux __ip_append_data)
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
            // Linux udp_send_skb
            Ok(sent) => {
                if sent {
                    mib.udp.inc(UDP_MIB_OUTDATAGRAMS);
                }
                Ok(())
            }
            Err(KernelError::MessageTooLong) => {
                // Linux __ip_append_data: IP_RECVERR also queues it
                // (msg_name port: the connected one)
                let e = KernelError::MessageTooLong;
                let a = self.inet.get();
                af_inet::ip_local_error(&self.sk, &self.inet, e, rt.daddr, a.dport, mtu);
                Err(e)
            }
            Err(e) => {
                // Linux udp_sendmsg's out: no kernel memory (the
                // discard counted where it failed)
                if e == KernelError::NoBufferSpace {
                    mib.udp.inc(UDP_MIB_SNDBUFERRORS);
                }
                Err(e)
            }
        }
    }

    /// Append `data` (`ulen` bytes counted: the header too for the
    /// first) to the corked datagram, sending it unless `more` (Linux
    /// udp_sendmsg's do_append_data with ip_append_data): past the
    /// largest datagram the socket may send, everything corked is
    /// dropped (udp_flush_pending_frames) and EMSGSIZE also queued
    /// with IP_RECVERR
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
        // Linux __ip_append_data: a GSO cork may reach IP_MAX_MTU, else
        // the MTU unless fragmenting is allowed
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
            let dport = self.inet.get().dport;
            af_inet::ip_local_error(&self.sk, &self.inet, e, daddr, dport, now.err_mtu(mtu));
            return Err(e);
        }
        if c.data.try_reserve(data.len()).is_err() {
            self.sk.net.mib.out_discard();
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

    /// Send the corked datagram (Linux udp_push_pending_frames): from
    /// the socket's port now, which a disconnect may have cleared
    fn push(&self, g: &mut Option<Cork>) -> Result<(), KernelError> {
        let Some(c) = g.take() else {
            return Ok(());
        };
        self.pending.store(false, Ordering::Relaxed);
        let mut p = self.inet.params_segs(gso_segs(c.gso, c.data.len()));
        p.tos = c.tos;
        p.ttl = c.ttl.unwrap_or(p.ttl);
        p.confirm = c.confirm;
        p.opt = c.opt;
        let d = Dgram {
            sport: self.inet.get().sport,
            dport: c.dport,
            gso: c.gso,
            mark: c.mark,
            priority: c.priority,
            fragsize: c.fragsize,
            corked: true,
        };
        let Some(rt) = c.rt.get(&self.sk.net) else {
            // Linux udp_send_skb: sent, as far as it knows
            self.gso_ok(&d, &p.opt, c.data.len())?;
            let mib = &self.sk.net.mib;
            mib.ip.inc(IPSTATS_MIB_OUTREQUESTS);
            mib.udp.inc(UDP_MIB_OUTDATAGRAMS);
            return Ok(());
        };
        self.send_out(&rt, d, &c.data, p)
    }

    /// Drop the corked datagram (Linux udp_flush_pending_frames)
    fn flush(&self, g: &mut Option<Cork>) {
        *g = None;
        self.pending.store(false, Ordering::Relaxed);
    }

    /// The UDP_SEGMENT size of a send (Linux udp_cmsg_send): a SOL_UDP
    /// message may only be UDP_SEGMENT (a u16)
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

    /// Linux udp_lib_setsockopt for SOL_UDP
    fn udp_setsockopt(&self, opt: i32, v: OptIn) -> Result<(), KernelError> {
        let val = v.int()?;
        match opt {
            UDP_CORK => {
                self.set_uflag(uf::CORK, val != 0);
                if val == 0 {
                    let mut g = self.op.lock();
                    // Linux ignores udp_push_pending_frames' result here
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

    /// Linux udp_lib_getsockopt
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

    /// Build and send one datagram: whether it went out, false if the
    /// send's ENOBUFS was swallowed (`send_err`)
    fn xmit(
        &self,
        rt: &route::Rtable,
        d: Dgram,
        data: &[u8],
        p: IpParams,
    ) -> Result<bool, KernelError> {
        // Linux __ip_append_data's error path counts the discard
        let nobufs = || {
            self.sk.net.mib.out_discard();
            KernelError::NoBufferSpace
        };
        let gso = Gso::new(GsoType::UdpL4, d.gso, data.len());
        // The packets of a GSO skb share its payload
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
        // Linux udp_send_skb: no checksum with SO_NO_CHECK, else
        // udp4_hwcsum, which the device, or IP before it fragments,
        // finishes
        if self.sk.flag(sf::NO_CHECK) {
            h[6..8].fill(0);
        } else {
            let len = (UDP_HLEN + data.len()) as u16;
            let init = ipv4::pseudo_header_checksum(saddr, rt.daddr, IPPROTO_UDP as u8, len);
            h[6..8].copy_from_slice(&pseudo(init).to_be_bytes());
            skb.csum_partial(6);
        }
        // One that sends were added to is summed here (Linux
        // __ip_append_data: no CHECKSUM_PARTIAL with MSG_MORE, unless it
        // is cut into segments)
        if d.corked && !gso.is_gso() && !skb.checksum_help() {
            return Err(nobufs());
        }
        {
            let m = skb.v4_or_init();
            m.saddr = saddr;
            m.daddr = rt.daddr;
        }
        (skb.mark, skb.priority) = (d.mark, d.priority);
        // Linux udp_send_skb: what ip_send_skb failed with
        match ipv4::ip_send_rt(&self.sk.net, rt, skb, IPPROTO_UDP as u8, p) {
            Ok(()) => Ok(true),
            // Linux __ip_append_data: no discard counted
            Err(KernelError::MessageTooLong) => Err(KernelError::MessageTooLong),
            Err(e) => {
                let mib = &self.sk.net.mib;
                // ip_send_skb counts the discard either way
                mib.out_discard();
                match send_err(e, self.inet.flag(af_inet::ipf::RECVERR)) {
                    Some(e) => Err(e),
                    None => {
                        mib.udp.inc(UDP_MIB_SNDBUFERRORS);
                        Ok(false)
                    }
                }
            }
        }
    }
}

/// What the sender sees of a send that failed past building the
/// datagram (Linux udp_send_skb, raw_sendmsg): ENOBUFS (a full device queue) is
/// swallowed, None, unless IP_RECVERR asks for errors
pub fn send_err(e: KernelError, recverr: bool) -> Option<KernelError> {
    (e != KernelError::NoBufferSpace || recverr).then_some(e)
}

/// Per-message parameters from sendmsg control data (Linux
/// ip_cmsg_send: IP_RETOPTS, IP_PKTINFO, IP_TTL, IP_TOS, IP_PROTOCOL, and
/// __sock_cmsg_send's SO_MARK and SO_PRIORITY)
#[derive(Default)]
pub struct TxCmsg {
    pub oif: u32,
    pub saddr: Ipv4Addr,
    pub ttl: Option<u8>,
    pub tos: Option<u8>,
    /// IP_PROTOCOL: what an IP_HDRINCL packet is routed as (Linux
    /// ipc->protocol, of no use to the others)
    pub protocol: Option<u8>,
    /// SO_MARK and SO_PRIORITY (Linux ipc->sockc)
    pub sockc: SockCm,
    /// IP_RETOPTS: options for this datagram (Linux ipc->opt)
    pub opt: Option<crate::net::inet::options::IpOptions>,
}

impl TxCmsg {
    /// The datagram's options to `daddr`: the message's, else the
    /// socket's (Linux udp_sendmsg / raw_sendmsg: ipc.opt, else a copy
    /// of inet_opt)
    pub fn opt(&self, inet: &Inet, daddr: Ipv4Addr) -> Option<ipv4::TxOpt> {
        ipv4::TxOpt::of(self.opt.or_else(|| inet.options()), daddr)
    }
}

/// The parameters of a send on `sk` with control data `c`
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
        // An int from `min` to 255
        let int = |min| match <[u8; 4]>::try_from(d).map(i32::from_ne_bytes) {
            Ok(v) if (min..=255).contains(&v) => Ok(v as u8),
            _ => Err(KernelError::InvalidArgument),
        };
        match ty {
            // Linux ip_cmsg_send: at most 40 bytes of it
            af_inet::IP_RETOPTS => {
                let n = d.len().min(crate::net::inet::options::MAX_OPTLEN);
                t.opt = Some(af_inet::options_get(&sk.net, &d[..n])?);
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
                // Or a byte
                let v = if let [v] = d { *v } else { int(0)? };
                t.tos = Some(v);
                t.sockc.priority = rt_tos2priority(v);
            }
            af_inet::IP_PROTOCOL => t.protocol = Some(int(1)?),
            _ => return Err(KernelError::InvalidArgument),
        }
    }
    Ok(t)
}

impl ProtoOps for UdpSock {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn sk(&self) -> &Sock {
        &self.sk
    }

    fn release(&self) {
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

    /// Linux inet_bind for UDP
    fn bind(&self, a: &[u8]) -> Result<(), KernelError> {
        let (addr, port, ty) = af_inet::bind_check(&self.sk, &self.inet, a)?;
        let mut g = self.op.lock();
        if self.inet.get().sport != 0 {
            return Err(KernelError::InvalidArgument);
        }
        let no_port = port == 0 && self.inet.flag(af_inet::ipf::BIND_NO_PORT);
        // Like Linux inet_bind: the address is set before the port table
        // entry is published (lookups read it under the table lock) and
        // reset if that fails
        let saddr = if matches!(ty, RouteType::Multicast | RouteType::Broadcast) {
            Ipv4Addr::default()
        } else {
            addr
        };
        self.inet.set_saddrs(addr, saddr);
        let p = if no_port {
            0
        } else {
            match self.get_port(&mut g, addr, port) {
                Ok(p) => p,
                Err(e) => {
                    self.inet
                        .set_saddrs(Ipv4Addr::default(), Ipv4Addr::default());
                    return Err(e);
                }
            }
        };
        let mut s = self.inet.addr.lock();
        s.sport = p;
        s.addr_lock = !addr.is_unspecified();
        s.port_lock = port != 0;
        Ok(())
    }

    /// Linux inet_dgram_connect + __ip4_datagram_connect
    fn connect(&self, a: &[u8], _nonblock: bool) -> Result<(), KernelError> {
        if af_inet::sa_family(a)? == AF_UNSPEC {
            self.disconnect();
            return Ok(());
        }
        let (daddr, dport) = af_inet::sin_parse(a, false)?;
        // One socket-lock hold for autobind and the connect (Linux
        // lock_sock around both)
        let mut g = self.op.lock();
        self.autobind_locked(&mut g)?;
        let cur = self.inet.get();
        let rt = self.route(
            daddr,
            cur.saddr,
            self.sk.bound_dev_if(),
            dport,
            self.inet.tos(),
            self.sk.mark.load(Ordering::Relaxed),
        )?;
        // Linux __ip4_datagram_connect: addresses before the rehash
        let mut s = self.inet.addr.lock();
        s.daddr = rt.daddr;
        s.dport = dport;
        if s.saddr.is_unspecified() {
            s.saddr = rt.saddr;
        }
        let rehash = s.rcv_saddr.is_unspecified();
        if rehash {
            s.rcv_saddr = rt.saddr;
        }
        drop(s);
        if rehash {
            table::rehash(self, &mut g);
        }
        self.connected.store(true, Ordering::Release);
        // Linux __ip4_datagram_connect: reuseport_has_conns_set
        if !self.reuse.is_none() {
            self.reuse.set_conns(&sock_reuseport::lock());
        }
        table::hash4(self, &mut g);
        Ok(())
    }

    fn getname(&self, peer: bool) -> Result<Vec<u8>, KernelError> {
        if peer {
            // Load `connected` (Acquire) before `inet.get()` so peer address
            // fields stored before `connected.store(true, Release)` are
            // visible.
            if !self.connected.load(Ordering::Acquire) {
                return Err(KernelError::NotConnected);
            }
            let a = self.inet.get();
            if a.dport == 0 {
                return Err(KernelError::NotConnected);
            }
            return Ok(af_inet::sin_bytes(a.daddr, a.dport));
        }
        let a = self.inet.get();
        let addr = if a.rcv_saddr.is_unspecified() {
            a.saddr
        } else {
            a.rcv_saddr
        };
        Ok(af_inet::sin_bytes(addr, a.sport))
    }

    /// Linux udp_poll / datagram_poll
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

    /// Payload length of the first queued datagram (Linux
    /// first_packet_length)
    fn inq(&self) -> usize {
        self.rxq.inq()
    }

    /// Linux inet_shutdown for datagram sockets: ENOTCONN when not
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
            SOL_IP => Some(self.inet.setsockopt(&self.sk, opt, v)),
            SOL_UDP => Some(self.udp_setsockopt(opt, v)),
            _ => Some(Err(KernelError::NoProtocolOption)),
        }
    }

    fn getsockopt(&self, level: i32, opt: i32) -> Option<Result<OptOut, KernelError>> {
        match level {
            SOL_SOCKET => None,
            SOL_IP if opt == af_inet::IP_MTU => Some(self.mtu().map(OptOut::Int)),
            SOL_IP => Some(self.inet.getsockopt(opt)),
            SOL_UDP => Some(self.udp_getsockopt(opt)),
            // Linux do_ip_getsockopt: other levels are EOPNOTSUPP
            _ => Some(Err(KernelError::OperationNotSupported)),
        }
    }

    /// Linux udp_sendmsg: with UDP_CORK or MSG_MORE the data is corked
    /// (appended to a datagram sent when a send without either comes,
    /// or UDP_CORK is cleared); a send to a corked socket appends,
    /// whatever its address and control messages
    fn sendmsg(&self, m: &mut SendMsg<'_>, flags: i32) -> Result<usize, KernelError> {
        // Linux inet_sendmsg -> inet_send_prepare: an unhashed socket
        // (never bound, or disconnected) gets an ephemeral port before
        // udp_sendmsg runs, a corked one too
        self.autobind()?;
        let len = m.data.len();
        if len > 0xffff {
            return Err(KernelError::MessageTooLong);
        }
        if flags & MSG_OOB != 0 {
            return Err(KernelError::OperationNotSupported);
        }
        let corkreq = self.uflag(uf::CORK) || flags & MSG_MORE != 0;
        if self.pending.load(Ordering::Relaxed) {
            let mut g = self.op.lock();
            if g.cork.is_some() {
                // Linux ip_append_data: a probe appends nothing (and
                // pushes the cork unless more is to come)
                if flags & MSG_PROBE != 0 {
                    self.append(&mut g.cork, &[], 0, corkreq)?;
                    return Ok(len);
                }
                // Linux do_append_data: any ip_append_data error (a
                // fault copying the data included) drops the cork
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
        let (daddr, dport, _connected) = self.dest(m)?;
        let gso = self.cmsg_gso(&m.control)?;
        let c = tx_cmsgs(&self.sk, &m.control)?;
        let data = m.data.take(len)?;
        let a: InetAddr = self.inet.get();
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
        // Linux udp_sendmsg: a source route goes to its first hop
        let opt = c.opt(&self.inet, daddr);
        let hop = ipv4::TxOpt::first_hop(&opt, daddr);
        let rt = self.route(
            hop,
            saddr,
            oif,
            dport,
            c.tos.unwrap_or_else(|| self.inet.tos()),
            c.sockc.mark,
        )?;
        // Linux udp_sendmsg's do_confirm; then ip_make_skb or
        // ip_append_data send nothing for a probe
        if flags & MSG_CONFIRM != 0 && flags & MSG_PROBE != 0 {
            route::confirm_neigh(&rt, hop);
        }
        if flags & MSG_PROBE != 0 {
            return Ok(len);
        }
        // Linux sock_alloc_send_pskb, for the datagram's first skb (a
        // corked one's later appends allocate with no error check,
        // __ip_append_data with transhdrlen 0): a pending error first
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
            // Linux: "socket already corked" by a racing send
            return Err(KernelError::InvalidArgument);
        }
        g.cork = Some(Cork {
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
        });
        self.pending.store(true, Ordering::Relaxed);
        self.append(&mut g.cork, &data, len + UDP_HLEN, corkreq)?;
        Ok(len)
    }

    /// Linux udp_recvmsg
    fn recvmsg(&self, m: &mut RecvMsg<'_>, flags: i32) -> Result<usize, KernelError> {
        if flags & MSG_ERRQUEUE != 0 {
            return af_inet::ip_recv_error(&self.sk, &self.inet, m);
        }
        let mut off = self.sk.peek_offset(flags);
        let Some(d) = self.rxq.recv(&self.sk, flags, &mut off)? else {
            return Ok(0);
        };
        let peeking = flags & MSG_PEEK != 0;
        let r = self.deliver(m, &d, flags, off.max(0) as usize);
        if !peeking {
            // Linux udp_recvmsg: a datagram is counted when it is read
            let f = if r.is_ok() {
                UDP_MIB_INDATAGRAMS
            } else {
                self.sk.drops.fetch_add(1, Ordering::Relaxed);
                UDP_MIB_INERRORS
            };
            self.sk.net.mib.udp.inc(f);
        }
        // Linux skb_consume_udp: the peek offset moves past what a peek
        // returned, back by what a read consumed (no-op when SO_PEEK_OFF < 0)
        if let Ok(n) = r {
            let n = n as i32;
            self.sk.peek_offset_bwd(if peeking { -n } else { n });
        }
        r
    }

    /// Linux sk_set_peek_off via udp_set_peek_off
    fn set_peek_off(&self, val: i32) -> Option<Result<(), KernelError>> {
        let _g = self.op.lock();
        self.sk.set_peek_off(val);
        Some(Ok(()))
    }

    fn set_incoming_cpu(&self, val: i32) {
        let _g = self.op.lock();
        if self.reuse.is_none() {
            return self.sk.set_incoming_cpu(val);
        }
        self.reuse
            .set_incoming_cpu(self, val, &sock_reuseport::lock());
    }

    fn has_set_peek_off(&self) -> bool {
        true
    }
}

/// Receive a UDP packet (from ip_rcv; thread context; the device's
/// namespace). The skb itself is queued to the socket, trimmed to the
/// datagram and pulled to its payload (Linux __udp4_lib_rcv ->
/// udp_queue_rcv_skb).
pub fn udp_rcv(mut skb: SkBuff) {
    let (Some(net), Some(v4)) = (skb.net(), skb.v4()) else {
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
        // Linux short_packet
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
    let k = Key {
        saddr,
        sport: u16::from_be_bytes([b[0], b[1]]),
        daddr,
        dport: u16::from_be_bytes([b[2], b[3]]),
        dif,
    };
    let info = RxInfo::of(&net, &skb);
    if skb.trim(len - ulen).is_none() || skb.pull(UDP_HLEN).is_none() {
        udp.inc(UDP_MIB_INERRORS);
        return;
    }
    dgram::prepare(&mut skb, info, k.sport);
    if is_bcast || daddr.is_multicast() {
        return table::mcast_deliver(&net, skb, &k);
    }
    match table::lookup(&net, &k) {
        Some(s) => queue_rcv(&net, &s, skb),
        None => {
            udp.inc(UDP_MIB_NOPORTS);
            crate::net::inet::icmp::port_unreach(&net, &skb);
        }
    }
}

/// Queue a datagram to `s`, counting a drop (Linux __udp_queue_rcv_skb:
/// a full buffer is RcvbufErrors, no memory MemErrors, both InErrors)
fn queue_rcv(net: &crate::net::NetNamespace, s: &UdpSock, mut skb: SkBuff) {
    // Linux udp_unexpected_gso, then udp_rcv_segment: a socket without
    // UDP_GRO gets the datagrams one by one
    if !skb.gso.is_gso() || s.uflag(uf::GRO_ENABLED) {
        return queue_rcv_one(net, s, skb);
    }
    match skb.rcv_segments(Gfp::ATOMIC) {
        Ok(mut q) => {
            while let Some(d) = q.pop_front() {
                queue_rcv_one(net, s, *d);
            }
        }
        Err(_) => {
            s.sk.drops.fetch_add(1, Ordering::Relaxed);
            net.mib.udp.inc(UDP_MIB_INERRORS);
        }
    }
}

/// Queue one datagram, or with UDP_GRO one skb of several (Linux
/// udp_queue_rcv_one_skb)
fn queue_rcv_one(net: &crate::net::NetNamespace, s: &UdpSock, mut skb: SkBuff) {
    // Linux udp_queue_rcv_one_skb -> sk_filter_trim_cap(sk, skb,
    // sizeof(udphdr)): filter sees the UDP header at offset 0 and never
    // trims below UDP_HLEN; drops jump to `drop:` which increments
    // UDP_MIB_INERRORS and sk_drops.
    if s.sk.has_filter() {
        if skb.unpull(UDP_HLEN).is_none() {
            net.mib.udp.inc(UDP_MIB_INERRORS);
            s.sk.drops.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let keep = s.sk.filter_trim_cap(&mut skb, UDP_HLEN, 0x0800);
        if !keep || skb.pull(UDP_HLEN).is_none() {
            net.mib.udp.inc(UDP_MIB_INERRORS);
            s.sk.drops.fetch_add(1, Ordering::Relaxed);
            return;
        }
    }
    // Linux __udp_queue_rcv_skb: a connected socket follows its flow
    if !s.inet.get().daddr.is_unspecified() {
        s.sk.incoming_cpu_update();
    }
    let rmem_min = net.sysctl.udp_rmem_min.load(Ordering::Relaxed) as usize;
    let Err(e) = s.rxq.enqueue(&s.sk, rmem_min, skb) else {
        return;
    };
    let udp = &net.mib.udp;
    udp.inc(match e {
        dgram::QueueErr::RcvBuf => UDP_MIB_RCVBUFERRORS,
        dgram::QueueErr::NoMem => UDP_MIB_MEMERRORS,
    });
    udp.inc(UDP_MIB_INERRORS);
}

/// An ICMP error about a datagram we sent (Linux udp_err): the socket
/// that sent it gets the error queued (IP_RECVERR) and/or as its pending
/// error; without IP_RECVERR only hard errors on connected sockets count
///
/// A path MTU or a redirect is remembered before a socket is looked for
/// (Linux udp_err_update_exception): whether one is learned must not tell
/// an off-path sender which port is in use.
pub fn udp_err(net: &crate::net::NetNamespace, e: &crate::net::inet::icmp::IcmpErr<'_>) {
    crate::net::inet::icmp::update_route(net, e);
    let l4 = e.l4();
    let (sport, dport) = (
        u16::from_be_bytes([l4[0], l4[1]]),
        u16::from_be_bytes([l4[2], l4[3]]),
    );
    let k = Key {
        saddr: e.inner_daddr(),
        sport: dport,
        daddr: e.inner_saddr(),
        dport: sport,
        dif: e.rx.ifindex,
    };
    let Some(s) = table::lookup(net, &k) else {
        // Linux __udp4_lib_err: no socket for it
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
    if s.inet.flag(af_inet::ipf::RECVERR) {
        af_inet::ip_icmp_error(&s.sk, e, err, dport, &l4[UDP_HLEN..]);
    } else if !hard || !s.connected.load(Ordering::Acquire) {
        return;
    }
    s.sk.set_err(err);
}

/// Verify a received UDP checksum (pseudo header + header + data sum to
/// 0xffff)
fn csum_ok(saddr: Ipv4Addr, daddr: Ipv4Addr, pkt: View<'_>) -> bool {
    csum(saddr, daddr, pkt) == 0
}

/// How many datagrams `len` bytes make with UDP_SEGMENT `gso`
fn gso_segs(gso: u16, len: usize) -> u16 {
    Gso::new(GsoType::UdpL4, gso, len).segs.max(1)
}

/// What the checksum field adds to make `pkt` sum up with its pseudo
/// header: 0 if it does already
fn csum(saddr: Ipv4Addr, daddr: Ipv4Addr, pkt: View<'_>) -> u16 {
    let init = ipv4::pseudo_header_checksum(saddr, daddr, IPPROTO_UDP as u8, pkt.len() as u16);
    finish(init, csum_view(pkt))
}

/// `/proc/net/udp` (Linux udp4_seq_show): every bound socket of the
/// `net` by hash slot, addresses as raw network-order hex, lines padded
/// to 127 columns; generated under RCU into a buffer that never grows
pub fn proc_net_udp(net: &crate::net::NetNamespace) -> Vec<u8> {
    use core::fmt::Write;
    crate::fs::filesystems::proc::seq::generate(|m| {
        m.setwidth(127);
        let _ = write!(
            m,
            "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops"
        );
        m.pad('\n');
        let raw = |a: Ipv4Addr| u32::from_ne_bytes(a.to_be_bytes());
        // A socket moving slots meanwhile may be missed or listed
        // twice, as Linux's seq walk of the slots
        let g = crate::sync::rcu::read_lock();
        for (i, slot) in table::hash_slots().iter().enumerate() {
            for e in slot.head.iter_rcu(&g) {
                let s = e.get();
                if s.sk.net.id != net.id {
                    continue;
                }
                let a = s.inet.get();
                // TCP_ESTABLISHED (1) when connected, else TCP_CLOSE (7)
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
                    raw(a.rcv_saddr),
                    a.sport,
                    raw(a.daddr),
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
    })
}

/// As inet_diag shows it (Linux inet_sk_diag_fill, udp_diag_get_info)
fn diag_entry(s: &UdpSock) -> InetDiagEntry<'_> {
    let a = s.inet.get();
    let rmem = s.rxq.rmem();
    InetDiagEntry {
        state: if s.connected.load(Ordering::Acquire) {
            1
        } else {
            7
        },
        sport: a.sport,
        dport: a.dport,
        saddr: a.rcv_saddr,
        daddr: a.daddr,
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

/// Walk the bound UDP sockets of `net` from `pos` on, under RCU (Linux
/// udp_diag_dump)
pub(crate) fn walk_diag(
    net: &crate::net::NetNamespace,
    pos: &mut Pos,
    want: &InetWant,
    emit: &mut dyn FnMut(&InetDiagEntry<'_>) -> bool,
) {
    for slot in table::hash_slots().iter().skip(pos.slot) {
        // A filter of 64 KiB may run for every socket
        crate::task::sched::cond_resched();
        let g = crate::sync::rcu::read_lock();
        let mine = slot.head.iter_rcu(&g).map(|e| e.get());
        let mine = mine.filter(|s| s.sk.net.id == net.id);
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

/// Run `f` on the socket a datagram from `src` to `dst` would reach
/// (Linux udp_diag_dump_one: __udp4_lib_lookup)
pub(crate) fn diag_one(
    net: &crate::net::NetNamespace,
    src: (Ipv4Addr, u16),
    dst: (Ipv4Addr, u16),
    dif: u32,
    f: &mut dyn FnMut(&InetDiagEntry<'_>) -> Result<(), KernelError>,
) -> Option<Result<(), KernelError>> {
    let k = table::Key {
        saddr: src.0,
        sport: src.1,
        daddr: dst.0,
        dport: dst.1,
        dif,
    };
    table::lookup(net, &k).map(|s| f(&diag_entry(&s)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Linux udp_send_skb: a send's ENOBUFS is the sender's only with
    /// IP_RECVERR; other errors always are
    #[test]
    fn enobufs_swallowed() {
        let nb = KernelError::NoBufferSpace;
        assert_eq!(send_err(nb, false), None);
        assert_eq!(send_err(nb, true), Some(nb));
        let u = KernelError::HostUnreachable;
        assert_eq!(send_err(u, false), Some(u));
    }
}
