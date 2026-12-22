//! Raw IPv6 sockets: `socket(AF_INET6, SOCK_RAW, protocol)` (Linux `net/ipv6/raw.c`).
//!
//! Requires `CAP_NET_RAW`. Receives IPv6 upper-layer payloads (without the
//! 40-byte IPv6 header, matching Linux `rawv6_rcv`), supports `ICMPV6_FILTER`
//! (`SOL_ICMPV6 = 58`, opt 1), `IPV6_CHECKSUM`, automatic ICMPv6 checksum
//! filling, `IPV6_PKTINFO`/`IPV6_HOPLIMIT`/`IPV6_TCLASS` cmsgs, and
//! `IPV6_HDRINCL`.

use alloc::collections::VecDeque;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::io::poll::{POLLIN, POLLOUT, POLLRDNORM, POLLWRBAND, POLLWRNORM};
use crate::mm::alloc::page_alloc::Gfp;
use crate::net::NetNamespace;
use crate::net::core::dev;
use crate::net::csum::{csum, finish};
use crate::net::inet6::af_inet6::{
    ICMPV6_FILTER, IPPROTO_ICMPV6, Inet6, RxInfo6, SOL_ICMPV6, SOL_IPV6, emit_rx_cmsg6,
    encode_sin6, ip6f, parse_sin6, parse_sin6_or_unspec, parse_tx_cmsg6,
};
use crate::net::inet6::ifaddr::ipv6_chk_addr;
use crate::net::inet6::ipv6::{
    self, IPV6_HLEN, Ipv6Addr, Ipv6Hdr, NEXTHDR_ICMP, pseudo_header_checksum,
};
use crate::net::inet6::route::{Flowi6, ip6_route_output};
use crate::net::mib::INUSE_RAW6;
use crate::net::msg::{MSG_DONTWAIT, MSG_PEEK, MSG_TRUNC, RecvMsg, SendMsg};
use crate::net::skb::{Ip6Meta, SkBuff};
use crate::net::sock::Sock;
use crate::net::socket::{AF_INET6, OptIn, OptOut, ProtoOps, SIOCINQ, SOCK_RAW};
use crate::sync::Spinlock;
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc_cyclic;

const IPPROTO_RAW: i32 = 255;

/// Snapshot entry for `/proc/net/raw6`.
#[derive(Clone, Copy)]
pub struct Raw6DiagRow {
    pub laddr: Ipv6Addr,
    pub raddr: Ipv6Addr,
    pub proto: u8,
    pub rxq_bytes: usize,
    pub uid: u32,
    pub ino: u64,
}

static RAW6_TABLE: Spinlock<Vec<Weak<Raw6Sock>>> = Spinlock::new(Vec::new());

fn raw6_register(s: &Arc<Raw6Sock>) {
    let mut t = RAW6_TABLE.lock();
    t.retain(|w| w.strong_count() > 0);
    crate::util::kalloc::with_gfp(crate::mm::alloc::page_alloc::Gfp::ATOMIC, || {
        if t.try_reserve(1).is_ok() {
            t.push(Arc::downgrade(s));
        }
    });
}

fn raw6_unregister(ptr: *const Raw6Sock) {
    let mut t = RAW6_TABLE.lock();
    t.retain(|w| w.strong_count() > 0 && w.as_ptr() != ptr);
}

pub fn snapshot_diag(net: &NetNamespace) -> Vec<Raw6DiagRow> {
    let all: Vec<Arc<Raw6Sock>> = {
        let t = RAW6_TABLE.lock();
        crate::util::kalloc::with_gfp(crate::mm::alloc::page_alloc::Gfp::ATOMIC, || {
            t.iter().filter_map(Weak::upgrade).collect()
        })
    };
    let mut out = Vec::new();
    for s in all {
        if s.sk.net.id != net.id {
            continue;
        }
        let row = {
            let st = s.state.lock();
            Raw6DiagRow {
                laddr: st.laddr,
                raddr: st.raddr,
                proto: s.proto,
                rxq_bytes: s.rxq_bytes.load(Ordering::Relaxed),
                uid: s.sk.cred.euid,
                ino: s.sk.ino.load(Ordering::Relaxed),
            }
        };
        out.push(row);
    }
    out
}

struct Raw6Pkt {
    data: Vec<u8>,
    info: RxInfo6,
}

struct Raw6State {
    laddr: Ipv6Addr,
    lscope: u32,
    raddr: Ipv6Addr,
    rscope: u32,
    bound: bool,
    connected: bool,
    /// `struct icmp6_filter`: 256-bit mask where bit `t` set = block type `t`.
    icmp6_filter: [u32; 8],
}

pub struct Raw6Sock {
    pub sk: Sock,
    pub inet6: Inet6,
    proto: u8,
    state: Spinlock<Raw6State>,
    rxq: Spinlock<VecDeque<Raw6Pkt>>,
    rxq_bytes: AtomicUsize,
    inuse_counted: AtomicBool,
}

pub fn create(protocol: i32) -> Result<Arc<dyn ProtoOps>, KernelError> {
    let net = crate::net::current_net_ns();
    if !(0..=255).contains(&protocol) {
        return Err(KernelError::ProtocolNotSupported);
    }
    let sk = Sock::new(net.clone(), AF_INET6, SOCK_RAW, protocol);
    if !crate::task::capable(crate::task::CAP_NET_RAW) {
        return Err(KernelError::NotPermitted);
    }
    let inet6 = Inet6::new(&net);
    if protocol == IPPROTO_RAW {
        inet6.set_flag(ip6f::HDRINCL, true);
    } else if protocol == IPPROTO_ICMPV6 {
        inet6.set_checksum_off(2);
    }
    net.mib.inuse_add(INUSE_RAW6, true);
    let sock = try_arc_cyclic(|_me| Raw6Sock {
        sk,
        inet6,
        proto: protocol as u8,
        state: Spinlock::new(Raw6State {
            laddr: Ipv6Addr::UNSPECIFIED,
            lscope: 0,
            raddr: Ipv6Addr::UNSPECIFIED,
            rscope: 0,
            bound: false,
            connected: false,
            icmp6_filter: [0; 8],
        }),
        rxq: Spinlock::new(VecDeque::new()),
        rxq_bytes: AtomicUsize::new(0),
        inuse_counted: AtomicBool::new(true),
    })?;
    raw6_register(&sock);
    Ok(sock)
}

impl Drop for Raw6Sock {
    fn drop(&mut self) {
        if self.inuse_counted.swap(false, Ordering::AcqRel) {
            self.sk.net.mib.inuse_add(INUSE_RAW6, false);
        }
    }
}

impl Raw6Sock {
    fn enqueue(&self, pkt: Raw6Pkt) {
        let len = pkt.data.len();
        let limit = self.sk.rcvbuf() as usize;
        let mut q = self.rxq.lock();
        if self.rxq_bytes.load(Ordering::Relaxed) + len > limit && !q.is_empty() {
            self.sk.drops.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let pushed =
            crate::util::kalloc::with_gfp(crate::mm::alloc::page_alloc::Gfp::ATOMIC, || {
                if q.try_reserve(1).is_ok() {
                    q.push_back(pkt);
                    true
                } else {
                    false
                }
            });
        if !pushed {
            self.sk.drops.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.rxq_bytes.fetch_add(len, Ordering::Relaxed);
        drop(q);
        self.sk.data_ready();
    }
}

impl ProtoOps for Raw6Sock {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn sk(&self) -> &Sock {
        &self.sk
    }

    fn release(&self) {
        self.inet6.release_mc(&self.sk.net);
        raw6_unregister(core::ptr::from_ref(self));
        self.rxq.lock().clear();
        self.sk.state_change();
    }

    fn bind(&self, addr: &[u8]) -> Result<(), KernelError> {
        let sa = parse_sin6(addr)?;
        let scope = if sa.addr.needs_scope_id() {
            if sa.scope_id == 0 {
                return Err(KernelError::InvalidArgument);
            }
            if self.sk.net.dev_get_by_index(sa.scope_id).is_none() {
                return Err(KernelError::NoDevice);
            }
            sa.scope_id
        } else {
            0
        };
        if !sa.addr.is_unspecified() && !sa.addr.is_multicast() && !self.inet6.flag(ip6f::FREEBIND)
        {
            let dev = (scope != 0)
                .then(|| self.sk.net.dev_get_by_index(scope))
                .flatten();
            if !ipv6_chk_addr(&self.sk.net, sa.addr, dev.as_deref(), false) {
                return Err(KernelError::AddressNotAvailable);
            }
        }
        let mut st = self.state.lock();
        st.laddr = sa.addr;
        st.lscope = scope;
        st.bound = true;
        Ok(())
    }

    fn connect(&self, addr: &[u8], _nonblock: bool) -> Result<(), KernelError> {
        let Some(sa) = parse_sin6_or_unspec(addr)? else {
            let mut st = self.state.lock();
            st.raddr = Ipv6Addr::UNSPECIFIED;
            st.rscope = 0;
            st.connected = false;
            return Ok(());
        };
        let mut st = self.state.lock();
        st.raddr = sa.addr;
        st.rscope = sa.scope_id;
        st.connected = true;
        Ok(())
    }

    fn getname(&self, peer: bool) -> Result<Vec<u8>, KernelError> {
        let (addr, scope) = {
            let st = self.state.lock();
            if peer {
                if !st.connected {
                    return Err(KernelError::NotConnected);
                }
                (st.raddr, st.rscope)
            } else {
                (st.laddr, st.lscope)
            }
        };
        Ok(encode_sin6(addr, 0, 0, scope))
    }

    fn poll(&self) -> u16 {
        let mut mask = POLLOUT | POLLWRNORM | POLLWRBAND;
        if !self.rxq.lock().is_empty() {
            mask |= POLLIN | POLLRDNORM;
        }
        mask
    }

    fn ioctl(&self, cmd: u32, arg: u64) -> Result<i64, KernelError> {
        if cmd == SIOCINQ {
            let n = self
                .rxq
                .lock()
                .front()
                .map(|p| p.data.len())
                .unwrap_or(0)
                .min(i32::MAX as usize) as i32;
            crate::uaccess::put_user(arg, n)?;
            return Ok(0);
        }
        Err(KernelError::NotTty)
    }

    fn setsockopt(&self, level: i32, opt: i32, v: OptIn) -> Option<Result<(), KernelError>> {
        match level {
            SOL_IPV6 => {
                let bound = self.state.lock().bound;
                Some(self.inet6.setsockopt(&self.sk, opt, v, bound))
            }
            SOL_ICMPV6 if opt == ICMPV6_FILTER => Some((|| {
                if self.proto != NEXTHDR_ICMP {
                    return Err(KernelError::OperationNotSupported);
                }
                let raw = v.bytes(32)?;
                let mut f = [0u32; 8];
                for (i, chunk) in raw.as_chunks::<4>().0.iter().take(8).enumerate() {
                    f[i] = u32::from_ne_bytes(*chunk);
                }
                self.state.lock().icmp6_filter = f;
                Ok(())
            })()),
            _ => None,
        }
    }

    fn getsockopt(&self, level: i32, opt: i32) -> Option<Result<OptOut, KernelError>> {
        match level {
            SOL_IPV6 => Some(self.inet6.getsockopt(opt, None)),
            SOL_ICMPV6 if opt == ICMPV6_FILTER => {
                let f = self.state.lock().icmp6_filter;
                let mut b = alloc::vec![0u8; 32];
                for (i, w) in f.iter().enumerate() {
                    b[4 * i..4 * i + 4].copy_from_slice(&w.to_ne_bytes());
                }
                Some(Ok(OptOut::Bytes(b)))
            }
            _ => None,
        }
    }

    fn sendmsg(&self, m: &mut SendMsg<'_>, _flags: i32) -> Result<usize, KernelError> {
        let len = m.data.len();
        if len > 65535 {
            return Err(KernelError::MessageTooLong);
        }
        let tx_cmsg = parse_tx_cmsg6(&m.control)?;
        let (daddr, dscope) = if let Some(ref a) = m.addr {
            let sa = parse_sin6(a)?;
            (sa.addr, sa.scope_id)
        } else {
            let st = self.state.lock();
            if !st.connected {
                return Err(KernelError::DestAddrRequired);
            }
            (st.raddr, st.rscope)
        };

        let mut payload = if len > 0 {
            m.data.take(len)?
        } else {
            Vec::new()
        };

        let hdrincl = self.inet6.flag(ip6f::HDRINCL) || self.proto == 255;
        if hdrincl {
            if len < IPV6_HLEN {
                return Err(KernelError::InvalidArgument);
            }
            let Some(hdr) =
                <Ipv6Hdr as crate::util::pod::FromBytes>::ref_from(&payload[..IPV6_HLEN])
            else {
                return Err(KernelError::InvalidArgument);
            };
            let oif = tx_cmsg
                .pktinfo_ifindex
                .or((dscope != 0).then_some(dscope))
                .unwrap_or_else(|| self.sk.bound_dev_if());
            let rt = ip6_route_output(
                &self.sk.net,
                &Flowi6 {
                    saddr: hdr.src(),
                    daddr: hdr.dst(),
                    oif,
                    proto: hdr.nexthdr,
                    ..Flowi6::default()
                },
            )?;
            let mut skb = SkBuff::alloc_tx(len, Gfp::KERNEL).ok_or(KernelError::OutOfMemory)?;
            skb.put(len)
                .ok_or(KernelError::OutOfMemory)?
                .copy_from_slice(&payload);
            skb.mark_network_header();
            skb.dev = Some(Arc::clone(&rt.dev));
            skb.ip_protocol = hdr.nexthdr;
            skb.set_v6(Ip6Meta {
                saddr: hdr.src(),
                daddr: hdr.dst(),
                hop_limit: hdr.hop_limit,
                tclass: hdr.tclass(),
                orig_nexthdr: hdr.nexthdr,
            });
            crate::net::inet6::ndisc::output(&rt.dev, rt.nexthop(), skb)?;
            dev::netif_rx_flush_local();
            return Ok(len);
        }

        let oif = tx_cmsg
            .pktinfo_ifindex
            .or((dscope != 0).then_some(dscope))
            .or_else(|| {
                (daddr.is_multicast() && self.inet6.mcast_if() != 0).then(|| self.inet6.mcast_if())
            })
            .unwrap_or_else(|| self.sk.bound_dev_if());
        let laddr = tx_cmsg
            .pktinfo_addr
            .unwrap_or_else(|| self.state.lock().laddr);
        let k = self.sk.out_key(self.proto, 0, 0);
        let rt = ip6_route_output(&self.sk.net, &k.flow6(daddr, laddr, oif))?;

        let csum_off = if self.proto == NEXTHDR_ICMP {
            2
        } else {
            self.inet6.checksum_off()
        };
        if csum_off >= 0 {
            let off = csum_off as usize;
            if off + 2 <= payload.len() {
                payload[off..off + 2].fill(0);
                let init =
                    pseudo_header_checksum(rt.saddr, daddr, self.proto, payload.len() as u32);
                let ck = finish(init, csum(&payload));
                payload[off..off + 2].copy_from_slice(&ck.to_be_bytes());
            }
        }

        let mut skb = SkBuff::alloc_tx(len, Gfp::KERNEL).ok_or(KernelError::OutOfMemory)?;
        skb.put(len)
            .ok_or(KernelError::OutOfMemory)?
            .copy_from_slice(&payload);
        let hops = tx_cmsg.hop_limit.unwrap_or_else(|| {
            if daddr.is_multicast() {
                self.inet6.mcast_hops()
            } else {
                self.inet6.unicast_hops(rt.hoplimit)
            }
        });
        let tclass = tx_cmsg.tclass.unwrap_or_else(|| self.inet6.tclass());
        ipv6::ip6_output(&self.sk.net, &rt, skb, self.proto, hops, tclass, 0)?;
        dev::netif_rx_flush_local();
        Ok(len)
    }

    fn recvmsg(&self, m: &mut RecvMsg<'_>, flags: i32) -> Result<usize, KernelError> {
        let nonblock = flags & MSG_DONTWAIT != 0;
        let peek = flags & MSG_PEEK != 0;
        let trunc = flags & MSG_TRUNC != 0;
        let mut timeo = self.sk.rcv_timeo(nonblock);

        loop {
            let pkt = {
                let mut q = self.rxq.lock();
                if peek {
                    if let Some(p) = q.front() {
                        let copy = crate::util::kalloc::with_gfp(Gfp::ATOMIC, || {
                            let mut data = crate::util::kmem::try_vec(p.data.len(), 0u8)?;
                            data.copy_from_slice(&p.data);
                            Ok::<Raw6Pkt, KernelError>(Raw6Pkt { data, info: p.info })
                        });
                        Some(copy?)
                    } else {
                        None
                    }
                } else {
                    let p = q.pop_front();
                    if let Some(ref pk) = p {
                        self.rxq_bytes.fetch_sub(pk.data.len(), Ordering::Relaxed);
                    }
                    p
                }
            };
            if let Some(p) = pkt {
                let copy_len = p.data.len().min(m.data.len());
                if copy_len > 0 {
                    m.data.put(0, &p.data[..copy_len])?;
                }
                if copy_len < p.data.len() {
                    m.flags |= MSG_TRUNC;
                }
                if m.want_name {
                    let scope = if p.info.saddr.needs_scope_id() {
                        p.info.ifindex
                    } else {
                        0
                    };
                    m.name = Some(encode_sin6(p.info.saddr, 0, 0, scope));
                }
                emit_rx_cmsg6(&self.inet6, &p.info, &mut m.cmsg);
                return Ok(if trunc { p.data.len() } else { copy_len });
            }
            timeo = self.sk.wait_data(timeo, || !self.rxq.lock().is_empty())?;
        }
    }
}

/// Fan out a locally delivered IPv6 upper-layer payload to matching `SOCK_RAW`
/// sockets (`NetMeta::V6`, `ip_protocol`, and `dev` populated on `skb`).
/// Returns `true` if at least one raw socket matched the packet.
pub fn raw6_rcv(net: &NetNamespace, skb: &SkBuff) -> bool {
    let (Some(dev), Some(v6)) = (skb.dev.as_ref(), skb.v6()) else {
        return false;
    };
    let (saddr, daddr, hop_limit, tclass) = (v6.saddr, v6.daddr, v6.hop_limit, v6.tclass);
    let proto = skb.ip_protocol;
    let socks: Vec<Arc<Raw6Sock>> = {
        let t = RAW6_TABLE.lock();
        crate::util::kalloc::with_gfp(crate::mm::alloc::page_alloc::Gfp::ATOMIC, || {
            t.iter().filter_map(Weak::upgrade).collect()
        })
    };
    if socks.is_empty() {
        return false;
    }
    let len = skb.len();
    let Ok(mut payload) = crate::util::kmem::try_vec(len, 0u8) else {
        return false;
    };
    if len > 0 && !skb.view().copy_bits(0, &mut payload) {
        return false;
    }
    let info = RxInfo6 {
        saddr,
        daddr,
        sport: 0,
        dport: 0,
        ifindex: dev.ifindex(),
        hop_limit,
        tclass,
    };

    let mut delivered = false;
    for s in socks {
        if s.sk.net.id != net.id || s.proto != proto || s.proto == 255 {
            continue;
        }
        let st = s.state.lock();
        if st.bound && !st.laddr.is_unspecified() && st.laddr != daddr {
            continue;
        }
        if st.connected && st.raddr != saddr {
            continue;
        }
        let bif = s.sk.bound_dev_if();
        if bif != 0 && bif != dev.ifindex() {
            continue;
        }
        if proto == NEXTHDR_ICMP && !payload.is_empty() {
            let t = usize::from(payload[0]);
            if (st.icmp6_filter[t >> 5] & (1u32 << (t & 31))) != 0 {
                continue;
            }
        }
        drop(st);
        s.enqueue(Raw6Pkt {
            data: payload.clone(),
            info,
        });
        delivered = true;
    }
    delivered
}
