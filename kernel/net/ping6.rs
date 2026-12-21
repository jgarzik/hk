//! IPv6 ICMP echo ("ping6") sockets: `socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6)`
//! (Linux `net/ipv6/ping.c`).

use alloc::collections::VecDeque;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicU16, AtomicUsize, Ordering};

use crate::io::poll::{POLLIN, POLLOUT, POLLRDNORM, POLLWRBAND, POLLWRNORM};
use crate::mm::page_alloc::Gfp;
use crate::net::NetNamespace;
use crate::net::af_inet6::{
    IPPROTO_ICMPV6, Inet6, RxInfo6, SOL_IPV6, emit_rx_cmsg6, encode_sin6, ip6f, parse_sin6,
    parse_sin6_or_unspec, parse_tx_cmsg6,
};
use crate::net::csum::{csum, finish};
use crate::net::dev;
use crate::net::icmpv6::{ICMPV6_HLEN, ty as icmp6_ty};
use crate::net::inet6::route::{Flowi6, ip6_route_output};
use crate::net::ipv6::{self, Ipv6Addr, NEXTHDR_ICMP, pseudo_header_checksum};
use crate::net::msg::{MSG_DONTWAIT, MSG_PEEK, MSG_TRUNC, RecvMsg, SendMsg};
use crate::net::skb::SkBuff;
use crate::net::sock::Sock;
use crate::net::socket::{AF_INET6, OptIn, OptOut, ProtoOps, SOCK_DGRAM};
use crate::sync::spin::Mutex;
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc_cyclic;

static PING6_TABLE: Mutex<Vec<Weak<Ping6Sock>>> = Mutex::new(Vec::new());
static PING6_ID: AtomicU16 = AtomicU16::new(1);

fn group_ok(net: &NetNamespace) -> bool {
    let (lo, hi) = net.sysctl.ping_group();
    let c = crate::task::current_cred();
    let ok = |g: u32| lo <= g && g <= hi;
    ok(c.egid) || c.groups.as_slice().iter().any(|&g| ok(g))
}

struct Ping6Pkt {
    data: Vec<u8>,
    info: RxInfo6,
}

struct Ping6State {
    laddr: Ipv6Addr,
    lscope: u32,
    raddr: Ipv6Addr,
    rscope: u32,
    ident: u16,
    bound: bool,
    connected: bool,
}

pub struct Ping6Sock {
    pub sk: Sock,
    pub inet6: Inet6,
    state: Mutex<Ping6State>,
    rxq: Mutex<VecDeque<Ping6Pkt>>,
    rxq_bytes: AtomicUsize,
    me: Weak<Ping6Sock>,
}

pub fn create() -> Result<Arc<dyn ProtoOps>, KernelError> {
    let net = crate::net::current_net_ns();
    if !group_ok(&net) {
        return Err(KernelError::PermissionDenied);
    }
    let sk = Sock::new(net.clone(), AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6);
    let inet6 = Inet6::new(&net);
    let sock = try_arc_cyclic(|me| Ping6Sock {
        sk,
        inet6,
        state: Mutex::new(Ping6State {
            laddr: Ipv6Addr::UNSPECIFIED,
            lscope: 0,
            raddr: Ipv6Addr::UNSPECIFIED,
            rscope: 0,
            ident: 0,
            bound: false,
            connected: false,
        }),
        rxq: Mutex::new(VecDeque::new()),
        rxq_bytes: AtomicUsize::new(0),
        me: me.clone(),
    })?;
    Ok(sock)
}

impl Ping6Sock {
    fn register(&self) {
        let Some(me) = self.me.upgrade() else {
            return;
        };
        let mut t = PING6_TABLE.lock();
        t.retain(|w| w.strong_count() > 0);
        if !t.iter().any(|w| w.as_ptr() == Arc::as_ptr(&me)) {
            crate::util::kalloc::with_gfp(crate::mm::page_alloc::Gfp::ATOMIC, || {
                if t.try_reserve(1).is_ok() {
                    t.push(Arc::downgrade(&me));
                }
            });
        }
    }

    fn enqueue(&self, pkt: Ping6Pkt) {
        let len = pkt.data.len();
        let limit = self.sk.rcvbuf() as usize;
        let mut q = self.rxq.lock();
        if self.rxq_bytes.load(Ordering::Relaxed) + len > limit && !q.is_empty() {
            return;
        }
        let pushed = crate::util::kalloc::with_gfp(crate::mm::page_alloc::Gfp::ATOMIC, || {
            if q.try_reserve(1).is_ok() {
                q.push_back(pkt);
                true
            } else {
                false
            }
        });
        if !pushed {
            return;
        }
        self.rxq_bytes.fetch_add(len, Ordering::Relaxed);
        drop(q);
        self.sk.data_ready();
    }
}

impl ProtoOps for Ping6Sock {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn sk(&self) -> &Sock {
        &self.sk
    }

    fn release(&self) {
        self.inet6.release_mc(&self.sk.net);
        let ptr = core::ptr::from_ref(self);
        PING6_TABLE
            .lock()
            .retain(|w| w.strong_count() > 0 && w.as_ptr() != ptr);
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
        if !sa.addr.is_unspecified()
            && !self.inet6.flag(ip6f::FREEBIND)
            && !self.inet6.flag(ip6f::TRANSPARENT)
        {
            let dev = (scope != 0)
                .then(|| self.sk.net.dev_get_by_index(scope))
                .flatten();
            if !crate::net::inet6::ifaddr::ipv6_chk_addr(
                &self.sk.net,
                sa.addr,
                dev.as_deref(),
                false,
            ) {
                return Err(KernelError::AddressNotAvailable);
            }
        }
        let mut st = self.state.lock();
        if st.bound {
            return Err(KernelError::InvalidArgument);
        }
        let id = if sa.port != 0 {
            sa.port
        } else {
            PING6_ID.fetch_add(1, Ordering::Relaxed).max(1)
        };
        st.laddr = sa.addr;
        st.lscope = scope;
        st.ident = id;
        st.bound = true;
        drop(st);
        self.register();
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
        if !st.bound {
            st.ident = PING6_ID.fetch_add(1, Ordering::Relaxed).max(1);
            st.bound = true;
        }
        st.raddr = sa.addr;
        st.rscope = sa.scope_id;
        st.connected = true;
        drop(st);
        self.register();
        Ok(())
    }

    fn getname(&self, peer: bool) -> Result<Vec<u8>, KernelError> {
        let (addr, port, scope) = {
            let st = self.state.lock();
            if peer {
                if !st.connected {
                    return Err(KernelError::NotConnected);
                }
                (st.raddr, 0, st.rscope)
            } else {
                (st.laddr, st.ident, st.lscope)
            }
        };
        Ok(encode_sin6(addr, port, 0, scope))
    }

    fn poll(&self) -> u16 {
        let mut mask = POLLOUT | POLLWRNORM | POLLWRBAND;
        if !self.rxq.lock().is_empty() {
            mask |= POLLIN | POLLRDNORM;
        }
        mask
    }

    fn setsockopt(&self, level: i32, opt: i32, v: OptIn) -> Option<Result<(), KernelError>> {
        if level == SOL_IPV6 {
            let bound = self.state.lock().bound;
            return Some(self.inet6.setsockopt(&self.sk, opt, v, bound));
        }
        None
    }

    fn getsockopt(&self, level: i32, opt: i32) -> Option<Result<OptOut, KernelError>> {
        if level == SOL_IPV6 {
            return Some(self.inet6.getsockopt(opt, None));
        }
        None
    }

    fn sendmsg(&self, m: &mut SendMsg<'_>, _flags: i32) -> Result<usize, KernelError> {
        let len = m.data.len();
        if len < ICMPV6_HLEN {
            return Err(KernelError::InvalidArgument);
        }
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

        let mut payload = m.data.take(len)?;
        if payload[0] != icmp6_ty::ECHO_REQUEST || payload[1] != 0 {
            return Err(KernelError::ProtocolNotSupported);
        }

        let (ident, laddr) = {
            let mut st = self.state.lock();
            if !st.bound {
                st.ident = PING6_ID.fetch_add(1, Ordering::Relaxed).max(1);
                st.bound = true;
            }
            (st.ident, st.laddr)
        };
        self.register();

        let oif = tx_cmsg
            .pktinfo_ifindex
            .or((dscope != 0).then_some(dscope))
            .unwrap_or_else(|| self.sk.bound_dev_if());
        if let Some(src_req) = tx_cmsg.pktinfo_addr
            && !src_req.is_unspecified()
            && !self.inet6.flag(ip6f::FREEBIND)
            && !self.inet6.flag(ip6f::TRANSPARENT)
        {
            let dev = (oif != 0)
                .then(|| self.sk.net.dev_get_by_index(oif))
                .flatten();
            if !crate::net::inet6::ifaddr::ipv6_chk_addr(
                &self.sk.net,
                src_req,
                dev.as_deref(),
                false,
            ) {
                return Err(KernelError::InvalidArgument);
            }
        }
        let rt = ip6_route_output(
            &self.sk.net,
            &Flowi6 {
                saddr: tx_cmsg.pktinfo_addr.unwrap_or(laddr),
                daddr,
                oif,
                proto: NEXTHDR_ICMP,
                mark: self.sk.mark.load(Ordering::Relaxed),
                uid: self.sk.cred.fsuid,
                ..Flowi6::default()
            },
        )?;

        payload[2..4].fill(0);
        payload[4..6].copy_from_slice(&ident.to_be_bytes());
        let init = pseudo_header_checksum(rt.saddr, daddr, NEXTHDR_ICMP, len as u32);
        let ck = finish(init, csum(&payload));
        payload[2..4].copy_from_slice(&ck.to_be_bytes());

        let mut skb = SkBuff::alloc_tx(len, Gfp::KERNEL).ok_or(KernelError::OutOfMemory)?;
        skb.put(len)
            .ok_or(KernelError::OutOfMemory)?
            .copy_from_slice(&payload);
        let hops = tx_cmsg
            .hop_limit
            .unwrap_or_else(|| self.inet6.unicast_hops(rt.hoplimit));
        let tclass = tx_cmsg.tclass.unwrap_or_else(|| self.inet6.tclass());
        self.sk.net.mib.icmp6_out_count(icmp6_ty::ECHO_REQUEST);
        ipv6::ip6_output(&self.sk.net, &rt, skb, NEXTHDR_ICMP, hops, tclass, 0)?;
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
                        let copy = crate::util::kalloc::with_gfp(
                            crate::mm::page_alloc::Gfp::ATOMIC,
                            || {
                                let mut data = crate::util::kmem::try_vec(p.data.len(), 0u8)?;
                                data.copy_from_slice(&p.data);
                                Ok::<Ping6Pkt, KernelError>(Ping6Pkt { data, info: p.info })
                            },
                        );
                        match copy {
                            Ok(pk) => Some(pk),
                            Err(e) => return Err(e),
                        }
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

/// Deliver an ICMPv6 Echo Reply (`skb` starts at `Icmp6Hdr`) to matching ping6 sockets.
pub fn ping6_rcv(
    net: &NetNamespace,
    dev: &Arc<crate::net::device::NetDevice>,
    saddr: Ipv6Addr,
    daddr: Ipv6Addr,
    hop_limit: u8,
    skb: &SkBuff,
) {
    if skb.len() < ICMPV6_HLEN {
        return;
    }
    let len = skb.len();
    let Ok(mut payload) = crate::util::kmem::try_vec(len, 0u8) else {
        return;
    };
    if !skb.view().copy_bits(0, &mut payload) {
        return;
    }
    let ident = u16::from_be_bytes([payload[4], payload[5]]);
    let socks: Vec<Arc<Ping6Sock>> = {
        let t = PING6_TABLE.lock();
        crate::util::kalloc::with_gfp(crate::mm::page_alloc::Gfp::ATOMIC, || {
            t.iter().filter_map(Weak::upgrade).collect()
        })
    };
    let info = RxInfo6 {
        saddr,
        daddr,
        sport: 0,
        dport: 0,
        ifindex: dev.ifindex(),
        hop_limit,
        tclass: 0,
    };
    for s in socks {
        if s.sk.net.id != net.id {
            continue;
        }
        let st = s.state.lock();
        if !st.bound || st.ident != ident {
            continue;
        }
        if !st.laddr.is_unspecified() && st.laddr != daddr {
            continue;
        }
        if st.connected && st.raddr != saddr {
            continue;
        }
        drop(st);
        s.enqueue(Ping6Pkt {
            data: payload.clone(),
            info,
        });
    }
}
