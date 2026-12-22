//! Datagram receive queue shared by ping and raw sockets (Linux
//! net/core/datagram.c + the sk_receive_queue/sk_rmem_alloc parts of
//! sock.c)
//!
//! ## Locking
//!
//! `RxQueue.q` is an `SkbQueue` (its spin lock a leaf, thread only:
//! softnet enqueue, recvmsg). A datagram is the received skb itself,
//! wrapped in an `Arc` (Linux skb->users) before the lock is taken, so
//! queueing allocates nothing; MSG_PEEK takes a reference under the
//! lock and copies after it. The socket is woken after it is dropped,
//! and skbs taken off are dropped after it too.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::io::poll::{
    POLLERR, POLLHUP, POLLIN, POLLOUT, POLLRDHUP, POLLRDNORM, POLLWRBAND, POLLWRNORM,
};
use crate::mm::alloc::page_alloc::Gfp;
use crate::net::inet::af_inet::{self, Inet};
use crate::net::inet6::af_inet6::{self, Inet6};
use crate::net::msg::{MSG_DONTWAIT, MSG_PEEK, MSG_TRUNC, RecvMsg};
use crate::net::skb::{InetCb, NetMeta, SkBuff, SkbCb, SkbQueue};
use crate::net::sock::{RCV_SHUTDOWN, SHUTDOWN_MASK, Sock, sf};
use crate::net::socket::SOL_SOCKET;
use crate::net::{EtherType, IpAddr, Ipv4Addr, Ipv6Addr};
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc_gfp;

/// Family-neutral per-datagram receive metadata kept for control messages
/// (`IP_PKTINFO`/`IP_RECVTTL`/`IP_RECVTOS` for IPv4;
/// `IPV6_PKTINFO`/`IPV6_RECVHOPLIMIT`/`IPV6_RECVTCLASS`/`IPV6_ORIGDSTADDR` for IPv6).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RxInfo {
    pub ifindex: u32,
    /// Source address from the IP header
    pub saddr: IpAddr,
    /// Header destination address (`in_pktinfo.ipi_addr` / `in6_pktinfo.ipi6_addr`)
    pub daddr: IpAddr,
    /// Local address the IPv4 datagram was for (`in_pktinfo.ipi_spec_dst`;
    /// differs from `daddr` on broadcast; unused for IPv6)
    pub spec_dst: Ipv4Addr,
    /// Destination port (for `IPV6_ORIGDSTADDR`; 0 for raw/ping)
    pub dport: u16,
    /// IPv4 TTL or IPv6 Hop Limit
    pub ttl: u8,
    /// IPv4 TOS or IPv6 Traffic Class
    pub tos: u8,
}

impl RxInfo {
    /// Extract metadata from a received IPv4 or IPv6 packet; an IPv4
    /// broadcast's `spec_dst` is our address on the link (Linux
    /// `ipv4_pktinfo_prepare`).
    pub fn of(net: &crate::net::NetNamespace, skb: &SkBuff) -> Self {
        let ifindex = skb.dev.as_ref().map_or(0, |d| d.ifindex());
        match &skb.net_meta {
            NetMeta::V4(m) => {
                use crate::net::inet::ifaddr::inet_select_addr;
                use crate::net::uapi::RT_SCOPE_LINK;
                let spec_dst = if m.bcast {
                    skb.dev
                        .as_ref()
                        .and_then(|d| inet_select_addr(net, d, m.saddr, RT_SCOPE_LINK))
                        .unwrap_or_default()
                } else {
                    m.daddr
                };
                Self {
                    ifindex,
                    saddr: IpAddr::V4(m.saddr),
                    daddr: IpAddr::V4(m.daddr),
                    spec_dst,
                    dport: 0,
                    ttl: m.ttl,
                    tos: m.tos,
                }
            }
            NetMeta::V6(m) => Self {
                ifindex,
                saddr: IpAddr::V6(m.saddr),
                daddr: IpAddr::V6(m.daddr),
                spec_dst: Ipv4Addr(0),
                dport: 0,
                ttl: m.hop_limit,
                tos: m.tclass,
            },
            NetMeta::None => Self {
                ifindex,
                ..Default::default()
            },
        }
    }

    #[inline]
    pub fn saddr_v4(&self) -> Ipv4Addr {
        self.saddr.as_v4().unwrap_or_default()
    }

    #[inline]
    pub fn daddr_v4(&self) -> Ipv4Addr {
        self.daddr.as_v4().unwrap_or_default()
    }

    #[inline]
    pub fn saddr_v6(&self) -> Ipv6Addr {
        self.saddr.to_v6_mapped()
    }

    #[inline]
    pub fn daddr_v6(&self) -> Ipv6Addr {
        self.daddr.to_v6_mapped()
    }
}

/// SCM_TIMESTAMP / SCM_TIMESTAMPNS (= SO_TIMESTAMP*_OLD), SO_RXQ_OVFL
const SCM_TIMESTAMP: i32 = 29;
const SCM_TIMESTAMPNS: i32 = 35;
const SO_RXQ_OVFL: i32 = 40;

/// Make a received skb (data at the payload to deliver) a datagram for
/// a socket: its control message data and source port go in the cb
pub fn prepare(skb: &mut SkBuff, info: RxInfo, sport: u16) {
    skb.cb = SkbCb::Inet(InetCb { info, sport });
}

/// The CLOCK_REALTIME time now (ns), for a skb not stamped on arrival
pub fn now() -> i64 {
    // Truncation intended: ktime_t (signed 64-bit ns, past 2262)
    crate::time::TIMEKEEPER.current_time().to_nanos() as i64
}

/// Why a datagram was not queued (Linux __udp_enqueue_schedule_skb's
/// -ENOMEM / -ENOBUFS, which UDP counts apart)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueErr {
    /// The receive buffer is full
    RcvBuf,
    /// No memory
    NoMem,
}

/// A socket's receive queue, bounded by SO_RCVBUF
pub struct RxQueue {
    q: SkbQueue,
    rmem: AtomicUsize,
}

impl Default for RxQueue {
    fn default() -> Self {
        Self::new()
    }
}

/// EtherType value passed to `Sock::filter_trim_cap` for a datagram's address family.
#[inline]
fn filter_protocol(info: &RxInfo) -> u16 {
    match info.saddr {
        IpAddr::V4(_) => EtherType::Ipv4.to_be(),
        IpAddr::V6(_) => EtherType::Ipv6.to_be(),
    }
}

impl RxQueue {
    #[track_caller]
    pub const fn new() -> Self {
        Self {
            q: SkbQueue::new(),
            rmem: AtomicUsize::new(0),
        }
    }

    /// Filter, prepare, charge, and queue an unshared `Arc<SkBuff>` built in
    /// place via [`SkBuff::clone_arc_gfp`] (Linux `sock_queue_rcv_skb` /
    /// `sk_filter_trim_cap`).
    ///
    /// Runs any attached classic/eBPF socket filter (`SO_ATTACH_FILTER` /
    /// `SO_ATTACH_BPF`) before checking `SO_RCVBUF`, charges `truesize` to
    /// `rmem`, stamps arrival time, and wakes the socket. Returns `Ok(true)` if
    /// queued, `Ok(false)` if dropped by the socket filter, or `Err(QueueErr)`
    /// on receive-buffer overflow.
    pub fn enqueue_arc(
        &self,
        sk: &Sock,
        mut skb: Arc<SkBuff>,
        info: RxInfo,
        sport: u16,
        cap: usize,
    ) -> Result<bool, QueueErr> {
        let s = Arc::get_mut(&mut skb).expect("enqueue_arc: unshared skb");
        if !sk.filter_trim_cap(s, cap, filter_protocol(&info)) {
            return Ok(false);
        }
        if self.rmem.load(Ordering::Acquire) > sk.rcvbuf() as usize {
            sk.drops.fetch_add(1, Ordering::Relaxed);
            return Err(QueueErr::RcvBuf);
        }
        prepare(s, info, sport);
        s.dropcount = sk.drops.load(Ordering::Relaxed);
        s.dev = None;
        if s.tstamp == 0 {
            s.tstamp = now();
        }
        let size = s.truesize();
        self.rmem.fetch_add(size, Ordering::AcqRel);
        self.q.lock().push_back(skb);
        sk.data_ready();
        Ok(true)
    }

    /// Filter, prepare, charge, and queue an owned `SkBuff` (Linux
    /// `sock_queue_rcv_skb`: runs `sk_filter_trim_cap` first, admits while
    /// `rmem <= rcvbuf`, counts overflow/OOM drops). The `Arc` around the skb
    /// is allocated `GFP_ATOMIC` before the lock.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "shared owned-skb path alongside enqueue_arc")
    )]
    pub fn enqueue(
        &self,
        sk: &Sock,
        mut skb: SkBuff,
        info: RxInfo,
        sport: u16,
        cap: usize,
    ) -> Result<bool, QueueErr> {
        if !sk.filter_trim_cap(&mut skb, cap, filter_protocol(&info)) {
            return Ok(false);
        }
        if self.rmem.load(Ordering::Acquire) > sk.rcvbuf() as usize {
            sk.drops.fetch_add(1, Ordering::Relaxed);
            return Err(QueueErr::RcvBuf);
        }
        prepare(&mut skb, info, sport);
        skb.dropcount = sk.drops.load(Ordering::Relaxed);
        // No device reference in a socket queue (Linux: the cb keeps
        // the ifindex)
        skb.dev = None;
        if skb.tstamp == 0 {
            skb.tstamp = now();
        }
        let size = skb.truesize();
        let Ok(skb) = try_arc_gfp(skb, Gfp::ATOMIC) else {
            sk.drops.fetch_add(1, Ordering::Relaxed);
            return Err(QueueErr::NoMem);
        };
        self.rmem.fetch_add(size, Ordering::AcqRel);
        self.q.lock().push_back(skb);
        sk.data_ready();
        Ok(true)
    }

    pub fn readable(&self) -> bool {
        !self.q.is_empty()
    }

    /// Next datagram: taken off, or a reference left queued if `peek`
    fn dequeue(&self, peek: bool) -> Option<Arc<SkBuff>> {
        if peek {
            return self.q.peek();
        }
        let skb = self.q.dequeue()?;
        self.rmem.fetch_sub(skb.truesize(), Ordering::AcqRel);
        Some(skb)
    }

    /// Payload length of the first datagram (Linux first_packet_length)
    pub fn inq(&self) -> usize {
        self.q.lock().front().map_or(0, SkBuff::len)
    }

    /// Bytes charged (Linux sk_rmem_alloc)
    pub fn rmem(&self) -> usize {
        self.rmem.load(Ordering::Relaxed)
    }

    /// Purge the queue, uncharging exactly what it held (a concurrent
    /// enqueue charges before it pushes, a dequeue uncharges after it
    /// pops: zeroing the counter would let them skew it); the skbs are
    /// dropped after the lock
    pub fn clear(&self) {
        let q = self.q.purge();
        let n: usize = q.iter().map(SkBuff::truesize).sum();
        self.rmem.fetch_sub(n, Ordering::AcqRel);
    }

    /// Wait for a datagram (Linux __skb_recv_datagram): a pending error
    /// first; non-blocking: EAGAIN; blocking after SHUT_RD: None (recv
    /// returns 0); timeout EAGAIN; signals per `Sock::wait`
    pub fn recv(&self, sk: &Sock, flags: i32) -> Result<Option<Arc<SkBuff>>, KernelError> {
        let mut timeo = sk.rcv_timeo(flags & MSG_DONTWAIT != 0);
        loop {
            if let Some(e) = sk.take_err() {
                return Err(e);
            }
            if let Some(d) = self.dequeue(flags & MSG_PEEK != 0) {
                return Ok(Some(d));
            }
            if timeo == 0 {
                return Err(KernelError::WouldBlock);
            }
            if sk.shutdown() & RCV_SHUTDOWN != 0 {
                return Ok(None);
            }
            timeo = sk.wait(timeo, || {
                self.readable() || sk.has_err() || sk.shutdown() & RCV_SHUTDOWN != 0
            })?;
        }
    }
}

/// Family-specific socket state passed to [`deliver`] for `msg_name`
/// formatting (`sockaddr_in` / `sockaddr_in6`) and IP / IPv6 control messages.
pub enum DeliverProto<'a> {
    V4(&'a Inet),
    V6(&'a Inet6),
}

/// Copy a datagram into a receive request: data (`MSG_TRUNC` when cut),
/// source address (`sockaddr_in` for IPv4 or `sockaddr_in6` for IPv6),
/// `SOL_SOCKET` and IP/IPv6 control messages. Returns the length `recvmsg`
/// reports (the full length with `MSG_TRUNC` in `flags`).
pub fn deliver(
    sk: &Sock,
    proto: DeliverProto<'_>,
    m: &mut RecvMsg<'_>,
    skb: &SkBuff,
    flags: i32,
) -> Result<usize, KernelError> {
    let SkbCb::Inet(cb) = skb.cb else {
        return Err(KernelError::InvalidArgument);
    };
    let data = skb.view();
    let n = m.data.put_view(0, data)?;
    if n < data.len() {
        m.flags |= MSG_TRUNC;
    }
    if m.want_name {
        m.name = Some(match proto {
            DeliverProto::V4(_) => af_inet::sin_bytes(cb.info.saddr_v4(), cb.sport),
            DeliverProto::V6(_) => {
                let saddr = cb.info.saddr_v6();
                let scope = if saddr.needs_scope_id() {
                    cb.info.ifindex
                } else {
                    0
                };
                af_inet6::encode_sin6(saddr, cb.sport, 0, scope)
            }
        });
    }
    sock_cmsgs(sk, m, skb.tstamp, skb.dropcount);
    match proto {
        DeliverProto::V4(inet) => inet.recv_cmsgs(&sk.net, &mut m.cmsg, &cb.info, Some(skb)),
        DeliverProto::V6(inet6) => inet6.recv_cmsgs(&mut m.cmsg, &cb.info),
    }
    Ok(if flags & MSG_TRUNC != 0 {
        data.len()
    } else {
        n
    })
}

/// SOL_SOCKET control messages (Linux __sock_recv_cmsgs) of a packet
/// that arrived at `stamp` (CLOCK_REALTIME ns) with the socket's drop
/// count at `drops`
pub fn sock_cmsgs(sk: &Sock, m: &mut RecvMsg<'_>, stamp: i64, drops: u32) {
    if sk.flag(sf::TIMESTAMPNS) {
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&(stamp / 1_000_000_000).to_ne_bytes());
        b[8..].copy_from_slice(&(stamp % 1_000_000_000).to_ne_bytes());
        m.cmsg.put(SOL_SOCKET, SCM_TIMESTAMPNS, &b);
    } else if sk.flag(sf::TIMESTAMP) {
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&(stamp / 1_000_000_000).to_ne_bytes());
        b[8..].copy_from_slice(&(stamp % 1_000_000_000 / 1000).to_ne_bytes());
        m.cmsg.put(SOL_SOCKET, SCM_TIMESTAMP, &b);
    }
    if sk.flag(sf::RXQ_OVFL) && drops != 0 {
        m.cmsg.put(SOL_SOCKET, SO_RXQ_OVFL, &drops.to_ne_bytes());
    }
}

/// Linux datagram_poll (`readable`: the receive queue is not empty):
/// sends are synchronous, so always writable
pub fn poll(sk: &Sock, readable: bool) -> u16 {
    let mut mask = 0;
    if sk.err_pending() {
        mask |= POLLERR;
    }
    let sh = sk.shutdown();
    if sh & RCV_SHUTDOWN != 0 {
        mask |= POLLRDHUP | POLLIN | POLLRDNORM;
    }
    if sh == SHUTDOWN_MASK {
        mask |= POLLHUP;
    }
    if readable {
        mask |= POLLIN | POLLRDNORM;
    }
    mask | POLLOUT | POLLWRNORM | POLLWRBAND
}
