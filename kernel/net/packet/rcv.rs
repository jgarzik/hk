//! AF_PACKET receive side: the per-namespace socket list, the device
//! tap (Linux packet_rcv via ptype_all/ptype_base), the bounded receive
//! queue and recvmsg delivery (Linux packet_recvmsg)

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::mm::alloc::page_alloc::Gfp;
use crate::net::skb::{SkBuff, SkbCb, SkbQueue};
use crate::util::kalloc::try_arc_gfp;
use crate::util::rculist::RcuList;

use super::{ETH_P_802_2, ETH_P_802_3, ETH_P_ALL, PacketSock, SLL_LEN, Sll, pf};
use crate::io::poll::{POLLERR, POLLIN, POLLOUT, POLLRDNORM, POLLWRBAND, POLLWRNORM};
use crate::net::core::dev::Tap;
use crate::net::csum::Summed;
use crate::net::ethernet::{ETH_HLEN, PktType};
use crate::net::msg::{MSG_DONTWAIT, MSG_PEEK, MSG_TRUNC, RecvMsg};
use crate::net::skb::data::View;
use crate::net::sock::Sock;
use crate::net::socket::SOCK_RAW;
use crate::util::error::KernelError;

/// Socket level of packet options and control messages
pub const SOL_PACKET: i32 = 263;
/// PACKET_AUXDATA (option and control message type)
pub const PACKET_AUXDATA: i32 = 8;
use super::ring::{TP_STATUS_CSUMNOTREADY, TP_STATUS_USER};

/// A frame's flow hash (Linux skb_get_hash; with `symmetric` the two
/// directions of a flow hash alike, __skb_get_hash_symmetric): IPv4
/// addresses, protocol and, unless a fragment, TCP/UDP/SCTP ports;
/// other frames by EtherType. Keyed by a boot-time random seed, as
/// Linux's hashrnd (Linux uses siphash over flow_keys)
pub(super) fn flow_hash(frame: View<'_>, symmetric: bool) -> u32 {
    static SEED: spin::Once<u32> = spin::Once::new();
    let seed = *SEED.call_once(crate::random::get_random_u32);
    let ty = eth_proto(frame);
    let Some(ip) = frame
        .bytes::<20>(ETH_HLEN)
        .filter(|ip| ty == 0x0800 && ip[0] >> 4 == 4)
    else {
        return crate::util::jhash::jhash_1word(u32::from(ty), seed);
    };
    let mut src = u32::from_be_bytes([ip[12], ip[13], ip[14], ip[15]]);
    let mut dst = u32::from_be_bytes([ip[16], ip[17], ip[18], ip[19]]);
    let proto = ip[9];
    let frag = u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff != 0;
    let ihl = usize::from(ip[0] & 0xf) * 4;
    let ports = (ihl >= 20).then(|| frame.bytes::<4>(ETH_HLEN + ihl));
    let (mut sp, mut dp) = match (proto, ports.flatten()) {
        (6 | 17 | 132, Some(p)) if !frag => (
            u16::from_be_bytes([p[0], p[1]]),
            u16::from_be_bytes([p[2], p[3]]),
        ),
        _ => (0, 0),
    };
    if symmetric && (dst < src || (dst == src && dp < sp)) {
        core::mem::swap(&mut src, &mut dst);
        core::mem::swap(&mut sp, &mut dp);
    }
    let ports = (u32::from(sp) << 16) | u32::from(dp);
    crate::util::jhash::jhash_3words(src, dst, ports ^ u32::from(proto), seed)
}

/// Packet sockets in all namespaces (fast path: no socket, no work)
static NSOCKS: AtomicUsize = AtomicUsize::new(0);

/// What a frame queued to a packet socket keeps beside its data (Linux
/// PACKET_SKB_CB: the sockaddr_ll and the original length)
#[derive(Clone, Copy, Default)]
pub struct PktCb {
    /// Length before the filter's snap (tpacket_auxdata.tp_len)
    origlen: usize,
    sll: Sll,
    /// Offset of the network header in the data
    net_off: u16,
    /// tp_status checksum bits (`csum_status`)
    csum: u32,
    /// Its virtio_net_hdr, for PACKET_VNET_HDR
    vnet: super::vnet::VnetHdr,
    /// SOCK_PACKET: the device's name (sockaddr_pkt.spkt_device)
    dev_name: [u8; 14],
}

impl PktCb {
    /// A SOCK_PACKET frame (Linux packet_rcv_spkt's sockaddr_pkt: the
    /// device type, name and frame protocol)
    pub(super) fn spkt(hatype: u16, proto: u16, dev_name: [u8; 14], len: usize) -> Self {
        Self {
            origlen: len,
            sll: Sll {
                protocol: proto,
                hatype,
                ..Sll::default()
            },
            dev_name,
            ..Self::default()
        }
    }

    /// A whole copy queued beside a ring frame too small for it (Linux
    /// tpacket_rcv's copy_skb: its PACKET_SKB_CB zeroed, so recvmsg
    /// reports no device, no address and origlen 0)
    pub(super) fn copy(proto: u16, net_off: usize) -> Self {
        Self {
            sll: Sll {
                protocol: proto,
                ..Sll::default()
            },
            net_off: net_off as u16,
            ..Self::default()
        }
    }
}

/// tp_status checksum bits of a tapped frame (Linux tpacket_rcv and
/// packet_recvmsg from skb->ip_summed): CHECKSUM_PARTIAL is
/// TP_STATUS_CSUMNOTREADY, in both directions; a received frame whose
/// checksum the device verified is TP_STATUS_CSUM_VALID
pub(super) fn csum_status(t: &Tap<'_>) -> u32 {
    match t.ip_summed {
        Summed::Partial(_) => TP_STATUS_CSUMNOTREADY,
        Summed::None => 0,
    }
}

/// A socket's receive queue, bounded by SO_RCVBUF: the copied frames
/// as skbs, each wrapped in an `Arc` (Linux skb->users) before the
/// lock, so queueing allocates nothing and MSG_PEEK takes a reference
/// under the lock and copies after it
pub struct PktQueue {
    q: SkbQueue,
    rmem: AtomicUsize,
}

impl Default for PktQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl PktQueue {
    #[track_caller]
    pub const fn new() -> Self {
        Self {
            q: SkbQueue::new(),
            rmem: AtomicUsize::new(0),
        }
    }

    /// Room for another frame (Linux packet_rcv: admit while rmem <
    /// rcvbuf, checked before the copy is made)
    pub(super) fn has_room(&self, sk: &Sock) -> bool {
        self.rmem.load(Ordering::Acquire) < sk.rcvbuf() as usize
    }

    pub(super) fn enqueue(&self, sk: &Sock, skb: Arc<SkBuff>) {
        self.rmem.fetch_add(skb.truesize(), Ordering::AcqRel);
        self.q.lock().push_back(skb);
        sk.data_ready();
    }

    fn readable(&self) -> bool {
        !self.q.is_empty()
    }

    fn dequeue(&self, peek: bool) -> Option<Arc<SkBuff>> {
        if peek {
            return self.q.peek();
        }
        let skb = self.q.dequeue()?;
        self.rmem.fetch_sub(skb.truesize(), Ordering::AcqRel);
        Some(skb)
    }

    /// Length of the next frame (SIOCINQ)
    pub fn inq(&self) -> usize {
        self.q.lock().front().map_or(0, SkBuff::len)
    }

    pub fn rmem(&self) -> usize {
        self.rmem.load(Ordering::Relaxed)
    }

    /// Purge the queue, uncharging exactly what it held (a concurrent
    /// enqueue charges before it pushes, a dequeue uncharges after it
    /// pops: zeroing the counter would let them skew it); the frames are
    /// freed after the lock
    pub fn clear(&self) {
        let q = self.q.purge();
        let n: usize = q.iter().map(SkBuff::truesize).sum();
        self.rmem.fetch_sub(n, Ordering::AcqRel);
    }

    /// Wait for a frame (Linux __skb_recv_datagram: a pending error
    /// first, EAGAIN when non-blocking or on timeout)
    pub fn recv(&self, sk: &Sock, flags: i32) -> Result<Arc<SkBuff>, KernelError> {
        let mut timeo = sk.rcv_timeo(flags & MSG_DONTWAIT != 0);
        loop {
            if let Some(e) = sk.take_err() {
                return Err(e);
            }
            if let Some(f) = self.dequeue(flags & MSG_PEEK != 0) {
                return Ok(f);
            }
            if timeo == 0 {
                return Err(KernelError::WouldBlock);
            }
            timeo = sk.wait(timeo, || self.readable() || sk.has_err())?;
        }
    }

    /// Linux datagram_poll (no shutdown on packet sockets), `writable`
    /// with room in the send buffer; without, the write-space SIGIO is
    /// armed
    pub fn poll(&self, sk: &Sock, writable: bool) -> u16 {
        let mut mask = 0;
        if writable {
            mask |= POLLOUT | POLLWRNORM | POLLWRBAND;
        } else {
            sk.set_nospace();
        }
        if sk.err_pending() {
            mask |= POLLERR;
        }
        if self.readable() {
            mask |= POLLIN | POLLRDNORM;
        }
        mask
    }
}

/// Copy a frame into a receive request (Linux packet_recvmsg): data
/// (MSG_TRUNC when cut), a full sockaddr_ll, SOL_SOCKET control
/// messages and PACKET_AUXDATA
pub fn deliver(
    s: &PacketSock,
    m: &mut RecvMsg<'_>,
    skb: &SkBuff,
    flags: i32,
) -> Result<usize, KernelError> {
    let SkbCb::Pkt(cb) = skb.cb else {
        return Err(KernelError::InvalidArgument);
    };
    let data = skb.data();
    // Linux packet_rcv_vnet: the header first, EINVAL in a shorter
    // buffer
    let vnet = s.vnet_hdr_len();
    if vnet != 0 {
        if m.data.len() < vnet {
            return Err(KernelError::InvalidArgument);
        }
        let h = cb.vnet.bytes();
        m.data.put(0, &h[..vnet])?;
    }
    let n = m.data.put(vnet, data)?;
    if n < data.len() {
        m.flags |= MSG_TRUNC;
    }
    if m.want_name {
        m.name = Some(if s.spkt() {
            // struct sockaddr_pkt: spkt_family is the device type
            let mut b = alloc::vec![0u8; super::spkt::SPKT_LEN];
            b[0..2].copy_from_slice(&cb.sll.hatype.to_ne_bytes());
            b[2..16].copy_from_slice(&cb.dev_name);
            b[16..18].copy_from_slice(&cb.sll.protocol.to_be_bytes());
            b
        } else {
            cb.sll.bytes()[..SLL_LEN].to_vec()
        });
    }
    crate::net::dgram::sock_cmsgs(&s.sk, m, skb.tstamp, skb.dropcount);
    if s.flag(pf::AUXDATA) {
        m.cmsg
            .put(SOL_PACKET, PACKET_AUXDATA, &auxdata(&cb, data.len()));
    }
    Ok(vnet
        + if flags & MSG_TRUNC != 0 {
            data.len()
        } else {
            n
        })
}

/// struct tpacket_auxdata (20 bytes) of a frame of `snaplen` bytes
fn auxdata(f: &PktCb, snaplen: usize) -> [u8; 20] {
    let status = TP_STATUS_USER | f.csum;
    let mut b = [0u8; 20];
    b[0..4].copy_from_slice(&status.to_ne_bytes());
    b[4..8].copy_from_slice(&(f.origlen as u32).to_ne_bytes());
    b[8..12].copy_from_slice(&(snaplen as u32).to_ne_bytes());
    // tp_mac 0, tp_net, no VLAN tag
    b[14..16].copy_from_slice(&f.net_off.to_ne_bytes());
    b
}

crate::adapter!(pub(super) PacketLink, PacketSock, link);
crate::rcu_head!(PacketSock, rcu);

/// Packet sockets of a namespace (Linux net->packet.sklist: an RCU list
/// the device tap and notifiers walk, changed by create and release)
#[derive(Default)]
pub struct PacketTable {
    sklist: RcuList<PacketLink>,
    /// Fanout groups (Linux fanout_list, its entries of this
    /// namespace; changed under the fanout mutex)
    pub(super) fanouts: crate::sync::SpinRwLock<Vec<Arc<super::fanout::Fanout>>>,
}

impl PacketTable {
    pub(super) fn iter<'a>(
        &'a self,
        g: &'a crate::sync::rcu::RcuReadGuard,
    ) -> impl Iterator<Item = crate::util::rculist::RcuRef<'a, PacketSock>> {
        self.sklist.iter_ref(g)
    }

    /// Linux packet_create's sk_add_node_tail_rcu
    pub(super) fn insert(&self, s: &Arc<PacketSock>) {
        self.sklist.push_back(s.clone());
        NSOCKS.fetch_add(1, Ordering::AcqRel);
    }

    /// Linux packet_release's sk_del_node_init_rcu: the list's
    /// reference goes after a grace period
    pub(super) fn remove(&self, s: &PacketSock) {
        if let Some(u) = self.sklist.remove_first(|o| core::ptr::eq(o, s)) {
            u.defer();
            NSOCKS.fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// Call `f` on each socket under RCU (Linux sk_for_each_rcu)
    pub(super) fn for_each(&self, mut f: impl FnMut(&PacketSock)) {
        let g = crate::sync::rcu::read_lock();
        self.sklist.iter_ref(&g).for_each(|s| f(&s));
    }

    /// References to every socket, for work that sleeps per socket
    /// (allocated before the walk, not under it)
    pub(super) fn snapshot(&self) -> Vec<Arc<PacketSock>> {
        self.sklist.snapshot()
    }
}

/// EtherType of a frame as Linux eth_type_trans reports it
fn eth_proto(frame: View<'_>) -> u16 {
    let ty = frame.be16(12).unwrap_or(0);
    if ty >= 0x600 {
        ty
    } else if frame.be16(14) == Some(0xffff) {
        ETH_P_802_3
    } else {
        ETH_P_802_2
    }
}

impl PacketSock {
    /// This socket gets a copy of the frame (Linux: its prot_hook is on
    /// ptype_all for ETH_P_ALL, ptype_base otherwise; outgoing frames
    /// only go to ptype_all, never back to their sender)
    fn wants(&self, t: &Tap<'_>, proto: u16) -> bool {
        // A fanout member's frames come through its group
        if !self.flag(pf::RUNNING) || self.flag(pf::FANOUT) {
            return false;
        }
        let (num, ifindex) = self.bound();
        if num == 0 || (ifindex != 0 && ifindex as u32 != t.dev.ifindex()) {
            return false;
        }
        if t.pkt_type != PktType::Outgoing {
            return num == ETH_P_ALL || num == proto;
        }
        num == ETH_P_ALL && !self.flag(pf::IGNORE_OUTGOING) && t.owner != self.id()
    }

    /// Queue a copy of a tapped frame (Linux packet_rcv), or put it in
    /// the receive ring (tpacket_rcv)
    pub(super) fn rcv(&self, t: &Tap<'_>, proto: u16) {
        if self.spkt() {
            return self.rcv_spkt(t, proto);
        }
        let raw = self.sk.stype == SOCK_RAW;
        let data = if raw { t.frame } else { t.frame.skip(ETH_HLEN) };
        let mut snap = data.len();
        // The filter is cloned out and run with no lock held (an `if let`
        // scrutinee's guard would live across the run)
        let filter = self.sk.filter_clone();
        if let Some(f) = filter {
            let res = f.run(&t.filter_ctx(data, proto));
            if res == 0 {
                return;
            }
            snap = snap.min(res as usize);
        }
        if self.flag(pf::TPACKET) {
            return self.tpacket_rcv(t, proto, data, snap);
        }
        let sll = self.rx_sll(t, proto);
        if !self.rxq.has_room(&self.sk) {
            self.sk.drops.fetch_add(1, Ordering::Relaxed);
            self.drops.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let cb = PktCb {
            origlen: data.len(),
            sll,
            net_off: if raw { ETH_HLEN as u16 } else { 0 },
            csum: csum_status(t),
            vnet: super::vnet::from_tap(t),
            dev_name: [0; 14],
        };
        // No memory for the copy: dropped and counted (Linux packet_rcv's
        // failed skb_clone(GFP_ATOMIC) goes to drop_n_acct)
        let Some(skb) = frame_skb(data.first(snap), cb, self.sk.drops.load(Ordering::Relaxed))
        else {
            self.sk.drops.fetch_add(1, Ordering::Relaxed);
            self.drops.fetch_add(1, Ordering::Relaxed);
            return;
        };
        // Counted before anyone can receive it (Linux: both under the
        // queue's lock)
        self.packets.fetch_add(1, Ordering::Release);
        self.rxq.enqueue(&self.sk, skb);
    }
}

/// A queued copy of a tapped frame's `data`, allocated GFP_ATOMIC (a
/// receive or transmit path, possibly under a socket's lock) and
/// wrapped in its `Arc` before any queue lock
pub(super) fn frame_skb(data: View<'_>, cb: PktCb, drops: u32) -> Option<Arc<SkBuff>> {
    let mut skb = SkBuff::alloc(0, data.len(), Gfp::ATOMIC)?;
    if !data.copy_bits(0, skb.put(data.len())?) {
        return None;
    }
    skb.cb = SkbCb::Pkt(cb);
    skb.tstamp = crate::net::dgram::now();
    skb.dropcount = drops;
    try_arc_gfp(*skb, Gfp::ATOMIC).ok()
}

/// The ptype_all tap: give every matching packet socket of the device's
/// namespace a copy (thread context: softnet or a transmitting task)
pub fn tap(t: &Tap<'_>) {
    if NSOCKS.load(Ordering::Acquire) == 0 || t.frame.len() < ETH_HLEN {
        return;
    }
    let Some(net) = t.dev.net() else {
        return;
    };
    // Linux skb->protocol: eth_type_trans's on receive, the sender's
    // on a packet socket's transmit
    let proto = t.protocol.unwrap_or_else(|| eth_proto(t.frame));
    net.packet.for_each(|s| {
        if s.wants(t, proto) {
            s.rcv(t, proto);
        }
    });
    super::fanout::deliver(&net, t, proto);
}

/// `/proc/net/packet` (Linux packet_seq_show; socket addresses
/// hidden), generated under RCU into a buffer that never grows
pub fn proc_net_packet(net: &crate::net::NetNamespace) -> Vec<u8> {
    crate::fs::filesystems::proc::seq::generate(|m| {
        let _ = m.write_str("sk               RefCnt Type Proto  Iface R Rmem   User   Inode\n");
        let g = crate::sync::rcu::read_lock();
        for s in net.packet.sklist.iter_ref(&g) {
            let (num, ifindex) = s.bound();
            // The walk's own reference not counted
            let refs = Arc::strong_count(&s.get()) - 1;
            let _ = writeln!(
                m,
                "{:016x} {:<6} {:<4} {:04x}   {:<5} {:1} {:<6} {:<6} {:<6}",
                0,
                refs,
                s.sk.stype,
                num,
                ifindex,
                u8::from(num != 0),
                s.rxq.rmem(),
                s.sk.cred.fsuid,
                s.sk.ino.load(Ordering::Acquire),
            );
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::socket::{AF_PACKET, SOCK_RAW};

    /// Linux datagram_poll: a poll that finds no room to send sets
    /// SOCKWQ_ASYNC_NOSPACE; one that finds room leaves it
    #[test]
    fn poll_arms_nospace() {
        let cred = alloc::sync::Arc::new(crate::task::Cred::root());
        let net = crate::net::netns::init_net_ns();
        let sk = Sock::with_cred(net, AF_PACKET, SOCK_RAW, 0, cred);
        let q = PktQueue::new();
        let out = POLLOUT | POLLWRNORM | POLLWRBAND;
        assert_eq!(q.poll(&sk, true), out);
        assert!(!sk.nospace());
        assert_eq!(q.poll(&sk, false), 0);
        assert!(sk.nospace());
    }
}
