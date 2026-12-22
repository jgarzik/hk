//! Network Buffer (SkBuff)
//!
//! Linux's sk_buff: a packet's bytes ([`data::SkbData`]: a linear head
//! and page fragments, both shared between clones) and what each layer
//! knows about it, which every clone has its own copy of.
//!
//! ## Linear or paged
//!
//! `head` is the linear part, `data` the whole packet and only for an
//! skb that is linear by construction: it panics on one with fragments
//! (a kernel bug, like Linux's skb_over_panic) instead of passing a part
//! for the whole. Code that may meet fragments brings what it parses
//! into the head (`may_pull`) or walks the packet (`view`).
//!
//! ## Queues
//!
//! An skb is linked into a queue through its own `list` link (Linux
//! skb->next/prev): an [`SkbHead`] (Linux sk_buff_head used with the
//! unlocked `__skb_*` calls under its owner's lock) or an [`SkbQueue`]
//! (an `SkbHead` with its own lock: skb_queue_tail, skb_dequeue). A
//! queue owns each skb through `P`: a `Box` where the skb has one owner
//! (the per-CPU backlog), an `Arc` where it is shared (Linux
//! skb->users). Queueing never allocates. An skb taken off under the
//! lock is dropped after it (its device reference may be the last).

pub mod data;

use crate::util::kalloc::{try_arc_gfp_with, try_box_gfp};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::mm::alloc::page_alloc::Gfp;
use crate::sync::{Spinlock, SpinlockGuard};
use crate::util::list::{Link, ListPtr, OwnedList, Owner, PtrList};
use crate::util::rbtree::{RbNode, RbRoot};

use self::data::{MAX_SKB_FRAGS, SkbData, View};
use crate::mm::alloc::page_frag::{Frag, PageFrag};
use crate::net::device::NetDevice;
use crate::net::dgram::RxInfo;
use crate::net::ethernet::{EtherType, PktType};
use crate::net::tcp::Seq;
use crate::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Per-packet IPv4 network-layer metadata carried on an [`SkBuff`].
#[derive(Clone, Default)]
pub struct Ip4Meta {
    pub saddr: Ipv4Addr,
    pub daddr: Ipv4Addr,
    /// Received IP header TTL (for IP_RECVTTL)
    pub ttl: u8,
    /// Received IP header TOS (for IP_RECVTOS)
    pub tos: u8,
    /// Received IP packet was addressed to a broadcast address (Linux
    /// RTCF_BROADCAST; set by ip_rcv)
    pub bcast: bool,
    /// We pass it on (Linux IPSKB_FORWARDED): should it come back on lo,
    /// it goes around again and is not for us
    pub forwarded: bool,
    /// The route out of lo we pass it on by: it comes back with it
    /// (Linux: its dst, which lo leaves on the skb)
    pub dst: Option<Arc<crate::net::inet::route::HeldRt>>,
    /// The received IP header's compiled options (Linux IPCB(skb)->opt)
    pub opt: crate::net::inet::options::OptMeta,
}

/// Per-packet IPv6 network-layer metadata carried on an [`SkBuff`].
#[derive(Clone, Copy, Default)]
pub struct Ip6Meta {
    pub saddr: Ipv6Addr,
    pub daddr: Ipv6Addr,
    /// Received/transmitted IPv6 Hop Limit (for IPV6_RECVHOPLIMIT)
    pub hop_limit: u8,
    /// Received/transmitted IPv6 Traffic Class (for IPV6_RECVTCLASS)
    pub tclass: u8,
    /// First Next Header of the fixed IPv6 header (for ICMPv6 error quoting)
    pub orig_nexthdr: u8,
}

/// Family-tagged network-layer metadata carried on an [`SkBuff`].
#[derive(Clone, Default)]
pub enum NetMeta {
    #[default]
    None,
    V4(Ip4Meta),
    V6(Ip6Meta),
}

/// Standard headroom to reserve for headers
pub const NET_SKB_PAD: usize = 64;

/// Largest buffer: a 64 KB IP datagram plus headroom (loopback MTU).
pub const MAX_SKB_SIZE: usize = 65536 + 512;

/// Headroom of a transmitted skb: Ethernet (14) + IP (20-60) + TCP
/// (20-60) headers
pub const TX_HEADROOM: usize = 14 + 60 + 60;

/// Network buffer - equivalent to Linux sk_buff
#[derive(Default)]
pub struct SkBuff {
    /// Its link on a queue (Linux skb->next/prev)
    list: Link,
    /// Which [`SkbOwnedQueue`] holds it through `list` (none: 0)
    qowner: Owner,
    /// Its node in a TCP socket's out-of-order or retransmit tree
    /// (Linux skb->rbnode); an skb is on one list or tree at a time
    rb: RbNode,
    /// The packet's bytes and header marks
    d: SkbData,
    /// Bytes charged to a socket buffer for it (Linux skb->truesize):
    /// the buffer and the skb itself as allocated; TCP's send skbs
    /// count their header room, then the payload copied in
    truesize: usize,

    /// EtherType (set by eth_type_trans)
    pub protocol: EtherType,
    /// IP protocol number (set by IP layer)
    pub ip_protocol: u8,
    /// Source/destination device
    pub dev: Option<Arc<NetDevice>>,
    /// Family-tagged network-layer metadata (IPv4 or IPv6)
    pub net_meta: NetMeta,

    /// Receive classification (set by eth_type_trans)
    pub pkt_type: PktType,
    /// Sending socket of a frame from an AF_PACKET socket (its address
    /// as an id, 0 if none): its own outgoing tap skips it (Linux
    /// skb_loop_sk)
    pub owner: usize,
    /// What is known of the transport checksum (Linux ip_summed,
    /// csum_offset); set with `net/csum.rs`
    pub ip_summed: crate::net::csum::Summed,
    /// The packets it stands for, if more than one (`net/gso.rs`)
    pub gso: crate::net::gso::Gso,
    /// The sender saw forward progress: the next hop's neighbour entry
    /// is confirmed as the packet goes out (Linux dst_pending_confirm,
    /// skb_set_dst_pending_confirm; sock_confirm_neigh)
    pub dst_pending_confirm: bool,
    /// Run when the skb is freed or orphaned, before `sk` goes (Linux
    /// another skb->destructor: a TX ring frame's completion); declared
    /// before `sk` so Rust drops it first; not cloned
    pub destructor: Option<Box<dyn SkbDestructor>>,
    /// The socket that sent it and its charge, given back when the skb
    /// is freed or orphaned (Linux skb->sk with sock_wfree); not cloned
    pub sk: Option<crate::net::wmem::Charge>,
    /// Shared by an skb on a retransmit queue and its transmit copies,
    /// where it moves into their charge (`set_owner_w`): while a copy
    /// has an owner it waits on this host (Linux skb->fclone and
    /// fclone_ref); not cloned
    pub(super) fclone: Option<Arc<()>>,
    /// On a TCP socket's retransmit queue, its place by send time, if on
    /// that list (Linux skb->tcp_tsorted_anchor, `net/tcp/tsorted.rs`);
    /// not cloned
    pub sent: Option<SentLink>,
    /// Arrival time, CLOCK_REALTIME ns (Linux skb->tstamp, a ktime_t;
    /// 0: not stamped yet, the receiving socket stamps it as it queues);
    /// of an skb TCP sent, when it last went out, monotonic ns (Linux
    /// skb_mstamp_ns, the same union)
    pub tstamp: i64,
    /// The receiving socket's drop count when it was queued (Linux
    /// SOCK_SKB_CB(skb)->dropcount, for SO_RXQ_OVFL)
    pub dropcount: u32,
    /// A zero-length datagram was peeked at an offset (Linux
    /// skb->peeked, skb_set_peeked): later offset peeks skip it
    pub peeked: core::sync::atomic::AtomicBool,
    /// Packet mark (`SO_MARK`, preserved across same-netns loopback)
    pub mark: u32,
    /// Packet priority (`SO_PRIORITY`, preserved across same-netns loopback)
    pub priority: u32,
    /// Per-layer data of a queued skb (Linux skb->cb)
    pub cb: SkbCb,
}

/// What a protocol keeps with a queued skb (Linux skb->cb, typed: each
/// layer reads only its own variant)
#[derive(Default)]
pub enum SkbCb {
    #[default]
    None,
    /// A datagram queued to a UDP, ping or raw socket: its control
    /// message data (Linux IPCB + PKTINFO_SKB_CB) and source port
    Inet(InetCb),
    /// An extended error on a socket's error queue (Linux
    /// SKB_EXT_ERR / sock_exterr_skb); boxed so every skb stays small
    Exterr(Box<crate::net::errqueue::ExtErr>),
    /// A frame queued to a packet socket (Linux PACKET_SKB_CB)
    Pkt(crate::net::packet::PktCb),
    /// A netlink message (Linux NETLINK_CB)
    Nl(crate::net::netlink::NlCb),
    /// An IPv4/IPv6 fragment in a reassembly queue (Linux FRAG_CB)
    Frag(crate::net::core::frag::FragCb),
    /// A TCP segment: the sequence space it covers and its header
    /// fields (Linux TCP_SKB_CB)
    Tcp(TcpSkbCb),
    /// A request waiting on a neighbour table's proxy queue (Linux
    /// NEIGH_CB)
    Neigh(crate::net::core::neigh::NeighCb),
    /// An AF_UNIX message (Linux UNIXCB and the skb's sock_wfree
    /// destructor); boxed, so every skb stays small (skbs are passed by
    /// value down the receive path)
    Unix(Box<crate::net::unix::UnixCb>),
}

impl SkbCb {
    /// The cb of a clone (Linux skb_clone copies cb). AF_UNIX messages
    /// and boxed error-queue entries are never cloned: theirs come back
    /// empty.
    fn dup(&self) -> Self {
        match self {
            Self::None | Self::Unix(_) | Self::Exterr(_) => Self::None,
            Self::Inet(c) => Self::Inet(*c),
            Self::Pkt(p) => Self::Pkt(*p),
            Self::Nl(n) => Self::Nl(n.clone()),
            Self::Frag(f) => Self::Frag(*f),
            Self::Tcp(t) => Self::Tcp(*t),
            Self::Neigh(n) => Self::Neigh(*n),
        }
    }
}

/// What an skb's destructor does is its `Drop` (Linux skb->destructor,
/// called by kfree_skb and skb_orphan): any context, possibly under the
/// freeing path's spin locks, so it takes only leaf locks and wakes
pub trait SkbDestructor: Send + Sync {}

impl SkBuff {
    /// Run the destructor now and forget the owner's charge (Linux
    /// skb_orphan, as loopback_xmit before looping a frame back)
    pub fn orphan(&mut self) {
        self.destructor = None;
        self.sk = None;
    }
}

/// [`SkbCb::Inet`]
#[derive(Clone, Copy, Default)]
pub struct InetCb {
    pub info: RxInfo,
    /// Source port (0 for ping and raw)
    pub sport: u16,
}

impl SkBuff {
    /// Allocate an skb with `headroom` bytes reserved before the data
    /// and room for `data_len` bytes of it (Linux alloc_skb +
    /// skb_reserve), both allocations under `gfp`: GFP_ATOMIC where
    /// Linux allocates in atomic context (receive and protocol paths,
    /// drivers), GFP_KERNEL for a socket's sendmsg. None on failure.
    pub fn alloc(headroom: usize, data_len: usize, gfp: Gfp) -> Option<Box<Self>> {
        let total_size = headroom.checked_add(data_len)?;
        if total_size > MAX_SKB_SIZE {
            return None;
        }
        let d = SkbData::alloc(headroom, data_len, gfp)?;
        let skb = Self {
            truesize: d.capacity() + core::mem::size_of::<Self>(),
            d,
            ..Default::default()
        };
        try_box_gfp(skb, gfp).ok()
    }

    /// Allocate an skb for transmitting `data_len` bytes, with headroom
    /// for every header below them (Ethernet + IP + TCP)
    pub fn alloc_tx(data_len: usize, gfp: Gfp) -> Option<Box<Self>> {
        Self::alloc(TX_HEADROOM, data_len, gfp)
    }

    /// An skb without a head, for fragments only: a send queue's, whose
    /// headers go into each transmitted copy ([`Self::share_frags`]).
    /// Charged nothing but itself.
    pub fn paged(gfp: Gfp) -> Option<Box<Self>> {
        let skb = Self {
            truesize: core::mem::size_of::<Self>(),
            ..Default::default()
        };
        try_box_gfp(skb, gfp).ok()
    }

    /// An skb to transmit this one's payload with: a head of its own
    /// with headroom for every header, the fragments shared (Linux
    /// __pskb_copy; tcp_transmit_skb writes its headers into the head a
    /// clone shares, as the only one to use it). None without memory
    pub fn share_frags(&self, gfp: Gfp) -> Option<Box<Self>> {
        let d = self.d.share_frags(TX_HEADROOM, gfp)?;
        let skb = Self {
            truesize: d.capacity() + d.data_len() + core::mem::size_of::<Self>(),
            d,
            ..Default::default()
        };
        try_box_gfp(skb, gfp).ok()
    }

    /// [`share_frags`](Self::share_frags) for an skb that stays queued
    /// and asks later whether the copy is still on this host
    /// ([`fclone_busy`](Self::fclone_busy)). Without memory for the
    /// mark it counts as gone
    pub fn tx_clone(&mut self, gfp: Gfp) -> Option<Box<Self>> {
        let mut c = self.share_frags(gfp)?;
        if self.fclone.is_none() {
            self.fclone = crate::util::kalloc::try_arc_gfp((), gfp).ok();
        }
        c.fclone = self.fclone.clone();
        Some(c)
    }

    /// A transmit copy of it has not left this host: it waits in a
    /// device's or a neighbour's queue (Linux skb_fclone_busy)
    pub fn fclone_busy(&self) -> bool {
        self.fclone
            .as_ref()
            .is_some_and(|f| Arc::strong_count(f) > 1)
    }

    /// Append `f` (Linux skb_frag_fill_page_desc, or the last fragment
    /// grown); handed back if the list is full or without memory. The
    /// caller charges it.
    pub fn add_frag(&mut self, f: Frag, gfp: Gfp) -> Result<(), Frag> {
        self.d.add_frag(f, gfp)
    }

    /// Append a copy of `data` in fragments from `pf`, counted in the
    /// truesize; false without memory or room
    #[must_use]
    pub fn append_frags(&mut self, pf: &mut PageFrag, mut data: &[u8]) -> bool {
        while !data.is_empty() {
            let Some(room) = pf.refill(Gfp::KERNEL) else {
                return false;
            };
            let (now, rest) = data.split_at(room.min(data.len()));
            let copy = |to: &mut [u8]| {
                to.copy_from_slice(now);
                Ok::<_, core::convert::Infallible>(now.len())
            };
            let Ok(f) = pf.fill(now.len(), copy);
            if f.is_none_or(|f| self.add_frag(f, Gfp::KERNEL).is_err()) {
                return false;
            }
            self.truesize += now.len();
            data = rest;
        }
        true
    }

    /// An skb like this one, charged to the same socket, of `hdr` and
    /// `n` bytes from `off` on: fragments by reference if `sg`, else all
    /// copied into its head. Not a GSO skb, its checksum unknown (Linux
    /// one turn of skb_segment)
    pub fn segment(
        &self,
        hdr: &[u8],
        off: usize,
        n: usize,
        sg: bool,
        gfp: Gfp,
    ) -> Option<Box<Self>> {
        let d = self.d.segment(TX_HEADROOM, hdr, off, n, sg, gfp)?;
        let mut s = self.with_data(d);
        s.truesize = s.d.capacity() + s.d.data_len() + core::mem::size_of::<Self>();
        s.gso = crate::net::gso::Gso::default();
        s.ip_summed = crate::net::csum::Summed::None;
        s.sk = self.sk.as_ref().map(|c| c.another(s.truesize));
        try_box_gfp(s, gfp).ok()
    }

    /// Whether the next piece `p` gives out can be appended
    pub fn frag_room(&self, p: &PageFrag) -> bool {
        self.d.nr_frags() < MAX_SKB_FRAGS || self.d.frags().last().is_some_and(|f| p.continues(f))
    }

    /// Move what follows the first `at` bytes to `to`, an empty skb
    /// (Linux skb_split); false without memory (unchanged)
    #[must_use]
    pub fn split(&mut self, to: &mut Self, at: usize, gfp: Gfp) -> bool {
        self.d.split(&mut to.d, at, gfp)
    }

    /// Its bytes, taken out for [`shift`](Self::shift) and put back with
    /// [`set_bytes`](Self::set_bytes)
    pub fn take_bytes(&mut self) -> SkbData {
        core::mem::take(&mut self.d)
    }

    pub fn set_bytes(&mut self, d: SkbData) {
        self.d = d;
    }

    /// Move the first `n` bytes of `from`, all in fragments, to our end
    /// by reference (Linux skb_shift, GFP_ATOMIC); false if our list
    /// would overflow or without memory (unchanged)
    #[must_use]
    pub fn shift(&mut self, from: &mut SkbData, n: usize) -> bool {
        self.d.shift(from, n, Gfp::ATOMIC)
    }

    /// The packet's length (Linux skb->len)
    #[inline]
    pub fn len(&self) -> usize {
        self.d.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Bytes in the linear part (Linux skb_headlen)
    #[inline]
    pub fn headlen(&self) -> usize {
        self.d.headlen()
    }

    /// Room before the data
    #[inline]
    pub fn headroom(&self) -> usize {
        self.d.headroom()
    }

    /// Room after the data: none with fragments
    #[inline]
    pub fn tailroom(&self) -> usize {
        self.d.tailroom()
    }

    /// The linear part of the packet
    #[inline]
    pub fn head(&self) -> &[u8] {
        self.d.head()
    }

    /// The whole packet, linear or not
    pub fn view(&self) -> View<'_> {
        self.d.view()
    }

    /// The whole packet of an skb that is linear by construction; panics
    /// on one with fragments
    #[inline]
    #[track_caller]
    pub fn data(&self) -> &[u8] {
        assert!(self.d.data_len() == 0, "skb: data() of a paged skb");
        self.d.head()
    }

    /// The linear part to write, made this skb's own first if a clone
    /// shares it (Linux skb_ensure_writable; GFP_ATOMIC); None without
    /// memory
    #[inline]
    pub fn head_mut(&mut self) -> Option<&mut [u8]> {
        if !self.d.cow_head(0, Gfp::ATOMIC) {
            return None;
        }
        self.d.head_mut()
    }

    /// The first `n` bytes are in the linear part (Linux pskb_may_pull);
    /// false if the packet is shorter or without memory
    #[inline]
    #[must_use]
    pub fn may_pull(&mut self, n: usize) -> bool {
        self.d.may_pull(n)
    }

    /// Bring the whole packet into the linear part (Linux
    /// skb_linearize); false without memory
    #[must_use]
    pub fn linearize(&mut self) -> bool {
        self.d.linearize()
    }

    /// Drop the first `n` bytes, linear or not (Linux pskb_pull without
    /// the copy, __pskb_trim_head); false if there are fewer or without
    /// memory (unchanged)
    #[must_use]
    pub fn eat(&mut self, n: usize) -> bool {
        self.d.eat(n, Gfp::ATOMIC)
    }

    /// Reserve headroom (call before adding data): moves the (empty) data
    /// forward; clamped to the buffer
    pub fn reserve(&mut self, len: usize) {
        debug_assert!(self.is_empty(), "reserve called on non-empty skb");
        let n = len.min(self.tailroom());
        if self.d.put(n).is_some() {
            let _ = self.d.pull(n);
        }
    }

    /// `len` more bytes before the data, to fill with a header (Linux
    /// skb_cow_head + skb_push); None without headroom or memory
    pub fn push(&mut self, len: usize) -> Option<&mut [u8]> {
        self.d.push(len)
    }

    /// Go back over `len` bytes pulled before, only to read them (Linux
    /// skb_push)
    pub fn unpull(&mut self, len: usize) -> Option<()> {
        self.d.unpull(len)
    }

    /// Take a header of `len` bytes off the front of the linear part;
    /// None if it has fewer (`may_pull` first)
    pub fn pull(&mut self, len: usize) -> Option<&[u8]> {
        self.d.pull(len)
    }

    /// `len` more bytes after the data, to fill; None without tailroom
    pub fn put(&mut self, len: usize) -> Option<&mut [u8]> {
        self.d.put(len)
    }

    /// Append `n` zeroes, making room for them (Linux skb_pad, skb_put):
    /// for a short frame, which becomes linear; false without memory
    pub fn pad(&mut self, n: usize) -> bool {
        if !self.linearize() {
            return false;
        }
        // Room of its own: a clone may have written its tail
        if (self.d.head_shared() || self.tailroom() < n)
            && !self.d.expand_head(self.headroom(), n, Gfp::ATOMIC)
        {
            return false;
        }
        self.put(n).map(|b| b.fill(0)).is_some()
    }

    /// Append `data` (Linux skb_put_data); None without tailroom
    pub fn put_slice(&mut self, data: &[u8]) -> Option<()> {
        let buf = self.put(data.len())?;
        buf.copy_from_slice(data);
        Some(())
    }

    /// Take `len` bytes off the end (Linux pskb_trim_rcsum, GFP_ATOMIC);
    /// None if there are fewer or without memory (unchanged)
    pub fn trim(&mut self, len: usize) -> Option<()> {
        let keep = self.len().checked_sub(len)?;
        if !self.d.trim_to(keep, Gfp::ATOMIC) {
            return None;
        }
        if let NetMeta::V4(m) = &mut self.net_meta
            && m.opt.optlen != 0
        {
            let need = crate::net::inet::ipv4::IP_HLEN_MIN + usize::from(m.opt.optlen);
            if self.d.network_headlen().is_none_or(|n| n < need) {
                m.opt = Default::default();
            }
        }
        Some(())
    }

    /// Set the data length (adjusts tail)
    pub fn set_len(&mut self, len: usize) -> Option<()> {
        let current_len = self.len();
        if len > current_len {
            self.put(len - current_len)?;
        } else if len < current_len {
            self.trim(current_len - len)?;
        }
        Some(())
    }

    /// The data starts at the MAC header
    pub fn mark_mac_header(&mut self) {
        self.d.mark_mac();
    }

    /// The received frame from its MAC header to the end (after the
    /// header was pulled), if one was recorded
    pub fn mac_view(&self) -> Option<View<'_>> {
        self.d.mac_view()
    }

    /// The received packet's link-layer header, if one was recorded: what
    /// is before the data
    pub fn mac_header(&self) -> Option<&[u8]> {
        let v = self.mac_view()?;
        v.head().get(..v.len().checked_sub(self.len())?)
    }

    /// The data starts at the IP header
    pub fn mark_network_header(&mut self) {
        self.d.mark_network();
    }

    /// The received packet from its IP header to the end (after the
    /// header was pulled), if one was recorded
    pub fn network_view(&self) -> Option<View<'_>> {
        self.d.network_view()
    }

    /// Bytes it holds but for fragments: the buffer and the skb itself
    /// (host tests)
    #[cfg(test)]
    pub fn mem_size(&self) -> usize {
        self.d.capacity() + core::mem::size_of::<Self>()
    }

    /// Bytes charged to a socket buffer for it (Linux skb->truesize)
    pub fn truesize(&self) -> usize {
        self.truesize
    }

    /// Change what it is charged as (Linux skb->truesize written by
    /// TCP: tcp_stream_alloc_skb, the payload copied in or moved by
    /// tcp_fragment, skb_shift, tcp_trim_head); only while uncharged,
    /// or with the charge adjusted alike
    pub fn set_truesize(&mut self, n: usize) {
        self.truesize = n;
    }

    /// Append all of `from` (Linux skb_try_coalesce): copied into the
    /// tailroom, or its head and fragments by reference, with the
    /// truesize they carry; returns how much ours grew by. Handed back
    /// unchanged if a clone shares our head or its, for too many
    /// fragments, or without memory
    pub fn try_coalesce(&mut self, mut from: Box<Self>) -> Result<usize, Box<Self>> {
        let linear = from.headlen() != 0;
        let own = core::mem::size_of::<Self>() + if linear { 0 } else { from.d.capacity() };
        match self
            .d
            .try_coalesce(core::mem::take(&mut from.d), Gfp::ATOMIC)
        {
            Ok(moved) => {
                let delta = if moved {
                    from.truesize.saturating_sub(own)
                } else {
                    0
                };
                self.truesize += delta;
                Ok(delta)
            }
            Err(d) => {
                from.d = d;
                Err(from)
            }
        }
    }

    /// What it is charged without the head of an skb whose data are all
    /// in fragments (Linux tcp_input.c truesize_adjust)
    pub fn paged_truesize(&self) -> usize {
        let own = self.d.capacity() + core::mem::size_of::<Self>();
        match self.truesize.checked_sub(own) {
            Some(t) if self.headlen() == 0 && t >= self.len() => t,
            _ => self.truesize,
        }
    }

    /// An skb whose data is `v`, taken over without a copy (a netlink
    /// or AF_UNIX message built before any lock); its truesize counts
    /// the Vec's capacity. For sockets only: the Vec may lie in vmalloc
    /// memory, which no device can be given
    pub fn from_vec(v: Vec<u8>) -> Self {
        Self {
            truesize: v.capacity() + core::mem::size_of::<Self>(),
            d: SkbData::from_vec(v),
            ..Default::default()
        }
    }

    /// A checksum left to the device starts `at` bytes into the data
    pub fn mark_csum(&mut self, at: usize) {
        self.d.mark_csum(at);
    }

    /// The marked start of the checksum, from the MAC header, or from
    /// the data before one is marked (a frame going out)
    pub fn d_csum_from_mac(&self) -> Option<usize> {
        self.d.csum_from_mac()
    }

    /// The marked start of the checksum, from the data's
    pub fn csum_start(&self) -> Option<usize> {
        self.d.csum_offset()
    }

    /// The received packet's data offset past its IP header (None if
    /// none was marked): `unpull` that much to get back to it
    pub fn network_offset(&self) -> Option<usize> {
        self.d.network_offset()
    }

    /// [`clone_gfp`](Self::clone_gfp) built inside its `Arc`, so a
    /// receive path does not copy it through its stack
    pub fn clone_arc_gfp(&self, gfp: Gfp) -> Option<Arc<Self>> {
        let d = self.d.share(gfp)?;
        try_arc_gfp_with(gfp, || self.with_data(d)).ok()
    }

    /// Another skb with the same bytes, shared, and no queue link or
    /// destructor (Linux skb_clone; the receive paths clone
    /// GFP_ATOMIC). None without memory.
    pub fn clone_gfp(&self, gfp: Gfp) -> Option<Self> {
        Some(self.with_data(self.d.share(gfp)?))
    }

    /// This skb's fields around `d` (Linux __copy_skb_header)
    #[inline(always)]
    fn with_data(&self, d: SkbData) -> Self {
        Self {
            list: Link::new(),
            qowner: Owner::new(),
            rb: RbNode::new(),
            d,
            truesize: self.truesize,
            protocol: self.protocol,
            ip_protocol: self.ip_protocol,
            dev: self.dev.clone(),
            net_meta: self.net_meta.clone(),
            pkt_type: self.pkt_type,
            owner: self.owner,
            ip_summed: self.ip_summed,
            gso: self.gso,
            dst_pending_confirm: self.dst_pending_confirm,
            sk: None,
            destructor: None,
            fclone: None,
            sent: None,
            tstamp: self.tstamp,
            dropcount: self.dropcount,
            peeked: core::sync::atomic::AtomicBool::new(false),
            mark: self.mark,
            priority: self.priority,
            cb: self.cb.dup(),
        }
    }

    /// Network namespace of the skb's device (receive path: the namespace
    /// the packet arrived in; never the current task's)
    pub fn net(&self) -> Option<Arc<crate::net::NetNamespace>> {
        self.dev.as_ref()?.net()
    }

    /// IPv4 network metadata, if this skb carries IPv4 state.
    #[inline]
    pub fn v4(&self) -> Option<&Ip4Meta> {
        match &self.net_meta {
            NetMeta::V4(m) => Some(m),
            _ => None,
        }
    }

    /// Mutable IPv4 network metadata, if this skb carries IPv4 state.
    #[inline]
    pub fn v4_mut(&mut self) -> Option<&mut Ip4Meta> {
        match &mut self.net_meta {
            NetMeta::V4(m) => Some(m),
            _ => None,
        }
    }

    /// Return mutable IPv4 metadata, initializing `NetMeta::V4` with defaults
    /// if another variant is currently stored.
    #[inline]
    pub fn v4_or_init(&mut self) -> &mut Ip4Meta {
        if !matches!(self.net_meta, NetMeta::V4(_)) {
            self.net_meta = NetMeta::V4(Ip4Meta::default());
        }
        match &mut self.net_meta {
            NetMeta::V4(m) => m,
            _ => unreachable!("net_meta just set to V4"),
        }
    }

    /// Replace network metadata with IPv4 metadata.
    #[inline]
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "family-neutral SkBuff metadata API")
    )]
    pub fn set_v4(&mut self, m: Ip4Meta) {
        self.net_meta = NetMeta::V4(m);
    }

    /// IPv6 network metadata, if this skb carries IPv6 state.
    #[inline]
    pub fn v6(&self) -> Option<&Ip6Meta> {
        match &self.net_meta {
            NetMeta::V6(m) => Some(m),
            _ => None,
        }
    }

    /// Mutable IPv6 network metadata, if this skb carries IPv6 state.
    #[inline]
    pub fn v6_mut(&mut self) -> Option<&mut Ip6Meta> {
        match &mut self.net_meta {
            NetMeta::V6(m) => Some(m),
            _ => None,
        }
    }

    /// Return mutable IPv6 metadata, initializing `NetMeta::V6` with defaults
    /// if another variant is currently stored.
    #[inline]
    #[expect(dead_code, reason = "family-neutral SkBuff metadata API")]
    pub fn v6_or_init(&mut self) -> &mut Ip6Meta {
        if !matches!(self.net_meta, NetMeta::V6(_)) {
            self.net_meta = NetMeta::V6(Ip6Meta::default());
        }
        match &mut self.net_meta {
            NetMeta::V6(m) => m,
            _ => unreachable!("net_meta just set to V6"),
        }
    }

    /// Replace network metadata with IPv6 metadata.
    #[inline]
    pub fn set_v6(&mut self, m: Ip6Meta) {
        self.net_meta = NetMeta::V6(m);
    }

    /// Family-neutral source IP address, if network metadata is present.
    #[inline]
    pub fn src_ip(&self) -> Option<IpAddr> {
        match &self.net_meta {
            NetMeta::None => None,
            NetMeta::V4(m) => Some(IpAddr::V4(m.saddr)),
            NetMeta::V6(m) => Some(IpAddr::V6(m.saddr)),
        }
    }

    /// Family-neutral destination IP address, if network metadata is present.
    #[inline]
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "family-neutral SkBuff metadata API")
    )]
    pub fn dst_ip(&self) -> Option<IpAddr> {
        match &self.net_meta {
            NetMeta::None => None,
            NetMeta::V4(m) => Some(IpAddr::V4(m.daddr)),
            NetMeta::V6(m) => Some(IpAddr::V6(m.daddr)),
        }
    }

    /// IPv4 TTL or IPv6 Hop Limit (0 if no network metadata is attached).
    #[inline]
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "family-neutral SkBuff metadata API")
    )]
    pub fn hop_limit(&self) -> u8 {
        match &self.net_meta {
            NetMeta::None => 0,
            NetMeta::V4(m) => m.ttl,
            NetMeta::V6(m) => m.hop_limit,
        }
    }

    /// Alias for [`hop_limit`](Self::hop_limit) (IPv4 TTL / IPv6 Hop Limit).
    #[inline]
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "family-neutral SkBuff metadata API")
    )]
    pub fn ttl(&self) -> u8 {
        self.hop_limit()
    }

    /// IPv4 TOS or IPv6 Traffic Class (0 if no network metadata is attached).
    #[inline]
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "family-neutral SkBuff metadata API")
    )]
    pub fn traffic_class(&self) -> u8 {
        match &self.net_meta {
            NetMeta::None => 0,
            NetMeta::V4(m) => m.tos,
            NetMeta::V6(m) => m.tclass,
        }
    }

    /// Alias for [`traffic_class`](Self::traffic_class) (IPv4 TOS / IPv6 Traffic Class).
    #[inline]
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "family-neutral SkBuff metadata API")
    )]
    pub fn tos(&self) -> u8 {
        self.traffic_class()
    }
}

crate::adapter!(pub SkbLink, SkBuff, list);
crate::owned_adapter!(pub SkbOwned, SkBuff, list, qowner);
crate::rb_adapter!(pub SkbRb, SkBuff, rb);

/// A tree of skbs ordered by the caller (Linux rb_root of skb->rbnode:
/// TCP's out-of-order queue and retransmit queue)
pub type SkbTree = RbRoot<SkbRb, Box<SkBuff>>;

/// TCP's per-skb state (Linux struct tcp_skb_cb, its fields only): the
/// sequence space the skb covers, its flags, scoreboard tags, segment
/// count and the rate sample's delivery state at its transmission. A
/// segment's header (window, options, SACK blocks) is not kept here:
/// it is in the skb's data until TCP processes it, or written there
/// when it is sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpSkbCb {
    /// The connection's delivered count when it went out, and a
    /// nonzero us stamp until a SACK counted its delivery (Linux
    /// tx.delivered, tx.delivered_mstamp; its send time is the skb's
    /// `tstamp`, Linux skb_mstamp_ns)
    pub tx_delivered_mstamp: u64,
    pub tx_delivered: u32,
    pub seq: Seq,
    /// `seq` + data length + SYN + FIN
    pub end_seq: Seq,
    /// The ACK field of a received segment (Linux ack_seq)
    pub ack_seq: Seq,
    /// A SYN taking over a TIME_WAIT tuple: the new connection's ISN,
    /// else 0 (Linux tcp_tw_isn)
    pub tw_isn: Seq,
    /// Incoming device ifindex recorded on RX (for IPv6 link-local scope
    /// propagation without holding `Arc<NetDevice>` across locks)
    pub iif: u32,
    /// A received segment's header length in words (Linux
    /// tcp_hdr(skb)->doff, which header prediction compares)
    pub doff: u8,
    /// Segments a sent skb counts as, and their size when more than
    /// one (Linux tcp_gso_segs, tcp_gso_size)
    gso_segs: u16,
    gso_size: u16,
    /// TCP header flags (Linux tcp_flags)
    pub flags: u8,
    /// A sent skb's scoreboard tags (Linux sacked: TCPCB_SACKED_ACKED,
    /// _SACKED_RETRANS, _LOST, _EVER_RETRANS)
    pub sacked: u8,
}

/// The sent skbs before and after one, by their `seq`
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SentLink {
    pub prev: Option<Seq>,
    pub next: Option<Seq>,
}

impl TcpSkbCb {
    pub fn has(&self, f: u8) -> bool {
        self.flags & f != 0
    }

    /// Linux tcp_skb_pcount
    pub fn pcount(&self) -> u32 {
        u32::from(self.gso_segs)
    }

    /// Linux tcp_skb_pcount_set
    pub fn set_pcount(&mut self, n: u32) {
        self.gso_segs = n.min(u32::from(u16::MAX)) as u16;
    }

    /// Linux tcp_skb_mss's tcp_gso_size
    pub fn gso_size(&self) -> u32 {
        u32::from(self.gso_size)
    }

    pub fn set_gso_size(&mut self, n: u32) {
        self.gso_size = n.min(u32::from(u16::MAX)) as u16;
    }
}

/// Most SACK blocks an option carries (Linux TCP_NUM_SACKS)
pub const NUM_SACKS: usize = 4;

/// The blocks of a SACK option, [start, end) each, in option order
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sacks {
    pub n: u8,
    pub b: [(Seq, Seq); NUM_SACKS],
}

impl Sacks {
    pub fn blocks(&self) -> &[(Seq, Seq)] {
        &self.b[..usize::from(self.n).min(NUM_SACKS)]
    }

    /// Append a block; returns false if full (`NUM_SACKS`).
    pub fn push(&mut self, blk: (Seq, Seq)) -> bool {
        let i = usize::from(self.n);
        if i >= NUM_SACKS {
            return false;
        }
        self.b[i] = blk;
        self.n += 1;
        true
    }
}

impl SkBuff {
    /// TCP's control block (Linux TCP_SKB_CB): empty unless TCP set it
    #[inline]
    pub fn tcp(&self) -> TcpSkbCb {
        match self.cb {
            SkbCb::Tcp(t) => t,
            _ => TcpSkbCb::default(),
        }
    }

    /// TCP's control block to change, made empty first if the cb holds
    /// another protocol's
    #[inline]
    pub fn tcp_mut(&mut self) -> &mut TcpSkbCb {
        if !matches!(self.cb, SkbCb::Tcp(_)) {
            self.cb = SkbCb::Tcp(TcpSkbCb::default());
        }
        match &mut self.cb {
            SkbCb::Tcp(t) => t,
            _ => unreachable!("skb: cb just set"),
        }
    }

    #[inline]
    pub fn set_tcp(&mut self, t: TcpSkbCb) {
        self.cb = SkbCb::Tcp(t);
    }
}

/// A queue of skbs, each owned through `P` (Linux sk_buff_head with the
/// unlocked `__skb_queue_tail`/`__skb_dequeue`/`skb_queue_walk_safe`
/// calls): used under its owner's lock, or as an [`SkbQueue`]'s
/// contents under the queue's own. Dropping it frees what is left
/// (Linux __skb_queue_purge).
pub type SkbHead<P = Arc<SkBuff>> = PtrList<SkbLink, P>;

/// An skb queue with its own lock (Linux sk_buff_head and its lock):
/// thread context only (no protocol code runs in an interrupt
/// handler), a leaf: nothing is taken under it and nothing is dropped
/// under it that could take a lock or sleep
pub struct SkbQueue<P: ListPtr<Target = SkBuff> = Arc<SkBuff>> {
    q: Spinlock<SkbHead<P>>,
}

impl<P: ListPtr<Target = SkBuff>> SkbQueue<P> {
    /// An empty queue; its lockdep class is the caller's location (Linux
    /// skb_queue_head_init's static key)
    #[track_caller]
    pub const fn new() -> Self {
        Self {
            q: Spinlock::new(SkbHead::new()),
        }
    }

    /// Take the queue's lock for several steps at once (Linux
    /// spin_lock(&list->lock) around `__skb_*` calls)
    #[track_caller]
    pub fn lock(&self) -> SpinlockGuard<'_, SkbHead<P>> {
        self.q.lock()
    }

    /// The first skb, taken off (Linux skb_dequeue)
    pub fn dequeue(&self) -> Option<P> {
        self.q.lock().pop_front()
    }

    /// Whether the queue is empty (Linux skb_queue_empty_lockless: a
    /// hint unless the caller orders it with the queueing)
    pub fn is_empty(&self) -> bool {
        self.q.lock().is_empty()
    }

    /// Take every skb off at once (Linux skb_queue_splice_init under the
    /// lock, then __skb_queue_purge): the caller drops what comes back
    /// after the lock is released
    #[must_use]
    pub fn purge(&self) -> SkbHead<P> {
        core::mem::take(&mut *self.q.lock())
    }
}

impl SkbQueue<Arc<SkBuff>> {
    /// A reference to the first skb, left queued (Linux skb_peek +
    /// skb_get under the queue lock): the caller reads it unlocked
    pub fn peek(&self) -> Option<Arc<SkBuff>> {
        self.q.lock().front_arc()
    }
}

/// An skb queue with its own lock whose skbs carry its owner mark
/// (Linux sk_buff_head with skb_peek_next and skb_unlink of a given
/// skb): for a reader that copies an skb with the lock dropped and
/// then steps past it or unlinks it, which is safe even if the queue
/// was purged meanwhile (the skb is then on no queue: nothing happens).
/// Thread context only, a leaf; nothing is dropped under it.
pub struct SkbOwnedQueue {
    q: Spinlock<OwnedList<SkbOwned>>,
}

impl SkbOwnedQueue {
    #[track_caller]
    pub fn new() -> Self {
        Self {
            q: Spinlock::new(OwnedList::new()),
        }
    }

    /// Take the lock for several steps (`push_back`, `len`, a walk)
    #[track_caller]
    pub fn lock(&self) -> SpinlockGuard<'_, OwnedList<SkbOwned>> {
        self.q.lock()
    }

    /// Linux skb_queue_tail
    #[cfg(test)]
    pub fn push(&self, skb: Arc<SkBuff>) {
        self.q.lock().push_back(skb);
    }

    /// The first skb, taken off (Linux skb_dequeue)
    pub fn dequeue(&self) -> Option<Arc<SkBuff>> {
        self.q.lock().pop_front()
    }

    /// A reference to the first skb, left queued (Linux skb_peek)
    pub fn peek(&self) -> Option<Arc<SkBuff>> {
        self.q.lock().front()
    }

    /// A reference to the skb after `skb` (Linux skb_peek_next); None
    /// at the end, or if `skb` is no longer queued here
    pub fn peek_next(&self, skb: &SkBuff) -> Option<Arc<SkBuff>> {
        self.q.lock().next(skb)
    }

    /// Take `skb` off (Linux skb_unlink): the queue's reference, which
    /// the caller drops after the lock; None if it is not queued here
    #[cfg(test)]
    #[must_use]
    pub fn unlink(&self, skb: &SkBuff) -> Option<Arc<SkBuff>> {
        self.q.lock().remove(skb)
    }

    pub fn is_empty(&self) -> bool {
        self.q.lock().is_empty()
    }

    pub fn len(&self) -> usize {
        self.q.lock().len()
    }

    /// Take every skb off at once; the caller drops them after the lock
    /// (Linux skb_queue_splice_init + __skb_queue_purge)
    #[cfg(test)]
    #[must_use]
    pub fn purge(&self) -> OwnedList<SkbOwned> {
        core::mem::take(&mut *self.q.lock())
    }
}

impl Default for SkbOwnedQueue {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_alloc_and_put() {
        let mut skb = SkBuff::alloc(64, 1500, Gfp::KERNEL).unwrap();
        assert_eq!(skb.len(), 0);
        assert!(skb.headroom() >= 64);

        let buf = skb.put(100).unwrap();
        buf.fill(0xAB);
        assert_eq!(skb.len(), 100);
        assert_eq!(skb.data()[0], 0xAB);
    }

    #[test]
    fn test_push_and_pull() {
        let mut skb = SkBuff::alloc(64, 1500, Gfp::KERNEL).unwrap();
        skb.put(100);

        let hdr = skb.push(14).unwrap();
        hdr.fill(0xCD);
        assert_eq!(skb.len(), 114);

        let pulled = skb.pull(14).unwrap();
        assert_eq!(pulled[0], 0xCD);
        assert_eq!(skb.len(), 100);
    }

    #[test]
    fn test_bounds_from_safe_calls() {
        let mut skb = SkBuff::alloc(16, 32, Gfp::KERNEL).unwrap();
        // A headroom past the buffer is clamped: no tailroom overflow
        skb.reserve(1000);
        assert_eq!(skb.tailroom(), 0);
        assert!(skb.put(1).is_none());
        // A MAC mark above a trimmed tail is dropped, not underflowed
        let mut skb = SkBuff::alloc(16, 32, Gfp::KERNEL).unwrap();
        skb.put(20);
        skb.pull(14);
        skb.mark_mac_header();
        skb.push(14);
        skb.trim(skb.len());
        assert!(skb.mac_view().is_none());
    }

    fn skb(n: usize) -> Box<SkBuff> {
        let mut s = SkBuff::alloc(0, 8, Gfp::ATOMIC).unwrap();
        s.put(n).unwrap();
        s
    }

    fn lens<P: ListPtr<Target = SkBuff>>(h: &SkbHead<P>) -> alloc::vec::Vec<usize> {
        h.iter().map(SkBuff::len).collect()
    }

    /// FIFO order; a walk unlinks the ones it picks into another head
    /// in order (Linux skb_queue_walk_safe + __skb_unlink)
    #[test]
    fn queue_fifo_and_walk_unlink() {
        let q: SkbQueue<Box<SkBuff>> = SkbQueue::new();
        for n in 1..=5 {
            q.lock().push_back(skb(n));
        }
        assert_eq!(q.lock().len(), 5);
        assert_eq!(q.dequeue().map(|s| s.len()), Some(1));
        let mut gone: SkbHead<Box<SkBuff>> = SkbHead::new();
        q.lock()
            .drain_if(|s| s.len() % 2 == 0, |s| gone.push_back(s));
        assert_eq!(lens(&gone), [2, 4]);
        assert_eq!(lens(&q.lock()), [3, 5]);
        // The link is free again once off every queue
        let s = gone.pop_front().unwrap();
        q.lock().push_back(s);
        assert_eq!(lens(&q.lock()), [3, 5, 2]);
    }

    /// peek takes a reference and leaves the skb queued; purge takes
    /// them all off at once
    #[test]
    fn peek_and_purge() {
        let q: SkbQueue = SkbQueue::new();
        assert!(q.peek().is_none());
        q.lock().push_back(Arc::from(skb(1)));
        q.lock().push_back(Arc::from(skb(2)));
        let p = q.peek().unwrap();
        assert_eq!((p.len(), Arc::strong_count(&p)), (1, 2));
        assert_eq!(q.lock().len(), 2);
        let all = q.purge();
        assert!(q.is_empty());
        assert_eq!(lens(&all), [1, 2]);
        drop(all);
        assert_eq!(Arc::strong_count(&p), 1);
    }

    /// An owned queue steps from and unlinks a given skb, and ignores
    /// one it no longer holds
    #[test]
    fn owned_queue_next_unlink() {
        let q = SkbOwnedQueue::new();
        let a: Arc<SkBuff> = Arc::from(skb(1));
        let b: Arc<SkBuff> = Arc::from(skb(2));
        q.push(a.clone());
        q.push(b.clone());
        assert_eq!(q.peek_next(&a).map(|s| s.len()), Some(2));
        assert!(q.peek_next(&b).is_none());
        let gone = q.purge();
        assert!(q.peek_next(&a).is_none());
        assert!(q.unlink(&a).is_none());
        drop(gone);
        q.push(a.clone());
        assert!(q.unlink(&b).is_none());
        assert!(q.unlink(&a).is_some());
        assert!(q.is_empty());
    }

    /// A clone shares the bytes until one is written, and keeps the
    /// marks and cb
    #[test]
    fn clone_shares() {
        let mut a = skb(4);
        a.head_mut().unwrap().copy_from_slice(b"abcd");
        a.mark_network_header();
        a.pull(2);
        a.cb = SkbCb::Inet(InetCb::default());
        let mut c = a.clone_gfp(Gfp::ATOMIC).unwrap();
        assert_eq!(c.data().as_ptr(), a.data().as_ptr());
        c.head_mut().unwrap()[0] = b'X';
        assert_eq!(a.data(), b"cd");
        assert_eq!(c.data(), b"Xd");
        assert_eq!(c.network_offset(), Some(2));
        assert!(matches!(c.cb, SkbCb::Inet(_)));
        assert_eq!(c.truesize(), a.truesize());
    }

    /// A shared skb stays alive in the queue while its other reference
    /// goes, and the queue's drop frees the rest
    #[test]
    fn shared_queue_holds_references() {
        let a: Arc<SkBuff> = Arc::from(skb(3));
        let q: SkbQueue = SkbQueue::new();
        q.lock().push_back(a.clone());
        q.lock().push_back(Arc::from(skb(4)));
        assert_eq!(Arc::strong_count(&a), 2);
        drop(q);
        assert_eq!(Arc::strong_count(&a), 1);
    }

    /// Trimming below the recorded IP header + options clears `ip_opt`
    #[test]
    fn trim_clears_truncated_ip_opt() {
        let mut s = SkBuff::alloc(0, 32, Gfp::ATOMIC).unwrap();
        s.put(32).unwrap();
        s.mark_network_header();
        s.v4_or_init().opt.optlen = 12;
        // 24 bytes < 20 + 12
        assert!(s.trim(8).is_some());
        assert_eq!(s.v4().unwrap().opt.optlen, 0);
    }

    /// Family-neutral `NetMeta` accessors cover both IPv4 and IPv6
    #[test]
    fn net_meta_accessors() {
        let mut s = SkBuff::alloc(0, 16, Gfp::ATOMIC).unwrap();
        assert!(s.src_ip().is_none());
        assert!(s.dst_ip().is_none());
        assert_eq!(s.ttl(), 0);
        assert_eq!(s.tos(), 0);

        let v4_src = Ipv4Addr::new(10, 0, 0, 1);
        let v4_dst = Ipv4Addr::new(10, 0, 0, 2);
        s.set_v4(Ip4Meta {
            saddr: v4_src,
            daddr: v4_dst,
            ttl: 64,
            tos: 0x10,
            ..Default::default()
        });
        assert_eq!(s.src_ip(), Some(IpAddr::V4(v4_src)));
        assert_eq!(s.dst_ip(), Some(IpAddr::V4(v4_dst)));
        assert_eq!(s.ttl(), 64);
        assert_eq!(s.hop_limit(), 64);
        assert_eq!(s.tos(), 0x10);
        assert_eq!(s.traffic_class(), 0x10);
        assert!(s.v6().is_none());

        let v6_src = Ipv6Addr::LOOPBACK;
        let v6_dst = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
        s.set_v6(Ip6Meta {
            saddr: v6_src,
            daddr: v6_dst,
            hop_limit: 255,
            tclass: 0x28,
            orig_nexthdr: 17,
        });
        assert_eq!(s.src_ip(), Some(IpAddr::V6(v6_src)));
        assert_eq!(s.dst_ip(), Some(IpAddr::V6(v6_dst)));
        assert_eq!(s.hop_limit(), 255);
        assert_eq!(s.ttl(), 255);
        assert_eq!(s.traffic_class(), 0x28);
        assert_eq!(s.tos(), 0x28);
        assert!(s.v4().is_none());
    }
}

#[cfg(test)]
mod tcp_cb_tests {
    /// TCP's per-skb state fits Linux's 48-byte skb->cb, which every
    /// skb of every protocol carries; and `SkBuff` stays compact after
    /// adding family-neutral `NetMeta` and `IpAddr` error/datagram metadata.
    #[test]
    fn tcp_cb_fits_linux_cb() {
        assert!(core::mem::size_of::<super::TcpSkbCb>() <= 48);
        assert!(
            core::mem::size_of::<super::SkbCb>() <= 72,
            "SkbCb bloated to {} bytes",
            core::mem::size_of::<super::SkbCb>()
        );
        assert!(
            core::mem::size_of::<super::SkBuff>() <= 416,
            "SkBuff bloated to {} bytes",
            core::mem::size_of::<super::SkBuff>()
        );
    }
}
