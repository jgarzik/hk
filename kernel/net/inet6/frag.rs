//! IPv6 fragmentation and reassembly (RFC 8200 section 4.5, RFC 5722, RFC 6946,
//! RFC 7739; Linux `net/ipv6/reassembly.c`, `net/ipv6/output_core.c`), plugged
//! into the shared generic reassembly engine [`crate::net::core::frag`].
//!
//! All bucket hashing, RCU lookups, per-namespace memory accounting, zero-copy
//! [`SkBuff`] rbtree storage, RFC 5722 overlap rejection, and per-queue expiry
//! timers live in `net/core/frag.rs`. This module supplies:
//! - IPv6 fragment key `(saddr, daddr, id)` and per-queue unfragmentable-header
//!   metadata,
//! - RFC 8200 / RFC 6946 validation and atomic-fragment fast path,
//! - IPv6 zero-copy datagram assembly (patching `payload_len`, `nexthdr`, and
//!   RFC 3168 ECN bits),
//! - ICMPv6 Time Exceeded (code 1: Fragment Reassembly Time Exceeded) expiry
//!   callback (`ip6_expire`),
//! - SipHash-keyed, randomly perturbed 32-bit fragment ID generation
//!   ([`ipv6_select_ident`]).
//!
//! ## Locking (thread context only; see `doc/LOCKING.md`)
//!
//! Uses `net/core/frag.rs`'s `FRAG6_CACHE` (`util::hlist_nulls` bucket locks)
//! and per-queue `FragQueue.st` (`Spinlock<FragState<Ip6QueueMeta>>`): order
//! `FragQueue.st` -> bucket lock / timer base. Completed datagrams are
//! assembled and ICMPv6 Time Exceeded errors are sent after `st` is released.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering::Relaxed};

use crate::mm::alloc::page_alloc::Gfp;
use crate::net::NetNamespace;
use crate::net::core::frag::{
    FqDir, FragCache, FragInsert, FragQueue as CoreFragQueue, FragState, Ins, ecn_bit, frag_cb,
    reasm_ecn,
};
use crate::net::device::NetDevice;
use crate::net::ethernet::PktType;
use crate::net::inet6::icmpv6;
use crate::net::inet6::ipv6::{IPV6_HLEN, IPV6_MIN_MTU, Ipv6Addr, Ipv6Hdr, NEXTHDR_FRAGMENT};
use crate::net::mib::*;
use crate::net::skb::SkBuff;
use crate::util::error::KernelError;

/// Size of IPv6 Fragment Header (`struct frag_hdr`).
pub const FRAG6_HLEN: usize = 8;
/// More Fragments bit in `frag_off`.
pub const IP6_MF: u16 = 0x0001;
/// Offset mask in `frag_off` (top 13 bits, already in 8-byte units when masked).
pub const IP6_OFFSET: u16 = 0xfff8;

/// Maximum IPv6 payload length (16-bit `payload_len` field, RFC 8200).
const IPV6_MAXPLEN: usize = 65535;
const DEFAULT_HIGH_THRESH: usize = 4 * 1024 * 1024;
const DEFAULT_LOW_THRESH: usize = 3 * 1024 * 1024;
const DEFAULT_FRAG_TIME_MS: usize = 60_000;

/// Packed 8-byte IPv6 Fragment Header (RFC 8200 section 4.5).
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct Frag6Hdr {
    pub nexthdr: u8,
    pub reserved: u8,
    pub frag_off: [u8; 2],
    pub identification: [u8; 4],
}
crate::pod!(Frag6Hdr {
    nexthdr,
    reserved,
    frag_off,
    identification
});

impl Frag6Hdr {
    pub fn offset(&self) -> usize {
        usize::from(u16::from_be_bytes(self.frag_off) & IP6_OFFSET)
    }

    pub fn more(&self) -> bool {
        u16::from_be_bytes(self.frag_off) & IP6_MF != 0
    }

    pub fn id(&self) -> u32 {
        u32::from_be_bytes(self.identification)
    }
}

/// IPv6 fragment queue identity (Linux `struct frag_v6_compare_key`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Frag6Key {
    pub saddr: Ipv6Addr,
    pub daddr: Ipv6Addr,
    pub id: u32,
}

/// IPv6-specific per-queue metadata stored under `FragQueue.st`.
///
/// The unfragmentable headers themselves remain zero-copy inside the first
/// fragment's `SkBuff` (`first()`), so only their offsets and next-header
/// values are stored here.
#[derive(Default)]
pub struct Ip6QueueMeta {
    /// Length of the first fragment's unfragmentable part (fixed header +
    /// extension headers preceding the Fragment Header).
    unfrag_len: usize,
    /// Byte offset inside the unfragmentable part of the `nexthdr` field that
    /// pointed to `NEXTHDR_FRAGMENT`.
    nexthdr_off: usize,
    /// Upper-layer `nexthdr` carried inside fragment 0's `Frag6Hdr`.
    upper_nexthdr: u8,
    /// First `nexthdr` of fragment 0's fixed IPv6 header (for ICMPv6 quoting).
    orig_nexthdr: u8,
}

/// One IPv6 datagram being reassembled (Linux `struct frag_queue`).
pub type Frag6Queue = CoreFragQueue<Frag6Key, Ip6QueueMeta>;

/// Global IPv6 fragment hash table.
static FRAG6_CACHE: FragCache<Frag6Key, Ip6QueueMeta> =
    FragCache::new(0x6970_3666_7261_6700, ip6_expire);

/// Size the IPv6 fragment hash table from memory (one bucket per 2 MiB, 256 to 64 Ki).
pub fn init() {
    FRAG6_CACHE.init();
}

/// Namespace teardown: reject new IPv6 fragment queues and cancel/free every
/// pending queue belonging to `net` (Linux `ipv6_frags_exit_net`).
pub fn net_exit(net: &NetNamespace) {
    FRAG6_CACHE.net_exit(&net.frags6.dir, net);
}

/// IPv6 fragment identification buckets (Linux `ip_idents` / `ip_tstamps`).
const IDENTS6: usize = 2048;
static IP6_IDENTS: [AtomicU32; IDENTS6] = [const { AtomicU32::new(0) }; IDENTS6];
static IP6_TSTAMPS: [AtomicU32; IDENTS6] = [const { AtomicU32::new(0) }; IDENTS6];

/// Select a 32-bit IPv6 fragment identification for `(saddr, daddr)` in `net`
/// (Linux `__ipv6_select_ident` / `ip_idents_reserve`, RFC 7739).
///
/// Computes SipHash-2-4 over `(daddr, saddr)` under the namespace's CSPRNG
/// `ip_id_key` to choose a bucket and 32-bit flow offset, then advances the
/// bucket counter by a CSPRNG-perturbed step so IDs are unpredictable across
/// destinations and non-sequential even for rapid consecutive packets to the
/// same destination.
pub fn ipv6_select_ident(net: &NetNamespace, daddr: Ipv6Addr, saddr: Ipv6Addr) -> u32 {
    let d = daddr.words_be();
    let s = saddr.words_be();
    let h = crate::util::siphash::siphash(
        net.ip_id_key,
        &[
            (u64::from(d[0]) << 32) | u64::from(d[1]),
            (u64::from(d[2]) << 32) | u64::from(d[3]),
            (u64::from(s[0]) << 32) | u64::from(s[1]),
            (u64::from(s[2]) << 32) | u64::from(s[3]),
        ],
    );
    let b = (h as usize) & (IDENTS6 - 1);
    let now = crate::time::monotonic_ms() as u32;
    let old = IP6_TSTAMPS[b].load(Relaxed);
    let delta = if old != now
        && IP6_TSTAMPS[b]
            .compare_exchange(old, now, Relaxed, Relaxed)
            .is_ok()
    {
        crate::random::get_random_u32() % now.wrapping_sub(old).max(1)
    } else {
        // Small random stride even within a single tick so rapid back-to-back
        // fragmented packets are non-sequential while preserving >16M period.
        crate::random::get_random_u32() & 0xff
    };
    let step = 1u32.wrapping_add(delta);
    let seq = IP6_IDENTS[b].fetch_add(step, Relaxed).wrapping_add(step);
    ((h >> 32) as u32).wrapping_add(seq)
}

/// Reassembly result returned to `ipv6_rcv` / `ip6_local_deliver`.
pub enum Reasm6 {
    /// Need more fragments (or duplicate dropped).
    Pending,
    /// Reassembled complete IPv6 packet (unfragmentable headers + payload) and
    /// upper-layer `nexthdr`.
    Complete {
        packet: Box<SkBuff>,
        nexthdr: u8,
        nexthdr_off: usize,
        payload_off: usize,
    },
    /// Invalid or overlapping fragment (dropped, RFC 5722).
    Invalid,
    /// RFC 8200 Parameter Problem (code 0) at byte offset `ptr` in original packet.
    ParamProblem { skb: Box<SkBuff>, ptr: u32 },
}

/// Receive metadata transferred from the completing fragment to the assembled skb.
struct PktMeta {
    dev: Option<Arc<NetDevice>>,
    pkt_type: PktType,
    mark: u32,
    priority: u32,
}

/// Per-namespace IPv6 fragment reassembly state (Linux `net->ipv6.fqdir`).
pub struct Frag6Table {
    dir: FqDir,
    pub high_thresh: AtomicUsize,
    pub low_thresh: AtomicUsize,
    pub timeout_ms: AtomicUsize,
}

impl Default for Frag6Table {
    fn default() -> Self {
        Self {
            dir: FqDir::default(),
            high_thresh: AtomicUsize::new(DEFAULT_HIGH_THRESH),
            low_thresh: AtomicUsize::new(DEFAULT_LOW_THRESH),
            timeout_ms: AtomicUsize::new(DEFAULT_FRAG_TIME_MS),
        }
    }
}

impl Frag6Table {
    /// Active queues and charged memory bytes (for `/proc/net/sockstat6`).
    pub fn usage(&self) -> (usize, usize) {
        self.dir.usage()
    }

    /// Reassemble an incoming IPv6 fragment `skb` (zero-copy queuing).
    ///
    /// - `skb`: packet starting at the 40-byte `Ipv6Hdr`, with at least
    ///   `unfrag_len + FRAG6_HLEN` bytes linearized (`may_pull`).
    /// - `unfrag_len`: byte offset of the 8-byte `Frag6Hdr` from the start of
    ///   the IPv6 header (`>= IPV6_HLEN`).
    /// - `nexthdr_off`: byte offset inside `[0..unfrag_len)` of the `nexthdr`
    ///   field that pointed to `NEXTHDR_FRAGMENT`.
    /// - `frag`: parsed 8-byte `Frag6Hdr`.
    pub fn add(
        &self,
        net: &Arc<NetNamespace>,
        mut skb: Box<SkBuff>,
        unfrag_len: usize,
        nexthdr_off: usize,
        frag: Frag6Hdr,
    ) -> Reasm6 {
        let ip6 = &net.mib.ip6;
        ip6.inc(IPSTATS_MIB_REASMREQDS);

        let hlen = match unfrag_len.checked_add(FRAG6_HLEN) {
            Some(h) if unfrag_len >= IPV6_HLEN && h <= skb.len() && skb.may_pull(IPV6_HLEN) => h,
            _ => {
                ip6.inc(IPSTATS_MIB_REASMFAILS);
                return Reasm6::Invalid;
            }
        };
        let Some(hdr) =
            <Ipv6Hdr as crate::util::pod::FromBytes>::ref_from(&skb.head()[..IPV6_HLEN]).copied()
        else {
            ip6.inc(IPSTATS_MIB_REASMFAILS);
            return Reasm6::Invalid;
        };
        let saddr = hdr.src();
        let daddr = hdr.dst();
        let tclass = hdr.tclass();
        let orig_nexthdr = hdr.nexthdr;

        let frag_off = frag.offset();
        let more = frag.more();
        let payload_len = skb.len() - hlen;

        // RFC 8200 section 4.5: non-final fragment payload length must be a
        // non-zero multiple of 8.
        if more && (payload_len == 0 || !payload_len.is_multiple_of(8)) {
            ip6.inc(IPSTATS_MIB_REASMFAILS);
            return Reasm6::ParamProblem { skb, ptr: 4 };
        }
        // RFC 8200 section 4.5: reassembled payload cannot exceed 65535 bytes.
        if frag_off
            .checked_add(payload_len)
            .is_none_or(|e| e > IPV6_MAXPLEN)
        {
            ip6.inc(IPSTATS_MIB_REASMFAILS);
            return Reasm6::ParamProblem {
                skb,
                ptr: (unfrag_len + 2) as u32,
            };
        }

        // RFC 6946: atomic fragment (offset == 0 && !MF) bypasses reassembly
        // completely so no other fragment can interfere with it.
        if frag_off == 0 && !more {
            return match assemble_atomic(&skb, unfrag_len, nexthdr_off, frag.nexthdr) {
                Some(res) => res,
                None => {
                    ip6.inc(IPSTATS_MIB_REASMFAILS);
                    Reasm6::Invalid
                }
            };
        }

        let key = Frag6Key {
            saddr,
            daddr,
            id: frag.id(),
        };
        let high = self.high_thresh.load(Relaxed);
        let timeout_ms = (self.timeout_ms.load(Relaxed) as u64).max(1);
        let Some(q) = FRAG6_CACHE.find_or_create(
            &self.dir,
            net,
            &key,
            high,
            timeout_ms,
            Ip6QueueMeta::default,
        ) else {
            ip6.inc(IPSTATS_MIB_REASMFAILS);
            return Reasm6::Invalid;
        };

        let pkt_meta = PktMeta {
            dev: skb.dev.clone(),
            pkt_type: skb.pkt_type,
            mark: skb.mark,
            priority: skb.priority,
        };
        let iif = pkt_meta.dev.as_ref().map_or(0, |d| d.ifindex());

        let mut st = q.lock();
        if st.complete {
            drop(st);
            ip6.inc(IPSTATS_MIB_REASMFAILS);
            return Reasm6::Invalid;
        }
        let before = st.mem;
        let r = st.insert(
            skb,
            FragInsert {
                hlen,
                off: frag_off,
                more,
                trim_non_final: false,
                max_len: IPV6_MAXPLEN,
                first_overhead: unfrag_len - IPV6_HLEN,
                min_first_overhead: 0,
                ecn: ecn_bit(tclass),
            },
        );
        self.dir.add_mem(st.mem - before);
        if matches!(r, Ins::More | Ins::Done) {
            if iif != 0 {
                st.iif = iif;
            }
            if frag_off == 0 {
                st.meta.unfrag_len = unfrag_len;
                st.meta.nexthdr_off = nexthdr_off;
                st.meta.upper_nexthdr = frag.nexthdr;
                st.meta.orig_nexthdr = orig_nexthdr;
            }
        }
        match r {
            Ins::More | Ins::Dup => Reasm6::Pending,
            Ins::Kill | Ins::Overlap => {
                let dead = FRAG6_CACHE.kill(&self.dir, &q, &mut st);
                drop(st);
                drop(dead);
                if r == Ins::Overlap {
                    ip6.inc(IPSTATS_MIB_REASM_OVERLAPS);
                }
                ip6.inc(IPSTATS_MIB_REASMFAILS);
                Reasm6::Invalid
            }
            Ins::Done => {
                let dead = FRAG6_CACHE.kill(&self.dir, &q, &mut st);
                drop(st);
                match assemble6(&dead, &pkt_meta) {
                    Some(res) => res,
                    None => {
                        ip6.inc(IPSTATS_MIB_REASMFAILS);
                        Reasm6::Invalid
                    }
                }
            }
        }
    }
}

/// Fast-path assembly for RFC 6946 atomic fragments (`off == 0 && !MF`).
fn assemble_atomic(
    skb: &SkBuff,
    unfrag_len: usize,
    nexthdr_off: usize,
    upper_nexthdr: u8,
) -> Option<Reasm6> {
    let hlen = unfrag_len + FRAG6_HLEN;
    let payload_len = skb.len().checked_sub(hlen)?;
    let ext_len = unfrag_len.checked_sub(IPV6_HLEN)?;
    let ip6_plen = u16::try_from(ext_len.checked_add(payload_len)?).ok()?;
    let mac = skb.mac_header().unwrap_or_default();
    let total = mac.len() + unfrag_len + payload_len;
    let mut s = SkBuff::alloc(crate::net::skb::NET_SKB_PAD, total, Gfp::ATOMIC)?;
    s.mark_mac_header();
    s.put_slice(mac)?;
    s.pull(mac.len())?;
    let hdr_dst = s.put(unfrag_len)?;
    if !skb.view().copy_bits(0, hdr_dst) {
        return None;
    }
    if payload_len > 0 {
        let pay_dst = s.put(payload_len)?;
        if !skb.view().copy_bits(hlen, pay_dst) {
            return None;
        }
    }
    let out = s.head_mut()?;
    out[4..6].copy_from_slice(&ip6_plen.to_be_bytes());
    if nexthdr_off < unfrag_len {
        out[nexthdr_off] = upper_nexthdr;
    }
    s.dev = skb.dev.clone();
    s.pkt_type = skb.pkt_type;
    s.mark = skb.mark;
    s.priority = skb.priority;
    Some(Reasm6::Complete {
        packet: s,
        nexthdr: upper_nexthdr,
        nexthdr_off,
        payload_off: unfrag_len,
    })
}

/// Assemble a complete IPv6 datagram from a finished queue's fragments (Linux
/// `ip6_frag_reasm`): copies the unfragmentable headers from fragment 0's skb,
/// then each fragment's payload directly from its `SkBuff` view into one
/// `Gfp::ATOMIC` skb, patching `payload_len`, `nexthdr`, and RFC 3168 ECN bits.
fn assemble6(dead: &FragState<Ip6QueueMeta>, last: &PktMeta) -> Option<Reasm6> {
    if !dead.first_in {
        return None;
    }
    let unfrag_len = dead.meta.unfrag_len;
    let nexthdr_off = dead.meta.nexthdr_off;
    let upper_nexthdr = dead.meta.upper_nexthdr;
    let ext_len = unfrag_len.checked_sub(IPV6_HLEN)?;
    let ip6_plen = u16::try_from(ext_len.checked_add(dead.len)?).ok()?;
    let ecn = reasm_ecn(dead.ecn)?;
    let first = dead.first()?;

    let mac = first.mac_header().unwrap_or_default();
    let total = mac.len() + unfrag_len + dead.len;
    let mut s = SkBuff::alloc(crate::net::skb::NET_SKB_PAD, total, Gfp::ATOMIC)?;
    s.mark_mac_header();
    s.put_slice(mac)?;
    s.pull(mac.len())?;
    let hdr_dst = s.put(unfrag_len)?;
    if !first.view().copy_bits(0, hdr_dst) {
        return None;
    }
    for frag in dead.frags() {
        let c = frag_cb(frag);
        let from = c.hlen as usize;
        let to = s.put((c.end - c.off) as usize)?;
        if !frag.view().copy_bits(from, to) {
            return None;
        }
    }
    let out = s.head_mut()?;
    // RFC 3168: low 2 bits of Traffic Class sit in bits 5..4 of IPv6 byte 1.
    out[1] |= ecn << 4;
    out[4..6].copy_from_slice(&ip6_plen.to_be_bytes());
    if nexthdr_off < unfrag_len {
        out[nexthdr_off] = upper_nexthdr;
    }
    s.dev = last.dev.clone();
    s.pkt_type = last.pkt_type;
    s.mark = last.mark;
    s.priority = last.priority;
    Some(Reasm6::Complete {
        packet: s,
        nexthdr: upper_nexthdr,
        nexthdr_off,
        payload_off: unfrag_len,
    })
}

/// Expiry timer callback for an incomplete IPv6 datagram (Linux `ip6_expire`,
/// `ktimers/N`, RFC 4443 / RFC 8200 section 4.5): kill the queue, update MIBs,
/// and if fragment 0 was received, send ICMPv6 Time Exceeded (code 1:
/// Fragment Reassembly Time Exceeded) quoting the first fragment.
fn ip6_expire(q: Arc<Frag6Queue>) {
    let Some((net, dead)) = FRAG6_CACHE.expire(&q, |n| &n.frags6.dir) else {
        return;
    };
    net.mib.ip6.inc(IPSTATS_MIB_REASMFAILS);
    net.mib.ip6.inc(IPSTATS_MIB_REASMTIMEOUT);
    if !dead.first_in {
        return;
    }
    let Some(first) = dead.first() else {
        return;
    };
    let Some(dev) = net.dev_get_by_index(dead.iif) else {
        return;
    };
    let len = first.len().min(IPV6_MIN_MTU as usize);
    if len < IPV6_HLEN {
        return;
    }
    let Ok(mut orig) =
        crate::util::kalloc::with_gfp(Gfp::ATOMIC, || crate::util::kmem::try_vec(len, 0u8))
    else {
        return;
    };
    if !first.view().copy_bits(0, &mut orig) {
        return;
    }
    icmpv6::icmpv6_send(
        &net,
        &dev,
        &icmpv6::Icmp6Send {
            orig_saddr: q.key.saddr,
            orig_daddr: q.key.daddr,
            orig_nexthdr: dead.meta.orig_nexthdr,
            orig_pkt: &orig,
            err_type: icmpv6::ty::TIME_EXCEED,
            err_code: icmpv6::code::EXC_FRAGTIME,
            info: 0,
        },
    );
}

/// Header parameters for [`fragment_ipv6`].
#[derive(Clone, Copy)]
pub struct Frag6Params {
    pub saddr: Ipv6Addr,
    pub daddr: Ipv6Addr,
    pub nexthdr: u8,
    pub hop_limit: u8,
    pub tclass: u8,
    pub flow_label: u32,
    pub mtu: u32,
    pub frag_id: u32,
}

/// Split an IPv6 upper-layer payload exceeding `p.mtu` into MTU-sized IPv6
/// fragment `SkBuff`s (each starting at the 40-byte `Ipv6Hdr`).
#[expect(
    clippy::vec_box,
    reason = "SkBuff is large and always heap-boxed across the net stack"
)]
pub fn fragment_ipv6(p: Frag6Params, payload: &[u8]) -> Result<Vec<Box<SkBuff>>, KernelError> {
    if payload.len() > IPV6_MAXPLEN {
        return Err(KernelError::MessageTooLong);
    }
    let mtu = p.mtu.clamp(IPV6_MIN_MTU, u32::from(u16::MAX)) as usize;
    let max_frag_payload = (mtu.saturating_sub(IPV6_HLEN + FRAG6_HLEN)) & !7usize;
    if max_frag_payload == 0 {
        return Err(KernelError::MessageTooLong);
    }
    // The list is made whole before the first fragment: a push that
    // grew it would be an allocation with no error path
    let mut out = Vec::new();
    crate::util::kmem::try_reserve(&mut out, payload.len().div_ceil(max_frag_payload))?;
    let mut offset = 0usize;
    while offset < payload.len() {
        let rem = payload.len() - offset;
        let chunk_len = if rem > max_frag_payload {
            max_frag_payload
        } else {
            rem
        };
        let more = offset + chunk_len < payload.len();
        let frag_off_word = ((offset as u16) & IP6_OFFSET) | u16::from(more);
        let ip6_plen = (FRAG6_HLEN + chunk_len) as u16;
        let ip6_hdr = Ipv6Hdr::build(
            p.saddr,
            p.daddr,
            ip6_plen,
            NEXTHDR_FRAGMENT,
            p.hop_limit,
            p.tclass,
            p.flow_label,
        );
        let frag_hdr = Frag6Hdr {
            nexthdr: p.nexthdr,
            reserved: 0,
            frag_off: frag_off_word.to_be_bytes(),
            identification: p.frag_id.to_be_bytes(),
        };
        let mut skb = SkBuff::alloc_tx(IPV6_HLEN + FRAG6_HLEN + chunk_len, Gfp::ATOMIC)
            .ok_or(KernelError::OutOfMemory)?;
        let dst = skb
            .put(IPV6_HLEN + FRAG6_HLEN + chunk_len)
            .ok_or(KernelError::OutOfMemory)?;
        dst[..IPV6_HLEN].copy_from_slice(crate::util::pod::IntoBytes::as_bytes(&ip6_hdr));
        dst[IPV6_HLEN..IPV6_HLEN + FRAG6_HLEN]
            .copy_from_slice(crate::util::pod::IntoBytes::as_bytes(&frag_hdr));
        dst[IPV6_HLEN + FRAG6_HLEN..].copy_from_slice(&payload[offset..offset + chunk_len]);
        out.push(skb);
        offset += chunk_len;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::device::{LinkInfo, NetDeviceOps};
    use crate::sync::Spinlock;
    use alloc::string::String;

    fn test_init() {
        crate::time::timer::init_cpu(0);
        crate::net::netns::net_ns_init();
        init();
    }

    fn make_frag_skb(
        saddr: Ipv6Addr,
        daddr: Ipv6Addr,
        fh: Frag6Hdr,
        payload: &[u8],
    ) -> Box<SkBuff> {
        let plen = (FRAG6_HLEN + payload.len()) as u16;
        let hdr = Ipv6Hdr::build(saddr, daddr, plen, NEXTHDR_FRAGMENT, 64, 0, 0);
        let total = IPV6_HLEN + FRAG6_HLEN + payload.len();
        let mut skb = SkBuff::alloc(0, total, Gfp::KERNEL).unwrap();
        let dst = skb.put(total).unwrap();
        dst[..IPV6_HLEN].copy_from_slice(crate::util::pod::IntoBytes::as_bytes(&hdr));
        dst[IPV6_HLEN..IPV6_HLEN + FRAG6_HLEN]
            .copy_from_slice(crate::util::pod::IntoBytes::as_bytes(&fh));
        dst[IPV6_HLEN + FRAG6_HLEN..].copy_from_slice(payload);
        skb
    }

    #[test]
    fn fragment_and_reassemble_in_order_and_reordered() {
        test_init();
        let net = NetNamespace::create(&crate::ns::INIT_USER_NS).unwrap();
        let src = Ipv6Addr::LOOPBACK;
        let dst = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]);
        let mut payload = Vec::new();
        for i in 0..3000u32 {
            payload.push((i * 13 + 7) as u8);
        }

        // 1. Out-of-order reassembly (last, first, middle).
        let id1 = ipv6_select_ident(&net, dst, src);
        let frags = fragment_ipv6(
            Frag6Params {
                saddr: src,
                daddr: dst,
                nexthdr: 17,
                hop_limit: 64,
                tclass: 0,
                flow_label: 0,
                mtu: 1280,
                frag_id: id1,
            },
            &payload,
        )
        .unwrap();
        assert_eq!(frags.len(), 3);
        let mut frags: Vec<Option<Box<SkBuff>>> = frags.into_iter().map(Some).collect();

        let mut completed = None;
        for idx in [2usize, 0, 1] {
            let skb = frags[idx].take().unwrap();
            let fh = *<Frag6Hdr as crate::util::pod::FromBytes>::ref_from(
                &skb.head()[IPV6_HLEN..IPV6_HLEN + FRAG6_HLEN],
            )
            .unwrap();
            match net.frags6.add(net.passive(), skb, IPV6_HLEN, 6, fh) {
                Reasm6::Pending => {}
                Reasm6::Complete {
                    packet,
                    nexthdr,
                    payload_off,
                    ..
                } => completed = Some((packet, nexthdr, payload_off)),
                _ => panic!("unexpected reassembly result"),
            }
        }
        let (pkt, nh, off) = completed.expect("out-of-order reassembly completed");
        assert_eq!(nh, 17);
        assert_eq!(off, IPV6_HLEN);
        assert_eq!(&pkt.head()[off..], payload.as_slice());
        assert_eq!(net.frags6.usage(), (0, 0));

        // 2. In-order reassembly.
        let id2 = ipv6_select_ident(&net, dst, src);
        let frags2 = fragment_ipv6(
            Frag6Params {
                saddr: src,
                daddr: dst,
                nexthdr: 6,
                hop_limit: 64,
                tclass: 0,
                flow_label: 0,
                mtu: 1280,
                frag_id: id2,
            },
            &payload,
        )
        .unwrap();
        let mut completed2 = None;
        for skb in frags2 {
            let fh = *<Frag6Hdr as crate::util::pod::FromBytes>::ref_from(
                &skb.head()[IPV6_HLEN..IPV6_HLEN + FRAG6_HLEN],
            )
            .unwrap();
            match net.frags6.add(net.passive(), skb, IPV6_HLEN, 6, fh) {
                Reasm6::Pending => {}
                Reasm6::Complete {
                    packet,
                    nexthdr,
                    payload_off,
                    ..
                } => completed2 = Some((packet, nexthdr, payload_off)),
                _ => panic!("unexpected in-order reassembly result"),
            }
        }
        let (pkt2, nh2, off2) = completed2.expect("in-order reassembly completed");
        assert_eq!(nh2, 6);
        assert_eq!(off2, IPV6_HLEN);
        assert_eq!(&pkt2.head()[off2..], payload.as_slice());
        assert_eq!(net.frags6.usage(), (0, 0));

        // 3. Atomic fragment (RFC 6946): offset == 0 && !MF bypasses queue.
        let fh_atomic = Frag6Hdr {
            nexthdr: 58,
            reserved: 0,
            frag_off: 0u16.to_be_bytes(),
            identification: 0x1234_5678u32.to_be_bytes(),
        };
        let skb_atomic = make_frag_skb(src, dst, fh_atomic, &[0xab; 12]);
        match net
            .frags6
            .add(net.passive(), skb_atomic, IPV6_HLEN, 6, fh_atomic)
        {
            Reasm6::Complete {
                packet,
                nexthdr,
                payload_off,
                ..
            } => {
                assert_eq!(nexthdr, 58);
                assert_eq!(payload_off, IPV6_HLEN);
                assert_eq!(&packet.head()[payload_off..], &[0xab; 12]);
            }
            _ => panic!("atomic fragment should complete immediately"),
        }
        assert_eq!(net.frags6.usage(), (0, 0));

        net_exit(&net);
    }

    #[test]
    fn overlap_discards_queue_rfc5722() {
        test_init();
        let net = NetNamespace::create(&crate::ns::INIT_USER_NS).unwrap();
        let src = Ipv6Addr::LOOPBACK;
        let dst = Ipv6Addr::LOOPBACK;

        // 1. Partial overlap [8..24) against [0..16) discards entire queue.
        let fh1 = Frag6Hdr {
            nexthdr: 17,
            reserved: 0,
            frag_off: IP6_MF.to_be_bytes(),
            identification: 42u32.to_be_bytes(),
        };
        let fh2 = Frag6Hdr {
            nexthdr: 17,
            reserved: 0,
            frag_off: (8u16).to_be_bytes(),
            identification: 42u32.to_be_bytes(),
        };
        assert!(matches!(
            net.frags6.add(
                net.passive(),
                make_frag_skb(src, dst, fh1, &[1u8; 16]),
                IPV6_HLEN,
                6,
                fh1,
            ),
            Reasm6::Pending
        ));
        assert_eq!(net.frags6.usage().0, 1);

        // Exact duplicate is dropped silently while keeping the queue alive.
        assert!(matches!(
            net.frags6.add(
                net.passive(),
                make_frag_skb(src, dst, fh1, &[1u8; 16]),
                IPV6_HLEN,
                6,
                fh1,
            ),
            Reasm6::Pending
        ));
        assert_eq!(net.frags6.usage().0, 1);

        // Overlapping [8..24) kills the whole queue and frees its memory.
        assert!(matches!(
            net.frags6.add(
                net.passive(),
                make_frag_skb(src, dst, fh2, &[2u8; 16]),
                IPV6_HLEN,
                6,
                fh2,
            ),
            Reasm6::Invalid
        ));
        assert_eq!(net.frags6.usage(), (0, 0));
        assert_eq!(net.mib.ip6.fold(IPSTATS_MIB_REASM_OVERLAPS), 1);

        // 2. A proper sub-range [8..16) of [0..16) is a duplicate (Linux
        //    inet_frag_queue_insert: within one run): dropped, the queue kept.
        let fh3 = Frag6Hdr {
            nexthdr: 17,
            reserved: 0,
            frag_off: IP6_MF.to_be_bytes(),
            identification: 43u32.to_be_bytes(),
        };
        let fh4 = Frag6Hdr {
            nexthdr: 17,
            reserved: 0,
            frag_off: (8u16 | IP6_MF).to_be_bytes(),
            identification: 43u32.to_be_bytes(),
        };
        assert!(matches!(
            net.frags6.add(
                net.passive(),
                make_frag_skb(src, dst, fh3, &[3u8; 16]),
                IPV6_HLEN,
                6,
                fh3,
            ),
            Reasm6::Pending
        ));
        assert!(matches!(
            net.frags6.add(
                net.passive(),
                make_frag_skb(src, dst, fh4, &[4u8; 8]),
                IPV6_HLEN,
                6,
                fh4,
            ),
            Reasm6::Pending
        ));
        assert_eq!(net.frags6.usage().0, 1);
        assert_eq!(net.mib.ip6.fold(IPSTATS_MIB_REASM_OVERLAPS), 1);

        net_exit(&net);
    }

    struct CaptureOps {
        tx: Spinlock<Vec<Vec<u8>>>,
    }

    impl NetDeviceOps for CaptureOps {
        fn xmit(&self, skb: Box<SkBuff>) -> Result<(), KernelError> {
            let mut buf = alloc::vec![0u8; skb.len()];
            assert!(skb.view().copy_bits(0, &mut buf));
            self.tx.lock().push(buf);
            Ok(())
        }
    }

    #[test]
    fn expiry_timer_sends_icmpv6_time_exceeded_and_net_exit_cancels() {
        use crate::net::core::neigh::{key6, nud, upd};
        use crate::net::device::flags;
        use crate::net::ethernet::{ETH_HLEN, EtherType};
        use crate::net::inet6::devconf::ci as ci6;
        use crate::net::inet6::ifaddr::{Inet6Ifaddr, inet6_insert_ifa};
        use crate::net::inet6::ipv6::NEXTHDR_ICMP;
        use crate::net::inet6::ndisc::ndisc_init_for_test;
        use crate::net::rtnl;

        let _guard = crate::time::timer::TEST_SOFT_TIMER_LOCK.lock().unwrap();
        test_init();
        let nd = ndisc_init_for_test();

        let net = NetNamespace::create(&crate::ns::INIT_USER_NS).unwrap();
        net.frags6.timeout_ms.store(10, Relaxed);

        let ops = Arc::new(CaptureOps {
            tx: Spinlock::new(Vec::new()),
        });
        let dev = Arc::new(NetDevice::new(
            String::from("frag6t0"),
            [0x02, 0x00, 0x00, 0x00, 0x06, 0x01],
            LinkInfo::ETHER,
            Arc::clone(&ops) as Arc<dyn NetDeviceOps>,
        ));
        let src = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
        let dst = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]);
        {
            let r = rtnl::lock();
            net.passive().register_device(&r, Arc::clone(&dev));
            dev.in6_dev().cnf.set(ci6::DAD_TRANSMITS, 0);
            rtnl::dev_change_flags(&r, &net, &dev, flags::IFF_UP).unwrap();
            inet6_insert_ifa(&r, &net, &dev, Inet6Ifaddr::new(dst, 64)).unwrap();
        }
        let n = nd.create(&dev, &key6(src), false).unwrap();
        nd.update(
            &n,
            Some([0x02, 0x00, 0x00, 0x00, 0x06, 0x02]),
            nud::PERMANENT,
            upd::OVERRIDE | upd::ADMIN,
            0,
        );

        // Queue only fragment 0 (incomplete datagram, NO subsequent fragment arrives).
        let fh = Frag6Hdr {
            nexthdr: 17,
            reserved: 0,
            frag_off: IP6_MF.to_be_bytes(),
            identification: 0x9988_7766u32.to_be_bytes(),
        };
        let mut skb = make_frag_skb(src, dst, fh, &[0x5a; 16]);
        skb.dev = Some(Arc::clone(&dev));
        let ts = skb.truesize();
        assert!(matches!(
            net.frags6.add(net.passive(), skb, IPV6_HLEN, 6, fh),
            Reasm6::Pending
        ));
        assert_eq!(net.frags6.usage(), (1, ts));

        // Advance timer wheel past 10 ms with NO arriving fragments.
        let now_ticks = crate::task::sched::get_ticks().saturating_add(10);
        let now_ns = crate::time::monotonic_ns().saturating_add(100_000_000);
        let ran = crate::time::timer::run_soft_at_for_test(0, now_ticks, now_ns);
        assert!(ran >= 1, "IPv6 fragment expiry timer did not fire");

        // Queue expired, memory freed, MIB counters incremented, and ICMPv6 Time
        // Exceeded (code 1: EXC_FRAGTIME) transmitted!
        assert_eq!(net.frags6.usage(), (0, 0));
        assert_eq!(net.mib.ip6.fold(IPSTATS_MIB_REASMTIMEOUT), 1);
        assert_eq!(net.mib.ip6.fold(IPSTATS_MIB_REASMFAILS), 1);

        let frames = ops.tx.lock();
        let icmp_frame = frames
            .iter()
            .find(|f| {
                f.len() >= ETH_HLEN + IPV6_HLEN + icmpv6::ICMPV6_HLEN
                    && u16::from_be_bytes([f[12], f[13]]) == EtherType::Ipv6.to_be()
                    && f[ETH_HLEN + 6] == NEXTHDR_ICMP
                    && f[ETH_HLEN + IPV6_HLEN] == icmpv6::ty::TIME_EXCEED
            })
            .expect("expected ICMPv6 Time Exceeded frame on fragment timeout");
        assert_eq!(
            icmp_frame[ETH_HLEN + IPV6_HLEN + 1],
            icmpv6::code::EXC_FRAGTIME
        );
        drop(frames);

        // Queue a second incomplete fragment, then flush via net_exit: timer must
        // be cancelled cleanly and never fire afterward.
        let fh2 = Frag6Hdr {
            nexthdr: 17,
            reserved: 0,
            frag_off: IP6_MF.to_be_bytes(),
            identification: 0x1122_3344u32.to_be_bytes(),
        };
        let mut skb2 = make_frag_skb(src, dst, fh2, &[0xaa; 16]);
        skb2.dev = Some(Arc::clone(&dev));
        assert!(matches!(
            net.frags6.add(net.passive(), skb2, IPV6_HLEN, 6, fh2),
            Reasm6::Pending
        ));
        assert_eq!(net.frags6.usage().0, 1);

        net_exit(&net);
        assert_eq!(net.frags6.usage(), (0, 0));
        let _ = crate::time::timer::run_soft_at_for_test(0, now_ticks + 20, now_ns + 200_000_000);
        // ReasmTimeout must remain 1 (the cancelled queue never fired).
        assert_eq!(net.mib.ip6.fold(IPSTATS_MIB_REASMTIMEOUT), 1);

        // Clean up test device.
        let r = rtnl::lock();
        rtnl::dev_close(&r, &net, &dev);
        net.unlist_device(&r, &dev);
        rtnl::call_netdevice_notifiers(&r, &net, &dev, rtnl::NetdevEvent::Unregister);
    }

    #[test]
    fn ipv6_select_ident_is_non_sequential_and_siphash_derived() {
        test_init();
        let net = NetNamespace::create(&crate::ns::INIT_USER_NS).unwrap();
        let src = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
        let dst_a = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]);
        let dst_b = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 3]);

        let ids: Vec<u32> = (0..16)
            .map(|_| ipv6_select_ident(&net, dst_a, src))
            .collect();
        // Never the old trivial 1, 2, 3, ... sequence.
        assert_ne!(&ids[..4], &[1, 2, 3, 4]);
        // Distinct consecutive IDs.
        for w in ids.windows(2) {
            assert_ne!(w[0], w[1], "consecutive IDs collided");
        }
        // Not purely +1 sequential.
        assert!(
            ids.windows(2).any(|w| w[1].wrapping_sub(w[0]) != 1),
            "IDs were strictly sequential (+1): {ids:?}"
        );
        // Different destinations yield different SipHash-derived offsets.
        let id_a = ipv6_select_ident(&net, dst_a, src);
        let id_b = ipv6_select_ident(&net, dst_b, src);
        assert_ne!(id_a, id_b);
        assert!(id_a.abs_diff(id_b) > 256);

        net_exit(&net);
    }
}
