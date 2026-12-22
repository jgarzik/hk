//! IPv6 fragmentation and reassembly (RFC 8200 section 4.5, RFC 5722, RFC 6946;
//! Linux `net/ipv6/reassembly.c`, `net/ipv6/ip6_output.c`).
//!
//! ## Locking (thread context only; see `doc/LOCKING.md`)
//!
//! `Frag6Table.queues` is a leaf `spin::Mutex<Vec<Frag6Queue>>` (bounded by
//! `MAX_QUEUES` and per-namespace memory threshold `ip6frag_high_thresh`).
//! Completed datagrams are returned out of the lock; expired queues are
//! dropped on subsequent fragment arrivals.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering::Relaxed};

use crate::mm::alloc::page_alloc::Gfp;
use crate::net::inet6::ipv6::{IPV6_HLEN, IPV6_MIN_MTU, Ipv6Addr, Ipv6Hdr, NEXTHDR_FRAGMENT};
use crate::net::skb::SkBuff;
use crate::sync::Spinlock;
use crate::util::error::KernelError;

/// Size of IPv6 Fragment Header (`struct frag_hdr`).
pub const FRAG6_HLEN: usize = 8;
/// More Fragments bit in `frag_off`.
pub const IP6_MF: u16 = 0x0001;
/// Offset mask in `frag_off` (top 13 bits, already in 8-byte units when masked).
pub const IP6_OFFSET: u16 = 0xfff8;

const MAX_QUEUES: usize = 64;
const MAX_FRAGS_PER_QUEUE: usize = 128;
const MAX_DATAGRAM: usize = 65535;
const DEFAULT_HIGH_THRESH: usize = 4 * 1024 * 1024;
const DEFAULT_LOW_THRESH: usize = 3 * 1024 * 1024;
const DEFAULT_FRAG_TIME_MS: u64 = 60_000;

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

#[derive(Clone, Copy, PartialEq, Eq)]
struct Frag6Key {
    saddr: Ipv6Addr,
    daddr: Ipv6Addr,
    id: u32,
}

struct FragPiece {
    off: usize,
    data: Vec<u8>,
}

struct Frag6Queue {
    key: Frag6Key,
    created_ms: u64,
    unfrag_hdr: Vec<u8>,
    nexthdr_off: usize,
    upper_nexthdr: u8,
    first_in: bool,
    last_in: bool,
    total_len: usize,
    received: usize,
    pieces: Vec<FragPiece>,
}

/// Reassembly result returned to `ipv6_rcv`.
pub enum Reasm6 {
    /// Need more fragments (or duplicate/dropped).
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
    ParamProblem(u32),
}

/// Per-namespace IPv6 fragment reassembly table.
pub struct Frag6Table {
    queues: Spinlock<Vec<Frag6Queue>>,
    mem: AtomicUsize,
    pub high_thresh: AtomicUsize,
    pub low_thresh: AtomicUsize,
    pub timeout_ms: AtomicUsize,
    next_id: AtomicU32,
}

impl Default for Frag6Table {
    fn default() -> Self {
        Self {
            queues: Spinlock::new(Vec::new()),
            mem: AtomicUsize::new(0),
            high_thresh: AtomicUsize::new(DEFAULT_HIGH_THRESH),
            low_thresh: AtomicUsize::new(DEFAULT_LOW_THRESH),
            timeout_ms: AtomicUsize::new(DEFAULT_FRAG_TIME_MS as usize),
            next_id: AtomicU32::new(1),
        }
    }
}

use crate::net::now_ms;

impl Frag6Table {
    /// Allocate the next 32-bit fragment identification value.
    pub fn next_id(&self) -> u32 {
        self.next_id.fetch_add(1, Relaxed).wrapping_add(1)
    }

    /// Reassemble an incoming IPv6 fragment.
    ///
    /// - `unfrag_hdr`: bytes from start of IPv6 header up to (not including) the Fragment Header.
    /// - `nexthdr_off`: byte offset inside `unfrag_hdr` of the `nexthdr` field that pointed to `NEXTHDR_FRAGMENT`.
    /// - `frag`: parsed 8-byte `Frag6Hdr`.
    /// - `payload`: bytes following the 8-byte `Frag6Hdr`.
    pub fn insert(
        &self,
        saddr: Ipv6Addr,
        daddr: Ipv6Addr,
        unfrag_hdr: &[u8],
        nexthdr_off: usize,
        frag: &Frag6Hdr,
        payload: &[u8],
    ) -> Reasm6 {
        let off = frag.offset();
        let mf = frag.more();

        // RFC 8200 section 4.5: non-final fragment payload length must be a multiple of 8.
        if mf && (payload.is_empty() || !payload.len().is_multiple_of(8)) {
            return Reasm6::ParamProblem(4); // Payload Length field in IPv6 header
        }
        let end = match off.checked_add(payload.len()) {
            Some(e) if e <= MAX_DATAGRAM => e,
            _ => return Reasm6::ParamProblem((unfrag_hdr.len() + 2) as u32),
        };

        // Atomic fragment (RFC 6946): offset == 0 && !MF bypasses reassembly completely.
        if off == 0 && !mf {
            return build_reassembled(unfrag_hdr, nexthdr_off, frag.nexthdr, &[payload]);
        }

        let now = now_ms();
        let timeout = self.timeout_ms.load(Relaxed) as u64;
        let high = self.high_thresh.load(Relaxed);
        let low = self.low_thresh.load(Relaxed);

        let key = Frag6Key {
            saddr,
            daddr,
            id: frag.id(),
        };

        let mut qs = self.queues.lock();
        // Evict expired queues.
        let mut i = 0;
        while i < qs.len() {
            if now.saturating_sub(qs[i].created_ms) > timeout {
                let q = qs.swap_remove(i);
                self.release_mem(&q);
            } else {
                i += 1;
            }
        }
        // Evict oldest queues if over high threshold.
        if self.mem.load(Relaxed) > high {
            while self.mem.load(Relaxed) > low && !qs.is_empty() {
                let q = qs.remove(0);
                self.release_mem(&q);
            }
        }
        if self.mem.load(Relaxed) + payload.len() > high {
            return Reasm6::Invalid;
        }

        let q_idx = match qs.iter().position(|q| q.key == key) {
            Some(idx) => idx,
            None => {
                if qs.len() >= MAX_QUEUES {
                    let old = qs.remove(0);
                    self.release_mem(&old);
                }
                let ok = crate::util::kalloc::with_gfp(
                    crate::mm::alloc::page_alloc::Gfp::ATOMIC,
                    || {
                        if qs.try_reserve(1).is_ok() {
                            qs.push(Frag6Queue {
                                key,
                                created_ms: now,
                                unfrag_hdr: Vec::new(),
                                nexthdr_off: 0,
                                upper_nexthdr: 0,
                                first_in: false,
                                last_in: false,
                                total_len: 0,
                                received: 0,
                                pieces: Vec::new(),
                            });
                            true
                        } else {
                            false
                        }
                    },
                );
                if !ok {
                    return Reasm6::Invalid;
                }
                qs.len() - 1
            }
        };

        let q = &mut qs[q_idx];
        // RFC 5722 overlap / duplicate check (including zero-length final fragments).
        for p in &q.pieces {
            let p_end = p.off + p.data.len();
            if p.off == off && p_end == end {
                // Exact duplicate: drop silently.
                return Reasm6::Pending;
            }
            if (off < p_end && p.off < end)
                || (payload.is_empty() && !mf && p.off >= off)
                || (p.data.is_empty() && off >= p.off)
            {
                // Overlap: discard entire queue (RFC 5722).
                let dead = qs.swap_remove(q_idx);
                self.release_mem(&dead);
                return Reasm6::Invalid;
            }
        }
        if q.pieces.len() >= MAX_FRAGS_PER_QUEUE {
            let dead = qs.swap_remove(q_idx);
            self.release_mem(&dead);
            return Reasm6::Invalid;
        }

        if !mf {
            if q.last_in && q.total_len != end {
                let dead = qs.swap_remove(q_idx);
                self.release_mem(&dead);
                return Reasm6::Invalid;
            }
            q.last_in = true;
            q.total_len = end;
        } else if q.last_in && end > q.total_len {
            let dead = qs.swap_remove(q_idx);
            self.release_mem(&dead);
            return Reasm6::Invalid;
        }

        let Ok(mut copy) =
            crate::util::kalloc::with_gfp(crate::mm::alloc::page_alloc::Gfp::ATOMIC, || {
                crate::util::kmem::try_vec(payload.len(), 0u8)
            })
        else {
            return Reasm6::Invalid;
        };
        copy.copy_from_slice(payload);
        if off == 0 {
            let Ok(mut hdr_copy) =
                crate::util::kalloc::with_gfp(crate::mm::alloc::page_alloc::Gfp::ATOMIC, || {
                    crate::util::kmem::try_vec(unfrag_hdr.len(), 0u8)
                })
            else {
                return Reasm6::Invalid;
            };
            hdr_copy.copy_from_slice(unfrag_hdr);
            q.unfrag_hdr = hdr_copy;
            q.nexthdr_off = nexthdr_off;
            q.upper_nexthdr = frag.nexthdr;
            q.first_in = true;
        }

        let piece_len = copy.len();
        let pushed =
            crate::util::kalloc::with_gfp(crate::mm::alloc::page_alloc::Gfp::ATOMIC, || {
                if q.pieces.try_reserve(1).is_ok() {
                    q.pieces.push(FragPiece { off, data: copy });
                    true
                } else {
                    false
                }
            });
        if !pushed {
            return Reasm6::Invalid;
        }
        self.mem.fetch_add(piece_len, Relaxed);
        q.received += piece_len;

        if q.first_in && q.last_in && q.received == q.total_len {
            let mut done = qs.swap_remove(q_idx);
            self.release_mem(&done);
            drop(qs);
            done.pieces.sort_by_key(|p| p.off);
            let mut cursor = 0usize;
            for p in &done.pieces {
                if p.off != cursor {
                    return Reasm6::Invalid;
                }
                cursor += p.data.len();
            }
            let slices: Vec<&[u8]> = done.pieces.iter().map(|p| p.data.as_slice()).collect();
            build_reassembled(
                &done.unfrag_hdr,
                done.nexthdr_off,
                done.upper_nexthdr,
                &slices,
            )
        } else {
            Reasm6::Pending
        }
    }

    fn release_mem(&self, q: &Frag6Queue) {
        let bytes: usize = q.pieces.iter().map(|p| p.data.len()).sum();
        self.mem.fetch_sub(bytes, Relaxed);
    }
}

fn build_reassembled(
    unfrag_hdr: &[u8],
    nexthdr_off: usize,
    upper_nexthdr: u8,
    slices: &[&[u8]],
) -> Reasm6 {
    let payload_len: usize = slices.iter().map(|s| s.len()).sum();
    let ext_len = unfrag_hdr.len().saturating_sub(IPV6_HLEN);
    let ip6_payload_len = match ext_len.checked_add(payload_len) {
        Some(n) if n <= MAX_DATAGRAM => n as u16,
        _ => return Reasm6::Invalid,
    };
    let total = unfrag_hdr.len() + payload_len;
    let Some(mut skb) = SkBuff::alloc_tx(total, Gfp::ATOMIC) else {
        return Reasm6::Invalid;
    };
    let Some(dst) = skb.put(total) else {
        return Reasm6::Invalid;
    };
    dst[..unfrag_hdr.len()].copy_from_slice(unfrag_hdr);
    // Patch IPv6 payload_len and the nexthdr that pointed to NEXTHDR_FRAGMENT.
    if dst.len() >= IPV6_HLEN {
        dst[4..6].copy_from_slice(&ip6_payload_len.to_be_bytes());
    }
    if nexthdr_off < unfrag_hdr.len() {
        dst[nexthdr_off] = upper_nexthdr;
    }
    let mut off = unfrag_hdr.len();
    for s in slices {
        dst[off..off + s.len()].copy_from_slice(s);
        off += s.len();
    }
    Reasm6::Complete {
        packet: skb,
        nexthdr: upper_nexthdr,
        nexthdr_off,
        payload_off: unfrag_hdr.len(),
    }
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
    if payload.len() > MAX_DATAGRAM {
        return Err(KernelError::MessageTooLong);
    }
    let mtu = p.mtu.clamp(IPV6_MIN_MTU, u32::from(u16::MAX)) as usize;
    let max_frag_payload = (mtu.saturating_sub(IPV6_HLEN + FRAG6_HLEN)) & !7usize;
    if max_frag_payload == 0 {
        return Err(KernelError::MessageTooLong);
    }
    let mut out = Vec::new();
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

    #[test]
    fn fragment_and_reassemble_roundtrip() {
        let src = Ipv6Addr::LOOPBACK;
        let dst = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]);
        let mut payload = Vec::new();
        for i in 0..3000u32 {
            payload.push((i * 13 + 7) as u8);
        }
        let table = Frag6Table::default();
        let id = table.next_id();
        let frags = fragment_ipv6(
            Frag6Params {
                saddr: src,
                daddr: dst,
                nexthdr: 17,
                hop_limit: 64,
                tclass: 0,
                flow_label: 0,
                mtu: 1280,
                frag_id: id,
            },
            &payload,
        )
        .unwrap();
        assert_eq!(frags.len(), 3);

        // Deliver out of order (last, first, middle).
        let order = [2usize, 0, 1];
        let mut completed = None;
        for idx in order {
            let bytes = frags[idx].head();
            let fh = <Frag6Hdr as crate::util::pod::FromBytes>::ref_from(
                &bytes[IPV6_HLEN..IPV6_HLEN + FRAG6_HLEN],
            )
            .unwrap();
            let res = table.insert(
                src,
                dst,
                &bytes[..IPV6_HLEN],
                6,
                fh,
                &bytes[IPV6_HLEN + FRAG6_HLEN..],
            );
            match res {
                Reasm6::Pending => {}
                Reasm6::Complete {
                    packet,
                    nexthdr,
                    payload_off,
                    ..
                } => {
                    completed = Some((packet, nexthdr, payload_off));
                }
                _ => panic!("unexpected reassembly result"),
            }
        }
        let (pkt, nh, off) = completed.expect("reassembly completed");
        assert_eq!(nh, 17);
        assert_eq!(off, IPV6_HLEN);
        assert_eq!(&pkt.head()[off..], payload.as_slice());
    }

    #[test]
    fn overlap_discards_queue_rfc5722() {
        let src = Ipv6Addr::LOOPBACK;
        let dst = Ipv6Addr::LOOPBACK;
        let table = Frag6Table::default();
        let hdr = Ipv6Hdr::build(src, dst, 24, NEXTHDR_FRAGMENT, 64, 0, 0);
        let unfrag = crate::util::pod::IntoBytes::as_bytes(&hdr);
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
            table.insert(src, dst, unfrag, 6, &fh1, &[1u8; 16]),
            Reasm6::Pending
        ));
        // Overlaps bytes [8..16) of fh1 -> must discard entire queue.
        assert!(matches!(
            table.insert(src, dst, unfrag, 6, &fh2, &[2u8; 16]),
            Reasm6::Invalid
        ));
    }
}
