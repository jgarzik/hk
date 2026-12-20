//! The transmit ring of Intel's gigabit Ethernet controllers, for the
//! e1000 and e1000e modules (Linux e1000_tso, e1000_tx_csum, e1000_tx_map,
//! e1000_tx_queue and e1000_clean_tx_irq, which both its drivers have)
//!
//! A packet is an optional context descriptor, which says where the
//! checksums go and how TCP is cut up, then data descriptors that point at
//! the skb's own memory. The skb stays in the ring, mapped, until the
//! device has written back the packet's last descriptor; it is freed with
//! the ring's lock released, as that may wake its socket.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::vec::Vec;
use core::mem::{offset_of, size_of};

use hk_mod::dma::{DmaAddr, DmaRing};
use hk_mod::drv_abi::{HK_GSO_NONE, HK_GSO_TCP4, HkSkbTx};
use hk_mod::err::{EINVAL, EMSGSIZE, ENOBUFS, ENOMEM, ModResult};
use hk_mod::net::{Sent, Skb, TxSkb};

pub const TX_RING_SIZE: usize = 256;
/// Sent skbs freed at a time, the ring unlocked
pub const TX_BATCH: usize = 16;
/// The first data descriptor's most on an 8254x (Linux: errata 10, PCI-X
/// only; hk does not ask for the bus type)
const FIRST_MAX: u32 = 2015;

/// What a controller can take
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub dma_mask: u64,
    /// The shortest frame the driver may give it
    pub min_len: usize,
    /// The longest, but for TSO
    pub max_len: usize,
    /// Bytes in a data descriptor (Linux max_per_txd)
    pub max_per_txd: u32,
    /// The 8254x: its errata, and its FIFO's limit by the MSS; otherwise
    /// the 8257x, which wants payload beside a TSO packet's headers
    pub is_8254x: bool,
}

/// struct e1000_tx_desc, and by bits the context and data descriptors
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TxDesc {
    addr: u64,
    /// Length, type and command (`cmd`)
    lower: u32,
    /// Status and, shifted by 8, `popts`; a context's header length and MSS
    upper: u32,
}

const _: () = assert!(size_of::<TxDesc>() == 16);
hk_mod::pod!(TxDesc { addr, lower, upper });

/// E1000_TXD_*
mod cmd {
    pub const DTYP_D: u32 = 0x0010_0000;
    pub const EOP: u32 = 0x0100_0000;
    pub const IFCS: u32 = 0x0200_0000;
    pub const RS: u32 = 0x0800_0000;
    pub const DEXT: u32 = 0x2000_0000;
    /// In a context descriptor
    pub const TCP: u32 = 0x0100_0000;
    pub const IP: u32 = 0x0200_0000;
    pub const TSE: u32 = 0x0400_0000;
}

/// E1000_TXD_POPTS_*, in `TxDesc::upper`
mod popts {
    pub const IXSM: u32 = 0x01 << 8;
    pub const TXSM: u32 = 0x02 << 8;
}

const STAT_DD: u32 = 1;

fn desc(addr: u64, lower: u32, upper: u32) -> TxDesc {
    TxDesc {
        addr: addr.to_le(),
        lower: lower.to_le(),
        upper: upper.to_le(),
    }
}

/// What the descriptors of one packet say
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Plan {
    ctx: Option<TxDesc>,
    /// Command and type of every data descriptor
    lower: u32,
    upper: u32,
    /// TCP payload per packet; 0 without TSO
    mss: u32,
    /// Bytes of headers of a TSO packet
    hdr_len: usize,
}

/// The sum of the pseudo header without a length, which the device adds
/// for each packet (Linux ~csum_tcpudp_magic(saddr, daddr, 0, TCP, 0))
fn pseudo(addrs: &[u8]) -> u16 {
    let mut s = addrs
        .as_chunks::<2>()
        .0
        .iter()
        .fold(6u32, |s, w| s + u32::from(u16::from_be_bytes(*w)));
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    s as u16
}

/// Describe the packet `t` with linear part `head`; a TSO packet's headers
/// are made ready for the device
fn plan(t: &HkSkbTx, head: Option<&mut [u8]>) -> ModResult<Plan> {
    let mut p = Plan {
        lower: cmd::IFCS,
        ..Plan::default()
    };
    let (nh, th) = (usize::from(t.nh_off), usize::from(t.csum_start));
    if t.gso_type != HK_GSO_NONE {
        let head = head.ok_or(ENOMEM)?;
        // The stack checked the headers before it let the skb through
        if t.gso_type != HK_GSO_TCP4 || !t.csum || th < nh + 20 || head.len() < th + 20 {
            return Err(EINVAL);
        }
        let hdr_len = th + usize::from(head[th + 12] >> 4) * 4;
        if hdr_len > head.len() || hdr_len > 255 || t.gso_size == 0 {
            return Err(EINVAL);
        }
        // tot_len and the checksum: the device sets them in each packet
        head[nh + 2..nh + 4].fill(0);
        head[nh + 10..nh + 12].fill(0);
        let sum = pseudo(&head[nh + 12..nh + 20]);
        head[th + 16..th + 18].copy_from_slice(&sum.to_be_bytes());
        (p.mss, p.hdr_len) = (u32::from(t.gso_size), hdr_len);
        let lower = cmd::DEXT | cmd::TSE | cmd::TCP | cmd::IP | (t.len - hdr_len as u32);
        let upper = (hdr_len as u32) << 8 | p.mss << 16;
        p.ctx = Some(desc(
            offsets(nh, nh + 10, th - 1, th, th + 16),
            lower,
            upper,
        ));
        p.lower |= cmd::DEXT | cmd::DTYP_D | cmd::TSE;
        p.upper = popts::TXSM | popts::IXSM;
    } else if t.csum {
        let at = th + usize::from(t.csum_offset);
        // The fields have 8 bits
        if at > 255 {
            return Err(EINVAL);
        }
        let tcp = if t.csum_offset == 16 { cmd::TCP } else { 0 };
        p.ctx = Some(desc(offsets(0, 0, 0, th, at), cmd::DEXT | tcp, 0));
        p.lower |= cmd::DEXT | cmd::DTYP_D;
        p.upper = popts::TXSM;
    }
    Ok(p)
}

/// A context's first 8 bytes: where the IP header starts, its checksum
/// and its last byte, and where TCP or UDP starts and its checksum (to the
/// end of the packet)
fn offsets(ipcss: usize, ipcso: usize, ipcse: usize, tucss: usize, tucso: usize) -> u64 {
    (ipcss | ipcso << 8 | ipcse << 16 | tucss << 32 | tucso << 40) as u64
}

/// The (offset, length) pieces that the `len` bytes of one segment are
/// cut into: `first` of a packet, `last` of it; `tso` a TSO packet, and
/// `after_tso` a linear packet right after one
fn cuts(
    len: u32,
    (p, lim): (&Plan, &Limits),
    (first, last): (bool, bool),
    after_tso: bool,
) -> impl Iterator<Item = (u32, u32)> {
    let old = lim.is_8254x;
    let max = match p.mss {
        // "4 = ceil(buffer len/mss)", or the FIFO overruns
        m if m != 0 && old => lim.max_per_txd.min(m << 2),
        _ => lim.max_per_txd,
    };
    let tso = p.mss != 0;
    let mut off = 0;
    core::iter::from_fn(move || {
        let left = len - off;
        if left == 0 {
            return None;
        }
        let mut size = left.min(max);
        // Write-backs come early for the last descriptor of a TSO packet,
        // and for a linear packet after one: 4 bytes get one of their own
        if old && size == left && size > 8 && ((tso && last) || (after_tso && off == 0)) {
            size -= 4;
        }
        if old && first && off == 0 {
            size = size.min(FIRST_MAX);
        }
        let at = off;
        off += size;
        Some((at, size))
    })
}

/// Give `put` the descriptors of a packet whose pieces are `segs`, in
/// order, the last one told to report
fn descs(
    (p, lim): (&Plan, &Limits),
    segs: impl ExactSizeIterator<Item = (u64, u32)>,
    after_tso: bool,
    mut put: impl FnMut(TxDesc) -> ModResult<()>,
) -> ModResult<()> {
    if let Some(c) = p.ctx {
        put(c)?;
    }
    let n = segs.len();
    let mut prev: Option<TxDesc> = None;
    for (k, (dma, len)) in segs.enumerate() {
        for (off, size) in cuts(len, (p, lim), (k == 0, k + 1 == n), after_tso) {
            if let Some(d) = prev.take() {
                put(d)?;
            }
            prev = Some(desc(dma + u64::from(off), p.lower | size, p.upper));
        }
    }
    let mut d = prev.ok_or(EINVAL)?;
    d.lower |= (cmd::EOP | cmd::RS).to_le();
    put(d)
}

/// What a packet looks like on the wire, as it is counted: each segment
/// of a TSO packet has the headers (Linux e1000_tx_map's segs and
/// bytecount)
fn on_wire(t: &HkSkbTx) -> Sent {
    let segs = u64::from(t.gso_segs.max(1));
    Sent {
        packets: segs,
        bytes: (segs - 1) * u64::from(t.headlen) + u64::from(t.len),
    }
}

pub struct TxRing {
    lim: Limits,
    desc: DmaRing<TxDesc>,
    /// The skb of the packet whose last descriptor this is
    bufs: Vec<Option<(TxSkb, Sent)>>,
    /// Sent, and not yet in the device's statistics
    sent: Sent,
    /// The last descriptor of the packet that starts here
    last: Vec<u16>,
    tail: usize,
    clean: usize,
    last_tso: bool,
    /// Frames are taken: open, and with a link (`set_link`)
    started: bool,
}

impl TxRing {
    pub fn new(lim: Limits) -> ModResult<Self> {
        let desc = DmaRing::alloc(lim.dma_mask, TX_RING_SIZE, false).ok_or(ENOMEM)?;
        let (mut bufs, mut last) = (Vec::new(), Vec::new());
        bufs.try_reserve_exact(TX_RING_SIZE).map_err(|_| ENOMEM)?;
        last.try_reserve_exact(TX_RING_SIZE).map_err(|_| ENOMEM)?;
        bufs.resize_with(TX_RING_SIZE, || None);
        last.resize(TX_RING_SIZE, 0);
        Ok(Self {
            lim,
            desc,
            bufs,
            sent: Sent::default(),
            last,
            tail: 0,
            clean: 0,
            last_tso: false,
            started: false,
        })
    }

    /// An empty ring for a device that was reset, and that takes
    /// `max_per_txd` bytes a descriptor. `take` must have emptied it.
    pub fn reset(&mut self, max_per_txd: u32) -> (DmaAddr, usize) {
        debug_assert!(self.bufs.iter().all(Option::is_none));
        self.lim.max_per_txd = max_per_txd;
        (self.tail, self.clean, self.last_tso) = (0, 0, false);
        self.desc.clear();
        (self.desc.dma_addr(), self.desc.byte_len())
    }

    /// Take frames from now on, or no longer (Linux netif_wake_queue,
    /// netif_tx_disable). True if the link is lost with frames in the
    /// ring: the device sends them only once it has one again, so they
    /// go by a reset ("we've got queued Tx work that's never going to get
    /// done", Linux e1000_watchdog).
    #[must_use]
    pub fn set_link(&mut self, up: bool) -> bool {
        self.started = up;
        !up && self.clean != self.tail
    }

    /// Take no more frames (Linux netif_tx_disable)
    pub fn stop(&mut self) {
        self.started = false;
    }

    /// Any skb the device, reset, will not send
    pub fn take(&mut self) -> Option<TxSkb> {
        self.bufs.iter_mut().find_map(Option::take).map(|b| b.0)
    }

    /// What was sent since the last call, for the device's statistics
    pub fn take_sent(&mut self) -> Sent {
        core::mem::take(&mut self.sent)
    }

    /// Take back up to a batch of sent skbs; how many (Linux
    /// e1000_clean_tx_irq)
    pub fn reclaim(&mut self, done: &mut [Option<Skb>; TX_BATCH]) -> usize {
        let mut n = 0;
        while n < done.len() && self.clean != self.tail {
            let eop = usize::from(self.last[self.clean]);
            let st: u32 = self.desc.read_field(eop, offset_of!(TxDesc, upper));
            if u32::from_le(st) & STAT_DD == 0 {
                break;
            }
            done[n] = self.bufs[eop].take().map(|(skb, s)| {
                self.sent += s;
                skb.unmap()
            });
            self.clean = (eop + 1) % TX_RING_SIZE;
            n += 1;
        }
        n
    }

    fn room(&self) -> usize {
        (self.clean + TX_RING_SIZE - self.tail - 1) % TX_RING_SIZE
    }

    /// Write the packet's descriptors, the last one told to report; the
    /// ring's new tail, for the device once the caller ordered the writes.
    /// The skb is taken from `skb` if there was room.
    fn add(&mut self, (p, sent): (&Plan, Sent), skb: &mut Option<TxSkb>) -> ModResult<usize> {
        let segs = skb.as_ref().ok_or(EINVAL)?.segs();
        // Two free ones keep the tail from touching the head
        let room = self.room().saturating_sub(2);
        let after_tso = segs.len() == 1 && self.last_tso && p.mss == 0;
        let (mut eop, mut used) = (self.tail, 0);
        let lim = self.lim;
        descs((p, &lim), segs.map(|(a, n)| (a.raw(), n)), after_tso, |d| {
            if used == room {
                return Err(ENOBUFS);
            }
            eop = (self.tail + used) % TX_RING_SIZE;
            used += 1;
            self.desc.write(eop, d);
            Ok(())
        })?;
        // The device may read it once the caller moves its tail
        self.bufs[eop] = skb.take().map(|s| (s, sent));
        self.last[self.tail] = eop as u16;
        self.last_tso = p.mss != 0 || (self.last_tso && !after_tso);
        self.tail = (eop + 1) % TX_RING_SIZE;
        Ok(self.tail)
    }
}

/// A frame ready for the ring: padded, its headers set, mapped
pub struct Frame {
    plan: Plan,
    sent: Sent,
    skb: Option<TxSkb>,
}

impl Frame {
    pub fn new(mut skb: Skb, lim: &Limits) -> ModResult<Self> {
        if !skb.pad_to(lim.min_len) {
            return Err(ENOMEM);
        }
        let mut t = skb.tx_info();
        let tso = t.gso_type != HK_GSO_NONE;
        if !tso && t.len as usize > lim.max_len {
            return Err(EMSGSIZE);
        }
        let mut p = plan(&t, if tso { skb.head_mut() } else { None })?;
        if tso && !lim.is_8254x && p.hdr_len == t.headlen as usize {
            // "if skb->data points to just header, pull a few bytes of
            // payload from frags into skb->data"
            let n = 4.min(t.len - t.headlen);
            if !skb.may_pull((t.headlen + n) as usize) {
                return Err(ENOMEM);
            }
            t = skb.tx_info();
            p = plan(&t, skb.head_mut())?;
        }
        let skb = TxSkb::map(skb, lim.dma_mask).ok_or(ENOMEM)?;
        Ok(Self {
            plan: p,
            sent: on_wire(&t),
            skb: Some(skb),
        })
    }

    /// Put it in `ring`; the new tail
    pub fn queue(&mut self, ring: &mut TxRing) -> ModResult<usize> {
        if !ring.started {
            return Err(ENOBUFS);
        }
        ring.add((&self.plan, self.sent), &mut self.skb)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: Limits = Limits {
        dma_mask: u32::MAX as u64,
        min_len: 60,
        max_len: 1514,
        max_per_txd: 4096,
        is_8254x: true,
    };
    const NEW: Limits = Limits {
        dma_mask: u64::MAX,
        min_len: 17,
        max_per_txd: 20_384,
        is_8254x: false,
        ..OLD
    };

    fn csum_info() -> HkSkbTx {
        HkSkbTx {
            len: 1000,
            headlen: 1000,
            nh_off: 14,
            csum: true,
            csum_start: 34,
            csum_offset: 6,
            ..HkSkbTx::default()
        }
    }

    #[test]
    fn plain_frame() {
        let t = HkSkbTx {
            csum: false,
            ..csum_info()
        };
        let p = plan(&t, None).unwrap();
        assert_eq!((p.ctx, p.lower, p.upper), (None, cmd::IFCS, 0));
    }

    #[test]
    fn checksum() {
        let p = plan(&csum_info(), None).unwrap();
        let c = p.ctx.unwrap();
        assert_eq!(c.addr.to_le_bytes(), [0, 0, 0, 0, 34, 40, 0, 0]);
        assert_eq!((c.lower, c.upper), (cmd::DEXT, 0));
        assert_eq!(p.lower, cmd::IFCS | cmd::DEXT | cmd::DTYP_D);
        assert_eq!(p.upper, popts::TXSM);
        // Past what 8 bits say
        let far = HkSkbTx {
            csum_start: 250,
            ..csum_info()
        };
        assert_eq!(plan(&far, None), Err(EINVAL));
    }

    fn tso_info() -> HkSkbTx {
        HkSkbTx {
            len: 30_066,
            headlen: 66,
            csum_offset: 16,
            gso_type: HK_GSO_TCP4,
            gso_size: 1448,
            gso_segs: 21,
            ..csum_info()
        }
    }

    #[test]
    fn tso() {
        let mut h = [0xffu8; 66];
        h[14] = 0x45;
        h[26..34].copy_from_slice(&[10, 0, 2, 15, 10, 0, 2, 2]);
        h[46] = 0x80;
        let p = plan(&tso_info(), Some(&mut h)).unwrap();
        let c = p.ctx.unwrap();
        assert_eq!(c.addr.to_le_bytes(), [14, 24, 33, 0, 34, 50, 0, 0]);
        let want = cmd::DEXT | cmd::TSE | cmd::TCP | cmd::IP | 30_000;
        assert_eq!((c.lower, c.upper), (want, 66 << 8 | 1448 << 16));
        assert_eq!((h[16], h[17], h[24], h[25]), (0, 0, 0, 0));
        // 0a00 + 020f + 0a00 + 0202 + 6
        assert_eq!(h[50..52], [0x18, 0x17]);
        // Headers that are not whole, or no device work
        h[46] = 0xf0;
        assert_eq!(plan(&tso_info(), Some(&mut h)), Err(EINVAL));
        assert_eq!(plan(&tso_info(), Some(&mut h[..40])), Err(EINVAL));
    }

    /// 21 segments, each with its 66 bytes of headers
    #[test]
    fn counted_as_on_the_wire() {
        assert_eq!(on_wire(&csum_info()), Sent::one(1000));
        let want = Sent {
            packets: 21,
            bytes: 30_000 + 21 * 66,
        };
        assert_eq!(on_wire(&tso_info()), want);
    }

    /// Every byte once, in order, whatever the workarounds cut off
    #[test]
    fn cuts_cover() {
        for len in [1, 8, 9, 60, 2015, 2016, 4096, 4100, 32_768] {
            for mss in [0, 88, 1448] {
                for flags in 0..16 {
                    let p = Plan {
                        mss,
                        ..Plan::default()
                    };
                    let lim = if flags & 8 != 0 { &OLD } else { &NEW };
                    let ends = (flags & 1 != 0, flags & 2 != 0);
                    let mut at = 0;
                    for (off, n) in cuts(len, (&p, lim), ends, flags & 4 != 0) {
                        assert!(off == at && n != 0 && n <= lim.max_per_txd);
                        assert!(mss == 0 || !lim.is_8254x || n <= mss * 4);
                        at += n;
                    }
                    assert_eq!(at, len);
                }
            }
        }
    }

    /// The sentinels of an 8254x, and none on the others
    #[test]
    fn sentinels() {
        let tso = Plan {
            mss: 1448,
            ..Plan::default()
        };
        let v = |p: &Plan, l: &Limits, after| -> Vec<_> {
            cuts(1000, (p, l), (true, true), after).collect()
        };
        assert_eq!(v(&tso, &OLD, false), [(0, 996), (996, 4)]);
        assert_eq!(v(&tso, &NEW, false), [(0, 1000)]);
        assert_eq!(v(&Plan::default(), &OLD, true), [(0, 996), (996, 4)]);
        assert_eq!(v(&Plan::default(), &OLD, false), [(0, 1000)]);
    }

    /// A context, then the pieces, the last alone with EOP and RS; what
    /// does not fit ends it
    #[test]
    fn sequence() {
        let p = plan(&csum_info(), None).unwrap();
        let mut v = Vec::new();
        let segs = [(0x1000, 100), (0x2000, 5000)];
        descs((&p, &OLD), segs.into_iter(), false, |d| {
            v.push(d);
            Ok(())
        })
        .unwrap();
        assert_eq!(Some(v[0]), p.ctx);
        let got: Vec<_> = v[1..].iter().map(|d| (d.addr, d.lower)).collect();
        let l = p.lower;
        let want = [
            (0x1000, l | 100),
            (0x2000, l | 4096),
            (0x3000, l | 904 | cmd::EOP | cmd::RS),
        ];
        assert_eq!(got, want);
        let mut n = 0;
        let r = descs((&p, &OLD), segs.into_iter(), false, |_| {
            n += 1;
            if n > 2 { Err(ENOBUFS) } else { Ok(()) }
        });
        assert_eq!((r, n), (Err(ENOBUFS), 3));
    }
}
