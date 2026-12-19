//! xHCI Transfer Ring & TRB builders.

use alloc::vec::Vec;
use core::mem::offset_of;

#[cfg(not(test))]
use hk_mod::dma::DmaRing;
#[cfg(test)]
use hk_mod::dma::DmaRingView;
use hk_mod::dma::FRAME_SIZE;
#[cfg(not(test))]
use hk_mod::sync::with_gfp_atomic;

#[derive(Debug, Clone, Copy, Default)]
#[repr(C, align(16))]
pub struct Trb {
    pub parameter: u64,
    pub status: u32,
    pub control: u32,
}

const _: () = assert!(core::mem::size_of::<Trb>() == 16);

hk_mod::pod!(Trb {
    parameter,
    status,
    control,
});

impl Trb {
    pub const fn new() -> Self {
        Self {
            parameter: 0,
            status: 0,
            control: 0,
        }
    }

    pub fn set_type(&mut self, trb_type: u8) {
        self.control = (self.control & !0xFC00) | (u32::from(trb_type) << 10);
    }

    pub fn get_type(&self) -> u8 {
        ((self.control >> 10) & 0x3F) as u8
    }

    pub fn set_cycle(&mut self, cycle: bool) {
        if cycle {
            self.control |= 1;
        } else {
            self.control &= !1;
        }
    }

    pub fn get_cycle(&self) -> bool {
        (self.control & 1) != 0
    }

    pub fn set_ioc(&mut self, ioc: bool) {
        if ioc {
            self.control |= 1 << 5;
        } else {
            self.control &= !(1 << 5);
        }
    }

    pub fn set_idt(&mut self, idt: bool) {
        if idt {
            self.control |= 1 << 6;
        } else {
            self.control &= !(1 << 6);
        }
    }

    pub fn set_chain(&mut self, chain: bool) {
        if chain {
            self.control |= 1 << 4;
        } else {
            self.control &= !(1 << 4);
        }
    }

    pub fn set_transfer_length(&mut self, len: u32) {
        self.status = (self.status & !0x1FFFF) | (len & 0x1FFFF);
    }

    pub fn get_transfer_length(&self) -> u32 {
        self.status & 0x1FFFF
    }

    pub fn set_td_size(&mut self, td_size: u8) {
        self.status = (self.status & !(0x1F << 17)) | ((u32::from(td_size) & 0x1F) << 17);
    }

    pub fn normal(data_ptr: u64, len: u32, ioc: bool, chain: bool) -> Self {
        let mut trb = Self::new();
        trb.parameter = data_ptr;
        trb.set_type(TrbType::NORMAL);
        trb.set_transfer_length(len);
        trb.set_ioc(ioc);
        trb.set_chain(chain);
        trb
    }

    pub fn link(target: u64, toggle_cycle: bool) -> Self {
        let mut trb = Self::new();
        trb.parameter = target;
        trb.set_type(TrbType::LINK);
        if toggle_cycle {
            trb.control |= 1 << 1;
        }
        trb
    }

    pub fn setup_stage(setup: &[u8; 8], transfer_type: u8) -> Self {
        let mut trb = Self::new();
        trb.parameter = u64::from_le_bytes(*setup);
        trb.set_type(TrbType::SETUP_STAGE);
        trb.set_transfer_length(8);
        trb.set_idt(true);
        trb.control |= u32::from(transfer_type) << 16;
        trb
    }

    pub fn data_stage(data_ptr: u64, len: u32, is_in: bool) -> Self {
        let mut trb = Self::new();
        trb.parameter = data_ptr;
        trb.set_type(TrbType::DATA_STAGE);
        trb.set_transfer_length(len);
        if is_in {
            trb.control |= (1 << 16) | (1 << 2);
        }
        trb
    }

    pub fn status_stage(is_in: bool) -> Self {
        let mut trb = Self::new();
        trb.set_type(TrbType::STATUS_STAGE);
        trb.set_ioc(true);
        if is_in {
            trb.control |= 1 << 16;
        }
        trb
    }
}

#[expect(non_snake_case)]
pub mod TrbType {
    pub const NORMAL: u8 = 1;
    pub const SETUP_STAGE: u8 = 2;
    pub const DATA_STAGE: u8 = 3;
    pub const STATUS_STAGE: u8 = 4;
    pub const LINK: u8 = 6;
    pub const NO_OP: u8 = 8;
}

#[expect(non_snake_case)]
pub mod CompletionCode {
    pub const SUCCESS: u8 = 1;
    pub const DATA_BUFFER_ERROR: u8 = 2;
    pub const BABBLE_DETECTED: u8 = 3;
    pub const USB_TRANSACTION_ERROR: u8 = 4;
    pub const TRB_ERROR: u8 = 5;
    pub const STALL_ERROR: u8 = 6;
    pub const SHORT_PACKET: u8 = 13;
    pub const CONTEXT_STATE_ERROR: u8 = 19;
    pub const INCOMPATIBLE_DEVICE: u8 = 22;
    pub const COMMAND_RING_STOPPED: u8 = 24;
    pub const COMMAND_ABORTED: u8 = 25;
    pub const STOPPED: u8 = 26;
    pub const STOPPED_LENGTH_INVALID: u8 = 27;
    pub const STOPPED_SHORT_PACKET: u8 = 28;
}

pub const TRB_MAX_BUFF_SIZE: u64 = 1 << 16;

pub fn td_remainder(
    hci_version: u16,
    transferred: usize,
    trb_len: usize,
    total: usize,
    maxp: u16,
    more_trbs: bool,
) -> u8 {
    let r = if hci_version < 0x100 {
        (total - transferred) >> 10
    } else if !more_trbs || (transferred == 0 && trb_len == 0) || trb_len == total {
        0
    } else {
        let maxp = usize::from(maxp.max(1));
        total.div_ceil(maxp) - (transferred + trb_len) / maxp
    };
    r.min(31) as u8
}

pub fn bulk_trbs(
    addr: u64,
    len: usize,
    is_in: bool,
    maxp: u16,
    hci_version: u16,
) -> Option<Vec<Trb>> {
    let count = (len as u64 + (addr & (TRB_MAX_BUFF_SIZE - 1)))
        .div_ceil(TRB_MAX_BUFF_SIZE)
        .max(1);
    let mut trbs = Vec::new();
    trbs.try_reserve_exact(count as usize).ok()?;
    let mut done = 0usize;
    loop {
        let at = addr + done as u64;
        let room = (TRB_MAX_BUFF_SIZE - (at & (TRB_MAX_BUFF_SIZE - 1))) as usize;
        let n = (len - done).min(room);
        let more = done + n < len;
        let mut t = Trb::normal(at, n as u32, !more, more);
        if is_in {
            t.control |= 1 << 2;
        }
        t.set_td_size(td_remainder(hci_version, done, n, len, maxp, more));
        trbs.push(t);
        done += n;
        if !more {
            return Some(trbs);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TdSpan {
    pub start: usize,
    pub n: usize,
}

enum Segment {
    #[cfg(not(test))]
    Dma(DmaRing<Trb>),
    #[cfg(test)]
    Heap {
        ptr: core::ptr::NonNull<Trb>,
        len: usize,
        dma: u64,
    },
}

#[cfg(test)]
impl Drop for Segment {
    fn drop(&mut self) {
        if let Self::Heap { ptr, len, .. } = *self {
            let slice = core::ptr::slice_from_raw_parts_mut(ptr.as_ptr(), len);
            // SAFETY: `ptr`/`len` came from `Box::into_raw` in `heap_seg` and are freed once here.
            unsafe { drop(alloc::boxed::Box::from_raw(slice)) };
        }
    }
}

impl Segment {
    #[cfg(test)]
    #[inline]
    fn heap_view(ptr: core::ptr::NonNull<Trb>, len: usize) -> DmaRingView<Trb> {
        // SAFETY: `ptr` owns `len` live `Trb` slots until `Segment::drop`.
        unsafe { DmaRingView::from_raw_parts(ptr, len) }
    }

    #[inline]
    fn clear(&self) {
        match self {
            #[cfg(not(test))]
            Self::Dma(r) => r.clear(),
            #[cfg(test)]
            Self::Heap { ptr, len, .. } => Self::heap_view(*ptr, *len).clear(),
        }
    }

    #[inline]
    fn read(&self, idx: usize) -> Trb {
        match self {
            #[cfg(not(test))]
            Self::Dma(r) => r.read(idx),
            #[cfg(test)]
            Self::Heap { ptr, len, .. } => Self::heap_view(*ptr, *len).read(idx),
        }
    }

    #[inline]
    fn write_field<F: hk_mod::pod::Pod>(&self, idx: usize, byte_off: usize, val: F) {
        match self {
            #[cfg(not(test))]
            Self::Dma(r) => r.write_field(idx, byte_off, val),
            #[cfg(test)]
            Self::Heap { ptr, len, .. } => {
                Self::heap_view(*ptr, *len).write_field(idx, byte_off, val)
            }
        }
    }

    #[inline]
    fn dma(&self) -> u64 {
        match self {
            #[cfg(not(test))]
            Self::Dma(r) => r.dma_addr().raw(),
            #[cfg(test)]
            Self::Heap { dma, .. } => *dma,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RingShift {
    at: usize,
    by: usize,
}

impl RingShift {
    pub fn apply(&self, i: usize) -> usize {
        if i >= self.at { i + self.by } else { i }
    }
}

pub struct TransferRing {
    segs: Vec<Segment>,
    seg: usize,
    size: usize,
    enqueue: usize,
    dequeue: usize,
    cycle: bool,
}

impl TransferRing {
    pub const SEG_TRBS: usize = FRAME_SIZE / 16 - 1;
    #[cfg(not(test))]
    const INIT_SEGS: usize = 2;

    #[cfg(not(test))]
    pub fn new(dma_mask: u64) -> Option<Self> {
        let mut segs = Vec::new();
        segs.try_reserve_exact(Self::INIT_SEGS).ok()?;
        for _ in 0..Self::INIT_SEGS {
            segs.push(Self::dma_seg(dma_mask, false, true)?);
        }
        Some(Self::init(segs, Self::SEG_TRBS))
    }

    #[cfg(not(test))]
    fn dma_seg(dma_mask: u64, atomic: bool, pcs: bool) -> Option<Segment> {
        let ring = DmaRing::<Trb>::alloc(dma_mask, Self::SEG_TRBS + 1, atomic)?;
        let s = Segment::Dma(ring);
        Self::fill_seg(&s, Self::SEG_TRBS, pcs);
        Some(s)
    }

    fn fill_seg(s: &Segment, seg: usize, pcs: bool) {
        s.clear();
        if !pcs {
            for i in 0..=seg {
                s.write_field(i, offset_of!(Trb, control), 1u32);
            }
        }
    }

    fn init(segs: Vec<Segment>, seg: usize) -> Self {
        let r = Self {
            size: segs.len() * seg,
            segs,
            seg,
            enqueue: 0,
            dequeue: 0,
            cycle: true,
        };
        for k in 0..r.segs.len() {
            r.link_seg(k);
        }
        r
    }

    fn link_seg(&self, k: usize) {
        let n = self.segs.len();
        let old = self.raw(k, self.seg);
        let mut link = Trb::link(self.segs[(k + 1) % n].dma(), k + 1 == n);
        link.control |= old.control & (1 | (1 << 4));
        self.raw_put(k, self.seg, link);
    }

    fn raw(&self, k: usize, off: usize) -> Trb {
        assert!(off <= self.seg);
        self.segs[k].read(off)
    }

    fn raw_put(&self, k: usize, off: usize, trb: Trb) {
        assert!(off <= self.seg);
        let seg = &self.segs[k];
        seg.write_field(off, offset_of!(Trb, parameter), trb.parameter);
        seg.write_field(off, offset_of!(Trb, status), trb.status);
        hk_mod::dma::dma_wmb();
        seg.write_field(off, offset_of!(Trb, control), trb.control);
        hk_mod::dma::dma_wmb();
    }

    fn get(&self, i: usize) -> Trb {
        self.raw(i / self.seg, i % self.seg)
    }

    fn put(&self, i: usize, trb: Trb) {
        self.raw_put(i / self.seg, i % self.seg, trb);
    }

    fn seg_end(&self, i: usize) -> bool {
        (i + 1).is_multiple_of(self.seg)
    }

    pub fn dma_addr(&self) -> u64 {
        self.segs[0].dma()
    }

    pub fn dma_of(&self, i: usize) -> u64 {
        self.segs[i / self.seg].dma() + ((i % self.seg) * 16) as u64
    }

    pub fn index_of(&self, dma: u64) -> Option<usize> {
        let n = self.segs.len();
        let first = self.dequeue / self.seg;
        (0..n).map(|j| (first + j) % n).find_map(|k| {
            let off = dma.checked_sub(self.segs[k].dma())?;
            let i = usize::try_from(off / 16).ok()?;
            (off % 16 == 0 && i < self.seg).then_some(k * self.seg + i)
        })
    }

    pub fn segs_needed(&self, n: usize) -> usize {
        let used = self.enqueue % self.seg;
        let Some(past) = (used + n).checked_sub(self.seg) else {
            return 0;
        };
        let (deq_seg, nsegs) = (self.dequeue / self.seg, self.segs.len());
        let mut k = self.enqueue / self.seg;
        let mut need = 1 + past / self.seg;
        while need > 0 {
            k = (k + 1) % nsegs;
            if k == deq_seg {
                return need;
            }
            need -= 1;
        }
        0
    }

    #[cfg(not(test))]
    pub fn expand_atomic(&mut self, dma_mask: u64, n: usize) -> Option<RingShift> {
        let mut new = Vec::new();
        with_gfp_atomic(|| {
            new.try_reserve_exact(n)?;
            self.segs.try_reserve(n)
        })
        .ok()?;
        for _ in 0..n {
            new.push(Self::dma_seg(dma_mask, true, self.cycle)?);
        }
        Some(self.insert_segs(new))
    }

    fn insert_segs(&mut self, new: Vec<Segment>) -> RingShift {
        let k = self.enqueue / self.seg;
        let shift = RingShift {
            at: (k + 1) * self.seg,
            by: new.len() * self.seg,
        };
        let n = new.len();
        for (j, s) in new.into_iter().enumerate() {
            self.segs.insert(k + 1 + j, s);
        }
        self.size = self.segs.len() * self.seg;
        for j in k..=k + n {
            self.link_seg(j);
        }
        self.dequeue = shift.apply(self.dequeue);
        shift
    }

    pub fn enqueue_td(&mut self, trbs: &[Trb]) -> TdSpan {
        let start = self.enqueue;
        let cycle = self.cycle;
        for (i, trb) in trbs.iter().enumerate() {
            self.write(*trb, if i == 0 { !self.cycle } else { self.cycle });
        }
        if !trbs.is_empty() {
            let mut t = self.get(start);
            t.set_cycle(cycle);
            self.put(start, t);
        }
        TdSpan {
            start,
            n: trbs.len(),
        }
    }

    fn write(&mut self, mut trb: Trb, cycle: bool) {
        trb.set_cycle(cycle);
        let chain = trb.control & (1 << 4);
        let i = self.enqueue;
        self.put(i, trb);
        self.enqueue = (i + 1) % self.size;
        if self.seg_end(i) {
            let k = i / self.seg;
            let mut link = self.raw(k, self.seg);
            link.control = (link.control & !(1 << 4)) | chain;
            link.set_cycle(self.cycle);
            self.raw_put(k, self.seg, link);
            if k + 1 == self.segs.len() {
                self.cycle = !self.cycle;
            }
        }
    }

    pub fn td_contains(&self, td: TdSpan, i: usize) -> bool {
        (i + self.size - td.start) % self.size < td.n
    }

    pub fn td_end(&self, td: TdSpan) -> usize {
        (td.start + td.n - 1) % self.size
    }

    pub fn td_next(&self, td: TdSpan) -> usize {
        (td.start + td.n) % self.size
    }

    pub fn trb(&self, i: usize) -> Trb {
        self.get(i % self.size)
    }

    pub fn sum_trb_lengths(&self, td: TdSpan, stop: usize) -> usize {
        let mut sum = 0;
        let mut i = td.start;
        while i != stop && self.td_contains(td, i) {
            let t = self.get(i);
            if t.get_type() != TrbType::NO_OP {
                sum += t.get_transfer_length() as usize;
            }
            i = (i + 1) % self.size;
        }
        sum
    }

    pub fn td_to_noop(&mut self, td: TdSpan) {
        for k in 0..td.n {
            let i = (td.start + k) % self.size;
            let mut t = Trb::new();
            t.set_type(TrbType::NO_OP);
            t.control |= self.get(i).control & 1;
            self.put(i, t);
            if self.seg_end(i) && k + 1 < td.n {
                let s = i / self.seg;
                let mut link = self.raw(s, self.seg);
                link.control &= !(1 << 4);
                self.raw_put(s, self.seg, link);
            }
        }
    }

    pub fn dequeue_past(&mut self, td: TdSpan) {
        self.dequeue = self.td_next(td);
    }

    pub fn set_dequeue(&mut self, i: usize) {
        self.dequeue = i % self.size;
    }

    pub fn deq_past_td(&self, td: TdSpan) -> (usize, bool) {
        let to = self.td_next(td);
        let cycle = if to == self.enqueue {
            self.cycle
        } else {
            self.get(to).get_cycle()
        };
        (to, cycle)
    }

    #[cfg(test)]
    fn heap_seg(seg: usize, base: u64, pcs: bool) -> Segment {
        let len = seg + 1;
        let raw = alloc::boxed::Box::into_raw(alloc::vec![Trb::new(); len].into_boxed_slice());
        let ptr = core::ptr::NonNull::new(raw.cast::<Trb>()).expect("non-empty test segment");
        let s = Segment::Heap {
            ptr,
            len,
            dma: base,
        };
        Self::fill_seg(&s, seg, pcs);
        s
    }

    #[cfg(test)]
    pub fn for_test_segs(nsegs: usize, seg: usize, base: u64) -> Self {
        let segs = (0..nsegs)
            .map(|k| Self::heap_seg(seg, base + k as u64 * 0x1000, true))
            .collect();
        Self::init(segs, seg)
    }

    #[cfg(test)]
    fn expand_test(&mut self, n: usize, base: u64) -> RingShift {
        let new = (0..n)
            .map(|j| Self::heap_seg(self.seg, base + j as u64 * 0x1000, self.cycle))
            .collect();
        self.segs.reserve(n);
        self.insert_segs(new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfers_leave_block_event_interrupt_clear() {
        // Some Intel xHCs need XHCI_AVOID_BEI. All our transfer types
        // already leave BEI clear, so no PCI-specific override is needed.
        for trb in [
            Trb::normal(0x1000, 8, true, false),
            Trb::normal(0x1000, 8, false, true),
            Trb::setup_stage(&[0; 8], 3),
            Trb::data_stage(0x1000, 8, true),
            Trb::status_stage(false),
        ] {
            assert_eq!(trb.control & (1 << 9), 0);
        }
    }

    fn trb_n(chain: bool) -> Trb {
        Trb::normal(0x1000, 8, !chain, chain)
    }

    #[test]
    fn ring_wrap_and_expand() {
        let mut r = TransferRing::for_test_segs(2, 4, 0x10_000);
        let a = r.enqueue_td(&[trb_n(false); 4]);
        r.dequeue_past(a);
        let b = r.enqueue_td(&[trb_n(false); 2]);
        let sh = r.expand_test(1, 0x20_000);
        assert_eq!(sh.apply(8), 12);
        assert_eq!(r.size, 12);
        let c = r.enqueue_td(&[trb_n(true), trb_n(true), trb_n(false)]);
        r.dequeue_past(b);
        assert_eq!(r.deq_past_td(c), (9, true));
        r.td_to_noop(c);
        assert_eq!(r.get(c.start).get_type(), TrbType::NO_OP);
    }

    #[test]
    fn remainder_and_bulk_trbs() {
        assert_eq!(td_remainder(0x100, 0, 512, 2048, 512, true), 3);
        assert_eq!(td_remainder(0x100, 1536, 512, 2048, 512, false), 0);
        assert_eq!(td_remainder(0x100, 0, 1 << 16, 1 << 24, 512, true), 31);
        let trbs = bulk_trbs(0xf000, 0x2000, true, 512, 0x100).unwrap();
        assert_eq!(trbs.len(), 2);
        assert_eq!(trbs[0].get_transfer_length(), 0x1000);
        assert_eq!(trbs[1].get_transfer_length(), 0x1000);
    }
}
