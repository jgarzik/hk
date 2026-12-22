//! Block I/O requests (`Bio`), scatter/gather segments, completion callbacks, and `BioList`
//!
//! Linux reference: `block/bio.c`, `include/linux/blk_types.h`.
//!
//! `end_io` runs in the completion context, possibly hardirq: it may only use
//! IRQ-safe operations (atomics, `Completion::complete`, wait queue wakeups);
//! it must not sleep or take a `Mutex`/`RwLock`.

use alloc::boxed::Box;
use alloc::sync::Arc;

use crate::util::error::KernelError;
use crate::util::kalloc::box_nofail;
use crate::util::smallvec::SmallVec;

/// Sector size (Linux SECTOR_SIZE: block layer addresses are in 512-byte units)
pub const SECTOR_SIZE: u64 = 512;
pub const SECTOR_SHIFT: u32 = 9;

/// Block I/O operation
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BioOp {
    Read,
    Write,
    /// Make completed writes durable (Linux REQ_OP_FLUSH / REQ_PREFLUSH)
    Flush,
}

bitflags::bitflags! {
    /// Modifiers of a bio's operation (Linux blk_opf_t REQ_* flags)
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct BioFlags: u32 {
        /// The written data is durable when the bio completes (Linux
        /// REQ_FUA): a queue with a volatile cache but no FUA follows it
        /// with a flush
        const FUA = 1 << 0;
        /// Never wait in the block layer or driver: a bio that would
        /// (no free tag) ends with EAGAIN (Linux REQ_NOWAIT,
        /// bio_wouldblock_error); a queue without NOWAIT support ends
        /// it with EOPNOTSUPP
        const NOWAIT = 1 << 1;
        /// Its end is found by polling (Linux REQ_POLLED, from
        /// IOCB_HIPRI): it goes to a poll queue; a queue without them
        /// ends it with EOPNOTSUPP (Linux since 6.11: no BLK_FEAT_POLL)
        const POLLED = 1 << 2;
    }
}

/// One segment: part of a physical frame
#[derive(Debug, Clone, Copy, Default)]
pub struct BioSeg {
    /// Physical address of the frame
    pub frame: u64,
    pub offset: usize,
    pub len: usize,
}

/// Segments a bio keeps inline (Linux BIO_INLINE_VECS): more go to
/// the heap
pub const BIO_INLINE_VECS: usize = 4;

/// A bio's segments
pub type BioSegs = SmallVec<BioSeg, BIO_INLINE_VECS>;

/// Typed completion handler paired with a borrowed `&T` context.
pub trait BioRefCb<T: Sync>: 'static {
    fn complete(bio: Box<Bio>, ctx: &T);
}

/// Typed completion handler paired with an owned `Box<T>` context.
pub trait BioBoxCb<T: Send>: 'static {
    fn complete(bio: Box<Bio>, ctx: Box<T>);
}

/// Typed completion handler paired with an owned `Arc<T>` context.
pub trait BioArcCb<T: Send + Sync>: 'static {
    fn complete(bio: Box<Bio>, ctx: Arc<T>);
}

/// Typed completion handler paired with a plain `u64` value (for example a
/// physical frame address).
pub trait BioU64Cb: 'static {
    fn complete(bio: Box<Bio>, val: u64);
}

/// Typed bio completion callback paired with its payload (Linux `bi_end_io` +
/// `bi_private`).
///
/// Stored inline as two machine words with no heap allocation, and intentionally
/// neither `Copy` nor `Clone` so owned (`Box`/`Arc`) payloads complete at most
/// once while preventing untyped `usize` pointer casts at completion sites.
pub struct BioEndIo {
    func: unsafe fn(Box<Bio>, usize),
    data: usize,
}

impl BioEndIo {
    /// Completion callback taking no context payload.
    #[cfg(test)]
    pub fn from_fn(f: fn(Box<Bio>)) -> Self {
        /// # Safety
        /// `data` is a `fn(Box<Bio>)` pointer stored by [`BioEndIo::from_fn`].
        unsafe fn call_fn(bio: Box<Bio>, data: usize) {
            // SAFETY: `data` was converted from `fn(Box<Bio>)` in `from_fn`.
            let f: fn(Box<Bio>) = unsafe { core::mem::transmute(data) };
            f(bio);
        }
        Self {
            func: call_fn,
            data: f as usize,
        }
    }

    /// Completion callback borrowing `&T` until the bio completes.
    ///
    /// # Safety
    /// `ctx` must remain valid and immutable for `&T` until completion finishes.
    pub unsafe fn from_ref<C: BioRefCb<T>, T: Sync>(ctx: *const T) -> Self {
        /// # Safety
        /// `data` is the valid `*const T` address exposed by [`BioEndIo::from_ref`].
        unsafe fn call_ref<C: BioRefCb<T>, T: Sync>(bio: Box<Bio>, data: usize) {
            // SAFETY: caller of `from_ref` guarantees `data` was exposed from
            // a live `*const T` that remains valid until completion returns.
            let ctx = unsafe { &*core::ptr::with_exposed_provenance::<T>(data) };
            C::complete(bio, ctx);
        }
        Self {
            func: call_ref::<C, T>,
            data: ctx.expose_provenance(),
        }
    }

    /// Completion callback taking exclusive ownership of `Box<T>`.
    pub fn from_box<C: BioBoxCb<T>, T: Send>(ctx: Box<T>) -> Self {
        /// # Safety
        /// `data` is the owned `Box::into_raw` address exposed by
        /// [`BioEndIo::from_box`].
        unsafe fn call_box<C: BioBoxCb<T>, T: Send>(bio: Box<Bio>, data: usize) {
            // SAFETY: `from_box` transferred unique ownership via `Box::into_raw`
            // with exposed provenance and `BioEndIo` is non-Copy so this runs once.
            let ctx = unsafe { Box::from_raw(core::ptr::with_exposed_provenance_mut::<T>(data)) };
            C::complete(bio, ctx);
        }
        Self {
            func: call_box::<C, T>,
            data: Box::into_raw(ctx).expose_provenance(),
        }
    }

    /// Completion callback taking ownership of one `Arc<T>` strong reference.
    pub fn from_arc<C: BioArcCb<T>, T: Send + Sync>(ctx: Arc<T>) -> Self {
        /// # Safety
        /// `data` is the owned `Arc::into_raw` address exposed by
        /// [`BioEndIo::from_arc`].
        unsafe fn call_arc<C: BioArcCb<T>, T: Send + Sync>(bio: Box<Bio>, data: usize) {
            // SAFETY: `from_arc` transferred one strong reference via
            // `Arc::into_raw` with exposed provenance and `BioEndIo` is non-Copy.
            let ctx = unsafe { Arc::from_raw(core::ptr::with_exposed_provenance::<T>(data)) };
            C::complete(bio, ctx);
        }
        Self {
            func: call_arc::<C, T>,
            data: Arc::into_raw(ctx).expose_provenance(),
        }
    }

    /// Completion callback carrying a plain `u64` value.
    pub fn from_u64<C: BioU64Cb>(val: u64) -> Self {
        /// # Safety
        /// `data` holds the `u64` value stored by [`BioEndIo::from_u64`].
        unsafe fn call_u64<C: BioU64Cb>(bio: Box<Bio>, data: usize) {
            C::complete(bio, data as u64);
        }
        Self {
            func: call_u64::<C>,
            data: val as usize,
        }
    }

    /// Invoke the completion callback, consuming `self`.
    ///
    /// # Safety
    /// Any borrowed reference passed to [`BioEndIo::from_ref`] must still be
    /// live for the duration of this call.
    #[inline]
    pub unsafe fn call(self, bio: Box<Bio>) {
        // SAFETY: `self` is consumed once (non-Copy) and caller guarantees any
        // borrowed context remains live across the callback.
        unsafe { (self.func)(bio, self.data) }
    }
}

/// A block I/O request: one contiguous sector range, scatter/gather
/// memory (Linux struct bio)
pub struct Bio {
    pub op: BioOp,
    pub flags: BioFlags,
    /// First sector; relative to the block device on submission, to the
    /// disk after the partition remap
    pub sector: u64,
    pub segs: BioSegs,
    /// Result, set by the driver before `bio_endio` (Linux bi_status)
    pub status: Result<(), KernelError>,
    /// Typed completion callback and payload (Linux `bi_end_io` + `bi_private`)
    pub end_io: Option<BioEndIo>,
    /// Bios merged behind this one into one request (Linux rq->bio
    /// chain): each ends on its own when the request does
    /// (`bio_endio`); blk-mq only
    pub merged: BioList,
    /// Sectors and segments of the `merged` bios (a request's running
    /// totals beyond its head, Linux __data_len, nr_phys_segments)
    merged_sectors: u64,
    merged_segs: usize,
    /// Address of the queue a bio is held for on a plug (`plug`), or a
    /// shared flush is out for (`FqState::kick`)
    pub(super) plug_q: usize,
    /// Software queue (CPU) of its blk-mq request, set when the request
    /// is taken (Linux rq->mq_ctx)
    pub(super) rq_ctx: u16,
    /// Link in a [`BioList`]
    next: Option<Box<Bio>>,
}

impl Bio {
    /// Linux bio_alloc: from a mempool, it cannot fail (GFP_NOIO
    /// writeback must make progress)
    pub fn new(op: BioOp, sector: u64) -> Box<Self> {
        box_nofail(Self {
            op,
            flags: BioFlags::empty(),
            sector,
            segs: BioSegs::new(),
            status: Ok(()),
            end_io: None,
            merged: BioList::new(),
            merged_sectors: 0,
            merged_segs: 0,
            plug_q: 0,
            rq_ctx: 0,
            next: None,
        })
    }

    /// `new` with room for `n` segments (ENOMEM past the inline ones)
    pub fn with_segs(op: BioOp, sector: u64, n: usize) -> Result<Box<Self>, KernelError> {
        let mut b = Self::new(op, sector);
        b.segs = BioSegs::try_with_capacity(n)?;
        Ok(b)
    }

    pub fn add_seg(&mut self, frame: u64, offset: usize, len: usize) {
        self.segs.push(BioSeg { frame, offset, len });
    }

    /// Bytes of data
    pub fn size(&self) -> usize {
        self.segs.iter().map(|s| s.len).sum()
    }

    /// Sectors of data
    pub fn sectors(&self) -> u64 {
        (self.size() as u64) >> SECTOR_SHIFT
    }

    /// The bios of the request this one heads: itself, then the merged
    fn rq_bios(&self) -> impl Iterator<Item = &Bio> {
        core::iter::once(self).chain(self.merged.iter())
    }

    /// The request's segments, in order (Linux rq_for_each_segment)
    pub fn rq_segs(&self) -> impl Iterator<Item = &BioSeg> {
        self.rq_bios().flat_map(|b| b.segs.iter())
    }

    /// The request's segment count (Linux blk_rq_nr_phys_segments)
    pub fn rq_nr_segs(&self) -> usize {
        self.segs.len() + self.merged_segs
    }

    /// The request's sectors (Linux blk_rq_sectors)
    pub fn rq_sectors(&self) -> u64 {
        self.sectors() + self.merged_sectors
    }

    /// Merge `b` (a lone bio) behind the request this bio heads (Linux
    /// bio_attempt_back_merge)
    pub(super) fn rq_append(&mut self, b: Box<Bio>) {
        self.merged_sectors += b.sectors();
        self.merged_segs += b.segs.len();
        self.merged.push(b);
    }

    /// Merge `b` (a lone bio) in front of the request this bio heads
    /// (Linux bio_attempt_front_merge): `b`'s data takes the head's
    /// place, the old head and the bios behind it follow. What the head
    /// holds for the request stays: its software queue (whose hardware
    /// queue counted its tag), its queue, its flags (Linux keeps mq_ctx
    /// and cmd_flags), and the running totals grow by the old head
    pub(super) fn rq_prepend(&mut self, mut b: Box<Bio>) {
        core::mem::swap(self, &mut *b);
        // `b` is the old head now, `self` the new bio's data
        core::mem::swap(&mut self.rq_ctx, &mut b.rq_ctx);
        core::mem::swap(&mut self.plug_q, &mut b.plug_q);
        core::mem::swap(&mut self.flags, &mut b.flags);
        self.merged_sectors = b.merged_sectors + b.sectors();
        self.merged_segs = b.merged_segs + b.segs.len();
        b.merged_sectors = 0;
        b.merged_segs = 0;
        let mut rest = core::mem::take(&mut b.merged);
        self.merged.push(b);
        self.merged.append(&mut rest);
    }
}

/// Finish a bio: hand it to its `end_io` or free it (Linux bio_endio).
/// A request's head ends the bios merged behind it first, with its
/// status (Linux blk_mq_end_request: blk_update_request, bio by bio).
/// Callable in hardirq context (the heap is IRQ-safe).
pub fn bio_endio(mut bio: Box<Bio>) {
    while let Some(mut b) = bio.merged.pop() {
        b.status = bio.status;
        bio_endio(b);
    }
    // The head ends as a lone bio
    bio.merged_sectors = 0;
    bio.merged_segs = 0;
    match bio.end_io.take() {
        Some(cb) => {
            // SAFETY: `bio.end_io` is consumed once here; any borrowed
            // completion context outlives bio completion by submission contract.
            unsafe { cb.call(bio) };
        }
        None => drop(bio),
    }
}

/// Fail a bio with `e`
pub fn bio_io_error(mut bio: Box<Bio>, e: KernelError) {
    bio.status = Err(e);
    bio_endio(bio);
}

/// FIFO of bios linked through the bios themselves: push and pop never
/// allocate, so lists can be kept under IRQ spinlocks (Linux bio_list)
pub struct BioList {
    head: Option<Box<Bio>>,
    tail: *mut Bio,
}

// SAFETY: `BioList` uniquely owns its boxed `Bio` nodes, and `tail` only
// points to the last `Bio` owned by this list (or null when empty).
unsafe impl Send for BioList {}

impl Default for BioList {
    fn default() -> Self {
        Self::new()
    }
}

impl BioList {
    pub const fn new() -> Self {
        Self {
            head: None,
            tail: core::ptr::null_mut(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.head.is_none()
    }

    pub fn push(&mut self, mut bio: Box<Bio>) {
        bio.next = None;
        let p: *mut Bio = &raw mut *bio;
        if self.tail.is_null() {
            self.head = Some(bio);
        } else {
            // SAFETY: non-null `self.tail` points to the live tail `Bio`
            // owned by `self`, and `&mut self` grants exclusive access.
            unsafe { (*self.tail).next = Some(bio) };
        }
        self.tail = p;
    }

    /// Put a bio back at the front (a driver refused it)
    pub fn push_front(&mut self, mut bio: Box<Bio>) {
        bio.next = self.head.take();
        if bio.next.is_none() {
            self.tail = &raw mut *bio;
        }
        self.head = Some(bio);
    }

    /// The software queue of the first bio's request
    pub(super) fn first_ctx(&self) -> Option<usize> {
        self.head.as_ref().map(|b| usize::from(b.rq_ctx))
    }

    /// The last bio
    pub fn last_mut(&mut self) -> Option<&mut Bio> {
        // SAFETY: `tail` is null or points into the last box of the
        // list, which `&mut self` owns
        unsafe { self.tail.as_mut() }
    }

    /// The bios in order
    pub fn iter(&self) -> impl Iterator<Item = &Bio> {
        core::iter::successors(self.head.as_deref(), |b| b.next.as_deref())
    }

    pub fn pop(&mut self) -> Option<Box<Bio>> {
        let mut bio = self.head.take()?;
        self.head = bio.next.take();
        if self.head.is_none() {
            self.tail = core::ptr::null_mut();
        }
        Some(bio)
    }

    /// Move all of `other` to the end of this list, in O(1)
    pub fn append(&mut self, other: &mut BioList) {
        let Some(head) = other.head.take() else {
            return;
        };
        if self.tail.is_null() {
            self.head = Some(head);
        } else {
            // SAFETY: `tail` points into this list's last box, which
            // `&mut self` owns
            unsafe { (*self.tail).next = Some(head) };
        }
        self.tail = other.tail;
        other.tail = core::ptr::null_mut();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn bio(sector: u64) -> Box<Bio> {
        Bio::new(BioOp::Read, sector)
    }

    #[test]
    fn bio_list_fifo() {
        let mut l = BioList::new();
        assert!(l.pop().is_none());
        for s in 0..4 {
            l.push(bio(s));
        }
        l.push_front(bio(9));
        let mut o = BioList::new();
        o.push(bio(5));
        l.append(&mut o);
        assert!(o.is_empty());
        let order: Vec<u64> = core::iter::from_fn(|| l.pop()).map(|b| b.sector).collect();
        assert_eq!(order, [9, 0, 1, 2, 3, 5]);
        assert!(l.is_empty());
        l.push_front(bio(7));
        l.push(bio(8));
        assert_eq!(l.pop().unwrap().sector, 7);
        assert_eq!(l.pop().unwrap().sector, 8);
        assert!(l.pop().is_none());
    }
}
