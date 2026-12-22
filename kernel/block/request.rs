//! Block layer blk-mq requests (`Request`, `RequestList`)
//!
//! Linux reference: `include/linux/blk-mq.h` (`struct request`),
//! `block/blk-merge.c`, `block/blk-mq.c`.
//!
//! A [`Request`] owns one or more contiguous [`Bio`]s (stored in a [`BioList`])
//! merged together for blk-mq submission, dispatch, and completion. Request-only
//! state (running sector and segment totals, software queue `ctx`, plug queue
//! tag, completion status, optional recycle hook, and intrusive [`RequestList`]
//! link) lives exclusively on `Request`, keeping [`Bio`] free of blk-mq and
//! plugging fields.

use alloc::boxed::Box;

use crate::util::error::KernelError;
use crate::util::kalloc::box_nofail;

use super::bio::{Bio, BioFlags, BioList, BioOp, BioSeg, bio_endio};

/// Typed request-level completion handler paired with a borrowed `&T` context.
///
/// Used by preallocated internal requests (such as `FlushQueue`'s shared flush
/// request) to reclaim and recycle `Box<Request>` in hardirq context without
/// reallocating.
pub(super) trait RqRefCb<T: Sync>: 'static {
    fn complete(rq: Box<Request>, ctx: &T);
}

/// Optional request-level completion callback (Linux `rq->end_io`).
pub(super) struct RqEndIo {
    func: unsafe fn(Box<Request>, usize),
    data: usize,
}

impl RqEndIo {
    /// Completion callback borrowing `&T` until the request completes.
    ///
    /// # Safety
    /// `ctx` must remain valid and immutable for `&T` until completion finishes.
    pub(super) unsafe fn from_ref<C: RqRefCb<T>, T: Sync>(ctx: *const T) -> Self {
        /// # Safety
        /// `data` is the valid `*const T` address exposed by [`RqEndIo::from_ref`].
        unsafe fn call_ref<C: RqRefCb<T>, T: Sync>(rq: Box<Request>, data: usize) {
            // SAFETY: caller of `from_ref` guarantees `data` was exposed from
            // a live `*const T` that remains valid until completion returns.
            let ctx = unsafe { &*core::ptr::with_exposed_provenance::<T>(data) };
            C::complete(rq, ctx);
        }
        Self {
            func: call_ref::<C, T>,
            data: ctx.expose_provenance(),
        }
    }

    /// Invoke the completion callback, consuming `self`.
    ///
    /// # Safety
    /// Any borrowed reference passed to [`RqEndIo::from_ref`] must still be
    /// live for the duration of this call.
    #[inline]
    pub(super) unsafe fn call(self, rq: Box<Request>) {
        // SAFETY: `self` is consumed once (non-Copy) and caller guarantees any
        // borrowed context remains live across the callback.
        unsafe { (self.func)(rq, self.data) }
    }
}

/// A blk-mq block I/O request owning one or more contiguous [`Bio`]s
/// (Linux `struct request`).
pub struct Request {
    /// Operation (`Read`, `Write`, or `Flush`).
    op: BioOp,
    /// Request flags (Linux `rq->cmd_flags`); preserved across front-merges.
    flags: BioFlags,
    /// Starting 512-byte sector of the request (the first bio's sector).
    sector: u64,
    /// Total 512-byte sectors across all owned bios (Linux `blk_rq_sectors`).
    sectors: u64,
    /// Total physical scatter/gather segments across all owned bios
    /// (Linux `rq->nr_phys_segments`).
    nr_segs: usize,
    /// Owned bio chain, non-empty while live (Linux `rq->bio` .. `rq->biotail`).
    bios: BioList,
    /// Result set by the driver before completion (Linux `blk_status_t`).
    status: Result<(), KernelError>,
    /// Software queue (CPU) whose hardware queue counted this request's tag
    /// (Linux `rq->mq_ctx`).
    pub(super) ctx: u16,
    /// Address of the `RequestQueue` while held on a task's `BlkPlug` (0 otherwise).
    pub(super) plug_q: usize,
    /// Optional request-level completion hook (Linux `rq->end_io`) for
    /// recycled internal requests (e.g. `FlushQueue`'s preallocated flush).
    pub(super) end_io: Option<RqEndIo>,
    /// Intrusive FIFO link in a [`RequestList`].
    next: Option<Box<Request>>,
}

impl Request {
    /// Build a new `Request` owning a single `bio`.
    ///
    /// Uses `box_nofail` (matching `Bio::new` / Linux mempool allocation);
    /// must be called outside spinlocks and IRQ context.
    pub fn new(bio: Box<Bio>) -> Box<Self> {
        let op = bio.op;
        let flags = bio.flags;
        let sector = bio.sector;
        let sectors = bio.sectors();
        let nr_segs = bio.segs.len();
        let mut bios = BioList::new();
        bios.push(bio);
        box_nofail(Self {
            op,
            flags,
            sector,
            sectors,
            nr_segs,
            bios,
            status: Ok(()),
            ctx: 0,
            plug_q: 0,
            end_io: None,
            next: None,
        })
    }

    /// Operation of this request.
    #[inline]
    pub fn op(&self) -> BioOp {
        self.op
    }

    /// Request flags (Linux `rq->cmd_flags`).
    #[inline]
    pub fn flags(&self) -> BioFlags {
        self.flags
    }

    /// Starting 512-byte sector of this request.
    #[inline]
    pub fn sector(&self) -> u64 {
        self.sector
    }

    /// Total 512-byte sectors across all owned bios (Linux `blk_rq_sectors`).
    #[inline]
    pub fn nr_sectors(&self) -> u64 {
        self.sectors
    }

    /// Total physical scatter/gather segments across all owned bios
    /// (Linux `blk_rq_nr_phys_segments`).
    #[inline]
    pub fn nr_segs(&self) -> usize {
        self.nr_segs
    }

    /// Completion status of this request.
    #[inline]
    pub fn status(&self) -> Result<(), KernelError> {
        self.status
    }

    /// Set completion status before completion.
    #[inline]
    pub fn set_status(&mut self, status: Result<(), KernelError>) {
        self.status = status;
    }

    /// Iterate over all owned bios in sector order.
    pub fn bios(&self) -> impl Iterator<Item = &Bio> {
        self.bios.iter()
    }

    /// Iterate over all scatter/gather segments across all owned bios in order
    /// (Linux `rq_for_each_segment`).
    pub fn segs(&self) -> impl Iterator<Item = &BioSeg> {
        self.bios().flat_map(|b| b.segs.iter())
    }

    /// Back-merge `bio` onto the end of this request (Linux `bio_attempt_back_merge`).
    pub fn push_back(&mut self, bio: Box<Bio>) {
        debug_assert_eq!(self.op, bio.op);
        debug_assert_eq!(self.sector + self.sectors, bio.sector);
        self.sectors += bio.sectors();
        self.nr_segs += bio.segs.len();
        self.bios.push(bio);
    }

    /// Front-merge `bio` onto the front of this request (Linux
    /// `bio_attempt_front_merge`). Request-level metadata (`ctx`, `plug_q`,
    /// `flags`, `op`) stays unchanged on the `Request`.
    pub fn push_front(&mut self, bio: Box<Bio>) {
        debug_assert_eq!(self.op, bio.op);
        debug_assert_eq!(bio.sector + bio.sectors(), self.sector);
        self.sector = bio.sector;
        self.sectors += bio.sectors();
        self.nr_segs += bio.segs.len();
        self.bios.push_front(bio);
    }

    /// Complete this request (Linux `blk_mq_end_request`):
    /// - If a request-level `end_io` hook is installed (preallocated flush
    ///   request), hand `self` to it so the request can be recycled without
    ///   reallocating.
    /// - Otherwise, propagate `self.status` to every owned [`Bio`] in sector
    ///   order and invoke [`bio_endio`] on each.
    ///
    /// Callable in hardirq context (no allocation; heap free is IRQ-safe).
    pub fn complete(mut self: Box<Self>) {
        if let Some(cb) = self.end_io.take() {
            // SAFETY: `self.end_io` is consumed once; any borrowed completion
            // context outlives request completion by submission contract.
            unsafe { cb.call(self) };
            return;
        }
        let status = self.status;
        while let Some(mut bio) = self.bios.pop() {
            bio.status = status;
            bio_endio(bio);
        }
    }

    /// Fail this request with `err` and complete all owned bios.
    pub fn complete_with_error(mut self: Box<Self>, err: KernelError) {
        self.status = Err(err);
        self.complete();
    }
}

/// Intrusive FIFO of [`Request`]s linked through `Request.next`: push, pop,
/// and append never allocate, so lists can be held under IRQ spinlocks.
pub struct RequestList {
    head: Option<Box<Request>>,
    tail: *mut Request,
}

// SAFETY: `RequestList` uniquely owns its boxed `Request` nodes, and `tail`
// only points to the last `Request` owned by this list (or null when empty).
unsafe impl Send for RequestList {}

impl Default for RequestList {
    fn default() -> Self {
        Self::new()
    }
}

impl RequestList {
    pub const fn new() -> Self {
        Self {
            head: None,
            tail: core::ptr::null_mut(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.head.is_none()
    }

    pub fn push(&mut self, mut rq: Box<Request>) {
        rq.next = None;
        let p: *mut Request = &raw mut *rq;
        if self.tail.is_null() {
            self.head = Some(rq);
        } else {
            // SAFETY: non-null `self.tail` points to the live tail `Request`
            // owned by `self`, and `&mut self` grants exclusive access.
            unsafe { (*self.tail).next = Some(rq) };
        }
        self.tail = p;
    }

    /// Put a request back at the front (e.g. a driver refused it).
    pub fn push_front(&mut self, mut rq: Box<Request>) {
        rq.next = self.head.take();
        if rq.next.is_none() {
            self.tail = &raw mut *rq;
        }
        self.head = Some(rq);
    }

    /// Software queue (CPU) of the first request in this list.
    pub(super) fn first_ctx(&self) -> Option<usize> {
        self.head.as_ref().map(|r| usize::from(r.ctx))
    }

    /// Mutable reference to the last request in this list.
    pub fn last_mut(&mut self) -> Option<&mut Request> {
        // SAFETY: `tail` is null or points into the last boxed `Request` owned
        // by `&mut self`.
        unsafe { self.tail.as_mut() }
    }

    pub fn pop(&mut self) -> Option<Box<Request>> {
        let mut rq = self.head.take()?;
        self.head = rq.next.take();
        if self.head.is_none() {
            self.tail = core::ptr::null_mut();
        }
        Some(rq)
    }

    /// Move all of `other` to the end of this list in O(1).
    pub fn append(&mut self, other: &mut RequestList) {
        let Some(head) = other.head.take() else {
            return;
        };
        if self.tail.is_null() {
            self.head = Some(head);
        } else {
            // SAFETY: non-null `self.tail` points into this list's last boxed
            // `Request`, which `&mut self` exclusively owns.
            unsafe { (*self.tail).next = Some(head) };
        }
        self.tail = other.tail;
        other.tail = core::ptr::null_mut();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::bio::{BioEndIo, BioU64Cb};
    use crate::sync::Spinlock;
    use alloc::vec::Vec;

    fn make_bio(sector: u64, pages: usize) -> Box<Bio> {
        let mut b = Bio::new(BioOp::Read, sector);
        for i in 0..pages {
            b.add_seg(0x1000 * (sector + i as u64), 0, 4096);
        }
        b
    }

    #[test]
    fn request_merge_and_segment_iteration() {
        let mut rq = Request::new(make_bio(16, 2));
        rq.ctx = 5;
        rq.plug_q = 0xfeed;
        rq.push_back(make_bio(32, 1));
        rq.push_front(make_bio(8, 1));

        assert_eq!(rq.op(), BioOp::Read);
        assert_eq!(rq.sector(), 8);
        assert_eq!(rq.nr_sectors(), 32);
        assert_eq!(rq.nr_segs(), 4);
        assert_eq!((rq.ctx, rq.plug_q), (5, 0xfeed));

        let bio_sectors: Vec<u64> = rq.bios().map(|b| b.sector).collect();
        assert_eq!(bio_sectors, [8, 16, 32]);

        let frames: Vec<u64> = rq.segs().map(|s| s.frame).collect();
        assert_eq!(frames, [0x1000 * 8, 0x1000 * 16, 0x1000 * 17, 0x1000 * 32]);
    }

    #[test]
    fn request_complete_invokes_all_merged_bios_in_order() {
        static LOG: Spinlock<Vec<(u64, u64, Result<(), KernelError>)>> = Spinlock::new(Vec::new());
        struct Record;
        impl BioU64Cb for Record {
            fn complete(bio: Box<Bio>, tag: u64) {
                LOG.lock().push((tag, bio.sector, bio.status));
            }
        }

        LOG.lock().clear();
        let mut b1 = make_bio(16, 1);
        b1.end_io = Some(BioEndIo::from_u64::<Record>(2));
        let mut b2 = make_bio(24, 1);
        b2.end_io = Some(BioEndIo::from_u64::<Record>(3));
        let mut b0 = make_bio(8, 1);
        b0.end_io = Some(BioEndIo::from_u64::<Record>(1));

        let mut rq = Request::new(b1);
        rq.push_back(b2);
        rq.push_front(b0);
        rq.complete_with_error(KernelError::Io);

        assert_eq!(
            *LOG.lock(),
            [
                (1, 8, Err(KernelError::Io)),
                (2, 16, Err(KernelError::Io)),
                (3, 24, Err(KernelError::Io)),
            ]
        );
    }

    #[test]
    fn request_end_io_recycles_box() {
        struct RecycleSlot(Spinlock<Option<Box<Request>>>);
        struct RecycleCb;
        impl RqRefCb<RecycleSlot> for RecycleCb {
            fn complete(rq: Box<Request>, slot: &RecycleSlot) {
                *slot.0.lock() = Some(rq);
            }
        }

        let slot = RecycleSlot(Spinlock::new(None));
        let mut rq = Request::new(Bio::new(BioOp::Flush, 0));
        // SAFETY: `slot` outlives `rq.complete()`.
        rq.end_io = Some(unsafe { RqEndIo::from_ref::<RecycleCb, RecycleSlot>(&raw const slot) });
        rq.set_status(Ok(()));
        rq.complete();

        let recycled = slot.0.lock().take().expect("flush request recycled");
        assert_eq!(recycled.op(), BioOp::Flush);
        assert_eq!(recycled.status(), Ok(()));
    }

    #[test]
    fn request_list_fifo() {
        let mut l = RequestList::new();
        assert!(l.pop().is_none());
        for s in 0..4 {
            let mut r = Request::new(make_bio(s * 8, 1));
            r.ctx = s as u16;
            l.push(r);
        }
        l.push_front(Request::new(make_bio(72, 1)));
        let mut o = RequestList::new();
        o.push(Request::new(make_bio(40, 1)));
        l.append(&mut o);
        assert!(o.is_empty());
        assert_eq!(l.last_mut().unwrap().sector(), 40);
        let order: Vec<u64> = core::iter::from_fn(|| l.pop())
            .map(|r| r.sector())
            .collect();
        assert_eq!(order, [72, 0, 8, 16, 24, 40]);
        assert!(l.is_empty());
    }
}
