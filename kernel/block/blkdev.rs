//! Block layer core: bios, request queues, disks and block devices
//!
//! Linux reference: block/bio.c, block/blk-core.c, block/genhd.c,
//! include/linux/blk_types.h.
//!
//! ```text
//! submit_bio(bdev, bio) -> partition remap -> RequestQueue
//!     bio-based driver: BlockDriver::submit_bio (submitter's context)
//!     blk-mq driver:    per-CPU sw queue -> hw queue -> MqOps::queue_rq
//! completion: driver -> bio_endio(bio) -> bio.end_io (may be hardirq)
//! ```
//!
//! A [`Disk`] (Linux gendisk) is the device; a [`BlockDevice`] (Linux
//! block_device) is the whole disk (partno 0) or one partition of it.
//! Each block device has an inode (`bd_inode`, Linux bdev inode) whose
//! page cache serves device-file I/O and filesystem metadata
//! (`fs::pageio::blkdev_ops`) in buffer heads, a bio per block (`fs::pageio::buffer`).
//! Partition scans are synchronous bios (`submit_bio_wait`).
//!
//! ## Locking (doc/LOCKING.md 3.10, Block Device Subsystem)
//!
//! - Block devices are found by number through their inodes on the
//!   bdev pseudo superblock (`fs::pseudo::BDEV`, Linux
//!   blockdev_superblock), hashed in the inode cache by dev_t (Linux
//!   bdev_add, blkdev_get_no_open's ilookup), and walked through its
//!   `s_inodes`. `MAJORS` (sleeping `sync::Mutex`, Linux
//!   major_names_lock): block major numbers.
//! - `Disk.open_mutex` (sleeping `sync::Mutex`, Linux disk->open_mutex):
//!   serializes opens, releases and partition rescans and owns the
//!   disk's `part_tbl`; I/O, the inode cache and devtmpfs node updates
//!   happen under it.
//! - blk-mq queue locks are `IrqSpinlock` leaves (`blk_mq`).
//! - `end_io` runs in the completion context, possibly hardirq: it may
//!   only use IRQ-safe operations (atomics, `Completion::complete`, wait
//!   queue wakeups); it must not sleep or take a `Mutex`/`RwLock`.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU8, AtomicU64, AtomicUsize, Ordering};

use crate::sync::IrqSpinlock;
use crate::sync::completion::Completion;
use crate::sync::waitqueue::WaitQueue;

pub use crate::fs::chardev::{DevId, DevMajor, DevMinor};
use crate::mm::writeback::{BdiWriteback, bdi_register, bdi_unregister};
use crate::util::error::KernelError;
use crate::util::kalloc::{arc_nofail, box_nofail, try_arc};
use crate::util::smallvec::SmallVec;

use super::blk_mq::BlkMq;
use super::claim::{self, Holder};

/// Largest soft block size (Linux BLK_MAX_BLOCK_SIZE: 64K since 6.15
/// with CONFIG_TRANSPARENT_HUGEPAGE)
const BLK_MAX_BLOCK_SIZE: i32 = 64 * 1024;

/// Fixed block major numbers (Linux include/uapi/linux/major.h)
pub mod major {
    use super::DevMajor;

    /// RAM disks
    pub const RAMDISK: DevMajor = 1;
    /// SCSI disks sda..sdp (16 minors each)
    pub const SCSI_DISK: DevMajor = 8;
}

/// Sector size (Linux SECTOR_SIZE: block layer addresses are in 512-byte units)
pub const SECTOR_SIZE: u64 = 512;
pub const SECTOR_SHIFT: u32 = 9;
const PAGE: usize = 4096;
/// Default cap on a request's sectors when the device has none (Linux
/// BLK_DEF_MAX_SECTORS_CAP: 4 MiB)
pub const BLK_DEF_MAX_SECTORS_CAP: u32 = (4 << 20) >> SECTOR_SHIFT;

// ============================================================================
// Major numbers (Linux register_blkdev)
// ============================================================================

/// Highest major handed out dynamically (Linux searches 254 down to 1)
const DYN_MAJOR_MAX: DevMajor = 254;

/// Block majors in use (Linux major_names, under the major_names_lock
/// mutex)
static MAJORS: crate::sync::Mutex<BTreeMap<DevMajor, alloc::borrow::Cow<'static, str>>> =
    crate::sync::Mutex::new(BTreeMap::new());

/// Register block major `major` for `name`; 0 picks the highest free
/// one (Linux register_blkdev). Returns the major.
pub fn register_blkdev(major: DevMajor, name: &'static str) -> Result<DevMajor, KernelError> {
    register_blkdev_dyn(major, alloc::borrow::Cow::Borrowed(name))
}

/// Register block major `major` with an owned or static name (for loadable `.ko` modules).
pub fn register_blkdev_dyn(
    major: DevMajor,
    name: alloc::borrow::Cow<'static, str>,
) -> Result<DevMajor, KernelError> {
    let mut m = MAJORS.lock();
    let major = if major == 0 {
        (1..=DYN_MAJOR_MAX)
            .rev()
            .find(|n| !m.contains_key(n))
            .ok_or(KernelError::Busy)?
    } else if m.get(&major).is_some_and(|n| n.as_ref() != name.as_ref()) {
        return Err(KernelError::Busy);
    } else {
        major
    };
    m.entry(major).or_insert(name);
    Ok(major)
}

/// Unregister block major `major` previously registered under `name`
/// (Linux `unregister_blkdev`).
pub fn unregister_blkdev(major: DevMajor, name: &str) {
    let mut m = MAJORS.lock();
    if m.get(&major).is_some_and(|n| n.as_ref() == name) {
        m.remove(&major);
    }
}

// ============================================================================
// Bios
// ============================================================================

/// Block I/O operation
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BioOp {
    Read,
    Write,
    /// Make completed writes durable (Linux REQ_OP_FLUSH / REQ_PREFLUSH)
    Flush,
}

impl BioOp {
    pub fn is_write(self) -> bool {
        self != BioOp::Read
    }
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

// ============================================================================
// Queues
// ============================================================================

/// Limits of a queue (Linux struct queue_limits)
#[derive(Debug, Clone, Copy)]
pub struct QueueLimits {
    pub logical_block_size: u32,
    pub physical_block_size: u32,
    /// Largest request in sectors the block layer builds (Linux
    /// max_sectors, from max_hw_sectors in blk_validate_limits)
    pub max_sectors: u32,
    /// Largest request in sectors the device takes
    pub max_hw_sectors: u32,
    pub max_segments: u32,
    pub max_segment_size: u32,
    /// Seeks cost (Linux !QUEUE_FLAG_NONROT)
    pub rotational: bool,
    /// Mask a DMA buffer's address and length must clear (Linux
    /// dma_alignment; default SECTOR_SIZE - 1)
    pub dma_alignment: u32,
    /// Smallest efficient I/O in bytes as the device reports it, 0 if it
    /// does not (`io_min` raises it to the physical block size)
    pub io_min: u32,
    /// Optimal I/O in bytes as the device reports it, 0 if it does not
    /// (`io_opt` rounds it down to the physical block size)
    pub io_opt: u32,
    /// Bytes from the disk's start to its first naturally aligned
    /// physical block (`alignment_offset` keeps it within one)
    pub alignment_offset: u32,
    /// A bio-based driver that never waits takes NOWAIT bios (Linux
    /// BLK_FEAT_NOWAIT, which blk-mq queues always have)
    pub nowait: bool,
}

impl QueueLimits {
    /// Smallest efficient I/O (Linux io_min after blk_validate_limits:
    /// at least the physical block size)
    pub fn io_min(&self) -> u32 {
        self.io_min.max(self.physical_block_size)
    }

    /// Optimal I/O (Linux io_opt after blk_validate_limits: rounded
    /// down to the physical block size)
    pub fn io_opt(&self) -> u32 {
        self.io_opt / self.physical_block_size * self.physical_block_size
    }

    /// Alignment offset (Linux alignment_offset after
    /// blk_validate_limits: within one physical block)
    pub fn alignment_offset(&self) -> u32 {
        self.alignment_offset & (self.physical_block_size - 1)
    }

    /// The alignment offset of a partition from sector `start`, in
    /// units of the larger of the physical block and the smallest
    /// efficient I/O (Linux queue_limit_alignment_offset)
    pub fn alignment_offset_at(&self, start: u64) -> u32 {
        let g = u64::from(self.io_min());
        let a = (start % (g >> SECTOR_SHIFT)) << SECTOR_SHIFT;
        ((g + u64::from(self.alignment_offset()) - a) % g) as u32
    }
}

impl Default for QueueLimits {
    fn default() -> Self {
        Self {
            logical_block_size: 512,
            physical_block_size: 512,
            max_sectors: 128, // 64 KiB
            max_hw_sectors: 128,
            max_segments: 32,
            max_segment_size: PAGE as u32,
            rotational: true,
            dma_alignment: SECTOR_SIZE as u32 - 1,
            io_min: 0,
            io_opt: 0,
            alignment_offset: 0,
            nowait: false,
        }
    }
}

/// A bio-based driver (Linux block_device_operations.submit_bio, as
/// brd): bios are handled in the submitter's thread context, which may
/// sleep; the driver calls `bio_endio` when each is done
pub trait BlockDriver: Send + Sync {
    fn submit_bio(&self, bio: Box<Bio>);
}

enum QueueKind {
    Bio(Arc<dyn BlockDriver>),
    Mq(Arc<BlkMq>),
}

/// The volatile write cache of a disk, if any (Linux BLK_FEAT_WRITE_CACHE,
/// BLK_FEAT_FUA)
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteCache {
    /// None: what is written is on the medium
    Through = 0,
    /// Written data is safe after a flush
    Back = 1,
    /// The same, and the disk takes writes that bypass it (FUA)
    BackFua = 2,
}

impl WriteCache {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Through,
            1 => Self::Back,
            _ => Self::BackFua,
        }
    }
}

/// What a removable disk has in it now
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Medium {
    /// Its size in 512-byte sectors
    pub sectors: u64,
    pub cache: WriteCache,
}

/// Request queue of a disk (Linux struct request_queue)
pub struct RequestQueue {
    pub limits: QueueLimits,
    kind: QueueKind,
    /// A `WriteCache`: with one, flushes reach the driver, else they
    /// complete at once; FUA writes do if it takes them, else a flush
    /// follows them. Another medium may have another (`set_cache`)
    cache: AtomicU8,
    /// Post-flush state per hardware queue
    fqs: Vec<FlushQueue>,
    /// Queue is draining for removal (Linux `QUEUE_FLAG_DYING`): bio-based
    /// queues and post-flush paths reject new submissions once set.
    dying: AtomicBool,
    /// In-flight bio-based queue submissions (`q_usage_counter` for `Bio`
    /// queues so `del_gendisk` waits out active `submit_bio` calls).
    in_flight: AtomicUsize,
    /// Woken when `in_flight` or `fqs` drain to idle.
    drain_wq: WaitQueue,
}

impl RequestQueue {
    /// Queue of a bio-based driver
    pub fn new_bio(driver: Arc<dyn BlockDriver>, limits: QueueLimits, cache: WriteCache) -> Self {
        Self {
            limits,
            kind: QueueKind::Bio(driver),
            cache: AtomicU8::new(cache as u8),
            fqs: flush_queues(1),
            dying: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
            drain_wq: WaitQueue::new(),
        }
    }

    /// Queue of a blk-mq driver
    pub fn new_mq(mq: BlkMq, limits: QueueLimits, cache: WriteCache) -> Self {
        Self::new_mq_arc(arc_nofail(mq), limits, cache)
    }

    /// Queue of a blk-mq driver sharing an existing `Arc<BlkMq>`
    pub fn new_mq_arc(mq: Arc<BlkMq>, limits: QueueLimits, cache: WriteCache) -> Self {
        let fqs = flush_queues(mq.nr_hw_queues());
        Self {
            limits,
            kind: QueueKind::Mq(mq),
            cache: AtomicU8::new(cache as u8),
            fqs,
            dying: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
            drain_wq: WaitQueue::new(),
        }
    }

    /// Its disk's write cache
    pub fn cache(&self) -> WriteCache {
        WriteCache::from_u8(self.cache.load(Ordering::Relaxed))
    }

    /// Another medium is in the disk: no I/O runs, its `open_mutex` is held
    fn set_cache(&self, c: WriteCache) {
        self.cache.store(c as u8, Ordering::Relaxed);
    }

    /// It takes NOWAIT bios (Linux bdev_nowait: BLK_FEAT_NOWAIT, which
    /// every blk-mq queue has); hk's bio-based drivers without it (sd) do
    /// their I/O in the submitter
    pub fn nowait(&self) -> bool {
        match self.kind {
            QueueKind::Mq(_) => true,
            QueueKind::Bio(_) => self.limits.nowait,
        }
    }

    /// The blk-mq queues (for the driver's interrupt handler)
    pub fn mq(&self) -> Option<&BlkMq> {
        match &self.kind {
            QueueKind::Mq(m) => Some(&**m),
            QueueKind::Bio(_) => None,
        }
    }

    /// The blk-mq queues, shared with kblockd (`plug`)
    pub(super) fn mq_arc(&self) -> Option<&Arc<BlkMq>> {
        match &self.kind {
            QueueKind::Mq(m) => Some(m),
            QueueKind::Bio(_) => None,
        }
    }

    /// The disk is going away: nothing more is started (Linux
    /// blk_queue_start_drain) for both blk-mq and bio-based queues.
    pub(super) fn start_drain(&self) {
        self.dying.store(true, Ordering::SeqCst);
        if let QueueKind::Mq(m) = &self.kind {
            m.start_drain();
        }
    }

    fn fqs_idle(&self) -> bool {
        self.fqs.iter().all(|fq| {
            let st = fq.0.lock();
            st.data_in_flight == 0
                && st.pending.is_empty()
                && st.running.is_empty()
                && st.flush.is_some()
        })
    }

    /// Wait for what was started before `start_drain` (Linux
    /// blk_mq_freeze_queue_wait): drains blk-mq, bio-based in-flight
    /// submissions, and parked FUA post-flush queues.
    pub(super) fn drain(&self) {
        if let QueueKind::Mq(m) = &self.kind {
            m.drain();
        }
        self.drain_wq
            .wait_event(|| self.in_flight.load(Ordering::Acquire) == 0 && self.fqs_idle());
    }

    /// Pass `bio` to the driver; a flush without a write cache completes
    /// at once, and FUA is dropped there too or, on a cache without FUA,
    /// becomes a flush after the write (Linux submit_bio_noacct,
    /// blk_insert_flush)
    fn submit(&self, mut bio: Box<Bio>) {
        let cache = self.cache();
        if bio.op == BioOp::Flush && cache == WriteCache::Through {
            return bio_endio(bio);
        }
        // A queue that cannot honor NOWAIT refuses it (Linux
        // submit_bio_noacct: not_supported, BLK_STS_NOTSUPP)
        if bio.flags.contains(BioFlags::NOWAIT) && !self.nowait() {
            return bio_io_error(bio, KernelError::OperationNotSupported);
        }
        if bio.flags.contains(BioFlags::POLLED) {
            match self.mq().filter(|m| m.can_poll()) {
                None => return bio_io_error(bio, KernelError::OperationNotSupported),
                // A write needing a post-flush ends by interrupt
                Some(_) if bio.flags.contains(BioFlags::FUA) && cache != WriteCache::BackFua => {
                    bio.flags.remove(BioFlags::POLLED);
                }
                Some(m) => return m.submit_polled(bio),
            }
        }
        if bio.flags.contains(BioFlags::FUA) && cache != WriteCache::BackFua {
            bio.flags.remove(BioFlags::FUA);
            if cache == WriteCache::Back {
                return self.postflush(bio);
            }
        }
        self.submit_plugged(bio);
    }

    /// Reap its poll queues once (Linux bio_poll): whether anything
    /// ended
    pub fn poll(&self) -> bool {
        self.mq().is_some_and(BlkMq::poll_queues)
    }

    fn dispatch(&self, bio: Box<Bio>) {
        match &self.kind {
            QueueKind::Bio(d) => {
                self.in_flight.fetch_add(1, Ordering::SeqCst);
                if self.dying.load(Ordering::SeqCst) {
                    if self.in_flight.fetch_sub(1, Ordering::AcqRel) == 1 {
                        self.drain_wq.wake_all();
                    }
                    return bio_io_error(bio, KernelError::NoDevice);
                }
                d.submit_bio(bio);
                if self.in_flight.fetch_sub(1, Ordering::AcqRel) == 1 {
                    self.drain_wq.wake_all();
                }
            }
            QueueKind::Mq(m) => m.submit(bio),
        }
    }

    /// A submitted bio: on the task's plug if it has one, the queue is
    /// blk-mq and it is no flush (Linux blk_mq_submit_bio), else
    /// dispatched
    fn submit_plugged(&self, bio: Box<Bio>) {
        let bio = match self.kind {
            QueueKind::Mq(_) if bio.op != BioOp::Flush => match super::plug::hold(self, bio) {
                Ok(()) => return,
                Err(b) => b,
            },
            _ => bio,
        };
        self.dispatch(bio);
    }
}

/// How long written data may wait for others' data before its flush
/// goes out anyway (Linux FLUSH_PENDING_TIMEOUT, 5 s)
const FLUSH_PENDING_TIMEOUT_NS: u64 = 5_000_000_000;

/// One hardware queue's post-flush state (Linux struct blk_flush_queue,
/// one per hctx): FUA writes whose data is done share flushes
pub(super) struct FlushQueue(IrqSpinlock<FqState>);

struct FqState {
    /// Writes whose data is done, waiting for the next flush (Linux
    /// flush_queue[flush_pending_idx])
    pending: BioList,
    /// When the first of `pending` came (Linux flush_pending_since)
    since: u64,
    /// Writes the flush in flight serves (Linux
    /// flush_queue[flush_running_idx])
    running: BioList,
    /// FUA writes whose data is in flight (Linux flush_data_in_flight)
    data_in_flight: usize,
    /// The flush, allocated with the queue, while not in flight (Linux
    /// fq->flush_rq)
    flush: Option<Box<Bio>>,
}

impl FlushQueue {
    fn new() -> Self {
        Self(IrqSpinlock::new(FqState {
            pending: BioList::new(),
            since: 0,
            running: BioList::new(),
            data_in_flight: 0,
            flush: Some(Bio::new(BioOp::Flush, 0)),
        }))
    }
}

/// One flush queue per hardware queue (one for a bio-based queue)
fn flush_queues(n: usize) -> Vec<FlushQueue> {
    (0..n.max(1)).map(|_| FlushQueue::new()).collect()
}

impl FqState {
    /// The flush to send, if one should go now (Linux blk_kick_flush):
    /// none in flight (C1), writes waiting, and no FUA data in flight
    /// that it could also serve (C2) unless the oldest waited too long
    /// (C3). Its writes move to `running`; the flush carries its flush
    /// queue and `q`, the queue that owns it
    fn kick(&mut self, fq: &FlushQueue, q: usize) -> Option<Box<Bio>> {
        if self.flush.is_none() || self.pending.is_empty() {
            return None;
        }
        if self.data_in_flight > 0
            && crate::time::monotonic_ns().saturating_sub(self.since) < FLUSH_PENDING_TIMEOUT_NS
        {
            return None;
        }
        self.running = core::mem::take(&mut self.pending);
        let mut f = self.flush.take()?;
        f.status = Ok(());
        // SAFETY: `fq` lives in `RequestQueue.fqs`, which outlives every
        // bio submitted to it (including this shared flush).
        f.end_io = Some(unsafe { BioEndIo::from_ref::<FqFlushDone, FlushQueue>(fq) });
        f.plug_q = q;
        Some(f)
    }
}

/// Send a flush `kick` picked (no flush queue lock held)
fn send_flush(f: Option<Box<Bio>>) {
    if let Some(f) = f {
        // SAFETY: `kick` took `plug_q` from a write's live queue, whose
        // disk outlives the bios submitted to it, this flush's writes
        // among them
        let q = unsafe { &*(f.plug_q as *const RequestQueue) };
        // A blk-mq dispatch only takes IRQ-safe queue locks: fine in
        // hardirq
        q.dispatch(f);
    }
}

impl RequestQueue {
    /// A FUA write on a cache without FUA: the write, then a flush it
    /// shares with the writes done meanwhile, then the owner's
    /// completion with the first error (Linux blk-flush.c: REQ_FSEQ_DATA
    /// | REQ_FSEQ_POSTFLUSH through the submitting CPU's hctx flush
    /// queue). The sequence is allocated here, in the submitter's
    /// context, so completions allocate nothing.
    fn postflush(&self, mut bio: Box<Bio>) {
        let h = self
            .mq()
            .map_or(0, BlkMq::this_hctx)
            .min(self.fqs.len() - 1);
        let seq = box_nofail(FlushSeq {
            saved: bio.end_io.take(),
            q: core::ptr::from_ref(self) as usize,
            h,
        });
        {
            let mut st = self.fqs[h].0.lock();
            if self.dying.load(Ordering::Acquire) {
                drop(st);
                bio.status = Err(KernelError::NoDevice);
                bio.end_io = seq.saved;
                return bio_endio(bio);
            }
            st.data_in_flight += 1;
        }
        bio.end_io = Some(BioEndIo::from_box::<FlushDataDone, FlushSeq>(seq));
        self.dispatch(bio);
    }
}

/// A FUA write's sequence, owned by the write until it ends
struct FlushSeq {
    /// The write's own completion, restored before it runs
    saved: Option<BioEndIo>,
    /// Address of its queue (which outlives it) and its flush queue
    /// there
    q: usize,
    h: usize,
}

struct FlushDataDone;

impl BioBoxCb<FlushSeq> for FlushDataDone {
    /// The data of a post-flush write is done (any context): a failed write
    /// ends now, a good one waits for the next flush (Linux
    /// mq_flush_data_end_io, blk_flush_complete_seq)
    fn complete(mut bio: Box<Bio>, seq: Box<FlushSeq>) {
        let (q, h) = (seq.q, seq.h);
        // SAFETY: the queue outlives its bios (FlushSeq.q)
        let rq = unsafe { &*(q as *const RequestQueue) };
        let fq = &rq.fqs[h];
        let failed = bio.status.is_err();
        let (f, done_bio, fq_idle) = {
            let mut st = fq.0.lock();
            st.data_in_flight -= 1;
            let done_bio = if failed {
                bio.end_io = seq.saved;
                Some(bio)
            } else {
                bio.end_io = Some(BioEndIo::from_box::<FlushPostDone, FlushSeq>(seq));
                if st.pending.is_empty() {
                    st.since = crate::time::monotonic_ns();
                }
                st.pending.push(bio);
                None
            };
            let f = st.kick(fq, q);
            let fq_idle = st.data_in_flight == 0
                && st.pending.is_empty()
                && st.running.is_empty()
                && st.flush.is_some();
            (f, done_bio, fq_idle)
        };
        send_flush(f);
        if let Some(bio) = done_bio {
            bio_endio(bio);
        }
        if fq_idle && rq.dying.load(Ordering::Acquire) {
            rq.drain_wq.wake_all();
        }
    }
}

struct FlushPostDone;

impl BioBoxCb<FlushSeq> for FlushPostDone {
    /// Give the write its own completion back and run it
    fn complete(mut bio: Box<Bio>, seq: Box<FlushSeq>) {
        bio.end_io = seq.saved;
        bio_endio(bio);
    }
}

struct FqFlushDone;

impl BioRefCb<FlushQueue> for FqFlushDone {
    /// A shared flush is done (any context): the writes it served end, with
    /// its error if any, and the next goes out if writes wait (Linux
    /// flush_end_io)
    fn complete(f: Box<Bio>, fq: &FlushQueue) {
        let (status, q) = (f.status, f.plug_q);
        let (mut done, next, fq_idle) = {
            let mut st = fq.0.lock();
            st.flush = Some(f);
            let done = core::mem::take(&mut st.running);
            let next = st.kick(fq, q);
            let fq_idle = st.data_in_flight == 0
                && st.pending.is_empty()
                && st.running.is_empty()
                && st.flush.is_some();
            (done, next, fq_idle)
        };
        send_flush(next);
        while let Some(mut bio) = done.pop() {
            bio.status = status;
            bio_endio(bio);
        }
        if fq_idle {
            // SAFETY: `q` outlives its flush queues (`FlushSeq.q` / `kick`).
            let rq = unsafe { &*(q as *const RequestQueue) };
            if rq.dying.load(Ordering::Acquire) {
                rq.drain_wq.wake_all();
            }
        }
    }
}

// ============================================================================
// Disks and block devices
// ============================================================================

/// What a disk's `open_mutex` guards beyond serializing opens,
/// releases and rescans
pub(super) struct OpenState {
    /// Partitions currently open (Linux open_partitions)
    pub(super) open_partitions: u32,
    /// Total opens across whole disk and partitions (pins `Disk.owner`)
    pub(super) total_openers: usize,
    /// Module reference held while `total_openers > 0`
    pub(super) mod_ref: Option<crate::module::ModuleRef>,
    /// Per-partition opener counts indexed by `partno` (Linux `bd_openers`),
    /// exclusively accessed under `Disk.open_mutex`.
    pub(super) part_openers: Box<[u32]>,
    /// Its block devices by partition number, the whole disk at 0, one
    /// slot per minor (Linux disk->part_tbl); each holds a reference
    pub(super) part_tbl: Box<[Option<Arc<BlockDevice>>]>,
}

/// A disk's CHS geometry and a block device's first sector (Linux
/// struct hd_geometry, HDIO_GETGEO)
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HdGeometry {
    pub heads: u8,
    pub sectors: u8,
    pub cylinders: u16,
    pub start: u64,
}

/// Linux `struct hd_geometry` (64-bit LP64 user layout: 16 bytes, explicit pad)
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UserHdGeometry {
    pub heads: u8,
    pub sectors: u8,
    pub cylinders: u16,
    pub _pad: u32,
    pub start: u64,
}
crate::pod!(UserHdGeometry {
    heads,
    sectors,
    cylinders,
    _pad,
    start
});
const _: () = assert!(core::mem::size_of::<UserHdGeometry>() == 16);

impl HdGeometry {
    /// Convert into the 64-bit Linux `struct hd_geometry` user ABI layout
    pub fn to_user(self) -> UserHdGeometry {
        UserHdGeometry {
            heads: self.heads,
            sectors: self.sectors,
            cylinders: self.cylinders,
            _pad: 0,
            start: self.start,
        }
    }
}

/// A driver's HDIO_GETGEO (Linux block_device_operations.getgeo): fills
/// in the geometry, `start` already set and the driver's to override
pub type GetGeo = fn(&Disk, &mut HdGeometry) -> Result<(), KernelError>;

/// A driver's custom block device ioctl handler (Linux
/// `block_device_operations.ioctl`, e.g. `sd_ioctl` for `SG_IO`).
pub type DiskIoctl = fn(&Disk, BdevOpen, u32, u64) -> Result<i64, KernelError>;

/// Whether the file an ioctl came through may write (Linux BLK_OPEN_WRITE)
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read = 0,
    Write = 1,
}

/// What of the disk the file has open (Linux bdev_is_partition)
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Extent {
    Disk = 0,
    Partition = 1,
}

/// The open block device an ioctl came through, for a driver that must not
/// let it do more than the file can: part of the module ABI (`drv_abi`)
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BdevOpen {
    pub access: Access,
    pub extent: Extent,
}

/// A removable disk's check at the first open (Linux sd_open's
/// disk_check_media_change and sd_revalidate_disk): the size in sectors
/// of a medium that is not the last one seen; ENOMEDIUM without one
pub type CheckMedia = fn(&Disk) -> Result<Option<Medium>, KernelError>;

/// Next disk sequence number (Linux diskseq: an atomic64 counter; only
/// uniqueness matters)
static DISKSEQ: AtomicU64 = AtomicU64::new(1);

/// A disk (Linux struct gendisk)
pub struct Disk {
    pub major: DevMajor,
    pub first_minor: DevMinor,
    /// Minors reserved: 1 + the most partitions (1 = no partitions)
    pub minors: u16,
    pub name: String,
    /// Size in sectors: changes only with a removable disk's medium, at
    /// its first open under `open_mutex`, when nothing else uses the
    /// disk; a lone value, read lock-free (Linux part0's bd_nr_sectors)
    capacity: AtomicU64,
    /// Write-protected by the device, fixed before the disk is added
    /// (Linux GD_READ_ONLY)
    ro: bool,
    /// The whole disk's BLKROSET flag (Linux BD_READ_ONLY of part0,
    /// which get_disk_ro tests for every partition); here, so a
    /// partition's write checks it without the part table
    part0_ro: AtomicBool,
    pub queue: RequestQueue,
    pub bdi: Arc<BdiWriteback>,
    /// Opens, releases and rescans (Linux open_mutex), and the state
    /// they share
    pub(super) open_mutex: crate::sync::Mutex<OpenState>,
    /// Its devices' exclusive claims (Linux bd_holder, bd_holders,
    /// bd_claiming), under `claim::BDEV_LOCK`
    pub(super) claims: super::claim::DiskClaims,
    /// Sequence number, unique for the boot: a new one with each medium
    /// (Linux diskseq), as lock-free as `capacity`
    seq: AtomicU64,
    /// Driver state freed with the disk, after its last reference
    /// (Linux private_data with fops->free_disk: a driver's disk index)
    pub private: spin::Once<Box<dyn core::any::Any + Send + Sync>>,
    /// The driver's HDIO_GETGEO, set before the disk is added; none:
    /// ENOTTY (Linux fops->getgeo)
    pub getgeo: spin::Once<GetGeo>,
    /// The driver's custom ioctl handler, set before the disk is added;
    /// none: ENOTTY (Linux fops->ioctl)
    pub ioctl: spin::Once<DiskIoctl>,
    /// A removable disk's check for another medium, set before the disk
    /// is added; none: not removable (Linux GENHD_FL_REMOVABLE)
    pub check_media: spin::Once<CheckMedia>,
    /// Owning loadable module (Linux `fops->owner`), pinned while any opener
    /// holds the whole disk or a partition.
    pub owner: spin::Once<Arc<crate::module::Module>>,
}

impl Disk {
    pub fn new(
        major: DevMajor,
        first_minor: DevMinor,
        minors: u16,
        name: String,
        capacity: u64,
        queue: RequestQueue,
        ro: bool,
    ) -> Result<Arc<Self>, KernelError> {
        let dev = DevId::new(major, first_minor);
        let slots = usize::from(minors.max(1));
        let part_tbl = crate::util::kmem::try_vec(slots, None)?;
        let part_openers = crate::util::kmem::try_vec(slots, 0u32)?;
        let claims = super::claim::Claims::new(usize::from(minors))?;
        let bdi = bdi_register(dev);
        let wb = bdi.clone();
        try_arc(Self {
            major,
            first_minor,
            minors,
            name,
            capacity: AtomicU64::new(capacity),
            ro,
            part0_ro: AtomicBool::new(false),
            queue,
            bdi,
            open_mutex: crate::sync::Mutex::new(OpenState {
                open_partitions: 0,
                total_openers: 0,
                mod_ref: None,
                part_openers: part_openers.into_boxed_slice(),
                part_tbl: part_tbl.into_boxed_slice(),
            }),
            claims: crate::sync::LockedBy::new(claims),
            seq: AtomicU64::new(DISKSEQ.fetch_add(1, Ordering::Relaxed)),
            private: spin::Once::new(),
            getgeo: spin::Once::new(),
            ioctl: spin::Once::new(),
            check_media: spin::Once::new(),
            owner: spin::Once::new(),
        })
        .inspect_err(|_| bdi_unregister(&wb))
    }

    /// Capacity in sectors
    pub fn capacity(&self) -> u64 {
        self.capacity.load(Ordering::Relaxed)
    }

    /// Its sequence number (Linux diskseq)
    pub fn seq(&self) -> u64 {
        self.seq.load(Ordering::Relaxed)
    }

    /// Medium `m` is in the disk (Linux set_capacity, inc_diskseq,
    /// sd_set_flush_flag), under `open_mutex`
    pub(super) fn set_medium(&self, m: Medium) {
        self.capacity.store(m.sectors, Ordering::Relaxed);
        self.queue.set_cache(m.cache);
        let seq = DISKSEQ.fetch_add(1, Ordering::Relaxed);
        self.seq.store(seq, Ordering::Relaxed);
    }

    /// Read-only, by the device or BLKROSET on the whole disk (Linux
    /// get_disk_ro)
    pub fn ro(&self) -> bool {
        self.ro || self.part0_ro.load(Ordering::Relaxed)
    }

    /// Its block devices, whole disk first (its `part_tbl`, under
    /// `open_mutex`)
    pub fn bdevs(&self) -> Vec<Arc<BlockDevice>> {
        let st = self.open_mutex.lock();
        st.part_tbl.iter().flatten().cloned().collect()
    }

    pub fn devt(&self) -> DevId {
        DevId::new(self.major, self.first_minor)
    }
}

/// The whole disk or one partition (Linux struct block_device)
pub struct BlockDevice {
    pub disk: Arc<Disk>,
    /// 0 = the whole disk
    pub partno: u16,
    /// First sector on the disk
    pub start: u64,
    /// A partition's size in sectors, fixed at creation (the whole
    /// disk's is `Disk.capacity`)
    nr_sects: u64,
    pub dev: DevId,
    pub name: String,
    /// Partition UUID (GPT GUID `%pUl` or MBR `{sig:08x}-{partno:02x}`), if any.
    pub part_uuid: Option<String>,
    /// GPT partition volume name (`PARTNAME`), if any.
    pub part_volname: Option<String>,
    /// Removed (hot unplug or partition rescan): I/O fails
    dead: AtomicBool,
    /// A partition's BLKROSET flag (Linux BD_READ_ONLY; the whole
    /// disk's is `Disk::part0_ro`): a lone flag, read lock-free by
    /// every write, as Linux's atomic bd_flags
    read_only: AtomicBool,
    /// A write to it while read-only was reported (Linux BD_RO_WARNED)
    ro_warned: AtomicBool,
    /// The device's inode in the bdev pseudo filesystem: its page cache
    /// (Linux bd_mapping) serves device-node I/O and filesystem metadata
    pub bd_inode: crate::fs::InodeRef,
    /// Its device in the block class (Linux bd_device); weak: the
    /// device's data is this block device, and the class keeps it
    /// while registered
    pub kdev: spin::Once<alloc::sync::Weak<crate::base::Device>>,
}

impl BlockDevice {
    /// A block device of `disk`, its inode new on the bdev superblock
    /// and not yet hashed (Linux bdev_alloc); ENOMEM
    pub fn new(
        disk: Arc<Disk>,
        partno: u16,
        start: u64,
        nr_sects: u64,
        name: String,
    ) -> Result<Self, KernelError> {
        Self::new_with_meta(disk, partno, start, nr_sects, name, None, None)
    }

    /// Construct a `BlockDevice` with optional GPT/MBR partition metadata.
    pub fn new_with_meta(
        disk: Arc<Disk>,
        partno: u16,
        start: u64,
        nr_sects: u64,
        name: String,
        part_uuid: Option<String>,
        part_volname: Option<String>,
    ) -> Result<Self, KernelError> {
        let dev = DevId::new(disk.major, disk.first_minor + partno);
        let bd_inode = crate::fs::pageio::blkdev_ops::bdev_inode(dev, nr_sects << SECTOR_SHIFT)?;
        Ok(Self {
            disk,
            partno,
            start,
            nr_sects,
            dev,
            name,
            part_uuid,
            part_volname,
            dead: AtomicBool::new(false),
            read_only: AtomicBool::new(false),
            ro_warned: AtomicBool::new(false),
            bd_inode,
            kdev: spin::Once::new(),
        })
    }

    /// Size in sectors
    pub fn nr_sects(&self) -> u64 {
        if self.partno == 0 {
            self.disk.capacity()
        } else {
            self.nr_sects
        }
    }

    /// Size in bytes
    pub fn capacity(&self) -> u64 {
        self.nr_sects() << SECTOR_SHIFT
    }

    pub fn dev_id(&self) -> DevId {
        self.dev
    }

    pub fn logical_block_size(&self) -> u32 {
        self.disk.queue.limits.logical_block_size
    }

    pub fn physical_block_size(&self) -> u32 {
        self.disk.queue.limits.physical_block_size
    }

    /// Linux bdev_dma_alignment
    pub fn dma_alignment(&self) -> u32 {
        self.disk.queue.limits.dma_alignment
    }

    /// Linux bdev_io_min
    pub fn io_min(&self) -> u32 {
        self.disk.queue.limits.io_min()
    }

    /// Linux bdev_io_opt
    pub fn io_opt(&self) -> u32 {
        self.disk.queue.limits.io_opt()
    }

    /// Bytes from its start to the first naturally aligned physical
    /// block (Linux bdev_alignment_offset; hk stacks no queues, so no
    /// misalignment: never -1)
    pub fn alignment_offset(&self) -> u32 {
        let l = &self.disk.queue.limits;
        if self.partno == 0 {
            l.alignment_offset()
        } else {
            l.alignment_offset_at(self.start)
        }
    }

    /// Read-only: its own BLKROSET flag or the disk's (Linux
    /// bdev_read_only)
    pub fn ro(&self) -> bool {
        self.ro_flag().load(Ordering::Relaxed) || self.disk.ro()
    }

    /// Its BLKROSET flag (Linux BD_READ_ONLY)
    fn ro_flag(&self) -> &AtomicBool {
        if self.partno == 0 {
            &self.disk.part0_ro
        } else {
            &self.read_only
        }
    }

    /// BLKROSET (Linux blkdev_roset): set or clear its read-only flag;
    /// writes check it as they start
    pub fn set_ro(&self, ro: bool) {
        self.ro_flag().store(ro, Ordering::Relaxed);
    }

    /// Soft block size (Linux block_size: 1 << the bdev inode's
    /// i_blkbits; BLKBSZGET)
    pub fn block_size(&self) -> u32 {
        self.bd_inode.blocksize()
    }

    /// Initial soft block size: the largest power of two up to a page
    /// that divides the size (Linux set_init_blocksize), at the first
    /// open under `open_mutex`
    fn init_block_size(&self) {
        let size = self.capacity();
        let mut bs = u64::from(self.logical_block_size());
        while bs < PAGE as u64 && size & bs == 0 {
            bs <<= 1;
        }
        self.bd_inode.set_blkbits(bs.trailing_zeros());
    }

    pub fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Acquire)
    }

    pub fn mark_dead(&self) {
        self.dead.store(true, Ordering::Release);
    }

    /// Open the device (Linux bdev_open): with a `holder`, for its
    /// exclusive use (EBUSY if another holder has it)
    pub fn open(&self, holder: Option<Holder>) -> Result<(), KernelError> {
        if let Some(h) = holder {
            claim::prepare(self, h)?;
        }
        let r = self.open_locked(holder);
        if r.is_err()
            && let Some(h) = holder
        {
            claim::abort(self, h);
        }
        r
    }

    /// `open` under `open_mutex`, the claim prepared (Linux
    /// blkdev_get_whole/_part, bd_finish_claiming)
    fn open_locked(&self, holder: Option<Holder>) -> Result<(), KernelError> {
        // Dropped after the mutex if the first open fails
        let _mod_ref;
        let mut st = self.disk.open_mutex.lock();
        // Checked under open_mutex: a rescan or removal that replaced
        // this device (it holds the mutex) is seen, so an open never
        // binds to a removed partition
        if self.is_dead() {
            return Err(KernelError::NoDeviceOrAddress);
        }
        if st.total_openers == 0
            && let Some(m) = self.disk.owner.get()
        {
            let mref = crate::module::try_module_get(m).ok_or(KernelError::NoDeviceOrAddress)?;
            st.mod_ref = Some(mref);
        }
        if st.total_openers == 0 {
            let r = super::genhd::check_media(&mut st, &self.disk);
            // Another medium's partitions are not this one
            let gone = self.is_dead().then_some(KernelError::NoDeviceOrAddress);
            if let Some(e) = r.err().or(gone) {
                _mod_ref = st.mod_ref.take();
                return Err(e);
            }
        }
        st.total_openers += 1;
        let idx = usize::from(self.partno);
        let prev = st.part_openers[idx];
        st.part_openers[idx] = prev + 1;
        if prev == 0 {
            self.init_block_size();
            if self.partno != 0 {
                st.open_partitions += 1;
            }
        }
        if let Some(h) = holder {
            claim::finish(self, h);
        }
        Ok(())
    }

    /// Open the device for the kernel (a mount, active swap, BLKBSZSET;
    /// Linux bdev_file_open_by_dev): counted like an open file, so a
    /// rescan sees the partition in use, and claimed by `holder`, until
    /// the handle is dropped
    pub fn open_handle(
        self: &Arc<Self>,
        holder: Option<Holder>,
    ) -> Result<BdevHandle, KernelError> {
        self.open(holder)?;
        Ok(BdevHandle {
            bdev: self.clone(),
            holder,
        })
    }

    /// An opener is done (Linux bdev_release): its claim ends; the last
    /// opener writes the cache back and drops it (Linux
    /// blkdev_put_whole -> blkdev_flush_mapping: sync_blockdev +
    /// kill_bdev), under open_mutex, so the next opener reads the disk
    pub fn release(&self, holder: Option<Holder>) {
        let released_mod = {
            let mut st = self.disk.open_mutex.lock();
            if let Some(h) = holder {
                claim::end(self, h);
            }
            let idx = usize::from(self.partno);
            let prev = st.part_openers[idx];
            st.part_openers[idx] = prev.saturating_sub(1);
            if prev == 1 {
                let _ = sync_blockdev(self);
                kill_bdev(self);
                if self.partno != 0 {
                    st.open_partitions -= 1;
                }
            }
            st.total_openers = st.total_openers.saturating_sub(1);
            if st.total_openers == 0 {
                st.mod_ref.take()
            } else {
                None
            }
        };
        drop(released_mod);
    }
}

/// A kernel open of a block device (`BlockDevice::open_handle`; Linux
/// a bdev file, its holder in private_data)
pub struct BdevHandle {
    bdev: Arc<BlockDevice>,
    holder: Option<Holder>,
}

impl BdevHandle {
    pub fn bdev(&self) -> &Arc<BlockDevice> {
        &self.bdev
    }

    /// Its exclusive claim's holder, if it has one
    pub fn holder(&self) -> Option<Holder> {
        self.holder
    }
}

impl core::ops::Deref for BdevHandle {
    type Target = BlockDevice;
    fn deref(&self) -> &BlockDevice {
        &self.bdev
    }
}

impl Drop for BdevHandle {
    fn drop(&mut self) {
        // Host tests make superblocks but never open devices (and
        // cannot sleep on open_mutex)
        #[cfg(not(test))]
        self.bdev.release(self.holder);
    }
}

// ============================================================================
// Lookup (Linux block/bdev.c: blockdev_superblock, bdev_add)
// ============================================================================

/// The inode-cache key of a block device's inode: its device number
/// (Linux bdev_add: i_ino = dev)
fn bdev_hash(dev: DevId) -> u64 {
    u64::from(dev.encode())
}

/// Make `bdev` reachable, under its disk's `open_mutex` (`st`): its
/// slot in the disk's `part_tbl`, then its inode hashed on the bdev
/// superblock by number (Linux the part_tbl insert, then bdev_add);
/// EEXIST for a taken slot
pub(super) fn bdev_add(st: &mut OpenState, bdev: &Arc<BlockDevice>) -> Result<(), KernelError> {
    let slot = st
        .part_tbl
        .get_mut(usize::from(bdev.partno))
        .ok_or(KernelError::InvalidArgument)?;
    if slot.is_some() {
        return Err(KernelError::AlreadyExists);
    }
    // The device's inode does I/O on this device only (never a later
    // one with the same number)
    bdev.bd_inode
        .set_private(try_arc(crate::fs::pageio::blkdev_ops::BdevOwner(
            Arc::downgrade(bdev),
        ))?);
    *slot = Some(bdev.clone());
    crate::fs::icache::insert_inode_hash(&bdev.bd_inode, bdev_hash(bdev.dev));
    Ok(())
}

/// Remove partition `partno` (0: the whole disk) under its disk's
/// `open_mutex` (`st`): lookups miss it, I/O on it fails from now on,
/// and its page cache goes without writeback, unmapped from every
/// mapping (Linux delete_partition / del_gendisk: the part_tbl erase,
/// remove_inode_hash, bdev_mark_dead and kill_bdev). Sleeps.
pub(super) fn bdev_del(st: &mut OpenState, partno: u16) -> Option<Arc<BlockDevice>> {
    let b = st.part_tbl.get_mut(usize::from(partno))?.take()?;
    crate::fs::icache::remove_inode_hash(&b.bd_inode);
    b.mark_dead();
    crate::mm::filemap::unmap_mapping_range(b.bd_inode.i_mapping(), 0);
    kill_bdev(&b);
    Some(b)
}

/// The block device `dev` (Linux blkdev_get_no_open: ilookup of its
/// inode on blockdev_superblock); None if no disk has it
pub fn get_blkdev(dev: DevId) -> Option<Arc<BlockDevice>> {
    let sb = crate::fs::pseudo::BDEV.sb().ok()?;
    let inode = crate::fs::icache::ilookup5(&sb, bdev_hash(dev), &|i| i.rdev == dev)?;
    crate::fs::pageio::blkdev_ops::inode_owner(&inode)
}

/// `f` on each block device's inode (Linux: blockdev_superblock's
/// s_inodes), with no lock held
fn for_each_bdev_inode(mut f: impl FnMut(&crate::fs::InodeRef)) {
    let Ok(sb) = crate::fs::pseudo::BDEV.sb() else {
        return;
    };
    crate::fs::inode::for_each_sb_inode(&sb, &mut |i| {
        f(i);
        true
    });
}

/// `f` on each block device a disk has, with no lock held, in no order
pub(super) fn for_each_bdev(mut f: impl FnMut(&Arc<BlockDevice>)) {
    for_each_bdev_inode(|i| {
        if let Some(b) = crate::fs::pageio::blkdev_ops::inode_owner(i)
            && !b.is_dead()
        {
            f(&b);
        }
    });
}

/// Pages in every block device's cache (Linux nr_blockdev_pages:
/// meminfo's Buffers)
pub fn nr_blockdev_pages() -> u64 {
    let mut n = 0;
    for_each_bdev_inode(|i| n += i.i_mapping().nrpages());
    n
}

/// Forget a disk's writeback state (Linux del_gendisk, with genhd)
pub(super) fn disk_release(disk: &Disk) {
    bdi_unregister(&disk.bdi);
}

// ============================================================================
// Submission
// ============================================================================

/// Submit `bio` for `bdev` (Linux submit_bio): checked against the end
/// of the device, remapped to the disk; completes through `end_io`. The
/// caller keeps `bdev` (so its disk and queue) until then.
pub fn submit_bio(bdev: &BlockDevice, mut bio: Box<Bio>) {
    use crate::mm::vmstat::{Event, count};
    match bio.op {
        BioOp::Read => count(Event::PgPgIn, bio.sectors()),
        BioOp::Write => count(Event::PgPgOut, bio.sectors()),
        _ => {}
    }
    // A removed disk's I/O fails with EIO (Linux bio_queue_enter on a
    // dead disk: bio_io_error)
    if bdev.is_dead() {
        return bio_io_error(bio, KernelError::Io);
    }
    if bio.op != BioOp::Flush {
        let end = bio.sector.checked_add(bio.sectors());
        if end.is_none_or(|e| e > bdev.nr_sects()) {
            return bio_io_error(bio, KernelError::Io);
        }
        bio.sector += bdev.start;
    }
    bio_check_ro(bdev, &bio);
    bdev.disk.queue.submit(bio);
}

/// A write to a read-only device is reported once, then goes ahead
/// (Linux bio_check_ro): pages dirtied before BLKROSET are written back
fn bio_check_ro(bdev: &BlockDevice, bio: &Bio) {
    if bio.op != BioOp::Write || !bdev.ro() {
        return;
    }
    if !bdev.ro_warned.swap(true, Ordering::Relaxed) {
        crate::printkln!("Trying to write to read-only block-device {}", bdev.name);
    }
}

/// What `submit_bio_wait` waits on; lives on the waiter's stack
struct Waiter {
    done: Completion,
    bio: AtomicPtr<Bio>,
}

struct WaitEndIo;

impl BioRefCb<Waiter> for WaitEndIo {
    /// `end_io` of `submit_bio_wait`: hand the bio back, then wake (hardirq
    /// safe; after `complete` the waiter may return, so nothing follows)
    fn complete(bio: Box<Bio>, w: &Waiter) {
        w.bio.store(Box::into_raw(bio), Ordering::Release);
        w.done.complete();
    }
}

/// Submit and sleep until done (Linux submit_bio_wait); returns the bio
/// (its segments) and the result.
pub fn submit_bio_wait(
    bdev: &BlockDevice,
    mut bio: Box<Bio>,
) -> (Box<Bio>, Result<(), KernelError>) {
    let w = Waiter {
        done: Completion::new(),
        bio: AtomicPtr::new(core::ptr::null_mut()),
    };
    // SAFETY: `w` lives on this stack frame until `w.done.wait()` completes.
    bio.end_io = Some(unsafe { BioEndIo::from_ref::<WaitEndIo, Waiter>(&raw const w) });
    submit_bio(bdev, bio);
    w.done.wait();
    // SAFETY: `WaitEndIo` stored the owned `Box::into_raw(bio)` with
    // Release ordering before calling `w.done.complete()`, and `wait()`
    // synchronizes with it.
    let mut bio = unsafe { Box::from_raw(w.bio.load(Ordering::Acquire)) };
    bio.end_io = None;
    let st = bio.status;
    (bio, st)
}

// ============================================================================
// Synchronous I/O helpers (bounce through frames)
// ============================================================================

/// Frames of a bounce buffer, freed on drop
struct Bounce(Vec<u64>);

impl Bounce {
    fn new(len: usize) -> Result<Self, KernelError> {
        let n = len.div_ceil(PAGE);
        let mut b = Self(Vec::with_capacity(n));
        for _ in 0..n {
            b.0.push(
                crate::FRAME_ALLOCATOR
                    .alloc()
                    .ok_or(KernelError::OutOfMemory)?,
            );
        }
        Ok(b)
    }

    fn ptr(&self, off: usize) -> *mut u8 {
        // SAFETY: `self.0[off / PAGE]` is an owned physical frame mapped in
        // the kernel direct map, and `off % PAGE < PAGE` stays in bounds.
        unsafe { crate::arch::phys_to_virt(self.0[off / PAGE]).add(off % PAGE) }
    }

    fn copy_in(&self, src: &[u8]) {
        for (i, c) in src.chunks(PAGE).enumerate() {
            // SAFETY: `c.len() <= PAGE` and `self.0[i]` is a uniquely owned
            // page frame disjoint from `src`.
            unsafe { core::ptr::copy_nonoverlapping(c.as_ptr(), self.ptr(i * PAGE), c.len()) };
        }
    }

    fn copy_out(&self, dst: &mut [u8]) {
        for (i, c) in dst.chunks_mut(PAGE).enumerate() {
            // SAFETY: `c.len() <= PAGE` and `self.0[i]` is a uniquely owned
            // page frame disjoint from `dst`.
            unsafe { core::ptr::copy_nonoverlapping(self.ptr(i * PAGE), c.as_mut_ptr(), c.len()) };
        }
    }
}

impl Drop for Bounce {
    fn drop(&mut self) {
        for &f in &self.0 {
            crate::FRAME_ALLOCATOR.free(f);
        }
    }
}

/// Largest synchronous request in bytes (within the queue limits)
fn max_io(bdev: &BlockDevice) -> usize {
    let l = &bdev.disk.queue.limits;
    let by_segs = l.max_segments as usize * (l.max_segment_size as usize).min(PAGE);
    ((l.max_sectors as usize) << SECTOR_SHIFT)
        .min(by_segs)
        .min(64 * 1024)
}

/// Add `len` bytes of `frame` from `off` as segments of at most the
/// queue's segment size
fn add_frame(bio: &mut Bio, frame: u64, off: usize, len: usize, seg_max: usize) {
    let mut o = 0;
    while o < len {
        let n = (len - o).min(seg_max);
        bio.add_seg(frame, off + o, n);
        o += n;
    }
}

/// Read or write `buf` (a multiple of 512 bytes) at `sector` of `bdev`,
/// synchronously, through bounce frames
pub fn bdev_rw(
    bdev: &BlockDevice,
    op: BioOp,
    sector: u64,
    buf: &mut [u8],
) -> Result<(), KernelError> {
    if !buf.len().is_multiple_of(SECTOR_SIZE as usize) {
        return Err(KernelError::InvalidArgument);
    }
    let chunk = max_io(bdev);
    let seg_max = bdev.disk.queue.limits.max_segment_size as usize;
    for (i, part) in buf.chunks_mut(chunk).enumerate() {
        let bounce = Bounce::new(part.len())?;
        if op == BioOp::Write {
            bounce.copy_in(part);
        }
        let s = sector + ((i * chunk) as u64 >> SECTOR_SHIFT);
        let mut bio = Bio::new(op, s);
        for (k, &f) in bounce.0.iter().enumerate() {
            let len = (part.len() - k * PAGE).min(PAGE);
            add_frame(&mut bio, f, 0, len, seg_max);
        }
        submit_bio_wait(bdev, bio).1?;
        if op == BioOp::Read {
            bounce.copy_out(part);
        }
    }
    Ok(())
}

/// Read or write one page frame at `sector` (zero-copy; a page past the
/// end of the device is cut short, its tail zeroed on reads)
pub fn bdev_rw_frame(
    bdev: &BlockDevice,
    op: BioOp,
    sector: u64,
    frame: u64,
) -> Result<(), KernelError> {
    let left = bdev.nr_sects().saturating_sub(sector) << SECTOR_SHIFT;
    let len = (PAGE as u64).min(left) as usize;
    if len == 0 {
        return Err(KernelError::Io);
    }
    if len < PAGE && op == BioOp::Read {
        // SAFETY: `frame` is a whole direct-mapped page frame the caller
        // holds for this I/O (a locked page-cache or swap-cache page), the
        // same frame the bios below hand the device to fill by DMA; the
        // CPU zeroes the part past the device's end, `len..PAGE`, inside it
        unsafe { core::ptr::write_bytes(crate::arch::phys_to_virt(frame).add(len), 0, PAGE - len) };
    }
    // One bio per piece the queue limits allow (segments of at most
    // max_segment_size, at most max_segments of them)
    let seg_max = bdev.disk.queue.limits.max_segment_size as usize;
    let chunk = max_io(bdev).min(PAGE);
    let mut off = 0;
    while off < len {
        let n = chunk.min(len - off);
        let mut bio = Bio::new(op, sector + (off as u64 >> SECTOR_SHIFT));
        add_frame(&mut bio, frame, off, n, seg_max);
        submit_bio_wait(bdev, bio).1?;
        off += n;
    }
    Ok(())
}

/// Read or write page `idx` of the device from/to `buf` (a page; the
/// part past the end of the device is skipped, zeroed on reads)
pub fn bdev_rw_page(
    bdev: &BlockDevice,
    op: BioOp,
    idx: u64,
    buf: &mut [u8],
) -> Result<(), KernelError> {
    let pos = idx * PAGE as u64;
    let len = (buf.len() as u64).min(bdev.capacity().saturating_sub(pos)) as usize;
    if len == 0 {
        return Err(KernelError::Io);
    }
    if op == BioOp::Read {
        buf[len..].fill(0);
    }
    bdev_rw_bytes(bdev, op, pos, &mut buf[..len])
}

/// Read or write `buf` at byte offset `pos`, any alignment: the I/O is
/// in logical blocks (a 4Kn disk takes no 512-byte request), a partial
/// block read first, then rewritten
pub fn bdev_rw_bytes(
    bdev: &BlockDevice,
    op: BioOp,
    pos: u64,
    buf: &mut [u8],
) -> Result<(), KernelError> {
    let lbs = (bdev.logical_block_size() as usize).max(SECTOR_SIZE as usize);
    let head = pos as usize % lbs;
    let start = pos - head as u64;
    let first = start / SECTOR_SIZE;
    if head == 0 && buf.len().is_multiple_of(lbs) {
        return bdev_rw(bdev, op, first, buf);
    }
    let span = (head + buf.len()).next_multiple_of(lbs);
    let mut tmp = alloc::vec![0u8; span];
    bdev_rw(bdev, BioOp::Read, first, &mut tmp)?;
    if op == BioOp::Read {
        buf.copy_from_slice(&tmp[head..head + buf.len()]);
        return Ok(());
    }
    tmp[head..head + buf.len()].copy_from_slice(buf);
    bdev_rw(bdev, BioOp::Write, first, &mut tmp)
}

/// Drop the device's whole cache, dirty or not (Linux kill_bdev: the
/// per-CPU buffer LRUs emptied, truncate_inode_pages from 0)
pub fn kill_bdev(bdev: &BlockDevice) {
    if bdev.bd_inode.i_mapping().nrpages() == 0 {
        return;
    }
    crate::fs::pageio::buffer::invalidate_bh_lrus();
    crate::mm::filemap::invalidate(&bdev.bd_inode);
}

/// Drop the device cache's clean, unused pages (Linux invalidate_bdev:
/// the buffer LRUs emptied first, then invalidate_mapping_pages)
pub fn invalidate_bdev(bdev: &BlockDevice) {
    if bdev.bd_inode.i_mapping().nrpages() == 0 {
        return;
    }
    crate::fs::pageio::buffer::invalidate_bh_lrus();
    crate::mm::swap::lru::lru_add_drain_all();
    crate::mm::filemap::invalidate_clean(&bdev.bd_inode, 0, u64::MAX);
}

/// A soft block size the device takes (Linux bdev_validate_blocksize:
/// blk_validate_block_size and at least the logical block size)
fn validate_blocksize(bdev: &BlockDevice, size: i32) -> Result<(), KernelError> {
    let ok = (512..=BLK_MAX_BLOCK_SIZE).contains(&size)
        && (size as u32).is_power_of_two()
        && size as u32 >= bdev.logical_block_size();
    if ok {
        Ok(())
    } else {
        Err(KernelError::InvalidArgument)
    }
}

/// Change the soft block size of a device its caller holds
/// exclusively (`holder`; EINVAL without: Linux set_blocksize, the
/// bdev file's private_data), so no filesystem or other exclusive user
/// has its cache in use: its cache is written back and dropped first, under the
/// bdev inode's i_rwsem held for writing, which the device file's
/// buffered reads and writes hold shared, and its mapping's
/// invalidate_lock held for writing, which a read or fault filling a
/// page holds shared (Linux), so none of them runs on the old geometry
/// meanwhile.
pub fn set_blocksize(
    bdev: &BlockDevice,
    holder: Option<Holder>,
    size: i32,
) -> Result<(), KernelError> {
    validate_blocksize(bdev, size)?;
    if holder.is_none() {
        return Err(KernelError::InvalidArgument);
    }
    let bits = (size as u32).trailing_zeros();
    let inode = &bdev.bd_inode;
    if inode.blkbits() != bits {
        let _g = inode.lock();
        let _inv = inode.i_mapping().invalidate_lock.write();
        let _ = sync_blockdev(bdev);
        kill_bdev(bdev);
        inode.set_blkbits(bits);
    }
    Ok(())
}

/// Set a device filesystem's block size and its device's (Linux
/// sb_set_blocksize, at mount: set_blocksize on s_bdev_file, which the
/// superblock claims): the new size, or 0 if the device does not take it
pub fn sb_set_blocksize(sb: &crate::fs::superblock::SuperBlock, size: u32) -> u32 {
    let Some(bdev) = sb.bdev() else {
        return 0;
    };
    let Ok(n) = i32::try_from(size) else {
        return 0;
    };
    if set_blocksize(bdev, Some(sb.bdev_holder()), n).is_err() {
        return 0;
    }
    sb.set_s_blocksize(size);
    size
}

/// `sb_set_blocksize` with at least the device's logical block size
/// (Linux sb_min_blocksize)
pub fn sb_min_blocksize(sb: &crate::fs::superblock::SuperBlock, size: u32) -> u32 {
    let min = sb.bdev().map_or(size, |b| b.logical_block_size());
    sb_set_blocksize(sb, size.max(min))
}

/// Write the device's dirty cache pages and wait (Linux sync_blockdev)
pub fn sync_blockdev(bdev: &BlockDevice) -> Result<(), KernelError> {
    crate::mm::filemap::write_and_wait(&bdev.bd_inode)
}

/// Write back every block device's cache (sync(2): Linux sync_bdevs),
/// one at a time with no lock held
pub fn sync_bdevs() {
    for_each_bdev_inode(|i| {
        if i.i_mapping().nrpages() != 0 {
            let _ = crate::mm::filemap::write_and_wait(i);
        }
    });
}

/// Flush the disk's volatile write cache (Linux blkdev_issue_flush)
pub fn blkdev_issue_flush(bdev: &BlockDevice) -> Result<(), KernelError> {
    submit_bio_wait(bdev, Bio::new(BioOp::Flush, 0)).1
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::spin::Mutex;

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

    /// A bio-based driver that logs each bio's operation and flags, and
    /// fails the ones in `fail`
    struct LogDrv {
        log: Mutex<Vec<(BioOp, BioFlags)>>,
        fail: Vec<BioOp>,
    }

    impl BlockDriver for LogDrv {
        fn submit_bio(&self, mut bio: Box<Bio>) {
            self.log.lock().push((bio.op, bio.flags));
            if self.fail.contains(&bio.op) {
                bio.status = Err(KernelError::Io);
            }
            bio_endio(bio);
        }
    }

    /// The owner's view of a completion: (calls, last status)
    static DONE: Mutex<(u32, Option<Result<(), KernelError>>)> = Mutex::new((0, None));

    struct OwnerDone;

    impl BioU64Cb for OwnerDone {
        fn complete(bio: Box<Bio>, tag: u64) {
            assert_eq!(tag, 77);
            let mut d = DONE.lock();
            d.0 += 1;
            d.1 = Some(bio.status);
        }
    }

    /// One FUA write through a queue: what the driver saw and what the
    /// owner got
    fn fua_write(
        cache: WriteCache,
        fail: Vec<BioOp>,
    ) -> (
        Vec<(BioOp, BioFlags)>,
        (u32, Option<Result<(), KernelError>>),
    ) {
        let drv = Arc::new(LogDrv {
            log: Mutex::new(Vec::new()),
            fail,
        });
        let q = RequestQueue::new_bio(drv.clone(), QueueLimits::default(), cache);
        *DONE.lock() = (0, None);
        let mut b = Bio::new(BioOp::Write, 8);
        b.flags = BioFlags::FUA;
        b.end_io = Some(BioEndIo::from_u64::<OwnerDone>(77));
        q.submit(b);
        let log = drv.log.lock().clone();
        (log, *DONE.lock())
    }

    #[test]
    fn fua_becomes_postflush() {
        let w = (BioOp::Write, BioFlags::empty());
        let f = (BioOp::Flush, BioFlags::empty());
        // A cache without FUA: the write, then a flush, then the owner
        let (log, done) = fua_write(WriteCache::Back, Vec::new());
        assert_eq!(log, [w, f]);
        assert_eq!(done, (1, Some(Ok(()))));
        // No cache: FUA means nothing
        let (log, done) = fua_write(WriteCache::Through, Vec::new());
        assert_eq!(log, [w]);
        assert_eq!(done, (1, Some(Ok(()))));
        // A cache with FUA: the driver gets it
        let (log, done) = fua_write(WriteCache::BackFua, Vec::new());
        assert_eq!(log, [(BioOp::Write, BioFlags::FUA)]);
        assert_eq!(done, (1, Some(Ok(()))));
        // A failed write is not flushed; a failed flush fails the write
        let (log, done) = fua_write(WriteCache::Back, alloc::vec![BioOp::Write]);
        assert_eq!(log, [w]);
        assert_eq!(done, (1, Some(Err(KernelError::Io))));
        let (log, done) = fua_write(WriteCache::Back, alloc::vec![BioOp::Flush]);
        assert_eq!(log, [w, f]);
        assert_eq!(done, (1, Some(Err(KernelError::Io))));
    }

    /// A bio-based driver that logs each bio and holds it for the test
    /// to end
    struct HoldDrv {
        held: Mutex<Vec<Box<Bio>>>,
        log: Mutex<Vec<BioOp>>,
    }

    impl BlockDriver for HoldDrv {
        fn submit_bio(&self, bio: Box<Bio>) {
            self.log.lock().push(bio.op);
            self.held.lock().push(bio);
        }
    }

    static OWNED: Mutex<Vec<u64>> = Mutex::new(Vec::new());

    fn owner_seen(bio: Box<Bio>) {
        assert!(bio.status.is_ok());
        OWNED.lock().push(bio.sector);
    }

    #[test]
    fn postflushes_coalesce() {
        let drv = Arc::new(HoldDrv {
            held: Mutex::new(Vec::new()),
            log: Mutex::new(Vec::new()),
        });
        let q = RequestQueue::new_bio(drv.clone(), QueueLimits::default(), WriteCache::Back);
        let write = |sector| {
            let mut b = Bio::new(BioOp::Write, sector);
            b.flags = BioFlags::FUA;
            b.end_io = Some(BioEndIo::from_fn(owner_seen));
            q.submit(b);
        };
        // End the held bio for `sector` (a flush is at sector 0)
        let end = |sector: u64| {
            let b = {
                let mut h = drv.held.lock();
                let i = h.iter().position(|b| b.sector == sector).unwrap();
                h.remove(i)
            };
            bio_endio(b);
        };
        let (w, f) = (BioOp::Write, BioOp::Flush);
        write(8);
        write(16);
        end(8);
        // 16's data is in flight: 8 waits to share its flush
        assert_eq!(*drv.log.lock(), [w, w]);
        end(16);
        assert_eq!(*drv.log.lock(), [w, w, f]);
        // One flush at a time: 24 waits for the next
        write(24);
        end(24);
        assert_eq!(*drv.log.lock(), [w, w, f, w]);
        end(0);
        assert_eq!(*OWNED.lock(), [8, 16]);
        assert_eq!(*drv.log.lock(), [w, w, f, w, f]);
        end(0);
        assert_eq!(*OWNED.lock(), [8, 16, 24]);
        assert!(drv.held.lock().is_empty());
    }

    #[test]
    fn segments_split_at_seg_max() {
        let mut b = bio(0);
        add_frame(&mut b, 0x1000, 0, 4096, 1536);
        let lens: Vec<usize> = b.segs.iter().map(|s| s.len).collect();
        assert_eq!(lens, [1536, 1536, 1024]);
        assert_eq!(b.sectors(), 8);
    }

    /// io_opt rounds down to the physical block, alignment_offset stays
    /// within one; a partition's offset counts from its start (Linux
    /// blk_validate_limits, queue_limit_alignment_offset)
    #[test]
    fn topology() {
        let l = QueueLimits {
            physical_block_size: 4096,
            io_opt: 3 * 4096 + 512,
            alignment_offset: 4096 + 3584,
            ..QueueLimits::default()
        };
        assert_eq!(l.io_opt(), 3 * 4096);
        assert_eq!(l.io_min(), 4096);
        assert_eq!(l.alignment_offset(), 3584);
        // 7 sectors in: the next aligned block is one sector further
        assert_eq!(l.alignment_offset_at(0), 3584);
        assert_eq!(l.alignment_offset_at(7), 0);
        assert_eq!(l.alignment_offset_at(8), 3584);
        assert_eq!(QueueLimits::default().alignment_offset_at(198656), 0);
    }

    /// struct hd_geometry: heads, sectors, cylinders, padding, start
    #[test]
    fn hd_geometry_layout() {
        let g = HdGeometry {
            heads: 16,
            sectors: 63,
            cylinders: 0x0102,
            start: 198656,
        };
        let u = g.to_user();
        let b = crate::util::pod::IntoBytes::as_bytes(&u);
        assert_eq!(b[..4], [16, 63, 0x02, 0x01]);
        assert_eq!(b[4..8], [0; 4]);
        assert_eq!(b[8..], 198656u64.to_le_bytes());
    }
}
