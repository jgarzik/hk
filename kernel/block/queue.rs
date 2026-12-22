//! Block request queues, queue limits, write cache modes, and bio-based drivers
//!
//! Linux reference: `block/blk-core.c`, `block/blk-settings.c`.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};

use crate::sync::waitqueue::WaitQueue;
use crate::util::error::KernelError;

use super::bio::{Bio, BioFlags, BioOp, SECTOR_SHIFT, SECTOR_SIZE, bio_endio, bio_io_error};
use super::blk_mq::BlkMq;
use super::flush::{FlushQueue, flush_queues};

const PAGE: usize = 4096;

/// Default cap on a request's sectors when the device has none (Linux
/// BLK_DEF_MAX_SECTORS_CAP: 4 MiB)
#[expect(dead_code, reason = "Linux uapi constant")]
pub const BLK_DEF_MAX_SECTORS_CAP: u32 = (4 << 20) >> SECTOR_SHIFT;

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

/// Request queue of a disk (Linux struct request_queue)
pub struct RequestQueue {
    pub limits: QueueLimits,
    kind: QueueKind,
    /// A `WriteCache`: with one, flushes reach the driver, else they
    /// complete at once; FUA writes do if it takes them, else a flush
    /// follows them. Another medium may have another (`set_cache`)
    cache: AtomicU8,
    /// Post-flush state per hardware queue
    pub(super) fqs: Vec<FlushQueue>,
    /// Queue is draining for removal (Linux `QUEUE_FLAG_DYING`): bio-based
    /// queues and post-flush paths reject new submissions once set.
    pub(super) dying: AtomicBool,
    /// In-flight bio-based queue submissions (`q_usage_counter` for `Bio`
    /// queues so `del_gendisk` waits out active `submit_bio` calls).
    in_flight: AtomicUsize,
    /// Woken when `in_flight` or `fqs` drain to idle.
    pub(super) drain_wq: WaitQueue,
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
    pub(super) fn set_cache(&self, c: WriteCache) {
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
        self.fqs.iter().all(FlushQueue::is_idle)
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
    pub(super) fn submit(&self, mut bio: Box<Bio>) {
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

    pub(super) fn dispatch(&self, bio: Box<Bio>) {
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
