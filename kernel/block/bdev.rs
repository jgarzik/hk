//! Block devices (`BlockDevice`), handles, submission, sync I/O, and block-size management
//!
//! Linux reference: `block/bdev.c`, `block/blk-core.c`.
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
//!   bdev pseudo superblock (`fs::filesystems::pseudo::BDEV`, Linux
//!   blockdev_superblock), hashed in the inode cache by dev_t (Linux
//!   bdev_add, blkdev_get_no_open's ilookup), and walked through its
//!   `s_inodes`.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use crate::fs::chardev::DevId;
use crate::sync::completion::Completion;
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;

use super::bio::{Bio, BioEndIo, BioOp, BioRefCb, SECTOR_SHIFT, SECTOR_SIZE, bio_io_error};
use super::claim::{self, Holder};
use super::gendisk::{Disk, OpenState};
use super::queue::WriteCache;

/// Largest soft block size (Linux BLK_MAX_BLOCK_SIZE: 64K since 6.15
/// with CONFIG_TRANSPARENT_HUGEPAGE)
const BLK_MAX_BLOCK_SIZE: i32 = 64 * 1024;
const PAGE: usize = 4096;

/// What a removable disk has in it now
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Medium {
    /// Its size in 512-byte sectors
    pub sectors: u64,
    pub cache: WriteCache,
}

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
        Self::new_with_meta(disk, partno, start, nr_sects, name, None)
    }

    /// Construct a `BlockDevice` with optional GPT/MBR partition metadata.
    pub fn new_with_meta(
        disk: Arc<Disk>,
        partno: u16,
        start: u64,
        nr_sects: u64,
        name: String,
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
    crate::mm::cache::filemap::unmap_mapping_range(b.bd_inode.i_mapping(), 0);
    kill_bdev(&b);
    Some(b)
}

/// The block device `dev` (Linux blkdev_get_no_open: ilookup of its
/// inode on blockdev_superblock); None if no disk has it
pub fn get_blkdev(dev: DevId) -> Option<Arc<BlockDevice>> {
    let sb = crate::fs::filesystems::pseudo::BDEV.sb().ok()?;
    let inode = crate::fs::icache::ilookup5(&sb, bdev_hash(dev), &|i| i.rdev == dev)?;
    crate::fs::pageio::blkdev_ops::inode_owner(&inode)
}

/// `f` on each block device's inode (Linux: blockdev_superblock's
/// s_inodes), with no lock held
fn for_each_bdev_inode(mut f: impl FnMut(&crate::fs::InodeRef)) {
    let Ok(sb) = crate::fs::filesystems::pseudo::BDEV.sb() else {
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

// ============================================================================
// Submission
// ============================================================================

/// Submit `bio` for `bdev` (Linux submit_bio): checked against the end
/// of the device, remapped to the disk; completes through `end_io`. The
/// caller keeps `bdev` (so its disk and queue) until then.
pub fn submit_bio(bdev: &BlockDevice, mut bio: Box<Bio>) {
    use crate::mm::alloc::vmstat::{Event, count};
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
    crate::mm::cache::filemap::invalidate(&bdev.bd_inode);
}

/// Drop the device cache's clean, unused pages (Linux invalidate_bdev:
/// the buffer LRUs emptied first, then invalidate_mapping_pages)
pub fn invalidate_bdev(bdev: &BlockDevice) {
    if bdev.bd_inode.i_mapping().nrpages() == 0 {
        return;
    }
    crate::fs::pageio::buffer::invalidate_bh_lrus();
    crate::mm::reclaim::lru::lru_add_drain_all();
    crate::mm::cache::filemap::invalidate_clean(&bdev.bd_inode, 0, u64::MAX);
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
    crate::mm::cache::filemap::write_and_wait(&bdev.bd_inode)
}

/// Write back every block device's cache (sync(2): Linux sync_bdevs),
/// one at a time with no lock held
pub fn sync_bdevs() {
    for_each_bdev_inode(|i| {
        if i.i_mapping().nrpages() != 0 {
            let _ = crate::mm::cache::filemap::write_and_wait(i);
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

    #[test]
    fn segments_split_at_seg_max() {
        let mut b = Bio::new(BioOp::Read, 0);
        add_frame(&mut b, 0x1000, 0, 4096, 1536);
        let lens: Vec<usize> = b.segs.iter().map(|s| s.len).collect();
        assert_eq!(lens, [1536, 1536, 1024]);
        assert_eq!(b.sectors(), 8);
    }
}
