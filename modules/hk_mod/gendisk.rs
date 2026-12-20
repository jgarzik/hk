//! Safe bio-based block device (`gendisk`) wrappers for `.ko` modules.

use alloc::string::String;

use crate::dev::DeviceRef;
use crate::drv_abi::{
    HK_BIO_FLUSH, HK_BIO_READ, HK_BIO_WRITE, HkBio, HkBioList, HkBioSeg, HkBlkMq, HkDiskHandle,
    HkDiskOps, HkMqDiskCallbacks, HkMqOps, HkQueueLimits, WriteCache, hk_bio_endio, hk_bio_fua,
    hk_bio_list_push, hk_bio_op, hk_bio_rq_fill_segs, hk_bio_rq_nr_segs, hk_bio_rq_seg,
    hk_bio_sector, hk_bio_seg, hk_bio_seg_count, hk_bio_set_status, hk_blkmq_complete,
    hk_blkmq_create, hk_blkmq_free, hk_blkmq_poll_all, hk_blkmq_release, hk_disk_add,
    hk_disk_add_mq, hk_disk_del, hk_disk_name, hk_register_blkdev, hk_unregister_blkdev,
};
use crate::err::{ENOMEM, ModResult};
use crate::sync::ModuleOwner;

/// Fixed block major numbers.
pub mod major {
    pub const RAMDISK: u16 = 1;
    pub const SCSI_DISK: u16 = 8;
}

/// Default cap on a request's sectors (4 MiB, matches `BLK_DEF_MAX_SECTORS_CAP`).
pub const BLK_DEF_MAX_SECTORS_CAP: u32 = (4 << 20) >> SECTOR_SHIFT;

/// 512-byte sector shift.
pub const SECTOR_SHIFT: u32 = 9;

/// Block I/O operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BioOp {
    Read,
    Write,
    Flush,
}

/// One physical memory segment in a bio.
#[derive(Debug, Clone, Copy, Default)]
pub struct BioSeg {
    pub frame: u64,
    pub offset: usize,
    pub len: usize,
}

/// Owned handle to a kernel `Bio` handed to `submit_bio`. Must be completed
/// with [`finish`](Self::finish).
pub struct BioRef {
    raw: *mut HkBio,
}

// SAFETY: `Bio` ownership is transferred exclusively to the driver until `hk_bio_endio`.
unsafe impl Send for BioRef {}

impl BioRef {
    /// Wrap a kernel-provided `*mut HkBio` delivered to `submit_bio`.
    ///
    /// # Safety
    /// Caller transfers ownership of `raw` from `HkDiskOps::submit_bio`.
    pub const unsafe fn from_raw(raw: *mut HkBio) -> Self {
        Self { raw }
    }

    pub fn op(&self) -> BioOp {
        // SAFETY: `self.raw` is live until `finish`.
        match unsafe { hk_bio_op(self.raw) } {
            HK_BIO_READ => BioOp::Read,
            HK_BIO_WRITE => BioOp::Write,
            HK_BIO_FLUSH => BioOp::Flush,
            _ => BioOp::Read,
        }
    }

    /// A write that is to be on the medium when it ends: only for a disk
    /// with `WriteCache::BackFua`
    pub fn fua(&self) -> bool {
        // SAFETY: `self.raw` is live until `finish`.
        unsafe { hk_bio_fua(self.raw) }
    }

    pub fn sector(&self) -> u64 {
        // SAFETY: `self.raw` is live.
        unsafe { hk_bio_sector(self.raw) }
    }

    pub fn seg_count(&self) -> usize {
        // SAFETY: `self.raw` is live.
        unsafe { hk_bio_seg_count(self.raw) }
    }

    pub fn seg(&self, idx: usize) -> Option<BioSeg> {
        let mut frame = 0u64;
        let mut offset = 0usize;
        let mut len = 0usize;
        // SAFETY: `self.raw` is live; output pointers are writable locals.
        let ok =
            unsafe { hk_bio_seg(self.raw, idx, &raw mut frame, &raw mut offset, &raw mut len) };
        ok.then_some(BioSeg { frame, offset, len })
    }

    /// Total physical segments across this bio and any merged bios (`Bio::rq_nr_segs`).
    pub fn rq_nr_segs(&self) -> usize {
        // SAFETY: `self.raw` is live.
        unsafe { hk_bio_rq_nr_segs(self.raw) }
    }

    /// Segment `idx` across this bio and any merged bios (`Bio::rq_segs`).
    pub fn rq_seg(&self, idx: usize) -> Option<BioSeg> {
        let mut frame = 0u64;
        let mut offset = 0usize;
        let mut len = 0usize;
        // SAFETY: `self.raw` is live; output pointers are writable locals.
        let ok =
            unsafe { hk_bio_rq_seg(self.raw, idx, &raw mut frame, &raw mut offset, &raw mut len) };
        ok.then_some(BioSeg { frame, offset, len })
    }

    /// Fill `out` with up to `out.len()` segments of the merged request in one O(N) pass.
    pub fn rq_fill_segs(&self, out: &mut [HkBioSeg]) -> usize {
        if out.is_empty() {
            return 0;
        }
        // SAFETY: `self.raw` is live; `out` is writable for `out.len()` entries.
        unsafe { hk_bio_rq_fill_segs(self.raw, out.as_mut_ptr(), out.len()) }
    }

    /// Set completion status without ending the bio (used before pushing onto `HkBioList`).
    pub fn set_status(&mut self, res: ModResult<()>) {
        let errno = match res {
            Ok(()) => 0,
            Err(e) => e,
        };
        // SAFETY: `self.raw` is exclusively owned.
        unsafe { hk_bio_set_status(self.raw, errno) };
    }

    /// Release raw `*mut HkBio` ownership without running `Drop`.
    pub fn into_raw(self) -> *mut HkBio {
        let raw = self.raw;
        core::mem::forget(self);
        raw
    }

    /// Push this bio onto `list` inside `HkMqOps::complete`.
    ///
    /// # Safety
    /// `list` must be the `*mut HkBioList` passed to `HkMqOps::complete`.
    pub unsafe fn push_to_list(self, list: *mut HkBioList) {
        let raw = self.into_raw();
        // SAFETY: caller contract.
        unsafe { hk_bio_list_push(list, raw) };
    }

    /// Complete the bio (`bio_endio`). Pass `Ok(())` or `Err(neg_errno)`.
    pub fn finish(self, res: ModResult<()>) {
        let errno = match res {
            Ok(()) => 0,
            Err(e) => e,
        };
        let raw = self.raw;
        core::mem::forget(self);
        // SAFETY: transfers ownership of `raw` back to kernel `bio_endio`.
        unsafe { hk_bio_endio(raw, errno) };
    }
}

impl Drop for BioRef {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: failsafe completion with `-EIO` if caller forgot `finish`.
            unsafe { hk_bio_endio(self.raw, crate::err::EIO) };
        }
    }
}

/// Register block major `major` for `name` (returns allocated major).
pub fn register_blkdev(major: u16, name: &str) -> ModResult<u16> {
    // SAFETY: `name` is valid UTF-8.
    let rc = unsafe { hk_register_blkdev(major, name.as_ptr(), name.len()) };
    if rc < 0 { Err(rc) } else { Ok(rc as u16) }
}

/// Unregister block major `major` previously registered under `name`.
pub fn unregister_blkdev(major: u16, name: &str) {
    // SAFETY: `name` is valid UTF-8.
    unsafe { hk_unregister_blkdev(major, name.as_ptr(), name.len()) };
}

/// Owned handle to a kernel `BlkMq` queue set.
pub struct BlkMqHandle {
    raw: *mut HkBlkMq,
}

// SAFETY: `HkBlkMq` wraps an `Arc<BlkMq>` in the kernel.
unsafe impl Send for BlkMqHandle {}
// SAFETY: same as Send.
unsafe impl Sync for BlkMqHandle {}

impl BlkMqHandle {
    /// Create a `BlkMq` from `hw_ops` and optional `poll_ops`.
    ///
    /// # Safety
    /// All callbacks and contexts in `hw_ops`/`poll_ops` must be sound.
    pub unsafe fn create_raw(hw_ops: &[HkMqOps], poll_ops: &[HkMqOps]) -> ModResult<Self> {
        let mut err = ENOMEM;
        let poll_ptr = if poll_ops.is_empty() {
            core::ptr::null()
        } else {
            poll_ops.as_ptr()
        };
        // SAFETY: caller contract.
        let raw = unsafe {
            hk_blkmq_create(
                hw_ops.as_ptr(),
                hw_ops.len(),
                poll_ptr,
                poll_ops.len(),
                &raw mut err,
            )
        };
        if raw.is_null() {
            return Err(err);
        }
        Ok(Self { raw })
    }

    pub fn as_ptr(&self) -> *const HkBlkMq {
        self.raw
    }

    /// Reap completions on hardware queue `hctx_idx` (IRQ-safe).
    pub fn complete(&self, hctx_idx: usize) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_blkmq_complete(self.raw, hctx_idx) };
    }

    /// Reap completions on all hardware queues (INTx IRQ-safe).
    pub fn poll_all(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_blkmq_poll_all(self.raw) };
    }

    /// Detach and drop all queue contexts after `DiskRegistration::del` drained I/O.
    pub fn release(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_blkmq_release(self.raw) };
    }
}

impl Drop for BlkMqHandle {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` came from `hk_blkmq_create`.
            unsafe { hk_blkmq_free(self.raw) };
        }
    }
}

/// Format a Linux disk name (`sda`, `sdb`, ..., `sdaa`, ...).
pub fn disk_name(prefix: &str, index: u32) -> String {
    let mut buf = [0u8; 32];
    // SAFETY: `prefix` is valid UTF-8; `buf` is writable.
    let len = unsafe {
        hk_disk_name(
            prefix.as_ptr(),
            prefix.len(),
            index,
            buf.as_mut_ptr(),
            buf.len(),
        )
    };
    let n = len.min(buf.len());
    String::from(core::str::from_utf8(&buf[..n]).unwrap_or(""))
}

/// Registered gendisk handle; deletes the disk on `Drop` or explicit [`del`](Self::del).
pub struct DiskRegistration {
    raw: *mut HkDiskHandle,
}

// SAFETY: `HkDiskHandle` owns an `Arc<BlockDevice>` inside the kernel.
unsafe impl Send for DiskRegistration {}
// SAFETY: same as Send.
unsafe impl Sync for DiskRegistration {}

impl DiskRegistration {
    /// Add a bio-based gendisk.
    ///
    /// # Safety
    /// All callbacks in `ops` must be sound while the disk is registered.
    #[expect(clippy::too_many_arguments)]
    pub unsafe fn add_raw(
        major: u16,
        first_minor: u16,
        minors: u16,
        name: &str,
        sectors: u64,
        limits: HkQueueLimits,
        cache: WriteCache,
        read_only: bool,
        parent: Option<&DeviceRef>,
        owner: Option<&ModuleOwner>,
        ops: HkDiskOps,
    ) -> ModResult<Self> {
        let parent_ptr = parent.map_or(core::ptr::null(), DeviceRef::as_ptr);
        let owner_ptr = owner.map_or(core::ptr::null(), ModuleOwner::as_ptr);
        let mut err = ENOMEM;
        // SAFETY: caller contract.
        let raw = unsafe {
            hk_disk_add(
                major,
                first_minor,
                minors,
                name.as_ptr(),
                name.len(),
                sectors,
                &raw const limits,
                cache,
                read_only,
                parent_ptr,
                owner_ptr,
                &raw const ops,
                &raw mut err,
            )
        };
        if raw.is_null() {
            return Err(err);
        }
        Ok(Self { raw })
    }

    /// Add a blk-mq gendisk backed by `mq`.
    ///
    /// # Safety
    /// Any callbacks in `cbs` must be sound while the disk exists.
    #[expect(clippy::too_many_arguments)]
    pub unsafe fn add_mq_raw(
        major: u16,
        first_minor: u16,
        minors: u16,
        name: &str,
        sectors: u64,
        limits: HkQueueLimits,
        cache: WriteCache,
        read_only: bool,
        parent: Option<&DeviceRef>,
        owner: Option<&ModuleOwner>,
        mq: &BlkMqHandle,
        cbs: Option<HkMqDiskCallbacks>,
    ) -> ModResult<Self> {
        let parent_ptr = parent.map_or(core::ptr::null(), DeviceRef::as_ptr);
        let owner_ptr = owner.map_or(core::ptr::null(), ModuleOwner::as_ptr);
        let cbs_ptr = cbs.as_ref().map_or(core::ptr::null(), core::ptr::from_ref);
        let mut err = ENOMEM;
        // SAFETY: caller contract.
        let raw = unsafe {
            hk_disk_add_mq(
                major,
                first_minor,
                minors,
                name.as_ptr(),
                name.len(),
                sectors,
                &raw const limits,
                cache,
                read_only,
                parent_ptr,
                owner_ptr,
                mq.as_ptr(),
                cbs_ptr,
                &raw mut err,
            )
        };
        if raw.is_null() {
            return Err(err);
        }
        Ok(Self { raw })
    }

    /// Delete the gendisk and return the number of cached pages freed.
    pub fn del(mut self) -> u64 {
        let raw = core::mem::replace(&mut self.raw, core::ptr::null_mut());
        if raw.is_null() {
            return 0;
        }
        // SAFETY: `raw` came from `hk_disk_add`.
        unsafe { hk_disk_del(raw) }
    }
}

impl Drop for DiskRegistration {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` came from `hk_disk_add`.
            unsafe {
                let _ = hk_disk_del(self.raw);
            }
        }
    }
}
