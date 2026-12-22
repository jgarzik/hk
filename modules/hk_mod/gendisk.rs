//! Safe bio-based and blk-mq block device (`gendisk`) wrappers for `.ko` modules.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;

use crate::dev::DeviceRef;
use crate::drv_abi::{
    BdevOpen, HK_BIO_FLUSH, HK_BIO_READ, HK_BIO_WRITE, HK_MQ_BUSY, HK_MQ_FAILED, HK_MQ_RESOURCE,
    HK_MQ_STARTED, HkBio, HkBioList, HkBioSeg, HkBlkMq, HkDiskHandle, HkDiskOps, HkHdGeometry,
    HkMqOps, HkQueueLimits, Medium, WriteCache, hk_bio_endio, hk_bio_fill_segs, hk_bio_fua,
    hk_bio_list_push, hk_bio_nr_segs, hk_bio_op, hk_bio_sector, hk_bio_seg, hk_bio_set_status,
    hk_blkmq_complete, hk_blkmq_create, hk_blkmq_free, hk_blkmq_poll_all, hk_blkmq_release,
    hk_disk_add, hk_disk_del, hk_disk_name, hk_register_blkdev, hk_unregister_blkdev,
};
use crate::err::{EINVAL, ENOMEM, ENOTTY, ModResult};
use crate::sync::ModuleOwner;
use crate::try_box;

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

    /// Total physical segments across this bio and any merged bios (`Bio::rq_nr_segs`).
    pub fn nr_segs(&self) -> usize {
        // SAFETY: `self.raw` is live.
        unsafe { hk_bio_nr_segs(self.raw) }
    }

    /// Segment `idx` across this bio and any merged bios (`Bio::rq_segs`).
    pub fn seg(&self, idx: usize) -> Option<BioSeg> {
        let mut frame = 0u64;
        let mut offset = 0usize;
        let mut len = 0usize;
        // SAFETY: `self.raw` is live; output pointers are writable locals.
        let ok =
            unsafe { hk_bio_seg(self.raw, idx, &raw mut frame, &raw mut offset, &raw mut len) };
        ok.then_some(BioSeg { frame, offset, len })
    }

    /// Fill `out` with up to `out.len()` physical segments (including merged bios)
    /// in a single O(N) pass.
    pub fn fill_segs(&self, out: &mut [HkBioSeg]) -> usize {
        if out.is_empty() {
            return 0;
        }
        // SAFETY: `self.raw` is live; `out` is writable for `out.len()` entries.
        unsafe { hk_bio_fill_segs(self.raw, out.as_mut_ptr(), out.len()) }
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

/// Borrowed completion list passed to [`MqOps::complete`].
pub struct BioListRef {
    raw: *mut HkBioList,
}

impl BioListRef {
    /// Wrap a kernel-provided `*mut HkBioList`.
    ///
    /// # Safety
    /// `raw` must be a live `*mut HkBioList` for the duration of `complete`.
    pub const unsafe fn from_raw(raw: *mut HkBioList) -> Self {
        Self { raw }
    }

    /// Push a completed bio (whose status was set with [`BioRef::set_status`]) onto this list.
    pub fn push(&mut self, bio: BioRef) {
        let raw = bio.into_raw();
        // SAFETY: `self.raw` is live; ownership of `raw` transfers to kernel `BioList`.
        unsafe { hk_bio_list_push(self.raw, raw) };
    }
}

/// Result of [`MqOps::queue_rq`] (mirrors kernel `block::blk_mq::Queued`).
pub enum MqQueued {
    /// Request accepted and submitted to hardware (driver retains ownership of the bio).
    Started,
    /// Queue temporarily full; returns the unconsumed bio to blk-mq.
    Busy(BioRef),
    /// Transient resource shortage; returns the unconsumed bio to blk-mq.
    Resource(BioRef),
    /// Permanent failure with negative Linux errno; returns the unconsumed bio to blk-mq.
    Failed(BioRef, i32),
}

/// Safe blk-mq hardware/poll queue operations implemented by `.ko` block drivers.
///
/// Each hardware queue is serialized by its kernel `hctx` `IrqSpinlock`, so
/// `&mut self` is sound and queues need only implement `Send + 'static`.
pub trait MqOps: Send + 'static {
    /// Maximum concurrent requests in flight on this hardware queue.
    fn depth(&self) -> usize;

    /// Attempt to queue `bio` on this hardware queue.
    fn queue_rq(&mut self, bio: BioRef) -> MqQueued;

    /// Ring the submission doorbell after a batch of `queue_rq` calls.
    fn commit(&mut self);

    /// Drain completed requests into `done` (IRQ-safe).
    fn complete(&mut self, done: &mut BioListRef);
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
    /// Create a `BlkMq` from `hw_queues` and optional `poll_queues` backed by safe [`MqOps`].
    pub fn create<Q: MqOps>(hw_queues: Vec<Q>, poll_queues: Vec<Q>) -> ModResult<Self> {
        /// # Safety
        /// Invoked under hctx `IrqSpinlock` with `ctx` = `Box<Q>`, owned `bio`, and writable `err_out`.
        unsafe extern "C" fn tramp_queue_rq<Q: MqOps>(
            ctx: *mut c_void,
            bio: *mut HkBio,
            err_out: *mut i32,
        ) -> i32 {
            // SAFETY: `ctx` points to exclusively locked `Box<Q>`.
            let q = unsafe { &mut *ctx.cast::<Q>() };
            // SAFETY: kernel transfers `bio` ownership for `queue_rq`.
            let bio_ref = unsafe { BioRef::from_raw(bio) };
            match q.queue_rq(bio_ref) {
                MqQueued::Started => HK_MQ_STARTED,
                MqQueued::Busy(b) => {
                    let _ = b.into_raw();
                    HK_MQ_BUSY
                }
                MqQueued::Resource(b) => {
                    let _ = b.into_raw();
                    HK_MQ_RESOURCE
                }
                MqQueued::Failed(b, e) => {
                    let _ = b.into_raw();
                    if !err_out.is_null() {
                        // SAFETY: `err_out` is writable per caller contract.
                        unsafe { *err_out = e };
                    }
                    HK_MQ_FAILED
                }
            }
        }

        /// # Safety
        /// Invoked under hctx `IrqSpinlock` with `ctx` = `Box<Q>`.
        unsafe extern "C" fn tramp_commit<Q: MqOps>(ctx: *mut c_void) {
            // SAFETY: `ctx` points to exclusively locked `Box<Q>`.
            unsafe { &mut *ctx.cast::<Q>() }.commit();
        }

        /// # Safety
        /// Invoked under hctx `IrqSpinlock` with `ctx` = `Box<Q>` and live `done`.
        unsafe extern "C" fn tramp_complete<Q: MqOps>(ctx: *mut c_void, done: *mut HkBioList) {
            // SAFETY: `ctx` points to exclusively locked `Box<Q>`.
            let q = unsafe { &mut *ctx.cast::<Q>() };
            // SAFETY: `done` is live for the duration of `complete`.
            let mut list = unsafe { BioListRef::from_raw(done) };
            q.complete(&mut list);
        }

        /// # Safety
        /// Invoked once when `ModMqOps` drops with `ctx` from `Box::into_raw(Q)`.
        unsafe extern "C" fn tramp_drop_ctx<Q: MqOps>(ctx: *mut c_void) {
            if !ctx.is_null() {
                // SAFETY: matches `Box::into_raw` below.
                unsafe { drop(Box::from_raw(ctx.cast::<Q>())) };
            }
        }

        if hw_queues.is_empty() {
            return Err(EINVAL);
        }

        let mut hw_ops: Vec<HkMqOps> = Vec::new();
        let mut poll_ops: Vec<HkMqOps> = Vec::new();
        hw_ops
            .try_reserve_exact(hw_queues.len())
            .map_err(|_| ENOMEM)?;
        poll_ops
            .try_reserve_exact(poll_queues.len())
            .map_err(|_| ENOMEM)?;

        let drop_partial = |hw: &mut Vec<HkMqOps>, poll: &mut Vec<HkMqOps>| {
            for op in hw.drain(..).chain(poll.drain(..)) {
                // SAFETY: `op.ctx` came from `Box::into_raw(Q)` below.
                unsafe { tramp_drop_ctx::<Q>(op.ctx) };
            }
        };

        for q in hw_queues {
            let depth = q.depth();
            let boxed = match try_box(q) {
                Ok(b) => b,
                Err(e) => {
                    drop_partial(&mut hw_ops, &mut poll_ops);
                    return Err(e);
                }
            };
            hw_ops.push(HkMqOps {
                ctx: Box::into_raw(boxed).cast::<c_void>(),
                queue_rq: tramp_queue_rq::<Q>,
                commit: tramp_commit::<Q>,
                complete: tramp_complete::<Q>,
                depth,
                drop_ctx: Some(tramp_drop_ctx::<Q>),
            });
        }
        for q in poll_queues {
            let depth = q.depth();
            let boxed = match try_box(q) {
                Ok(b) => b,
                Err(e) => {
                    drop_partial(&mut hw_ops, &mut poll_ops);
                    return Err(e);
                }
            };
            poll_ops.push(HkMqOps {
                ctx: Box::into_raw(boxed).cast::<c_void>(),
                queue_rq: tramp_queue_rq::<Q>,
                commit: tramp_commit::<Q>,
                complete: tramp_complete::<Q>,
                depth,
                drop_ctx: Some(tramp_drop_ctx::<Q>),
            });
        }

        let mut err = ENOMEM;
        let poll_ptr = if poll_ops.is_empty() {
            core::ptr::null()
        } else {
            poll_ops.as_ptr()
        };
        // SAFETY: `hw_ops`/`poll_ops` callbacks match `Q`; `hk_blkmq_create`
        // takes unconditional ownership of all `ctx` pointers and invokes
        // `drop_ctx` on error.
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

/// Static registration parameters for a gendisk.
pub struct DiskConfig<'a> {
    pub major: u16,
    pub first_minor: u16,
    pub minors: u16,
    pub name: &'a str,
    pub sectors: u64,
    pub limits: HkQueueLimits,
    pub cache: WriteCache,
    pub read_only: bool,
    pub parent: Option<&'a DeviceRef>,
    pub owner: Option<&'a ModuleOwner>,
}

/// Safe callbacks for a bio-based or blk-mq gendisk (`HkDiskOps`).
pub trait DiskOps: Send + Sync + 'static {
    /// Set to `true` when implementing [`getgeo`](Self::getgeo).
    const HAS_GETGEO: bool = false;
    /// Set to `true` when implementing [`ioctl`](Self::ioctl).
    const HAS_IOCTL: bool = false;

    /// Return `true` if this disk is removable and implements
    /// [`check_media`](Self::check_media). Checked per disk instance at
    /// registration time.
    fn has_check_media(&self) -> bool {
        false
    }

    /// Bio submission entry point (invoked only for disks registered with
    /// [`DiskRegistration::add_bio`]).
    fn submit_bio(&self, bio: BioRef) {
        bio.finish(Err(crate::err::EIO));
    }

    /// Return CHS geometry for `HDIO_GETGEO`.
    fn getgeo(&self) -> ModResult<HkHdGeometry> {
        Err(ENOTTY)
    }

    /// Handle block device ioctls.
    fn ioctl(&self, _from: BdevOpen, _cmd: u32, _arg: u64) -> ModResult<i64> {
        Err(ENOTTY)
    }

    /// Check removable medium on first open: `Ok(Some(medium))` if changed,
    /// `Ok(None)` if unchanged, or `Err(ENOMEDIUM)` if absent.
    fn check_media(&self) -> ModResult<Option<Medium>> {
        Ok(None)
    }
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
    fn build_disk_ops<D: DiskOps>(ops: D, bio_based: bool) -> ModResult<HkDiskOps> {
        /// # Safety
        /// Invoked by kernel block layer with live `ctx` (`Box<D>`) and owned `bio`.
        unsafe extern "C" fn tramp_submit_bio<D: DiskOps>(ctx: *mut c_void, bio: *mut HkBio) {
            // SAFETY: `ctx` points to live `D`.
            let d = unsafe { &*ctx.cast::<D>() };
            // SAFETY: kernel transfers ownership of `bio`.
            let bio_ref = unsafe { BioRef::from_raw(bio) };
            d.submit_bio(bio_ref);
        }

        /// # Safety
        /// Invoked by kernel `HDIO_GETGEO` with live `ctx` (`Box<D>`) and writable `geo_out`.
        unsafe extern "C" fn tramp_getgeo<D: DiskOps>(
            ctx: *mut c_void,
            geo_out: *mut HkHdGeometry,
        ) -> i32 {
            // SAFETY: `ctx` points to live `D`.
            let d = unsafe { &*ctx.cast::<D>() };
            match d.getgeo() {
                Ok(g) => {
                    if !geo_out.is_null() {
                        // SAFETY: `geo_out` is writable per caller contract.
                        unsafe { *geo_out = g };
                    }
                    0
                }
                Err(e) => e,
            }
        }

        /// # Safety
        /// Invoked by kernel block ioctl path with live `ctx` (`Box<D>`) and writable `ret_out`.
        unsafe extern "C" fn tramp_ioctl<D: DiskOps>(
            ctx: *mut c_void,
            from: BdevOpen,
            cmd: u32,
            arg: u64,
            ret_out: *mut i64,
        ) -> i32 {
            // SAFETY: `ctx` points to live `D`.
            let d = unsafe { &*ctx.cast::<D>() };
            match d.ioctl(from, cmd, arg) {
                Ok(v) => {
                    if !ret_out.is_null() {
                        // SAFETY: `ret_out` is writable per caller contract.
                        unsafe { *ret_out = v };
                    }
                    0
                }
                Err(e) => e,
            }
        }

        /// # Safety
        /// Invoked by kernel removable-media check with live `ctx` (`Box<D>`) and writable `medium`.
        unsafe extern "C" fn tramp_check_media<D: DiskOps>(
            ctx: *mut c_void,
            medium: *mut Medium,
        ) -> i32 {
            // SAFETY: `ctx` points to live `D`.
            let d = unsafe { &*ctx.cast::<D>() };
            match d.check_media() {
                Ok(None) => 0,
                Ok(Some(m)) => {
                    if !medium.is_null() {
                        // SAFETY: `medium` is writable per caller contract.
                        unsafe { *medium = m };
                    }
                    1
                }
                Err(e) => e,
            }
        }

        /// # Safety
        /// Invoked once when the kernel `Disk` drops its `ModBlockDriver`.
        unsafe extern "C" fn tramp_drop_ctx<D: DiskOps>(ctx: *mut c_void) {
            if !ctx.is_null() {
                // SAFETY: matches `Box::into_raw` below.
                unsafe { drop(Box::from_raw(ctx.cast::<D>())) };
            }
        }

        let has_check_media = ops.has_check_media();
        let boxed = try_box(ops)?;
        Ok(HkDiskOps {
            ctx: Box::into_raw(boxed).cast::<c_void>(),
            submit_bio: bio_based
                .then_some(tramp_submit_bio::<D> as unsafe extern "C" fn(*mut c_void, *mut HkBio)),
            getgeo: D::HAS_GETGEO.then_some(
                tramp_getgeo::<D> as unsafe extern "C" fn(*mut c_void, *mut HkHdGeometry) -> i32,
            ),
            ioctl: D::HAS_IOCTL.then_some(
                tramp_ioctl::<D>
                    as unsafe extern "C" fn(*mut c_void, BdevOpen, u32, u64, *mut i64) -> i32,
            ),
            drop_ctx: Some(tramp_drop_ctx::<D>),
            check_media: has_check_media.then_some(
                tramp_check_media::<D> as unsafe extern "C" fn(*mut c_void, *mut Medium) -> i32,
            ),
        })
    }

    fn add_internal(
        cfg: &DiskConfig<'_>,
        mq: Option<&BlkMqHandle>,
        ops: Option<HkDiskOps>,
    ) -> ModResult<Self> {
        let parent_ptr = cfg.parent.map_or(core::ptr::null(), DeviceRef::as_ptr);
        let owner_ptr = cfg.owner.map_or(core::ptr::null(), ModuleOwner::as_ptr);
        let mq_ptr = mq.map_or(core::ptr::null(), BlkMqHandle::as_ptr);
        let ops_ptr = ops.as_ref().map_or(core::ptr::null(), core::ptr::from_ref);
        let mut err = ENOMEM;
        // SAFETY: `cfg` fields are valid; `hk_disk_add` invokes `ops.drop_ctx` on error.
        let raw = unsafe {
            hk_disk_add(
                cfg.major,
                cfg.first_minor,
                cfg.minors,
                cfg.name.as_ptr(),
                cfg.name.len(),
                cfg.sectors,
                &raw const cfg.limits,
                cfg.cache,
                cfg.read_only,
                parent_ptr,
                owner_ptr,
                mq_ptr,
                ops_ptr,
                &raw mut err,
            )
        };
        if raw.is_null() {
            return Err(err);
        }
        Ok(Self { raw })
    }

    /// Add a bio-based gendisk backed by safe [`DiskOps`] (`submit_bio` enabled).
    pub fn add_bio<D: DiskOps>(cfg: &DiskConfig<'_>, ops: D) -> ModResult<Self> {
        let raw_ops = Self::build_disk_ops(ops, true)?;
        Self::add_internal(cfg, None, Some(raw_ops))
    }

    /// Add a blk-mq gendisk with no extra disk ops (e.g. NVMe).
    pub fn add_mq(cfg: &DiskConfig<'_>, mq: &BlkMqHandle) -> ModResult<Self> {
        Self::add_internal(cfg, Some(mq), None)
    }

    /// Add a blk-mq gendisk with optional safe [`DiskOps`] (`getgeo`/`ioctl`/`check_media`).
    pub fn add_mq_with_ops<D: DiskOps>(
        cfg: &DiskConfig<'_>,
        mq: &BlkMqHandle,
        ops: D,
    ) -> ModResult<Self> {
        let raw_ops = Self::build_disk_ops(ops, false)?;
        Self::add_internal(cfg, Some(mq), Some(raw_ops))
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
