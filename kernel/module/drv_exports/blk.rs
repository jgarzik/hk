//! GenDisk, Bio, and blk-mq (`block/gendisk.rs`, `block/bio.rs`, `block/queue.rs`,
//! `block/bdev.rs`, `block/genhd.rs`, `block/blk_mq.rs`) exports for loadable `.ko` modules.

use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;

use crate::block::bdev::{BdevOpen, BlockDevice, Medium};
use crate::block::bio::{Bio, BioFlags, BioList, BioOp, bio_endio};
use crate::block::blk_mq::{BlkMq, MqOps, Queued};
use crate::block::gendisk::{self, Disk, HdGeometry};
use crate::block::genhd::{add_disk, del_gendisk, disk_name};
use crate::block::queue::{BlockDriver, QueueLimits, RequestQueue, WriteCache};
use crate::export_symbol;
use crate::util::error::KernelError;
use crate::util::kalloc::{try_arc, try_box};
use crate::util::kmem::KVec;

use super::super::drv_abi::*;
use super::{
    DropCtx, copy_str_out, device_arc_borrow, errno_to_err, owner_upgrade, set_err, str_from_raw,
};

// ============================================================================
// 7. GenDisk / Bio (`block/gendisk.rs`, `block/bio.rs`, `block/genhd.rs`)
// ============================================================================

/// Register a block major number (`register_blkdev`). Returns the positive major
/// on success or negative errno.
///
/// # Safety
/// `name[..name_len]` must be valid UTF-8.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_register_blkdev(major: u16, name: *const u8, name_len: usize) -> i32 {
    // SAFETY: caller contract.
    let n = match unsafe { str_from_raw(name, name_len) } {
        Ok(s) => String::from(s),
        Err(e) => return e.to_errno_neg(),
    };
    match gendisk::register_blkdev_dyn(major, Cow::Owned(n)) {
        Ok(m) => i32::from(m),
        Err(e) => e.to_errno_neg(),
    }
}
export_symbol!(hk_register_blkdev);

/// Format a Linux disk name (`sda`, `sdb`, ..., `sdaa`, ...) into `(buf, cap)`
/// and return the full byte length.
///
/// # Safety
/// `prefix[..prefix_len]` must be valid UTF-8; if `cap > 0`, `buf` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_disk_name(
    prefix: *const u8,
    prefix_len: usize,
    index: u32,
    buf: *mut u8,
    cap: usize,
) -> usize {
    // SAFETY: caller contract.
    let Ok(p) = (unsafe { str_from_raw(prefix, prefix_len) }) else {
        return 0;
    };
    let s = disk_name(p, index);
    // SAFETY: caller contract.
    unsafe { copy_str_out(&s, buf, cap) }
}
export_symbol!(hk_disk_name);

struct ModBlockDriver {
    ops: HkDiskOps,
}

// SAFETY: module warrants block driver context is Send + Sync.
unsafe impl Send for ModBlockDriver {}
// SAFETY: module warrants block driver context is Send + Sync.
unsafe impl Sync for ModBlockDriver {}

impl BlockDriver for ModBlockDriver {
    fn submit_bio(&self, bio: Box<Bio>) {
        let raw = Box::into_raw(bio).cast::<HkBio>();
        // SAFETY: `submit_bio` takes ownership of `raw` and completes it via `hk_bio_endio`.
        unsafe { (self.ops.submit_bio)(self.ops.ctx, raw) };
    }
}

impl Drop for ModBlockDriver {
    fn drop(&mut self) {
        if let Some(f) = self.ops.drop_ctx {
            // SAFETY: module drop callback matches `ops.ctx`.
            unsafe { f(self.ops.ctx) };
        }
    }
}

struct ModDiskState {
    drv: Arc<ModBlockDriver>,
}

fn mod_disk_state(disk: &Disk) -> Option<&ModDiskState> {
    disk.private.get()?.downcast_ref::<ModDiskState>()
}

fn mod_disk_check_media(disk: &Disk) -> Result<Option<Medium>, KernelError> {
    let Some(st) = mod_disk_state(disk) else {
        return Ok(None);
    };
    let Some(check) = st.drv.ops.check_media else {
        return Ok(None);
    };
    let mut medium = Medium {
        sectors: 0,
        cache: WriteCache::Through,
    };
    // SAFETY: `medium` is valid; `st.drv` keeps `ops.ctx` alive.
    match unsafe { check(st.drv.ops.ctx, &raw mut medium) } {
        0 => Ok(None),
        rc if rc > 0 => Ok(Some(medium)),
        rc => Err(errno_to_err(rc)),
    }
}

fn mod_disk_ioctl(disk: &Disk, from: BdevOpen, cmd: u32, arg: u64) -> Result<i64, KernelError> {
    let st = mod_disk_state(disk).ok_or(KernelError::NotTty)?;
    let Some(ioctl_fn) = st.drv.ops.ioctl else {
        return Err(KernelError::NotTty);
    };
    let mut ret = 0i64;
    // SAFETY: `ret` is valid; `st.drv` keeps `ops.ctx` alive.
    let rc = unsafe { ioctl_fn(st.drv.ops.ctx, from, cmd, arg, &raw mut ret) };
    if rc == 0 {
        Ok(ret)
    } else {
        Err(errno_to_err(rc))
    }
}

pub(super) struct ModDiskHandle {
    pub(super) bdev: Arc<BlockDevice>,
}

pub(super) fn queue_limits_from_abi(lim: HkQueueLimits) -> QueueLimits {
    let def = QueueLimits::default();
    QueueLimits {
        logical_block_size: if lim.logical_block_size != 0 {
            lim.logical_block_size
        } else {
            def.logical_block_size
        },
        physical_block_size: if lim.physical_block_size != 0 {
            lim.physical_block_size
        } else {
            def.physical_block_size
        },
        max_sectors: if lim.max_sectors != 0 {
            lim.max_sectors
        } else {
            def.max_sectors
        },
        max_hw_sectors: if lim.max_hw_sectors != 0 {
            lim.max_hw_sectors
        } else {
            def.max_hw_sectors
        },
        max_segments: if lim.max_segments != 0 {
            lim.max_segments
        } else {
            def.max_segments
        },
        max_segment_size: if lim.max_segment_size != 0 {
            lim.max_segment_size
        } else {
            def.max_segment_size
        },
        dma_alignment: if lim.dma_alignment != 0 {
            lim.dma_alignment
        } else {
            def.dma_alignment
        },
        io_min: lim.io_min,
        io_opt: lim.io_opt,
        alignment_offset: lim.alignment_offset,
        rotational: lim.rotational,
        nowait: lim.nowait,
    }
}

/// Allocate and publish a bio-based `Disk` (`add_disk`).
///
/// # Safety
/// `name[..name_len]`, `limits`, `ops` must be valid; `parent` and `owner` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_disk_add(
    major: u16,
    first_minor: u16,
    minors: u16,
    name: *const u8,
    name_len: usize,
    sectors: u64,
    limits: *const HkQueueLimits,
    cache: WriteCache,
    read_only: bool,
    parent: *const HkDevice,
    owner: *const HkModWeak,
    ops: *const HkDiskOps,
    err_out: *mut i32,
) -> *mut HkDiskHandle {
    if ops.is_null() {
        set_err(err_out, KernelError::InvalidArgument);
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let ops_val = unsafe { *ops };
    let mut ctx_guard = DropCtx {
        ptr: ops_val.ctx,
        drop_fn: ops_val.drop_ctx,
    };
    if limits.is_null() {
        set_err(err_out, KernelError::InvalidArgument);
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let dname = match unsafe { str_from_raw(name, name_len) } {
        Ok(s) => String::from(s),
        Err(e) => {
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    // SAFETY: caller contract.
    let ql = queue_limits_from_abi(unsafe { *limits });
    ctx_guard.disarm();
    let drv = match try_arc(ModBlockDriver { ops: ops_val }) {
        Ok(a) => a,
        Err(e) => {
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    let q = RequestQueue::new_bio(drv.clone(), ql, cache);
    let disk = match Disk::new(major, first_minor, minors, dname, sectors, q, read_only) {
        Ok(d) => d,
        Err(e) => {
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    // SAFETY: caller contract.
    if let Some(m) = unsafe { owner_upgrade(owner) } {
        disk.owner.call_once(|| m);
    }
    if drv.ops.ioctl.is_some() || drv.ops.check_media.is_some() {
        match try_box(ModDiskState { drv: drv.clone() }) {
            Ok(priv_state) => {
                disk.private.call_once(|| priv_state);
                if drv.ops.ioctl.is_some() {
                    disk.ioctl.call_once(|| mod_disk_ioctl);
                }
                if drv.ops.check_media.is_some() {
                    disk.check_media.call_once(|| mod_disk_check_media);
                }
            }
            Err(e) => {
                set_err(err_out, e);
                return core::ptr::null_mut();
            }
        }
    }
    let parent_guard = if parent.is_null() {
        None
    } else {
        // SAFETY: `parent`, if non-null, is a live `Arc<Device>` pointer.
        Some(unsafe { device_arc_borrow(parent) })
    };
    let bdev = match add_disk(disk, parent_guard.as_deref()) {
        Ok(b) => b,
        Err(e) => {
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    match try_box(ModDiskHandle { bdev: bdev.clone() }) {
        Ok(h) => Box::into_raw(h).cast::<HkDiskHandle>(),
        Err(e) => {
            del_gendisk(&bdev.disk);
            set_err(err_out, e);
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_disk_add);

/// Delete a gendisk created by `hk_disk_add` and free its handle. Returns the
/// number of cached pages present across its block devices prior to deletion.
///
/// # Safety
/// `handle` must be null or an owned pointer returned by `hk_disk_add`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_disk_del(handle: *mut HkDiskHandle) -> u64 {
    if handle.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    let h = unsafe { Box::from_raw(handle.cast::<ModDiskHandle>()) };
    let all = h.bdev.disk.bdevs();
    let pages: u64 = all.iter().map(|b| b.bd_inode.i_mapping().nrpages()).sum();
    del_gendisk(&h.bdev.disk);
    pages
}
export_symbol!(hk_disk_del);

/// Operation code of `bio` (`HK_BIO_READ` / `HK_BIO_WRITE` / `HK_BIO_FLUSH`).
///
/// # Safety
/// `bio` must be a valid `*const HkBio`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bio_op(bio: *const HkBio) -> u32 {
    // SAFETY: caller contract.
    match unsafe { &*bio.cast::<Bio>() }.op {
        BioOp::Read => HK_BIO_READ,
        BioOp::Write => HK_BIO_WRITE,
        BioOp::Flush => HK_BIO_FLUSH,
    }
}
export_symbol!(hk_bio_op);

/// The written data is durable when `bio` completes: only a queue with
/// `WriteCache::BackFua` gets such a bio.
///
/// # Safety
/// `bio` must be a valid `*const HkBio`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bio_fua(bio: *const HkBio) -> bool {
    // SAFETY: caller contract.
    let b = unsafe { &*bio.cast::<Bio>() };
    b.flags.contains(BioFlags::FUA)
}
export_symbol!(hk_bio_fua);

/// Starting 512-byte sector of `bio`.
///
/// # Safety
/// `bio` must be a valid `*const HkBio`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bio_sector(bio: *const HkBio) -> u64 {
    // SAFETY: caller contract.
    unsafe { &*bio.cast::<Bio>() }.sector
}
export_symbol!(hk_bio_sector);

/// Number of physical segments in `bio`.
///
/// # Safety
/// `bio` must be a valid `*const HkBio`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bio_seg_count(bio: *const HkBio) -> usize {
    // SAFETY: caller contract.
    unsafe { &*bio.cast::<Bio>() }.segs.len()
}
export_symbol!(hk_bio_seg_count);

/// Read segment `idx` of `bio` into `(frame_out, offset_out, len_out)`.
///
/// # Safety
/// `bio` and all output pointers must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bio_seg(
    bio: *const HkBio,
    idx: usize,
    frame_out: *mut u64,
    offset_out: *mut usize,
    len_out: *mut usize,
) -> bool {
    if bio.is_null() || frame_out.is_null() || offset_out.is_null() || len_out.is_null() {
        return false;
    }
    // SAFETY: caller contract.
    let Some(seg) = unsafe { &*bio.cast::<Bio>() }.segs.get(idx) else {
        return false;
    };
    // SAFETY: caller contract.
    unsafe {
        *frame_out = seg.frame;
        *offset_out = seg.offset;
        *len_out = seg.len;
    }
    true
}
export_symbol!(hk_bio_seg);

/// Complete a `bio` handed to `HkDiskOps::submit_bio` with `errno` (`0` = Ok, `< 0` = error).
///
/// # Safety
/// `bio` must be an owned pointer delivered to `submit_bio` and not yet completed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bio_endio(bio: *mut HkBio, errno: i32) {
    if bio.is_null() {
        return;
    }
    // SAFETY: `submit_bio` transferred ownership of `Box<Bio>` via `Box::into_raw`.
    let mut b = unsafe { Box::from_raw(bio.cast::<Bio>()) };
    b.status = if errno == 0 {
        Ok(())
    } else {
        Err(errno_to_err(errno))
    };
    bio_endio(b);
}
export_symbol!(hk_bio_endio);

// ============================================================================
// 3. Block major unregister & blk-mq C-ABI
// ============================================================================

/// Unregister a block major number previously registered under `name`.
///
/// # Safety
/// `name[..name_len]` must be valid UTF-8.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_unregister_blkdev(major: u16, name: *const u8, name_len: usize) {
    // SAFETY: caller contract.
    if let Ok(n) = unsafe { str_from_raw(name, name_len) } {
        gendisk::unregister_blkdev(major, n);
    }
}
export_symbol!(hk_unregister_blkdev);

/// Set completion status on `bio` (`0` = Ok, negative errno = Err).
///
/// # Safety
/// `bio` must be a valid exclusively owned `*mut HkBio`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bio_set_status(bio: *mut HkBio, errno: i32) {
    if bio.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let b = unsafe { &mut *bio.cast::<Bio>() };
    b.status = if errno == 0 {
        Ok(())
    } else {
        Err(errno_to_err(errno))
    };
}
export_symbol!(hk_bio_set_status);

/// Total physical segments across `bio` and any bios merged behind it
/// (`Bio::rq_nr_segs`, for blk-mq drivers).
///
/// # Safety
/// `bio` must be a valid `*const HkBio`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bio_rq_nr_segs(bio: *const HkBio) -> usize {
    if bio.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    unsafe { &*bio.cast::<Bio>() }.rq_nr_segs()
}
export_symbol!(hk_bio_rq_nr_segs);

/// Read the `idx`-th segment across `bio` and its merged bios (`Bio::rq_segs`).
///
/// # Safety
/// `bio` must be a valid `*const HkBio`; output pointers must be writable when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bio_rq_seg(
    bio: *const HkBio,
    idx: usize,
    frame_out: *mut u64,
    offset_out: *mut usize,
    len_out: *mut usize,
) -> bool {
    if bio.is_null() {
        return false;
    }
    // SAFETY: caller contract.
    let b = unsafe { &*bio.cast::<Bio>() };
    let Some(s) = b.rq_segs().nth(idx) else {
        return false;
    };
    if !frame_out.is_null() {
        // SAFETY: caller contract.
        unsafe { *frame_out = s.frame };
    }
    if !offset_out.is_null() {
        // SAFETY: caller contract.
        unsafe { *offset_out = s.offset };
    }
    if !len_out.is_null() {
        // SAFETY: caller contract.
        unsafe { *len_out = s.len };
    }
    true
}
export_symbol!(hk_bio_rq_seg);

/// Copy up to `cap` segments of `bio`'s merged request into `out` in a single
/// O(N) pass, returning the number of segments written.
///
/// # Safety
/// `bio` must be a live `*const HkBio` and `out` must be writable for `cap`
/// `HkBioSeg` entries (when `cap > 0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bio_rq_fill_segs(
    bio: *const HkBio,
    out: *mut HkBioSeg,
    cap: usize,
) -> usize {
    if bio.is_null() || out.is_null() || cap == 0 {
        return 0;
    }
    // SAFETY: caller guarantees `bio` is live and `out` is writable for `cap` entries.
    let b = unsafe { &*bio.cast::<Bio>() };
    // SAFETY: caller contract.
    let dst = unsafe { core::slice::from_raw_parts_mut(out, cap) };
    let mut n = 0usize;
    for s in b.rq_segs().take(cap) {
        dst[n] = HkBioSeg {
            frame: s.frame,
            offset: s.offset,
            len: s.len,
        };
        n += 1;
    }
    n
}
export_symbol!(hk_bio_rq_fill_segs);

/// Append a completed `bio` (with status already set via `hk_bio_set_status`)
/// onto `list` inside `HkMqOps::complete`.
///
/// # Safety
/// `list` must be the `*mut HkBioList` passed to `HkMqOps::complete`; `bio`
/// must be an owned `*mut HkBio` previously accepted by `HkMqOps::queue_rq`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bio_list_push(list: *mut HkBioList, bio: *mut HkBio) {
    if list.is_null() || bio.is_null() {
        return;
    }
    // SAFETY: caller contract transfers ownership of `bio` into `list`.
    let b = unsafe { Box::from_raw(bio.cast::<Bio>()) };
    // SAFETY: caller contract.
    unsafe { &mut *list.cast::<BioList>() }.push(b);
}
export_symbol!(hk_bio_list_push);

struct ModMqOps {
    ops: HkMqOps,
}

// SAFETY: module warrants blk-mq hardware queue context is Send.
unsafe impl Send for ModMqOps {}

impl MqOps for ModMqOps {
    fn queue_rq(&mut self, bio: Box<Bio>) -> Queued {
        let raw = Box::into_raw(bio).cast::<HkBio>();
        let mut err = KernelError::Io.to_errno_neg();
        // SAFETY: `queue_rq` runs under the hctx IrqSpinlock; if it returns
        // STARTED it keeps `raw`, otherwise we reclaim ownership below.
        let rc = unsafe { (self.ops.queue_rq)(self.ops.ctx, raw, &raw mut err) };
        match rc {
            HK_MQ_STARTED => Queued::Started,
            HK_MQ_BUSY => {
                // SAFETY: driver returned BUSY and did not retain `raw`.
                Queued::Busy(unsafe { Box::from_raw(raw.cast::<Bio>()) })
            }
            HK_MQ_RESOURCE => {
                // SAFETY: driver returned RESOURCE and did not retain `raw`.
                Queued::Resource(unsafe { Box::from_raw(raw.cast::<Bio>()) })
            }
            _ => {
                // SAFETY: driver returned FAILED and did not retain `raw`.
                Queued::Failed(
                    unsafe { Box::from_raw(raw.cast::<Bio>()) },
                    errno_to_err(err),
                )
            }
        }
    }

    fn commit(&mut self) {
        // SAFETY: module callback contract.
        unsafe { (self.ops.commit)(self.ops.ctx) };
    }

    fn complete(&mut self, done: &mut BioList) {
        let list = core::ptr::from_mut(done).cast::<HkBioList>();
        // SAFETY: `list` is valid for the duration of this call.
        unsafe { (self.ops.complete)(self.ops.ctx, list) };
    }

    fn depth(&self) -> usize {
        self.ops.depth
    }

    fn into_any(self: Box<Self>) -> Box<dyn core::any::Any + Send> {
        self
    }
}

impl Drop for ModMqOps {
    fn drop(&mut self) {
        if let Some(f) = self.ops.drop_ctx {
            // SAFETY: module drop callback matches `ops.ctx`.
            unsafe { f(self.ops.ctx) };
        }
    }
}

/// Create a `BlkMq` from `nr_hw` interrupt hardware queues and `nr_poll` poll queues.
///
/// On failure, `drop_ctx` is invoked on every entry in `hw_ops` and `poll_ops`
/// before returning null.
///
/// # Safety
/// `hw_ops[..nr_hw]` and (if `nr_poll > 0`) `poll_ops[..nr_poll]` must be readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_blkmq_create(
    hw_ops: *const HkMqOps,
    nr_hw: usize,
    poll_ops: *const HkMqOps,
    nr_poll: usize,
    err_out: *mut i32,
) -> *mut HkBlkMq {
    if hw_ops.is_null() || nr_hw == 0 || (nr_poll > 0 && poll_ops.is_null()) {
        // Clean up any valid entries so callers have uniform ownership semantics.
        if !hw_ops.is_null() {
            // SAFETY: caller contract.
            let slice = unsafe { core::slice::from_raw_parts(hw_ops, nr_hw) };
            for o in slice {
                if let Some(f) = o.drop_ctx {
                    // SAFETY: caller contract.
                    unsafe { f(o.ctx) };
                }
            }
        }
        if !poll_ops.is_null() && nr_poll > 0 {
            // SAFETY: caller contract.
            let slice = unsafe { core::slice::from_raw_parts(poll_ops, nr_poll) };
            for o in slice {
                if let Some(f) = o.drop_ctx {
                    // SAFETY: caller contract.
                    unsafe { f(o.ctx) };
                }
            }
        }
        set_err(err_out, KernelError::InvalidArgument);
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let hw_slice = unsafe { core::slice::from_raw_parts(hw_ops, nr_hw) };
    let poll_slice = if nr_poll > 0 {
        // SAFETY: caller contract.
        unsafe { core::slice::from_raw_parts(poll_ops, nr_poll) }
    } else {
        &[]
    };

    let mut hw_vec = match KVec::try_with_capacity(nr_hw) {
        Ok(v) => v,
        Err(e) => {
            for o in hw_slice.iter().chain(poll_slice.iter()) {
                if let Some(f) = o.drop_ctx {
                    // SAFETY: caller contract.
                    unsafe { f(o.ctx) };
                }
            }
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    let mut poll_vec = match KVec::try_with_capacity(nr_poll) {
        Ok(v) => v,
        Err(e) => {
            for o in hw_slice.iter().chain(poll_slice.iter()) {
                if let Some(f) = o.drop_ctx {
                    // SAFETY: caller contract.
                    unsafe { f(o.ctx) };
                }
            }
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };

    let mut idx = 0usize;
    for o in hw_slice {
        match try_box(ModMqOps { ops: *o }) {
            Ok(b) => {
                let _ = hw_vec.try_push(b as Box<dyn MqOps>);
                idx += 1;
            }
            Err(e) => {
                // `hw_slice[idx]` was moved into `ModMqOps` and already dropped by `try_box`.
                for rem in hw_slice[idx + 1..].iter().chain(poll_slice.iter()) {
                    if let Some(f) = rem.drop_ctx {
                        // SAFETY: caller contract.
                        unsafe { f(rem.ctx) };
                    }
                }
                set_err(err_out, e);
                return core::ptr::null_mut();
            }
        }
    }
    let mut pidx = 0usize;
    for o in poll_slice {
        match try_box(ModMqOps { ops: *o }) {
            Ok(b) => {
                let _ = poll_vec.try_push(b as Box<dyn MqOps>);
                pidx += 1;
            }
            Err(e) => {
                // `poll_slice[pidx]` was moved into `ModMqOps` and already dropped by `try_box`.
                for rem in &poll_slice[pidx + 1..] {
                    if let Some(f) = rem.drop_ctx {
                        // SAFETY: caller contract.
                        unsafe { f(rem.ctx) };
                    }
                }
                set_err(err_out, e);
                return core::ptr::null_mut();
            }
        }
    }

    match BlkMq::with_polls(hw_vec.into_vec(), poll_vec.into_vec()) {
        Ok(a) => Arc::into_raw(a).cast_mut().cast::<HkBlkMq>(),
        Err(e) => {
            set_err(err_out, e);
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_blkmq_create);

/// Reap completions on hardware queue `hctx_idx` (IRQ-safe).
///
/// # Safety
/// `mq` must be a valid pointer returned by `hk_blkmq_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_blkmq_complete(mq: *const HkBlkMq, hctx_idx: usize) {
    if mq.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let m = unsafe { &*mq.cast::<BlkMq>() };
    if hctx_idx < m.nr_hw_queues() {
        m.complete(hctx_idx);
    }
}
export_symbol!(hk_blkmq_complete);

/// Reap completions on all hardware queues (INTx IRQ-safe).
///
/// # Safety
/// `mq` must be a valid pointer returned by `hk_blkmq_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_blkmq_poll_all(mq: *const HkBlkMq) {
    if mq.is_null() {
        return;
    }
    // SAFETY: caller contract.
    unsafe { &*mq.cast::<BlkMq>() }.poll();
}
export_symbol!(hk_blkmq_poll_all);

/// Detach and drop all `HkMqOps` queues from `mq` after `hk_disk_del` has drained I/O.
///
/// # Safety
/// `mq` must be a valid pointer returned by `hk_blkmq_create`; must be called in
/// thread context after draining.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_blkmq_release(mq: *const HkBlkMq) {
    if mq.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let queues = unsafe { &*mq.cast::<BlkMq>() }.release();
    drop(queues);
}
export_symbol!(hk_blkmq_release);

/// Release the driver's `Arc<BlkMq>` handle returned by `hk_blkmq_create`.
///
/// # Safety
/// `mq` must be null or an owned pointer returned by `hk_blkmq_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_blkmq_free(mq: *mut HkBlkMq) {
    if !mq.is_null() {
        // SAFETY: caller contract.
        drop(unsafe { Arc::from_raw(mq.cast::<BlkMq>()) });
    }
}
export_symbol!(hk_blkmq_free);

struct ModMqDiskState {
    cbs: HkMqDiskCallbacks,
}

// SAFETY: module warrants disk callback context is Send + Sync.
unsafe impl Send for ModMqDiskState {}
// SAFETY: same as Send.
unsafe impl Sync for ModMqDiskState {}

impl Drop for ModMqDiskState {
    fn drop(&mut self) {
        if let Some(f) = self.cbs.drop_ctx {
            // SAFETY: module drop callback matches `cbs.ctx`.
            unsafe { f(self.cbs.ctx) };
        }
    }
}

fn mod_mq_disk_getgeo(disk: &Disk, geo: &mut HdGeometry) -> Result<(), KernelError> {
    let st = disk
        .private
        .get()
        .and_then(|p| p.downcast_ref::<ModMqDiskState>())
        .ok_or(KernelError::NotTty)?;
    let Some(f) = st.cbs.getgeo else {
        return Err(KernelError::NotTty);
    };
    let mut out = HkHdGeometry {
        heads: geo.heads,
        sectors: geo.sectors,
        cylinders: geo.cylinders,
        start: geo.start,
        ..HkHdGeometry::default()
    };
    // SAFETY: `out` is valid; `disk.private` keeps `cbs.ctx` alive.
    let rc = unsafe { f(st.cbs.ctx, &raw mut out) };
    if rc == 0 {
        geo.heads = out.heads;
        geo.sectors = out.sectors;
        geo.cylinders = out.cylinders;
        Ok(())
    } else {
        Err(errno_to_err(rc))
    }
}

fn mod_mq_disk_ioctl(disk: &Disk, from: BdevOpen, cmd: u32, arg: u64) -> Result<i64, KernelError> {
    let st = disk
        .private
        .get()
        .and_then(|p| p.downcast_ref::<ModMqDiskState>())
        .ok_or(KernelError::NotTty)?;
    let Some(f) = st.cbs.ioctl else {
        return Err(KernelError::NotTty);
    };
    let mut ret = 0i64;
    // SAFETY: `ret` is valid; `disk.private` keeps `cbs.ctx` alive.
    let rc = unsafe { f(st.cbs.ctx, from, cmd, arg, &raw mut ret) };
    if rc == 0 {
        Ok(ret)
    } else {
        Err(errno_to_err(rc))
    }
}

/// Allocate and publish a blk-mq `Disk` (`add_disk`).
///
/// On failure, if `cbs` is non-null, `cbs.drop_ctx(cbs.ctx)` is invoked before
/// returning null.
///
/// # Safety
/// `name[..name_len]`, `limits`, `mq` must be valid; `parent`, `owner`, `cbs` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_disk_add_mq(
    major: u16,
    first_minor: u16,
    minors: u16,
    name: *const u8,
    name_len: usize,
    sectors: u64,
    limits: *const HkQueueLimits,
    cache: WriteCache,
    read_only: bool,
    parent: *const HkDevice,
    owner: *const HkModWeak,
    mq: *const HkBlkMq,
    cbs: *const HkMqDiskCallbacks,
    err_out: *mut i32,
) -> *mut HkDiskHandle {
    let mut cbs_guard = if cbs.is_null() {
        None
    } else {
        // SAFETY: caller contract.
        let c = unsafe { *cbs };
        Some((
            c,
            DropCtx {
                ptr: c.ctx,
                drop_fn: c.drop_ctx,
            },
        ))
    };
    if limits.is_null() || mq.is_null() {
        set_err(err_out, KernelError::InvalidArgument);
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let dname = match unsafe { str_from_raw(name, name_len) } {
        Ok(s) => String::from(s),
        Err(e) => {
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    // SAFETY: caller contract.
    let ql = queue_limits_from_abi(unsafe { *limits });
    // SAFETY: `mq` is a live `Arc<BlkMq>`; borrow and clone a new ref.
    let mq_borrow = core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(mq.cast::<BlkMq>()) });
    let q = RequestQueue::new_mq_arc(Arc::clone(&mq_borrow), ql, cache);
    let disk = match Disk::new(major, first_minor, minors, dname, sectors, q, read_only) {
        Ok(d) => d,
        Err(e) => {
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    // SAFETY: caller contract.
    if let Some(m) = unsafe { owner_upgrade(owner) } {
        disk.owner.call_once(|| m);
    }
    if let Some((c, mut guard)) = cbs_guard.take() {
        let has_getgeo = c.getgeo.is_some();
        let has_ioctl = c.ioctl.is_some();
        guard.disarm();
        match try_box(ModMqDiskState { cbs: c }) {
            Ok(priv_state) => {
                disk.private.call_once(|| priv_state);
                if has_getgeo {
                    disk.getgeo.call_once(|| mod_mq_disk_getgeo);
                }
                if has_ioctl {
                    disk.ioctl.call_once(|| mod_mq_disk_ioctl);
                }
            }
            Err(e) => {
                set_err(err_out, e);
                return core::ptr::null_mut();
            }
        }
    }
    let parent_guard = if parent.is_null() {
        None
    } else {
        // SAFETY: caller contract.
        Some(unsafe { device_arc_borrow(parent) })
    };
    let bdev = match add_disk(disk, parent_guard.as_deref()) {
        Ok(b) => b,
        Err(e) => {
            set_err(err_out, e);
            return core::ptr::null_mut();
        }
    };
    match try_box(ModDiskHandle { bdev: bdev.clone() }) {
        Ok(h) => Box::into_raw(h).cast::<HkDiskHandle>(),
        Err(e) => {
            crate::block::genhd::del_gendisk(&bdev.disk);
            set_err(err_out, e);
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_disk_add_mq);
