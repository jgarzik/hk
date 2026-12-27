//! GenDisk, Bio, and blk-mq (`block/gendisk.rs`, `block/bio.rs`, `block/queue.rs`,
//! `block/bdev.rs`, `block/genhd.rs`, `block/blk_mq.rs`) exports for loadable `.ko` modules.

use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;

use crate::block::bdev::{BdevOpen, BlockDevice, Medium};
use crate::block::bio::{Bio, BioFlags, BioOp, bio_endio};
use crate::block::blk_mq::{BlkMq, MqOps, Queued};
use crate::block::gendisk::{self, Disk, HdGeometry};
use crate::block::genhd::{add_disk, del_gendisk, disk_name};
use crate::block::queue::{BlockDriver, QueueLimits, RequestQueue, WriteCache};
use crate::block::request::{Request, RequestList};
use crate::export_symbol;
use crate::util::error::KernelError;
use crate::util::kalloc::{try_arc, try_box};
use crate::util::kmem::KVec;

use super::super::drv_abi::*;
use super::{
    DropCtx, copy_str_out, device_arc_borrow, errno_to_err, owner_upgrade, set_err, str_from_raw,
};

// GenDisk / Bio (`block/gendisk.rs`, `block/bio.rs`, `block/genhd.rs`)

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

/// Bit-0 tag distinguishing a blk-mq `Box<Request>` (`addr | RQ_TAG`) from a
/// bio-based `Box<Bio>` (`addr & !RQ_TAG`) behind the opaque `*mut HkBio` C ABI.
///
/// Both `Bio` and `Request` have alignment >= 2 (verified at compile time
/// below), so genuine heap allocations always have bit 0 clear, and
/// `ptr::map_addr` preserves strict pointer provenance across tagging/untagging.
const RQ_TAG: usize = 1;

const _: () = {
    assert!(core::mem::align_of::<Bio>() >= 2);
    assert!(core::mem::align_of::<Request>() >= 2);
};

#[inline]
fn encode_bio(bio: Box<Bio>) -> *mut HkBio {
    Box::into_raw(bio).cast::<HkBio>()
}

#[inline]
fn encode_rq(rq: Box<Request>) -> *mut HkBio {
    Box::into_raw(rq).cast::<HkBio>().map_addr(|a| a | RQ_TAG)
}

enum HkBioRef<'a> {
    Bio(&'a Bio),
    Rq(&'a Request),
}

enum HkBioMut<'a> {
    Bio(&'a mut Bio),
    Rq(&'a mut Request),
}

enum HkBioOwned {
    Bio(Box<Bio>),
    Rq(Box<Request>),
}

/// # Safety
/// `ptr` must be a non-null live `*const HkBio` created by `encode_bio` or `encode_rq`.
#[inline]
unsafe fn decode_ref<'a>(ptr: *const HkBio) -> HkBioRef<'a> {
    if ptr.addr() & RQ_TAG != 0 {
        let raw = ptr.map_addr(|a| a & !RQ_TAG).cast::<Request>();
        // SAFETY: `ptr` was encoded by `encode_rq` from a live `Box<Request>`.
        HkBioRef::Rq(unsafe { &*raw })
    } else {
        // SAFETY: `ptr` was encoded by `encode_bio` from a live `Box<Bio>`.
        HkBioRef::Bio(unsafe { &*ptr.cast::<Bio>() })
    }
}

/// # Safety
/// `ptr` must be a non-null exclusively owned `*mut HkBio` created by `encode_bio` or `encode_rq`.
#[inline]
unsafe fn decode_mut<'a>(ptr: *mut HkBio) -> HkBioMut<'a> {
    if ptr.addr() & RQ_TAG != 0 {
        let raw = ptr.map_addr(|a| a & !RQ_TAG).cast::<Request>();
        // SAFETY: `ptr` was encoded by `encode_rq` from an exclusively owned `Box<Request>`.
        HkBioMut::Rq(unsafe { &mut *raw })
    } else {
        // SAFETY: `ptr` was encoded by `encode_bio` from an exclusively owned `Box<Bio>`.
        HkBioMut::Bio(unsafe { &mut *ptr.cast::<Bio>() })
    }
}

/// # Safety
/// `ptr` must be a non-null owned `*mut HkBio` created by `encode_bio` or `encode_rq`,
/// and must not be used again after this call.
#[inline]
unsafe fn decode_owned(ptr: *mut HkBio) -> HkBioOwned {
    if ptr.addr() & RQ_TAG != 0 {
        let raw = ptr.map_addr(|a| a & !RQ_TAG).cast::<Request>();
        // SAFETY: `ptr` was encoded by `encode_rq` via `Box::into_raw`.
        HkBioOwned::Rq(unsafe { Box::from_raw(raw) })
    } else {
        // SAFETY: `ptr` was encoded by `encode_bio` via `Box::into_raw`.
        HkBioOwned::Bio(unsafe { Box::from_raw(ptr.cast::<Bio>()) })
    }
}

/// # Safety
/// `ptr` must be a non-null owned `*mut HkBio` created by `encode_rq`,
/// and must not be used again after this call.
#[inline]
unsafe fn decode_rq_owned(ptr: *mut HkBio) -> Box<Request> {
    debug_assert_ne!(ptr.addr() & RQ_TAG, 0);
    let raw = ptr.map_addr(|a| a & !RQ_TAG).cast::<Request>();
    // SAFETY: caller contract guarantees `ptr` was encoded by `encode_rq`.
    unsafe { Box::from_raw(raw) }
}

impl BlockDriver for ModBlockDriver {
    fn submit_bio(&self, mut bio: Box<Bio>) {
        if let Some(f) = self.ops.submit_bio {
            let raw = encode_bio(bio);
            // SAFETY: `submit_bio` takes ownership of `raw` and completes it via `hk_bio_endio`.
            unsafe { f(self.ops.ctx, raw) };
        } else {
            bio.status = Err(KernelError::Io);
            bio_endio(bio);
        }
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

fn mod_disk_getgeo(disk: &Disk, geo: &mut HdGeometry) -> Result<(), KernelError> {
    let st = mod_disk_state(disk).ok_or(KernelError::NotTty)?;
    let Some(f) = st.drv.ops.getgeo else {
        return Err(KernelError::NotTty);
    };
    let mut out = HkHdGeometry {
        heads: geo.heads,
        sectors: geo.sectors,
        cylinders: geo.cylinders,
        start: geo.start,
        ..HkHdGeometry::default()
    };
    // SAFETY: `out` is valid; `st.drv` keeps `ops.ctx` alive.
    let rc = unsafe { f(st.drv.ops.ctx, &raw mut out) };
    if rc == 0 {
        geo.heads = out.heads;
        geo.sectors = out.sectors;
        geo.cylinders = out.cylinders;
        Ok(())
    } else {
        Err(errno_to_err(rc))
    }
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

/// Allocate and publish a bio-based or blk-mq `Disk` (`add_disk`).
///
/// When `mq` is null, `ops` must be non-null with `ops.submit_bio` set (bio-based
/// disk). When `mq` is non-null, a blk-mq queue is attached and `ops` is optional
/// (providing `getgeo`, `ioctl`, and/or `check_media` callbacks). On failure, if
/// `ops` is non-null, `ops.drop_ctx(ops.ctx)` is invoked before returning null.
///
/// # Safety
/// `name[..name_len]` and `limits` must be valid; `parent`, `owner`, `mq`, and
/// `ops` (when `mq` is non-null) may be null.
/// `err_out` must be null or valid for a write of an `i32`.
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
    mq: *const HkBlkMq,
    ops: *const HkDiskOps,
    err_out: *mut i32,
) -> *mut HkDiskHandle {
    let mut ops_guard = if ops.is_null() {
        None
    } else {
        // SAFETY: caller contract.
        let o = unsafe { *ops };
        Some((
            o,
            DropCtx {
                ptr: o.ctx,
                drop_fn: o.drop_ctx,
            },
        ))
    };
    if limits.is_null() {
        // SAFETY: `err_out` is null or writable (the caller's contract)
        unsafe { set_err(err_out, KernelError::InvalidArgument) };
        return core::ptr::null_mut();
    }
    if mq.is_null()
        && ops_guard
            .as_ref()
            .is_none_or(|(o, _)| o.submit_bio.is_none())
    {
        // SAFETY: `err_out` is null or writable (the caller's contract)
        unsafe { set_err(err_out, KernelError::InvalidArgument) };
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let dname = match unsafe { str_from_raw(name, name_len) } {
        Ok(s) => String::from(s),
        Err(e) => {
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, e) };
            return core::ptr::null_mut();
        }
    };
    // SAFETY: caller contract.
    let ql = queue_limits_from_abi(unsafe { *limits });
    let drv = match ops_guard.take() {
        Some((o, mut guard)) => {
            guard.disarm();
            match try_arc(ModBlockDriver { ops: o }) {
                Ok(a) => Some(a),
                Err(e) => {
                    // SAFETY: `err_out` is null or writable (the caller's contract)
                    unsafe { set_err(err_out, e) };
                    return core::ptr::null_mut();
                }
            }
        }
        None => None,
    };
    let q = if mq.is_null() {
        let Some(ref d) = drv else {
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, KernelError::InvalidArgument) };
            return core::ptr::null_mut();
        };
        RequestQueue::new_bio(d.clone(), ql, cache)
    } else {
        // SAFETY: `mq` is a live `Arc<BlkMq>`; borrow and clone a new ref.
        let mq_borrow = core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(mq.cast::<BlkMq>()) });
        RequestQueue::new_mq_arc(Arc::clone(&mq_borrow), ql, cache)
    };
    let first_minor = u32::from(first_minor);
    let disk = match Disk::new(major, first_minor, minors, dname, sectors, q, read_only) {
        Ok(d) => d,
        Err(e) => {
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, e) };
            return core::ptr::null_mut();
        }
    };
    // SAFETY: caller contract.
    if let Some(m) = unsafe { owner_upgrade(owner) } {
        disk.owner.call_once(|| m);
    }
    if let Some(d) = drv
        && (!mq.is_null()
            || d.ops.getgeo.is_some()
            || d.ops.ioctl.is_some()
            || d.ops.check_media.is_some())
    {
        let has_getgeo = d.ops.getgeo.is_some();
        let has_ioctl = d.ops.ioctl.is_some();
        let has_check_media = d.ops.check_media.is_some();
        match try_box(ModDiskState { drv: d }) {
            Ok(priv_state) => {
                disk.private.call_once(|| priv_state);
                if has_getgeo {
                    disk.getgeo.call_once(|| mod_disk_getgeo);
                }
                if has_ioctl {
                    disk.ioctl.call_once(|| mod_disk_ioctl);
                }
                if has_check_media {
                    disk.check_media.call_once(|| mod_disk_check_media);
                }
            }
            Err(e) => {
                // SAFETY: `err_out` is null or writable (the caller's contract)
                unsafe { set_err(err_out, e) };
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
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, e) };
            return core::ptr::null_mut();
        }
    };
    match try_box(ModDiskHandle { bdev: bdev.clone() }) {
        Ok(h) => Box::into_raw(h).cast::<HkDiskHandle>(),
        Err(e) => {
            del_gendisk(&bdev.disk);
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, e) };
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
    let op = match unsafe { decode_ref(bio) } {
        HkBioRef::Bio(b) => b.op,
        HkBioRef::Rq(r) => r.op(),
    };
    match op {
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
    let flags = match unsafe { decode_ref(bio) } {
        HkBioRef::Bio(b) => b.flags,
        HkBioRef::Rq(r) => r.flags(),
    };
    flags.contains(BioFlags::FUA)
}
export_symbol!(hk_bio_fua);

/// Starting 512-byte sector of `bio`.
///
/// # Safety
/// `bio` must be a valid `*const HkBio`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bio_sector(bio: *const HkBio) -> u64 {
    // SAFETY: caller contract.
    match unsafe { decode_ref(bio) } {
        HkBioRef::Bio(b) => b.sector,
        HkBioRef::Rq(r) => r.sector(),
    }
}
export_symbol!(hk_bio_sector);

/// Total physical segments across `bio` (or all bios owned by a blk-mq `Request`).
///
/// # Safety
/// `bio` must be a valid `*const HkBio`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bio_nr_segs(bio: *const HkBio) -> usize {
    if bio.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    match unsafe { decode_ref(bio) } {
        HkBioRef::Bio(b) => b.segs.len(),
        HkBioRef::Rq(r) => r.nr_segs(),
    }
}
export_symbol!(hk_bio_nr_segs);

/// Read the `idx`-th physical segment across `bio` (or all bios owned by a blk-mq `Request`).
///
/// # Safety
/// `bio` must be a valid `*const HkBio`; output pointers must be writable when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bio_seg(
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
    let seg = match unsafe { decode_ref(bio) } {
        HkBioRef::Bio(b) => b.segs.get(idx),
        HkBioRef::Rq(r) => r.segs().nth(idx),
    };
    let Some(s) = seg else {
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
export_symbol!(hk_bio_seg);

/// Copy up to `cap` physical segments of `bio` (or all bios owned by a blk-mq
/// `Request`) into `out` in a single O(N) pass, returning the number of segments
/// written.
///
/// # Safety
/// `bio` must be a live `*const HkBio` and `out` must be writable for `cap`
/// `HkBioSeg` entries (when `cap > 0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bio_fill_segs(
    bio: *const HkBio,
    out: *mut HkBioSeg,
    cap: usize,
) -> usize {
    if bio.is_null() || out.is_null() || cap == 0 {
        return 0;
    }
    let mut n = 0usize;
    // Written through the pointer: the module's buffer may be
    // uninitialized, which no `&mut [HkBioSeg]` may cover
    let mut put = |seg: HkBioSeg| {
        // SAFETY: `n < cap` (each walk below takes at most `cap`), so
        // the entry is inside the buffer the caller says is writable
        unsafe { out.add(n).write(seg) };
        n += 1;
    };
    // SAFETY: caller guarantees `bio` is live.
    match unsafe { decode_ref(bio) } {
        HkBioRef::Bio(b) => {
            for s in b.segs.iter().take(cap) {
                put(HkBioSeg {
                    frame: s.frame,
                    offset: s.offset,
                    len: s.len,
                });
            }
        }
        HkBioRef::Rq(r) => {
            for s in r.segs().take(cap) {
                put(HkBioSeg {
                    frame: s.frame,
                    offset: s.offset,
                    len: s.len,
                });
            }
        }
    }
    n
}
export_symbol!(hk_bio_fill_segs);

/// Complete a `bio` (or blk-mq `Request`) with `errno` (`0` = Ok, `< 0` = error).
///
/// # Safety
/// `bio` must be an owned pointer delivered to `submit_bio` (or `queue_rq`) and not yet completed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_bio_endio(bio: *mut HkBio, errno: i32) {
    if bio.is_null() {
        return;
    }
    let status = if errno == 0 {
        Ok(())
    } else {
        Err(errno_to_err(errno))
    };
    // SAFETY: caller transfers ownership of `bio`.
    match unsafe { decode_owned(bio) } {
        HkBioOwned::Bio(mut b) => {
            b.status = status;
            bio_endio(b);
        }
        HkBioOwned::Rq(mut r) => {
            r.set_status(status);
            r.complete();
        }
    }
}
export_symbol!(hk_bio_endio);

// Block major unregister & blk-mq C-ABI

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
    let status = if errno == 0 {
        Ok(())
    } else {
        Err(errno_to_err(errno))
    };
    // SAFETY: caller contract.
    match unsafe { decode_mut(bio) } {
        HkBioMut::Bio(b) => b.status = status,
        HkBioMut::Rq(r) => r.set_status(status),
    }
}
export_symbol!(hk_bio_set_status);

/// Append a completed request (with status already set via `hk_bio_set_status`)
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
    // SAFETY: caller contract transfers ownership of blk-mq `Request` into `list`.
    let rq = unsafe { decode_rq_owned(bio) };
    // SAFETY: caller contract (`list` is `&mut RequestList`).
    unsafe { &mut *list.cast::<RequestList>() }.push(rq);
}
export_symbol!(hk_bio_list_push);

struct ModMqOps {
    ops: HkMqOps,
}

// SAFETY: module warrants blk-mq hardware queue context is Send.
unsafe impl Send for ModMqOps {}

impl MqOps for ModMqOps {
    fn queue_rq(&mut self, rq: Box<Request>) -> Queued {
        let raw = encode_rq(rq);
        let mut err = KernelError::Io.to_errno_neg();
        // SAFETY: `queue_rq` runs under the hctx IrqSpinlock; if it returns
        // STARTED it keeps `raw`, otherwise we reclaim ownership below.
        let rc = unsafe { (self.ops.queue_rq)(self.ops.ctx, raw, &raw mut err) };
        match rc {
            HK_MQ_STARTED => Queued::Started,
            HK_MQ_BUSY => {
                // SAFETY: driver returned BUSY and did not retain `raw`.
                Queued::Busy(unsafe { decode_rq_owned(raw) })
            }
            HK_MQ_RESOURCE => {
                // SAFETY: driver returned RESOURCE and did not retain `raw`.
                Queued::Resource(unsafe { decode_rq_owned(raw) })
            }
            _ => {
                // SAFETY: driver returned FAILED and did not retain `raw`.
                Queued::Failed(unsafe { decode_rq_owned(raw) }, errno_to_err(err))
            }
        }
    }

    fn commit(&mut self) {
        // SAFETY: module callback contract.
        unsafe { (self.ops.commit)(self.ops.ctx) };
    }

    fn complete(&mut self, done: &mut RequestList) {
        let list = core::ptr::from_mut(done).cast::<HkBioList>();
        // SAFETY: `list` is valid for the duration of this call.
        unsafe { (self.ops.complete)(self.ops.ctx, list) };
    }

    fn depth(&self) -> usize {
        self.ops.depth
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
/// `err_out` must be null or valid for a write of an `i32`.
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
        // SAFETY: `err_out` is null or writable (the caller's contract)
        unsafe { set_err(err_out, KernelError::InvalidArgument) };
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
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, e) };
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
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, e) };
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
                // SAFETY: `err_out` is null or writable (the caller's contract)
                unsafe { set_err(err_out, e) };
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
                // SAFETY: `err_out` is null or writable (the caller's contract)
                unsafe { set_err(err_out, e) };
                return core::ptr::null_mut();
            }
        }
    }

    match BlkMq::with_polls(hw_vec.into_vec(), poll_vec.into_vec()) {
        Ok(a) => Arc::into_raw(a).cast_mut().cast::<HkBlkMq>(),
        Err(e) => {
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, e) };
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
