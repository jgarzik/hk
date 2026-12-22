//! Loadable RAM Disk Driver (`brd.ko`, Linux `drivers/block/brd.c`).
//!
//! A bio-based block driver (major 1, `ram0..ramN`) backed by sparsely
//! allocated 4 KiB physical frames stored in a `BTreeMap<u64, u64>` under a
//! leaf sleeping mutex (`SleepMutex`). Reads of absent pages return zeros; new
//! frames are allocated and zeroed outside the mutex.
//!
//! Module parameters (matching Linux `brd`):
//! - `rd_nr`: number of RAM disks to create (default 1, max 16)
//! - `rd_size`: size of each RAM disk in KiB (default 8192 = 8 MiB)

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicPtr, Ordering};

use hk_mod::dma::{FRAME_SIZE, alloc_dma_frame, free_dma_frame, phys_to_virt};
use hk_mod::drv_abi::{HkBio, HkDiskOps, HkQueueLimits, WriteCache};
use hk_mod::err::{EINVAL, ENOMEM, ModResult};
use hk_mod::gendisk::{
    BioOp, BioRef, DiskRegistration, SECTOR_SHIFT, major, register_blkdev, unregister_blkdev,
};
use hk_mod::sync::{ModuleOwner, SleepMutex};
use hk_mod::{modparam_u32, printkln, try_box};

const PAGE: u64 = FRAME_SIZE as u64;
const DEFAULT_RD_NR: u32 = 1;
const MAX_RD_NR: u32 = 16;
const DEFAULT_RD_SIZE_KB: u32 = 8192;

/// Backing state for one RAM disk (`ram<minor>`).
struct BrdDevice {
    /// Page index -> physical frame address (thread-context sleeping mutex).
    pages: SleepMutex<BTreeMap<u64, u64>>,
}

impl BrdDevice {
    fn try_new() -> ModResult<Self> {
        Ok(Self {
            pages: SleepMutex::try_new(BTreeMap::new(), 0)?,
        })
    }

    /// Look up page `idx`, allocating and zeroing a physical frame if `alloc` is true.
    fn page(&self, idx: u64, alloc: bool) -> ModResult<Option<u64>> {
        if let Some(&frame) = self.pages.lock().get(&idx) {
            return Ok(Some(frame));
        }
        if !alloc {
            return Ok(None);
        }
        // Allocate and zero the frame outside the spinlock (Linux brd_insert_page).
        let frame = alloc_dma_frame(false).ok_or(ENOMEM)?;
        // SAFETY: `frame` is a freshly allocated 4 KiB frame mapped in the direct map.
        unsafe { core::ptr::write_bytes(phys_to_virt(frame), 0, FRAME_SIZE) };

        // Fallible insertion: if a concurrent writer inserted first, free our frame.
        let mut map = self.pages.lock();
        if let Some(&won) = map.get(&idx) {
            drop(map);
            // SAFETY: `frame` was never published.
            unsafe { free_dma_frame(frame) };
            return Ok(Some(won));
        }
        map.insert(idx, frame);
        Ok(Some(frame))
    }

    /// Copy `len` bytes between disk byte `pos` and kernel virtual pointer `mem`.
    ///
    /// # Safety
    /// `mem` must point to `len` readable (when `write`) or writable (when `!write`) bytes.
    unsafe fn copy(&self, write: bool, pos: u64, mem: *mut u8, len: usize) -> ModResult<()> {
        let mut done = 0usize;
        while done < len {
            let at = pos + done as u64;
            let off = (at % PAGE) as usize;
            let n = (len - done).min(FRAME_SIZE - off);
            // SAFETY: `done + n <= len` within caller's `mem` buffer.
            let m = unsafe { mem.add(done) };
            match self.page(at / PAGE, write)? {
                Some(f) => {
                    // SAFETY: `f` is a valid direct-mapped 4 KiB frame; `off + n <= FRAME_SIZE`.
                    let d = unsafe { phys_to_virt(f).add(off) };
                    if write {
                        // SAFETY: disjoint kernel bio buffer and ramdisk frame.
                        unsafe { core::ptr::copy_nonoverlapping(m, d, n) };
                    } else {
                        // SAFETY: disjoint ramdisk frame and kernel bio buffer.
                        unsafe { core::ptr::copy_nonoverlapping(d, m, n) };
                    }
                }
                None => {
                    // SAFETY: `m..m+n` lies within caller's writable bio buffer.
                    unsafe { core::ptr::write_bytes(m, 0, n) };
                }
            }
            done += n;
        }
        Ok(())
    }

    fn do_bio(&self, bio: &BioRef) -> ModResult<()> {
        let op = bio.op();
        if op == BioOp::Flush {
            return Ok(());
        }
        let write = op == BioOp::Write;
        let mut pos = bio.sector() << SECTOR_SHIFT;
        let nsegs = bio.nr_segs();
        for i in 0..nsegs {
            let Some(seg) = bio.seg(i) else {
                break;
            };
            // SAFETY: `seg.frame` is a kernel-owned bio physical frame and
            // `seg.offset + seg.len <= FRAME_SIZE`.
            let mem = unsafe { phys_to_virt(seg.frame).add(seg.offset) };
            // SAFETY: `mem` covers `seg.len` valid bytes of the bio segment.
            unsafe { self.copy(write, pos, mem, seg.len)? };
            pos += seg.len as u64;
        }
        Ok(())
    }
}

impl Drop for BrdDevice {
    fn drop(&mut self) {
        let map = core::mem::take(&mut *self.pages.lock());
        for (_, f) in map {
            // SAFETY: every frame in `pages` was allocated via `alloc_dma_frame` and
            // is no longer referenced once `BrdDevice` drops.
            unsafe { free_dma_frame(f) };
        }
    }
}

/// # Safety
/// Kernel calls with `ctx` from `Box::into_raw(BrdDevice)` and owned `bio`.
unsafe extern "C" fn brd_submit_bio(ctx: *mut c_void, bio: *mut HkBio) {
    // SAFETY: `ctx` points to live `BrdDevice` owned by `Disk`.
    let dev = unsafe { &*ctx.cast::<BrdDevice>() };
    // SAFETY: kernel transfers ownership of `bio` to `submit_bio`.
    let bio = unsafe { BioRef::from_raw(bio) };
    let res = dev.do_bio(&bio);
    bio.finish(res);
}

/// # Safety
/// Kernel calls once when the `Disk` drops its `BlockDriver`.
unsafe extern "C" fn brd_drop_ctx(ctx: *mut c_void) {
    if !ctx.is_null() {
        // SAFETY: `ctx` came from `Box::into_raw` in `brd_init`.
        unsafe { drop(Box::from_raw(ctx.cast::<BrdDevice>())) };
    }
}

struct BrdModuleState {
    disks: Vec<DiskRegistration>,
}

static STATE: AtomicPtr<BrdModuleState> = AtomicPtr::new(core::ptr::null_mut());

extern "C" fn brd_init() -> i32 {
    let rd_nr = modparam_u32("brd", "rd_nr").unwrap_or(DEFAULT_RD_NR);
    if rd_nr == 0 || rd_nr > MAX_RD_NR {
        printkln!("brd: invalid rd_nr={} (1..={})", rd_nr, MAX_RD_NR);
        return EINVAL;
    }
    let rd_size_kb = modparam_u32("brd", "rd_size").unwrap_or(DEFAULT_RD_SIZE_KB);
    if rd_size_kb < 4 {
        printkln!("brd: invalid rd_size={} KiB", rd_size_kb);
        return EINVAL;
    }
    let bytes = u64::from(rd_size_kb) * 1024;
    let sectors = bytes >> SECTOR_SHIFT;

    if let Err(e) = register_blkdev(major::RAMDISK, "ramdisk") {
        printkln!("brd: register_blkdev failed: {}", e);
        return e;
    }

    let owner = ModuleOwner::capture();
    let limits = HkQueueLimits {
        rotational: false,
        nowait: true,
        ..HkQueueLimits::default()
    };

    let mut disks = Vec::new();
    if disks.try_reserve_exact(rd_nr as usize).is_err() {
        unregister_blkdev(major::RAMDISK, "ramdisk");
        return ENOMEM;
    }

    for minor in 0..rd_nr as u16 {
        let brd = match BrdDevice::try_new() {
            Ok(d) => d,
            Err(e) => {
                drop(disks);
                unregister_blkdev(major::RAMDISK, "ramdisk");
                return e;
            }
        };
        let dev = match try_box(brd) {
            Ok(b) => b,
            Err(e) => {
                drop(disks);
                unregister_blkdev(major::RAMDISK, "ramdisk");
                return e;
            }
        };
        let ops = HkDiskOps {
            ctx: Box::into_raw(dev).cast::<c_void>(),
            submit_bio: Some(brd_submit_bio),
            getgeo: None,
            ioctl: None,
            drop_ctx: Some(brd_drop_ctx),
            check_media: None,
        };
        let name = format!("ram{}", minor);
        // SAFETY: `ops` callbacks match `BrdDevice`; `add_raw` drops `ctx` on failure.
        match unsafe {
            DiskRegistration::add_raw(
                major::RAMDISK,
                minor,
                1,
                &name,
                sectors,
                limits,
                WriteCache::Through,
                false,
                None,
                Some(&owner),
                None,
                Some(ops),
            )
        } {
            Ok(d) => disks.push(d),
            Err(e) => {
                drop(disks);
                unregister_blkdev(major::RAMDISK, "ramdisk");
                return e;
            }
        }
    }

    let state = match try_box(BrdModuleState { disks }) {
        Ok(b) => b,
        Err(e) => {
            unregister_blkdev(major::RAMDISK, "ramdisk");
            return e;
        }
    };
    STATE.store(Box::into_raw(state), Ordering::Release);
    printkln!(
        "brd: module loaded ({} disk{}, {} KiB each)",
        rd_nr,
        if rd_nr == 1 { "" } else { "s" },
        rd_size_kb
    );
    0
}

extern "C" fn brd_exit() {
    let ptr = STATE.swap(core::ptr::null_mut(), Ordering::AcqRel);
    if !ptr.is_null() {
        // SAFETY: `ptr` came from `Box::into_raw` in `brd_init`.
        let st = unsafe { Box::from_raw(ptr) };
        for d in st.disks {
            let _ = d.del();
        }
    }
    unregister_blkdev(major::RAMDISK, "ramdisk");
    printkln!("brd: module unloaded");
}

#[cfg(not(test))]
hk_mod::define_module! {
    name: "brd",
    license: "MIT",
    description: "RAM backed block device driver",
    alias: "block-major-1-*",
    init: brd_init,
    exit: Some(brd_exit),
}
