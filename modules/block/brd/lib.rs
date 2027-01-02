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
#![cfg_attr(
    test,
    allow(
        dead_code,
        unused_imports,
        reason = "module entrypoints are cfg(not(test))"
    )
)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::vec::Vec;

use hk_mod::abi::PAGE_SIZE;
use hk_mod::dma::{alloc_dma_frame, free_dma_frame, phys_to_virt};
use hk_mod::drv_abi::{HkQueueLimits, WriteCache};
use hk_mod::err::{EINVAL, ENOMEM, ModResult};
use hk_mod::gendisk::{
    BioOp, BioRef, DiskConfig, DiskOps, DiskRegistration, SECTOR_SHIFT, major, register_blkdev,
    unregister_blkdev,
};
use hk_mod::sync::{ModuleOwner, SleepMutex};
use hk_mod::{modparam_u32, printkln};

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
        unsafe { core::ptr::write_bytes(phys_to_virt(frame), 0, PAGE_SIZE) };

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
            let off = (at % PAGE_SIZE as u64) as usize;
            let n = (len - done).min(PAGE_SIZE - off);
            // SAFETY: `done + n <= len` within caller's `mem` buffer.
            let m = unsafe { mem.add(done) };
            match self.page(at / PAGE_SIZE as u64, write)? {
                Some(f) => {
                    // SAFETY: `f` is a valid direct-mapped 4 KiB frame; `off + n <= PAGE_SIZE`.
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
            // `seg.offset + seg.len <= PAGE_SIZE`.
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

impl DiskOps for BrdDevice {
    fn submit_bio(&self, bio: BioRef) {
        let res = self.do_bio(&bio);
        bio.finish(res);
    }
}

struct BrdModuleState {
    disks: Vec<DiskRegistration>,
}

impl Drop for BrdModuleState {
    fn drop(&mut self) {
        for d in self.disks.drain(..) {
            let _ = d.del();
        }
        unregister_blkdev(major::RAMDISK, "ramdisk");
        printkln!("brd: module unloaded");
    }
}

fn brd_init() -> ModResult<BrdModuleState> {
    let rd_nr = modparam_u32("brd", "rd_nr").unwrap_or(DEFAULT_RD_NR);
    if rd_nr == 0 || rd_nr > MAX_RD_NR {
        printkln!("brd: invalid rd_nr={} (1..={})", rd_nr, MAX_RD_NR);
        return Err(EINVAL);
    }
    let rd_size_kb = modparam_u32("brd", "rd_size").unwrap_or(DEFAULT_RD_SIZE_KB);
    if rd_size_kb < 4 {
        printkln!("brd: invalid rd_size={} KiB", rd_size_kb);
        return Err(EINVAL);
    }
    let bytes = u64::from(rd_size_kb) * 1024;
    let sectors = bytes >> SECTOR_SHIFT;

    let owner = ModuleOwner::capture()?;

    if let Err(e) = register_blkdev(major::RAMDISK, "ramdisk") {
        printkln!("brd: register_blkdev failed: {}", e);
        return Err(e);
    }

    let limits = HkQueueLimits {
        rotational: false,
        nowait: true,
        ..HkQueueLimits::default()
    };

    let mut disks = Vec::new();
    if disks.try_reserve_exact(rd_nr as usize).is_err() {
        unregister_blkdev(major::RAMDISK, "ramdisk");
        return Err(ENOMEM);
    }

    for minor in 0..rd_nr as u16 {
        let brd = match BrdDevice::try_new() {
            Ok(d) => d,
            Err(e) => {
                drop(disks);
                unregister_blkdev(major::RAMDISK, "ramdisk");
                return Err(e);
            }
        };
        let name = format!("ram{}", minor);
        let cfg = DiskConfig {
            major: major::RAMDISK,
            first_minor: minor,
            minors: 1,
            name: &name,
            sectors,
            limits,
            cache: WriteCache::Through,
            read_only: false,
            parent: None,
            owner: Some(&owner),
        };
        match DiskRegistration::add_bio(&cfg, brd) {
            Ok(d) => disks.push(d),
            Err(e) => {
                drop(disks);
                unregister_blkdev(major::RAMDISK, "ramdisk");
                return Err(e);
            }
        }
    }

    printkln!(
        "brd: module loaded ({} disk{}, {} KiB each)",
        rd_nr,
        if rd_nr == 1 { "" } else { "s" },
        rd_size_kb
    );
    Ok(BrdModuleState { disks })
}

#[cfg(not(test))]
hk_mod::define_module! {
    name: "brd",
    license: "MIT",
    description: "RAM backed block device driver",
    alias: "block-major-1-*",
    state: BrdModuleState,
    init: brd_init,
}
