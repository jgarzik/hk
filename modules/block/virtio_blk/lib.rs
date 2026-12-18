//! Loadable Virtio Block Device Driver (`virtio_blk.ko`, Linux
//! `drivers/block/virtio_blk.c`).
//!
//! Full blk-mq driver supporting multi-queue, MSI-X managed per-CPU affinity,
//! poll queues (`virtio_blk.poll_queues=<N>` for `IORING_SETUP_IOPOLL`),
//! indirect descriptor tables, `HDIO_GETGEO`, and hot-unplug/module unload.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicPtr, AtomicU8, AtomicU32, Ordering};

use hk_mod::dev::DeviceRef;
use hk_mod::dma::{DmaCoherent, DmaDirection, DmaMapping, FRAME_SIZE, phys_to_virt};
use hk_mod::drv_abi::{
    HK_MQ_BUSY, HK_MQ_FAILED, HK_MQ_STARTED, HkBio, HkBioList, HkBioSeg, HkDevice, HkHdGeometry,
    HkMqDiskCallbacks, HkMqOps, HkQueueLimits,
};
use hk_mod::err::{EINVAL, EIO, ENODEV, ENOENT, ENOMEM, ENXIO, EOPNOTSUPP, ModResult};
use hk_mod::gendisk::{
    BLK_DEF_MAX_SECTORS_CAP, BioOp, BioRef, BlkMqHandle, DiskRegistration, SECTOR_SHIFT, disk_name,
    register_blkdev, unregister_blkdev,
};
use hk_mod::sync::{Ida, ModuleOwner, SleepMutex, SpinLock};
use hk_mod::{group_cpus_first_cpu, modparam_u32, nr_cpu_ids, printkln, try_arc, try_box, try_vec};
use hk_virtio_abi::{
    Desc, HkVirtioDev, HkVirtioDriverOps, HkVirtioId, Sg, VIRTIO_DEV_ANY_ID, Virtqueue, feature,
    id, set_chain,
};
#[cfg(not(test))]
use hk_virtio_abi::{VirtioDevRef, VirtioDriverReg, VirtioIrq};

mod blk_feature {
    pub const SIZE_MAX: u32 = 1;
    pub const SEG_MAX: u32 = 2;
    pub const GEOMETRY: u32 = 4;
    pub const RO: u32 = 5;
    pub const BLK_SIZE: u32 = 6;
    pub const FLUSH: u32 = 9;
    pub const TOPOLOGY: u32 = 10;
    pub const MQ: u32 = 12;
}

mod cfg {
    pub const CAPACITY: u32 = 0;
    pub const SIZE_MAX: u32 = 8;
    pub const SEG_MAX: u32 = 12;
    pub const CYLINDERS: u32 = 16;
    pub const HEADS: u32 = 18;
    pub const SECTORS: u32 = 19;
    pub const BLK_SIZE: u32 = 20;
    pub const PHYS_EXP: u32 = 24;
    pub const ALIGNMENT_OFFSET: u32 = 25;
    pub const MIN_IO_SIZE: u32 = 26;
    pub const OPT_IO_SIZE: u32 = 28;
    pub const NUM_QUEUES: u32 = 34;
}

const T_IN: u32 = 0;
const T_OUT: u32 = 1;
const T_FLUSH: u32 = 4;
const S_OK: u8 = 0;
const S_UNSUPP: u8 = 2;

const SLOT: usize = 32;
const PAGE: u32 = 4096;
const VD_MINORS: u16 = 16;
const MAX_SEGS: u32 = 4096 / 16 - 2;
const INLINE_SEGS: usize = 4;
const BIG_TABLES: usize = 8;

#[cfg(not(test))]
mod driver {
    use super::*;

    struct BigTables {
        free: Vec<(Vec<Desc>, Vec<DmaMapping>)>,
    }

    impl BigTables {
        fn new(n: usize, entries: usize, max_segs: usize) -> ModResult<Self> {
            let mut free = Vec::new();
            free.try_reserve_exact(n).map_err(|_| ENOMEM)?;
            for _ in 0..n {
                let tbl = try_vec(entries, Desc::default())?;
                let mut maps = Vec::new();
                maps.try_reserve_exact(max_segs).map_err(|_| ENOMEM)?;
                free.push((tbl, maps));
            }
            Ok(Self { free })
        }

        fn take(&mut self) -> Option<(Vec<Desc>, Vec<DmaMapping>)> {
            self.free.pop()
        }

        fn put(&mut self, t: (Vec<Desc>, Vec<DmaMapping>)) {
            self.free.push(t);
        }
    }

    struct Slot {
        bio: Option<BioRef>,
        table: Vec<Desc>,
        maps: Vec<DmaMapping>,
        small: Option<(Vec<Desc>, Vec<DmaMapping>)>,
        table_dma: Option<DmaMapping>,
    }

    const RESET_NONE: u8 = 0;
    const RESET_OK: u8 = 1;
    const RESET_FAILED: u8 = 2;

    struct VbQueue {
        vdev: VirtioDevRef,
        dma_mask: u64,
        vq: Option<Virtqueue>,
        pool: Option<DmaCoherent>,
        reset_state: Arc<AtomicU8>,
        slots: Vec<Slot>,
        free: Vec<u16>,
        big: BigTables,
        segs: Vec<HkBioSeg>,
        max_segs: usize,
    }

    fn dma_dir(op: BioOp) -> DmaDirection {
        if op == BioOp::Read {
            DmaDirection::FromDevice
        } else {
            DmaDirection::ToDevice
        }
    }

    impl Drop for VbQueue {
        fn drop(&mut self) {
            let vq = self.vq.take();
            let pool = self.pool.take();
            let mut st = self.reset_state.load(Ordering::Acquire);
            if st == RESET_NONE {
                // OOM teardown before probe recorded reset state: reset once here.
                let next = if self.vdev.reset().is_ok() {
                    RESET_OK
                } else {
                    RESET_FAILED
                };
                self.reset_state.store(next, Ordering::Release);
                st = next;
            }
            if st == RESET_OK {
                if let Some(q) = vq {
                    let _ = self.vdev.del_vqs([q]);
                }
                if let Some(p) = pool {
                    // SAFETY: device was reset before freeing this queue's header pool.
                    unsafe { p.free() };
                }
            }
        }
    }

    impl VbQueue {
        fn new(
            vdev: &VirtioDevRef,
            vq_slot: &mut Option<Virtqueue>,
            max_segs: usize,
            reset_state: Arc<AtomicU8>,
        ) -> ModResult<Self> {
            let vq_ref = vq_slot.as_ref().ok_or(ENODEV)?;
            let tags = if vq_ref.indirect() {
                vq_ref.num()
            } else {
                vq_ref.num() / 2
            };
            let dma_mask = vdev.dma_mask();
            let pool = DmaCoherent::alloc(dma_mask, tags as usize * SLOT, FRAME_SIZE, false)
                .ok_or(ENOMEM)?;
            let mut slots = Vec::new();
            if slots.try_reserve_exact(tags as usize).is_err() {
                // SAFETY: `pool` was never given to the device.
                unsafe { pool.free() };
                return Err(ENOMEM);
            }
            for _ in 0..tags {
                let inline_cap = INLINE_SEGS.min(max_segs);
                let tbl = match try_vec(inline_cap + 2, Desc::default()) {
                    Ok(t) => t,
                    Err(e) => {
                        // SAFETY: `pool` was never given to the device.
                        unsafe { pool.free() };
                        return Err(e);
                    }
                };
                let mut maps = Vec::new();
                if maps.try_reserve_exact(inline_cap).is_err() {
                    // SAFETY: `pool` was never given to the device.
                    unsafe { pool.free() };
                    return Err(ENOMEM);
                }
                slots.push(Slot {
                    bio: None,
                    table: tbl,
                    maps,
                    small: None,
                    table_dma: None,
                });
            }
            let mut free = Vec::new();
            if free.try_reserve_exact(tags as usize).is_err() {
                // SAFETY: `pool` was never given to the device.
                unsafe { pool.free() };
                return Err(ENOMEM);
            }
            for t in (0..tags).rev() {
                free.push(t);
            }
            let big = match BigTables::new(BIG_TABLES, max_segs + 2, max_segs) {
                Ok(b) => b,
                Err(e) => {
                    // SAFETY: `pool` was never given to the device.
                    unsafe { pool.free() };
                    return Err(e);
                }
            };
            let segs = match try_vec(max_segs, HkBioSeg::default()) {
                Ok(s) => s,
                Err(e) => {
                    // SAFETY: `pool` was never given to the device.
                    unsafe { pool.free() };
                    return Err(e);
                }
            };
            Ok(Self {
                vdev: vdev.clone(),
                dma_mask,
                vq: vq_slot.take(),
                pool: Some(pool),
                reset_state,
                slots,
                free,
                big,
                segs,
                max_segs,
            })
        }

        #[inline]
        fn vq(&self) -> &Virtqueue {
            self.vq.as_ref().expect("VbQueue::vq live until drop")
        }

        #[inline]
        fn vq_mut(&mut self) -> &mut Virtqueue {
            self.vq.as_mut().expect("VbQueue::vq live until drop")
        }

        #[inline]
        fn pool(&self) -> DmaCoherent {
            self.pool.expect("VbQueue::pool live until drop")
        }

        fn hdr_dma(&self, t: u16) -> u64 {
            self.pool().dma_addr().raw() + (t as usize * SLOT) as u64
        }

        fn status_ptr(&self, t: u16) -> *mut u8 {
            // SAFETY: slot `t` status byte lies inside coherent `pool`.
            unsafe { self.pool().cpu_addr().add(t as usize * SLOT + 16) }
        }

        fn write_hdr(&self, t: u16, ty: u32, sector: u64) {
            // SAFETY: slot `t` header lies inside coherent `pool`.
            let h = unsafe { self.pool().cpu_addr().add(t as usize * SLOT) };
            // SAFETY: writing 16-byte virtio_blk_outhdr + 1-byte status sentinel.
            unsafe {
                core::ptr::write_volatile(h.cast::<u32>(), ty.to_le());
                core::ptr::write_volatile(h.add(4).cast::<u32>(), 0);
                core::ptr::write_volatile(h.add(8).cast::<u64>(), sector.to_le());
                core::ptr::write_volatile(self.status_ptr(t), 0xff);
            }
        }

        fn fill(
            &mut self,
            t: u16,
            bio: &BioRef,
            n: usize,
            table: &mut [Desc],
            maps: &mut Vec<DmaMapping>,
        ) -> bool {
            let op = bio.op();
            let d = dma_dir(op);
            let write = op == BioOp::Read;
            maps.clear();
            set_chain(
                table,
                0,
                Sg {
                    addr: self.hdr_dma(t),
                    len: 16,
                },
                false,
            );
            let got = bio.rq_fill_segs(&mut self.segs[..n]);
            if got != n {
                return false;
            }
            for k in 0..n {
                let seg = self.segs[k];
                // SAFETY: `seg.frame` + `seg.offset` lies within the kernel bio frame.
                let p = unsafe { phys_to_virt(seg.frame).add(seg.offset) };
                // SAFETY: bio frames stay allocated until `complete` drops `maps`.
                let Some(m) = (unsafe { DmaMapping::map(self.dma_mask, p, seg.len, d) }) else {
                    maps.clear();
                    return false;
                };
                let addr = m.dma_addr().raw();
                maps.push(m);
                set_chain(
                    table,
                    k + 1,
                    Sg {
                        addr,
                        len: seg.len as u32,
                    },
                    write,
                );
            }
            set_chain(
                table,
                table.len() - 1,
                Sg {
                    addr: self.hdr_dma(t) + 16,
                    len: 1,
                },
                true,
            );
            true
        }

        fn put_table(&mut self, t: u16, table: Vec<Desc>, mut maps: Vec<DmaMapping>, big: bool) {
            maps.clear();
            if big {
                self.big.put((table, maps));
            } else {
                let s = &mut self.slots[t as usize];
                s.table = table;
                s.maps = maps;
            }
        }

        fn add(&mut self, t: u16, table: &[Desc]) -> Result<Option<DmaMapping>, ()> {
            if !self.vq().indirect() {
                return self
                    .vq_mut()
                    .add_chain(table, t as usize)
                    .map(|()| None)
                    .map_err(|_| ());
            }
            let len = core::mem::size_of_val(table);
            // SAFETY: `table` stays allocated and untouched until `complete` drops the mapping.
            let m = unsafe {
                DmaMapping::map(
                    self.dma_mask,
                    table.as_ptr().cast(),
                    len,
                    DmaDirection::ToDevice,
                )
            }
            .ok_or(())?;
            if self
                .vq_mut()
                .add_indirect(m.dma_addr().raw(), table.len() as u16, t as usize)
                .is_err()
            {
                return Err(());
            }
            Ok(Some(m))
        }

        fn queue_rq(&mut self, bio: BioRef) -> Result<(), (BioRef, Option<i32>)> {
            let n = bio.rq_nr_segs();
            if n > self.max_segs {
                return Err((bio, Some(EIO)));
            }
            if !self.vq().indirect() && usize::from(self.vq().num_free()) < n + 2 {
                return Err((bio, None));
            }
            let Some(t) = self.free.pop() else {
                return Err((bio, None));
            };
            let big = n > INLINE_SEGS;
            let (mut table, mut maps) = if big {
                let Some(b) = self.big.take() else {
                    self.free.push(t);
                    return Err((bio, None));
                };
                b
            } else {
                let s = &mut self.slots[t as usize];
                (core::mem::take(&mut s.table), core::mem::take(&mut s.maps))
            };
            let op = bio.op();
            let ty = match op {
                BioOp::Read => T_IN,
                BioOp::Write => T_OUT,
                BioOp::Flush => T_FLUSH,
            };
            self.write_hdr(t, ty, bio.sector());
            if !self.fill(t, &bio, n, &mut table[..n + 2], &mut maps) {
                self.put_table(t, table, maps, big);
                self.free.push(t);
                return Err((bio, Some(EIO)));
            }
            let Ok(table_dma) = self.add(t, &table[..n + 2]) else {
                self.put_table(t, table, maps, big);
                self.free.push(t);
                return Err((bio, None));
            };
            let s = &mut self.slots[t as usize];
            s.bio = Some(bio);
            if big {
                let small_tbl = core::mem::replace(&mut s.table, table);
                let small_maps = core::mem::replace(&mut s.maps, maps);
                s.small = Some((small_tbl, small_maps));
            } else {
                s.table = table;
                s.maps = maps;
            }
            s.table_dma = table_dma;
            Ok(())
        }

        fn commit(&mut self) {
            self.vq_mut().kick();
        }

        /// # Safety
        /// `done` must be the `*mut HkBioList` supplied to `HkMqOps::complete`.
        unsafe fn complete(&mut self, done: *mut HkBioList) {
            while let Some((t, _)) = self.vq_mut().get() {
                let t = t as u16;
                let Some(mut bio) = self.slots[t as usize].bio.take() else {
                    continue;
                };
                {
                    let s = &mut self.slots[t as usize];
                    // Dropping `table_dma` and clearing `maps` unmaps all streaming DMA buffers.
                    s.table_dma = None;
                    s.maps.clear();
                    if let Some((small_tbl, small_maps)) = s.small.take() {
                        let big_tbl = core::mem::replace(&mut s.table, small_tbl);
                        let big_maps = core::mem::replace(&mut s.maps, small_maps);
                        self.big.put((big_tbl, big_maps));
                    }
                }
                // SAFETY: device wrote status byte before pushing `t` to used ring.
                let st = unsafe { core::ptr::read_volatile(self.status_ptr(t)) };
                let res = match st {
                    S_OK => Ok(()),
                    S_UNSUPP => Err(EOPNOTSUPP),
                    _ => Err(EIO),
                };
                bio.set_status(res);
                self.free.push(t);
                // SAFETY: caller contract.
                unsafe { bio.push_to_list(done) };
            }
        }
    }

    /// # Safety
    /// Kernel blk-mq calls under hctx IrqSpinlock with `ctx` = `Box<VbQueue>`.
    unsafe extern "C" fn vbq_queue_rq(ctx: *mut c_void, bio: *mut HkBio, err_out: *mut i32) -> i32 {
        // SAFETY: `ctx` points to exclusively locked `VbQueue`.
        let q = unsafe { &mut *ctx.cast::<VbQueue>() };
        // SAFETY: kernel transfers `bio` ownership; if Busy/Failed we call `into_raw`
        // so kernel reclaims ownership without dropping.
        let bio_ref = unsafe { BioRef::from_raw(bio) };
        match q.queue_rq(bio_ref) {
            Ok(()) => HK_MQ_STARTED,
            Err((b, None)) => {
                let _ = b.into_raw();
                HK_MQ_BUSY
            }
            Err((b, Some(e))) => {
                let _ = b.into_raw();
                if !err_out.is_null() {
                    // SAFETY: caller contract.
                    unsafe { *err_out = e };
                }
                HK_MQ_FAILED
            }
        }
    }

    /// # Safety
    /// Kernel blk-mq calls under hctx IrqSpinlock with `ctx` = `Box<VbQueue>`.
    unsafe extern "C" fn vbq_commit(ctx: *mut c_void) {
        // SAFETY: `ctx` points to exclusively locked `VbQueue`.
        unsafe { &mut *ctx.cast::<VbQueue>() }.commit();
    }

    /// # Safety
    /// Kernel blk-mq calls under hctx IrqSpinlock with `ctx` = `Box<VbQueue>`.
    unsafe extern "C" fn vbq_complete(ctx: *mut c_void, done: *mut HkBioList) {
        // SAFETY: `ctx` points to exclusively locked `VbQueue`; `done` is valid.
        unsafe { (&mut *ctx.cast::<VbQueue>()).complete(done) };
    }

    /// # Safety
    /// `ctx` came from `Box::into_raw(VbQueue)`.
    unsafe extern "C" fn vbq_drop(ctx: *mut c_void) {
        if !ctx.is_null() {
            // SAFETY: transfers ownership back to drop `VbQueue`.
            unsafe { drop(Box::from_raw(ctx.cast::<VbQueue>())) };
        }
    }

    struct VbGlobals {
        major: u16,
        ida: Ida,
        poll_queues: AtomicU32,
    }

    static GLOBALS: AtomicPtr<VbGlobals> = AtomicPtr::new(core::ptr::null_mut());
    static DRIVER: AtomicPtr<VirtioDriverReg> = AtomicPtr::new(core::ptr::null_mut());

    fn globals() -> Option<&'static VbGlobals> {
        let p = GLOBALS.load(Ordering::Acquire);
        if p.is_null() {
            None
        } else {
            // SAFETY: `GLOBALS` lives for the module's lifetime.
            Some(unsafe { &*p })
        }
    }

    struct VdIndex(u32);

    impl Drop for VdIndex {
        fn drop(&mut self) {
            if let Some(g) = globals() {
                g.ida.free(self.0);
            }
        }
    }

    /// Disk private state (owned by `Disk.private` via `Arc` so `remove()` clears
    /// `vdev` under `SleepMutex` and `_index` frees when the last `Disk` ref drops).
    struct VdDiskState {
        _index: VdIndex,
        capacity: u64,
        vdev: SleepMutex<Option<VirtioDevRef>>,
    }

    /// # Safety
    /// `ctx` points to live `Arc<VdDiskState>`; `geo_out` is writable.
    unsafe extern "C" fn vb_getgeo(ctx: *mut c_void, geo_out: *mut HkHdGeometry) -> i32 {
        if ctx.is_null() || geo_out.is_null() {
            return EINVAL;
        }
        // SAFETY: `ctx` points to live `VdDiskState`.
        let st = unsafe { &*ctx.cast::<VdDiskState>() };
        let g = st.vdev.lock();
        let Some(vdev) = g.as_ref() else {
            return ENXIO;
        };
        let mut geo = HkHdGeometry::default();
        if vdev.has_feature(blk_feature::GEOMETRY) {
            geo.cylinders = vdev.read_config(|d| d.cfg16(cfg::CYLINDERS));
            geo.heads = vdev.read_config(|d| d.cfg8(cfg::HEADS));
            geo.sectors = vdev.read_config(|d| d.cfg8(cfg::SECTORS));
        } else {
            geo.heads = 1 << 6;
            geo.sectors = 1 << 5;
            geo.cylinders = (st.capacity >> 11) as u16;
        }
        // SAFETY: `geo_out` is writable.
        unsafe { *geo_out = geo };
        0
    }

    /// # Safety
    /// `ctx` came from `Arc::into_raw(VdDiskState)`.
    unsafe extern "C" fn vb_drop_disk_state(ctx: *mut c_void) {
        if !ctx.is_null() {
            // SAFETY: transfers ownership back to drop `Arc<VdDiskState>`.
            unsafe { drop(Arc::from_raw(ctx.cast::<VdDiskState>())) };
        }
    }

    struct VbIrq {
        mq: Arc<BlkMqHandle>,
    }

    impl VirtioIrq for VbIrq {
        fn vq_interrupt(&self, vq: Option<u16>) {
            match vq {
                Some(q) => self.mq.complete(usize::from(q)),
                None => self.mq.poll_all(),
            }
        }

        fn config_changed(&self) {}
    }

    struct VirtioBlkBound {
        name: String,
        vdev: VirtioDevRef,
        mq: Arc<BlkMqHandle>,
        disk: SpinLock<Option<DiskRegistration>>,
        disk_state: Arc<VdDiskState>,
        reset_state: Arc<AtomicU8>,
    }

    impl VirtioBlkBound {
        fn shutdown(&self) {
            printkln!("virtio-blk: {} irqs={}", self.name, self.vdev.irqs());
        }

        fn remove(&self) {
            let disk = self.disk.lock().take();
            if let Some(d) = disk {
                let _ = d.del();
            }
            let mut g = self.disk_state.vdev.lock();
            *g = None;
            let ok = self.vdev.reset().is_ok();
            self.vdev.free_irq();
            self.reset_state
                .store(if ok { RESET_OK } else { RESET_FAILED }, Ordering::Release);
            self.mq.release();
            if !ok {
                printkln!("virtio-blk: {}: reset failed", self.vdev.bus_id());
            }
            drop(g);
            printkln!("virtio-blk: {} removed", self.name);
        }
    }

    fn read_limits(vdev: &VirtioDevRef, ring: u16) -> ModResult<HkQueueLimits> {
        let f = |b| vdev.has_feature(b);
        let lbs = match vdev.read_config(|d| d.cfg32(cfg::BLK_SIZE)) {
            n if f(blk_feature::BLK_SIZE) && (512..=PAGE).contains(&n) && n.is_power_of_two() => n,
            _ => 512,
        };
        let pbs = if f(blk_feature::TOPOLOGY) {
            lbs << vdev.read_config(|d| d.cfg8(cfg::PHYS_EXP)).min(12)
        } else {
            lbs
        };
        let topo = |off, read: fn(&VirtioDevRef, u32) -> u32| {
            if f(blk_feature::TOPOLOGY) {
                lbs.saturating_mul(vdev.read_config(|d| read(d, off)))
            } else {
                0
            }
        };
        let io_min = topo(cfg::MIN_IO_SIZE, |d, o| u32::from(d.cfg16(o)));
        let io_opt = topo(cfg::OPT_IO_SIZE, |d, o| d.cfg32(o));
        let alignment_offset = topo(cfg::ALIGNMENT_OFFSET, |d, o| u32::from(d.cfg8(o)));
        let mut seg_max = if f(blk_feature::SEG_MAX) {
            vdev.read_config(|d| d.cfg32(cfg::SEG_MAX))
                .clamp(1, MAX_SEGS)
        } else {
            1
        };
        if !vdev.has_feature(feature::RING_INDIRECT_DESC) {
            seg_max = seg_max.min(u32::from(ring).saturating_sub(2).max(1));
        }
        let size_max = if f(blk_feature::SIZE_MAX) {
            vdev.read_config(|d| d.cfg32(cfg::SIZE_MAX))
        } else {
            u32::MAX
        };
        if size_max < PAGE {
            return Err(EINVAL);
        }
        let lbs_sectors = lbs >> SECTOR_SHIFT;
        Ok(HkQueueLimits {
            logical_block_size: lbs,
            physical_block_size: pbs.min(PAGE),
            max_hw_sectors: u32::MAX / lbs_sectors * lbs_sectors,
            max_sectors: BLK_DEF_MAX_SECTORS_CAP / lbs_sectors * lbs_sectors,
            max_segments: seg_max,
            max_segment_size: size_max,
            dma_alignment: 0,
            io_min,
            io_opt,
            alignment_offset,
            rotational: true,
            nowait: true,
            _pad: [0; 2],
        })
    }

    fn nr_queues(vdev: &VirtioDevRef) -> ModResult<u16> {
        let n = if vdev.has_feature(blk_feature::MQ) {
            vdev.read_config(|d| d.cfg16(cfg::NUM_QUEUES))
        } else {
            1
        };
        if n == 0 {
            return Err(EINVAL);
        }
        let cpus = u16::try_from(nr_cpu_ids()).unwrap_or(u16::MAX);
        match n.min(vdev.num_queues()).min(cpus) {
            0 => Err(ENOENT),
            n => Ok(n),
        }
    }

    fn alloc_vectors(vdev: &VirtioDevRef, nq: u16) -> ModResult<()> {
        let n = nr_cpu_ids();
        let mut cpus = Vec::new();
        cpus.try_reserve_exact(usize::from(nq))
            .map_err(|_| ENOMEM)?;
        for i in 0..u32::from(nq) {
            cpus.push(group_cpus_first_cpu(i, n, u32::from(nq)));
        }
        let _ = vdev.alloc_vectors(&cpus)?;
        Ok(())
    }

    fn nr_poll(nq: u16) -> u16 {
        let want = globals().map_or(0, |g| g.poll_queues.load(Ordering::Relaxed));
        u16::try_from(want)
            .unwrap_or(u16::MAX)
            .min(nq.saturating_sub(1))
    }

    fn setup_queues(
        vdev: &VirtioDevRef,
        reset_state: &Arc<AtomicU8>,
    ) -> ModResult<(Arc<BlkMqHandle>, HkQueueLimits, usize, usize)> {
        let mut vqs: Vec<Virtqueue> = Vec::new();
        let mut ring = u16::MAX;
        let mut npoll = 0u16;
        let r = (|| {
            let nq = nr_queues(vdev)?;
            vqs.try_reserve_exact(usize::from(nq)).map_err(|_| ENOMEM)?;
            npoll = nr_poll(nq);
            alloc_vectors(vdev, nq - npoll)?;
            for i in 0..nq {
                let vq = if i < nq - npoll {
                    vdev.setup_vq(i)?
                } else {
                    vdev.setup_poll_vq(i)?
                };
                ring = ring.min(vq.num());
                vqs.push(vq);
            }
            if ring < 3 {
                return Err(ENODEV);
            }
            read_limits(vdev, ring)
        })();
        let lim = match r {
            Ok(l) => l,
            Err(e) => {
                let _ = vdev.del_vqs(vqs);
                return Err(e);
            }
        };

        let ndef = vqs.len() - usize::from(npoll);
        let mut hw_ops: Vec<HkMqOps> = Vec::new();
        let mut poll_ops: Vec<HkMqOps> = Vec::new();
        if hw_ops.try_reserve_exact(ndef).is_err()
            || poll_ops.try_reserve_exact(usize::from(npoll)).is_err()
        {
            let _ = vdev.del_vqs(vqs);
            return Err(ENOMEM);
        }

        let mut it = vqs.into_iter().enumerate();
        while let Some((i, vq)) = it.next() {
            let mut vq_slot = Some(vq);
            let q = match VbQueue::new(
                vdev,
                &mut vq_slot,
                lim.max_segments as usize,
                Arc::clone(reset_state),
            )
            .and_then(try_box)
            {
                Ok(b) => b,
                Err(e) => {
                    let ok = vdev.reset().is_ok();
                    reset_state.store(if ok { RESET_OK } else { RESET_FAILED }, Ordering::Release);
                    for o in hw_ops.drain(..).chain(poll_ops.drain(..)) {
                        // SAFETY: `o.ctx` came from `Box::into_raw(VbQueue)`.
                        unsafe { vbq_drop(o.ctx) };
                    }
                    let _ = vdev.del_vqs(vq_slot.into_iter().chain(it.map(|(_, q)| q)));
                    return Err(e);
                }
            };
            let depth = q.slots.len();
            let op = HkMqOps {
                ctx: Box::into_raw(q).cast::<c_void>(),
                queue_rq: vbq_queue_rq,
                commit: vbq_commit,
                complete: vbq_complete,
                depth,
                drop_ctx: Some(vbq_drop),
            };
            if i < ndef {
                hw_ops.push(op);
            } else {
                poll_ops.push(op);
            }
        }

        // SAFETY: `hw_ops` and `poll_ops` callbacks match `VbQueue`; on failure
        // `hk_blkmq_create` / `BlkMqHandle::drop` drops every `VbQueue`, whose
        // `Drop` resets the device and frees rings + pools cleanly.
        let mq = unsafe { BlkMqHandle::create_raw(&hw_ops, &poll_ops) }.and_then(try_arc)?;
        Ok((mq, lim, ndef, usize::from(npoll)))
    }

    /// # Safety
    /// Virtio bus calls `probe` with live `dev` and `vdev`.
    pub unsafe extern "C" fn vb_probe(
        _ctx: *mut c_void,
        dev: *const HkDevice,
        vdev_raw: *const HkVirtioDev,
        bound_out: *mut *mut c_void,
    ) -> i32 {
        let Some(g) = globals() else {
            return ENODEV;
        };
        let slot = match try_box(MaybeUninit::<VirtioBlkBound>::uninit()) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let disk_slot = match SpinLock::try_new(None, 0) {
            Ok(l) => l,
            Err(e) => return e,
        };
        // SAFETY: `dev` is a live `Arc<Device>`.
        let Some(dev_ref) = (unsafe { DeviceRef::from_borrowed_raw(dev) }) else {
            return ENODEV;
        };
        // SAFETY: `vdev_raw` is a live `HkVirtioDev`.
        let Some(vdev) = (unsafe { VirtioDevRef::from_borrowed_raw(vdev_raw) }) else {
            return ENODEV;
        };

        let index = VdIndex(g.ida.alloc());
        let i = index.0;
        if i as usize * VD_MINORS as usize > u16::MAX as usize - VD_MINORS as usize {
            return EIO;
        }
        let cap = vdev.read_config(|d| d.cfg64(cfg::CAPACITY));
        let vdev_lock = match SleepMutex::try_new(Some(vdev.clone()), 1) {
            Ok(l) => l,
            Err(e) => return e,
        };
        let disk_state = match try_arc(VdDiskState {
            _index: index,
            capacity: cap,
            vdev: vdev_lock,
        }) {
            Ok(a) => a,
            Err(e) => return e,
        };
        let reset_state = match try_arc(AtomicU8::new(RESET_NONE)) {
            Ok(a) => a,
            Err(e) => return e,
        };

        let (mq, lim, nq, npoll) = match setup_queues(&vdev, &reset_state) {
            Ok(x) => x,
            Err(e) => {
                vdev.free_irq();
                return e;
            }
        };

        let fail_mq = |e: i32| {
            let ok = vdev.reset().is_ok();
            vdev.free_irq();
            reset_state.store(if ok { RESET_OK } else { RESET_FAILED }, Ordering::Release);
            mq.release();
            e
        };

        if let Err(e) = vdev.request_irq(VbIrq {
            mq: Arc::clone(&mq),
        }) {
            printkln!("virtio-blk: no IRQ ({})", e);
            return fail_mq(ENODEV);
        }
        vdev.ready();

        let wc = vdev.has_feature(blk_feature::FLUSH);
        let ro = vdev.has_feature(blk_feature::RO);
        let dname = disk_name("vd", i);
        let owner = ModuleOwner::capture();
        let cbs = HkMqDiskCallbacks {
            ctx: Arc::into_raw(Arc::clone(&disk_state))
                .cast_mut()
                .cast::<c_void>(),
            getgeo: Some(vb_getgeo),
            ioctl: None,
            drop_ctx: Some(vb_drop_disk_state),
        };
        // SAFETY: `cbs` callbacks match `VdDiskState`; kernel drops `ctx` on failure.
        let disk_reg = match unsafe {
            DiskRegistration::add_mq_raw(
                g.major,
                i as u16 * VD_MINORS,
                VD_MINORS,
                &dname,
                cap,
                lim,
                wc,
                ro,
                Some(&dev_ref),
                Some(&owner),
                &mq,
                Some(cbs),
            )
        } {
            Ok(d) => d,
            Err(e) => return fail_mq(e),
        };

        printkln!(
            "virtio-blk: {} {} sectors, {}/{} bytes, {} queues ({}), {} poll{}{}",
            dname,
            cap,
            lim.logical_block_size,
            lim.physical_block_size,
            nq,
            if vdev.msix() { "MSI-X" } else { "INTx" },
            npoll,
            if wc { ", write cache" } else { "" },
            if ro { ", read-only" } else { "" },
        );

        *disk_slot.lock() = Some(disk_reg);
        let boxed = Box::write(
            slot,
            VirtioBlkBound {
                name: dname,
                vdev,
                mq,
                disk: disk_slot,
                disk_state,
                reset_state,
            },
        );
        // SAFETY: `bound_out` is a valid writable output pointer.
        unsafe { *bound_out = Box::into_raw(boxed).cast::<c_void>() };
        0
    }

    /// # Safety
    /// `bound` came from `vb_probe`.
    pub unsafe extern "C" fn vb_remove(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: `bound` points to live `VirtioBlkBound`.
            unsafe { &*bound.cast::<VirtioBlkBound>() }.remove();
        }
    }

    /// # Safety
    /// `bound` came from `vb_probe`.
    pub unsafe extern "C" fn vb_shutdown(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: `bound` points to live `VirtioBlkBound`.
            unsafe { &*bound.cast::<VirtioBlkBound>() }.shutdown();
        }
    }

    /// # Safety
    /// `bound` came from `Box::into_raw(VirtioBlkBound)`.
    pub unsafe extern "C" fn vb_drop_bound(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: transfers ownership back to drop `VirtioBlkBound`.
            unsafe { drop(Box::from_raw(bound.cast::<VirtioBlkBound>())) };
        }
    }

    pub extern "C" fn virtio_blk_init() -> i32 {
        let major = match register_blkdev(0, "virtblk") {
            Ok(m) => m,
            Err(e) => return e,
        };
        let ida = match Ida::try_new() {
            Ok(i) => i,
            Err(e) => {
                unregister_blkdev(major, "virtblk");
                return e;
            }
        };
        let poll_queues = modparam_u32("virtio_blk", "poll_queues").unwrap_or(0);
        let g = match try_box(VbGlobals {
            major,
            ida,
            poll_queues: AtomicU32::new(poll_queues),
        }) {
            Ok(b) => b,
            Err(e) => {
                unregister_blkdev(major, "virtblk");
                return e;
            }
        };
        let drv_slot = match try_box(MaybeUninit::<VirtioDriverReg>::uninit()) {
            Ok(s) => s,
            Err(e) => {
                unregister_blkdev(major, "virtblk");
                return e;
            }
        };
        GLOBALS.store(Box::into_raw(g), Ordering::Release);

        static IDS: [HkVirtioId; 1] = [HkVirtioId {
            device: id::BLOCK,
            vendor: VIRTIO_DEV_ANY_ID,
        }];
        let features = [
            blk_feature::SIZE_MAX,
            blk_feature::SEG_MAX,
            blk_feature::GEOMETRY,
            blk_feature::RO,
            blk_feature::BLK_SIZE,
            blk_feature::FLUSH,
            blk_feature::TOPOLOGY,
            blk_feature::MQ,
        ]
        .iter()
        .fold(0u64, |f, b| f | (1u64 << b));

        let ops = HkVirtioDriverOps {
            ctx: core::ptr::null_mut(),
            features,
            probe: vb_probe,
            remove: Some(vb_remove),
            shutdown: Some(vb_shutdown),
            drop_bound: Some(vb_drop_bound),
            drop_ctx: None,
        };
        // SAFETY: callbacks match `VirtioBlkBound`; `GLOBALS` is live during `probe`.
        let drv =
            match unsafe { VirtioDriverReg::register_raw("virtio_blk", "virtio_blk", &IDS, ops) } {
                Ok(d) => d,
                Err(e) => {
                    let p = GLOBALS.swap(core::ptr::null_mut(), Ordering::AcqRel);
                    if !p.is_null() {
                        // SAFETY: `p` came from `Box::into_raw` above.
                        unsafe { drop(Box::from_raw(p)) };
                    }
                    unregister_blkdev(major, "virtblk");
                    return e;
                }
            };
        let drv_box = Box::write(drv_slot, drv);
        DRIVER.store(Box::into_raw(drv_box), Ordering::Release);
        0
    }

    pub extern "C" fn virtio_blk_exit() {
        // Unregister driver first so all disks unbind while `GLOBALS` is still live.
        let dp = DRIVER.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !dp.is_null() {
            // SAFETY: `dp` came from `Box::into_raw` in `virtio_blk_init`.
            unsafe { drop(Box::from_raw(dp)) };
        }
        let p = GLOBALS.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !p.is_null() {
            // SAFETY: `p` came from `Box::into_raw` in `virtio_blk_init`.
            let g = unsafe { Box::from_raw(p) };
            let major = g.major;
            drop(g);
            unregister_blkdev(major, "virtblk");
        }
    }

    hk_mod::define_module! {
        name: "virtio_blk",
        license: "MIT",
        description: "Virtio block device driver",
        alias: "virtio:d00000002v*",
        init: virtio_blk_init,
        exit: Some(virtio_blk_exit),
    }
}
