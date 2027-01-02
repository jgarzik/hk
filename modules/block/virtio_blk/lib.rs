//! Loadable Virtio Block Device Driver (`virtio_blk.ko`, Linux
//! `drivers/block/virtio_blk.c`).
//!
//! Full blk-mq driver supporting multi-queue, MSI-X managed per-CPU affinity,
//! poll queues (`virtio_blk.poll_queues=<N>` for `IORING_SETUP_IOPOLL`),
//! indirect descriptor tables, `HDIO_GETGEO`, and hot-unplug/module unload.

#![cfg_attr(not(test), no_std)]
#![cfg_attr(
    test,
    allow(
        dead_code,
        unused_imports,
        reason = "module entrypoints are cfg(not(test))"
    )
)]

#[cfg(not(test))]
extern crate alloc;

#[cfg(not(test))]
use alloc::string::String;
#[cfg(not(test))]
use alloc::sync::Arc;
#[cfg(not(test))]
use alloc::vec::Vec;
#[cfg(not(test))]
use core::mem::offset_of;
#[cfg(not(test))]
use core::sync::atomic::{AtomicU8, AtomicU32, Ordering};

#[cfg(not(test))]
use hk_mod::abi::PAGE_SIZE;
use hk_mod::dev::DeviceRef;
#[cfg(not(test))]
use hk_mod::dma::{DmaAddr, DmaDirection, DmaMapping, DmaRing, dma_max_mapping_size, phys_to_virt};
#[cfg(not(test))]
use hk_mod::drv_abi::{HkBioSeg, HkHdGeometry, HkQueueLimits, WriteCache};
#[cfg(not(test))]
use hk_mod::err::{EINVAL, EIO, ENODEV, ENOENT, ENOMEM, ENXIO, EOPNOTSUPP, ModResult};
#[cfg(not(test))]
use hk_mod::gendisk::{
    BLK_DEF_MAX_SECTORS_CAP, BioListRef, BioOp, BioRef, BlkMqHandle, DiskConfig, DiskOps,
    DiskRegistration, MqOps, MqQueued, SECTOR_SHIFT, disk_name, register_blkdev, unregister_blkdev,
};
#[cfg(not(test))]
use hk_mod::sync::{Ida, ModuleOwner, SleepMutex, SpinLock};
#[cfg(not(test))]
use hk_mod::{group_cpus_first_cpu, modparam_u32, num_online_cpus, printkln, try_arc, try_vec};
#[cfg(not(test))]
use hk_virtio_abi::{
    Desc, HkVirtioId, Sg, VIRTIO_DEV_ANY_ID, VirtioDevRef, VirtioDriverOps, VirtioDriverReg,
    VirtioIrq, Virtqueue, feature, id, set_chain,
};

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

const VD_MINORS: u16 = 16;
const MAX_SEGS: u32 = 4096 / 16 - 2;
const INLINE_SEGS: usize = 4;
const BIG_TABLES: usize = 8;

#[cfg(not(test))]
mod driver {
    use super::*;

    /// Why a request was not started
    enum Refused {
        /// The virtqueue or its tables are full: a completion makes room
        Busy,
        /// No mapping to be had now (Linux: virtblk_map_data's -ENOMEM)
        Resource,
        /// It never can be
        Failed(i32),
    }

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
        // Drop order: unmap DMA before freeing backing `table` / `bio` pages.
        table_dma: Option<DmaMapping>,
        maps: Vec<DmaMapping>,
        small: Option<(Vec<Desc>, Vec<DmaMapping>)>,
        table: Vec<Desc>,
        bio: Option<BioRef>,
    }

    const RESET_NONE: u8 = 0;
    const RESET_OK: u8 = 1;
    const RESET_FAILED: u8 = 2;

    /// One coherent request header + status byte slot in `VbQueue::pool` (32 bytes).
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct BlkSlot {
        ty: u32,
        reserved: u32,
        sector: u64,
        status: u8,
        _pad: [u8; 15],
    }

    const _: () = assert!(core::mem::size_of::<BlkSlot>() == 32);

    hk_mod::pod!(BlkSlot {
        ty,
        reserved,
        sector,
        status,
        _pad,
    });

    struct VbQueue {
        vdev: VirtioDevRef,
        dma_mask: u64,
        vq: Option<Virtqueue>,
        pool: Option<DmaRing<BlkSlot>>,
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
                drop(pool);
            } else if let Some(p) = pool {
                // Device ignored reset: leak header pool so hardware cannot DMA into freed pages.
                core::mem::forget(p);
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
            let pool =
                DmaRing::<BlkSlot>::alloc(dma_mask, usize::from(tags), false).ok_or(ENOMEM)?;
            let mut slots = Vec::new();
            slots
                .try_reserve_exact(usize::from(tags))
                .map_err(|_| ENOMEM)?;
            for _ in 0..tags {
                let inline_cap = INLINE_SEGS.min(max_segs);
                let tbl = try_vec(inline_cap + 2, Desc::default())?;
                let mut maps = Vec::new();
                maps.try_reserve_exact(inline_cap).map_err(|_| ENOMEM)?;
                slots.push(Slot {
                    bio: None,
                    table: tbl,
                    maps,
                    small: None,
                    table_dma: None,
                });
            }
            let mut free = Vec::new();
            free.try_reserve_exact(usize::from(tags))
                .map_err(|_| ENOMEM)?;
            for t in (0..tags).rev() {
                free.push(t);
            }
            let big = BigTables::new(BIG_TABLES, max_segs + 2, max_segs)?;
            let segs = try_vec(max_segs, HkBioSeg::default())?;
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
        fn pool(&self) -> &DmaRing<BlkSlot> {
            self.pool.as_ref().expect("VbQueue::pool live until drop")
        }

        fn hdr_dma(&self, t: u16) -> DmaAddr {
            self.pool()
                .dma_addr_of(usize::from(t))
                .expect("virtio-blk tag in bounds")
        }

        fn status_dma(&self, t: u16) -> DmaAddr {
            self.hdr_dma(t)
                .offset(offset_of!(BlkSlot, status))
                .expect("virtio-blk status offset")
        }

        fn write_hdr(&self, t: u16, ty: u32, sector: u64) {
            self.pool().write(
                usize::from(t),
                BlkSlot {
                    ty: ty.to_le(),
                    reserved: 0,
                    sector: sector.to_le(),
                    status: 0xff,
                    _pad: [0; 15],
                },
            );
        }

        fn read_status(&self, t: u16) -> u8 {
            self.pool()
                .read_field(usize::from(t), offset_of!(BlkSlot, status))
        }

        fn fill(
            &mut self,
            t: u16,
            bio: &BioRef,
            n: usize,
            table: &mut [Desc],
            maps: &mut Vec<DmaMapping>,
        ) -> Result<(), Refused> {
            let op = bio.op();
            let d = dma_dir(op);
            let write = op == BioOp::Read;
            maps.clear();
            set_chain(table, 0, Sg::new(self.hdr_dma(t), 16), false);
            let got = bio.fill_segs(&mut self.segs[..n]);
            if got != n {
                return Err(Refused::Failed(EIO));
            }
            for k in 0..n {
                let seg = self.segs[k];
                // SAFETY: `seg.frame` + `seg.offset` lies within the kernel bio frame.
                let p = unsafe { phys_to_virt(seg.frame).add(seg.offset) };
                // SAFETY: bio frames stay allocated until `complete` drops `maps`.
                let Some(m) = (unsafe { DmaMapping::map(self.dma_mask, p, seg.len, d) }) else {
                    maps.clear();
                    return Err(Refused::Resource);
                };
                let addr = m.dma_addr();
                maps.push(m);
                set_chain(table, k + 1, Sg::new(addr, seg.len as u32), write);
            }
            set_chain(table, table.len() - 1, Sg::new(self.status_dma(t), 1), true);
            Ok(())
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

        fn add(&mut self, t: u16, table: &[Desc]) -> Result<Option<DmaMapping>, Refused> {
            if !self.vq().indirect() {
                return self
                    .vq_mut()
                    .add_chain(table, t as usize)
                    .map(|()| None)
                    .map_err(|_| Refused::Busy);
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
            .ok_or(Refused::Resource)?;
            if self
                .vq_mut()
                .add_indirect(m.dma_addr(), table.len() as u16, t as usize)
                .is_err()
            {
                return Err(Refused::Busy);
            }
            Ok(Some(m))
        }

        fn queue_rq(&mut self, bio: BioRef) -> Result<(), (BioRef, Refused)> {
            let n = bio.nr_segs();
            if n > self.max_segs {
                return Err((bio, Refused::Failed(EIO)));
            }
            if !self.vq().indirect() && usize::from(self.vq().num_free()) < n + 2 {
                return Err((bio, Refused::Busy));
            }
            let Some(t) = self.free.pop() else {
                return Err((bio, Refused::Busy));
            };
            let big = n > INLINE_SEGS;
            let (mut table, mut maps) = if big {
                let Some(b) = self.big.take() else {
                    self.free.push(t);
                    return Err((bio, Refused::Busy));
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
            let table_dma = match self
                .fill(t, &bio, n, &mut table[..n + 2], &mut maps)
                .and_then(|()| self.add(t, &table[..n + 2]))
            {
                Ok(m) => m,
                Err(why) => {
                    self.put_table(t, table, maps, big);
                    self.free.push(t);
                    return Err((bio, why));
                }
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

        fn complete(&mut self, done: &mut BioListRef) {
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
                let st = self.read_status(t);
                let res = match st {
                    S_OK => Ok(()),
                    S_UNSUPP => Err(EOPNOTSUPP),
                    _ => Err(EIO),
                };
                bio.set_status(res);
                self.free.push(t);
                done.push(bio);
            }
        }
    }

    impl MqOps for VbQueue {
        fn depth(&self) -> usize {
            self.slots.len()
        }

        fn queue_rq(&mut self, bio: BioRef) -> MqQueued {
            match VbQueue::queue_rq(self, bio) {
                Ok(()) => MqQueued::Started,
                Err((b, Refused::Busy)) => MqQueued::Busy(b),
                Err((b, Refused::Resource)) => MqQueued::Resource(b),
                Err((b, Refused::Failed(e))) => MqQueued::Failed(b, e),
            }
        }

        fn commit(&mut self) {
            VbQueue::commit(self);
        }

        fn complete(&mut self, done: &mut BioListRef) {
            VbQueue::complete(self, done);
        }
    }

    struct VbGlobals {
        major: u16,
        ida: Ida,
        poll_queues: AtomicU32,
        owner: ModuleOwner,
    }

    impl Drop for VbGlobals {
        fn drop(&mut self) {
            unregister_blkdev(self.major, "virtblk");
        }
    }

    struct VdIndex {
        id: u32,
        globals: Arc<VbGlobals>,
    }

    impl Drop for VdIndex {
        fn drop(&mut self) {
            self.globals.ida.free(self.id);
        }
    }

    /// Disk private state (owned by `Disk.private` via `Arc` so `remove()` clears
    /// `vdev` under `SleepMutex` and `_index` frees when the last `Disk` ref drops).
    struct VdDiskState {
        _index: VdIndex,
        capacity: u64,
        vdev: SleepMutex<Option<VirtioDevRef>>,
    }

    struct VdDiskOps(Arc<VdDiskState>);

    impl DiskOps for VdDiskOps {
        const HAS_GETGEO: bool = true;

        fn getgeo(&self) -> ModResult<HkHdGeometry> {
            let g = self.0.vdev.lock();
            let Some(vdev) = g.as_ref() else {
                return Err(ENXIO);
            };
            let mut geo = HkHdGeometry::default();
            if vdev.has_feature(blk_feature::GEOMETRY) {
                geo.cylinders = vdev.read_config(|d| d.cfg16(cfg::CYLINDERS));
                geo.heads = vdev.read_config(|d| d.cfg8(cfg::HEADS));
                geo.sectors = vdev.read_config(|d| d.cfg8(cfg::SECTORS));
            } else {
                geo.heads = 1 << 6;
                geo.sectors = 1 << 5;
                geo.cylinders = (self.0.capacity >> 11) as u16;
            }
            Ok(geo)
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
            n if f(blk_feature::BLK_SIZE)
                && (512..=PAGE_SIZE as u32).contains(&n)
                && n.is_power_of_two() =>
            {
                n
            }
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
        if size_max < PAGE_SIZE as u32 {
            return Err(EINVAL);
        }
        // Linux virtio_max_dma_size
        let size_max =
            size_max.min(u32::try_from(dma_max_mapping_size(vdev.dma_mask())).unwrap_or(u32::MAX));
        let lbs_sectors = lbs >> SECTOR_SHIFT;
        Ok(HkQueueLimits {
            logical_block_size: lbs,
            physical_block_size: pbs.min(PAGE_SIZE as u32),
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
        let cpus = u16::try_from(num_online_cpus()).unwrap_or(u16::MAX);
        match n.min(vdev.num_queues()).min(cpus) {
            0 => Err(ENOENT),
            n => Ok(n),
        }
    }

    fn alloc_vectors(vdev: &VirtioDevRef, nq: u16) -> ModResult<()> {
        let n = num_online_cpus();
        let mut cpus = Vec::new();
        cpus.try_reserve_exact(usize::from(nq))
            .map_err(|_| ENOMEM)?;
        for i in 0..u32::from(nq) {
            cpus.push(group_cpus_first_cpu(i, n, u32::from(nq)));
        }
        let _ = vdev.alloc_vectors(&cpus)?;
        Ok(())
    }

    fn nr_poll(g: &VbGlobals, nq: u16) -> u16 {
        let want = g.poll_queues.load(Ordering::Relaxed);
        u16::try_from(want)
            .unwrap_or(u16::MAX)
            .min(nq.saturating_sub(1))
    }

    fn setup_queues(
        g: &VbGlobals,
        vdev: &VirtioDevRef,
        reset_state: &Arc<AtomicU8>,
    ) -> ModResult<(Arc<BlkMqHandle>, HkQueueLimits, usize, usize)> {
        let mut vqs: Vec<Virtqueue> = Vec::new();
        let mut ring = u16::MAX;
        let mut npoll = 0u16;
        let r = (|| {
            let nq = nr_queues(vdev)?;
            vqs.try_reserve_exact(usize::from(nq)).map_err(|_| ENOMEM)?;
            npoll = nr_poll(g, nq);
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
        let mut hw_queues: Vec<VbQueue> = Vec::new();
        let mut poll_queues: Vec<VbQueue> = Vec::new();
        if hw_queues.try_reserve_exact(ndef).is_err()
            || poll_queues.try_reserve_exact(usize::from(npoll)).is_err()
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
            ) {
                Ok(q) => q,
                Err(e) => {
                    let ok = vdev.reset().is_ok();
                    reset_state.store(if ok { RESET_OK } else { RESET_FAILED }, Ordering::Release);
                    drop(hw_queues);
                    drop(poll_queues);
                    let _ = vdev.del_vqs(vq_slot.into_iter().chain(it.map(|(_, q)| q)));
                    return Err(e);
                }
            };
            if i < ndef {
                hw_queues.push(q);
            } else {
                poll_queues.push(q);
            }
        }

        let mq = BlkMqHandle::create(hw_queues, poll_queues).and_then(try_arc)?;
        Ok((mq, lim, ndef, usize::from(npoll)))
    }

    struct VirtioBlkDriver {
        globals: Arc<VbGlobals>,
    }

    impl VirtioDriverOps for VirtioBlkDriver {
        type Bound = VirtioBlkBound;

        fn features(&self) -> u64 {
            [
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
            .fold(0u64, |f, b| f | (1u64 << b))
        }

        fn probe(&self, dev_ref: &DeviceRef, vdev: &VirtioDevRef) -> ModResult<VirtioBlkBound> {
            let g = &self.globals;
            let disk_slot = SpinLock::try_new(None, 0)?;

            let index = VdIndex {
                id: g.ida.alloc(),
                globals: Arc::clone(g),
            };
            let i = index.id;
            if i as usize * VD_MINORS as usize > u16::MAX as usize - VD_MINORS as usize {
                return Err(EIO);
            }
            let cap = vdev.read_config(|d| d.cfg64(cfg::CAPACITY));
            let vdev_lock = SleepMutex::try_new(Some(vdev.clone()), 1)?;
            let disk_state = try_arc(VdDiskState {
                _index: index,
                capacity: cap,
                vdev: vdev_lock,
            })?;
            let reset_state = try_arc(AtomicU8::new(RESET_NONE))?;

            let (mq, lim, nq, npoll) = match setup_queues(g, vdev, &reset_state) {
                Ok(x) => x,
                Err(e) => {
                    vdev.free_irq();
                    return Err(e);
                }
            };

            let fail_mq = |e: i32| {
                let ok = vdev.reset().is_ok();
                vdev.free_irq();
                reset_state.store(if ok { RESET_OK } else { RESET_FAILED }, Ordering::Release);
                mq.release();
                Err(e)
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
            let cfg = DiskConfig {
                major: g.major,
                first_minor: i as u16 * VD_MINORS,
                minors: VD_MINORS,
                name: &dname,
                sectors: cap,
                limits: lim,
                cache: if wc {
                    WriteCache::Back
                } else {
                    WriteCache::Through
                },
                read_only: ro,
                parent: Some(dev_ref),
                owner: Some(&g.owner),
            };
            let disk_reg = match DiskRegistration::add_mq_with_ops(
                &cfg,
                &mq,
                VdDiskOps(Arc::clone(&disk_state)),
            ) {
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
            Ok(VirtioBlkBound {
                name: dname,
                vdev: vdev.clone(),
                mq,
                disk: disk_slot,
                disk_state,
                reset_state,
            })
        }

        fn remove(&self, bound: &VirtioBlkBound) {
            bound.remove();
        }

        fn shutdown(&self, bound: &VirtioBlkBound) {
            bound.shutdown();
        }
    }

    fn virtio_blk_init() -> ModResult<VirtioDriverReg> {
        let owner = ModuleOwner::capture()?;
        let major = register_blkdev(0, "virtblk")?;
        let ida = match Ida::try_new() {
            Ok(i) => i,
            Err(e) => {
                unregister_blkdev(major, "virtblk");
                return Err(e);
            }
        };
        let poll_queues = modparam_u32("virtio_blk", "poll_queues").unwrap_or(0);
        // `VbGlobals::drop` unregisters `major` on any subsequent error or unload.
        let globals = try_arc(VbGlobals {
            major,
            ida,
            poll_queues: AtomicU32::new(poll_queues),
            owner,
        })?;
        static IDS: [HkVirtioId; 1] = [HkVirtioId {
            device: id::BLOCK,
            vendor: VIRTIO_DEV_ANY_ID,
        }];
        VirtioDriverReg::register(
            "virtio_blk",
            "virtio_blk",
            &IDS,
            Some(&globals.owner),
            VirtioBlkDriver {
                globals: Arc::clone(&globals),
            },
        )
    }

    hk_mod::define_module! {
        name: "virtio_blk",
        license: "MIT",
        description: "Virtio block device driver",
        alias: "virtio:d00000002v*",
        state: VirtioDriverReg,
        init: virtio_blk_init,
    }
}
