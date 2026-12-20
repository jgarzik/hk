//! Loadable NVMe PCIe driver runtime (`nvme.ko`, Linux
//! `drivers/nvme/host/{core.c,pci.c}`).
//!
//! Binds PCI class `01:08:02`, initializes the Admin Queue and multi-queue I/O
//! SQ/CQ pairs over `DmaRing`, requests MSI-X/MSI/INTx vectors via
//! `PciDev::alloc_irq_vectors`, and registers each active namespace as a
//! `blk-mq` gendisk (`nvme<ctrl>n<nsid>`).

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::offset_of;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering};

use hk_mod::dev::DeviceRef;
use hk_mod::dma::{
    DmaBox, DmaDirection, DmaMapping, DmaRing, IoMem, IoRemap, dma_max_mapping_size, phys_to_virt,
};
use hk_mod::drv_abi::{
    HK_MQ_FAILED, HK_MQ_RESOURCE, HK_MQ_STARTED, HkBio, HkBioList, HkBioSeg, HkDevice, HkDriverOps,
    HkMqOps, HkQueueLimits, WriteCache,
};
use hk_mod::err::{EINVAL, EIO, ENODEV, ENOMEM, ETIMEDOUT, ModResult};
use hk_mod::gendisk::{
    BioOp, BioRef, BlkMqHandle, DiskRegistration, SECTOR_SHIFT, register_blkdev, unregister_blkdev,
};
use hk_mod::irq::IrqReturn;
use hk_mod::pci::{PCI_IRQ_ALL_TYPES, PciDev, PciDriver, PciId, PciIrqHandler, PciIrqVectors};
use hk_mod::sync::{Completion, Ida, IrqSpinlock, ModuleOwner, SleepMutex, poll_timeout};
use hk_mod::{nr_cpu_ids, printkln, try_arc, try_box, try_to_vec, try_vec};

use crate::PCI_CLASS_STORAGE_NVME;
use crate::proto::{
    CqCursor, IdentifyControllerInfo, IdentifyNamespaceInfo, NvmeCqe, NvmeSqe, cns,
    decode_num_queues_result, parse_active_ns_list,
};
use crate::prp::{
    PRP_PAGE_SIZE, PRPS_PER_PAGE, PrpError, build_prp, coalesce_segments, prp_list_pages_needed,
    validate_prp_segments,
};
use crate::regs::{
    Cap, MIN_BAR0_SIZE, REG_ACQ, REG_AQA, REG_ASQ, REG_CAP, REG_CC, REG_CSTS, REG_VS, Version, cc,
    csts, encode_aqa,
};

/// Linux `BLOCK_EXT_MAJOR` used for `/dev/nvme*` block devices.
const NVME_BLOCK_MAJOR: u16 = 259;
/// Whole disk plus up to 15 partitions (`nvme0n1p1`..`nvme0n1p15`).
const NVME_MINORS: u16 = 16;
const ADMIN_Q_DEPTH: u16 = 32;
const IO_Q_DEPTH: u16 = 64;
const MAX_IO_QUEUES: u32 = 16;
const MAX_NAMESPACES: usize = 64;
const MAX_XFER_BYTES: usize = 128 * 1024;
const MAX_SEGMENTS: usize = MAX_XFER_BYTES / PRP_PAGE_SIZE;
const PRP_POOL_PER_Q: usize = 16;
const BOUNCE_POOL_PER_Q: usize = 2;
const ADMIN_TIMEOUT_MS: u64 = 5000;
const SHUTDOWN_TIMEOUT_MS: u64 = 5000;
const DONE_NONE: u16 = u16::MAX;

/// Lockdep class IDs for `nvme.ko` locks (`doc/LOCKING.md`).
const CLASS_ADMIN_CMD: u32 = 0;
const CLASS_ADMIN_STATE: u32 = 1;
const CLASS_IO_QUEUE: u32 = 2;

// ============================================================================
// BAR0 MMIO helpers
// ============================================================================

/// Read 64-bit `CAP` using two ordered 32-bit reads (NVMe spec Section 3.1,
/// matching Linux `lo_hi_readq`).
fn read_cap(io: IoMem) -> Cap {
    let lo = io.read32(REG_CAP);
    let hi = io.read32(REG_CAP + 4);
    Cap((u64::from(hi) << 32) | u64::from(lo))
}

/// Write a 64-bit BAR0 register via low-then-high 32-bit writes (`lo_hi_writeq`).
fn write_reg64(io: IoMem, off: usize, val: u64) {
    io.write32(off, val as u32);
    io.write32(off + 4, (val >> 32) as u32);
}

fn disable_ctrl(io: IoMem, timeout_ms: u64) -> ModResult<()> {
    let cur = io.read32(REG_CC);
    if cur == u32::MAX {
        return Err(ENODEV);
    }
    if (cur & cc::EN) != 0 {
        io.write32(REG_CC, cur & !cc::EN);
    }
    let res = poll_timeout(
        || io.read32(REG_CSTS),
        |&st| st == u32::MAX || (st & csts::RDY) == 0,
        100,
        timeout_ms.saturating_mul(1000),
    );
    match res {
        Ok(st) if st != u32::MAX => Ok(()),
        Ok(_) => Err(ENODEV),
        Err(_) => Err(ETIMEDOUT),
    }
}

fn enable_ctrl(io: IoMem, timeout_ms: u64) -> ModResult<()> {
    io.write32(REG_CC, cc::enable_nvm_4k());
    let res = poll_timeout(
        || io.read32(REG_CSTS),
        |&st| st == u32::MAX || (st & csts::CFS) != 0 || (st & csts::RDY) != 0,
        100,
        timeout_ms.saturating_mul(1000),
    );
    match res {
        Ok(st) if st != u32::MAX && (st & csts::CFS) == 0 && (st & csts::RDY) != 0 => Ok(()),
        Ok(_) => Err(EIO),
        Err(_) => Err(ETIMEDOUT),
    }
}

fn shutdown_ctrl(io: IoMem, timeout_ms: u64) -> bool {
    let cur = io.read32(REG_CC);
    if cur == u32::MAX {
        return false;
    }
    let shn = (cur & !cc::SHN_MASK) | cc::SHN_NORMAL;
    io.write32(REG_CC, shn);
    let res = poll_timeout(
        || io.read32(REG_CSTS),
        |&st| st == u32::MAX || (st & csts::SHST_MASK) == csts::SHST_COMPLETE,
        100,
        timeout_ms.saturating_mul(1000),
    );
    matches!(res, Ok(st) if st != u32::MAX && (st & csts::SHST_MASK) == csts::SHST_COMPLETE)
}

// ============================================================================
// Admin Queue (QID 0)
// ============================================================================

struct AdminState {
    bar: IoMem,
    sq_db_off: usize,
    cq_db_off: usize,
    sq: Option<DmaRing<NvmeSqe>>,
    cq: Option<DmaRing<NvmeCqe>>,
    depth: u16,
    sq_tail: u16,
    cq_cur: CqCursor,
    next_cid: u16,
    timed_out: bool,
    pending_cid: Option<u16>,
    completed: Option<NvmeCqe>,
}

struct AdminQueue {
    cmd_lock: SleepMutex<()>,
    done: Completion,
    irq_count: AtomicU64,
    state: IrqSpinlock<AdminState>,
}

impl AdminQueue {
    #[inline(never)]
    fn new(bar: IoMem, cap: Cap) -> ModResult<(Arc<Self>, u64, u64)> {
        let depth = (cap.max_queue_entries().min(usize::from(ADMIN_Q_DEPTH))) as u16;
        if depth < 2 {
            return Err(ENODEV);
        }
        let sq = DmaRing::<NvmeSqe>::alloc(u64::MAX, usize::from(depth), false).ok_or(ENOMEM)?;
        let cq = DmaRing::<NvmeCqe>::alloc(u64::MAX, usize::from(depth), false).ok_or(ENOMEM)?;
        let asq_dma = sq.dma_addr().raw();
        let acq_dma = cq.dma_addr().raw();
        let st = AdminState {
            bar,
            sq_db_off: cap.sq_doorbell_off(0),
            cq_db_off: cap.cq_doorbell_off(0),
            sq: Some(sq),
            cq: Some(cq),
            depth,
            sq_tail: 0,
            cq_cur: CqCursor::new(depth),
            next_cid: 1,
            timed_out: false,
            pending_cid: None,
            completed: None,
        };
        let q = try_arc(Self {
            cmd_lock: SleepMutex::try_new((), CLASS_ADMIN_CMD)?,
            done: Completion::try_new()?,
            irq_count: AtomicU64::new(0),
            state: IrqSpinlock::try_new(st, CLASS_ADMIN_STATE)?,
        })?;
        Ok((q, asq_dma, acq_dma))
    }

    fn depth(&self) -> u16 {
        self.state.lock().depth
    }

    fn handle_irq(&self) -> bool {
        let mut reaped = false;
        let mut woke = false;
        {
            let mut st = self.state.lock();
            let st = &mut *st;
            let Some(cq) = st.cq.as_ref() else {
                return false;
            };
            while st.cq_cur.is_ready(
                cq.read_field::<u16>(usize::from(st.cq_cur.head), offset_of!(NvmeCqe, status)),
            ) {
                cq.sync_for_cpu();
                let cqe = cq.read(usize::from(st.cq_cur.head));
                st.cq_cur.advance();
                reaped = true;
                if st.pending_cid == Some(cqe.command_id()) {
                    st.pending_cid = None;
                    st.completed = Some(cqe);
                    woke = true;
                }
            }
            if reaped {
                st.bar.write32(st.cq_db_off, u32::from(st.cq_cur.head));
            }
        }
        if reaped {
            self.irq_count.fetch_add(1, Ordering::Relaxed);
        }
        if woke {
            self.done.complete();
        }
        reaped
    }

    fn exec(&self, sqe: NvmeSqe, timeout_ms: u64) -> ModResult<NvmeCqe> {
        let _cmd_guard = self.cmd_lock.lock();
        self.done.reinit();
        {
            let mut st = self.state.lock();
            let st = &mut *st;
            // An outstanding command may still DMA into its original buffer.
            if st.timed_out {
                return Err(ETIMEDOUT);
            }
            let Some(sq) = st.sq.as_ref() else {
                return Err(ENODEV);
            };
            let cid = st.next_cid;
            st.next_cid = st.next_cid.wrapping_add(1);
            let tail = st.sq_tail;
            sq.write(usize::from(tail), sqe.with_cid(cid));
            sq.sync_for_device();
            let next_tail = if tail + 1 >= st.depth { 0 } else { tail + 1 };
            st.sq_tail = next_tail;
            st.pending_cid = Some(cid);
            st.completed = None;
            st.bar.write32(st.sq_db_off, u32::from(next_tail));
        }

        if !self.done.wait_timeout_ms(timeout_ms) {
            let _ = self.handle_irq();
        }

        let cqe = {
            let mut st = self.state.lock();
            st.pending_cid = None;
            st.timed_out = st.completed.is_none();
            st.completed.take()
        };
        let Some(cqe) = cqe else {
            return Err(ETIMEDOUT);
        };
        let errno = cqe.to_errno();
        if errno == 0 { Ok(cqe) } else { Err(errno) }
    }

    fn leak_rings(&self) {
        let mut st = self.state.lock();
        core::mem::forget(st.sq.take());
        core::mem::forget(st.cq.take());
    }
}

// ============================================================================
// I/O Queue (QID 1..=N) + Multi-Namespace Completion Demux
// ============================================================================

/// Order-0 page vector used as a coherent bounce buffer for rare merged bios
/// with PRP page gaps (zero multi-frame contiguous allocations).
struct BounceBuf {
    pages: Vec<DmaBox>,
}

impl BounceBuf {
    fn alloc(num_pages: usize) -> ModResult<Self> {
        let mut pages = Vec::new();
        pages.try_reserve_exact(num_pages).map_err(|_| ENOMEM)?;
        for _ in 0..num_pages {
            pages.push(DmaBox::alloc(u64::MAX, PRP_PAGE_SIZE, false).ok_or(ENOMEM)?);
        }
        Ok(Self { pages })
    }

    /// Copy bio segments into coherent bounce pages for a write request.
    fn copy_from_segs(&self, segs: &[HkBioSeg]) {
        let mut off = 0usize;
        for seg in segs {
            // SAFETY: `seg.frame` + `seg.offset` lies within the bio's RAM frame;
            // the device does not touch the bio's frame on the bounce path.
            let src = unsafe {
                core::slice::from_raw_parts(phys_to_virt(seg.frame).add(seg.offset), seg.len)
            };
            let mut copied = 0usize;
            while copied < src.len() {
                let page_idx = off / PRP_PAGE_SIZE;
                let page_off = off % PRP_PAGE_SIZE;
                let chunk = (src.len() - copied).min(PRP_PAGE_SIZE - page_off);
                self.pages[page_idx].copy_from_slice(page_off, &src[copied..copied + chunk]);
                copied += chunk;
                off += chunk;
            }
        }
    }

    /// Copy coherent bounce pages back into bio segments after a read completes.
    fn copy_to_segs(&self, segs: &[HkBioSeg]) {
        let mut off = 0usize;
        for seg in segs {
            // SAFETY: `seg.frame` + `seg.offset` is exclusively owned by this read
            // bio and was never handed to device DMA on the bounce path.
            let dst = unsafe {
                core::slice::from_raw_parts_mut(phys_to_virt(seg.frame).add(seg.offset), seg.len)
            };
            let mut copied = 0usize;
            while copied < dst.len() {
                let page_idx = off / PRP_PAGE_SIZE;
                let page_off = off % PRP_PAGE_SIZE;
                let chunk = (dst.len() - copied).min(PRP_PAGE_SIZE - page_off);
                self.pages[page_idx].copy_to_slice(page_off, &mut dst[copied..copied + chunk]);
                copied += chunk;
                off += chunk;
            }
        }
    }
}

struct IoSlot {
    // Drop order: unmap streaming DMA before freeing PRP list / bounce / bio.
    maps: Vec<DmaMapping>,
    prp_list: Option<DmaRing<u64>>,
    bounce: Option<BounceBuf>,
    bio: Option<BioRef>,
    ns_idx: u16,
    status: ModResult<()>,
    next_done: u16,
    in_flight: bool,
}

struct IoQueueInner {
    bar: IoMem,
    sq_db_off: usize,
    cq_db_off: usize,
    sq: Option<DmaRing<NvmeSqe>>,
    cq: Option<DmaRing<NvmeCqe>>,
    q_depth: u16,
    sq_tail: u16,
    last_sq_tail: u16,
    cq_cur: CqCursor,
    dead: bool,
    slots: Vec<IoSlot>,
    free_tags: Vec<u16>,
    prp_pool: Vec<DmaRing<u64>>,
    bounce_pool: Vec<BounceBuf>,
    segs_scratch: Vec<HkBioSeg>,
    raw_dma_scratch: Vec<(u64, usize)>,
    coal_scratch: Vec<(u64, usize)>,
    done_heads: Vec<u16>,
    done_tails: Vec<u16>,
}

struct NvmeIoQueue {
    qid: u16,
    irq_count: AtomicU64,
    inner: IrqSpinlock<IoQueueInner>,
}

impl NvmeIoQueue {
    #[inline(never)]
    fn new(
        bar: IoMem,
        cap: Cap,
        qid: u16,
        q_depth: u16,
        max_xfer_bytes: usize,
    ) -> ModResult<(Arc<Self>, u64, u64)> {
        let usable = usize::from(q_depth - 1);
        let sq = DmaRing::<NvmeSqe>::alloc(u64::MAX, usize::from(q_depth), false).ok_or(ENOMEM)?;
        let cq = DmaRing::<NvmeCqe>::alloc(u64::MAX, usize::from(q_depth), false).ok_or(ENOMEM)?;
        let sq_dma = sq.dma_addr().raw();
        let cq_dma = cq.dma_addr().raw();

        let mut slots = Vec::new();
        slots.try_reserve_exact(usable).map_err(|_| ENOMEM)?;
        for _ in 0..usable {
            let mut maps = Vec::new();
            maps.try_reserve_exact(MAX_SEGMENTS).map_err(|_| ENOMEM)?;
            slots.push(IoSlot {
                maps,
                prp_list: None,
                bounce: None,
                bio: None,
                ns_idx: 0,
                status: Ok(()),
                next_done: DONE_NONE,
                in_flight: false,
            });
        }

        let mut free_tags = Vec::new();
        free_tags.try_reserve_exact(usable).map_err(|_| ENOMEM)?;
        for t in (0..usable as u16).rev() {
            free_tags.push(t);
        }

        let mut prp_pool = Vec::new();
        prp_pool
            .try_reserve_exact(PRP_POOL_PER_Q)
            .map_err(|_| ENOMEM)?;
        for _ in 0..PRP_POOL_PER_Q {
            prp_pool.push(DmaRing::<u64>::alloc(u64::MAX, PRPS_PER_PAGE, false).ok_or(ENOMEM)?);
        }

        let bounce_pages = max_xfer_bytes.div_ceil(PRP_PAGE_SIZE).max(1);
        let mut bounce_pool = Vec::new();
        bounce_pool
            .try_reserve_exact(BOUNCE_POOL_PER_Q)
            .map_err(|_| ENOMEM)?;
        for _ in 0..BOUNCE_POOL_PER_Q {
            bounce_pool.push(BounceBuf::alloc(bounce_pages)?);
        }

        let segs_scratch = try_vec(MAX_SEGMENTS, HkBioSeg::default())?;
        let raw_dma_scratch = try_vec(MAX_SEGMENTS, (0u64, 0usize))?;
        let coal_scratch = try_vec(MAX_SEGMENTS.max(bounce_pages), (0u64, 0usize))?;
        let done_heads = try_vec(MAX_NAMESPACES, DONE_NONE)?;
        let done_tails = try_vec(MAX_NAMESPACES, DONE_NONE)?;

        let inner = IoQueueInner {
            bar,
            sq_db_off: cap.sq_doorbell_off(qid),
            cq_db_off: cap.cq_doorbell_off(qid),
            sq: Some(sq),
            cq: Some(cq),
            q_depth,
            sq_tail: 0,
            last_sq_tail: 0,
            cq_cur: CqCursor::new(q_depth),
            dead: false,
            slots,
            free_tags,
            prp_pool,
            bounce_pool,
            segs_scratch,
            raw_dma_scratch,
            coal_scratch,
            done_heads,
            done_tails,
        };

        let q = try_arc(Self {
            qid,
            irq_count: AtomicU64::new(0),
            inner: IrqSpinlock::try_new(inner, CLASS_IO_QUEUE)?,
        })?;
        Ok((q, sq_dma, cq_dma))
    }

    fn depth(&self) -> usize {
        self.inner.lock().slots.len()
    }

    fn mark_dead(&self) {
        self.inner.lock().dead = true;
    }

    fn leak_rings(&self) {
        let mut g = self.inner.lock();
        core::mem::forget(g.sq.take());
        core::mem::forget(g.cq.take());
        for p in g.prp_pool.drain(..) {
            core::mem::forget(p);
        }
        for b in g.bounce_pool.drain(..) {
            core::mem::forget(b);
        }
    }

    /// Reap all completed CQEs from the hardware CQ into per-namespace lists.
    /// Returns `(any_reaped, ns_bitmask)`.
    fn reap_cq(&self) -> (bool, u64) {
        let mut reaped = false;
        let mut ns_mask = 0u64;
        {
            let mut g = self.inner.lock();
            let g = &mut *g;
            let Some(cq) = g.cq.as_ref() else {
                return (false, 0);
            };
            while g.cq_cur.is_ready(
                cq.read_field::<u16>(usize::from(g.cq_cur.head), offset_of!(NvmeCqe, status)),
            ) {
                cq.sync_for_cpu();
                let cqe = cq.read(usize::from(g.cq_cur.head));
                g.cq_cur.advance();
                reaped = true;

                let cid = usize::from(cqe.command_id());
                if cid >= g.slots.len() || !g.slots[cid].in_flight {
                    continue;
                }
                let s = &mut g.slots[cid];
                s.in_flight = false;
                let errno = cqe.to_errno();
                s.status = if errno == 0 { Ok(()) } else { Err(errno) };
                s.next_done = DONE_NONE;
                let ns_idx = usize::from(s.ns_idx);
                if ns_idx < MAX_NAMESPACES {
                    let tag = cid as u16;
                    if g.done_heads[ns_idx] == DONE_NONE {
                        g.done_heads[ns_idx] = tag;
                        g.done_tails[ns_idx] = tag;
                    } else {
                        let prev = usize::from(g.done_tails[ns_idx]);
                        g.slots[prev].next_done = tag;
                        g.done_tails[ns_idx] = tag;
                    }
                    ns_mask |= 1u64 << ns_idx;
                }
            }
            if reaped {
                g.bar.write32(g.cq_db_off, u32::from(g.cq_cur.head));
            }
        }
        if reaped {
            self.irq_count.fetch_add(1, Ordering::Relaxed);
        }
        (reaped, ns_mask)
    }

    /// Start `bio`, or give it back: with an errno if it can never be,
    /// with None if something is used up for now
    fn queue_rq(
        &self,
        bio: BioRef,
        ns_idx: u16,
        nsid: u32,
        lbads: u8,
        max_xfer_bytes: usize,
    ) -> Result<(), (BioRef, Option<i32>)> {
        let mut g = self.inner.lock();
        g.queue_rq_locked(bio, ns_idx, nsid, lbads, max_xfer_bytes)
    }

    fn commit(&self) {
        let mut g = self.inner.lock();
        if !g.dead && g.sq_tail != g.last_sq_tail {
            if let Some(sq) = g.sq.as_ref() {
                sq.sync_for_device();
            }
            g.bar.write32(g.sq_db_off, u32::from(g.sq_tail));
            g.last_sq_tail = g.sq_tail;
        }
    }

    /// # Safety
    /// `done` must be the `*mut HkBioList` passed to `HkMqOps::complete`.
    unsafe fn drain_ns_done(&self, ns_idx: u16, done: *mut HkBioList) {
        let mut g = self.inner.lock();
        let g = &mut *g;
        let idx = usize::from(ns_idx);
        if idx >= MAX_NAMESPACES {
            return;
        }
        let mut cur = g.done_heads[idx];
        g.done_heads[idx] = DONE_NONE;
        g.done_tails[idx] = DONE_NONE;

        while cur != DONE_NONE {
            let tag = cur;
            let s = &mut g.slots[usize::from(tag)];
            cur = s.next_done;
            s.next_done = DONE_NONE;

            let status = s.status;
            let bio_opt = s.bio.take();
            let bounce_opt = s.bounce.take();
            let prp_opt = s.prp_list.take();
            // Dropping streaming mappings before completing the bio.
            s.maps.clear();

            if let Some(p) = prp_opt {
                g.prp_pool.push(p);
            }
            if let Some(mut bio) = bio_opt {
                if let Some(b) = bounce_opt {
                    if bio.op() == BioOp::Read && status.is_ok() {
                        let n = bio.rq_nr_segs().min(g.segs_scratch.len());
                        let got = bio.rq_fill_segs(&mut g.segs_scratch[..n]);
                        b.copy_to_segs(&g.segs_scratch[..got]);
                    }
                    g.bounce_pool.push(b);
                }
                bio.set_status(status);
                g.free_tags.push(tag);
                // SAFETY: caller contract.
                unsafe { bio.push_to_list(done) };
            } else {
                if let Some(b) = bounce_opt {
                    g.bounce_pool.push(b);
                }
                g.free_tags.push(tag);
            }
        }
    }
}

impl IoQueueInner {
    fn push_sqe(&mut self, sqe: NvmeSqe) -> bool {
        let Some(sq) = self.sq.as_ref() else {
            return false;
        };
        let tail = self.sq_tail;
        sq.write(usize::from(tail), sqe);
        self.sq_tail = if tail + 1 >= self.q_depth {
            0
        } else {
            tail + 1
        };
        true
    }

    fn queue_rq_locked(
        &mut self,
        bio: BioRef,
        ns_idx: u16,
        nsid: u32,
        lbads: u8,
        max_xfer_bytes: usize,
    ) -> Result<(), (BioRef, Option<i32>)> {
        if self.dead {
            return Err((bio, Some(EIO)));
        }

        let op = bio.op();
        if op == BioOp::Flush {
            let Some(tag) = self.free_tags.pop() else {
                return Err((bio, None));
            };
            let Some(sqe) = NvmeSqe::io_flush(nsid) else {
                self.free_tags.push(tag);
                return Err((bio, Some(EINVAL)));
            };
            if !self.push_sqe(sqe.with_cid(tag)) {
                self.free_tags.push(tag);
                return Err((bio, Some(EIO)));
            }
            let s = &mut self.slots[usize::from(tag)];
            s.bio = Some(bio);
            s.ns_idx = ns_idx;
            s.status = Ok(());
            s.in_flight = true;
            return Ok(());
        }

        let n = bio.rq_nr_segs();
        if n == 0 || n > self.segs_scratch.len() {
            return Err((bio, Some(EIO)));
        }
        let got = bio.rq_fill_segs(&mut self.segs_scratch[..n]);
        if got != n {
            return Err((bio, Some(EIO)));
        }

        let mut total_bytes = 0usize;
        for seg in &self.segs_scratch[..n] {
            let Some(sum) = total_bytes.checked_add(seg.len) else {
                return Err((bio, Some(EINVAL)));
            };
            total_bytes = sum;
        }

        let lbs = 1usize << lbads;
        let sector_shift = u32::from(lbads - 9);
        let sector = bio.sector();
        if total_bytes == 0
            || total_bytes > max_xfer_bytes
            || !total_bytes.is_multiple_of(lbs)
            || (sector_shift > 0 && (sector & ((1u64 << sector_shift) - 1)) != 0)
        {
            return Err((bio, Some(EINVAL)));
        }

        let slba = sector >> sector_shift;
        let nlb = (total_bytes >> lbads) as u32;

        let Some(tag) = self.free_tags.pop() else {
            return Err((bio, None));
        };

        let is_write = op == BioOp::Write;
        let dir = if is_write {
            DmaDirection::ToDevice
        } else {
            DmaDirection::FromDevice
        };

        // Map all bio segments for zero-copy streaming DMA first.
        let maps = &mut self.slots[usize::from(tag)].maps;
        maps.clear();
        for k in 0..n {
            let seg = self.segs_scratch[k];
            // SAFETY: `seg.frame` + `seg.offset` lies within the bio's kernel frame.
            let cpu_ptr = unsafe { phys_to_virt(seg.frame).add(seg.offset) };
            // SAFETY: bio frames stay allocated until `drain_ns_done` clears `maps`.
            let Some(m) = (unsafe { DmaMapping::map(u64::MAX, cpu_ptr, seg.len, dir) }) else {
                maps.clear();
                self.free_tags.push(tag);
                return Err((bio, None));
            };
            self.raw_dma_scratch[k] = (m.dma_addr().raw(), seg.len);
            maps.push(m);
        }

        let Ok((coal_n, _)) =
            coalesce_segments(&self.raw_dma_scratch[..n], &mut self.coal_scratch[..n])
        else {
            self.slots[usize::from(tag)].maps.clear();
            self.free_tags.push(tag);
            return Err((bio, Some(EIO)));
        };

        let (prp1, prp2, prp_list, bounce) =
            match validate_prp_segments(&self.coal_scratch[..coal_n]) {
                Ok((_, rem_pages)) => {
                    let needed = prp_list_pages_needed(rem_pages);
                    if needed > 1 {
                        self.slots[usize::from(tag)].maps.clear();
                        self.free_tags.push(tag);
                        return Err((bio, Some(EIO)));
                    }
                    let mut prp_opt = if needed == 1 {
                        let Some(p) = self.prp_pool.pop() else {
                            self.slots[usize::from(tag)].maps.clear();
                            self.free_tags.push(tag);
                            return Err((bio, None));
                        };
                        Some(p)
                    } else {
                        None
                    };
                    let built = match prp_opt.as_mut() {
                        Some(p) => {
                            build_prp(&self.coal_scratch[..coal_n], core::slice::from_mut(p))
                        }
                        None => build_prp::<DmaRing<u64>>(&self.coal_scratch[..coal_n], &mut []),
                    };
                    match built {
                        Ok(b) => (b.prp1, b.prp2, prp_opt, None),
                        Err(_) => {
                            if let Some(p) = prp_opt {
                                self.prp_pool.push(p);
                            }
                            self.slots[usize::from(tag)].maps.clear();
                            self.free_tags.push(tag);
                            return Err((bio, Some(EIO)));
                        }
                    }
                }
                Err(PrpError::PageGap) => {
                    // Rare merged sub-page bio with a PRP page gap: drop streaming
                    // mappings and stage through a preallocated order-0 bounce buffer.
                    self.slots[usize::from(tag)].maps.clear();
                    let Some(bounce) = self.bounce_pool.pop() else {
                        self.free_tags.push(tag);
                        return Err((bio, None));
                    };
                    let pages_needed = total_bytes.div_ceil(PRP_PAGE_SIZE);
                    if pages_needed > bounce.pages.len() {
                        self.bounce_pool.push(bounce);
                        self.free_tags.push(tag);
                        return Err((bio, Some(EIO)));
                    }
                    if is_write {
                        bounce.copy_from_segs(&self.segs_scratch[..n]);
                    }
                    let mut rem = total_bytes;
                    for i in 0..pages_needed {
                        let chunk = rem.min(PRP_PAGE_SIZE);
                        self.coal_scratch[i] = (bounce.pages[i].dma_addr().raw(), chunk);
                        rem -= chunk;
                    }
                    let needed = prp_list_pages_needed(pages_needed.saturating_sub(1));
                    let mut prp_opt = if needed == 1 {
                        let Some(p) = self.prp_pool.pop() else {
                            self.bounce_pool.push(bounce);
                            self.free_tags.push(tag);
                            return Err((bio, None));
                        };
                        Some(p)
                    } else {
                        None
                    };
                    let built = match prp_opt.as_mut() {
                        Some(p) => {
                            build_prp(&self.coal_scratch[..pages_needed], core::slice::from_mut(p))
                        }
                        None => {
                            build_prp::<DmaRing<u64>>(&self.coal_scratch[..pages_needed], &mut [])
                        }
                    };
                    match built {
                        Ok(b) => (b.prp1, b.prp2, prp_opt, Some(bounce)),
                        Err(_) => {
                            if let Some(p) = prp_opt {
                                self.prp_pool.push(p);
                            }
                            self.bounce_pool.push(bounce);
                            self.free_tags.push(tag);
                            return Err((bio, Some(EIO)));
                        }
                    }
                }
                Err(_) => {
                    self.slots[usize::from(tag)].maps.clear();
                    self.free_tags.push(tag);
                    return Err((bio, Some(EIO)));
                }
            };

        let Some(sqe) = NvmeSqe::io_rw(is_write, nsid, slba, nlb, prp1, prp2, false) else {
            if let Some(p) = prp_list {
                self.prp_pool.push(p);
            }
            if let Some(b) = bounce {
                self.bounce_pool.push(b);
            }
            self.slots[usize::from(tag)].maps.clear();
            self.free_tags.push(tag);
            return Err((bio, Some(EINVAL)));
        };

        if !self.push_sqe(sqe.with_cid(tag)) {
            if let Some(p) = prp_list {
                self.prp_pool.push(p);
            }
            if let Some(b) = bounce {
                self.bounce_pool.push(b);
            }
            self.slots[usize::from(tag)].maps.clear();
            self.free_tags.push(tag);
            return Err((bio, Some(EIO)));
        }

        let s = &mut self.slots[usize::from(tag)];
        s.prp_list = prp_list;
        s.bounce = bounce;
        s.bio = Some(bio);
        s.ns_idx = ns_idx;
        s.status = Ok(());
        s.in_flight = true;
        Ok(())
    }
}

// ============================================================================
// blk-mq trampolines
// ============================================================================

struct NvmeMqCtx {
    ioq: Arc<NvmeIoQueue>,
    ns_idx: u16,
    nsid: u32,
    lbads: u8,
    max_xfer_bytes: usize,
}

/// # Safety
/// Kernel blk-mq calls under hctx `IrqSpinlock` with `ctx` = `Box<NvmeMqCtx>`.
unsafe extern "C" fn nvme_mq_queue_rq(ctx: *mut c_void, bio: *mut HkBio, err_out: *mut i32) -> i32 {
    // SAFETY: `ctx` points to live `NvmeMqCtx`.
    let c = unsafe { &*ctx.cast::<NvmeMqCtx>() };
    // SAFETY: kernel transfers `bio` ownership; on Resource/Failed we reclaim via `into_raw`.
    let bio_ref = unsafe { BioRef::from_raw(bio) };
    match c
        .ioq
        .queue_rq(bio_ref, c.ns_idx, c.nsid, c.lbads, c.max_xfer_bytes)
    {
        Ok(()) => HK_MQ_STARTED,
        // The controller queue serves every namespace: what it lacks may
        // be held by requests of another disk
        Err((b, None)) => {
            let _ = b.into_raw();
            HK_MQ_RESOURCE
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
/// Kernel blk-mq calls under hctx `IrqSpinlock` with `ctx` = `Box<NvmeMqCtx>`.
unsafe extern "C" fn nvme_mq_commit(ctx: *mut c_void) {
    // SAFETY: `ctx` points to live `NvmeMqCtx`.
    unsafe { &*ctx.cast::<NvmeMqCtx>() }.ioq.commit();
}

/// # Safety
/// Kernel blk-mq calls under hctx `IrqSpinlock` with `ctx` = `Box<NvmeMqCtx>`.
unsafe extern "C" fn nvme_mq_complete(ctx: *mut c_void, done: *mut HkBioList) {
    // SAFETY: `ctx` points to live `NvmeMqCtx`; `done` is valid per caller contract.
    let c = unsafe { &*ctx.cast::<NvmeMqCtx>() };
    // SAFETY: caller contract.
    unsafe { c.ioq.drain_ns_done(c.ns_idx, done) };
}

/// # Safety
/// `ctx` came from `Box::into_raw(NvmeMqCtx)`.
unsafe extern "C" fn nvme_mq_drop(ctx: *mut c_void) {
    if !ctx.is_null() {
        // SAFETY: transfers ownership back to drop `NvmeMqCtx`.
        unsafe { drop(Box::from_raw(ctx.cast::<NvmeMqCtx>())) };
    }
}

// ============================================================================
// Controller lifecycle & PCI driver registration
// ============================================================================

struct NvmeGlobals {
    major: u16,
    ctrl_ida: Ida,
    minor_ida: Ida,
    owner: ModuleOwner,
}

static GLOBALS: AtomicPtr<NvmeGlobals> = AtomicPtr::new(core::ptr::null_mut());
static PCI_DRIVER: AtomicPtr<PciDriver> = AtomicPtr::new(core::ptr::null_mut());

fn globals() -> Option<&'static NvmeGlobals> {
    let p = GLOBALS.load(Ordering::Acquire);
    if p.is_null() {
        None
    } else {
        // SAFETY: `GLOBALS` lives for the module's lifetime.
        Some(unsafe { &*p })
    }
}

struct CtrlId(u32);

impl Drop for CtrlId {
    fn drop(&mut self) {
        if let Some(g) = globals() {
            g.ctrl_ida.free(self.0);
        }
    }
}

struct MinorSlot(u32);

impl Drop for MinorSlot {
    fn drop(&mut self) {
        if let Some(g) = globals() {
            g.minor_ida.free(self.0);
        }
    }
}

struct BoundNamespace {
    _minor_slot: MinorSlot,
    mq: Arc<BlkMqHandle>,
    disk: Option<DiskRegistration>,
}

/// Driver-private state for one bound NVMe PCIe controller.
///
/// # Invariants
/// - `_dev_ref` keeps `pci_dev` live for the entire teardown sequence.
/// - `teardown()` always runs in strict order: delete gendisks (drains I/O) ->
///   release `BlkMqHandle`s -> delete I/O SQs/CQs via Admin Queue -> `CC.SHN`
///   normal shutdown (`CSTS.SHST == 0b10`) -> disable controller (`CC.EN = 0`) ->
///   drop IRQ handlers & vectors -> drop DMA rings -> unmap BAR0 -> disable PCI.
struct BoundNvme {
    ctrl_id: CtrlId,
    bus_id: String,
    pci_dev: PciDev,
    _dev_ref: DeviceRef,
    torn_down: AtomicBool,
    namespaces: Vec<BoundNamespace>,
    irq_handlers: Vec<PciIrqHandler>,
    irq_vecs: Option<PciIrqVectors>,
    io_queues: Vec<Arc<NvmeIoQueue>>,
    identify: Option<DmaBox>,
    admin: Option<Arc<AdminQueue>>,
    bar: Option<IoRemap>,
    cap_timeout_ms: u64,
}

// SAFETY: driver core serializes `remove`/`shutdown`; internal fields are `Send + Sync`.
unsafe impl Send for BoundNvme {}
// SAFETY: same as Send.
unsafe impl Sync for BoundNvme {}

impl BoundNvme {
    #[inline(never)]
    fn teardown(&mut self) {
        if self.torn_down.swap(true, Ordering::AcqRel) {
            return;
        }

        // 1. Delete all gendisks (syncs dirty buffers and drains all in-flight bios).
        for ns in &mut self.namespaces {
            if let Some(d) = ns.disk.take() {
                let _ = d.del();
            }
        }
        // 2. Release blk-mq queue contexts so no new bio can touch `io_queues`.
        for ns in &self.namespaces {
            ns.mq.release();
        }
        for ioq in &self.io_queues {
            ioq.mark_dead();
        }

        // 3. Delete I/O SQs then I/O CQs while Admin Queue and its IRQ are active.
        if let Some(admin) = self.admin.as_ref() {
            for ioq in self.io_queues.iter().rev() {
                if let Some(sqe) = NvmeSqe::delete_io_sq(ioq.qid) {
                    let _ = admin.exec(sqe, ADMIN_TIMEOUT_MS);
                }
            }
            for ioq in self.io_queues.iter().rev() {
                if let Some(sqe) = NvmeSqe::delete_io_cq(ioq.qid) {
                    let _ = admin.exec(sqe, ADMIN_TIMEOUT_MS);
                }
            }
        }

        let admin_irqs = self
            .admin
            .as_ref()
            .map_or(0, |a| a.irq_count.load(Ordering::Relaxed));
        let mut io_irqs = 0u64;
        for ioq in &self.io_queues {
            io_irqs = io_irqs.saturating_add(ioq.irq_count.load(Ordering::Relaxed));
        }

        // 4. Normal controller shutdown (`CC.SHN = 0b01`, wait `CSTS.SHST == 0b10`)
        //    followed by `CC.EN = 0` so no DMA remains possible.
        let mut halted = false;
        if let Some(bar) = self.bar.as_ref() {
            let io = bar.as_iomem();
            let shn_ok = shutdown_ctrl(io, SHUTDOWN_TIMEOUT_MS);
            let dis_ok = disable_ctrl(io, self.cap_timeout_ms).is_ok();
            halted = shn_ok || dis_ok;
            if !shn_ok {
                printkln!("nvme{}: normal shutdown timed out", self.ctrl_id.0);
            }
        }

        // 5. Synchronously mask and free all IRQ handlers BEFORE dropping rings or BAR0.
        self.irq_handlers.clear();
        drop(self.irq_vecs.take());

        // 6. Drop (or leak if wedged) DMA rings, then unmap BAR0 and disable PCI.
        if !halted {
            core::mem::forget(self.identify.take());
            for ioq in &self.io_queues {
                ioq.leak_rings();
            }
            if let Some(admin) = self.admin.as_ref() {
                admin.leak_rings();
            }
        }
        self.namespaces.clear();
        self.io_queues.clear();
        drop(self.admin.take());
        drop(self.bar.take());
        self.pci_dev.disable_device();

        printkln!(
            "nvme{} ({}): removed (admin_irqs={}, io_irqs={})",
            self.ctrl_id.0,
            self.bus_id,
            admin_irqs,
            io_irqs
        );
    }
}

impl Drop for BoundNvme {
    fn drop(&mut self) {
        self.teardown();
    }
}

#[inline(never)]
fn discover_active_nsids(
    admin: &AdminQueue,
    ver: Version,
    nn: u32,
    id_dma: &DmaBox,
    id_scratch: &mut [u8],
) -> ModResult<Vec<u32>> {
    let mut nsids = Vec::new();
    if ver >= Version::V1_1_0 {
        id_dma.zero_range(0, 4096);
        let cmd = NvmeSqe::identify(cns::ACTIVE_NS_LIST, 0, id_dma.dma_addr().raw());
        let result = admin.exec(cmd, ADMIN_TIMEOUT_MS);
        if matches!(result, Err(ETIMEDOUT)) {
            return Err(ETIMEDOUT);
        }
        if result.is_ok() {
            id_dma.copy_to_slice(0, id_scratch);
            let mut raw = [0u32; MAX_NAMESPACES];
            let count = parse_active_ns_list(id_scratch, &mut raw);
            nsids.try_reserve_exact(count).map_err(|_| ENOMEM)?;
            for &id in &raw[..count] {
                nsids.push(id);
            }
            return Ok(nsids);
        }
    }
    let scan = (nn as usize).min(MAX_NAMESPACES);
    nsids.try_reserve_exact(scan).map_err(|_| ENOMEM)?;
    for nsid in 1..=scan as u32 {
        nsids.push(nsid);
    }
    Ok(nsids)
}

#[inline(never)]
fn build_ns_mq(
    io_queues: &[Arc<NvmeIoQueue>],
    ns_idx: u16,
    nsid: u32,
    lbads: u8,
    max_xfer_bytes: usize,
) -> ModResult<Arc<BlkMqHandle>> {
    let mut hw_ops: Vec<HkMqOps> = Vec::new();
    hw_ops
        .try_reserve_exact(io_queues.len())
        .map_err(|_| ENOMEM)?;
    for ioq in io_queues {
        let ctx = try_box(NvmeMqCtx {
            ioq: Arc::clone(ioq),
            ns_idx,
            nsid,
            lbads,
            max_xfer_bytes,
        });
        let ctx = match ctx {
            Ok(b) => b,
            Err(e) => {
                for op in hw_ops.drain(..) {
                    // SAFETY: `op.ctx` came from `Box::into_raw(NvmeMqCtx)`.
                    unsafe { nvme_mq_drop(op.ctx) };
                }
                return Err(e);
            }
        };
        hw_ops.push(HkMqOps {
            ctx: Box::into_raw(ctx).cast::<c_void>(),
            queue_rq: nvme_mq_queue_rq,
            commit: nvme_mq_commit,
            complete: nvme_mq_complete,
            depth: ioq.depth(),
            drop_ctx: Some(nvme_mq_drop),
        });
    }
    // SAFETY: `hw_ops` callbacks match `NvmeMqCtx`; `hk_blkmq_create` takes
    // ownership of `ctx` and invokes `nvme_mq_drop` on error or release.
    let mq = unsafe { BlkMqHandle::create_raw(&hw_ops, &[]) }?;
    try_arc(mq)
}

#[inline(never)]
fn create_io_queues(
    admin: &AdminQueue,
    bar: IoMem,
    cap: Cap,
    nr_io_queues: u16,
    multi_vec: bool,
    max_xfer_bytes: usize,
    out: &mut Vec<Arc<NvmeIoQueue>>,
) -> ModResult<()> {
    let q_depth = (cap.max_queue_entries().min(usize::from(IO_Q_DEPTH))) as u16;
    if q_depth < 2 {
        return Err(ENODEV);
    }
    out.try_reserve_exact(usize::from(nr_io_queues))
        .map_err(|_| ENOMEM)?;

    for qid in 1..=nr_io_queues {
        let (ioq, sq_dma, cq_dma) = NvmeIoQueue::new(bar, cap, qid, q_depth, max_xfer_bytes)?;
        // Push into `bound.io_queues` before exposing DMA addresses to hardware so
        // `BoundNvme::drop` halts the controller before freeing any queue ring on error.
        out.push(ioq);
        let irq_vec = if multi_vec { qid } else { 0 };
        let ccq = NvmeSqe::create_io_cq(qid, q_depth, cq_dma, irq_vec).ok_or(EINVAL)?;
        admin.exec(ccq, ADMIN_TIMEOUT_MS)?;
        let csq = NvmeSqe::create_io_sq(qid, q_depth, sq_dma, qid).ok_or(EINVAL)?;
        if let Err(e) = admin.exec(csq, ADMIN_TIMEOUT_MS) {
            if let Some(del_cq) = NvmeSqe::delete_io_cq(qid) {
                let _ = admin.exec(del_cq, ADMIN_TIMEOUT_MS);
            }
            return Err(e);
        }
    }
    Ok(())
}

/// Dispatch completions for all namespaces marked in `ns_mask` on hardware queue `hctx`.
fn notify_namespaces(mqs: &[Arc<BlkMqHandle>], hctx: usize, mut ns_mask: u64) {
    while ns_mask != 0 {
        let idx = ns_mask.trailing_zeros() as usize;
        ns_mask &= ns_mask - 1;
        if let Some(mq) = mqs.get(idx) {
            mq.complete(hctx);
        }
    }
}

#[inline(never)]
fn wire_io_irqs(
    vecs: &PciIrqVectors,
    admin: &Arc<AdminQueue>,
    io_queues: &[Arc<NvmeIoQueue>],
    mqs: &[Arc<BlkMqHandle>],
    irq_handlers: &mut Vec<PciIrqHandler>,
) -> ModResult<()> {
    let mqs_shared = try_arc(try_to_vec(mqs)?)?;
    if vecs.len() > 1 {
        // Multi-vector MSI-X/MSI: vector 0 stays on Admin Queue; vectors 1..=N serve I/O queues.
        for (hctx, ioq) in io_queues.iter().enumerate() {
            let vec_idx = hctx + 1;
            let q = Arc::clone(ioq);
            let mqs_cl = Arc::clone(&mqs_shared);
            let h = vecs.request(vec_idx, move |_irq| {
                let (reaped, ns_mask) = q.reap_cq();
                if reaped {
                    notify_namespaces(&mqs_cl, hctx, ns_mask);
                    IrqReturn::Handled
                } else {
                    IrqReturn::None
                }
            })?;
            irq_handlers.push(h);
        }
    } else {
        // Single-vector fallback (INTx or 1-vector MSI/MSI-X): replace Admin-only
        // vector 0 handler (while Admin is idle and before any disk is registered)
        // with a unified vector 0 handler servicing Admin CQ + all I/O CQs.
        irq_handlers.clear();
        let adm = Arc::clone(admin);
        let ioqs = try_arc(try_to_vec(io_queues)?)?;
        let mqs_cl = Arc::clone(&mqs_shared);
        let h = vecs.request(0, move |_irq| {
            let mut handled = adm.handle_irq();
            for (hctx, q) in ioqs.iter().enumerate() {
                let (reaped, ns_mask) = q.reap_cq();
                if reaped {
                    handled = true;
                    notify_namespaces(&mqs_cl, hctx, ns_mask);
                }
            }
            if handled {
                IrqReturn::Handled
            } else {
                IrqReturn::None
            }
        })?;
        irq_handlers.push(h);
    }
    Ok(())
}

#[inline(never)]
fn nvme_probe_inner(dev: *const HkDevice) -> ModResult<Box<BoundNvme>> {
    let g = globals().ok_or(ENODEV)?;
    // SAFETY: `dev` is a live PCI `HkDevice` for the duration of `probe`.
    let dev_ref = unsafe { DeviceRef::from_borrowed_raw(dev) }.ok_or(ENODEV)?;
    // SAFETY: `dev_ref` keeps `dev` alive for the lifetime of `BoundNvme`.
    let pci_dev = unsafe { PciDev::from_raw(dev_ref.as_ptr()) };
    let bus_id = pci_dev.bus_id();

    if !pci_dev.bar_is_mmio(0) {
        printkln!("nvme {}: BAR0 is not MMIO", bus_id);
        return Err(ENODEV);
    }
    let bar_addr = pci_dev.bar_addr(0).ok_or(ENODEV)?;
    let bar_size = pci_dev.bar_size(0) as usize;
    if bar_addr == 0 || bar_size < MIN_BAR0_SIZE {
        printkln!(
            "nvme {}: invalid BAR0 ({:#x}, len {:#x})",
            bus_id,
            bar_addr,
            bar_size
        );
        return Err(ENODEV);
    }

    pci_dev.enable_memory_space();
    pci_dev.enable_bus_master();

    printkln!(
        "nvme {}: probing {:04x}:{:04x} BAR0={:#x} ({:#x} B)",
        bus_id,
        pci_dev.vendor_id(),
        pci_dev.device_id(),
        bar_addr,
        bar_size
    );

    // Map BAR0 (cap at 64 KiB so huge BARs don't waste vmalloc/ioremap VA space).
    let map_len = bar_size.min(64 * 1024);
    // SAFETY: BAR0 physical range validated above from PCI config space.
    let Some(bar) = (unsafe { IoRemap::new(bar_addr, map_len) }) else {
        pci_dev.disable_device();
        return Err(ENOMEM);
    };
    let io = bar.as_iomem();
    let cap = read_cap(io);
    if cap.0 == u64::MAX || cap.min_page_size() > PRP_PAGE_SIZE || !cap.supports_nvm_cmdset() {
        printkln!("nvme {}: unsupported CAP={:#x}", bus_id, cap.0);
        drop(bar);
        pci_dev.disable_device();
        return Err(ENODEV);
    }
    let ver = Version(io.read32(REG_VS));
    let timeout_ms = cap.timeout_ms();

    let ctrl_id = CtrlId(g.ctrl_ida.alloc());
    let mut bound = try_box(BoundNvme {
        ctrl_id,
        bus_id,
        pci_dev,
        _dev_ref: dev_ref,
        torn_down: AtomicBool::new(false),
        namespaces: Vec::new(),
        irq_handlers: Vec::new(),
        irq_vecs: None,
        io_queues: Vec::new(),
        identify: None,
        admin: None,
        bar: Some(bar),
        cap_timeout_ms: timeout_ms,
    })?;

    // 1. Reset controller (`CC.EN = 0`, wait `CSTS.RDY == 0`).
    disable_ctrl(io, timeout_ms)?;

    // 2. Allocate Admin SQ & CQ and program AQA/ASQ/ACQ.
    let (admin, asq_dma, acq_dma) = AdminQueue::new(io, cap)?;
    let aqa = encode_aqa(admin.depth(), admin.depth()).ok_or(EINVAL)?;
    io.write32(REG_AQA, aqa);
    write_reg64(io, REG_ASQ, asq_dma);
    write_reg64(io, REG_ACQ, acq_dma);
    bound.admin = Some(Arc::clone(&admin));

    // 3. Allocate PCI interrupt vectors (MSI-X -> MSI -> INTx fallback).
    let want_io = nr_cpu_ids().clamp(1, MAX_IO_QUEUES);
    let irq_vecs = pci_dev.alloc_irq_vectors(1, want_io + 1, PCI_IRQ_ALL_TYPES)?;
    let irq_mode = irq_vecs.mode();
    let nr_vecs = irq_vecs.len();

    // Register Admin CQ IRQ on vector 0.
    let adm_for_irq = Arc::clone(&admin);
    let adm_handler = irq_vecs.request(0, move |_irq| {
        if adm_for_irq.handle_irq() {
            IrqReturn::Handled
        } else {
            IrqReturn::None
        }
    })?;
    bound
        .irq_handlers
        .try_reserve(nr_vecs)
        .map_err(|_| ENOMEM)?;
    bound.irq_handlers.push(adm_handler);
    bound.irq_vecs = Some(irq_vecs);

    // 4. Enable only after vector 0 is live. The controller creates its
    // admin CQ at CC.EN and may latch the interrupt mode at that point.
    enable_ctrl(io, timeout_ms)?;

    // 5. Identify Controller (`CNS = 1`) using a 4 KiB coherent DmaBox + heap scratch.
    // Keep the page until the controller stops, including on probe timeout.
    let id_dma = bound
        .identify
        .insert(DmaBox::alloc(u64::MAX, 4096, false).ok_or(ENOMEM)?);
    let mut id_scratch = try_vec(4096, 0u8)?;
    let _ = admin.exec(
        NvmeSqe::identify(cns::CONTROLLER, 0, id_dma.dma_addr().raw()),
        ADMIN_TIMEOUT_MS,
    )?;
    id_dma.copy_to_slice(0, &mut id_scratch);
    let ctrl_info = IdentifyControllerInfo::parse(&id_scratch).ok_or(EIO)?;

    // Compute controller max transfer size clamped to our 128 KiB PRP/bounce ceiling.
    let max_xfer_bytes = match ctrl_info.max_transfer_bytes(cap.mpsmin()) {
        Some(mdts_b) => usize::try_from(mdts_b)
            .unwrap_or(MAX_XFER_BYTES)
            .clamp(PRP_PAGE_SIZE, MAX_XFER_BYTES),
        None => MAX_XFER_BYTES,
    }
    .min(dma_max_mapping_size(u64::MAX));

    // 6. Negotiate I/O queue count via `SET_FEATURES` Number of Queues (`FID = 0x07`).
    let max_by_vecs = if nr_vecs > 1 { (nr_vecs - 1) as u32 } else { 1 };
    let req_queues = want_io.min(max_by_vecs) as u16;
    let nq_cmd = NvmeSqe::set_features_num_queues(req_queues, req_queues).ok_or(EINVAL)?;
    let nq_cqe = admin.exec(nq_cmd, ADMIN_TIMEOUT_MS)?;
    let (alloc_sq, alloc_cq) = decode_num_queues_result(nq_cqe.result_u32());
    let mut nr_io_queues = u32::from(req_queues).min(alloc_sq).min(alloc_cq) as u16;
    // Ensure all chosen doorbells fit inside our mapped BAR0 window.
    while nr_io_queues > 1 && cap.required_bar_size(nr_io_queues) > map_len {
        nr_io_queues -= 1;
    }
    if nr_io_queues == 0 || cap.required_bar_size(nr_io_queues) > map_len {
        return Err(ENODEV);
    }

    // 7. Create I/O CQs and SQs (`qid = 1..=nr_io_queues`).
    let multi_vec = nr_vecs > 1;
    create_io_queues(
        &admin,
        io,
        cap,
        nr_io_queues,
        multi_vec,
        max_xfer_bytes,
        &mut bound.io_queues,
    )?;

    // 8. Discover active namespaces (`CNS = 2` with `1..=NN` fallback) and `IDENTIFY NS`.
    let nsids = discover_active_nsids(&admin, ver, ctrl_info.nn, id_dma, &mut id_scratch)?;
    let mut pending_ns: Vec<(u32, IdentifyNamespaceInfo)> = Vec::new();
    pending_ns
        .try_reserve_exact(nsids.len().min(MAX_NAMESPACES))
        .map_err(|_| ENOMEM)?;
    for nsid in nsids.into_iter().take(MAX_NAMESPACES) {
        id_dma.zero_range(0, 4096);
        let cmd = NvmeSqe::identify(cns::NAMESPACE, nsid, id_dma.dma_addr().raw());
        match admin.exec(cmd, ADMIN_TIMEOUT_MS) {
            Err(ETIMEDOUT) => return Err(ETIMEDOUT),
            Err(_) => continue,
            Ok(_) => {}
        }
        id_dma.copy_to_slice(0, &mut id_scratch);
        let Some(ns_info) = IdentifyNamespaceInfo::parse(&id_scratch) else {
            continue;
        };
        if ns_info.metadata_size != 0 || ns_info.logical_block_size > PRP_PAGE_SIZE as u32 {
            printkln!(
                "nvme{}n{}: skipping unsupported format (lbs={}, ms={})",
                bound.ctrl_id.0,
                nsid,
                ns_info.logical_block_size,
                ns_info.metadata_size
            );
            continue;
        }
        pending_ns.push((nsid, ns_info));
    }

    // 9. Build `BlkMqHandle` for every active namespace, wire I/O IRQs, then register disks.
    let mut mqs: Vec<Arc<BlkMqHandle>> = Vec::new();
    mqs.try_reserve_exact(pending_ns.len())
        .map_err(|_| ENOMEM)?;
    for (idx, &(nsid, ns_info)) in pending_ns.iter().enumerate() {
        let mq = build_ns_mq(
            &bound.io_queues,
            idx as u16,
            nsid,
            ns_info.lbads,
            max_xfer_bytes,
        )?;
        mqs.push(mq);
    }

    if let Some(vecs) = bound.irq_vecs.as_ref() {
        wire_io_irqs(
            vecs,
            &admin,
            &bound.io_queues,
            &mqs,
            &mut bound.irq_handlers,
        )?;
    }

    let vwc = ctrl_info.has_volatile_write_cache();
    let max_hw_sectors = (max_xfer_bytes >> SECTOR_SHIFT) as u32;
    bound
        .namespaces
        .try_reserve_exact(pending_ns.len())
        .map_err(|_| ENOMEM)?;

    for ((nsid, ns_info), mq) in pending_ns.into_iter().zip(mqs) {
        let minor_slot = MinorSlot(g.minor_ida.alloc());
        let first_minor = u16::try_from(minor_slot.0.saturating_mul(u32::from(NVME_MINORS)))
            .map_err(|_| ENOMEM)?;
        let name = format!("nvme{}n{}", bound.ctrl_id.0, nsid);
        let lbs = ns_info.logical_block_size;
        let lbs_sectors = lbs >> SECTOR_SHIFT;
        let aligned_sectors = (max_hw_sectors / lbs_sectors) * lbs_sectors;
        let limits = HkQueueLimits {
            logical_block_size: lbs,
            physical_block_size: lbs,
            max_sectors: aligned_sectors,
            max_hw_sectors: aligned_sectors,
            max_segments: MAX_SEGMENTS as u32,
            max_segment_size: max_xfer_bytes as u32,
            dma_alignment: 3,
            io_min: lbs,
            io_opt: 0,
            alignment_offset: 0,
            rotational: false,
            nowait: true,
            _pad: [0; 2],
        };
        // SAFETY: `mq` stays alive in `BoundNamespace` until after `disk.del()`.
        let disk = unsafe {
            DiskRegistration::add_mq_raw(
                g.major,
                first_minor,
                NVME_MINORS,
                &name,
                ns_info.sectors_512,
                limits,
                if vwc {
                    WriteCache::Back
                } else {
                    WriteCache::Through
                },
                ns_info.read_only,
                Some(&bound._dev_ref),
                Some(&g.owner),
                &mq,
                None,
            )
        }?;
        printkln!(
            "nvme: registered /dev/{} ({} sectors, lbs={} B, ro={}, vwc={})",
            name,
            ns_info.sectors_512,
            lbs,
            ns_info.read_only,
            vwc
        );
        bound.namespaces.push(BoundNamespace {
            _minor_slot: minor_slot,
            mq,
            disk: Some(disk),
        });
    }

    printkln!(
        "nvme{} ({}): NVMe {}.{}.{} model=\"{}\" sn=\"{}\" queues={} irq={:?}({} vecs) ns={}",
        bound.ctrl_id.0,
        bound.bus_id,
        ver.major(),
        ver.minor(),
        ver.tertiary(),
        ctrl_info.model_str(),
        ctrl_info.serial_str(),
        bound.io_queues.len(),
        irq_mode,
        nr_vecs,
        bound.namespaces.len(),
    );

    Ok(bound)
}

/// # Safety
/// - Invoked by the PCI bus core during device bind.
/// - `dev` must be a live PCI `HkDevice` pointer for the duration of the call.
/// - `bound_out` must be a valid writable pointer.
unsafe extern "C" fn nvme_probe(
    _ctx: *mut c_void,
    dev: *const HkDevice,
    bound_out: *mut *mut c_void,
) -> i32 {
    if dev.is_null() || bound_out.is_null() {
        return EINVAL;
    }
    match nvme_probe_inner(dev) {
        Ok(b) => {
            // SAFETY: `bound_out` is non-null and writable per caller contract.
            unsafe { *bound_out = Box::into_raw(b).cast::<c_void>() };
            0
        }
        Err(e) => e,
    }
}

/// # Safety
/// - Invoked by the PCI bus core on unbind / `rmmod nvme`.
/// - `bound` must be null or a pointer previously stored via `nvme_probe`.
unsafe extern "C" fn nvme_remove(bound: *mut c_void) {
    if !bound.is_null() {
        // SAFETY: `bound` is a live `BoundNvme` exclusively unbinding.
        unsafe { &mut *bound.cast::<BoundNvme>() }.teardown();
    }
}

/// # Safety
/// - Invoked by the PCI bus core on system shutdown.
/// - `bound` must be null or a pointer previously stored via `nvme_probe`.
unsafe extern "C" fn nvme_shutdown(bound: *mut c_void) {
    if !bound.is_null() {
        // SAFETY: `bound` is a live `BoundNvme`.
        unsafe { &mut *bound.cast::<BoundNvme>() }.teardown();
    }
}

/// # Safety
/// - Invoked at most once when the driver core drops `bound`.
/// - `bound` must be null or a pointer previously stored via `nvme_probe`.
unsafe extern "C" fn nvme_drop_bound(bound: *mut c_void) {
    if !bound.is_null() {
        // SAFETY: `bound` came from `Box::into_raw`.
        unsafe { drop(Box::from_raw(bound.cast::<BoundNvme>())) };
    }
}

static NVME_IDS: [PciId; 1] = [PciId::class(PCI_CLASS_STORAGE_NVME, 0xFF_FFFF)];

extern "C" fn nvme_init() -> i32 {
    let major =
        match register_blkdev(NVME_BLOCK_MAJOR, "nvme").or_else(|_| register_blkdev(0, "nvme")) {
            Ok(m) => m,
            Err(e) => return e,
        };
    let ctrl_ida = match Ida::try_new() {
        Ok(i) => i,
        Err(e) => {
            unregister_blkdev(major, "nvme");
            return e;
        }
    };
    let minor_ida = match Ida::try_new() {
        Ok(i) => i,
        Err(e) => {
            unregister_blkdev(major, "nvme");
            return e;
        }
    };
    let owner = ModuleOwner::capture();
    let g = match try_box(NvmeGlobals {
        major,
        ctrl_ida,
        minor_ida,
        owner,
    }) {
        Ok(b) => b,
        Err(e) => {
            unregister_blkdev(major, "nvme");
            return e;
        }
    };
    let g_ptr = Box::into_raw(g);
    GLOBALS.store(g_ptr, Ordering::Release);

    let ops = HkDriverOps {
        ctx: core::ptr::null_mut(),
        probe: nvme_probe,
        remove: Some(nvme_remove),
        shutdown: Some(nvme_shutdown),
        drop_bound: Some(nvme_drop_bound),
        drop_ctx: None,
    };
    // SAFETY: `NVME_IDS` is static; callbacks remain valid until `nvme_exit`.
    let drv = match unsafe { PciDriver::register_raw("nvme", Some("nvme"), &NVME_IDS, ops) } {
        Ok(d) => d,
        Err(e) => {
            let p = GLOBALS.swap(core::ptr::null_mut(), Ordering::AcqRel);
            if !p.is_null() {
                // SAFETY: `p` came from `Box::into_raw` above.
                let b = unsafe { Box::from_raw(p) };
                unregister_blkdev(b.major, "nvme");
            }
            return e;
        }
    };
    let boxed = match try_box(drv) {
        Ok(b) => b,
        Err(e) => {
            let p = GLOBALS.swap(core::ptr::null_mut(), Ordering::AcqRel);
            if !p.is_null() {
                // SAFETY: `p` came from `Box::into_raw` above.
                let b = unsafe { Box::from_raw(p) };
                unregister_blkdev(b.major, "nvme");
            }
            return e;
        }
    };
    PCI_DRIVER.store(Box::into_raw(boxed), Ordering::Release);
    0
}

extern "C" fn nvme_exit() {
    let drv_ptr = PCI_DRIVER.swap(core::ptr::null_mut(), Ordering::AcqRel);
    if !drv_ptr.is_null() {
        // SAFETY: `drv_ptr` came from `Box::into_raw` in `nvme_init`; dropping
        // unregisters the PCI driver and unbinds every controller first.
        unsafe { drop(Box::from_raw(drv_ptr)) };
    }
    let g_ptr = GLOBALS.swap(core::ptr::null_mut(), Ordering::AcqRel);
    if !g_ptr.is_null() {
        // SAFETY: all controllers are unbound; safe to free globals & major.
        let g = unsafe { Box::from_raw(g_ptr) };
        unregister_blkdev(g.major, "nvme");
    }
    printkln!("nvme: unloaded");
}

hk_mod::define_module! {
    name: "nvme",
    license: "MIT",
    description: "NVMe PCIe block storage host driver",
    alias: "pci:v*d*sv*sd*bc01sc08i02*",
    init: nvme_init,
    exit: Some(nvme_exit),
}
