//! ARM GICv3 Interrupt Translation Service (ITS) driver for MSI/MSI-X
//! (ARM IHI 0069H Sections 5 & 6; Linux `drivers/irqchip/irq-gic-v3-its.c`).
//!
//! Allocates physical LPIs (`8192..8192 + NR_LPI_IRQS`) mapped to kernel IRQ
//! numbers `FIRST_LPI_IRQ..FIRST_LPI_IRQ + NR_LPI_IRQS`, programs per-CPU
//! redistributor LPI property/pending tables and ITS Device/Collection/ITT
//! tables, and composes `MsiMsg` writes aimed at `GITS_TRANSLATER`.
//!
//! When no `arm,gic-v3-its` node exists in the DTB (e.g. `its=off`), the
//! driver stays inactive and `msi_alloc_dev` returns `None`, allowing PCI
//! devices to fall back cleanly to INTx.
//!
//! ## Locking
//!
//! `ITS_LOCK` (`IrqSpinlock<ItsState>`, any context, leaf under `IrqDesc.lock`)
//! serializes ITS command queue submission (`GITS_CWRITER`), device/event/LPI
//! allocation tables, and LPI property table updates. Zero memory allocation
//! occurs under `ITS_LOCK`: ITT frames are allocated unlocked in thread context
//! before re-acquiring the lock.

use core::sync::atomic::{AtomicBool, Ordering};

use super::cache::cache_clean_range;
use super::dtb::ItsDtInfo;
use super::gic;
use super::paging::phys_to_virt;
use crate::hw::mmio::IoMem;
use crate::irq::MsiMsg;
use crate::mm::alloc::page_alloc::Gfp;
use crate::sync::IrqSpinlock;
use crate::util::cpumask::NR_CPUS;

/// First kernel IRQ number assigned to ITS LPIs (above every SPI).
pub const FIRST_LPI_IRQ: u32 = 1024;

/// Number of LPI lines managed by the ITS (from `FIRST_LPI_IRQ`, INTIDs from 8192).
pub const NR_LPI_IRQS: usize = 256;

/// First hardware LPI INTID (ARM GICv3 architecture constant).
pub const LPI_BASE_INTID: u32 = 8192;

/// Maximum distinct PCI DeviceIDs tracked concurrently without dynamic heap
/// allocation inside `ITS_LOCK`.
const MAX_DEVICES: usize = 64;

/// Maximum EventIDs per device (one 4 KiB ITT page holds >= 256 16-byte entries).
const MAX_EVENTS_PER_DEV: usize = 256;

/// GICv3 ITS control-frame register offsets.
const GITS_CTLR: usize = 0x0000;
const GITS_TYPER: usize = 0x0008;
const GITS_CBASER: usize = 0x0080;
const GITS_CWRITER: usize = 0x0088;
const GITS_CREADR: usize = 0x0090;
const GITS_BASER: usize = 0x0100;
const GITS_BASER_COUNT: usize = 8;

/// GICv3 ITS translation-frame doorbell register offset from ITS base.
pub const GITS_TRANSLATER: u64 = 0x1_0040;

/// GITS_CTLR bits.
const GITS_CTLR_ENABLED: u32 = 1 << 0;

/// GITS_TYPER bits.
const GITS_TYPER_PTA: u64 = 1 << 19;

/// GITS_CBASER / GITS_BASER cacheability & shareability (Inner Shareable, Normal WB).
const BASER_VALID: u64 = 1 << 63;
const BASER_INNER_WB: u64 = 0b111 << 59;
const BASER_INNER_SHAREABLE: u64 = 0b01 << 10;
const BASER_TYPE_DEVICES: u64 = 1;
const BASER_TYPE_COLLECTIONS: u64 = 4;

/// GICR_PROPBASER / GICR_PENDBASER attributes (Inner Shareable, Normal WB).
const GICR_INNER_WB: u64 = 0b111 << 7;
const GICR_INNER_SHAREABLE: u64 = 0b01 << 10;
const GICR_PENDBASER_PTZ: u64 = 1 << 62;

/// LPI property byte: priority 0x80, Group 1 (bit 1 = Res1), bit 0 = Enable.
const LPI_PROP_DISABLED: u8 = 0x80 | 0x02;
const LPI_PROP_ENABLED: u8 = LPI_PROP_DISABLED | 0x01;

/// Command queue geometry: 64 KiB (16 x 4 KiB pages, buddy order 4) = 2048 commands.
const CMDQ_ORDER: u32 = 4;
const CMDQ_SIZE: usize = 4096 << CMDQ_ORDER;
const CMD_SIZE: usize = 32;

/// LPI property table geometry: 8 KiB (order 1) covers 8192 LPIs (`IDbits = 13`).
const PROP_IDBITS: u32 = 13;
const PROP_ORDER: u32 = 1;
const PROP_SIZE: usize = 4096 << PROP_ORDER;

/// Per-CPU LPI pending table geometry: 64 KiB (order 4, 64 KiB aligned).
const PEND_ORDER: u32 = 4;

/// BASER flat table allocation: 64 KiB (order 4, 64 KiB aligned; covers 8192
/// 8-byte DeviceID entries and satisfies 4K/16K/64K BASER page sizes).
const BASER_ORDER: u32 = 4;
const BASER_BYTES: usize = 4096 << BASER_ORDER;

/// ITS command opcodes (ARM IHI 0069H Section 5.3).
const CMD_SYNC: u64 = 0x05;
const CMD_MAPD: u64 = 0x08;
const CMD_MAPC: u64 = 0x09;
const CMD_MAPTI: u64 = 0x0a;
const CMD_INV: u64 = 0x0c;
const CMD_INVALL: u64 = 0x0d;
const CMD_DISCARD: u64 = 0x0f;

/// True once the GICv3 ITS has been initialized and enabled.
static ACTIVE: AtomicBool = AtomicBool::new(false);

/// Encoded 32-byte ITS command packet (4 little-endian 64-bit words).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ItsCmd(pub [u64; 4]);

impl ItsCmd {
    /// `MAPC`: map collection `icid` to redistributor target `rd_base_field`
    /// (bits `[51:16]` already positioned in place).
    pub const fn mapc(icid: u16, rd_base_field: u64) -> Self {
        Self([
            CMD_MAPC,
            0,
            (1u64 << 63) | (rd_base_field & 0x000f_ffff_ffff_0000) | (icid as u64),
            0,
        ])
    }

    /// `MAPD`: map `dev_id` to an Interrupt Translation Table at `itt_phys`
    /// (256-byte aligned) with `size_bits = event_id_bits - 1`.
    pub const fn mapd(dev_id: u32, size_bits: u8, itt_phys: u64) -> Self {
        Self([
            CMD_MAPD | ((dev_id as u64) << 32),
            (size_bits as u64) & 0x1f,
            (1u64 << 63) | (itt_phys & 0x000f_ffff_ffff_ff00),
            0,
        ])
    }

    /// `MAPTI`: map `(dev_id, event_id)` to physical LPI `lpi_intid` and
    /// collection `icid`.
    pub const fn mapti(dev_id: u32, event_id: u32, lpi_intid: u32, icid: u16) -> Self {
        Self([
            CMD_MAPTI | ((dev_id as u64) << 32),
            (event_id as u64) | ((lpi_intid as u64) << 32),
            icid as u64,
            0,
        ])
    }

    /// `DISCARD`: unmap `(dev_id, event_id)`.
    pub const fn discard(dev_id: u32, event_id: u32) -> Self {
        Self([CMD_DISCARD | ((dev_id as u64) << 32), event_id as u64, 0, 0])
    }

    /// `INV`: invalidate cached LPI configuration for `(dev_id, event_id)`.
    pub const fn inv(dev_id: u32, event_id: u32) -> Self {
        Self([CMD_INV | ((dev_id as u64) << 32), event_id as u64, 0, 0])
    }

    /// `INVALL`: invalidate all cached LPI configurations for collection `icid`.
    pub const fn invall(icid: u16) -> Self {
        Self([CMD_INVALL, 0, icid as u64, 0])
    }

    /// `SYNC`: synchronize all prior commands targeting `rd_base_field`.
    pub const fn sync(rd_base_field: u64) -> Self {
        Self([CMD_SYNC, 0, rd_base_field & 0x000f_ffff_ffff_0000, 0])
    }
}

/// Compute `RDbase` field (bits `[51:16]`) for `MAPC`/`SYNC` from `pta`
/// (`GITS_TYPER.PTA`), the redistributor's physical base address, and
/// `GICR_TYPER`.
pub const fn compute_rd_target(pta: bool, gicr_phys: u64, gicr_typer: u64) -> u64 {
    if pta {
        gicr_phys & 0x000f_ffff_ffff_0000
    } else {
        let proc_num = (gicr_typer >> 8) & 0xffff;
        proc_num << 16
    }
}

/// Compute `MAPD` `Size` field (`event_id_bits - 1`) for a 4 KiB ITT page given
/// hardware `itt_entry_size` in bytes.
pub const fn itt_size_bits(itt_entry_size: usize) -> (u8, usize) {
    let esz = if itt_entry_size == 0 {
        8
    } else {
        itt_entry_size
    };
    let cap = 4096 / esz;
    let clamped = if cap > MAX_EVENTS_PER_DEV {
        MAX_EVENTS_PER_DEV
    } else {
        cap
    };
    // Largest power of two <= clamped (at least 2 so size_bits >= 0).
    let mut n = 1usize;
    while n * 2 <= clamped {
        n *= 2;
    }
    let bits = n.trailing_zeros();
    let size_field = if bits > 0 { (bits - 1) as u8 } else { 0 };
    (size_field, n)
}

/// Translate a PCI Requester ID using the DTB `msi-map` tuple.
pub const fn translate_dev_id(info: &ItsDtInfo, rid: u32) -> Option<u32> {
    let Some(off) = rid.checked_sub(info.rid_base) else {
        return None;
    };
    if off >= info.rid_len {
        return None;
    }
    info.msi_base.checked_add(off)
}

/// Per-device ITT and EventID allocation state.
#[derive(Clone, Copy)]
struct ItsDevice {
    dev_id: u32,
    event_used: [u64; 4],
    max_events: usize,
}

impl ItsDevice {
    fn new(dev_id: u32, max_events: usize) -> Self {
        Self {
            dev_id,
            event_used: [0; 4],
            max_events: max_events.min(MAX_EVENTS_PER_DEV),
        }
    }

    /// Allocate `count` (power of 2) contiguous, `count`-aligned EventIDs.
    fn alloc_events(&mut self, count: usize) -> Option<u32> {
        if count == 0 || !count.is_power_of_two() || count > self.max_events {
            return None;
        }
        for base in (0..self.max_events).step_by(count) {
            if base + count > self.max_events {
                break;
            }
            let free =
                (base..base + count).all(|e| self.event_used[e / 64] & (1u64 << (e % 64)) == 0);
            if free {
                for e in base..base + count {
                    self.event_used[e / 64] |= 1u64 << (e % 64);
                }
                return Some(base as u32);
            }
        }
        None
    }

    fn free_event(&mut self, event_id: u32) {
        let e = event_id as usize;
        if e < self.max_events {
            self.event_used[e / 64] &= !(1u64 << (e % 64));
        }
    }
}

/// One allocated LPI line tracked by the ITS.
#[derive(Clone, Copy)]
struct LpiSlot {
    dev_id: u32,
    event_id: u32,
    cpu: u16,
}

/// Full GICv3 ITS runtime state guarded by `ITS_LOCK`.
struct ItsState {
    dt: ItsDtInfo,
    regs: Option<IoMem>,
    cmdq_phys: u64,
    cmdq_write: usize,
    prop_phys: u64,
    itt_entry_size: usize,
    max_dev_id: u32,
    rd_targets: [u64; NR_CPUS],
    cpu_mapped: [bool; NR_CPUS],
    devices: [Option<ItsDevice>; MAX_DEVICES],
    lpis: [Option<LpiSlot>; NR_LPI_IRQS],
}

impl ItsState {
    const fn new() -> Self {
        Self {
            dt: ItsDtInfo {
                phys_base: 0,
                size: 0,
                rid_base: 0,
                msi_base: 0,
                rid_len: 0,
            },
            regs: None,
            cmdq_phys: 0,
            cmdq_write: 0,
            prop_phys: 0,
            itt_entry_size: 8,
            max_dev_id: 0,
            rd_targets: [0; NR_CPUS],
            cpu_mapped: [false; NR_CPUS],
            devices: [None; MAX_DEVICES],
            lpis: [None; NR_LPI_IRQS],
        }
    }

    /// Enqueue one 32-byte command to the ITS command queue (without ringing
    /// `GITS_CWRITER` yet so callers can batch before a single flush).
    fn enqueue_cmd(&mut self, cmd: ItsCmd) {
        let off = self.cmdq_write;
        let va = phys_to_virt(self.cmdq_phys + off as u64);
        // SAFETY: `cmdq_phys` is a valid, permanently allocated 64 KiB command
        // queue owned by `ItsState` under `ITS_LOCK`; `off` is 32-byte aligned
        // and strictly `< CMDQ_SIZE`.
        unsafe {
            let p = va.cast::<u64>();
            for (i, &w) in cmd.0.iter().enumerate() {
                core::ptr::write_volatile(p.add(i), w.to_le());
            }
        }
        cache_clean_range(va, CMD_SIZE);
        self.cmdq_write = (off + CMD_SIZE) % CMDQ_SIZE;
    }

    /// Ring `GITS_CWRITER` and poll `GITS_CREADR` until the ITS drains the
    /// command queue (or stalls). Returns `true` on clean completion; on
    /// `false` the commands may not have been carried out (Linux
    /// its_wait_for_range_completion's timeout).
    #[must_use]
    fn submit_and_wait(&self) -> bool {
        let Some(regs) = self.regs else {
            return false;
        };
        let target = self.cmdq_write as u64;
        regs.write64(GITS_CWRITER, target);
        let mut spins = 1_000_000u32;
        while spins > 0 {
            let creadr = regs.read64(GITS_CREADR);
            if creadr == target {
                return true;
            }
            // Bit 0 is GITS_CREADR.Stalled: hardware stopped on a command fault.
            if creadr & 1 != 0 {
                return false;
            }
            spins -= 1;
            core::hint::spin_loop();
        }
        false
    }

    /// Update one byte in the shared LPI property table and clean its cache line.
    fn write_prop(&self, lpi_idx: usize, val: u8) {
        let va = phys_to_virt(self.prop_phys + lpi_idx as u64);
        // SAFETY: `prop_phys` is a valid permanently allocated `PROP_SIZE`
        // (8 KiB) table and `lpi_idx < NR_LPI_IRQS < PROP_SIZE`.
        unsafe {
            core::ptr::write_volatile(va, val);
        }
        cache_clean_range(va, 1);
    }

    fn find_device_mut(&mut self, dev_id: u32) -> Option<&mut ItsDevice> {
        self.devices
            .iter_mut()
            .filter_map(Option::as_mut)
            .find(|d| d.dev_id == dev_id)
    }

    fn has_device(&self, dev_id: u32) -> bool {
        self.devices.iter().flatten().any(|d| d.dev_id == dev_id)
    }
}

/// Leaf `IrqSpinlock` protecting ITS command queue, tables, and LPI state.
static ITS_LOCK: IrqSpinlock<ItsState> = IrqSpinlock::new(ItsState::new());

/// Allocate zeroed physically contiguous memory of `order` pages (`4096 << order`
/// bytes, aligned to its size) and clean its dcache lines to PoC.
fn alloc_zeroed_table(order: u32) -> Option<u64> {
    let phys = crate::FRAME_ALLOCATOR.alloc_pages(order, Gfp::KERNEL)?;
    let bytes = 4096usize << order;
    let va = phys_to_virt(phys);
    // SAFETY: `phys` was freshly allocated by `FRAME_ALLOCATOR` with `bytes`
    // contiguous bytes mapped through the direct map.
    unsafe {
        core::ptr::write_bytes(va, 0, bytes);
    }
    cache_clean_range(va, bytes);
    Some(phys)
}

/// Configure one `GITS_BASERn` table (Devices or Collections) with a flat
/// 64 KiB allocation, probing hardware-supported page size.
/// Returns `(type, capacity, phys)` so the caller can roll back on later failure.
fn setup_baser(regs: &IoMem, idx: usize) -> Option<(u64, usize, u64)> {
    let off = GITS_BASER + idx * 8;
    let orig = regs.read64(off);
    let ty = (orig >> 56) & 0x7;
    if ty != BASER_TYPE_DEVICES && ty != BASER_TYPE_COLLECTIONS {
        return None;
    }
    let entry_size = (((orig >> 48) & 0x1f) + 1) as usize;
    let phys = alloc_zeroed_table(BASER_ORDER)?;

    // Probe supported page size: prefer 4 KiB (0), else 16 KiB (1), else 64 KiB (2).
    let mut chosen = None;
    for (enc, page_bytes) in [(0u64, 4096usize), (1u64, 16384usize), (2u64, 65536usize)] {
        let num_pages = (BASER_BYTES / page_bytes).max(1);
        let val = BASER_VALID
            | BASER_INNER_WB
            | BASER_INNER_SHAREABLE
            | (enc << 8)
            | phys
            | ((num_pages - 1) as u64);
        regs.write64(off, val);
        let rb = regs.read64(off);
        if rb & BASER_VALID != 0 && ((rb >> 8) & 0x3) == enc {
            chosen = Some(num_pages * page_bytes / entry_size);
            break;
        }
    }
    let Some(capacity) = chosen else {
        regs.write64(off, 0);
        crate::FRAME_ALLOCATOR.free_pages(phys, BASER_ORDER);
        return None;
    };
    Some((ty, capacity, phys))
}

/// Clear all programmed `GITS_BASERn` slots and free their allocations.
fn rollback_basers(regs: &IoMem, basers: &[(usize, u64)]) {
    for &(idx, phys) in basers {
        if phys != 0 {
            regs.write64(GITS_BASER + idx * 8, 0);
            crate::FRAME_ALLOCATOR.free_pages(phys, BASER_ORDER);
        }
    }
}

/// Initialize the GICv3 ITS and per-CPU redistributor LPI tables once all
/// CPUs `0..nr_cpus` are online (called at the end of `smp::init`).
pub fn init(nr_cpus: u32) {
    let Some(dt) = super::dtb::extract_gic_its() else {
        return;
    };
    let gicd_idbits = gic::gicd_idbits();
    if gicd_idbits < PROP_IDBITS + 1 {
        crate::printkln!(
            "GIC-ITS: distributor IDbits {} too small for LPIs",
            gicd_idbits
        );
        return;
    }

    let map_len = (dt.size as usize).max(0x2_0000);
    // SAFETY: `dt.phys_base` / `dt.size` come from the live DTB's
    // `arm,gic-v3-its` node `reg` property (device MMIO registers).
    let Some(regs) = (unsafe { IoMem::ioremap(dt.phys_base, map_len) }) else {
        crate::printkln!("GIC-ITS: failed to ioremap {:#x}", dt.phys_base);
        return;
    };

    // Disable ITS before programming base registers.
    regs.write32(GITS_CTLR, 0);

    let typer = regs.read64(GITS_TYPER);
    let itt_entry_size = (((typer >> 4) & 0xf) + 1) as usize;
    let devbits = ((typer >> 13) & 0x1f) + 1;
    let pta = typer & GITS_TYPER_PTA != 0;

    // Allocate and program Device and Collection tables.
    let mut basers = [(0usize, 0u64); GITS_BASER_COUNT];
    let mut baser_cnt = 0usize;
    let mut max_dev_cap = 0usize;
    for i in 0..GITS_BASER_COUNT {
        if let Some((ty, cap, phys)) = setup_baser(&regs, i) {
            basers[baser_cnt] = (i, phys);
            baser_cnt += 1;
            if ty == BASER_TYPE_DEVICES {
                max_dev_cap = cap;
            }
        }
    }
    if max_dev_cap == 0 {
        rollback_basers(&regs, &basers[..baser_cnt]);
        crate::printkln!("GIC-ITS: no Device table BASER found");
        return;
    }
    let hw_dev_cap = 1usize.checked_shl(devbits as u32).unwrap_or(usize::MAX);
    let max_dev_id = max_dev_cap.min(hw_dev_cap).min(u32::MAX as usize) as u32;

    // Allocate command queue, LPI property table, and per-CPU pending tables
    // before enabling either the ITS or any redistributor LPIs.
    let Some(cmdq_phys) = alloc_zeroed_table(CMDQ_ORDER) else {
        rollback_basers(&regs, &basers[..baser_cnt]);
        crate::printkln!("GIC-ITS: failed to allocate command queue");
        return;
    };
    let Some(prop_phys) = alloc_zeroed_table(PROP_ORDER) else {
        crate::FRAME_ALLOCATOR.free_pages(cmdq_phys, CMDQ_ORDER);
        rollback_basers(&regs, &basers[..baser_cnt]);
        crate::printkln!("GIC-ITS: failed to allocate LPI property table");
        return;
    };
    let prop_va = phys_to_virt(prop_phys);
    // SAFETY: `prop_phys` is a freshly allocated `PROP_SIZE`-byte table.
    unsafe {
        core::ptr::write_bytes(prop_va, LPI_PROP_DISABLED, PROP_SIZE);
    }
    cache_clean_range(prop_va, PROP_SIZE);

    let cpu_count = (nr_cpus as usize).min(NR_CPUS);
    let mut pend_tables = [0u64; NR_CPUS];
    for cpu in 0..cpu_count {
        let Some(pend_phys) = alloc_zeroed_table(PEND_ORDER) else {
            for &p in &pend_tables[..cpu] {
                crate::FRAME_ALLOCATOR.free_pages(p, PEND_ORDER);
            }
            crate::FRAME_ALLOCATOR.free_pages(prop_phys, PROP_ORDER);
            crate::FRAME_ALLOCATOR.free_pages(cmdq_phys, CMDQ_ORDER);
            rollback_basers(&regs, &basers[..baser_cnt]);
            crate::printkln!(
                "GIC-ITS: failed to allocate LPI pending table for CPU {}",
                cpu
            );
            return;
        };
        pend_tables[cpu] = pend_phys;
    }

    // Enable LPIs on every online CPU's redistributor and record its RDbase target.
    let propbaser = prop_phys | GICR_INNER_SHAREABLE | GICR_INNER_WB | u64::from(PROP_IDBITS);
    let mut rd_targets = [0u64; NR_CPUS];
    let mut cpu_mapped = [false; NR_CPUS];
    for cpu in 0..cpu_count {
        let pendbaser =
            GICR_PENDBASER_PTZ | pend_tables[cpu] | GICR_INNER_SHAREABLE | GICR_INNER_WB;
        if !gic::gicr_enable_lpis(cpu as u32, propbaser, pendbaser) {
            // Leave any already-enabled redistributor's pending/prop tables
            // allocated (hardware cannot disable LPIs once enabled), free the
            // unused ones and roll back ITS tables cleanly.
            for &p in &pend_tables[cpu..cpu_count] {
                crate::FRAME_ALLOCATOR.free_pages(p, PEND_ORDER);
            }
            if cpu == 0 {
                crate::FRAME_ALLOCATOR.free_pages(prop_phys, PROP_ORDER);
            }
            crate::FRAME_ALLOCATOR.free_pages(cmdq_phys, CMDQ_ORDER);
            rollback_basers(&regs, &basers[..baser_cnt]);
            crate::printkln!(
                "GIC-ITS: redistributor CPU {} already had EnableLPIs set; disabling ITS",
                cpu
            );
            return;
        }
        let rd_phys = gic::gicr_phys_base(cpu as u32);
        let rd_typer = gic::gicr_typer(cpu as u32);
        rd_targets[cpu] = compute_rd_target(pta, rd_phys, rd_typer);
        cpu_mapped[cpu] = true;
    }

    // Program command queue and enable the ITS now that all tables are ready.
    let cbaser = BASER_VALID
        | BASER_INNER_WB
        | BASER_INNER_SHAREABLE
        | cmdq_phys
        | ((CMDQ_SIZE / 4096 - 1) as u64);
    regs.write64(GITS_CBASER, cbaser);
    regs.write64(GITS_CWRITER, 0);
    regs.write32(GITS_CTLR, GITS_CTLR_ENABLED);

    // Store state and map one collection per online CPU (`MAPC` + `INVALL` + `SYNC`).
    {
        let mut st = ITS_LOCK.lock();
        st.dt = dt;
        st.regs = Some(regs);
        st.cmdq_phys = cmdq_phys;
        st.cmdq_write = 0;
        st.prop_phys = prop_phys;
        st.itt_entry_size = itt_entry_size;
        st.max_dev_id = max_dev_id;
        st.rd_targets = rd_targets;
        st.cpu_mapped = cpu_mapped;

        for cpu in 0..cpu_count {
            let target = st.rd_targets[cpu];
            st.enqueue_cmd(ItsCmd::mapc(cpu as u16, target));
            st.enqueue_cmd(ItsCmd::invall(cpu as u16));
            st.enqueue_cmd(ItsCmd::sync(target));
        }
        let ok = st.submit_and_wait();
        drop(st);
        if !ok {
            // No collection to send interrupts to: devices use INTx
            cmd_failed("MAPC");
            return;
        }
    }

    ACTIVE.store(true, Ordering::Release);
    crate::printkln!(
        "GIC-ITS: enabled at {:#x} (translater={:#x}, dev_cap={}, itt_esz={}, {} CPUs)",
        dt.phys_base,
        dt.phys_base + GITS_TRANSLATER,
        max_dev_id,
        itt_entry_size,
        cpu_count
    );
}

/// True when GICv3 ITS is active and ready to allocate MSIs.
#[inline]
pub fn is_active() -> bool {
    ACTIVE.load(Ordering::Acquire)
}

/// Convert a hardware LPI INTID (`>= 8192`) to its kernel virtual IRQ number.
#[inline]
pub fn lpi_to_irq(intid: u32) -> Option<u32> {
    let idx = intid.checked_sub(LPI_BASE_INTID)?;
    ((idx as usize) < NR_LPI_IRQS).then_some(FIRST_LPI_IRQ + idx)
}

/// Report an ITS command the hardware did not complete (Linux "ITS cmd
/// %ps failed"); no lock held
fn cmd_failed(what: &str) {
    use crate::util::ratelimit::{
        DEFAULT_RATELIMIT_BURST, DEFAULT_RATELIMIT_INTERVAL, RatelimitState,
    };
    static RS: RatelimitState =
        RatelimitState::new(DEFAULT_RATELIMIT_INTERVAL, DEFAULT_RATELIMIT_BURST);
    if RS.ratelimit("its_cmd") {
        crate::printkln!("GIC-ITS: {} command failed", what);
    }
}

/// Allocate `count` (power of 2, 1..=32) contiguous MSI lines for PCI
/// Requester ID `raw_dev_id` targeting `cpu`. Thread context only.
pub fn alloc_msi(raw_dev_id: u32, cpu: u32, count: usize, irqs_out: &mut [u32]) -> Option<MsiMsg> {
    if !is_active()
        || count == 0
        || count > 32
        || !count.is_power_of_two()
        || irqs_out.len() < count
        || (cpu as usize) >= NR_CPUS
    {
        return None;
    }

    // Check translation and whether `dev_id` already has a mapped ITT.
    let (dev_id, need_itt, itt_entry_size, doorbell) = {
        let st = ITS_LOCK.lock();
        if !st.cpu_mapped[cpu as usize] {
            return None;
        }
        let dev_id = translate_dev_id(&st.dt, raw_dev_id)?;
        if dev_id >= st.max_dev_id {
            return None;
        }
        (
            dev_id,
            !st.has_device(dev_id),
            st.itt_entry_size,
            st.dt.phys_base + GITS_TRANSLATER,
        )
    };

    // Allocate ITT frame outside `ITS_LOCK` (never allocate under a spinlock).
    let new_itt_phys = if need_itt {
        Some(alloc_zeroed_table(0)?)
    } else {
        None
    };

    let mut unused_itt = None;
    let mut added = None;
    let event_base = {
        let mut st = ITS_LOCK.lock();
        let target = st.rd_targets[cpu as usize];

        // Install new ITT and issue `MAPD` if still absent.
        if !st.has_device(dev_id) {
            let itt_phys = new_itt_phys?;
            let Some(slot_idx) = st.devices.iter().position(Option::is_none) else {
                unused_itt = Some(itt_phys);
                drop(st);
                if let Some(p) = unused_itt {
                    crate::FRAME_ALLOCATOR.free_pages(p, 0);
                }
                return None;
            };
            let (size_bits, max_events) = itt_size_bits(itt_entry_size);
            st.devices[slot_idx] = Some(ItsDevice::new(dev_id, max_events));
            st.enqueue_cmd(ItsCmd::mapd(dev_id, size_bits, itt_phys));
            added = Some(slot_idx);
        } else {
            unused_itt = new_itt_phys;
        }

        // Find `count` free LPI slots without mutating until all checks succeed.
        let mut lpi_indices = [0usize; 32];
        let mut found = 0usize;
        for (idx, slot) in st.lpis.iter().enumerate() {
            if slot.is_none() {
                lpi_indices[found] = idx;
                found += 1;
                if found == count {
                    break;
                }
            }
        }
        if found < count {
            let ok = st.submit_and_wait();
            drop(st);
            if !ok {
                cmd_failed("MAPD");
            }
            if let Some(p) = unused_itt {
                crate::FRAME_ALLOCATOR.free_pages(p, 0);
            }
            return None;
        }

        // Allocate `count` contiguous aligned EventIDs on this device.
        let Some(ev0) = st
            .find_device_mut(dev_id)
            .and_then(|d| d.alloc_events(count))
        else {
            let ok = st.submit_and_wait();
            drop(st);
            if !ok {
                cmd_failed("MAPD");
            }
            if let Some(p) = unused_itt {
                crate::FRAME_ALLOCATOR.free_pages(p, 0);
            }
            return None;
        };

        for i in 0..count {
            let idx = lpi_indices[i];
            let ev = ev0 + i as u32;
            let lpi_intid = LPI_BASE_INTID + idx as u32;
            st.lpis[idx] = Some(LpiSlot {
                dev_id,
                event_id: ev,
                cpu: cpu as u16,
            });
            st.write_prop(idx, LPI_PROP_DISABLED);
            st.enqueue_cmd(ItsCmd::mapti(dev_id, ev, lpi_intid, cpu as u16));
            st.enqueue_cmd(ItsCmd::inv(dev_id, ev));
            irqs_out[i] = FIRST_LPI_IRQ + idx as u32;
        }
        st.enqueue_cmd(ItsCmd::sync(target));
        let ok = st.submit_and_wait();
        if !ok {
            // The vectors may never fire: give them back, so that the
            // device falls back to INTx. The events stay used, and a new
            // ITT stays allocated (the ITS may still get to the
            // commands), but its device is mapped anew next time.
            for &idx in &lpi_indices[..count] {
                st.lpis[idx] = None;
            }
            if let Some(i) = added {
                st.devices[i] = None;
            }
        }
        drop(st);
        ok.then_some(ev0)
    };

    if let Some(p) = unused_itt {
        crate::FRAME_ALLOCATOR.free_pages(p, 0);
    }
    let Some(event_base) = event_base else {
        cmd_failed("MAPTI");
        return None;
    };

    Some(MsiMsg {
        addr: doorbell,
        data: event_base,
    })
}

/// Enable or disable an LPI line (`irq_unmask` / `irq_mask`, any context).
pub fn set_lpi_enabled(virq: u32, enabled: bool) {
    if !is_active() {
        return;
    }
    let Some(idx) = virq.checked_sub(FIRST_LPI_IRQ).map(|i| i as usize) else {
        return;
    };
    if idx >= NR_LPI_IRQS {
        return;
    }
    let mut st = ITS_LOCK.lock();
    let Some(slot) = st.lpis[idx] else {
        return;
    };
    let prop = if enabled {
        LPI_PROP_ENABLED
    } else {
        LPI_PROP_DISABLED
    };
    st.write_prop(idx, prop);
    let target = st.rd_targets[usize::from(slot.cpu)];
    st.enqueue_cmd(ItsCmd::inv(slot.dev_id, slot.event_id));
    st.enqueue_cmd(ItsCmd::sync(target));
    let ok = st.submit_and_wait();
    drop(st);
    if !ok {
        cmd_failed("INV");
    }
}

/// Free an LPI line allocated by [`alloc_msi`].
pub fn free_msi(virq: u32) {
    if !is_active() {
        return;
    }
    let Some(idx) = virq.checked_sub(FIRST_LPI_IRQ).map(|i| i as usize) else {
        return;
    };
    if idx >= NR_LPI_IRQS {
        return;
    }
    let mut st = ITS_LOCK.lock();
    let Some(slot) = st.lpis[idx].take() else {
        return;
    };
    st.write_prop(idx, LPI_PROP_DISABLED);
    if let Some(dev) = st.find_device_mut(slot.dev_id) {
        dev.free_event(slot.event_id);
    }
    let target = st.rd_targets[usize::from(slot.cpu)];
    st.enqueue_cmd(ItsCmd::discard(slot.dev_id, slot.event_id));
    st.enqueue_cmd(ItsCmd::sync(target));
    let ok = st.submit_and_wait();
    drop(st);
    if !ok {
        cmd_failed("DISCARD");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn its_command_encodings() {
        // MAPC: ICID=2, PTA=1 RDbase=0x080e_0000
        let rd = compute_rd_target(true, 0x080e_0000, 0);
        assert_eq!(rd, 0x080e_0000);
        let mapc = ItsCmd::mapc(2, rd);
        assert_eq!(mapc.0[0], CMD_MAPC);
        assert_eq!(mapc.0[2], (1u64 << 63) | 0x080e_0000 | 2);

        // MAPC with PTA=0 (Processor_Number in GICR_TYPER[23:8])
        let rd_proc = compute_rd_target(false, 0x080e_0000, 3u64 << 8);
        assert_eq!(rd_proc, 3u64 << 16);

        // MAPD: dev_id=0x0018 (00:03.0), size_bits=7, itt_phys=0x4123_4000
        let mapd = ItsCmd::mapd(0x18, 7, 0x4123_4000);
        assert_eq!(mapd.0[0], CMD_MAPD | (0x18u64 << 32));
        assert_eq!(mapd.0[1], 7);
        assert_eq!(mapd.0[2], (1u64 << 63) | 0x4123_4000);

        // MAPTI: dev_id=0x18, event_id=5, lpi=8197, icid=1
        let mapti = ItsCmd::mapti(0x18, 5, 8197, 1);
        assert_eq!(mapti.0[0], CMD_MAPTI | (0x18u64 << 32));
        assert_eq!(mapti.0[1], 5 | (8197u64 << 32));
        assert_eq!(mapti.0[2], 1);

        // INVALL + SYNC
        assert_eq!(ItsCmd::invall(3).0, [CMD_INVALL, 0, 3, 0]);
        assert_eq!(ItsCmd::sync(rd).0, [CMD_SYNC, 0, 0x080e_0000, 0]);
    }

    #[test]
    fn itt_and_event_allocation() {
        // 8-byte ITT entries -> 4096/8 = 512 clamped to 256 -> size_bits = 7
        assert_eq!(itt_size_bits(8), (7, 256));
        // 16-byte ITT entries -> 4096/16 = 256 -> size_bits = 7
        assert_eq!(itt_size_bits(16), (7, 256));
        // 32-byte ITT entries -> 4096/32 = 128 -> size_bits = 6
        assert_eq!(itt_size_bits(32), (6, 128));

        let mut dev = ItsDevice::new(0x10, 64);
        assert_eq!(dev.alloc_events(1), Some(0));
        // 4-aligned contiguous events must skip 1..3 and start at 4
        assert_eq!(dev.alloc_events(4), Some(4));
        dev.free_event(0);
        assert_eq!(dev.alloc_events(1), Some(0));
    }

    #[test]
    fn msi_map_and_lpi_translation() {
        let info = ItsDtInfo {
            phys_base: 0x0808_0000,
            size: 0x2_0000,
            rid_base: 0x100,
            msi_base: 0x2000,
            rid_len: 0x100,
        };
        assert_eq!(translate_dev_id(&info, 0x0ff), None);
        assert_eq!(translate_dev_id(&info, 0x108), Some(0x2008));
        assert_eq!(translate_dev_id(&info, 0x200), None);

        assert_eq!(lpi_to_irq(8191), None);
        assert_eq!(lpi_to_irq(8192), Some(FIRST_LPI_IRQ));
        assert_eq!(
            lpi_to_irq(8192 + NR_LPI_IRQS as u32 - 1),
            Some(FIRST_LPI_IRQ + NR_LPI_IRQS as u32 - 1)
        );
        assert_eq!(lpi_to_irq(8192 + NR_LPI_IRQS as u32), None);
    }
}
