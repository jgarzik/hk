//! GICv3 interrupt controller (Linux drivers/irqchip/irq-gic-v3.c)
//!
//! The distributor and the redistributor regions come from the device
//! tree (`dtb::gic`). A CPU's redistributor is the frame whose GICR_TYPER
//! names its affinity, never one found by CPU number: frames may come in
//! any order, in several regions, with gaps.

use crate::printkln;
use alloc::vec::Vec;
use core::arch::asm;

use crate::arch::HwCpuId;
use crate::mm::pgtable::mmio::IoMem;
use crate::sync::IrqSpinlock;

/// GICD_ICFGR read-modify-writes, 16 SPIs per register (Linux
/// irq-gic-common.c irq_controller_lock): SPIs are configured under
/// their own descriptors' locks, so two lines' updates can race. Holds
/// the trigger types those registers get. A leaf
static IRQ_CONTROLLER_LOCK: IrqSpinlock<SpiTypes> = IrqSpinlock::new(SpiTypes::new());

// Trigger types of an interrupt specifier's flags cell (Linux
// IRQ_TYPE_*)
const IRQ_TYPE_NONE: u8 = 0;
const IRQ_TYPE_EDGE_RISING: u8 = 1;
pub const IRQ_TYPE_LEVEL_HIGH: u8 = 4;
const IRQ_TYPE_SENSE_MASK: u32 = 0xf;

/// The first SPI's INTID, and the end of the SPIs'
const SPI_BASE: u32 = 32;
const SPI_END: u32 = 1020;

/// A device's interrupt as the device tree names it
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrqSpec {
    pub intid: u32,
    /// `IRQ_TYPE_*`
    pub trigger: u8,
}

/// Read a GICv3 interrupt specifier `<type number flags ...>` (Linux
/// gic_irq_domain_translate): type 0 is an SPI, 1 a PPI. Extended SPIs
/// and PPIs (types 2, 3) are not supported
pub fn translate(spec: &[u32]) -> Option<IrqSpec> {
    let &[kind, number, flags, ..] = spec else {
        return None;
    };
    let (base, end) = match kind {
        0 => (SPI_BASE, SPI_END),
        1 => (16, SPI_BASE),
        _ => return None,
    };
    let intid = number.checked_add(base).filter(|i| *i < end)?;
    Some(IrqSpec {
        intid,
        trigger: (flags & IRQ_TYPE_SENSE_MASK) as u8,
    })
}

/// The trigger type of each SPI, as the device tree gave it (Linux
/// irqd_get_trigger_type)
struct SpiTypes([u8; (SPI_END - SPI_BASE) as usize]);

impl SpiTypes {
    const fn new() -> Self {
        Self([IRQ_TYPE_NONE; (SPI_END - SPI_BASE) as usize])
    }

    /// Record SPI `irq.intid`'s type. Refuses one an SPI cannot have
    /// (Linux gic_set_type), and one that differs from what another user
    /// of the line said (Linux irq_create_fwspec_mapping)
    fn set(&mut self, irq: IrqSpec) -> Result<(), &'static str> {
        let slot = &mut self.0[(irq.intid - SPI_BASE) as usize];
        match irq.trigger {
            IRQ_TYPE_NONE => Ok(()),
            IRQ_TYPE_LEVEL_HIGH | IRQ_TYPE_EDGE_RISING => {
                if *slot != IRQ_TYPE_NONE && *slot != irq.trigger {
                    return Err("trigger type mismatch");
                }
                *slot = irq.trigger;
                Ok(())
            }
            _ => Err("trigger type not supported by an SPI"),
        }
    }

    /// GICD_ICFGR value `old` with `intid`'s field set to its type; one
    /// without a type stays as it was, which `init_distributor` made
    /// level (Linux gic_configure_irq)
    fn icfgr(&self, old: u32, intid: u32) -> u32 {
        // Bit 1 of the 2-bit field: edge
        let edge = 2 << ((intid % 16) * 2);
        match self.0[(intid - SPI_BASE) as usize] {
            IRQ_TYPE_LEVEL_HIGH => old & !edge,
            IRQ_TYPE_EDGE_RISING => old | edge,
            _ => old,
        }
    }
}

/// The device tree made SPI `intid` edge triggered
pub fn is_edge(intid: u32) -> bool {
    let i = intid.wrapping_sub(SPI_BASE) as usize;
    IRQ_CONTROLLER_LOCK.lock().0.get(i) == Some(&IRQ_TYPE_EDGE_RISING)
}

/// The line of a device's interrupt, its trigger type recorded for when
/// the line is unmasked (Linux irq_create_fwspec_mapping); None if it
/// cannot be used as described
pub fn map_irq(irq: IrqSpec) -> Option<u32> {
    if irq.intid >= SPI_BASE {
        let res = IRQ_CONTROLLER_LOCK.lock().set(irq);
        if let Err(why) = res {
            printkln!("GIC: SPI {} type {}: {why}", irq.intid, irq.trigger);
            return None;
        }
    }
    Some(irq.intid)
}

// Distributor registers (GICD)
const GICD_CTLR: usize = 0;
const GICD_TYPER: usize = 0x0004;
const GICD_IGROUPR: usize = 0x0080; // +4*(n/32)
const GICD_IPRIORITYR: usize = 0x0400; // +n for interrupt n
const GICD_ISENABLER: usize = 0x0100; // +4*(n/32)
const GICD_ICENABLER: usize = 0x0180; // +4*(n/32)
const GICD_ICACTIVER: usize = 0x0380; // +4*(n/32)
const GICD_ICFGR: usize = 0x0C00; // +4*(n/16), 2 bits per INTID
const GICD_IROUTER: usize = 0x6000; // +8*n (n >= 32)
const GICD_CTLR_RWP: u32 = 1 << 31;
/// SGI targets with an Aff0 above 15 work (GICD_TYPER.RSS)
const GICD_TYPER_RSS: u32 = 1 << 26;

// GICD_CTLR bits
const GICD_CTLR_ENABLE_G0: u32 = 1 << 0;
const GICD_CTLR_ENABLE_G1NS: u32 = 1 << 1;
const GICD_CTLR_ARE_NS: u32 = 1 << 4;

/// The distributor's registers
const GICD_LEN: usize = 0x1_0000;

// Redistributor registers (GICR) - offsets in a CPU's frames
const GICR_CTLR: usize = 0x0000;
const GICR_TYPER: usize = 0x0008;
const GICR_WAKER: usize = 0x0014;
const GICR_PROPBASER: usize = 0x0070;
const GICR_PENDBASER: usize = 0x0078;
const GICR_PIDR2: usize = 0xFFE8;

// GICR_PIDR2.ArchRev
const GIC_PIDR2_ARCH_MASK: u32 = 0xf0;
const GIC_PIDR2_ARCH_GICV3: u32 = 0x30;
const GIC_PIDR2_ARCH_GICV4: u32 = 0x40;

// GICR_TYPER bits; the CPU's affinity is in [63:32]
const GICR_TYPER_VLPIS: u64 = 1 << 1;
const GICR_TYPER_LAST: u64 = 1 << 4;

// GICR_CTLR bits
const GICR_CTLR_ENABLE_LPIS: u32 = 1 << 0;
const GICR_CTLR_RWP: u32 = 1 << 3;

// SGI/PPI registers - offset 0x10000 from redistributor base
const GICR_SGI_BASE: usize = 0x10000;
const GICR_IGROUPR0: usize = GICR_SGI_BASE + 0x0080;
const GICR_ISENABLER0: usize = GICR_SGI_BASE + 0x0100;
const GICR_ICENABLER0: usize = GICR_SGI_BASE + 0x0180;
const GICR_ICACTIVER0: usize = GICR_SGI_BASE + 0x0380;
const GICR_IPRIORITYR: usize = GICR_SGI_BASE + 0x0400;

/// A CPU's redistributor: the RD_base and SGI_base frames (GICv4 adds
/// VLPI_base and a reserved one)
const GICR_LEN: usize = 0x2_0000;

// GICR_WAKER bits
const GICR_WAKER_PROCESSOR_SLEEP: u32 = 1 << 1;
const GICR_WAKER_CHILDREN_ASLEEP: u32 = 1 << 2;

// ICC_CTLR_EL1.RSS: this CPU can raise SGIs to an Aff0 above 15
const ICC_CTLR_EL1_RSS: u64 = 1 << 18;

// Physical timer PPI number
pub const TIMER_PPI: u32 = 30;

/// The controller (Linux gic_data)
struct Gic {
    dist: IoMem,
    rdists: Vec<RdistRegion>,
    /// `redistributor-stride`, 0: as GICR_TYPER tells
    stride: usize,
    /// The boot CPU, which takes every SPI
    boot: HwCpuId,
}

/// A region of redistributors (Linux struct redist_region)
struct RdistRegion {
    phys: u64,
    io: IoMem,
}

/// Set by `init` on the boot CPU, before any other use
static GIC: spin::Once<Gic> = spin::Once::new();

/// One CPU's redistributor (Linux struct rdists' rdist)
struct Rdist {
    /// Physical RD_base
    phys: u64,
    io: IoMem,
}

crate::percpu! {
    /// The CPU's redistributor (Linux gic_data_rdist), set by that CPU as
    /// it comes up, then read by any
    static RDIST: spin::Once<Rdist> = spin::Once::new();
}

fn gic() -> &'static Gic {
    GIC.get().expect("GIC: not initialized")
}

fn gicd() -> &'static IoMem {
    &gic().dist
}

/// CPU `cpu`'s redistributor, once that CPU is up
fn gicr(cpu: u32) -> &'static Rdist {
    RDIST.get(cpu).get().expect("GIC: CPU has no redistributor")
}

/// Map the device tree's GIC (Linux gic_of_init)
fn map_gic() -> Gic {
    let dt = super::dtb::gic();
    // SAFETY: the GIC's register regions, from the device tree (or QEMU
    // virt's without one)
    let map = |phys, len: usize| unsafe { IoMem::ioremap(phys, len) };
    let rdists = dt.rdists.iter().filter_map(|&(phys, size)| {
        let io = map(phys, size as usize);
        if io.is_none() {
            printkln!("GIC: cannot map redistributors at {phys:#x}");
        }
        io.map(|io| RdistRegion { phys, io })
    });
    Gic {
        dist: map(dt.dist.0, GICD_LEN).expect("GIC: cannot map the distributor"),
        rdists: rdists.collect(),
        stride: dt.stride as usize,
        boot: super::cpu::hw_id(),
    }
}

/// `hwid` as GICR_TYPER[63:32] holds it: Aff3 down to Aff0, no gap
fn typer_affinity(hwid: HwCpuId) -> u32 {
    ((hwid >> 8) & 0xff00_0000) as u32 | (hwid & 0x00ff_ffff) as u32
}

/// Offset of the redistributor with affinity `aff` in a region of `len`
/// bytes, `typer` reading the GICR_TYPER of the one at an offset (Linux
/// gic_iterate_rdists)
fn find_rdist(len: usize, stride: usize, aff: u32, typer: impl Fn(usize) -> u64) -> Option<usize> {
    let mut off = 0;
    while off + GICR_LEN <= len {
        let t = typer(off);
        if t >> 32 == u64::from(aff) {
            return Some(off);
        }
        if t & GICR_TYPER_LAST != 0 {
            break;
        }
        off += match (stride, t & GICR_TYPER_VLPIS) {
            (0, 0) => GICR_LEN,
            (0, _) => 2 * GICR_LEN,
            _ => stride,
        };
    }
    None
}

/// The redistributor of the CPU `hwid` (Linux gic_populate_rdist)
fn rdist_of(hwid: HwCpuId) -> Option<Rdist> {
    let aff = typer_affinity(hwid);
    gic().rdists.iter().find_map(|r| {
        let arch = r.io.read32(GICR_PIDR2) & GIC_PIDR2_ARCH_MASK;
        if arch != GIC_PIDR2_ARCH_GICV3 && arch != GIC_PIDR2_ARCH_GICV4 {
            printkln!("GIC: no redistributor present at {:#x}", r.phys);
            return None;
        }
        let off = find_rdist(r.io.len(), gic().stride, aff, |off| {
            r.io.read64(off + GICR_TYPER)
        })?;
        Some(Rdist {
            phys: r.phys + off as u64,
            // GICR_LEN bytes at `off` of the region's window
            // (`find_rdist`)
            io: r.io.sub(off, GICR_LEN)?,
        })
    })
}

/// Number of INTID bits supported by the GIC distributor (`GICD_TYPER.IDbits + 1`).
pub fn gicd_idbits() -> u32 {
    ((gicd().read32(GICD_TYPER) >> 19) & 0x1f) + 1
}

/// Physical base address of CPU `cpu`'s redistributor frame (`RD_base`).
pub fn gicr_phys_base(cpu: u32) -> u64 {
    gicr(cpu).phys
}

/// Read `GICR_TYPER` for CPU `cpu`.
pub fn gicr_typer(cpu: u32) -> u64 {
    gicr(cpu).io.read64(GICR_TYPER)
}

/// Program `GICR_PROPBASER`/`GICR_PENDBASER` and enable LPIs on CPU `cpu`'s
/// redistributor (called once during ITS bring-up). Returns `false` if
/// firmware already locked `GICR_CTLR.EnableLPIs` (tables cannot be reprogrammed).
pub fn gicr_enable_lpis(cpu: u32, propbaser: u64, pendbaser: u64) -> bool {
    let io = &gicr(cpu).io;
    let ctlr = io.read32(GICR_CTLR);
    if ctlr & GICR_CTLR_ENABLE_LPIS != 0 {
        return false;
    }
    io.write64(GICR_PROPBASER, propbaser);
    io.write64(GICR_PENDBASER, pendbaser);
    io.write32(GICR_CTLR, ctlr | GICR_CTLR_ENABLE_LPIS);
    let mut timeout = 1_000_000u32;
    while io.read32(GICR_CTLR) & GICR_CTLR_RWP != 0 && timeout > 0 {
        timeout -= 1;
        core::hint::spin_loop();
    }
    true
}

/// Initialize the GIC on the boot CPU: distributor, then this CPU's part
pub fn init() {
    GIC.call_once(map_gic);
    // SAFETY: once, on the boot CPU, before the APs
    unsafe { init_distributor() };
    init_cpu();
}

/// Initialize this CPU's redistributor and CPU interface as it comes up
/// (Linux gic_starting_cpu)
pub fn init_cpu() {
    let hwid = super::cpu::hw_id();
    // The boot CPU cannot run without one; the others were checked
    // (`cpu_usable`) before they were started
    let rdist = RDIST
        .this()
        .call_once(|| rdist_of(hwid).expect("GIC: CPU has no redistributor"));
    // SAFETY: once per CPU as it comes up, interrupts masked
    unsafe {
        init_cpu_interface();
        init_redistributor(&rdist.io);
    }
}

/// Whether the CPU `hwid`, not started yet, can take interrupts: it has a
/// redistributor (Linux gic_check_rdist), and SGIs reach it (Linux
/// gic_cpu_sys_reg_init only reports an Aff0 above 15 without Range
/// Selector support; hk cannot run a CPU it cannot interrupt)
pub fn cpu_usable(hwid: HwCpuId) -> Result<(), &'static str> {
    if rdist_of(hwid).is_none() {
        return Err("no redistributor");
    }
    if hwid & 0xf0 != 0 && !has_rss() {
        return Err("no SGIs to an Aff0 above 15 (no Range Selector)");
    }
    Ok(())
}

/// The distributor and this CPU support the SGI Range Selector
fn has_rss() -> bool {
    let ctlr: u64;
    // SAFETY: reads this CPU's ICC_CTLR_EL1
    unsafe { asm!("mrs {}, icc_ctlr_el1", out(reg) ctlr, options(nostack)) };
    ctlr & ICC_CTLR_EL1_RSS != 0 && gicd().read32(GICD_TYPER) & GICD_TYPER_RSS != 0
}

/// Initialize the GIC CPU interface (ICC_* system registers)
///
/// # Safety
/// On the CPU being brought up, interrupts masked, once.
unsafe fn init_cpu_interface() {
    // Enable system register access (ICC_SRE_EL1.SRE = 1)
    // Also set DFB and DIB to disable IRQ/FIQ bypass
    // SAFETY: this CPU's GIC CPU-interface registers, at bring-up
    unsafe {
        asm!(
            "mrs {tmp}, icc_sre_el1",
            "orr {tmp}, {tmp}, #0x7",  // SRE | DFB | DIB
            "msr icc_sre_el1, {tmp}",
            "isb",
            tmp = out(reg) _,
            options(nostack, preserves_flags)
        );
    }

    // Clear ICC_CTLR_EL1.{EOImode, CBPR, PMHE} (EOImode is UNKNOWN at reset
    // and may be left 1 by firmware, which would require ICC_DIR_EL1 writes
    // and wedge all IRQs after the first tick).
    // SAFETY: configuring this CPU's GICv3 CPU-interface control at bring-up.
    unsafe {
        let mut ctlr: u64;
        asm!("mrs {}, icc_ctlr_el1", out(reg) ctlr, options(nomem, nostack, preserves_flags));
        ctlr &= !0x43;
        asm!(
            "msr icc_ctlr_el1, {}",
            "isb",
            in(reg) ctlr,
            options(nostack, preserves_flags)
        );
    }

    // Set priority mask to accept all priorities (lowest priority = 0xFF)
    // SAFETY: this CPU's GIC CPU-interface registers, at bring-up
    unsafe {
        asm!(
            "mov {tmp}, #0xFF",
            "msr icc_pmr_el1, {tmp}",
            tmp = out(reg) _,
            options(nostack, preserves_flags)
        );
    }

    // Set binary point to 0 (all bits for priority, none for subpriority)
    // SAFETY: this CPU's GIC CPU-interface registers, at bring-up
    unsafe {
        asm!("msr icc_bpr1_el1, xzr", options(nostack, preserves_flags));
    }

    // Enable Group 1 interrupts (ICC_IGRPEN1_EL1 = 1)
    // SAFETY: this CPU's GIC CPU-interface registers, at bring-up
    unsafe {
        asm!(
            "mov {tmp}, #1",
            "msr icc_igrpen1_el1, {tmp}",
            "isb",
            tmp = out(reg) _,
            options(nostack, preserves_flags)
        );
    }
}

/// Initialize the redistributor of the current CPU
///
/// # Safety
/// On the CPU being brought up, once; `io` is its own redistributor.
unsafe fn init_redistributor(io: &IoMem) {
    // Wake up the redistributor
    let waker = io.read32(GICR_WAKER);
    io.write32(GICR_WAKER, waker & !GICR_WAKER_PROCESSOR_SLEEP);

    // Wait for it to wake (ChildrenAsleep should clear)
    let mut timeout = 1000000;
    while (io.read32(GICR_WAKER) & GICR_WAKER_CHILDREN_ASLEEP) != 0 {
        core::hint::spin_loop();
        timeout -= 1;
        if timeout == 0 {
            printkln!("GIC: Redistributor wake timeout");
            break;
        }
    }

    // Disable and deactivate any stale firmware-enabled SGIs/PPIs first
    io.write32(GICR_ICENABLER0, 0xFFFF_FFFF);
    io.write32(GICR_ICACTIVER0, 0xFFFF_FFFF);

    // Set all PPIs to Group 1 (non-secure)
    io.write32(GICR_IGROUPR0, 0xFFFF_FFFF);

    // Set default priority for all SGIs/PPIs (0x80 = middle priority)
    for i in 0..8 {
        io.write32(GICR_IPRIORITYR + i * 4, 0x8080_8080);
    }

    // The IPI SGIs (ipi.rs)
    io.write32(
        GICR_ISENABLER0,
        (1 << super::ipi::SGI_RESCHEDULE)
            | (1 << super::ipi::SGI_CALL_FUNCTION)
            | (1 << super::ipi::SGI_IRQ_WORK),
    );
}

/// ICC_SGI1R_EL1 raising SGI `intid` on the CPU `hwid` alone: Aff3..1,
/// and Aff0 as a range of 16 (RS) and a bit of the target list (Linux
/// gic_send_sgi)
fn sgi1r(hwid: HwCpuId, intid: u32) -> u64 {
    let aff = |shift: u32| (hwid >> shift) & 0xff;
    (aff(32) << 48)
        | (aff(4) & 0xf) << 44
        | (aff(16) << 32)
        | ((u64::from(intid) & 0xf) << 24)
        | (aff(8) << 16)
        | (1 << (aff(0) & 0xf))
}

/// Send SGI `intid` to the CPU `hwid` (Linux gic_ipi_send_mask). Any
/// context.
pub fn send_sgi(hwid: HwCpuId, intid: u32) {
    let val = sgi1r(hwid, intid);
    // SAFETY: earlier stores (the queued call) are visible to the
    // target before the SGI (Linux gic_ipi_send_mask: dsb ishst)
    unsafe {
        asm!(
            "dsb ishst",
            "msr icc_sgi1r_el1, {}",
            "isb",
            in(reg) val,
            options(nostack)
        )
    };
}

/// Broadcast SGI `intid` to all other PEs using `ICC_SGI1R_EL1.IRM = 1`
/// (bit 40) in a single system-register write.
pub fn send_sgi_all_excl_self(intid: u32) {
    let val = (1u64 << 40) | (u64::from(intid & 0xf) << 24);
    // SAFETY: earlier stores (queued cross-CPU calls) are ordered visible
    // before broadcasting the SGI to all other PEs.
    unsafe {
        asm!(
            "dsb ishst",
            "msr icc_sgi1r_el1, {}",
            "isb",
            in(reg) val,
            options(nostack)
        )
    };
}

/// Send SGI `intid` to `hwid` if the GIC has been initialized; no-op during
/// early boot (the first timer tick drains early-boot `irq_work`).
pub fn send_sgi_if_ready(hwid: HwCpuId, intid: u32) {
    if GIC.get().is_some() {
        send_sgi(hwid, intid);
    }
}

/// Initialize the GIC distributor
///
/// # Safety
/// Once, on the boot CPU, before other CPUs or devices use it.
unsafe fn init_distributor() {
    let dist = gicd();
    // Disable distributor while configuring and wait for RWP
    dist.write32(GICD_CTLR, 0);
    gicd_wait_rwp();

    // Read GICD_TYPER to find out how many interrupts are supported
    let it_lines = (((dist.read32(GICD_TYPER) & 0x1F) + 1) * 32) as usize;
    printkln!("GIC: {} interrupt lines", it_lines);

    // All SPIs level-triggered until `set_type` (Linux gic_dist_config)
    for i in 2..(it_lines / 16) {
        dist.write32(GICD_ICFGR + i * 4, 0);
    }

    // Disable, deactivate, and configure all SPIs (Group 1, priority 0x80)
    // SPIs start at interrupt 32
    for i in 1..(it_lines / 32) {
        dist.write32(GICD_ICENABLER + i * 4, 0xFFFF_FFFF);
        dist.write32(GICD_ICACTIVER + i * 4, 0xFFFF_FFFF);
        // Group (offset 0x80): set all to Group 1
        dist.write32(GICD_IGROUPR + i * 4, 0xFFFF_FFFF);

        // Priority (offset 0x400): each byte is one interrupt
        for j in 0..8 {
            dist.write32(GICD_IPRIORITYR + i * 32 + j * 4, 0x8080_8080);
        }
    }
    gicd_wait_rwp();

    // Enable distributor with Group 1 and affinity routing
    dist.write32(
        GICD_CTLR,
        GICD_CTLR_ENABLE_G0 | GICD_CTLR_ENABLE_G1NS | GICD_CTLR_ARE_NS,
    );
    gicd_wait_rwp();

    printkln!("GIC distributor initialized");
}

/// Wait for a distributor register write to take effect (GICD_CTLR.RWP)
fn gicd_wait_rwp() {
    let mut timeout = 1_000_000;
    while gicd().read32(GICD_CTLR) & GICD_CTLR_RWP != 0 && timeout > 0 {
        core::hint::spin_loop();
        timeout -= 1;
    }
}

/// Program SPI `intid`'s trigger type (Linux gic_set_type), which must
/// happen while it is masked: a line already set up is left alone
fn set_type(intid: u32) {
    let reg = GICD_ICFGR + (intid as usize / 16) * 4;
    let types = IRQ_CONTROLLER_LOCK.lock();
    let old = gicd().read32(reg);
    let val = types.icfgr(old, intid);
    if val == old {
        return;
    }
    gicd().write32(reg, val);
    // The field may be fixed in hardware
    let stuck = gicd().read32(reg) != val;
    drop(types);
    if stuck {
        printkln!("GIC: SPI {intid}: cannot set the trigger type");
    }
}

/// Configure and enable an SPI (INTID 32..1019)
///
/// Sets its trigger type, priority 0x80 and Group 1 (init already did
/// those two for all SPIs), routes it to CPU 0 (every device interrupt
/// is handled there) and unmasks it at the distributor.
/// Safe to call again for an already enabled SPI. Process context.
pub fn enable_spi(intid: u32) {
    if !(32..1020).contains(&intid) {
        return;
    }
    let n = intid as usize;
    let dist = gicd();
    set_type(intid);

    // Priority (byte-addressed)
    dist.write8(GICD_IPRIORITYR + n, 0x80);

    // Route to the boot CPU by its whole affinity, whose fields GICD_IROUTER
    // holds where MPIDR does (ARE is enabled; IRM = 0)
    dist.write64(GICD_IROUTER + n * 8, gic().boot);

    // Unmask
    dist.write32(GICD_ISENABLER + (n / 32) * 4, 1 << (n % 32));
    gicd_wait_rwp();
}

/// Mask an SPI at the distributor (any context)
pub fn disable_spi(intid: u32) {
    if !(32..1020).contains(&intid) {
        return;
    }
    let n = intid as usize;
    gicd().write32(GICD_ICENABLER + (n / 32) * 4, 1 << (n % 32));
    gicd_wait_rwp();
}

/// Enable a specific PPI/SGI interrupt (0-31)
pub fn enable_ppi(intid: u32) {
    assert!(intid < 32, "PPI/SGI must be < 32");
    gicr(crate::cpu::this_id())
        .io
        .write32(GICR_ISENABLER0, 1 << intid);
}

/// Acknowledge an interrupt (read ICC_IAR1_EL1)
///
/// Returns the interrupt ID (INTID). Returns 1020-1023 for spurious interrupts.
pub fn acknowledge_interrupt() -> u32 {
    let intid: u64;
    // SAFETY: reads this CPU's acknowledge register (the interrupt path)
    unsafe {
        asm!(
            "mrs {}, icc_iar1_el1",
            // DSB SY ensures the interrupt state change is visible
            // (per ARM GICv3 spec 4.1.1)
            "dsb sy",
            out(reg) intid,
            options(nostack)
        );
    }
    intid as u32
}

/// Signal end of interrupt (write ICC_EOIR1_EL1)
pub fn end_interrupt(intid: u32) {
    // SAFETY: ends the interrupt this CPU acknowledged
    unsafe {
        asm!(
            "msr icc_eoir1_el1, {}",
            // ISB ensures EOI completes before further processing
            "isb",
            in(reg) u64::from(intid),
            options(nostack)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sgi_targets() {
        // Aff0 5 of cluster 0
        assert_eq!(sgi1r(5, 1), 1 << 24 | 1 << 5);
        // Aff1 1, Aff0 1 (CPU 17 of QEMU virt)
        assert_eq!(sgi1r(0x101, 0), 1 << 16 | 1 << 1);
        // Every field; Aff0 0x25: range 2, bit 5
        assert_eq!(
            sgi1r(0x44_0033_2225, 3),
            0x44 << 48 | 2 << 44 | 0x33 << 32 | 3 << 24 | 0x22 << 16 | 1 << 5
        );
    }

    #[test]
    fn specifiers() {
        let irq = |intid, trigger| Some(IrqSpec { intid, trigger });
        assert_eq!(translate(&[0, 3, 4]), irq(35, 4));
        assert_eq!(translate(&[0, 3, 1, 0]), irq(35, 1));
        // PPI 14 with a GICv2 CPU mask in flags[15:8]
        assert_eq!(translate(&[1, 14, 0xf08]), irq(30, 8));
        assert_eq!(translate(&[0, 987, 4]), irq(1019, 4));
        assert_eq!(translate(&[0, 988, 4]), None);
        assert_eq!(translate(&[0, u32::MAX, 4]), None);
        assert_eq!(translate(&[1, 16, 4]), None);
        assert_eq!(translate(&[2, 0, 4]), None);
        assert_eq!(translate(&[0, 3]), None);
    }

    #[test]
    fn spi_types() {
        let mut t = SpiTypes::new();
        let spec = |intid, trigger| IrqSpec { intid, trigger };
        // No type said: as the distributor was set up
        assert_eq!(t.set(spec(33, 0)), Ok(()));
        assert_eq!(t.icfgr(0, 33), 0);
        assert_eq!(t.set(spec(33, 1)), Ok(()));
        assert_eq!(t.icfgr(0, 33), 2 << 2);
        assert_eq!(t.icfgr(!0, 33), !0);
        // Another user of the line may say nothing or the same
        assert_eq!(t.set(spec(33, 0)), Ok(()));
        assert_eq!(t.set(spec(33, 1)), Ok(()));
        assert!(t.set(spec(33, 4)).is_err());
        assert_eq!(t.icfgr(0, 33), 2 << 2);
        // Level: only its own field changes
        assert_eq!(t.set(spec(1019, 4)), Ok(()));
        assert_eq!(t.icfgr(!0, 1019), !(2 << 22));
        // An SPI is neither falling edge nor active low
        assert!(t.set(spec(40, 2)).is_err());
        assert!(t.set(spec(40, 8)).is_err());
        assert!(t.set(spec(40, 3)).is_err());
    }

    /// A region's GICR_TYPERs, `GICR_LEN` apart times `step`
    fn typers(affs: &'static [u32], step: usize, flags: u64) -> impl Fn(usize) -> u64 {
        move |off| {
            let i = off / (GICR_LEN * step);
            assert!(off.is_multiple_of(GICR_LEN * step) && i < affs.len());
            let last = if i + 1 == affs.len() {
                GICR_TYPER_LAST
            } else {
                0
            };
            u64::from(affs[i]) << 32 | last | flags
        }
    }

    /// Redistributors are matched by affinity, in any order, and the walk
    /// ends at the last one or at the region's end
    #[test]
    fn rdist_by_affinity() {
        const AFFS: &[u32] = &[0x100, 0x0, 0x4400_0001, 0x10f];
        let find = |hwid| {
            find_rdist(1 << 20, 0, typer_affinity(hwid), typers(AFFS, 1, 0)).map(|o| o / GICR_LEN)
        };
        assert_eq!(find(0x100), Some(0));
        assert_eq!(find(0), Some(1));
        assert_eq!(find(0x44_0000_0001), Some(2));
        assert_eq!(find(0x10f), Some(3));
        assert_eq!(find(0x1), None);
        // A region that ends before the LAST frame
        let f = find_rdist(2 * GICR_LEN, 0, 0x10f, typers(AFFS, 1, 0));
        assert_eq!(f, None);
        assert_eq!(find_rdist(0, 0, 0, |_| unreachable!()), None);
    }

    /// GICv4 redistributors have four frames; `redistributor-stride`
    /// overrides both
    #[test]
    fn rdist_stride() {
        const AFFS: &[u32] = &[0, 1];
        let t = typers(AFFS, 2, GICR_TYPER_VLPIS);
        assert_eq!(find_rdist(1 << 20, 0, 1, t), Some(2 * GICR_LEN));
        let t = typers(AFFS, 4, 0);
        assert_eq!(find_rdist(1 << 20, 4 * GICR_LEN, 1, t), Some(4 * GICR_LEN));
    }
}
