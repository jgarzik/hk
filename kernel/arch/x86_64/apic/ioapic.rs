//! x86-64 I/O APIC driver with MADT ISO and ACPI `_PRT` PCI IRQ routing
//! (Intel 82093AA I/O APIC datasheet; Linux `arch/x86/kernel/apic/io_apic.c`).
//!
//! Each I/O APIC discovered from the ACPI MADT is ioremap'd via `IoMem` and
//! has all redirection table entries masked at init. Device IRQs `0..NR_GSI`
//! are routed to CPU 0 (BSP) on fixed IDT vectors `FIRST_IOAPIC_VECTOR..`.
//!
//! ## Locking
//!
//! - `IOAPIC_LOCK` (`IrqSpinlock<IoApicState>`, any context, leaf under
//!   `IrqDesc.lock`): serializes `IOREGSEL`/`IOWIN` indirect register pairs,
//!   ISO lookups, and per-GSI trigger/polarity configuration without
//!   allocating.
//! - `PRT_TABLE` (`sync::Spinlock<Vec<PrtEntry>>`, thread context only,
//!   leaf): populated once during ACPI parsing and queried during PCI probe
//!   (`pci_intx_irq`).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use super::super::acpi::prt::{self, PrtEntry};
use super::super::acpi::{IoApicInfo, IsoInfo};
use crate::mm::pgtable::mmio::IoMem;
use crate::sync::IrqSpinlock;
use crate::sync::Spinlock;

/// Number of IOAPIC/legacy GSI lines reserved in `X86_64Arch::NR_IRQS`.
pub const NR_GSI: u32 = 48;

/// First IDT vector assigned to IOAPIC GSIs (`0x50..0x80`, 1-to-1 with IRQ
/// `0..NR_GSI`). MSI vectors start at `FIRST_DEV_VECTOR = 0x80`.
pub const FIRST_IOAPIC_VECTOR: u8 = 0x50;

/// Indirect register select and data window offsets inside an I/O APIC page.
const IOREGSEL: usize = 0x00;
const IOWIN: usize = 0x10;

/// Indirect register indices.
const REG_VER: u32 = 0x01;
const REG_REDTBL_BASE: u32 = 0x10;

/// Redirection entry flags (low 32 bits).
const REDIR_ACTIVE_LOW: u32 = 1 << 13;
const REDIR_LEVEL: u32 = 1 << 15;
const REDIR_MASKED: u32 = 1 << 16;

/// MADT ISO MPS INTI flag bit masks (ACPI 6.5 Table 5.25).
const ISO_POL_MASK: u16 = 0x03;
const ISO_POL_HIGH: u16 = 0x01;
const ISO_POL_LOW: u16 = 0x03;
const ISO_TRIG_MASK: u16 = 0x0c;
const ISO_TRIG_EDGE: u16 = 0x04;
const ISO_TRIG_LEVEL: u16 = 0x0c;

/// Maximum IOAPIC controllers and MADT ISOs tracked without dynamic allocation
/// inside the `IrqSpinlock`.
const MAX_IOAPICS: usize = 8;
const MAX_ISOS: usize = 32;

/// True once at least one MADT I/O APIC has been mapped and initialized.
static ACTIVE: AtomicBool = AtomicBool::new(false);

/// Parsed ACPI `_PRT` routes (thread context only, leaf).
static PRT_TABLE: Spinlock<Vec<PrtEntry>> = Spinlock::new(Vec::new());

/// One mapped I/O APIC controller.
#[derive(Clone, Copy)]
struct IoApicChip {
    id: u8,
    gsi_base: u32,
    max_entries: u32,
    regs: IoMem,
}

impl IoApicChip {
    fn read(&self, reg: u32) -> u32 {
        self.regs.write32(IOREGSEL, reg);
        self.regs.read32(IOWIN)
    }

    fn write(&self, reg: u32, val: u32) {
        self.regs.write32(IOREGSEL, reg);
        self.regs.write32(IOWIN, val);
    }

    fn write_redir(&self, pin: u32, lo: u32, hi: u32) {
        let idx = REG_REDTBL_BASE + pin * 2;
        // Mask before updating hi/lo so a half-written entry cannot fire.
        self.write(idx, lo | REDIR_MASKED);
        self.write(idx + 1, hi);
        self.write(idx, lo);
    }

    fn mask_pin(&self, pin: u32) {
        let idx = REG_REDTBL_BASE + pin * 2;
        let lo = self.read(idx);
        self.write(idx, lo | REDIR_MASKED);
    }

    fn contains(&self, gsi: u32) -> Option<u32> {
        let pin = gsi.checked_sub(self.gsi_base)?;
        (pin < self.max_entries).then_some(pin)
    }
}

/// Optional per-GSI PCI trigger/polarity hint recorded by `pci_intx_irq`.
#[derive(Clone, Copy)]
struct TriggerMode {
    active_low: bool,
    level_triggered: bool,
}

/// All I/O APIC controller state protected by `IOAPIC_LOCK`.
struct IoApicState {
    pending_infos: [Option<IoApicInfo>; MAX_IOAPICS],
    pending_count: usize,
    chips: [Option<IoApicChip>; MAX_IOAPICS],
    chip_count: usize,
    isos: [Option<IsoInfo>; MAX_ISOS],
    iso_count: usize,
    pci_hints: [Option<TriggerMode>; NR_GSI as usize],
    dest_apic_id: u8,
}

impl IoApicState {
    const fn new() -> Self {
        Self {
            pending_infos: [None; MAX_IOAPICS],
            pending_count: 0,
            chips: [None; MAX_IOAPICS],
            chip_count: 0,
            isos: [None; MAX_ISOS],
            iso_count: 0,
            pci_hints: [None; NR_GSI as usize],
            dest_apic_id: 0,
        }
    }

    fn find_chip(&self, gsi: u32) -> Option<(&IoApicChip, u32)> {
        for chip in self.chips[..self.chip_count].iter().flatten() {
            if let Some(pin) = chip.contains(gsi) {
                return Some((chip, pin));
            }
        }
        None
    }

    /// Resolve logical `irq` (0..NR_GSI) into `(gsi, active_low, level_triggered)`.
    fn resolve_irq(&self, irq: u32) -> (u32, bool, bool) {
        // Check MADT ISO for legacy ISA source IRQs (0..16).
        if irq < 16 {
            for iso in self.isos[..self.iso_count].iter().flatten() {
                if u32::from(iso.source_irq) == irq {
                    let (active_low, level) = decode_iso_flags(iso.flags, false, false);
                    return (iso.gsi, active_low, level);
                }
            }
        }
        // Check if an ISO explicitly overrides trigger/polarity for this GSI.
        for iso in self.isos[..self.iso_count].iter().flatten() {
            if iso.gsi == irq {
                let (def_low, def_level) = self
                    .pci_hints
                    .get(irq as usize)
                    .and_then(|h| *h)
                    .map_or((irq >= 16, irq >= 16), |h| {
                        (h.active_low, h.level_triggered)
                    });
                let (active_low, level) = decode_iso_flags(iso.flags, def_low, def_level);
                return (irq, active_low, level);
            }
        }
        // PCI-routed GSI hint (from `_PRT` or PCI config space).
        if let Some(Some(hint)) = self.pci_hints.get(irq as usize) {
            return (irq, hint.active_low, hint.level_triggered);
        }
        // Default: GSIs >= 16 are PCI (level, active-low); < 16 are ISA (edge, active-high).
        let is_pci = irq >= 16;
        (irq, is_pci, is_pci)
    }
}

/// Leaf `IrqSpinlock` serializing I/O APIC MMIO indirect register accesses.
static IOAPIC_LOCK: IrqSpinlock<IoApicState> = IrqSpinlock::new(IoApicState::new());

/// Decode ACPI MADT ISO flags into `(active_low, level_triggered)`.
pub fn decode_iso_flags(flags: u16, default_low: bool, default_level: bool) -> (bool, bool) {
    let active_low = match flags & ISO_POL_MASK {
        ISO_POL_HIGH => false,
        ISO_POL_LOW => true,
        _ => default_low,
    };
    let level_triggered = match flags & ISO_TRIG_MASK {
        ISO_TRIG_EDGE => false,
        ISO_TRIG_LEVEL => true,
        _ => default_level,
    };
    (active_low, level_triggered)
}

/// Encode a 64-bit I/O APIC redirection table entry `(lo, hi)`.
pub const fn encode_redir(
    vector: u8,
    dest_apic_id: u8,
    active_low: bool,
    level_triggered: bool,
    masked: bool,
) -> (u32, u32) {
    let mut lo = vector as u32;
    if active_low {
        lo |= REDIR_ACTIVE_LOW;
    }
    if level_triggered {
        lo |= REDIR_LEVEL;
    }
    if masked {
        lo |= REDIR_MASKED;
    }
    let hi = (dest_apic_id as u32) << 24;
    (lo, hi)
}

/// Record MADT I/O APICs, ISOs, and DSDT `_PRT` entries discovered by ACPI.
pub fn record_acpi_tables(ioapics: &[IoApicInfo], isos: &[IsoInfo], prt_entries: Vec<PrtEntry>) {
    {
        let mut st = IOAPIC_LOCK.lock();
        st.pending_count = 0;
        for &info in ioapics.iter().take(MAX_IOAPICS) {
            let idx = st.pending_count;
            st.pending_infos[idx] = Some(info);
            st.pending_count += 1;
        }
        st.iso_count = 0;
        for &iso in isos.iter().take(MAX_ISOS) {
            let idx = st.iso_count;
            st.isos[idx] = Some(iso);
            st.iso_count += 1;
        }
    }
    let prt_count = prt_entries.len();
    *PRT_TABLE.lock() = prt_entries;
    if prt_count > 0 {
        crate::printkln!("ACPI: {} PCI _PRT interrupt routes", prt_count);
    }
}

/// Map and initialize all MADT I/O APICs, masking every redirection entry.
///
/// Returns `true` if at least one I/O APIC was brought online (caller should
/// mask the legacy 8259 PIC and skip LAPIC virtual-wire ExtINT).
pub fn init(bsp_apic_id: u32) -> bool {
    if bsp_apic_id > 0xff {
        return false;
    }
    let mut infos = [None; MAX_IOAPICS];
    let count;
    {
        let st = IOAPIC_LOCK.lock();
        count = st.pending_count;
        infos[..count].copy_from_slice(&st.pending_infos[..count]);
    }
    if count == 0 {
        return false;
    }

    let mut mapped = [None; MAX_IOAPICS];
    let mut mapped_count = 0usize;
    for info in infos[..count].iter().flatten() {
        // SAFETY: `info.phys_addr` is an I/O APIC MMIO base from the ACPI MADT.
        let Some(regs) = (unsafe { IoMem::ioremap(info.phys_addr, 0x20) }) else {
            crate::printkln!(
                "IOAPIC: failed to ioremap id={} phys={:#x}",
                info.id,
                info.phys_addr
            );
            continue;
        };
        let mut chip = IoApicChip {
            id: info.id,
            gsi_base: info.gsi_base,
            max_entries: 0,
            regs,
        };
        let ver = chip.read(REG_VER);
        let max_entries = ((ver >> 16) & 0xff) + 1;
        chip.max_entries = max_entries;
        for pin in 0..max_entries {
            chip.write_redir(pin, REDIR_MASKED, 0);
        }
        crate::printkln!(
            "IOAPIC: id={} phys={:#x} gsi={}..{}",
            chip.id,
            info.phys_addr,
            chip.gsi_base,
            chip.gsi_base + max_entries - 1
        );
        mapped[mapped_count] = Some(chip);
        mapped_count += 1;
    }

    if mapped_count == 0 {
        return false;
    }

    {
        let mut st = IOAPIC_LOCK.lock();
        st.chips[..mapped_count].copy_from_slice(&mapped[..mapped_count]);
        st.chip_count = mapped_count;
        st.dest_apic_id = bsp_apic_id as u8;
    }
    ACTIVE.store(true, Ordering::Release);
    true
}

/// True when I/O APIC routing is active (otherwise legacy 8259 PIC is in use).
#[inline]
pub fn is_active() -> bool {
    ACTIVE.load(Ordering::Acquire)
}

/// The controller pin of logical IRQ `irq`, and whether it is level
/// triggered
pub fn pin_of(irq: u32) -> (u32, bool) {
    let st = IOAPIC_LOCK.lock();
    let (gsi, _, level) = st.resolve_irq(irq);
    (st.find_chip(gsi).map_or(gsi, |(_, pin)| pin), level)
}

/// Program and unmask the I/O APIC redirection entry for logical IRQ `irq`
/// (`0..NR_GSI`), routing it to IDT vector `FIRST_IOAPIC_VECTOR + irq` on BSP.
pub fn unmask_irq(irq: u32) {
    if irq >= NR_GSI {
        return;
    }
    let vector = FIRST_IOAPIC_VECTOR + irq as u8;
    let st = IOAPIC_LOCK.lock();
    let (gsi, active_low, level_triggered) = st.resolve_irq(irq);
    if let Some((chip, pin)) = st.find_chip(gsi) {
        let (lo, hi) = encode_redir(vector, st.dest_apic_id, active_low, level_triggered, false);
        chip.write_redir(pin, lo, hi);
    }
}

/// Mask the I/O APIC redirection entry for logical IRQ `irq` (`0..NR_GSI`).
pub fn mask_irq(irq: u32) {
    if irq >= NR_GSI {
        return;
    }
    let st = IOAPIC_LOCK.lock();
    let (gsi, _, _) = st.resolve_irq(irq);
    if let Some((chip, pin)) = st.find_chip(gsi) {
        chip.mask_pin(pin);
    }
}

/// Resolve a PCI function's INTx IRQ via ACPI `_PRT` (with BIOS config-space
/// Interrupt Line fallback), recording its PCI trigger/polarity hint.
pub fn pci_intx_irq(bus: u8, device: u8, _function: u8, pin: u8, line: u8) -> Option<u32> {
    if !(1..=4).contains(&pin) {
        return None;
    }
    // Bus 0 devices match the root bridge `_PRT` directly.
    if bus == 0 {
        let prt = PRT_TABLE.lock();
        if let Some(entry) = prt::lookup(&prt, device, pin) {
            drop(prt);
            if entry.gsi < NR_GSI {
                let mut st = IOAPIC_LOCK.lock();
                st.pci_hints[entry.gsi as usize] = Some(TriggerMode {
                    active_low: entry.active_low,
                    level_triggered: entry.level_triggered,
                });
                return Some(entry.gsi);
            }
        }
    }
    // Fallback to BIOS-programmed Interrupt Line when `_PRT` uses dynamic link
    // methods (e.g. QEMU i440fx PIIX3) or a secondary bus behind a bridge.
    let gsi = u32::from(line);
    if line == 0 || line == 0xff || gsi >= NR_GSI {
        return None;
    }
    let mut st = IOAPIC_LOCK.lock();
    st.pci_hints[gsi as usize] = Some(TriggerMode {
        active_low: true,
        level_triggered: true,
    });
    Some(gsi)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redir_entry_encoding() {
        let (lo, hi) = encode_redir(0x60, 3, true, true, false);
        assert_eq!(lo & 0xff, 0x60);
        assert_ne!(lo & REDIR_ACTIVE_LOW, 0);
        assert_ne!(lo & REDIR_LEVEL, 0);
        assert_eq!(lo & REDIR_MASKED, 0);
        assert_eq!(hi, 3 << 24);

        let (lo_m, hi_m) = encode_redir(0x54, 0, false, false, true);
        assert_eq!(lo_m, 0x54 | REDIR_MASKED);
        assert_eq!(hi_m, 0);
    }

    #[test]
    fn iso_flags_decoding() {
        // Bus default (0): preserves defaults
        assert_eq!(decode_iso_flags(0x0000, false, false), (false, false));
        assert_eq!(decode_iso_flags(0x0000, true, true), (true, true));
        // QEMU PC PCI ISO flags 0x000d: active-high (01) + level (11)
        assert_eq!(decode_iso_flags(0x000d, true, false), (false, true));
        // Active-low (11) + level (11) = 0x000f
        assert_eq!(decode_iso_flags(0x000f, false, false), (true, true));
        // Active-high (01) + edge (01) = 0x0005
        assert_eq!(decode_iso_flags(0x0005, true, true), (false, false));
    }

    #[test]
    fn state_resolves_isa_iso_and_pci_gsi() {
        let mut st = IoApicState::new();
        // IRQ 0 -> GSI 2 (edge, active-high)
        st.isos[0] = Some(IsoInfo {
            bus: 0,
            source_irq: 0,
            gsi: 2,
            flags: 0x0000,
        });
        // IRQ 11 -> GSI 11 (QEMU PC: active-high, level)
        st.isos[1] = Some(IsoInfo {
            bus: 0,
            source_irq: 11,
            gsi: 11,
            flags: 0x000d,
        });
        st.iso_count = 2;
        st.pci_hints[11] = Some(TriggerMode {
            active_low: true,
            level_triggered: true,
        });
        st.pci_hints[16] = Some(TriggerMode {
            active_low: true,
            level_triggered: true,
        });

        assert_eq!(st.resolve_irq(0), (2, false, false));
        assert_eq!(st.resolve_irq(4), (4, false, false));
        // MADT ISO active-high overrides PCI hint for GSI 11
        assert_eq!(st.resolve_irq(11), (11, false, true));
        // GSI 16 has no ISO: uses PCI active-low level
        assert_eq!(st.resolve_irq(16), (16, true, true));
    }
}
