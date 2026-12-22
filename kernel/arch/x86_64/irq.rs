//! Device IRQ lines: I/O APIC (with legacy 8259 PIC fallback) and MSI vectors
//! (`crate::irq` keeps the handler table)
//!
//! IRQs `0..NR_GSI` (0-47) are I/O APIC GSI lines when MADT I/O APIC(s) are
//! initialized (routed to BSP on vectors `0x50..0x80`), or legacy 8259 PIC
//! lines 0-15 when falling back without MADT I/O APIC. PCI INTx routes come
//! from ACPI `_PRT` (with BIOS Interrupt Line fallback).
//!
//! IRQs from `NR_GSI` are MSI lines (Linux arch/x86/kernel/apic/vector.c, the
//! x86 vector domain under the PCI MSI domain): each is one vector of
//! one CPU's LAPIC, `FIRST_DEV_VECTOR..=LAST_DEV_VECTOR`, aimed there by
//! the message's destination APIC id (physical destination mode, fixed
//! delivery, edge; Linux __irq_msi_compose_msg). An x2APIC id above 255
//! cannot be named without interrupt remapping: no MSI for that CPU.
//! The line's mask is the device's (the MSI-X/MSI entry), so the chip's mask
//! and unmask leave MSI lines alone.
//!
//! ## Locking
//!
//! `MATRIX` (spin `Spinlock`, thread context, leaf; Linux vector_lock with
//! the irq_matrix) hands out lines and vectors in `msi_alloc` and takes
//! them back in `msi_free`. Each CPU's `VECTOR_IRQ` table (Linux
//! per-CPU vector_irq) maps its vectors to lines: written under
//! `MATRIX`, read lock-free by the interrupt entry on that CPU (an
//! acquire load: a vector set before its message is programmed into the
//! device is seen by its first interrupt).

use core::sync::atomic::{AtomicU16, Ordering};

use super::ioapic::{self, NR_GSI};
use super::{X86_64Arch, pic};
use crate::arch::IrqChipOps;
use crate::irq::{ChipInfo, MsiMsg};
use crate::sync::Spinlock;
use crate::util::cpumask::NR_CPUS;

/// MSI device vectors (below are PIC 0x20-0x2f, timer 0x40, and IOAPIC
/// 0x50-0x7f; above are IPIs and APIC error/spurious vectors)
pub const FIRST_DEV_VECTOR: u8 = ioapic::FIRST_IOAPIC_VECTOR + NR_GSI as u8;
pub const LAST_DEV_VECTOR: u8 = 0xef;
const NR_DEV_VECTORS: usize = (LAST_DEV_VECTOR - FIRST_DEV_VECTOR) as usize + 1;
const WORDS: usize = NR_DEV_VECTORS.div_ceil(64);
/// Legacy PIC line count (fallback when no IOAPIC is present)
const NR_PIC: u32 = 16;
const NR_MSI: usize = 240;
/// LAPIC MSI address: 0xfee, the destination APIC id at bit 12 (Intel
/// SDM 11.11.1)
const MSI_ADDR_BASE: u64 = 0xfee0_0000;

crate::percpu! {
    /// Per CPU, the line on each device vector (0: none)
    static VECTOR_IRQ: [AtomicU16; NR_DEV_VECTORS] = [const { AtomicU16::new(0) }; NR_DEV_VECTORS];
}

/// Vectors in use per CPU and each MSI line's (CPU, vector index)
/// (Linux irq_matrix)
struct Matrix {
    used: [[u64; WORDS]; NR_CPUS],
    lines: [Option<(u16, u8)>; NR_MSI],
}

static MATRIX: Spinlock<Matrix> = Spinlock::new(Matrix::new());

impl Matrix {
    const fn new() -> Self {
        Self {
            used: [[0; WORDS]; NR_CPUS],
            lines: [None; NR_MSI],
        }
    }

    /// Take a free line and a free vector of `cpu` (< NR_CPUS): (line
    /// index, vector index)
    fn alloc(&mut self, cpu: usize) -> Option<(usize, usize)> {
        let line = self.lines.iter().position(Option::is_none)?;
        let used = &mut self.used[cpu];
        let v = (0..NR_DEV_VECTORS).find(|&v| used[v / 64] & (1 << (v % 64)) == 0)?;
        used[v / 64] |= 1 << (v % 64);
        // cpu < NR_CPUS (256 fits u16) and v < NR_DEV_VECTORS fit
        self.lines[line] = Some((cpu as u16, v as u8));
        Some((line, v))
    }

    /// Take `count` (power of 2, 1..=32) free lines and `count` contiguous,
    /// `count`-aligned vectors of `cpu` (< NR_CPUS) for classic multi-vector
    /// MSI: returns `(base_vector_index, allocated_lines)`.
    fn alloc_contiguous(
        &mut self,
        cpu: usize,
        count: usize,
        lines_out: &mut [usize],
    ) -> Option<usize> {
        if count == 0 || count > 32 || !count.is_power_of_two() || lines_out.len() < count {
            return None;
        }
        if count == 1 {
            let (line, v) = self.alloc(cpu)?;
            lines_out[0] = line;
            return Some(v);
        }
        // Find `count` free line slots first (without mutating state yet).
        let mut found = 0usize;
        for (idx, slot) in self.lines.iter().enumerate() {
            if slot.is_none() {
                lines_out[found] = idx;
                found += 1;
                if found == count {
                    break;
                }
            }
        }
        if found < count {
            return None;
        }
        // Find a `count`-aligned run of `count` free vectors on `cpu` (aligned
        // in actual IDT vector space `FIRST_DEV_VECTOR + v`).
        let base_off = usize::from(FIRST_DEV_VECTOR);
        let used = &mut self.used[cpu];
        let mut base_v = None;
        for v in 0..NR_DEV_VECTORS {
            if (base_off + v) & (count - 1) != 0 {
                continue;
            }
            if v + count > NR_DEV_VECTORS {
                break;
            }
            let all_free = (v..v + count).all(|k| used[k / 64] & (1 << (k % 64)) == 0);
            if all_free {
                base_v = Some(v);
                break;
            }
        }
        let v0 = base_v?;
        for i in 0..count {
            let v = v0 + i;
            used[v / 64] |= 1 << (v % 64);
            self.lines[lines_out[i]] = Some((cpu as u16, v as u8));
        }
        Some(v0)
    }

    /// Give line `line` and its vector back: its (CPU, vector index)
    fn free(&mut self, line: usize) -> Option<(usize, usize)> {
        let (cpu, v) = self.lines.get_mut(line)?.take()?;
        let (cpu, v) = (usize::from(cpu), usize::from(v));
        self.used[cpu][v / 64] &= !(1 << (v % 64));
        Some((cpu, v))
    }
}

/// The MSI line on device vector `vector` of this CPU (interrupt entry)
pub fn vector_irq(vector: u8) -> Option<u32> {
    let i = usize::from(vector.checked_sub(FIRST_DEV_VECTOR)?);
    match VECTOR_IRQ.this().get(i)?.load(Ordering::Acquire) {
        0 => None,
        irq => Some(u32::from(irq)),
    }
}

impl IrqChipOps for X86_64Arch {
    const FIRST_IRQ: u32 = 0;
    const NR_IRQS: usize = NR_GSI as usize + NR_MSI;

    fn irq_unmask(irq: u32) {
        if irq < NR_GSI {
            if ioapic::is_active() {
                ioapic::unmask_irq(irq);
            } else if irq < NR_PIC {
                pic::enable_irq(irq as u8);
            }
        }
    }

    fn irq_mask(irq: u32) {
        if irq < NR_GSI {
            if ioapic::is_active() {
                ioapic::mask_irq(irq);
            } else if irq < NR_PIC {
                pic::disable_irq(irq as u8);
            }
        }
    }

    /// PCI INTx routing: ACPI `_PRT` + IOAPIC when active, else legacy PIC line
    fn pci_intx_irq(bus: u8, device: u8, function: u8, pin: u8, line: u8) -> Option<u32> {
        if ioapic::is_active() {
            return ioapic::pci_intx_irq(bus, device, function, pin, line);
        }
        if pin == 0 || u32::from(line) >= NR_PIC {
            return None;
        }
        Some(u32::from(line))
    }

    /// Linux x86_vector_alloc_irqs + __irq_msi_compose_msg
    fn msi_alloc(cpu: u32) -> Option<(u32, MsiMsg)> {
        let mut irq = [0u32; 1];
        let msg = Self::msi_alloc_dev(0, cpu, 1, &mut irq)?;
        Some((irq[0], msg))
    }

    /// Contiguous aligned vector allocation on `cpu` (supports 1..=32 vectors
    /// for classic PCI MSI as well as single-vector MSI-X).
    fn msi_alloc_dev(_dev_id: u32, cpu: u32, count: usize, irqs_out: &mut [u32]) -> Option<MsiMsg> {
        if cpu >= crate::cpu::nr_cpu_ids()
            || count == 0
            || count > 32
            || !count.is_power_of_two()
            || irqs_out.len() < count
        {
            return None;
        }
        let apic = super::percpu::get_percpu(cpu)
            .apic_id
            .load(Ordering::Relaxed);
        if apic > 0xff {
            return None;
        }
        let mut lines = [0usize; 32];
        let mut m = MATRIX.lock();
        let v0 = m.alloc_contiguous(cpu as usize, count, &mut lines[..count])?;
        for i in 0..count {
            let irq = NR_GSI + lines[i] as u32;
            VECTOR_IRQ.get(cpu)[v0 + i].store(irq as u16, Ordering::Release);
            irqs_out[i] = irq;
        }
        drop(m);
        Some(MsiMsg {
            addr: MSI_ADDR_BASE | (u64::from(apic) << 12),
            data: u32::from(FIRST_DEV_VECTOR) + v0 as u32,
        })
    }

    fn irq_chip(irq: u32) -> ChipInfo {
        let (name, hwirq, level) = if irq >= NR_GSI {
            ("PCI-MSI", irq - NR_GSI, false)
        } else if ioapic::is_active() {
            let (pin, level) = ioapic::pin_of(irq);
            ("IO-APIC", pin, level)
        } else {
            ("XT-PIC", irq, false)
        };
        ChipInfo {
            name,
            hwirq,
            flow: if level { "-fasteoi" } else { "-edge" },
        }
    }

    /// Linux x86_vector_free_irqs: an interrupt still on its way finds
    /// no line and is acknowledged as spurious
    fn msi_free(irq: u32) {
        let Some(line) = irq.checked_sub(NR_GSI) else {
            return;
        };
        let mut m = MATRIX.lock();
        if let Some((cpu, v)) = m.free(line as usize) {
            // cpu < NR_CPUS
            VECTOR_IRQ.get(cpu as u32)[v].store(0, Ordering::Release);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matrix_lines_and_vectors() {
        let mut m = alloc::boxed::Box::new(Matrix::new());
        assert_eq!(m.alloc(1), Some((0, 0)));
        assert_eq!(m.alloc(1), Some((1, 1)));
        assert_eq!(m.alloc(2), Some((2, 0)));
        assert_eq!(m.free(1), Some((1, 1)));
        assert_eq!(m.free(1), None);
        // The freed line and vector come back first
        assert_eq!(m.alloc(1), Some((1, 1)));
        // A CPU's vectors run out
        let mut n = 0;
        while m.alloc(3).is_some() {
            n += 1;
        }
        assert_eq!(n, NR_DEV_VECTORS);
    }

    #[test]
    fn matrix_contiguous_aligned_msi() {
        let mut m = alloc::boxed::Box::new(Matrix::new());
        // Take vector 0 on cpu 0 so the next 4-aligned run must start at vector 4
        assert_eq!(m.alloc(0), Some((0, 0)));
        let mut lines = [0usize; 4];
        let v0 = m.alloc_contiguous(0, 4, &mut lines).unwrap();
        assert_eq!((usize::from(FIRST_DEV_VECTOR) + v0) & 3, 0);
        assert_eq!(v0, 4);
        assert_eq!(lines, [1, 2, 3, 4]);
        // Free them and verify they can be reallocated
        for &l in &lines {
            assert!(m.free(l).is_some());
        }
        assert_eq!(m.alloc_contiguous(0, 4, &mut lines), Some(4));
    }
}
