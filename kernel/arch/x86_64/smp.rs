//! SMP (Symmetric Multi-Processing) initialization
//!
//! This module handles bringing up Application Processors (APs) on an SMP system.
//! The Bootstrap Processor (BSP) uses INIT-SIPI-SIPI to wake each AP, which then
//! executes a trampoline to transition from real mode to long mode.

use super::cpu;
use super::lapic::LocalApic;
use super::paging::phys_to_virt;
use super::percpu;
use crate::arch::HwCpuId;
use crate::mm::PAGE_SIZE;
use crate::printkln;
use crate::util::cpumask::NR_CPUS;

/// Trampoline code location in low memory (must be below 1MB for real mode)
/// We use 0x8000 (32KB) which is safe conventional memory
const TRAMPOLINE_ADDR: u64 = 0x8000;

/// SIPI vector (address / 0x1000)
const SIPI_VECTOR: u8 = (TRAMPOLINE_ADDR / 0x1000) as u8;

/// Stack size for each AP (16KB)
const AP_STACK_SIZE: usize = 16 * 1024;

// External symbols from trampoline.S (linked via linker script)
unsafe extern "C" {
    static __trampoline_start: u8;
    static __trampoline_end: u8;
    // Only their addresses are used (offsets into the trampoline copy)
    static __ap_data_pml4: u64;
    static __ap_data_entry: u64;
    static __ap_data_stack: u64;
    static __ap_data_cpu_id: u32;
    static __ap_data_apic_id: u32;
}

/// Initialize SMP - bring up the APs among `cpus` (their APIC ids)
///
/// Returns the total number of CPUs online (including BSP).
/// Note: Caller must have already initialized LAPIC via LocalApic::init()
pub fn init(cpus: &[HwCpuId]) -> usize {
    // Use existing LAPIC instance (already mapped via ioremap in main.rs)
    let lapic = LocalApic::get();
    let bsp_apic_id = lapic.id();

    // Finalize BSP APIC ID and NUMA topology (ArchPerCpu was installed in `_start`)
    percpu::init_bsp_late(bsp_apic_id);
    printkln!("SMP_CPU_ONLINE: cpu=0 apic={}", bsp_apic_id);
    // Its IRQ stack, before it takes interrupts (Linux init_IRQ)
    if !crate::irq_stack::init(0) {
        printkln!("SMP: Failed to allocate the IRQ stack for CPU 0");
    }

    // Enable LAPIC on BSP; prefer MADT I/O APIC routing when present, falling
    // back to legacy 8259 PIC virtual-wire mode otherwise.
    lapic.enable();
    if super::ioapic::init(bsp_apic_id) {
        super::pic::disable_all();
    } else {
        lapic.enable_pic_virtual_wire();
    }

    // APs enable paging on the trampoline table (low identity map +
    // kernel half), then switch to the kernel table in ap_entry
    let cr3 = super::kmap::trampoline_pgd();

    // Copy trampoline code to low memory
    copy_trampoline();

    // The clock the bring-up below is timed with (its delays and
    // timeouts), calibrated before any other CPU runs
    super::tsc::hz();

    // Start each AP
    let mut cpu_id = 1u32;
    // An APIC id fits 32 bits (the MADT fields it came from)
    for apic_id in cpus.iter().filter_map(|&c| u32::try_from(c).ok()) {
        if apic_id == bsp_apic_id {
            continue; // Skip BSP
        }

        if cpu_id as usize >= NR_CPUS {
            printkln!("SMP: Maximum CPU count reached");
            break;
        }

        // Its stack, IST stacks (in its TSS before it loads it) and IRQ
        // stack (Linux irq_init_percpu_irqstack at bringup): all or none
        let irq = crate::mm::alloc::vmstack::alloc();
        let stack = allocate_ap_stack();
        let ist = stack.is_some() && cpu::alloc_ist(cpu_id);
        let (Some(irq), Some(stack)) = (irq.filter(|_| ist), stack) else {
            printkln!("SMP: Failed to allocate stacks for APIC {}", apic_id);
            continue;
        };
        crate::irq_stack::set(cpu_id, irq);
        let stack_base = phys_to_virt(stack.into_raw_u64()) as u64;
        let stack_top = stack_base + AP_STACK_SIZE as u64;

        // Set up trampoline data for this AP
        // SAFETY: BSP brings up APs sequentially; the trampoline page at
        // `TRAMPOLINE_ADDR` was copied before this loop and is mapped in the
        // direct map, and no AP is reading these fields until `start_ap`.
        unsafe {
            let start = &raw const __trampoline_start as usize;
            let pml4_offset = &raw const __ap_data_pml4 as usize - start;
            let entry_offset = &raw const __ap_data_entry as usize - start;
            let stack_offset = &raw const __ap_data_stack as usize - start;
            let cpu_id_offset = &raw const __ap_data_cpu_id as usize - start;
            let apic_id_offset = &raw const __ap_data_apic_id as usize - start;

            let base = phys_to_virt(TRAMPOLINE_ADDR);
            let pml4_ptr = base.add(pml4_offset).cast::<u64>();
            let entry_ptr = base.add(entry_offset).cast::<u64>();
            let stack_ptr = base.add(stack_offset).cast::<u64>();
            let cpu_id_ptr = base.add(cpu_id_offset).cast::<u32>();
            let apic_id_ptr = base.add(apic_id_offset).cast::<u32>();

            core::ptr::write_volatile(pml4_ptr, cr3);
            core::ptr::write_volatile(entry_ptr, ap_entry as *const () as u64);
            core::ptr::write_volatile(stack_ptr, stack_top);
            core::ptr::write_volatile(cpu_id_ptr, cpu_id);
            core::ptr::write_volatile(apic_id_ptr, apic_id);
        }

        // Clear ready flag and start AP
        crate::smp::prepare_secondary();

        if start_ap(&lapic, apic_id) {
            printkln!("SMP_CPU_ONLINE: cpu={} apic={}", cpu_id, apic_id);
            cpu_id += 1;
        } else {
            printkln!("SMP: Failed to start APIC {}", apic_id);
        }
    }

    let total = percpu::online_cpu_count() as usize;
    printkln!("SMP_INIT_COMPLETE: {} CPUs online", total);
    total
}

/// Allocate a zeroed stack for an AP (physically contiguous, used through
/// the direct map).
fn allocate_ap_stack() -> Option<crate::mm::alloc::page::OwnedFrame> {
    const AP_STACK_ORDER: u32 = (AP_STACK_SIZE / PAGE_SIZE as usize).trailing_zeros();
    const { assert!(AP_STACK_SIZE == (PAGE_SIZE as usize) << AP_STACK_ORDER) };
    let mut frame = crate::FRAME_ALLOCATOR
        .alloc_order(AP_STACK_ORDER, crate::mm::alloc::page_alloc::Gfp::KERNEL)?;
    frame.clear();
    Some(frame)
}

/// Start an AP using INIT-SIPI-SIPI sequence
fn start_ap(lapic: &LocalApic, apic_id: u32) -> bool {
    // Not a CPU an I/O APIC entry or an MSI could name (Linux: "APIC
    // ID out of range", the CPU stays offline)
    if apic_id > lapic.max_apic_id() {
        crate::printkln!(
            "SMP: APIC ID {} is above {} (no interrupt remapping), not started",
            apic_id,
            lapic.max_apic_id()
        );
        return false;
    }

    // Send INIT IPI
    lapic.send_init(apic_id);

    // Wait 10ms
    super::tsc::delay_ms(10);

    // Send first SIPI
    lapic.send_sipi(apic_id, SIPI_VECTOR);

    // Wait up to 200ms for AP to respond
    if crate::smp::wait_online(200) {
        return true;
    }

    // Send second SIPI (required by some older CPUs)
    lapic.send_sipi(apic_id, SIPI_VECTOR);

    // Wait up to 1 second for AP
    crate::smp::wait_online(1000)
}

/// Copy trampoline code to low memory
fn copy_trampoline() {
    // SAFETY: `__trampoline_start..__trampoline_end` is the linked AP boot
    // trampoline blob (< 4 KiB) copied once by the BSP to low memory at
    // `TRAMPOLINE_ADDR` (0x8000) before starting any AP.
    unsafe {
        let start = &raw const __trampoline_start;
        let end = &raw const __trampoline_end;
        let size = end as usize - start as usize;

        // Copy trampoline code to low memory (0x8000)
        let dest = phys_to_virt(TRAMPOLINE_ADDR);
        core::ptr::copy_nonoverlapping(start, dest, size);
    }
}

/// AP entry point - called from trampoline in 64-bit mode
///
/// Called only from the trampoline, with the CPU partly initialized.
#[unsafe(no_mangle)]
pub extern "C" fn ap_entry(boot_cpu_id: u32, apic_id: u32) -> ! {
    // Leave the trampoline table (with its low identity map)
    // SAFETY: `swapper_phys()` is the permanent kernel PML4 mapping all
    // kernel text, data, stacks, and direct map needed by this AP.
    unsafe {
        core::arch::asm!("mov cr3, {}", in(reg) crate::mm::pgtable::swapper::swapper_phys(), options(nostack));
    }

    // Set up per-CPU GS base BEFORE loading GDT/IDT so any early exception,
    // panic, or printk sees a valid `MSR_GS_BASE` from the start.
    let cpu_id = percpu::init_ap(apic_id);
    debug_assert_eq!(cpu_id, boot_cpu_id);

    // Its own GDT and TSS (the AP runs on the trampoline's minimal
    // GDT), then the shared IDT
    cpu::load_tables(boot_cpu_id);
    super::interrupts::load_idt();

    // Same FP/SIMD and PAT setup as the BSP (CR4.OSXSAVE/XCR0 and IA32_PAT are per CPU)
    super::fpu::init_cpu(false);
    cpu::init_pat();

    // The rest of the BSP's per-CPU user-mode setup (Linux cpu_init,
    // syscall_init): SMEP/SMAP in CR4 and the SYSCALL MSRs (EFER.SCE,
    // STAR, LSTAR, SFMASK); EFER.NXE comes from the trampoline
    super::uaccess::enable_smep();
    super::uaccess::enable_smap(false);
    super::syscall::init();

    // Enable local APIC for this AP, in the mode the BSP chose
    let lapic = super::lapic::LocalApic::get();
    lapic.setup_mode();
    lapic.enable();

    crate::smp::secondary_start(cpu_id)
}
