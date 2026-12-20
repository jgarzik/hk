//! SMP (Symmetric Multi-Processing) initialization
//!
//! This module handles bringing up Application Processors (APs) on an SMP system.
//! The Bootstrap Processor (BSP) uses INIT-SIPI-SIPI to wake each AP, which then
//! executes a trampoline to transition from real mode to long mode.

use ::core::sync::atomic::{AtomicU32, Ordering};

use super::cpu;
use super::lapic::LocalApic;
use super::paging::phys_to_virt;
use super::percpu::{self, MAX_CPUS};
use crate::arch::{FrameAlloc, HwCpuId};
use crate::printkln;

/// Trampoline code location in low memory (must be below 1MB for real mode)
/// We use 0x8000 (32KB) which is safe conventional memory
const TRAMPOLINE_ADDR: u64 = 0x8000;

/// SIPI vector (address / 0x1000)
const SIPI_VECTOR: u8 = (TRAMPOLINE_ADDR / 0x1000) as u8;

/// Stack size for each AP (16KB)
const AP_STACK_SIZE: usize = 16 * 1024;

/// Page size
const PAGE_SIZE: usize = 4096;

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

/// Flag set by AP when it's ready
static AP_READY: AtomicU32 = AtomicU32::new(0);

/// Initialize SMP - bring up the APs among `cpus` (their APIC ids)
///
/// Returns the total number of CPUs online (including BSP).
/// Note: Caller must have already initialized LAPIC via LocalApic::new()
pub fn init<F: FrameAlloc<PhysAddr = u64>>(cpus: &[HwCpuId], frame_alloc: &mut F) -> usize {
    // Use existing LAPIC instance (already mapped via ioremap in main.rs)
    let lapic = LocalApic::get();
    let bsp_apic_id = u32::from(lapic.id());

    // Initialize BSP per-CPU data
    // Note: percpu uses u8 APIC ID for xAPIC compatibility
    percpu::init_bsp(bsp_apic_id as u8);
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

    // Start each AP
    let mut cpu_id = 1u32;
    // An APIC id fits 32 bits (the MADT fields it came from)
    for apic_id in cpus.iter().filter_map(|&c| u32::try_from(c).ok()) {
        if apic_id == bsp_apic_id {
            continue; // Skip BSP
        }

        if cpu_id as usize >= MAX_CPUS {
            printkln!("SMP: Maximum CPU count reached");
            break;
        }

        // Its stack, IST stacks (in its TSS before it loads it) and IRQ
        // stack (Linux irq_init_percpu_irqstack at bringup): all or none
        let irq = crate::mm::vmstack::alloc();
        let stack_base = allocate_ap_stack(frame_alloc);
        let ist = stack_base != 0 && cpu::alloc_ist(cpu_id, frame_alloc);
        let Some(irq) = irq.filter(|_| ist) else {
            if stack_base != 0 {
                cpu::free_stack(frame_alloc, stack_base, AP_STACK_SIZE);
            }
            printkln!("SMP: Failed to allocate stacks for APIC {}", apic_id);
            continue;
        };
        crate::irq_stack::set(cpu_id, irq);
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
        AP_READY.store(0, Ordering::SeqCst);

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

/// Allocate a stack for an AP (physically contiguous, used through
/// the direct map); its virtual base, 0 if out of memory
fn allocate_ap_stack<F: FrameAlloc<PhysAddr = u64>>(frame_alloc: &mut F) -> u64 {
    let Some(phys) = frame_alloc.alloc_contig(AP_STACK_SIZE / PAGE_SIZE) else {
        return 0;
    };
    let base = phys_to_virt(phys);
    // SAFETY: `phys` is a freshly allocated contiguous `AP_STACK_SIZE` region
    // mapped in the direct map with no other aliases.
    unsafe { core::ptr::write_bytes(base, 0, AP_STACK_SIZE) };
    base as u64
}

/// Start an AP using INIT-SIPI-SIPI sequence
///
/// Note: The LAPIC IPI functions currently only support xAPIC mode (8-bit APIC IDs).
/// For X2APIC systems with APIC IDs > 255, this will fail. Full X2APIC support
/// would require using MSRs instead of MMIO for IPI delivery.
fn start_ap(lapic: &LocalApic, apic_id: u32) -> bool {
    // xAPIC mode only supports 8-bit APIC IDs
    if apic_id > 255 {
        crate::printkln!(
            "SMP: Cannot start AP with APIC ID {} > 255 (X2APIC mode not supported)",
            apic_id
        );
        return false;
    }
    let apic_id_u8 = apic_id as u8;

    // Send INIT IPI
    lapic.send_init(apic_id_u8);

    // Wait 10ms
    delay_ms(10);

    // Send first SIPI
    lapic.send_sipi(apic_id_u8, SIPI_VECTOR);

    // Wait up to 200ms for AP to respond
    if wait_for_ap(200) {
        return true;
    }

    // Send second SIPI (required by some older CPUs)
    lapic.send_sipi(apic_id_u8, SIPI_VECTOR);

    // Wait up to 1 second for AP
    wait_for_ap(1000)
}

/// Wait for an AP to signal ready
fn wait_for_ap(timeout_ms: u32) -> bool {
    let deadline = get_ticks() + u64::from(timeout_ms);

    while get_ticks() < deadline {
        if AP_READY.load(Ordering::Acquire) != 0 {
            return true;
        }
        core::hint::spin_loop();
    }

    false
}

/// Simple millisecond delay using PIT
fn delay_ms(ms: u32) {
    // Use PIT channel 0 for timing
    // PIT frequency is 1193182 Hz
    // For 1ms, we need about 1193 ticks
    let ticks_per_ms = 1193u32;

    for _ in 0..ms {
        // Read current count, wait for it to wrap
        let start = read_pit_count();
        let target = start.wrapping_sub(ticks_per_ms as u16);

        loop {
            let current = read_pit_count();
            // Check if we've passed the target (accounting for wrap)
            if start > target {
                if current <= target || current > start {
                    break;
                }
            } else if current <= target && current > start {
                break;
            }
            core::hint::spin_loop();
        }
    }
}

/// Read PIT channel 0 current count
fn read_pit_count() -> u16 {
    // Latch count for channel 0
    super::io::outb(0x43, 0x00);
    let low = u16::from(super::io::inb(0x40));
    let high = u16::from(super::io::inb(0x40));
    (high << 8) | low
}

/// Get a simple tick count (for timeouts)
fn get_ticks() -> u64 {
    // Use a simple TSC-based tick count
    // This is not precise but good enough for timeouts
    // SAFETY: `rdtsc` reads the timestamp counter with no memory side effects.
    unsafe {
        let mut low: u32;
        let mut high: u32;
        ::core::arch::asm!(
            "rdtsc",
            out("eax") low,
            out("edx") high,
            options(nostack, preserves_flags)
        );
        // Divide by approximate cycles per ms (assume ~1GHz for rough timing)
        ((u64::from(high) << 32) | u64::from(low)) / 1_000_000
    }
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

/// Flag indicating BSP has finished timer calibration and scheduling is ready
static SCHEDULING_ENABLED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Called by BSP after timer calibration to enable AP scheduling
pub fn enable_ap_scheduling() {
    SCHEDULING_ENABLED.store(true, core::sync::atomic::Ordering::Release);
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
        core::arch::asm!("mov cr3, {}", in(reg) crate::mm::swapper::swapper_phys(), options(nostack));
    }

    // Set up per-CPU GS base BEFORE loading GDT/IDT so any early exception,
    // panic, or printk sees a valid `MSR_GS_BASE` while `PERCPU_UP == true`.
    let cpu_id = percpu::init_ap(apic_id as u8);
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
    super::uaccess::enable_smap();
    super::syscall::init();

    // Enable local APIC for this AP
    let lapic = super::lapic::LocalApic::get();
    lapic.enable();

    // Signal that we're ready (BSP will print our status)
    AP_READY.store(1, Ordering::Release);

    // Wait for BSP to finish timer calibration before starting our timer
    while !SCHEDULING_ENABLED.load(core::sync::atomic::Ordering::Acquire) {
        core::hint::spin_loop();
    }

    // Start LAPIC timer on this AP (using BSP's calibration)
    super::lapic::start_timer_on_ap(
        super::interrupts::LAPIC_TIMER_VECTOR,
        10, // 10ms = 100Hz
    );

    // Enable interrupts so timer can fire
    super::interrupts::enable();

    // From now on this CPU answers IPIs
    crate::smp::set_active(cpu_id);

    // Enter idle loop
    ap_idle_loop()
}

/// AP idle loop - waits for work
fn ap_idle_loop() -> ! {
    loop {
        // Once the BSP gave this CPU a scheduler (idle task), switch into it
        // for good; until then just take interrupts
        crate::task::percpu::try_schedule();

        // If no task was scheduled, wait for next interrupt
        // SAFETY: `hlt` halts this AP in ring 0 until an interrupt arrives.
        unsafe {
            ::core::arch::asm!("hlt", options(nostack));
        }
    }
}
