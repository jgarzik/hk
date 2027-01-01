//! AArch64 SMP initialization
//!
//! Uses PSCI CPU_ON to bring up Application Processors.

use super::{cpu, exceptions, gic, percpu, power};
use crate::arch::HwCpuId;
use crate::mm::pgtable::swapper::pa_symbol;
use crate::printkln;
use crate::util::cpumask::NR_CPUS;

/// Stack size per AP (16KB)
const AP_STACK_SIZE: usize = crate::mm::alloc::vmstack::THREAD_SIZE;

/// Data passed to AP during startup
///
/// This structure MUST match the layout expected by ap_entry_point in boot.S
#[repr(C)]
pub struct ApBootData {
    /// Stack top for this AP
    pub stack_top: u64,
    /// Kernel page table (TTBR1, physical); boot.S supplies the
    /// identity map for TTBR0
    pub ttbr1: u64,
    /// Virtual address of Rust entry point
    pub entry_point: u64,
    /// Hardware id of this CPU (MPIDR affinity)
    pub mpidr: u64,
    /// Logical CPU ID
    pub cpu_id: u32,
    /// Padding for alignment
    _pad: u32,
}

impl ApBootData {
    const fn zeroed() -> Self {
        Self {
            stack_top: 0,
            ttbr1: 0,
            entry_point: 0,
            mpidr: 0,
            cpu_id: 0,
            _pad: 0,
        }
    }
}

/// Static boot data for each AP (read by the AP with the MMU off)
static AP_BOOT_DATA: crate::sync::RacyCell<[ApBootData; NR_CPUS]> =
    crate::sync::RacyCell::new([const { ApBootData::zeroed() }; NR_CPUS]);

// External symbol for AP entry point in boot.S
unsafe extern "C" {
    fn ap_entry_point();
}

/// Initialize SMP - bring up the APs among `cpus`
pub fn init(cpus: &[HwCpuId]) -> usize {
    let boot_hwid = cpu::hw_id();

    // Register BSP with NUMA topology (`ArchPerCpu` was installed in `_start_rust`)
    percpu::init_bsp_late(boot_hwid);
    match crate::mm::alloc::vmstack::alloc() {
        Some(s) => set_overflow_stack(0, s),
        None => printkln!("SMP: Failed to allocate the overflow stack for CPU 0"),
    }
    // Its IRQ stack, before it takes interrupts (Linux init_irq_stacks)
    if !crate::irq_stack::init(0) {
        printkln!("SMP: Failed to allocate the IRQ stack for CPU 0");
    }

    // Test PSCI is working
    let psci_ver = power::psci_version();
    if psci_ver == 0 || psci_ver == 0xFFFF_FFFF {
        printkln!("SMP: PSCI not available");
        return 1; // Only BSP
    }

    // Start each AP
    let mut cpu_id = 1u32;
    for &target_mpidr in cpus {
        if target_mpidr == boot_hwid {
            continue; // Skip BSP
        }

        if let Err(why) = gic::cpu_usable(target_mpidr) {
            printkln!("SMP: CPU {target_mpidr:#x} not started: {why}");
            continue;
        }

        if cpu_id as usize >= NR_CPUS {
            printkln!("SMP: Maximum CPU count reached");
            break;
        }

        // Its stack (aligned like every EL1 stack: vectors.S
        // KERNEL_ENTRY), overflow and IRQ stacks: all or none
        let alloc = crate::mm::alloc::vmstack::alloc;
        let (Some(stack), Some(ovf), Some(irq)) = (alloc(), alloc(), alloc()) else {
            printkln!("SMP: Failed to allocate stacks for CPU {target_mpidr:#x}");
            continue;
        };
        set_overflow_stack(cpu_id, ovf);
        crate::irq_stack::set(cpu_id, irq);
        // The CPU's for good
        let stack_top = stack.leak() + AP_STACK_SIZE as u64;

        // Set up boot data for this AP
        // SAFETY: this AP's slot, written by the BSP alone while the AP
        // is off; the AP reads it only after PSCI CPU_ON below
        unsafe {
            let boot_data = &mut (*AP_BOOT_DATA.get())[cpu_id as usize];
            boot_data.stack_top = stack_top;
            boot_data.ttbr1 = crate::mm::pgtable::swapper::swapper_phys();
            boot_data.entry_point = ap_rust_entry as *const () as u64;
            boot_data.mpidr = target_mpidr;
            boot_data.cpu_id = cpu_id;

            // Clean AP_BOOT_DATA to Point of Coherency: the AP reads `ttbr1`
            // with MMU/D-cache off before enabling caches.
            super::cache::cache_clean_range(
                core::ptr::from_ref(boot_data).cast::<u8>(),
                core::mem::size_of::<ApBootData>(),
            );
            core::arch::asm!("isb", options(nostack, preserves_flags));
        }

        // Clear ready flag
        crate::smp::prepare_secondary();

        // Physical addresses of the AP entry point and its boot data
        let entry_phys = pa_symbol(ap_entry_point as *const () as u64);
        // SAFETY: the address of an in-bounds slot (no access)
        let context_phys =
            pa_symbol(unsafe { &raw const (*AP_BOOT_DATA.get())[cpu_id as usize] } as u64);

        // Call PSCI CPU_ON
        // SAFETY: the AP entry stub and this CPU's boot data
        let result = unsafe { power::psci_cpu_on(target_mpidr, entry_phys, context_phys) };

        if result == power::psci::SUCCESS {
            // Wait for AP to signal ready (5 seconds to account for slow boot)
            if crate::smp::wait_online(5000) {
                cpu_id += 1;
            } else {
                // Never reuse a timed-out cpu_id slot: a late AP wakeup
                // would collide on AP_BOOT_DATA, overflow_stack, and irq_stack.
                printkln!("SMP: Timeout waiting for CPU {target_mpidr:#x}");
                cpu_id += 1;
            }
        } else if result == power::psci::ALREADY_ON {
            printkln!("SMP: CPU {target_mpidr:#x} already on");
        } else {
            printkln!("SMP: PSCI CPU_ON failed for CPU {target_mpidr:#x}: {result}");
        }
    }

    let total = percpu::online_cpu_count() as usize;
    // Initialize GICv3 ITS and per-CPU redistributor LPI tables now that every
    // online CPU's redistributor is awake.
    super::gic_its::init(total as u32);
    printkln!("SMP: {} CPUs online", total);
    total
}

/// Give CPU `cpu` (not running yet, or the caller) the stack a kernel
/// stack overflow continues on (vectors.S `el1_stack_overflow`), `s`
/// for good
fn set_overflow_stack(cpu: u32, s: crate::mm::alloc::vmstack::VmStack) {
    let top = s.leak() + crate::mm::alloc::vmstack::THREAD_SIZE as u64;
    percpu::get_percpu(cpu)
        .overflow_stack
        .store(top, core::sync::atomic::Ordering::Relaxed);
}

/// Rust entry point for APs
///
/// Called from assembly after MMU is enabled.
#[unsafe(no_mangle)]
extern "C" fn ap_rust_entry(boot_data_phys: u64) -> ! {
    // Off the boot identity map; the boot data is in the image
    super::kmap::drop_idmap();
    // SAFETY: `boot_data_phys` is the physical address of this AP's static
    // `AP_BOOT_DATA` slot populated by the BSP before `psci_cpu_on`.
    let boot_data = unsafe {
        &*crate::util::addr::fixed::<ApBootData>(super::kmap::kimage_va(boot_data_phys) as usize)
    };

    // Initialize per-CPU data using the BSP-assigned slot (before publishing online)
    let cpu_id = percpu::init_ap(boot_data.cpu_id, boot_data.mpidr);

    // Initialize exception vectors for this CPU
    exceptions::init();
    super::tlb::init_cpu();
    super::ptrace::debug_init_cpu();

    // Privileged Access Never, if the boot CPU found it implemented
    super::uaccess::pan_init_cpu(false);

    // Initialize GIC for this CPU (redistributor + CPU interface), then
    // publish the CPU as online so gic_its::init never sees an unready rdist.
    gic::init_cpu();
    percpu::mark_ap_online(cpu_id);

    crate::smp::secondary_start(cpu_id)
}
