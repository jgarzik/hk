//! AArch64 SMP initialization
//!
//! Uses PSCI CPU_ON to bring up Application Processors.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use super::{cpu, exceptions, gic, percpu, power, timer};
use crate::arch::HwCpuId;
use crate::mm::pgtable::swapper::pa_symbol;
use crate::printkln;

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
static AP_BOOT_DATA: crate::sync::RacyCell<[ApBootData; percpu::MAX_CPUS]> =
    crate::sync::RacyCell::new([const { ApBootData::zeroed() }; percpu::MAX_CPUS]);

/// Flag set by AP when ready
static AP_READY: AtomicU32 = AtomicU32::new(0);

/// Flag to enable AP scheduling
static SCHEDULING_ENABLED: AtomicBool = AtomicBool::new(false);

// External symbol for AP entry point in boot.S
unsafe extern "C" {
    fn ap_entry_point();
}

/// Initialize SMP - bring up the APs among `cpus`
pub fn init(cpus: &[HwCpuId]) -> usize {
    let boot_hwid = cpu::hw_id();

    // Get BSP kernel stack (from current SP, rounded to stack top)
    let bsp_stack: u64;
    // SAFETY: reading `sp` has no side effects.
    unsafe {
        core::arch::asm!("mov {}, sp", out(reg) bsp_stack);
    }
    // Round up to nearest 16KB boundary (stack grows down, so find top)
    let bsp_stack_top = (bsp_stack + AP_STACK_SIZE as u64 - 1) & !(AP_STACK_SIZE as u64 - 1);

    // Initialize BSP per-CPU data
    percpu::init_bsp(boot_hwid, bsp_stack_top);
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

        if cpu_id as usize >= percpu::MAX_CPUS {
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

            // Ensure writes are visible to AP
            core::arch::asm!("dsb sy", "isb");
        }

        // Clear ready flag
        AP_READY.store(0, Ordering::SeqCst);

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
            if wait_for_ap(5000) {
                cpu_id += 1;
            } else {
                printkln!("SMP: Timeout waiting for CPU {target_mpidr:#x}");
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
    // Use direct serial for boot-critical message (printkln may be buffered)
    use core::fmt::Write;
    let mut writer = super::serial::BootWriter;
    let _ = write!(writer, "SMP: {} CPUs online\r\n", total);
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

/// Wait for an AP to signal ready using spin loop
///
/// Uses raw counter since timer::time_ms() may not work before timer::init()
fn wait_for_ap(timeout_ms: u32) -> bool {
    // Read counter frequency directly from CNTFRQ_EL0
    let freq: u64;
    // SAFETY: `cntfrq_el0` is a read-only architectural timer frequency register.
    unsafe {
        core::arch::asm!("mrs {}, cntfrq_el0", out(reg) freq);
    }

    // Calculate timeout in counter ticks
    let ticks_per_ms = freq / 1000;
    let timeout_ticks = ticks_per_ms * u64::from(timeout_ms);

    // Read starting counter value
    let start: u64;
    // SAFETY: `cntpct_el0` is a read-only physical counter register.
    unsafe {
        core::arch::asm!("mrs {}, cntpct_el0", out(reg) start);
    }

    loop {
        // Check if AP is ready (use SeqCst to match AP's store)
        if AP_READY.load(Ordering::SeqCst) != 0 {
            return true;
        }

        // Check for timeout
        let now: u64;
        // SAFETY: `cntpct_el0` is a read-only physical counter register.
        unsafe {
            core::arch::asm!("mrs {}, cntpct_el0", out(reg) now);
        }
        if now.wrapping_sub(start) >= timeout_ticks {
            return false;
        }

        // Wait for event (AP sends SEV after setting AP_READY)
        // SAFETY: `wfe` suspends the core until an event or interrupt arrives.
        unsafe {
            core::arch::asm!("wfe", options(nostack));
        }
    }
}

/// Enable AP scheduling
pub fn enable_ap_scheduling() {
    SCHEDULING_ENABLED.store(true, Ordering::Release);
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
    let boot_data = unsafe { &*(super::kmap::kimage_va(boot_data_phys) as *const ApBootData) };

    // Initialize per-CPU data
    let cpu_id = percpu::init_ap(boot_data.mpidr, boot_data.stack_top);

    // Initialize exception vectors for this CPU
    exceptions::init();
    super::tlb::init_cpu();
    super::ptrace::debug_init_cpu();

    // Privileged Access Never, if the boot CPU found it implemented
    if super::uaccess::pan_enabled() {
        super::uaccess::pan_init_cpu();
    }

    // Initialize GIC for this CPU (redistributor + CPU interface)
    gic::init_cpu();

    // Signal ready to BSP
    AP_READY.store(1, Ordering::SeqCst);
    // Ensure the store is visible to other CPUs
    // SAFETY: `dsb sy; sev` orders the ready store and wakes the BSP from `wfe`.
    unsafe {
        core::arch::asm!("dsb sy", "sev", options(nostack));
    }

    // Wait for BSP to finish initialization and enable scheduling
    while !SCHEDULING_ENABLED.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }

    // Start timer on this AP
    timer::start(10); // 10ms interval

    // Enable interrupts
    cpu::enable_interrupts();

    // From now on this CPU answers IPIs
    crate::smp::set_active(cpu_id);

    // Enter idle loop
    printkln!("SMP: CPU {} entering idle loop", cpu_id);
    ap_idle_loop()
}

/// AP idle loop
fn ap_idle_loop() -> ! {
    loop {
        // Once the BSP gave this CPU a scheduler (idle task), switch into it
        // for good; until then just take interrupts
        crate::task::sched::try_schedule();

        // Wait for next interrupt
        // SAFETY: `wfi` halts this AP until the next interrupt arrives.
        unsafe {
            core::arch::asm!("wfi", options(nostack));
        }
    }
}
