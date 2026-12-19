//! AArch64 architecture support
//!
//! This module provides aarch64-specific implementations for the kernel.
#![expect(clippy::undocumented_unsafe_blocks)] // TODO(unsafe): SAFETY comments (doc/UNSAFE.md)

extern crate alloc;

pub mod asid;
pub mod barrier;
pub mod cache;
pub mod context;
pub mod cpu;
pub mod dtb;
pub mod exceptions;
pub mod fpsimd;
pub mod gic;
pub mod gic_its;
pub mod ioremap;
pub mod ipi;
pub mod irq;
pub mod irq_stack;
pub mod irqflags;
pub mod kmap;
pub mod module;
pub mod paging;
pub mod pci_irq;
pub mod percpu;
pub mod power;
pub mod ptrace;
pub mod qspin;
pub mod rtc;
pub mod serial;
pub mod signal;
pub mod smp;
pub mod syscall;
pub mod timer;
pub mod tlb;
pub mod uaccess;
pub mod uapi;

use alloc::vec;
use core::arch::asm;

use crate::arch::{
    AcpiInfo, AcpiOps, Arch, ArchBusOps, ContextOps, CpuInfo, CpuOps, ExceptionOps, FrameAlloc,
    HaltOps, InitramfsOps, LocalTimerOps, MemoryLayoutOps, PerCpuOps, PowerInfo, PowerOps,
    SchedArch, SmpOps, TimekeeperOps, UserModeOps, VfsInitOps,
};

/// AArch64 trap frame for saving/restoring CPU state on exception entry
/// (Linux struct pt_regs)
///
/// This captures all general-purpose registers and the exception state;
/// the kernel never touches the FP/SIMD registers, so no exception saves
/// them (the user's live in the registers, or in the task's
/// `fpsimd::ThreadStruct`). Layout matches the order we push/pop in
/// exception vectors (vectors.S TRAP_FRAME_SIZE). For an exception from
/// EL0 this is the task's user state, at the top of its kernel stack
/// (`current_pt_regs`): its only copy while the task is in the kernel.
#[repr(C)]
#[derive(Clone, Default)]
pub struct Aarch64TrapFrame {
    /// General purpose registers x0-x30
    pub x: [u64; 31],
    /// Stack pointer (SP_EL0 for user, current SP for kernel)
    pub sp: u64,
    /// Exception Link Register - return address
    pub elr: u64,
    /// Saved Program Status Register
    pub spsr: u64,
    /// x0 of a syscall at entry (x0 then holds the return value; Linux
    /// orig_x0, for the restart)
    pub orig_x0: u64,
    /// The syscall number of a syscall frame, else `NO_SYSCALL` (Linux
    /// syscallno)
    pub syscallno: u64,
}

/// `syscallno` of a frame that is not a syscall's (Linux NO_SYSCALL)
pub const NO_SYSCALL: u64 = u64::MAX;

const _: () = assert!(core::mem::size_of::<Aarch64TrapFrame>() == 0x120);
const _: () = assert!(core::mem::offset_of!(Aarch64TrapFrame, syscallno) == 0x118);

impl crate::arch::UserRegs for Aarch64TrapFrame {
    fn ip(&self) -> u64 {
        self.elr
    }

    fn sp(&self) -> u64 {
        self.sp
    }

    fn set_sp(&mut self, sp: u64) {
        self.sp = sp;
    }

    fn ret(&self) -> u64 {
        self.x[0]
    }

    fn set_ret(&mut self, v: u64) {
        self.x[0] = v;
    }

    fn in_syscall(&self) -> bool {
        self.syscallno != NO_SYSCALL
    }

    fn syscall_nr(&self) -> u64 {
        self.syscallno
    }

    /// The first from orig_x0, as Linux syscall_get_arguments
    fn syscall_args(&self) -> [u64; 6] {
        let x = &self.x;
        [self.orig_x0, x[1], x[2], x[3], x[4], x[5]]
    }

    fn forget_syscall(&mut self) {
        self.syscallno = NO_SYSCALL;
    }

    /// ELR back over the `svc`, x0 back to its value at entry (x8 still
    /// holds the number; Linux regs[0] = orig_x0, pc -= 4)
    fn syscall_rollback(&mut self) {
        self.x[0] = self.orig_x0;
    }

    fn restart_syscall(&mut self) {
        self.elr = self.elr.wrapping_sub(4);
        self.x[0] = self.orig_x0;
    }

    fn sync_syscall_args(&mut self) {
        self.orig_x0 = self.x[0];
    }
}

// Re-export TaskContext from context module
pub use context::Aarch64TaskContext;

/// AArch64 architecture implementation
#[derive(Debug, Clone, Copy, Default)]
pub struct Aarch64Arch;

impl Arch for Aarch64Arch {
    type TrapFrame = Aarch64TrapFrame;
    type VirtAddr = u64;
    type PhysAddr = u64;

    fn user_entry_frame(entry: Self::VirtAddr, user_stack_top: Self::VirtAddr) -> Self::TrapFrame {
        // SPSR: EL0t (return to EL0, use SP_EL0), DAIF clear (interrupts enabled)
        // Bits [3:0] = 0b0000 (EL0t), bits [9:6] = 0 (DAIF clear)
        Aarch64TrapFrame {
            elr: entry,
            sp: user_stack_top,
            spsr: 0,
            syscallno: NO_SYSCALL,
            ..Default::default()
        }
    }
}

// ============================================================================
// CpuOps trait implementation
// ============================================================================

impl CpuOps for Aarch64Arch {
    #[inline]
    fn enable_interrupts() {
        cpu::enable_interrupts();
    }

    #[inline]
    fn disable_interrupts() {
        cpu::disable_interrupts();
    }

    #[inline]
    fn halt() {
        cpu::halt();
    }

    #[inline]
    fn enable_and_halt() {
        // Enable interrupts and wait for interrupt atomically
        unsafe {
            asm!(
                "msr daifclr, #2", // Clear I bit (enable IRQ)
                "wfi",
                options(nostack)
            );
        }
    }
}

// ============================================================================
// HaltOps trait implementation
// ============================================================================

impl HaltOps for Aarch64Arch {
    fn halt_loop() -> ! {
        cpu::disable_interrupts();
        loop {
            cpu::halt();
        }
    }
}

/// Early architecture initialization: UART, CPU features, RTC
fn early_init() {
    // Initialize PL011 serial for console output
    // Note: On aarch64, serial is initialized separately in _start_rust
    // before early_init() is called, so we can print debug messages.
    // This is a no-op if already initialized.
    serial::init();

    // Initialize CPU features (FPU, etc.)
    cpu::init();

    // Initialize PL031 RTC (ensure it's enabled)
    rtc::init();

    // Note: MMU is initialized explicitly via init_mmu() from _start_rust
    // because it needs to happen before heap allocation but after serial init.
    // Exception vectors and GIC are initialized later in kmain_aarch64.
}

// ============================================================================
// AcpiOps trait implementation (DTB parsing - stub for now)
// ============================================================================

impl AcpiOps for Aarch64Arch {
    fn numa_init() -> bool {
        dtb::init_numa_topology()
    }

    fn boot_framebuffer() -> Option<crate::gfx::FramebufferInfo> {
        dtb::extract_simple_framebuffer()
    }

    fn parse_acpi() -> Option<AcpiInfo> {
        if dtb::boot_phys() == 0 {
            // Fallback to hardcoded values if no DTB
            crate::printkln!("DTB: no pointer, using fallback");
            return Some(fallback_acpi_info());
        }

        // Parse DTB
        match dtb::parse_dtb() {
            Some(info) => {
                crate::printkln!(
                    "DTB: GIC at {:#x}, {} CPUs",
                    info.interrupt_controller_base,
                    info.cpus.len()
                );
                Some(info)
            }
            None => {
                crate::printkln!("DTB: parse failed, using fallback");
                Some(fallback_acpi_info())
            }
        }
    }
}

/// Fallback ACPI info with hardcoded QEMU virt values
fn fallback_acpi_info() -> AcpiInfo {
    AcpiInfo {
        interrupt_controller_base: 0x0800_0000,
        cpus: vec![
            CpuInfo {
                hw_cpu_id: 0,
                enabled: true,
                is_bsp: true,
            },
            CpuInfo {
                hw_cpu_id: 1,
                enabled: true,
                is_bsp: false,
            },
            CpuInfo {
                hw_cpu_id: 2,
                enabled: true,
                is_bsp: false,
            },
            CpuInfo {
                hw_cpu_id: 3,
                enabled: true,
                is_bsp: false,
            },
        ],
        bsp_cpu_id: 0,
        power_info: None,
    }
}

// ============================================================================
// SmpOps trait implementation (stub for now)
// ============================================================================

impl SmpOps for Aarch64Arch {
    fn smp_init<FA: FrameAlloc<PhysAddr = u64>>(acpi: &AcpiInfo, frame_alloc: &mut FA) -> usize {
        smp::init(acpi, frame_alloc)
    }

    fn enable_ap_scheduling() {
        smp::enable_ap_scheduling();
    }

    fn set_bsp_cpu_id(acpi: &mut AcpiInfo, hw_id: u32) {
        acpi.bsp_cpu_id = hw_id;
        for cpu in acpi.cpus.iter_mut() {
            cpu.is_bsp = cpu.hw_cpu_id == hw_id;
        }
    }
}

// ============================================================================
// LocalTimerOps trait implementation (stub for now)
// ============================================================================

impl LocalTimerOps for Aarch64Arch {
    const TIMER_VECTOR: u8 = 30; // GIC PPI 30 for physical timer

    unsafe fn init_local_interrupt_controller(_base_virt: u64) {
        // GIC is initialized separately in kmain_aarch64 via gic::init()
        // This function is a no-op on aarch64 since we don't use a LAPIC-style model
    }

    fn current_hw_cpu_id() -> u32 {
        cpu::cpu_id()
    }

    fn calibrate_and_start_timer(_vector: u8, interval_ms: u32) -> u32 {
        // Initialize timer (reads and caches frequency)
        timer::init();
        // Start the periodic timer
        timer::start(interval_ms);
        // Return ticks per ms (frequency / 1000)
        (timer::read_frequency() / 1000) as u32
    }
}

// ============================================================================
// TimekeeperOps trait implementation (stub for now)
// ============================================================================

/// ARM Generic Timer clock source
pub struct GenericTimerClockSource {
    frequency: u64,
}

impl TimekeeperOps for Aarch64Arch {
    type ClockSource = GenericTimerClockSource;

    fn init_clock_source() -> Option<Self::ClockSource> {
        // Read counter frequency from CNTFRQ_EL0
        let freq: u64;
        unsafe {
            asm!("mrs {}, cntfrq_el0", out(reg) freq);
        }
        Some(GenericTimerClockSource { frequency: freq })
    }

    fn clock_frequency(source: &Self::ClockSource) -> u64 {
        source.frequency
    }

    fn read_cycles() -> u64 {
        let count: u64;
        unsafe {
            // isb: not before earlier instructions (Linux
            // arch_timer_read_counter)
            asm!("isb", "mrs {}, cntpct_el0", out(reg) count);
        }
        count
    }

    fn read_rtc() -> i64 {
        rtc::read_rtc()
    }
}

// ============================================================================
// PowerOps trait implementation
// ============================================================================

impl PowerOps for Aarch64Arch {
    fn power_init(_info: &PowerInfo) {
        // PSCI doesn't need explicit init
    }
}

// ============================================================================
// ArchBusOps trait implementation
// ============================================================================

/// DT-discovered PCI MMIO window `[start, end)`, set by `pci_config_init`
static PCI_MMIO_WINDOW: spin::Once<(u64, u64)> = spin::Once::new();

/// QEMU virt fallback PCI MMIO window when no DTB is present
const FALLBACK_PCI_MMIO: (u64, u64) = (0x1000_0000, 0x3F00_0000);

impl ArchBusOps for Aarch64Arch {
    fn pci_mmio() -> (u64, u64) {
        *PCI_MMIO_WINDOW.get().unwrap_or(&FALLBACK_PCI_MMIO)
    }

    /// Populate `/sys/bus/amba` from live DT `"arm,primecell"` nodes (falling
    /// back to QEMU virt PL011 + PL031 only when DTB is absent), then register
    /// the AMBA drivers (`uart-pl011`, `rtc-pl031`).
    fn platform_init() {
        use crate::base::amba::amba_device_register;
        match dtb::extract_primecell_devices() {
            Some(devs) if !devs.is_empty() => {
                for d in devs {
                    if let Err(e) = amba_device_register(
                        d.name.clone(),
                        d.base,
                        d.size,
                        d.irq,
                        d.periphid_override,
                    ) {
                        crate::printkln!("amba {}: register failed: {:?}", d.name, e);
                    }
                }
            }
            _ => {
                // Fallback when booted without a DTB (QEMU virt defaults)
                let _ = amba_device_register(
                    alloc::string::String::from("9000000.pl011"),
                    0x0900_0000,
                    0x1000,
                    Some(33),
                    None,
                );
                let _ = amba_device_register(
                    alloc::string::String::from("9010000.pl031"),
                    0x0901_0000,
                    0x1000,
                    Some(34),
                    None,
                );
            }
        }
        serial::PL011_DRIVER.register();
        rtc::PL031_DRIVER.register();
    }

    /// Discover PCI ECAM (`reg`/`bus-range`) and 32-bit MMIO window (`ranges`)
    /// from the live DTB's `pci-host-ecam-generic` node, falling back to QEMU
    /// virt defaults only if DTB is absent.
    fn pci_config_init() {
        let (ecam_phys, ecam_size, mmio) = match dtb::extract_pci_ecam() {
            Some(info) => (
                info.ecam_phys,
                info.ecam_size,
                (info.mmio_start, info.mmio_end),
            ),
            None => (0x40_1000_0000u64, 0x10_0000u64, FALLBACK_PCI_MMIO),
        };
        PCI_MMIO_WINDOW.call_once(|| mmio);
        // SAFETY: DT-discovered (or QEMU virt fallback) ECAM device memory
        let ecam_virt = unsafe { crate::mm::ioremap::ioremap(ecam_phys, ecam_size) }
            .expect("PCI: Failed to ioremap ECAM region");
        // SAFETY: ecam_size bytes just mapped, never unmapped
        unsafe {
            crate::hw::pci::init_ecam(ecam_virt, ecam_size as usize);
        }
        crate::printkln!(
            "PCI: Using ECAM config access at phys {:#x} (size {:#x}) -> virt {:p}, MMIO [{:#x}, {:#x})",
            ecam_phys,
            ecam_size,
            ecam_virt,
            mmio.0,
            mmio.1
        );
    }
}

// ============================================================================
// UserModeOps trait implementation (stub for now)
// ============================================================================

impl UserModeOps for Aarch64Arch {
    unsafe fn jump_to_user(entry: u64, user_stack: u64, kernel_stack: u64, syscall_nr: u64) -> ! {
        // Enter user mode at `entry` (the task's TTBR0 is loaded:
        // mm::tlb::switch_mm): every register zero, EL0t with
        // interrupts enabled (Linux start_thread; the FP/SIMD state was
        // zeroed by exec's fpsimd::flush_thread), in the pt_regs at the
        // top of its kernel stack,
        // left through vectors.S ret_to_user. The image's code was synced
        // to the instruction caches when exec loaded it
        // (paging::sync_page).
        let regs = (kernel_stack - core::mem::size_of::<Aarch64TrapFrame>() as u64)
            as *mut Aarch64TrapFrame;
        // The exec syscall's number stays (Linux start_thread keeps
        // syscallno)
        let mut frame = Self::user_entry_frame(entry, user_stack);
        frame.syscallno = syscall_nr;
        // SAFETY: the top of this task's kernel stack, below the caller's
        // frames only if the caller runs on another stack (init)
        unsafe { regs.write(frame) };
        // Its return to user mode (a signal may be pending, the slice
        // used up), with IRQs masked
        cpu::disable_interrupts();
        // SAFETY: the frame above, this task's
        crate::entry::exit_to_user_mode(unsafe { crate::arch::UserFrame::from_ptr(regs) });
        unsafe {
            asm!(
                // Exec runs with interrupts on: masked for the return
                "msr daifset, #0xf",
                "mov sp, {regs}",
                "b ret_to_user",
                regs = in(reg) regs,
                options(noreturn)
            );
        }
    }
}

// ============================================================================
// PerCpuOps trait implementation (stub for now)
// ============================================================================

impl PerCpuOps for Aarch64Arch {
    #[inline]
    fn try_current_cpu_id() -> Option<u32> {
        percpu::try_current_cpu().map(percpu::PerCpu::id)
    }

    #[inline]
    fn current_task_ptr() -> usize {
        match percpu::try_current_cpu() {
            Some(p) => p.curr.load(core::sync::atomic::Ordering::Relaxed),
            None => crate::task::percpu::no_percpu_task(),
        }
    }

    #[inline]
    fn set_current_task_ptr(t: usize) {
        if let Some(p) = percpu::try_current_cpu() {
            p.curr.store(t, core::sync::atomic::Ordering::Relaxed);
        }
    }

    fn current_task_ptr_of(cpu: u32) -> usize {
        percpu::get_percpu(cpu)
            .curr
            .load(core::sync::atomic::Ordering::Relaxed)
    }

    #[inline]
    fn interrupt_depth() -> u32 {
        percpu::try_current_cpu()
            .map(|p| {
                p.interrupt_depth
                    .load(core::sync::atomic::Ordering::Relaxed)
            })
            .unwrap_or(0)
    }

    #[inline]
    fn irq_from_user() -> bool {
        percpu::try_current_cpu()
            .is_some_and(|p| p.irq_user.load(core::sync::atomic::Ordering::Relaxed))
    }

    fn cpu_online(cpu: u32) -> bool {
        (cpu as usize) < percpu::MAX_CPUS
            && percpu::get_percpu(cpu)
                .is_online
                .load(core::sync::atomic::Ordering::Acquire)
    }
}

// ============================================================================
// ContextOps trait implementation
// ============================================================================

impl ContextOps for Aarch64Arch {
    type TaskContext = Aarch64TaskContext;

    const ZERO_CONTEXT: Aarch64TaskContext = Aarch64TaskContext {
        x19_x28: [0; 10],
        fp: 0,
        lr: 0,
        sp: 0,
    };

    #[inline]
    fn new_kernel_thread_context(entry: usize, stack_top: u64) -> Self::TaskContext {
        Aarch64TaskContext::new_kernel_thread(entry, stack_top)
    }

    #[inline]
    fn new_clone_child_context(kstack_with_trapframe: u64) -> Self::TaskContext {
        Aarch64TaskContext::new_clone_child(kstack_with_trapframe)
    }

    #[inline]
    unsafe fn context_switch(
        old_ctx: *mut Self::TaskContext,
        new_ctx: *const Self::TaskContext,
        new_kstack: u64,
        next_tls: u64,
        _next_gs: u64,
    ) {
        unsafe {
            context::context_switch(old_ctx, new_ctx, new_kstack, next_tls);
        }
    }

    unsafe fn context_switch_first(
        new_ctx: *const Self::TaskContext,
        new_kstack: u64,
        next_tls: u64,
        _next_gs: u64,
    ) -> ! {
        unsafe {
            context::context_switch_first(new_ctx, new_kstack, next_tls);
        }
    }
}

// ============================================================================
// Page table re-export from paging module
// ============================================================================

pub use paging::Aarch64PageTable;

// ============================================================================
// SchedArch trait implementation
// ============================================================================

impl SchedArch for Aarch64Arch {
    type SchedPageTable = Aarch64PageTable;

    // The child's FP/SIMD state is in its task (fpsimd::dup_thread)
    unsafe fn clone_child_fpu(regs: u64) -> u64 {
        regs
    }
}

// ============================================================================
// Kernel Init Unification Trait Implementations
// ============================================================================

impl MemoryLayoutOps for Aarch64Arch {
    fn memblock_init() {
        // RAM was added by `kmap::init` (it linear-maps every range)
        let dtb = dtb::boot_phys();
        let mut mb = crate::mm::memblock::MEMBLOCK.lock();
        mb.set_limit(crate::mm::swapper::direct_end());
        let (start, end) = crate::mm::swapper::image_range();
        mb.reserve(start, end - start);
        if let Some(n) = dtb::total_size() {
            mb.reserve(dtb, n as u64);
        }
        if let Some(i) = dtb::extract_initramfs() {
            mb.reserve(i.start, i.end.saturating_sub(i.start));
        }
        dtb::for_each_firmware_reserved(|base, size| mb.reserve(base, size));
    }
}

impl ExceptionOps for Aarch64Arch {
    fn init_exceptions() {
        // Install exception vectors early
        exceptions::init();
        // ASID width and TLB tagging of the boot CPU
        tlb::init_cpu();
        // Debug state: no step, OS lock open
        ptrace::debug_init_cpu();
        // Initialize GIC (distributor + redistributor + CPU interface)
        gic::init();
    }
}

impl InitramfsOps for Aarch64Arch {
    fn get_initramfs() -> crate::fs::ramfs::cpio::Initrd {
        // The boot loader's, from the DTB
        if let Some(info) = dtb::extract_initramfs() {
            crate::printkln!(
                "Found initramfs in DTB: 0x{:x}-0x{:x} ({} bytes)",
                info.start,
                info.end,
                info.size()
            );
            // SAFETY: the DTB's initrd range, reserved since boot
            // (`memblock_init`) and read by nothing else
            return unsafe { crate::fs::ramfs::cpio::Initrd::loaded(info.start, info.end) };
        }

        // Fall back to embedded initramfs (built into kernel binary)
        crate::printkln!(
            "Using embedded initramfs ({} bytes)",
            EMBEDDED_INITRAMFS.len()
        );
        crate::fs::ramfs::cpio::Initrd::builtin(EMBEDDED_INITRAMFS)
    }
}

/// Embedded initramfs for aarch64 (fallback when DTB doesn't provide initramfs)
/// This embeds the initramfs directly into the kernel binary.
static EMBEDDED_INITRAMFS: &[u8] = include_bytes!("../../../target/user/initramfs-aarch64.cpio");

impl VfsInitOps for Aarch64Arch {
    fn init_vfs_extras() {
        // Create /vfat_test mount point for USB disk VFAT testing
        // (Similar to x86's init_vfat_ramdisk which creates this directory)
        if let Ok(root_dentry) = crate::fs::lookup_path(b"/") {
            let _ = crate::fs::ramfs::ramfs_create_dir(&root_dentry, b"vfat_test");
        }
    }
}

/// AArch64 Kernel entry point called from boot.S
///
/// dtb_ptr: Pointer to Device Tree Blob (passed in x0)
#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "C" fn _start_rust(dtb_ptr: u64) -> ! {
    // SAFETY: first thing on the boot CPU: nothing used a per-CPU
    // variable yet
    unsafe { crate::cpu::setup_boot_area() };
    // Initialize serial FIRST before anything else
    serial::init();

    // SAFETY: the bootloader's DTB pointer (x0), in RAM the boot tables
    // linear-map
    unsafe { dtb::set_boot(dtb_ptr) };

    // Direct serial output for early boot debugging (bypasses console subsystem)
    serial::write_str("hk kernel starting... (aarch64)\r\n");

    // ELF boot (QEMU -kernel ELF) passes x0=0 and places the DTB at RAM
    // start; Linux Image boot passes the DTB physical address in x0.
    // Only scan when x0 did not supply a DTB.
    if dtb_ptr == 0 {
        const DTB_MAGIC_BE: u32 = 0xd00dfeed;
        // SAFETY: the candidates are in the first RAM gigabyte, which the
        // boot tables linear-map
        let magic = |pa: u64| unsafe {
            ::core::ptr::read_volatile(crate::arch::phys_to_virt(pa) as *const u32)
        };
        let found = [0x4000_0000, 0x4008_0000, 0x4400_0000, 0x4800_0000]
            .into_iter()
            .chain((0x4200_0000u64..0x6000_0000).step_by(0x1000))
            .find(|&pa| magic(pa).swap_bytes() == DTB_MAGIC_BE);
        if let Some(pa) = found {
            // SAFETY: RAM (the first gigabyte, linear-mapped) with the FDT
            // magic
            unsafe { dtb::set_boot(pa) };
        }
    }

    // Initialize architecture (CPU features, RTC, etc.)
    early_init();

    // Final kernel page tables (linear map of all RAM, which goes to
    // memblock)
    // SAFETY: once, on the BSP, before SMP or any user mm
    unsafe { kmap::init() };

    // Extract and parse kernel command line from DTB /chosen/bootargs
    let cmdline = dtb::extract_bootargs().unwrap_or("");
    crate::cmdline::parse_cmdline(cmdline);

    // Apply DT /chosen/stdout-path as platform default console when no user
    // console= was given (Linux of_console_check -> add_preferred_console)
    if !crate::cmdline::has_user_console()
        && let Some((name, opts)) = dtb::extract_stdout_console()
    {
        crate::cmdline::add_preferred_console(name, opts, false);
    }

    // Register CON_BOOT earlycon if requested on cmdline (and ttynull if console=null)
    crate::console::init_earlycon();

    if !cmdline.is_empty() {
        crate::printkln!("Cmdline: {}", cmdline);
    }

    // Continue to unified main kernel
    crate::kmain()
}

/// The interrupt a device configured for `irq` uses: Every number is itself (Linux asm-generic irq_canonicalize)
pub fn irq_canonicalize(irq: i32) -> i32 {
    irq
}

/// AArch64 has no legacy x86 port I/O space; reads return floating-bus `0xff`.
#[inline]
pub fn ioport_inb(_port: u16) -> u8 {
    0xff
}

/// AArch64 has no legacy x86 port I/O space; writes are a no-op.
#[inline]
pub fn ioport_outb(_port: u16, _val: u8) {}

/// Generic `K_RAW` scancode emulation on non-x86 architectures.
pub fn emulate_raw_scancode(
    keycode: u16,
    up_flag: u8,
    _alt_held: bool,
    out: &mut [u8; 4],
) -> usize {
    if keycode <= 127 {
        out[0] = (keycode as u8) | up_flag;
        1
    } else {
        0
    }
}
