//! hk-arch-x86_64: x86-64 architecture support
//!
//! This crate provides x86-64 specific implementations including:
//! - CPU initialization (GDT, TSS, IDT)
//! - Paging (4-level page tables)
//! - Syscall entry/exit (syscall/sysret)
//! - Interrupt handling (PIC, PIT)
//! - SMP support (ACPI, LAPIC, per-CPU data)
//! - Platform drivers (PIC, PIT, Serial)
#![expect(clippy::undocumented_unsafe_blocks)] // TODO(unsafe): SAFETY comments (doc/UNSAFE.md)

pub mod acpi;
pub mod barrier;
pub mod context;
pub mod cpu;
pub mod entry;
pub mod fpu;
pub mod interrupts;
pub mod io;
pub mod ioapic;
pub mod ioremap;
pub mod ipi;
pub mod irq;
pub mod irq_stack;
pub mod irqflags;
pub mod kmap;
pub mod lapic;
pub mod module;
pub mod msr;
pub mod multiboot2;
pub mod paging;
pub mod pci_conf;
pub mod percpu;
pub mod pic;
pub mod pit;
pub mod power;
pub mod process;
pub mod ptrace;
pub mod qspin;
pub mod rtc;
pub mod signal;
pub mod smp;
pub mod syscall;
pub mod tlb;
pub mod tsc;
pub mod uaccess;
pub mod uapi;
pub mod vgacon;

use crate::arch::{Arch, CpuOps, SchedArch, UserModeOps};

/// x86-64 architecture implementation
#[derive(Debug, Clone, Copy, Default)]
pub struct X86_64Arch;

// ============================================================================
// CpuOps trait implementation
// ============================================================================

impl CpuOps for X86_64Arch {
    #[inline]
    fn enable_interrupts() {
        unsafe {
            core::arch::asm!("sti", options(nostack, preserves_flags));
        }
    }

    #[inline]
    fn disable_interrupts() {
        unsafe {
            core::arch::asm!("cli", options(nostack, preserves_flags));
        }
    }

    #[inline]
    fn halt() {
        unsafe {
            core::arch::asm!("hlt", options(nostack, preserves_flags));
        }
    }

    #[inline]
    fn enable_and_halt() {
        // STI;HLT is a special pattern - interrupts are enabled only after
        // HLT completes, preventing the race where an interrupt fires between
        // STI and HLT leaving the CPU spinning.
        unsafe {
            core::arch::asm!("sti", "hlt", options(nostack, preserves_flags));
        }
    }
}

/// The user (or interrupted kernel) registers of an entry (Linux struct
/// pt_regs, exact layout: `user_regs_struct` starts with it). Every
/// entry builds one (entry.rs); for an entry from user mode it is at
/// the top of the task's kernel stack (`task::percpu::current_pt_regs`).
#[derive(Debug, Clone, Default)]
#[repr(C)]
pub struct PtRegs {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    /// The syscall number of a syscall, the error code of an exception
    /// (until its handler takes it), else -1 (Linux orig_ax)
    pub orig_rax: u64,
    // Pushed by the CPU (by `syscall_entry` for a syscall)
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

const _: () = assert!(core::mem::size_of::<PtRegs>() == 21 * 8);

impl crate::arch::UserRegs for PtRegs {
    fn ip(&self) -> u64 {
        self.rip
    }

    fn sp(&self) -> u64 {
        self.rsp
    }

    fn set_sp(&mut self, sp: u64) {
        self.rsp = sp;
    }

    fn ret(&self) -> u64 {
        self.rax
    }

    fn set_ret(&mut self, v: u64) {
        self.rax = v;
    }

    fn in_syscall(&self) -> bool {
        (self.orig_rax as i64) >= 0
    }

    fn syscall_nr(&self) -> u64 {
        self.orig_rax
    }

    fn syscall_args(&self) -> [u64; 6] {
        [self.rdi, self.rsi, self.rdx, self.r10, self.r8, self.r9]
    }

    fn forget_syscall(&mut self) {}

    /// RIP back over the 2-byte `syscall`, the number back in RAX (Linux
    /// regs->ax = regs->orig_ax; regs->ip -= 2). A RIP the 2 bytes do not
    /// fit below (only a debugger could have put one there) is left alone
    /// and the syscall fails with EINTR: the result stays a user address.
    fn syscall_rollback(&mut self) {
        self.rax = self.orig_rax;
    }

    fn restart_syscall(&mut self) {
        match self.rip.checked_sub(2) {
            Some(ip) if ip < paging::TASK_SIZE => {
                self.rip = ip;
                self.rax = self.orig_rax;
            }
            _ => self.rax = crate::util::error::KernelError::Interrupted.sysret() as u64,
        }
    }
}

impl PtRegs {
    /// A frame for entering user mode
    pub fn new_user(entry: u64, user_stack: u64) -> Self {
        Self {
            rip: entry,
            rsp: user_stack,
            cs: u64::from(cpu::USER_CODE_SELECTOR),
            ss: u64::from(cpu::USER_DATA_SELECTOR),
            rflags: 0x202, // IF (interrupt enable) + reserved bit 1
            orig_rax: u64::MAX,
            ..Default::default()
        }
    }
}

impl Arch for X86_64Arch {
    type TrapFrame = PtRegs;
    type VirtAddr = u64;
    type PhysAddr = u64;

    fn user_entry_frame(entry: Self::VirtAddr, user_stack_top: Self::VirtAddr) -> Self::TrapFrame {
        PtRegs::new_user(entry, user_stack_top)
    }
}

// ============================================================================
// UserModeOps trait implementation
// ============================================================================

impl UserModeOps for X86_64Arch {
    unsafe fn jump_to_user(entry: u64, user_stack: u64, kernel_stack: u64, syscall_nr: u64) -> ! {
        unsafe { entry::enter_user(entry, user_stack, kernel_stack, syscall_nr) }
    }
}

// ============================================================================
// SchedArch trait implementation
// ============================================================================

impl SchedArch for X86_64Arch {
    type SchedPageTable = paging::X86_64PageTable;

    unsafe fn clone_child_fpu(regs: u64) -> u64 {
        // SAFETY: the trait's contract
        unsafe { fpu::save_for_clone_child(regs) }
    }
}

// ============================================================================
// Kernel Initialization Trait Implementations
// ============================================================================

use crate::arch::{
    AcpiInfo, AcpiOps, ArchBusOps, CpuInfo, EarlyConOps, ExceptionOps, HaltOps, InitramfsOps,
    LocalTimerOps, MemoryLayoutOps, PowerInfo, PowerOps, SmpOps, TimekeeperOps, VfsInitOps,
};

impl HaltOps for X86_64Arch {
    /// Registers and a frame-pointer backtrace of the kernel stack
    fn dump_stack() {
        // Print basic register state
        let rsp: u64;
        let rbp: u64;
        let rflags: u64;
        // SAFETY: register reads only
        unsafe {
            ::core::arch::asm!(
                "mov {}, rsp",
                "mov {}, rbp",
                "pushfq",
                "pop {}",
                out(reg) rsp,
                out(reg) rbp,
                out(reg) rflags,
                options(nomem, preserves_flags)
            );
        }
        crate::printkln!("\nRegisters:");
        crate::printkln!("  RSP: {:#018x}", rsp);
        crate::printkln!("  RBP: {:#018x}", rbp);
        crate::printkln!("  RFLAGS: {:#018x}", rflags);

        crate::printkln!("\nStack backtrace:");
        interrupts::backtrace(rsp, rbp);
    }

    fn halt_loop() -> ! {
        unsafe {
            // Disable interrupts first to prevent waking from halt
            core::arch::asm!("cli", options(nostack, preserves_flags));
        }
        loop {
            unsafe {
                core::arch::asm!("hlt", options(nostack, preserves_flags));
            }
        }
    }
}

/// COM1 (the 8250 driver's port)
impl EarlyConOps for X86_64Arch {
    fn early_write(bytes: &[u8]) {
        for &b in bytes {
            if b == b'\n' {
                crate::hw::serial::write_byte_com1(b'\r');
            }
            crate::hw::serial::write_byte_com1(b);
        }
    }
}

impl AcpiOps for X86_64Arch {
    fn numa_init() -> bool {
        // No SRAT: one node
        acpi::init_numa_topology().unwrap_or_else(|_| {
            crate::printkln!("NUMA: ACPI topology unusable, using one node");
            false
        })
    }

    fn boot_framebuffer() -> Option<crate::gfx::FramebufferInfo> {
        multiboot2::get_framebuffer()
    }

    fn parse_acpi() -> Option<AcpiInfo> {
        let acpi_info = acpi::parse_acpi().ok()?;

        // Convert x86-64 AcpiInfo to arch-generic AcpiInfo
        Some(AcpiInfo {
            interrupt_controller_base: acpi_info.lapic_base,
            cpus: acpi_info
                .cpus
                .iter()
                .map(|cpu| CpuInfo {
                    hw_cpu_id: cpu.apic_id,
                    enabled: cpu.enabled,
                    is_bsp: cpu.is_bsp,
                })
                .collect(),
            bsp_cpu_id: acpi_info.bsp_apic_id,
            power_info: acpi_info.power_info,
        })
    }
}

impl SmpOps for X86_64Arch {
    fn smp_init<FA: crate::arch::FrameAlloc<PhysAddr = u64>>(
        acpi: &AcpiInfo,
        frame_alloc: &mut FA,
    ) -> usize {
        // Convert generic AcpiInfo back to x86-64 specific format for smp::init
        let x86_acpi = acpi::AcpiInfo {
            lapic_base: acpi.interrupt_controller_base,
            cpus: acpi
                .cpus
                .iter()
                .map(|cpu| acpi::CpuInfo {
                    apic_id: cpu.hw_cpu_id,
                    enabled: cpu.enabled,
                    is_bsp: cpu.is_bsp,
                })
                .collect(),
            bsp_apic_id: acpi.bsp_cpu_id,
            power_info: acpi.power_info,
            ioapics: alloc::vec::Vec::new(),
            isos: alloc::vec::Vec::new(),
        };

        smp::init(&x86_acpi, frame_alloc)
    }

    fn enable_ap_scheduling() {
        smp::enable_ap_scheduling();
    }

    fn set_bsp_cpu_id(acpi: &mut AcpiInfo, hw_id: u32) {
        acpi.bsp_cpu_id = hw_id;
        // Also mark the appropriate CPU as BSP
        for cpu in acpi.cpus.iter_mut() {
            cpu.is_bsp = cpu.hw_cpu_id == hw_id;
        }
    }
}

impl LocalTimerOps for X86_64Arch {
    const TIMER_VECTOR: u8 = interrupts::LAPIC_TIMER_VECTOR;

    unsafe fn init_local_interrupt_controller(base_virt: u64) {
        unsafe {
            lapic::LocalApic::new(base_virt);
        }
    }

    fn current_hw_cpu_id() -> u32 {
        u32::from(lapic::current_apic_id())
    }

    fn calibrate_and_start_timer(vector: u8, interval_ms: u32) -> u32 {
        lapic::calibrate_and_start_timer(vector, interval_ms)
    }
}

impl TimekeeperOps for X86_64Arch {
    type ClockSource = tsc::TscClockSource;

    fn init_clock_source() -> Option<Self::ClockSource> {
        tsc::TscClockSource::new()
    }

    fn clock_frequency(source: &Self::ClockSource) -> u64 {
        source.frequency_hz()
    }

    fn read_cycles() -> u64 {
        tsc::read_tsc()
    }

    fn read_rtc() -> i64 {
        rtc::read_rtc()
    }
}

impl PowerOps for X86_64Arch {
    fn power_init(info: &PowerInfo) {
        power::init(info);
    }

    fn power_enable() {
        power::enable();
    }
}

/// The PC's legacy I/O ranges, claimed so no driver takes them (Linux
/// reserve_standard_io_resources, standard_io_resources[])
fn reserve_standard_io_resources() {
    const STD: [(u64, u64, &str); 10] = [
        (0x00, 0x20, "dma1"),
        (0x20, 2, "pic1"),
        (0x40, 4, "timer0"),
        (0x50, 4, "timer1"),
        (0x60, 1, "keyboard"),
        (0x64, 1, "keyboard"),
        (0x80, 0x10, "dma page reg"),
        (0xa0, 2, "pic2"),
        (0xc0, 0x20, "dma2"),
        (0xf0, 0x10, "fpu"),
    ];
    for (start, n, name) in STD {
        let _ = crate::base::resource::request_region(start, n, name);
    }
}

impl ArchBusOps for X86_64Arch {
    /// The legacy 8250 ports and CMOS RTC (Linux serial8250 and rtc_cmos
    /// platform devices; the PIC and PIT are set up at boot, not devices)
    fn platform_init() {
        use crate::base::platform::{PlatformDevice, platform_device_register};
        reserve_standard_io_resources();
        let _ = platform_device_register(PlatformDevice {
            name: "serial8250",
            compatible: &[],
            base: Some(0x3f8),
            irq: Some(4),
        });
        let _ = platform_device_register(PlatformDevice {
            name: "rtc_cmos",
            compatible: &[],
            base: Some(0x70),
            irq: Some(8),
        });
        crate::hw::serial::SERIAL8250_DRIVER.register();
        rtc::RTC_CMOS_DRIVER.register();
    }

    // Below the LAPIC/IOAPIC region, before typical BIOS allocations
    fn pci_mmio() -> (u64, u64) {
        (0xE000_0000, 0xFEB0_0000)
    }

    /// Configuration mechanism #1 (ports 0xCF8/0xCFC)
    fn pci_config_init() {
        // Linux pci_check_type1: request_region(0xCF8, 8, "PCI conf1")
        let _ = crate::base::resource::request_region(0xcf8, 8, "PCI conf1");
        crate::hw::pci::init_config(&pci_conf::PORT_IO);
        crate::printkln!("PCI: Using port I/O config access");
    }
}

// ============================================================================
// Kernel Init Unification Trait Implementations
// ============================================================================

impl MemoryLayoutOps for X86_64Arch {
    fn memblock_init() {
        use crate::mm::memblock;
        crate::arch::x86_64::multiboot2::for_each_region(|base, len, kind| {
            if kind == crate::arch::x86_64::multiboot2::MEMORY_AVAILABLE {
                memblock::add(base, len);
            }
        });
        // Frames are used through the direct map
        let end = crate::mm::swapper::direct_end();
        let mut mb = memblock::MEMBLOCK.lock();
        mb.remove(end, u64::MAX);
        mb.set_limit(end);
        // The first 1MB: BIOS data, EBDA, the AP trampoline (Linux
        // reserves it all, arch/x86/realmode)
        mb.reserve(0, 1 << 20);
        let (start, end) = crate::mm::swapper::image_range();
        mb.reserve(start, end - start);
        crate::arch::x86_64::multiboot2::boot_ranges(|_, s, e| mb.reserve(s, e.saturating_sub(s)));
    }
}

impl ExceptionOps for X86_64Arch {
    fn init_exceptions() {
        // No-op on x86_64 - exception handling (IDT, PIC) is done in early_init()
    }
}

impl InitramfsOps for X86_64Arch {
    fn get_initramfs() -> crate::fs::ramfs::cpio::Initrd {
        let (start, end) = crate::arch::x86_64::multiboot2::initrd_range()
            .expect("initramfs module not loaded by bootloader");
        // SAFETY: a module the info structure lists, reserved since
        // boot (`boot_ranges`); `find_module` never returns it
        unsafe { crate::fs::ramfs::cpio::Initrd::loaded(start, end) }
    }
}

impl VfsInitOps for X86_64Arch {
    fn init_vfs_extras() {
        // Create /vfat_test mount point for USB disk VFAT testing (matches aarch64)
        if let Ok(root_dentry) = crate::fs::lookup_path(b"/") {
            let _ = crate::fs::ramfs::ramfs_create_dir(&root_dentry, b"vfat_test");
        }
    }
}

/// x86_64 Kernel entry point called by bootloader
///
/// multiboot_info: Pointer to multiboot2 info structure (passed in RDI)
#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "C" fn _start(multiboot_info: u64) -> ! {
    // SAFETY: first thing on the boot CPU: nothing used a per-CPU
    // variable yet
    unsafe { crate::cpu::setup_boot_area() };
    // SAFETY: the bootloader's info structure (RDI), in memory the boot
    // tables map; it and its modules are reserved (memblock_init)
    unsafe { multiboot2::set_boot(multiboot_info) };
    // Kernel page table first: the boot tables' identity map goes away
    // SAFETY: once, first thing on the BSP, before SMP or any user mm
    unsafe {
        kmap::init();
    }

    // Parse kernel command line BEFORE registering consoles so `console=`,
    // `earlycon`/`earlyprintk`, and `keep_bootcon` take effect immediately.
    let cmdline = multiboot2::get_cmdline().unwrap_or("");
    crate::cmdline::parse_cmdline(cmdline);

    // Initialize COM1 hardware so earlycon (if requested) and panic fallback work.
    crate::hw::serial::init_serial_hardware();
    crate::console::init_earlycon();
    vgacon::init_early_vgacon();

    // Messages before real console attach are buffered (or sent to earlycon)
    crate::printkln!("hk kernel starting...");
    if !cmdline.is_empty() {
        crate::printkln!("Cmdline: {}", cmdline);
    }

    // Register serial console (VT console with vgacon/fbcon attaches in kmain)
    crate::hw::serial::init_serial_console();

    // Initialize architecture-specific code (GDT, IDT, PIC, PIT)
    early_init();

    // Continue to main kernel
    crate::kmain()
}

/// Early architecture initialization (before heap)
pub fn early_init() {
    // Initialize GDT and TSS (includes IST stacks)
    cpu::init_gdt();

    // Verify CPU features (x86-64, SSE2, NX)
    cpu::check_cpu_features();

    // Enable NX bit support in page tables (requires EFER.NXE)
    cpu::enable_nx();
    cpu::init_pat();

    // Enable SMEP/SMAP for user memory separation security
    // SMEP: prevents kernel from executing user pages
    // SMAP: prevents kernel from accessing user pages without explicit stac/clac
    uaccess::enable_smep();
    uaccess::enable_smap();

    // Enable x87/SSE(/AVX) for user tasks; pick XSAVE or FXSAVE
    fpu::init_cpu(true);

    // Initialize IDT (with IST entries for DF/NMI)
    interrupts::init_idt();

    // Initialize syscall MSRs (STAR, LSTAR, SFMASK)
    syscall::init();

    // Initialize and remap PIC
    pic::init();

    // Initialize PIT for timer interrupts
    pit::init(100); // 100Hz timer

    // Enable timer interrupt
    pic::enable_irq(0);
}

/// The interrupt a device configured for `irq` uses: IRQ 2 is the PIC cascade: a device asking for it gets 9 (Linux
/// arch/x86 irq_canonicalize)
pub fn irq_canonicalize(irq: i32) -> i32 {
    if irq == 2 { 9 } else { irq }
}

/// Read one byte from an x86 I/O port.
#[inline]
pub fn ioport_inb(port: u16) -> u8 {
    io::inb(port)
}

/// Write one byte to an x86 I/O port.
#[inline]
pub fn ioport_outb(port: u16, val: u8) {
    io::outb(port, val);
}

#[rustfmt::skip]
static X86_KEYCODES: [u16; 256] = [
      0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15,
     16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
     32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
     48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
     64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79,
     80, 81, 82, 83, 84,118, 86, 87, 88,115,120,119,121,112,123, 92,
    284,285,309,  0,312, 91,327,328,329,331,333,335,336,337,338,339,
    367,288,302,304,350, 89,334,326,267,126,268,269,125,347,348,349,
    360,261,262,263,268,376,100,101,321,316,373,286,289,102,351,355,
    103,104,105,275,287,279,258,106,274,107,294,364,358,363,362,361,
    291,108,381,281,290,272,292,305,280, 99,112,257,306,359,113,114,
    264,117,271,374,379,265,266, 93, 94, 95, 85,259,375,260, 90,116,
    377,109,111,277,278,282,283,295,296,297,299,300,301,293,303,307,
    308,310,313,314,315,317,318,319,320,357,322,323,324,325,276,330,
    332,340,365,342,343,344,345,346,356,270,341,368,369,370,371,372,
      0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
];

/// Emulate legacy AT Set-1 raw scancode bytes for `K_RAW` VT keyboard mode
/// (Linux `emulate_raw` on x86). Returns number of bytes written into `out`.
pub fn emulate_raw_scancode(keycode: u16, up_flag: u8, alt_held: bool, out: &mut [u8; 4]) -> usize {
    use crate::input::codes::{KEY_PAUSE, KEY_SYSRQ};
    const KEY_HANGEUL: u16 = 122;
    const KEY_HANJA: u16 = 123;

    match keycode {
        KEY_PAUSE => {
            out[0] = 0xe1;
            out[1] = 0x1d | up_flag;
            out[2] = 0x45 | up_flag;
            3
        }
        KEY_HANGEUL => {
            if up_flag == 0 {
                out[0] = 0xf2;
                1
            } else {
                0
            }
        }
        KEY_HANJA => {
            if up_flag == 0 {
                out[0] = 0xf1;
                1
            } else {
                0
            }
        }
        KEY_SYSRQ => {
            if alt_held {
                out[0] = 0x54 | up_flag;
                1
            } else {
                out[0] = 0xe0;
                out[1] = 0x2a | up_flag;
                out[2] = 0xe0;
                out[3] = 0x37 | up_flag;
                4
            }
        }
        _ => {
            if keycode > 255 {
                return 0;
            }
            let code = X86_KEYCODES[usize::from(keycode)];
            if code == 0 {
                return 0;
            }
            if (code & 0x100) != 0 {
                out[0] = 0xe0;
                out[1] = ((code & 0x7f) as u8) | up_flag;
                2
            } else {
                out[0] = ((code & 0x7f) as u8) | up_flag;
                1
            }
        }
    }
}
