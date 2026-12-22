//! Architecture abstraction layer for the kernel
//!
//! This module provides type aliases and traits that abstract over
//! architecture-specific types, allowing the kernel to be written
//! in an architecture-independent way.
//!
//! # Scheduler Architecture Traits
//!
//! The scheduler uses several traits to abstract architecture-specific operations:
//! - [`PerCpuOps`] - Per-CPU data access
//! - [`CpuOps`] - CPU control operations (interrupts, halt)
//! - [`ContextOps`] - Task context and context switching
//! - [`UserModeOps`] - Transition to user mode
//! - [`SchedArch`] - Super-trait combining all scheduler needs
//!
//! # Kernel Initialization Traits
//!
//! Additional traits for architecture-independent kernel initialization:
//! - [`IoremapOps`] - Kernel page-table primitives (ioremap, vmap)
//! - [`EarlyConOps`] - Boot UART output (earlycon, panic)
//! - [`IrqChipOps`] - Device interrupt controller lines (mask, unmask)
//! - [`DmaSyncOps`] - Cache maintenance for streaming DMA
//! - [`PlatformOps`] - Platform hardware discovery (ACPI, device tree)
//! - [`SmpOps`] - Multi-processor initialization
//! - [`LocalTimerOps`] - Per-CPU timer operations
//! - [`TimekeeperOps`] - Clock source and RTC operations
//! - [`PowerOps`] - Power management (shutdown, reboot)

extern crate alloc;

use alloc::vec::Vec;
use bitflags::bitflags;

pub mod frame;

#[cfg(target_arch = "x86_64")]
pub mod x86_64;

#[cfg(target_arch = "aarch64")]
pub mod aarch64;

// Architecture abstraction types
#[cfg(target_arch = "x86_64")]
pub use x86_64::uaccess::X86_64Uaccess as Uaccess;
#[cfg(target_arch = "x86_64")]
pub type CurrentArch = x86_64::X86_64Arch;

#[cfg(target_arch = "aarch64")]
pub use aarch64::uaccess::Aarch64Uaccess as Uaccess;
#[cfg(target_arch = "aarch64")]
pub type CurrentArch = aarch64::Aarch64Arch;

/// clone(2) takes tls before child_tid (Linux CONFIG_CLONE_BACKWARDS)
pub const CLONE_BACKWARDS: bool = cfg!(target_arch = "aarch64");

/// The current architecture's page table
pub type ArchPageTable = <CurrentArch as SchedArch>::SchedPageTable;

// I/O port access - x86-64 specific
// Re-exported for platform drivers (PIC, PIT, serial, PCI)
#[cfg(target_arch = "x86_64")]
#[expect(unused_imports)]
pub use x86_64::io::{inb, inl, inw, io_wait, outb, outl, outw};

// The serial ports' ttys (16550 on x86, PL011 on arm64)
#[cfg(target_arch = "x86_64")]
pub use crate::hw::serial::serial_ttys;
#[cfg(target_arch = "aarch64")]
pub use aarch64::serial::serial_ttys;
#[cfg(target_arch = "aarch64")]
pub use aarch64::{emulate_raw_scancode, ioport_inb, ioport_outb, irq_canonicalize};
#[cfg(target_arch = "x86_64")]
pub use x86_64::{emulate_raw_scancode, ioport_inb, ioport_outb, irq_canonicalize};

/// Return the platform's startup VT `Consw` backend (`vgacon` on x86-64,
/// `dummycon` on aarch64).
pub fn startup_consw() -> &'static dyn crate::tty::vt::consw::Consw {
    #[cfg(target_arch = "x86_64")]
    {
        &x86_64::vgacon::VGA_CON
    }
    #[cfg(target_arch = "aarch64")]
    {
        &crate::tty::vt::dummycon::DUMMY_CON
    }
}

// Power management
#[cfg(target_arch = "x86_64")]
pub use x86_64::power;

#[cfg(target_arch = "aarch64")]
pub use aarch64::power;

// Device I/O memory barriers (dma_wmb/dma_rmb/wmb)
#[cfg(target_arch = "aarch64")]
pub use aarch64::barrier;
#[cfg(target_arch = "x86_64")]
pub use x86_64::barrier;

// Queued spin lock word accesses (sync::qspinlock)
#[cfg(target_arch = "aarch64")]
pub use aarch64::qspin;
#[cfg(target_arch = "x86_64")]
pub use x86_64::qspin;

// Preemption and per-CPU local-word / TLS / GS-base operations routed through
// the checked `PerCpuOps` trait.
#[inline]
pub fn preempt_disable() {
    <CurrentArch as PerCpuOps>::preempt_disable();
}

#[inline]
pub fn preempt_enable() {
    <CurrentArch as PerCpuOps>::preempt_enable();
}

#[inline]
pub fn preempt_count() -> u32 {
    <CurrentArch as PerCpuOps>::preempt_count()
}

/// Add `v` to the per-CPU word at `p` in one non-atomic-RMW / local-atomic step.
///
/// # Safety
/// `p` is valid, aligned, and written only by this CPU (its interrupts included).
#[inline(always)]
pub unsafe fn local_add_u64(p: *mut u64, v: u64) {
    // SAFETY: forwarded from caller.
    unsafe { <CurrentArch as PerCpuOps>::local_add_u64(p, v) };
}

/// Add `v` to the per-CPU word at `p`, returning its previous value.
///
/// # Safety
/// As [`local_add_u64`].
#[inline(always)]
pub unsafe fn local_xadd_u64(p: *mut u64, v: u64) -> u64 {
    // SAFETY: forwarded from caller.
    unsafe { <CurrentArch as PerCpuOps>::local_xadd_u64(p, v) }
}

/// The current task's user TLS register (FS base / TPIDR_EL0).
#[inline]
pub fn read_user_tls() -> u64 {
    <CurrentArch as PerCpuOps>::read_user_tls()
}

/// Whether `addr` is a legal user TLS register value.
#[inline]
pub fn user_tls_ok(addr: u64) -> bool {
    <CurrentArch as PerCpuOps>::user_tls_ok(addr)
}

/// The current task's user GS base (x86-64 `MSR_KERNEL_GS_BASE`; 0 on arm64).
#[inline]
pub fn read_user_gsbase() -> u64 {
    <CurrentArch as PerCpuOps>::read_user_gsbase()
}

/// Set the current task's user GS base (no-op on arm64).
#[inline]
pub fn write_user_gsbase(addr: u64) {
    <CurrentArch as PerCpuOps>::write_user_gsbase(addr);
}

// Ptrace architecture-specific support
#[cfg(target_arch = "x86_64")]
pub use x86_64::ptrace;

// A task's arch thread state and its switch, fork, exec and return to
// user mode work (Linux thread_struct, __switch_to, arch_dup_task_struct,
// flush_thread, arch_exit_to_user_mode_work)
#[cfg(target_arch = "aarch64")]
pub use aarch64::fpsimd::{
    EXIT_WORK, ThreadStruct, dup_thread, exit_to_user_mode_work, flush_thread, thread_switch,
};
#[cfg(target_arch = "x86_64")]
pub use x86_64::process::{
    EXIT_WORK, ThreadStruct, dup_thread, exit_to_user_mode_work, flush_thread, thread_switch,
};

#[cfg(target_arch = "aarch64")]
pub use aarch64::ptrace;

// The user registers of an entry (Linux struct pt_regs)
#[cfg(target_arch = "x86_64")]
pub use x86_64::PtRegs;

#[cfg(target_arch = "aarch64")]
pub use aarch64::Aarch64TrapFrame as PtRegs;

/// The current task's user register frame, as the entry code holds it
pub type UserFrame = frame::Frame<PtRegs>;

// Signal frame setup (setup_rt_frame) / rt_sigreturn
#[cfg(target_arch = "x86_64")]
pub use x86_64::signal;

#[cfg(target_arch = "aarch64")]
pub use aarch64::signal;

// Userspace ABI structures/constants whose layout or values differ per arch
#[cfg(target_arch = "x86_64")]
pub use x86_64::uapi;

#[cfg(target_arch = "aarch64")]
pub use aarch64::uapi;

// Program this CPU's next timer interrupt, ns from now (the one-shot
// clock event device: LAPIC timer count / CNTP_CVAL)
#[cfg(target_arch = "x86_64")]
pub use x86_64::lapic::set_next_event as clockevent_next;

#[cfg(target_arch = "aarch64")]
pub use aarch64::timer::set_next_event as clockevent_next;

// ELF auxv hardware capabilities and platform string
#[cfg(target_arch = "x86_64")]
pub use x86_64::cpu::{
    ELF_PLATFORM, arch_random_seed, elf_hwcap, elf_hwcap2, min_sigstksz, random_get_entropy,
};

#[cfg(target_arch = "aarch64")]
pub use aarch64::cpu::{
    ELF_PLATFORM, arch_random_seed, elf_hwcap, elf_hwcap2, min_sigstksz, random_get_entropy,
};

// `/proc/cpuinfo`
#[cfg(target_arch = "aarch64")]
pub use aarch64::cpuinfo::show as show_cpuinfo;
#[cfg(target_arch = "x86_64")]
pub use x86_64::cpuinfo::show as show_cpuinfo;

// Physical-to-virtual address conversion (checked via `paging` facade below)
pub use paging::{phys_to_virt, virt_to_phys};

/// Checked paging facade backed by [`UserPteOps`] and verified arch layout
/// constants, ensuring zero signature drift between x86-64 and aarch64.
pub mod paging {
    use core::sync::atomic::AtomicU64;

    use super::{CurrentArch, PageFlags, Pte, UserPteOps};

    #[cfg(target_arch = "aarch64")]
    use super::aarch64::paging as arch_imp;
    #[cfg(target_arch = "x86_64")]
    use super::x86_64::paging as arch_imp;

    pub use arch_imp::RawPageTable;

    pub const PAGE_SIZE: u64 = arch_imp::PAGE_SIZE;
    pub const TASK_SIZE: u64 = <CurrentArch as UserPteOps>::TASK_SIZE;
    pub const PTE_ADDR_MASK: u64 = <CurrentArch as UserPteOps>::PTE_ADDR_MASK;
    pub const STACK_TOP: u64 = arch_imp::STACK_TOP;
    pub const ELF_ET_DYN_BASE: u64 = arch_imp::ELF_ET_DYN_BASE;
    pub const VMALLOC_START: u64 = arch_imp::VMALLOC_START;
    pub const VMSTACK_START: u64 = arch_imp::VMSTACK_START;
    pub const VMALLOC_AREA: u64 = arch_imp::VMALLOC_AREA;
    pub const VMALLOC_AREA_SIZE: u64 = arch_imp::VMALLOC_AREA_SIZE;
    pub const VMEMMAP_START: u64 = arch_imp::VMEMMAP_START;
    pub const MODULES_VADDR: u64 = arch_imp::MODULES_VADDR;
    pub const MODULES_SIZE: u64 = arch_imp::MODULES_SIZE;

    #[inline]
    pub fn phys_to_virt(phys: u64) -> *mut u8 {
        arch_imp::phys_to_virt(phys)
    }

    #[inline]
    pub fn virt_to_phys(virt: u64) -> u64 {
        arch_imp::virt_to_phys(virt)
    }

    #[inline]
    pub fn phys_to_virt_table(phys: u64) -> *mut RawPageTable {
        arch_imp::phys_to_virt_table(phys)
    }

    #[inline]
    pub fn table_of(e: u64) -> Option<u64> {
        <CurrentArch as UserPteOps>::table_of(Pte::new(e))
    }

    #[inline]
    pub fn pmd_huge(pmd: u64) -> bool {
        <CurrentArch as UserPteOps>::is_huge_pmd(Pte::new(pmd))
    }

    #[inline]
    pub fn mk_pmd(pa: u64, flags: PageFlags) -> u64 {
        <CurrentArch as UserPteOps>::mk_huge_pmd(pa, flags).raw()
    }

    #[inline]
    pub fn pmd_set_huge(pmd: &AtomicU64, v: u64) -> bool {
        <CurrentArch as UserPteOps>::pmd_set_huge(pmd, Pte::new(v))
    }

    #[inline]
    pub fn pmd_mkprot(pmd: u64, writable: bool, executable: bool) -> u64 {
        <CurrentArch as UserPteOps>::pmd_mkprot(Pte::new(pmd), writable, executable).raw()
    }

    /// # Safety
    /// See [`UserPteOps::pmd_populate`].
    #[inline]
    pub(crate) unsafe fn pmd_populate(pmd: &AtomicU64, pt: u64) {
        // SAFETY: forwarded from caller.
        unsafe { <CurrentArch as UserPteOps>::pmd_populate(pmd, pt) };
    }

    #[inline]
    pub fn mk_pte(phys: u64, prot: crate::mm::Prot) -> u64 {
        <CurrentArch as UserPteOps>::mk_pte(phys, prot).raw()
    }

    #[inline]
    pub fn pte_present(pte: u64) -> bool {
        <CurrentArch as UserPteOps>::pte_present(Pte::new(pte))
    }

    #[inline]
    pub fn pte_protnone(pte: u64) -> bool {
        <CurrentArch as UserPteOps>::pte_protnone(Pte::new(pte))
    }

    #[inline]
    pub fn pte_modify(pte: u64, prot: crate::mm::Prot) -> u64 {
        <CurrentArch as UserPteOps>::pte_modify(Pte::new(pte), prot).raw()
    }

    #[inline]
    pub fn pte_addr(pte: u64) -> u64 {
        <CurrentArch as UserPteOps>::pte_addr(Pte::new(pte))
    }

    #[inline]
    pub fn pte_write(pte: u64) -> bool {
        <CurrentArch as UserPteOps>::pte_write(Pte::new(pte))
    }

    #[inline]
    pub fn pte_exec(pte: u64) -> bool {
        <CurrentArch as UserPteOps>::pte_exec(Pte::new(pte))
    }

    #[inline]
    pub fn pte_young(pte: u64) -> bool {
        <CurrentArch as UserPteOps>::pte_young(Pte::new(pte))
    }

    #[inline]
    pub fn pte_mkold(pte: u64) -> u64 {
        <CurrentArch as UserPteOps>::pte_mkold(Pte::new(pte)).raw()
    }

    #[inline]
    pub fn pte_mkyoung(pte: u64) -> u64 {
        <CurrentArch as UserPteOps>::pte_mkyoung(Pte::new(pte)).raw()
    }

    #[inline]
    pub fn pte_dirty(pte: u64) -> bool {
        <CurrentArch as UserPteOps>::pte_dirty(Pte::new(pte))
    }

    #[inline]
    pub fn pte_cow(pte: u64) -> bool {
        <CurrentArch as UserPteOps>::pte_cow(Pte::new(pte))
    }

    #[inline]
    pub fn pte_mkwrite(pte: u64) -> u64 {
        <CurrentArch as UserPteOps>::pte_mkwrite(Pte::new(pte)).raw()
    }

    #[inline]
    pub fn pte_wrprotect(pte: u64) -> u64 {
        <CurrentArch as UserPteOps>::pte_wrprotect(Pte::new(pte)).raw()
    }

    #[inline]
    pub fn pte_mkcow(pte: u64) -> u64 {
        <CurrentArch as UserPteOps>::pte_mkcow(Pte::new(pte)).raw()
    }

    #[cfg(feature = "mmcheck")]
    #[inline]
    pub fn pte_kexec(pte: u64) -> bool {
        <CurrentArch as UserPteOps>::pte_kexec(Pte::new(pte))
    }

    #[cfg(feature = "mmcheck")]
    #[inline]
    pub fn pte_global(pte: u64) -> bool {
        <CurrentArch as UserPteOps>::pte_global(Pte::new(pte))
    }

    #[inline]
    pub fn sync_page(phys: u64, exec: bool) {
        <CurrentArch as UserPteOps>::sync_page(phys, exec);
    }

    #[inline]
    pub fn sync_icache(phys: u64, len: usize) {
        <CurrentArch as UserPteOps>::sync_icache(phys, len);
    }
}

/// Checked TLB maintenance facade backed by [`TlbOps`].
pub mod tlb {
    use super::{CurrentArch, TlbOps};

    pub type ArchCtx = <CurrentArch as TlbOps>::ArchCtx;

    pub const FLUSH_CEILING: u64 = <CurrentArch as TlbOps>::FLUSH_CEILING;

    #[inline]
    pub fn new_ctx() -> ArchCtx {
        <CurrentArch as TlbOps>::new_ctx()
    }

    #[inline]
    pub fn local_flush_one(va: u64) {
        <CurrentArch as TlbOps>::local_flush_one(va);
    }

    #[inline]
    pub fn local_flush_all() {
        <CurrentArch as TlbOps>::local_flush_all();
    }

    #[inline]
    pub fn flush_mm_range(
        ctx: &ArchCtx,
        start: u64,
        end: u64,
        shift: u32,
        freed_tables: bool,
    ) -> bool {
        <CurrentArch as TlbOps>::flush_mm_range(ctx, start, end, shift, freed_tables)
    }

    #[inline]
    pub fn flush_kernel_range(start: u64, end: u64) -> bool {
        <CurrentArch as TlbOps>::flush_kernel_range(start, end)
    }

    /// # Safety
    /// See [`TlbOps::load_mm`].
    #[inline]
    pub unsafe fn load_mm(root: u64, ctx: Option<&ArchCtx>) {
        // SAFETY: forwarded from caller.
        unsafe { <CurrentArch as TlbOps>::load_mm(root, ctx) };
    }
}

// IPIs behind smp
#[cfg(target_arch = "x86_64")]
pub use x86_64::ipi;

#[cfg(target_arch = "aarch64")]
pub use aarch64::ipi;

// Compile-time contract checks for paired arch exports so any signature drift
// between x86-64 and aarch64 fails to compile immediately.
const _: () = {
    let _: fn() -> &'static [alloc::sync::Arc<crate::tty::Tty>] = serial_ttys;
    let _: fn(u16, u8, bool, &mut [u8; 4]) -> usize = emulate_raw_scancode;
    let _: fn(u16) -> u8 = ioport_inb;
    let _: fn(u16, u8) = ioport_outb;
    let _: fn(i32) -> i32 = irq_canonicalize;
    let _: fn(u64) = clockevent_next;
    let _: fn(&[u32], &mut alloc::string::String) = show_cpuinfo;
    let _: &[u8] = ELF_PLATFORM;
    let _: fn() -> u64 = elf_hwcap;
    let _: fn() -> u64 = elf_hwcap2;
    let _: fn() -> u64 = min_sigstksz;
    let _: fn() -> Option<u64> = arch_random_seed;
    let _: fn() -> u64 = random_get_entropy;
    let _: fn() = barrier::dma_wmb;
    let _: fn() = barrier::dma_rmb;
    let _: fn() = barrier::wmb;
    let _: fn() = barrier::sync_core;
    let _: fn(usize, usize) -> usize = barrier::array_index_mask_nospec;
    let _: unsafe fn(*mut u8, u8) = qspin::store_release_u8;
    let _: unsafe fn(*mut u8, u8) = qspin::store_u8;
    let _: unsafe fn(*mut u16, u16) = qspin::store_u16;
    let _: unsafe fn(*mut u16, u16) -> u16 = qspin::xchg_u16;
    let _: fn(u32) = ipi::send_call_function;
    let _: fn(u32) = ipi::send_reschedule;
    let _: fn() -> ! = power::shutdown;
    let _: fn() -> ! = power::reboot;
    let _: u32 = EXIT_WORK;
    let _: fn() -> ThreadStruct = ThreadStruct::new;
    let _: fn() = flush_thread;
    let _: unsafe fn(&crate::task::Task) = thread_switch;
    let _: unsafe fn(&crate::task::Task) = dup_thread;
    let _: fn(u32) = exit_to_user_mode_work;
};

bitflags! {
    /// Page flags for memory mapping
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct PageFlags: u64 {
        const READ = 1 << 0;
        const WRITE = 1 << 1;
        const EXECUTE = 1 << 2;
        const USER = 1 << 3;
    }
}

/// The user registers of a task in the kernel (Linux struct pt_regs and
/// its accessors: instruction_pointer, user_stack_pointer,
/// regs_return_value, syscall_get_nr): every entry from user mode builds
/// one at the top of the task's kernel stack
/// (`task::current::current_pt_regs`)
pub trait UserRegs {
    /// The user PC
    fn ip(&self) -> u64;
    /// The user stack pointer
    fn sp(&self) -> u64;
    fn set_sp(&mut self, sp: u64);
    /// The syscall return register (x86 RAX, arm64 x0)
    fn ret(&self) -> u64;
    fn set_ret(&mut self, v: u64);
    /// The frame is a syscall's (one that may still be restarted)
    fn in_syscall(&self) -> bool;
    /// Its syscall number, u64::MAX if none (Linux syscall_get_nr:
    /// orig_ax / syscallno; a tracer may change it at the entry stop)
    fn syscall_nr(&self) -> u64;
    /// Its six arguments (Linux syscall_get_arguments)
    fn syscall_args(&self) -> [u64; 6];
    /// No restart from here on (Linux forget_syscall; x86 keeps orig_ax,
    /// as Linux does: its restart leaves the syscall number in RAX, never
    /// an -ERESTART* code)
    fn forget_syscall(&mut self);
    /// Re-execute the syscall on return (Linux: the PC back over the
    /// syscall instruction, its number or first argument back in the
    /// return register)
    fn restart_syscall(&mut self);
    /// The same, but run restart_syscall(2) (Linux: its number in the
    /// syscall number register)
    fn restart_block(&mut self);
    /// Give the syscall's registers back as they were at entry, its
    /// return register included (Linux syscall_rollback: x86 RAX =
    /// orig_ax, arm64 x0 = orig_x0), for a skipped syscall's SIGSYS
    fn syscall_rollback(&mut self);
    /// After the PTRACE_SYSCALL entry stop, before seccomp: make the
    /// recorded arguments the live ones, so seccomp filters exactly
    /// what the syscall receives (arm64: orig_x0 = x0; x86 reads rdi
    /// live and needs nothing)
    fn sync_syscall_args(&mut self) {}
}

/// Architecture abstraction trait
pub trait Arch {
    /// Trap frame type for saving/restoring CPU state (Linux pt_regs)
    type TrapFrame: Default + Clone + UserRegs;
}

/// Error type for page table mapping operations
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapError {
    /// Failed to allocate a frame for an intermediate page table
    FrameAllocationFailed,
    /// Address is already mapped
    AlreadyMapped,
}

/// Typed raw 64-bit page-table entry descriptor.
///
/// Bit meanings are architecture-specific and interpreted through [`UserPteOps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(transparent)]
pub struct Pte(pub u64);

impl Pte {
    /// An empty (not-present / invalid) descriptor.
    #[cfg_attr(not(test), expect(dead_code, reason = "typed PTE constructor"))]
    pub const EMPTY: Self = Self(0);

    /// Wrap a raw 64-bit descriptor.
    #[inline]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Unwrap the raw 64-bit descriptor.
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Whether the descriptor is identically zero.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// Architecture-specific user page-table entry encoding, barriers,
/// break-before-make sequences, and cache maintenance behind the shared
/// 4-level user walker in `mm::pgtable::walker`.
pub trait UserPteOps: Sized {
    /// End of user virtual address space (`TASK_SIZE_MAX` on x86-64, `1 << 48` on aarch64).
    const TASK_SIZE: u64;
    /// Physical address bit mask within a page-table descriptor.
    const PTE_ADDR_MASK: u64;
    /// Number of top-level (PGD/L0) entries owned by user space
    /// (256 on x86-64; 512 on aarch64 where TTBR0 is exclusively user).
    const USER_ROOT_SLOTS: usize;

    /// Pointer to entry 0 of the 512-entry table at physical address `phys`.
    fn table_virt(phys: u64) -> *mut u64;

    /// Allocate and zero a 4KB frame for a user page table (Linux
    /// `pte_alloc_one` / `pmd_alloc_one`, stopping at the low watermark).
    fn alloc_table_frame() -> Option<u64> {
        use crate::mm::alloc::page_alloc::Gfp;
        let frame = crate::FRAME_ALLOCATOR.alloc_frame_gfp(Gfp::USER.with(Gfp::ZERO))?;
        Some(frame.into_raw_u64())
    }

    /// Free a table frame allocated by [`Self::alloc_table_frame`].
    fn free_table_frame(phys: u64) {
        // SAFETY: `phys` was allocated by `alloc_table_frame` and is no longer
        // referenced by any page table or TLB.
        drop(unsafe { crate::mm::alloc::page::OwnedFrame::from_raw_u64(phys) });
    }

    /// Free any page tables deposited for 2MB splits on the PMD table `phys`.
    fn free_pmd_deposits(phys: u64) {
        crate::mm::vma::huge_page::free_deposits(phys);
    }

    /// Copy the shared kernel half into top-level table `root` (x86-64: PML4
    /// entries 256..512 from swapper; aarch64: no-op because TTBR1 is separate).
    fn copy_kernel_mappings(_root: u64) {}

    /// Top-level root physical address kernel threads run on (x86-64: swapper;
    /// aarch64: reserved empty TTBR0 table).
    fn kernel_root() -> u64;

    /// Physical address carried by descriptor `e`.
    #[inline]
    fn pte_addr(e: Pte) -> u64 {
        e.0 & Self::PTE_ADDR_MASK
    }

    /// Whether upper-level entry `e` points to a child page table (not empty
    /// and not a huge/block leaf).
    fn is_table(e: Pte) -> bool;

    /// Physical address of the child table referenced by upper entry `e`.
    #[inline]
    fn table_of(e: Pte) -> Option<u64> {
        Self::is_table(e).then(|| Self::pte_addr(e))
    }

    /// Whether a 2MB-level (PMD/L2) entry maps a 2MB huge page / block.
    fn is_huge_pmd(e: Pte) -> bool;

    /// Whether a 4KB leaf (PT/L3) entry is valid to hardware MMU (present and
    /// not `PROT_NONE` or swap).
    fn is_hw_present(e: Pte) -> bool;

    /// Whether a 4KB leaf entry maps a page: hardware-present or `PROT_NONE`
    /// (Linux `pte_present`).
    fn pte_present(e: Pte) -> bool;

    /// Whether a 4KB leaf entry is a software `PROT_NONE` entry.
    fn pte_protnone(e: Pte) -> bool;

    /// Whether the entry permits user writes.
    fn pte_write(e: Pte) -> bool;

    /// Whether the entry permits user instruction fetches.
    fn pte_exec(e: Pte) -> bool;

    /// Whether the entry's accessed bit is set (Linux `pte_young`).
    fn pte_young(e: Pte) -> bool;

    /// Whether the entry's hardware dirty bit is set (Linux `pte_dirty`).
    fn pte_dirty(e: Pte) -> bool;

    /// Whether the entry is marked copy-on-write.
    fn pte_cow(e: Pte) -> bool;

    /// Whether the user leaf entry is executable by the kernel (`mmcheck`).
    #[cfg(feature = "mmcheck")]
    fn pte_kexec(e: Pte) -> bool;

    /// Whether the user leaf entry is global (`mmcheck`).
    #[cfg(feature = "mmcheck")]
    fn pte_global(e: Pte) -> bool;

    /// Construct an upper-level user table entry pointing to `table_phys`.
    fn mk_table(table_phys: u64) -> Pte;

    /// Construct a 4KB user leaf entry for `phys` with VMA protection `prot`.
    fn mk_pte(phys: u64, prot: crate::mm::Prot) -> Pte;

    /// Construct a 2MB user huge-page / block PMD entry for `pa` with `flags`.
    fn mk_huge_pmd(pa: u64, flags: PageFlags) -> Pte;

    /// Derive the 4KB leaf entry for sub-page `pa` when splitting 2MB `pmd`.
    fn split_huge_to_pte(pmd: Pte, pa: u64) -> Pte;

    /// Update leaf protection to `prot` (Linux `pte_modify`).
    fn pte_modify(e: Pte, prot: crate::mm::Prot) -> Pte;

    /// Update 2MB huge PMD permissions (Linux `pmd_modify`).
    fn pmd_mkprot(pmd: Pte, writable: bool, executable: bool) -> Pte;

    /// Clear accessed bit for LRU aging (Linux `pte_mkold`).
    fn pte_mkold(e: Pte) -> Pte;

    /// Set accessed bit (Linux `pte_mkyoung`).
    fn pte_mkyoung(e: Pte) -> Pte;

    /// Make writable and young (and dirty on x86), clearing COW.
    fn pte_mkwrite(e: Pte) -> Pte;

    /// Make read-only and clean (Linux `folio_mkclean`).
    fn pte_wrprotect(e: Pte) -> Pte;

    /// Make read-only and copy-on-write.
    fn pte_mkcow(e: Pte) -> Pte;

    /// Atomically install child table `new_table` into empty upper slot `slot`
    /// (Linux `pmd_install` / `pud_populate`). Returns `true` on success.
    ///
    /// # Safety
    /// `slot` is an upper-level entry of a live user table under `page_table_lock`,
    /// and `new_table` is a zeroed table frame owned by the caller.
    #[inline]
    unsafe fn install_table_entry(slot: &core::sync::atomic::AtomicU64, new_table: u64) -> bool {
        slot.compare_exchange(
            0,
            Self::mk_table(new_table).raw(),
            core::sync::atomic::Ordering::AcqRel,
            core::sync::atomic::Ordering::Acquire,
        )
        .is_ok()
    }

    /// Install filled PTE table `pt` into cleared & flushed PMD slot `pmd`
    /// (Linux `pmd_populate`; aarch64 performs BBM "make" barriers).
    ///
    /// # Safety
    /// `pt` is a filled PTE table frame handed over by the caller; `pmd` is
    /// empty/invalid and flushed on all CPUs.
    unsafe fn pmd_populate(pmd: &core::sync::atomic::AtomicU64, pt: u64);

    /// Install 2MB huge-page entry `v` into empty PMD slot `pmd` (aarch64
    /// issues visibility barriers so table walks observe it before retry).
    fn pmd_set_huge(pmd: &core::sync::atomic::AtomicU64, v: Pte) -> bool;

    /// Barrier after clearing user top-level slots in `detach_user` before
    /// TLB flush (no-op on x86-64; `dsb ishst` on aarch64).
    fn detach_user_barrier() {}

    /// Make a freshly filled page visible to data/instruction caches.
    fn sync_page(_phys: u64, _exec: bool) {}

    /// Make freshly written code at `[phys, phys + len)` visible to icaches.
    fn sync_icache(_phys: u64, _len: usize) {}

    /// Whether top-level slot index `idx` belongs to user space.
    #[inline]
    fn is_user_root_slot(idx: usize) -> bool {
        idx < Self::USER_ROOT_SLOTS
    }
}

/// TLB maintenance and address-space loading primitives behind `mm::pgtable::tlb`.
pub trait TlbOps {
    /// Per-address-space architecture TLB context (x86-64: ZST; aarch64: ASID).
    type ArchCtx;

    /// Range flush ceiling above which a full flush is issued.
    const FLUSH_CEILING: u64;

    /// Create an initial per-address-space context.
    fn new_ctx() -> Self::ArchCtx;

    /// Invalidate this CPU's translation of `va`.
    fn local_flush_one(va: u64);

    /// Invalidate every translation on this CPU.
    fn local_flush_all();

    /// Hardware-broadcast flush of user range `[start, end)` with stride
    /// `1 << shift`; returns `true` if hardware completed the broadcast
    /// (aarch64) or `false` if software IPI shootdown is required (x86-64).
    fn flush_mm_range(
        ctx: &Self::ArchCtx,
        start: u64,
        end: u64,
        shift: u32,
        freed_tables: bool,
    ) -> bool;

    /// Hardware-broadcast flush of kernel range `[start, end)`; returns `true`
    /// if handled in hardware, `false` if IPI shootdown is required.
    fn flush_kernel_range(start: u64, end: u64) -> bool;

    /// Load top-level table `root` (and optional `ctx`) on this CPU with
    /// interrupts disabled.
    ///
    /// # Safety
    /// `root` is a live top-level table that remains alive while loaded.
    unsafe fn load_mm(root: u64, ctx: Option<&Self::ArchCtx>);
}

/// A user mapping met while tearing down an address space
/// (`mm::pgtable::UserTables::free`); the mm layer drops the reference it holds
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Leaf {
    /// A present 4KB page (physical address)
    Page(u64),
    /// A present 2MB page (physical address of its head frame)
    Huge(u64),
    /// A non-present, non-empty PTE (a swap entry), raw value
    Swap(u64),
}

/// Page table abstraction trait
///
/// This trait provides architecture-independent page table operations.
/// Each architecture implements this for its specific page table format:
/// - x86-64: 4-level paging (PML4 → PDPT → PD → PT)
/// - aarch64: 4-level translation tables (TTBR → L0 → L1 → L2 → L3)
pub trait PageTable: Sized {
    /// Translate a virtual address to a physical address
    #[expect(
        dead_code,
        reason = "arch contract; runtime callers use PgTables::translate"
    )]
    fn translate(&self, va: u64) -> Option<u64>;

    /// Create a new user-space page table
    ///
    /// Allocates the root page table (PML4 on x86-64, L0 on aarch64).
    /// Returns None if frame allocation fails.
    #[expect(
        dead_code,
        reason = "arch contract; callers invoke inherent methods on ArchPageTable"
    )]
    fn new_user() -> Option<Self>;

    /// Copy kernel mappings from the current page table to this one
    ///
    /// This ensures kernel code/data remains accessible when this page
    /// table is loaded (e.g., during syscalls in user processes).
    #[expect(
        dead_code,
        reason = "arch contract; callers invoke inherent methods on ArchPageTable"
    )]
    fn copy_kernel_mappings(&mut self);

    /// Get the physical address of the root page table
    ///
    /// Returns the address to load into the hardware page table register:
    /// - x86-64: CR3 (PML4 physical address)
    /// - aarch64: TTBR0/TTBR1 (translation table base)
    #[expect(
        dead_code,
        reason = "arch contract; callers invoke inherent methods on ArchPageTable"
    )]
    fn root_table_phys(&self) -> u64;

    /// The root of the table kernel threads run on (x86 swapper, arm64
    /// empty TTBR0), to load only: the shared kernel table is never a
    /// page-table value, so nothing can map into it through one
    #[expect(
        dead_code,
        reason = "arch contract; callers invoke inherent methods on ArchPageTable"
    )]
    fn kernel_root() -> u64;
}

// ============================================================================
// Scheduler Architecture Traits
// ============================================================================

/// Shared architecture-independent per-CPU state embedded inside each
/// architecture's `ArchPerCpu` block (after any assembly-pinned prefix fields).
///
/// Every field is atomic so other CPUs, IRQs, and entry code only ever need
/// `&PerCpuCommon` (no `&mut` exists after boot).
#[repr(C)]
pub struct PerCpuCommon {
    /// Logical CPU ID (0 = BSP, 1+ = APs)
    pub cpu_id: core::sync::atomic::AtomicU32,
    /// Is this the bootstrap processor?
    pub is_bsp: core::sync::atomic::AtomicBool,
    /// Has this CPU completed initialization?
    pub is_online: core::sync::atomic::AtomicBool,
    /// The interrupt being handled came from user mode (Linux `__irq_regs`,
    /// as `user_mode(regs)`): written only by this CPU at interrupt entry and
    /// exit (`irq_regs_enter`/`_exit`), read by its tick
    pub irq_user: core::sync::atomic::AtomicBool,
    /// Nesting depth of interrupt handlers (to avoid rescheduling in nested interrupts)
    pub interrupt_depth: core::sync::atomic::AtomicU32,
    /// Preemption count — tracks nested critical sections (spinlocks,
    /// explicit `preempt_disable`)
    pub preempt_count: core::sync::atomic::AtomicU32,
    /// Timer tick count for this CPU
    pub ticks: core::sync::atomic::AtomicU64,
    /// The running task (`*const Task`; 0: the boot task,
    /// `task::current::INIT_TASK`), set by the scheduler at each switch
    pub curr: core::sync::atomic::AtomicUsize,
}

impl PerCpuCommon {
    /// Create an uninitialized shared per-CPU block.
    pub const fn uninit() -> Self {
        use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize};
        Self {
            cpu_id: AtomicU32::new(0),
            is_bsp: AtomicBool::new(false),
            is_online: AtomicBool::new(false),
            irq_user: AtomicBool::new(false),
            interrupt_depth: AtomicU32::new(0),
            preempt_count: AtomicU32::new(0),
            ticks: AtomicU64::new(0),
            curr: AtomicUsize::new(0),
        }
    }

    /// Initialize shared per-CPU fields during CPU bring-up (leaves `is_online`
    /// false until [`Self::set_online`]).
    pub fn init(&self, cpu_id: u32, is_bsp: bool) {
        use core::sync::atomic::Ordering::Relaxed;
        self.cpu_id.store(cpu_id, Relaxed);
        self.is_bsp.store(is_bsp, Relaxed);
        self.irq_user.store(false, Relaxed);
        self.interrupt_depth.store(0, Relaxed);
        self.preempt_count.store(0, Relaxed);
        self.ticks.store(0, Relaxed);
        self.curr.store(0, Relaxed);
    }

    /// Logical CPU id.
    #[inline]
    pub fn id(&self) -> u32 {
        self.cpu_id.load(core::sync::atomic::Ordering::Relaxed)
    }

    /// Mark this CPU as online.
    #[inline]
    pub fn set_online(&self) {
        self.is_online
            .store(true, core::sync::atomic::Ordering::Release);
    }

    /// Whether this CPU has completed bring-up.
    #[inline]
    pub fn is_online(&self) -> bool {
        self.is_online.load(core::sync::atomic::Ordering::Acquire)
    }

    /// Current task pointer (`*const Task`, 0 for boot task).
    #[inline]
    pub fn curr(&self) -> usize {
        self.curr.load(core::sync::atomic::Ordering::Relaxed)
    }

    /// Record the running task pointer.
    #[inline]
    pub fn set_curr(&self, p: usize) {
        self.curr.store(p, core::sync::atomic::Ordering::Relaxed);
    }

    /// Current interrupt nesting depth.
    #[inline]
    pub fn interrupt_depth(&self) -> u32 {
        self.interrupt_depth
            .load(core::sync::atomic::Ordering::Relaxed)
    }

    /// Whether the active interrupt arrived from user mode.
    #[inline]
    pub fn irq_from_user(&self) -> bool {
        self.irq_user.load(core::sync::atomic::Ordering::Relaxed)
    }

    /// Record interrupt entry from user/kernel mode; returns the previous
    /// value for [`Self::irq_regs_exit`].
    #[inline]
    pub fn irq_regs_enter(&self, user: bool) -> bool {
        use core::sync::atomic::Ordering::Relaxed;
        let old = self.irq_user.load(Relaxed);
        self.irq_user.store(user, Relaxed);
        old
    }

    /// Restore the interrupted context's `irq_user` flag.
    #[inline]
    pub fn irq_regs_exit(&self, old: bool) {
        self.irq_user
            .store(old, core::sync::atomic::Ordering::Relaxed);
    }

    /// Current preemption count.
    #[inline]
    pub fn preempt_count(&self) -> u32 {
        self.preempt_count
            .load(core::sync::atomic::Ordering::Relaxed)
    }

    /// Increment this CPU's timer tick counter (single writer on this CPU).
    #[inline]
    #[cfg_attr(
        all(not(test), not(target_arch = "x86_64")),
        expect(dead_code, reason = "called on x86-64 LAPIC timer tick and unit tests")
    )]
    pub fn inc_ticks(&self) -> u64 {
        use core::sync::atomic::Ordering::Relaxed;
        let next = self.ticks.load(Relaxed).wrapping_add(1);
        self.ticks.store(next, Relaxed);
        next
    }

    /// Read this CPU's timer tick counter.
    #[inline]
    #[cfg_attr(not(test), expect(dead_code, reason = "PerCpuCommon accessor"))]
    pub fn ticks(&self) -> u64 {
        self.ticks.load(core::sync::atomic::Ordering::Relaxed)
    }
}

/// Per-CPU operations abstraction
///
/// This trait abstracts access to per-CPU data used by the scheduler and
/// architecture-independent synchronization primitives.
/// On x86-64, this is accessed via the GS segment. On aarch64, via TPIDR_EL1.
pub trait PerCpuOps {
    /// Shared per-CPU state for this CPU, or `None` before per-CPU init.
    fn try_current_common() -> Option<&'static PerCpuCommon>;

    /// Shared per-CPU state for logical CPU `cpu`, or `None` if out of range.
    fn common_of(cpu: u32) -> Option<&'static PerCpuCommon>;

    /// Try to get the current CPU ID
    ///
    /// Returns None if per-CPU data is not yet initialized (early boot).
    #[inline]
    fn try_current_cpu_id() -> Option<u32> {
        Self::try_current_common().map(PerCpuCommon::id)
    }

    /// The running task (`*const Task`), 0 for the boot task
    /// (before the first switch, or before per-CPU data exists)
    #[inline]
    fn current_task_ptr() -> usize {
        match Self::try_current_common() {
            Some(c) => c.curr(),
            None => crate::task::current::no_percpu_task(),
        }
    }

    /// Record the task this CPU switches to (the scheduler, with the
    /// run-queue lock held; the run queue keeps it alive)
    #[inline]
    fn set_current_task_ptr(p: usize) {
        if let Some(c) = Self::try_current_common() {
            c.set_curr(p);
        }
    }

    /// The task running on CPU `cpu` (`*const Task`, 0 for its
    /// boot task): a racy snapshot (Linux task_curr)
    fn current_task_ptr_of(cpu: u32) -> usize {
        Self::common_of(cpu)
            .expect("PerCpuOps::current_task_ptr_of: cpu out of range")
            .curr()
    }

    /// Get the interrupt nesting depth
    #[inline]
    fn interrupt_depth() -> u32 {
        Self::try_current_common()
            .map(PerCpuCommon::interrupt_depth)
            .unwrap_or(0)
    }

    /// The interrupt this CPU is handling arrived from user mode (Linux
    /// user_mode(get_irq_regs())): set at interrupt entry from the
    /// interrupted frame; false outside an interrupt
    #[inline]
    fn irq_from_user() -> bool {
        Self::try_current_common().is_some_and(PerCpuCommon::irq_from_user)
    }

    /// Whether logical CPU `cpu` has been brought online
    fn cpu_online(cpu: u32) -> bool {
        Self::common_of(cpu).is_some_and(PerCpuCommon::is_online)
    }

    /// Disable preemption on this CPU.
    fn preempt_disable();

    /// Enable preemption on this CPU.
    fn preempt_enable();

    /// Current preemption count on this CPU.
    #[inline]
    fn preempt_count() -> u32 {
        Self::try_current_common()
            .map(PerCpuCommon::preempt_count)
            .unwrap_or(0)
    }

    /// Add `v` to the CPU-local word at `p`.
    ///
    /// # Safety
    /// `p` is valid, aligned, and written only by this CPU (its interrupts included).
    unsafe fn local_add_u64(p: *mut u64, v: u64);

    /// Add `v` to the CPU-local word at `p`, returning the old value.
    ///
    /// # Safety
    /// As [`Self::local_add_u64`].
    unsafe fn local_xadd_u64(p: *mut u64, v: u64) -> u64;

    /// Read the current task's user TLS register (FS base / TPIDR_EL0).
    fn read_user_tls() -> u64;

    /// Whether `addr` is a legal value for the user TLS register.
    fn user_tls_ok(addr: u64) -> bool;

    /// Read the current task's user GS base (0 on architectures without one).
    fn read_user_gsbase() -> u64 {
        0
    }

    /// Write the current task's user GS base (no-op on architectures without one).
    fn write_user_gsbase(_addr: u64) {}
}

/// Per-CPU IRQ stacks (`crate::irq_stack`)
pub trait IrqStackOps {
    /// The stack pointer now
    fn stack_pointer() -> u64;

    /// Call `f(arg)` on the stack whose top is `top`, back on this one
    /// after, with the frame-pointer chain linked across (Linux x86
    /// call_on_stack, arm64 call_on_irq_stack)
    ///
    /// # Safety
    /// `top` is the 16-byte aligned top of a mapped kernel stack that
    /// nothing else uses until this returns.
    unsafe fn call_on_stack(top: u64, f: extern "C" fn(*mut ()), arg: *mut ());
}

/// CPU control operations
///
/// This trait abstracts CPU-level operations like interrupt enable/disable
/// and halt. These are used by the scheduler for idle loops and critical sections.
pub trait CpuOps {
    /// Enable interrupts
    fn enable_interrupts();

    /// Disable interrupts
    fn disable_interrupts();

    /// Enable interrupts and halt atomically
    ///
    /// This is the STI;HLT pattern on x86-64, which ensures no interrupt
    /// window between enabling and halting.
    fn enable_and_halt();
}

/// Interrupt flag primitives behind `sync::irqflags` (Linux
/// arch_local_save_flags, arch_local_irq_save, arch_local_irq_restore,
/// arch_irqs_disabled_flags)
pub trait IrqFlagsOps {
    /// This CPU's saved interrupt state (x86 RFLAGS, arm64 DAIF)
    type Flags: Copy;

    /// The current state, unchanged
    fn local_save_flags() -> Self::Flags;

    /// Mask interrupts on this CPU, returning the previous state
    fn local_irq_save() -> Self::Flags;

    /// Restore a state saved by `local_irq_save` on this CPU
    fn local_irq_restore(flags: Self::Flags);

    /// `flags` has interrupts masked
    fn irqs_disabled_flags(flags: Self::Flags) -> bool;
}

/// The boot UART's direct output behind printk (Linux earlycon, and
/// the panic path's lockless UART writes)
pub trait EarlyConOps {
    /// Write `bytes` to the boot UART, taking no lock (`earlycon`/`earlyprintk`
    /// and panics)
    fn early_write(bytes: &[u8]);
}

/// CPU cache maintenance for streaming DMA behind `hw::dma` (Linux
/// arch_sync_dma_for_device / arch_sync_dma_for_cpu); `va` is the
/// buffer's direct-map address. Coherent arches need none (default)
pub trait DmaSyncOps {
    /// A buffer is mapped for the device (dma_map_single)
    fn dma_map(_va: *const u8, _size: usize, _dir: crate::hw::dma::DmaDirection) {}
    /// A buffer is unmapped (dma_unmap_single)
    fn dma_unmap(_va: *const u8, _size: usize, _dir: crate::hw::dma::DmaDirection) {}
    /// The CPU takes a mapped buffer back (dma_sync_single_for_cpu)
    fn dma_sync_for_cpu(_va: *const u8, _size: usize, _dir: crate::hw::dma::DmaDirection) {}
    /// The device gets a mapped buffer again (dma_sync_single_for_device)
    fn dma_sync_for_device(_va: *const u8, _size: usize, _dir: crate::hw::dma::DmaDirection) {}
}

/// The device interrupt controller behind `crate::irq` (Linux struct
/// irq_chip and the arch's PCI INTx routing): device IRQs are
/// `FIRST_IRQ..FIRST_IRQ + NR_IRQS`. `irq_unmask` and `irq_mask` run
/// under the line's descriptor lock (Linux irq_startup/irq_shutdown
/// under desc->lock); state shared between lines (a mask or trigger
/// register) needs a leaf lock of the chip's
pub trait IrqChipOps {
    /// The first device IRQ number (x86 PIC line 0, arm64 SPI INTID 32)
    const FIRST_IRQ: u32;
    /// Device IRQ lines
    const NR_IRQS: usize;

    /// Configure (trigger, routing) and unmask line `irq` (its first
    /// handler came, or a new one to a line masked as nobody cared)
    fn irq_unmask(irq: u32);
    /// Mask line `irq` (its last handler went, or nobody claims it)
    fn irq_mask(irq: u32);
    /// The IRQ of a PCI function's INTx `pin` (1 = INTA, 0 = none);
    /// `line` is its config-space Interrupt Line
    fn pci_intx_irq(bus: u8, device: u8, function: u8, pin: u8, line: u8) -> Option<u32>;
    /// A free MSI line aimed at `cpu`, and the message that raises it
    /// (Linux irq_domain_alloc_irqs on the MSI parent domain, then
    /// irq_chip_compose_msi_msg); None when there is no room, or the
    /// controller takes no MSI. Thread context
    fn msi_alloc(cpu: u32) -> Option<(u32, crate::irq::MsiMsg)>;
    /// Allocate `count` (power of 2, 1..=32) contiguous, aligned MSI lines
    /// aimed at `cpu` for requester `dev_id` (PCI `(bus << 8) | (dev << 3) |
    /// func`). Returns the base `MsiMsg` (devices add `0..count` to `data`)
    /// and writes the `count` IRQ numbers into `irqs_out[..count]`.
    fn msi_alloc_dev(
        dev_id: u32,
        cpu: u32,
        count: usize,
        irqs_out: &mut [u32],
    ) -> Option<crate::irq::MsiMsg> {
        let _ = dev_id;
        if count != 1 || irqs_out.is_empty() {
            return None;
        }
        let (irq, msg) = Self::msi_alloc(cpu)?;
        irqs_out[0] = irq;
        Some(msg)
    }
    /// Free an MSI line of `msi_alloc` / `msi_alloc_dev` (its handlers are gone)
    fn msi_free(irq: u32);
    /// Line `irq` as `/proc/interrupts` shows it. Any context
    fn irq_chip(irq: u32) -> crate::irq::ChipInfo;
}

/// Task context and context switching operations
///
/// This trait abstracts the task context structure and context switch mechanism.
/// Each architecture has its own register save format and switch implementation.
pub trait ContextOps: Sized {
    /// The task context type (callee-saved registers, etc.)
    type TaskContext: Default + Clone;

    /// An all-zero context (a static task's initial frame)
    const ZERO_CONTEXT: Self::TaskContext;

    /// Create a new kernel thread context
    ///
    /// # Arguments
    /// * `entry` - Entry point function address
    /// * `stack_top` - Top of the kernel stack (highest address)
    fn new_kernel_thread_context(entry: usize, stack_top: u64) -> Self::TaskContext;

    /// Create a clone/fork child context
    ///
    /// # Arguments
    /// * `kstack_with_trapframe` - Stack pointer where TrapFrame is located
    fn new_clone_child_context(kstack_with_trapframe: u64) -> Self::TaskContext;

    /// Switch from current task to a new task, saving current context
    ///
    /// Handles TLS save/restore in Rust before calling assembly, following
    /// the Linux kernel pattern (tls_thread_switch before cpu_switch_to):
    /// `next_tls` is the next task's user TLS register, `next_gs` its
    /// user GS base (x86-64; ignored on arm64).
    ///
    /// # Safety
    /// - `old_ctx` must point to valid, writable memory
    /// - `new_ctx` must point to a valid, previously saved context
    /// - Interrupts should be disabled during the switch
    unsafe fn context_switch(
        old_ctx: *mut Self::TaskContext,
        new_ctx: *const Self::TaskContext,
        new_kstack: u64,
        next_tls: u64,
        next_gs: u64,
    );

    /// Switch to a task without saving current context
    ///
    /// Used for the initial switch to the first task or when exiting.
    /// Handles TLS load for the new task before calling assembly.
    ///
    /// # Safety
    /// Same requirements as `context_switch`, except no saving occurs.
    unsafe fn context_switch_first(
        new_ctx: *const Self::TaskContext,
        new_kstack: u64,
        next_tls: u64,
        next_gs: u64,
    ) -> !;
}

/// User mode transition operations
///
/// This trait abstracts the mechanism for jumping to user mode.
pub trait UserModeOps {
    /// Jump to user mode
    ///
    /// # Arguments
    /// * `entry` - User entry point address
    /// * `user_stack` - User stack pointer
    /// * `kernel_stack` - Kernel stack top for syscalls/interrupts
    /// * `syscall_nr` - The frame's syscall number: the exec syscall's
    ///   own, which Linux start_thread keeps (orig_ax, syscallno) for
    ///   its exit stop and tracepoint; u64::MAX for none
    ///
    /// # Safety
    /// The task's address space must be loaded (`mm::pgtable::tlb::switch_mm`)
    /// and map the entry point and stack. This function never returns.
    unsafe fn jump_to_user(entry: u64, user_stack: u64, kernel_stack: u64, syscall_nr: u64) -> !;
}

/// Combined scheduler architecture trait
///
/// This super-trait combines all the traits needed by the scheduler,
/// providing a single constraint for generic scheduler code.
///
/// # Example
/// ```ignore
/// fn switch<A: SchedArch>(old: *mut A::TaskContext, new: *const A::TaskContext) {
///     unsafe { A::context_switch(old, new, 0, 0, 0) };
/// }
/// ```
pub trait SchedArch: Arch + PerCpuOps + CpuOps + ContextOps + UserModeOps {
    /// The page table type for this architecture
    type SchedPageTable: PageTable;

    /// Save the calling task's user FP/SIMD state for a clone child whose
    /// TrapFrame (at the top of its kernel stack) is at `regs`; returns
    /// where the child's first switch frame ends (below the saved state,
    /// or `regs` when the TrapFrame itself carries the FP state)
    ///
    /// # Safety
    /// `regs` is the TrapFrame of a kernel stack whose task has not run.
    unsafe fn clone_child_fpu(regs: u64) -> u64;
}

// ============================================================================
// Kernel Initialization Traits
// ============================================================================

/// CPU halt operations
///
/// Provides architecture-specific CPU halt functionality for error paths
/// and idle loops where the CPU should stop executing.
pub trait HaltOps {
    /// Halt the CPU forever (for panic/error paths)
    ///
    /// This function never returns. It disables interrupts and enters
    /// an infinite halt loop.
    fn halt_loop() -> !;

    /// Print this CPU's registers and stack at a panic (Linux
    /// dump_stack); nothing where the arch has no unwinder
    fn dump_stack() {}
}

/// Kernel page-table primitives behind `mm::pgtable::ioremap` and vmap (the
/// swapper's kernel half; Linux's per-arch pgtable helpers and the
/// PAGE_KERNEL / ioremap protections)
pub trait IoremapOps {
    /// A kernel RAM page: writable, never executable (Linux PAGE_KERNEL)
    const PROT_KERNEL: u64;
    /// A kernel RAM page: read-only, never executable (Linux PAGE_KERNEL_RO)
    const PROT_KERNEL_RO: u64;
    /// A kernel RAM page: read-only, executable (Linux PAGE_KERNEL_ROX)
    const PROT_KERNEL_ROX: u64;
    /// A device page (x86 uncached, arm64 Device-nGnRE)
    const PROT_DEVICE: u64;
    /// A write-combining MMIO page (x86 PAT WC, arm64 Normal Non-Cacheable)
    const PROT_WC: u64;
    /// A new ioremap mapping is flushed from every CPU before use
    const FLUSH_NEW: bool;

    /// The entry is valid (a table, a huge/block entry or a page)
    fn pte_present(e: u64) -> bool;
    /// The upper entry points to a next-level table
    fn pte_is_table(e: u64) -> bool;
    /// The physical address an entry holds
    fn pte_addr(e: u64) -> u64;
    /// An upper entry pointing to the table frame `t`
    fn mk_table(t: u64) -> u64;
    /// A last-level entry mapping `pa` with `prot`
    fn mk_pte(pa: u64, prot: u64) -> u64;
    /// Make a changed last-level entry visible to the table walker
    fn sync_pte(_e: &core::sync::atomic::AtomicU64) {}
    /// Flush data/instruction caches for freshly written executable kernel code
    /// (Linux `flush_icache_range`: no-op on x86-64, D-clean + I-inval on arm64)
    fn sync_icache(_va: *const u8, _len: usize) {}
    /// A permanent device mapping of [phys, phys + size), if the arch
    /// has one (arm64's device window)
    fn io_window(_phys: u64, _size: u64) -> Option<u64> {
        None
    }
    /// `va` is in that permanent window (iounmap keeps it)
    fn in_io_window(_va: u64) -> bool {
        false
    }
    /// Verify the CPU's write-combining memory attribute table is programmed
    /// as expected (x86-64 `IA32_PAT`, aarch64 `MAIR_EL1`)
    fn verify_wc_attrs() -> Result<(), (&'static str, u64)>;
}

/// Architecture-specific PLT veneer allocator for out-of-range module branches
/// (unused on x86-64; emits 16-byte `ldr x16, #8; br x16; .quad target` stubs
/// on aarch64 when a `CALL26`/`JUMP26` target exceeds ±128 MiB).
#[allow(
    dead_code,
    reason = "fields and get_or_emit are used on aarch64 for PLT veneers"
)]
pub struct ModulePlt {
    base: *mut u8,
    used: usize,
    cap: usize,
    entries: Vec<(u64, u64)>,
}

impl ModulePlt {
    /// Create a PLT emitter over a writable buffer inside the module's text
    /// region capable of holding `cap` entries of `entry_size` bytes each.
    ///
    /// # Safety
    /// `base` must point to at least `cap * entry_size` writable bytes that
    /// will remain mapped and executable for the lifetime of the module.
    pub unsafe fn new(base: *mut u8, cap: usize) -> Self {
        Self {
            base,
            used: 0,
            cap,
            entries: Vec::new(),
        }
    }

    /// Look up an already-emitted veneer for `target`, or allocate a new slot
    /// of `entry_size` bytes and call `emit` to write it.
    #[allow(
        dead_code,
        reason = "called on aarch64 for out-of-range branch veneers"
    )]
    pub fn get_or_emit(
        &mut self,
        target: u64,
        entry_size: usize,
        emit: impl FnOnce(*mut u8, u64),
    ) -> Option<u64> {
        if let Some(&(_, addr)) = self.entries.iter().find(|&&(t, _)| t == target) {
            return Some(addr);
        }
        if self.used >= self.cap {
            return None;
        }
        let offset = self.used * entry_size;
        // SAFETY: `self.base` has room for `self.cap * entry_size` bytes (caller
        // contract of `ModulePlt::new`), and `self.used < self.cap`.
        let slot = unsafe { self.base.add(offset) };
        emit(slot, target);
        let addr = slot as u64;
        self.used += 1;
        if self.entries.try_reserve(1).is_ok() {
            self.entries.push((target, addr));
        }
        Some(addr)
    }
}

/// Architecture-specific ELF64 `ET_REL` module relocation support (Linux
/// `arch/{x86,arm64}/kernel/module.c`).
pub trait ModuleArchOps {
    /// Expected ELF `e_machine` (`EM_X86_64 = 62`, `EM_AARCH64 = 183`)
    const ELF_MACHINE: u16;
    /// Architecture token in `.modinfo` `vermagic` (`"x86_64"` or `"aarch64"`)
    const ARCH_NAME: &'static str;
    /// Byte size of one executable PLT veneer entry (0 when no veneers are needed)
    const PLT_ENTRY_SIZE: usize;

    /// Whether `r_type` may need an executable PLT veneer slot in `MOD_TEXT`.
    fn needs_plt_slot(r_type: u32) -> bool;

    /// Whether `r_type` needs an 8-byte read-only GOT slot in `MOD_RODATA`.
    fn needs_got_slot(r_type: u32) -> bool;

    /// Byte width written at `loc` by relocation `r_type` (0 for `NONE`, 2/4/8 otherwise).
    fn reloc_width(r_type: u32) -> u64;

    /// Apply one `Elf64_Rela` relocation at writable target address `loc`
    /// (which will execute/be read at `loc as u64`), resolving against
    /// `sym_val` + `addend`.
    ///
    /// # Safety
    /// `loc` must point to writable memory within the module's allocated
    /// section large enough for the relocation width (up to 8 bytes).
    unsafe fn apply_relocate_add(
        loc: *mut u8,
        r_type: u32,
        sym_val: u64,
        addend: i64,
        plt: &mut ModulePlt,
        got: &mut ModulePlt,
    ) -> Result<(), crate::util::error::KernelError>;
}

/// Boot page-table primitives behind `mm::pgtable::swapper`, with which each
/// arch's `kmap::init` (Linux paging_init) builds the kernel half
pub trait KmapOps: IoremapOps {
    /// Kernel image virtual minus physical address (`pa_symbol`)
    const KIMAGE_OFFSET: u64;
    /// Page-table pages in the static boot pool
    const POOL_PAGES: usize;
    /// A 2MB leaf entry mapping `pa` with `prot`
    fn mk_pmd(pa: u64, prot: u64) -> u64;
    /// Make kernel table writes visible to the walker before the first
    /// access (arm64 `dsb ishst; isb`)
    fn kmap_sync() {}
}

// ============================================================================
// Platform Discovery Traits and Structs
// ============================================================================

/// A CPU's hardware id, as firmware names it and the interrupt
/// controller routes to it (Linux cpu_physical_id, phys_cpuid_t): the
/// 32-bit x2APIC id on x86-64, the MPIDR affinity fields on arm64
/// (Linux MPIDR_HWID_BITMASK: 40 bits)
pub type HwCpuId = u64;

/// Power management information from ACPI/device tree
/// Fields are x86-specific (ACPI); ARM uses PSCI instead
#[derive(Debug, Clone, Copy, Default)]
#[allow(dead_code, reason = "some fields are read on x86-64 only")]
pub struct PowerInfo {
    /// The FADT's power management register blocks
    pub pm: crate::hw::acpi::hw::PmRegs,
    /// SLP_TYP values for S5 (soft-off), from \_S5 in the DSDT/SSDTs
    pub s5: crate::hw::acpi::aml::SleepType,
    /// The FADT reset register, if the firmware offers one
    pub reset: Option<crate::hw::acpi::hw::ResetReg>,
}

/// What boot needs to know of the machine, whichever firmware
/// description it came from: each arch fills it from its own (x86-64
/// `acpi::AcpiInfo`, arm64 `dtb::DtInfo`)
#[derive(Debug, Default)]
pub struct PlatformInfo {
    /// Physical base of the interrupt controller (x86-64 local APIC,
    /// arm64 GIC distributor)
    pub interrupt_controller_base: u64,
    /// Every usable CPU, in the order they come up (Linux
    /// cpu_possible_mask); the boot CPU may be anywhere or missing
    pub cpus: Vec<HwCpuId>,
    /// Power management info (if available, x86-specific)
    pub power_info: Option<PowerInfo>,
}

/// Platform hardware discovery, from ACPI (x86-64) or the device tree
/// (arm64)
pub trait PlatformOps {
    /// The machine as the firmware describes it; None without a usable
    /// description the arch can do without
    fn platform_info() -> Option<PlatformInfo>;

    /// Set up the NUMA topology from firmware (ACPI SRAT/SLIT, DT
    /// numa-node-id); false if it describes none (one node then)
    fn numa_init() -> bool;

    /// The boot framebuffer the firmware set up (multiboot2 tag, DT
    /// simple-framebuffer)
    fn boot_framebuffer() -> Option<crate::gfx::FramebufferInfo>;
}

/// Symmetric Multi-Processing operations
///
/// Handles initialization of additional CPU cores beyond the bootstrap
/// processor.
pub trait SmpOps {
    /// Initialize and start application processors.
    /// Returns the number of CPUs brought online (including BSP).
    fn smp_init(platform: &PlatformInfo) -> usize;

    /// Enable scheduling on application processors
    ///
    /// Called after all APs are initialized to allow them to start
    /// running scheduled tasks.
    fn enable_ap_scheduling();
}

/// Local interrupt controller and timer operations
///
/// Abstracts the local interrupt controller (LAPIC on x86, GIC redistributor
/// on ARM) and its associated per-CPU timer.
pub trait LocalTimerOps {
    /// Interrupt vector number for the local timer
    const TIMER_VECTOR: u8;

    /// Initialize the local interrupt controller
    ///
    /// # Safety
    /// The base_virt address must be a valid mapped address for the
    /// interrupt controller registers.
    ///
    /// # Arguments
    /// * `base_virt` - Virtual address of the interrupt controller
    unsafe fn init_local_interrupt_controller(base_virt: u64);

    /// The calling CPU's hardware id
    fn current_hw_cpu_id() -> HwCpuId;

    /// Calibrate and start the local timer
    ///
    /// # Arguments
    /// * `vector` - Interrupt vector to use for timer interrupts
    /// * `interval_ms` - Timer interval in milliseconds
    ///
    /// # Returns
    /// The timer frequency in ticks per second
    fn calibrate_and_start_timer(vector: u8, interval_ms: u32) -> u32;
}

/// Clock source and RTC operations
///
/// Abstracts timekeeping hardware - high-resolution cycle counters
/// (TSC on x86, generic timer on ARM) and real-time clocks.
pub trait TimekeeperOps {
    /// Clock source type (TSC info on x86, etc.)
    type ClockSource;

    /// Initialize and detect the clock source
    ///
    /// Returns None if no suitable clock source is available.
    fn init_clock_source() -> Option<Self::ClockSource>;

    /// Get the clock source frequency in Hz
    fn clock_frequency(source: &Self::ClockSource) -> u64;

    /// Read the current cycle count
    ///
    /// Returns a monotonically increasing value suitable for
    /// measuring elapsed time.
    fn read_cycles() -> u64;

    /// Read the current time from the RTC
    ///
    /// Returns Unix timestamp (seconds since epoch).
    fn read_rtc() -> i64;
}

/// Power management operations
///
/// Provides interface for system power state transitions
/// (shutdown, reboot, sleep).
pub trait PowerOps {
    /// Initialize power management with platform info
    ///
    /// # Arguments
    /// * `info` - Power management info from ACPI/device tree
    fn power_init(info: &PowerInfo);

    /// Take the power management hardware from the firmware (Linux
    /// acpi_enable_subsystem: ACPI mode on x86), once timekeeping runs
    fn power_enable() {}
}

/// Architecture platform devices and their drivers
pub trait ArchBusOps {
    /// Register the platform devices and drivers (Linux: board files,
    /// DT platform population and the drivers' initcalls)
    fn platform_init();

    /// Set up PCI configuration space access (Linux raw_pci_ops on x86,
    /// the host bridge's ECAM window on arm64)
    fn pci_config_init();

    /// Window for the BARs the firmware left unassigned, `[start, end)`
    /// (x86: below the LAPIC/IOAPIC region; arm64: from DT
    /// `pci-host-ecam-generic` `ranges`, falling back to QEMU virt defaults)
    fn pci_mmio() -> (u64, u64);
}

// ============================================================================
// Kernel Init Unification Traits
// ============================================================================

/// Memory layout and region discovery operations
///
/// How each architecture reports physical memory (Linux setup_arch:
/// e820__memblock_setup on x86, arm64_memblock_init on arm64)
pub trait MemoryLayoutOps {
    /// Add every firmware RAM range the kernel can reach through the
    /// direct map to memblock and reserve what boot already uses there
    /// (kernel image, boot modules, DTB, initrd, firmware-reserved
    /// ranges)
    fn memblock_init();
}

/// Exception and interrupt controller initialization
///
/// Abstracts late exception/interrupt setup that happens after early_init.
/// On x86_64 this is typically a no-op since IDT/PIC are set up in early_init.
/// On aarch64 this installs exception vectors and initializes the GIC.
pub trait ExceptionOps {
    /// Initialize exception vectors and interrupt controller
    ///
    /// On x86_64: No-op (done in early_init via IDT/PIC)
    /// On aarch64: Install exception vectors + init GIC
    fn init_exceptions();
}

/// Initramfs/boot module discovery operations
///
/// Abstracts how each architecture locates the initramfs data.
/// On x86_64 this uses multiboot2 module lookup.
/// On aarch64 this uses DTB extraction or falls back to embedded initramfs.
pub trait InitramfsOps {
    /// The initramfs (cpio archive) from the boot information, freed
    /// after unpacking. Panics if there is none (required for boot).
    fn get_initramfs() -> crate::fs::filesystems::ramfs::cpio::Initrd;
}

#[cfg(test)]
mod tests {
    use super::PerCpuCommon;
    use core::sync::atomic::Ordering;

    #[test]
    fn percpu_common_lifecycle_and_helpers() {
        let pc = PerCpuCommon::uninit();
        assert_eq!(pc.id(), 0);
        assert!(!pc.is_online());
        assert_eq!(pc.curr(), 0);
        assert_eq!(pc.interrupt_depth(), 0);
        assert!(!pc.irq_from_user());
        assert_eq!(pc.preempt_count(), 0);
        assert_eq!(pc.ticks(), 0);

        pc.init(3, false);
        assert_eq!(pc.id(), 3);
        assert!(!pc.is_bsp.load(Ordering::Relaxed));
        assert!(!pc.is_online());

        pc.set_online();
        assert!(pc.is_online());

        pc.set_curr(0xdead_beef);
        assert_eq!(pc.curr(), 0xdead_beef);

        // Nested IRQ user/kernel tracking
        assert!(!pc.irq_from_user());
        let outer = pc.irq_regs_enter(true);
        assert!(!outer);
        assert!(pc.irq_from_user());
        let inner = pc.irq_regs_enter(false);
        assert!(inner);
        assert!(!pc.irq_from_user());
        pc.irq_regs_exit(inner);
        assert!(pc.irq_from_user());
        pc.irq_regs_exit(outer);
        assert!(!pc.irq_from_user());

        // Tick increment
        assert_eq!(pc.inc_ticks(), 1);
        assert_eq!(pc.inc_ticks(), 2);
        assert_eq!(pc.ticks(), 2);

        // Preempt & interrupt depth counters
        pc.preempt_count.store(2, Ordering::Relaxed);
        pc.interrupt_depth.store(1, Ordering::Relaxed);
        assert_eq!(pc.preempt_count(), 2);
        assert_eq!(pc.interrupt_depth(), 1);

        // Re-init resets mutable counters
        pc.init(0, true);
        assert_eq!(pc.id(), 0);
        assert!(pc.is_bsp.load(Ordering::Relaxed));
        assert_eq!(pc.curr(), 0);
        assert_eq!(pc.ticks(), 0);
        assert_eq!(pc.preempt_count(), 0);
        assert_eq!(pc.interrupt_depth(), 0);
        assert!(!pc.irq_from_user());
    }
}
