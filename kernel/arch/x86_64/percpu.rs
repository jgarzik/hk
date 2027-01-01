//! Per-CPU data structures
//!
//! This module provides per-CPU data storage accessed via the GS segment.
//! Each CPU has its own [`ArchPerCpu`] structure containing x86-64-specific
//! assembly-pinned fields followed by [`PerCpuCommon`].
//!
//! GS follows Linux's SWAPGS model: in the kernel MSR_GS_BASE holds this
//! CPU's `ArchPerCpu` and MSR_KERNEL_GS_BASE the user's GS base; every entry
//! from user mode (syscall, IDT stubs when the saved CS is a user
//! selector) runs `swapgs` first and every return to user mode runs it
//! last, so user code has its own GS base (`mov gs`, ARCH_SET_GS) and
//! can never redirect the kernel's. NMI, #DF and #MC may arrive in the
//! instructions around those swaps: their (paranoid) entries read
//! MSR_GS_BASE instead (a kernel address is negative; a user one is
//! below TASK_SIZE).

use ::core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, Ordering};

use crate::arch::{PerCpuCommon, PerCpuOps};
use crate::util::cpumask::NR_CPUS;

use super::X86_64Arch;

/// x86-64 per-CPU control block (distinct from `crate::cpu::PerCpu<T>`).
///
/// Accessed via the GS segment base register. The first field must be
/// a self-pointer at offset 0 so that `mov rax, gs:0` gives us the
/// `ArchPerCpu` address. Every field is an atomic or set once at `init`
/// before the CPU is published, so other CPUs, IRQs and the asm entry code
/// only ever need `&ArchPerCpu` (no `&mut` exists after boot).
#[repr(C, align(64))]
pub struct ArchPerCpu {
    /// Self-pointer for `gs:0` access (pinned at offset 0)
    pub self_ptr: AtomicPtr<ArchPerCpu>,

    /// Top of the current task's kernel stack: `syscall_entry` switches
    /// to it (Linux `cpu_current_top_of_stack`); set with TSS.RSP0 at
    /// every switch to a user task
    pub top_of_stack: AtomicU64,

    /// The user RSP while `syscall_entry` switches stacks (Linux
    /// `cpu_tss_rw.x86_tss.sp2` scratch)
    pub user_rsp: AtomicU64,

    /// Hardware APIC ID
    pub apic_id: AtomicU32,

    /// Architecture-independent per-CPU state
    pub common: PerCpuCommon,
}

const _: () = assert!(core::mem::offset_of!(ArchPerCpu, self_ptr) == 0);

impl ArchPerCpu {
    /// Create an uninitialized `ArchPerCpu`
    const fn uninit() -> Self {
        Self {
            self_ptr: AtomicPtr::new(core::ptr::null_mut()),
            top_of_stack: AtomicU64::new(0),
            user_rsp: AtomicU64::new(0),
            apic_id: AtomicU32::new(0),
            common: PerCpuCommon::uninit(),
        }
    }

    /// Initialize the `ArchPerCpu` structure
    pub fn init(&self, cpu_id: u32, apic_id: u32) {
        set_tsc_aux(cpu_id);
        self.self_ptr.store(self.as_ptr(), Ordering::Relaxed);
        self.apic_id.store(apic_id, Ordering::Relaxed);
        self.common.init(cpu_id);
        // Don't set is_online yet - that happens after full init
    }

    /// This CPU's address, for GS base (only ever read through as
    /// `&ArchPerCpu`, whose mutable fields are atomics)
    fn as_ptr(&self) -> *mut ArchPerCpu {
        (&raw const *self).cast_mut()
    }

    /// Mark this CPU as online
    #[inline]
    pub fn set_online(&self) {
        self.common.set_online();
    }
}

/// Global array of per-CPU data
///
/// Statically allocated to avoid heap allocation during early boot.
static PERCPU_ARRAY: [ArchPerCpu; NR_CPUS] = [const { ArchPerCpu::uninit() }; NR_CPUS];

/// Number of CPUs that have come online
pub static CPU_COUNT: AtomicU32 = AtomicU32::new(0);

/// A CPU's per-CPU data by CPU id (panics past `NR_CPUS`)
pub fn get_percpu(cpu_id: u32) -> &'static ArchPerCpu {
    &PERCPU_ARRAY[cpu_id as usize]
}

/// The current CPU's per-CPU data, from `gs:0` (safe because
/// `init_bsp_early()` installs CPU 0's `MSR_GS_BASE` at the start of
/// `_start` before any lock, printk, or interrupt, and every AP runs
/// `init_ap()` first). Under host tests (`cfg(test)`), returns CPU 0's
/// static slot without touching userspace `gs:0`.
#[inline]
pub fn current_cpu() -> &'static ArchPerCpu {
    #[cfg(test)]
    {
        &PERCPU_ARRAY[0]
    }
    #[cfg(not(test))]
    {
        let ptr: *const ArchPerCpu;
        // SAFETY: `init_bsp_early()` (in `_start`) and `init_ap()` (in
        // `ap_entry`) set `MSR_GS_BASE` to this CPU's static `ArchPerCpu`
        // before any lock, printk, or interrupt runs.
        // nomem: reads only the self-pointer that never changes after init.
        // Not pure: a task may resume on another CPU after any call that
        // schedules, so the load must not be reused across one.
        unsafe {
            ::core::arch::asm!(
                "mov {}, gs:0",
                out(reg) ptr,
                options(nomem, nostack, preserves_flags)
            );
        }
        // SAFETY: GS:0 holds the address of an element of the static
        // PERCPU_ARRAY (`init_bsp_early`/`init_ap`), and ArchPerCpu is only
        // shared (`&`).
        unsafe { &*ptr }
    }
}

/// Initialize per-CPU data for the BSP (CPU 0) at the very start of `_start`,
/// immediately after `cpu::init_gdt()`, before any lock, printk, or interrupt.
pub fn init_bsp_early() {
    let apic_id = super::apic::lapic::current_apic_id();
    let percpu = get_percpu(0);
    percpu.self_ptr.store(percpu.as_ptr(), Ordering::Relaxed);
    percpu.apic_id.store(apic_id, Ordering::Relaxed);
    percpu.common.init(0);

    // Set GS base to point to our per-CPU data; no user GS base yet
    // SAFETY: CPU 0's block in the static per-CPU array
    unsafe { set_gs_base(percpu.as_ptr() as u64) };
    write_user_gsbase(0);

    // Mark BSP as online
    percpu.set_online();
    CPU_COUNT.store(1, Ordering::SeqCst);
}

/// Program `IA32_TSC_AUX` for CPU 0 after `cpu::check_cpu_features()` has
/// verified RDTSCP support.
pub fn set_tsc_aux_bsp() {
    set_tsc_aux(0);
}

/// Record the BSP's final APIC ID (after `LocalApic::init`, in case x2APIC
/// uses an ID > 255) and register CPU 0 with NUMA topology.
pub fn init_bsp_late(apic_id: u32) {
    get_percpu(0).apic_id.store(apic_id, Ordering::Relaxed);
    crate::mm::alloc::numa::cpu_up(0, u64::from(apic_id));
}

/// Initialize per-CPU data for an AP
///
/// Called by the AP after it has set up its GDT and stack.
/// Initialize per-CPU data for an Application Processor `cpu_id`.
///
/// Uses the logical `cpu_id` assigned by the BSP before sending SIPI so a
/// late AP wakeup can never collide on `CPU_COUNT` or reuse another CPU's TSS.
pub fn init_ap(cpu_id: u32, apic_id: u32) -> u32 {
    assert!((cpu_id as usize) < NR_CPUS, "Too many CPUs");
    CPU_COUNT.fetch_max(cpu_id + 1, Ordering::SeqCst);

    let percpu = get_percpu(cpu_id);
    percpu.init(cpu_id, apic_id);

    // Set GS base to point to our per-CPU data; no user GS base yet
    // SAFETY: this CPU's block (`cpu_id` assigned by the BSP) in the static
    // per-CPU array
    unsafe { set_gs_base(percpu.as_ptr() as u64) };
    write_user_gsbase(0);

    // Mark as online
    percpu.set_online();
    crate::mm::alloc::numa::cpu_up(cpu_id, u64::from(apic_id));

    cpu_id
}

/// Get the number of online CPUs
pub fn online_cpu_count() -> u32 {
    CPU_COUNT.load(Ordering::Acquire)
}

/// IA32_TSC_AUX: this CPU's index (Linux keeps cpu | node << 12 there for
/// RDTSCP/RDPID getcpu)
const MSR_TSC_AUX: u32 = 0xC0000103;

/// Record this CPU's index in TSC_AUX (user code cannot write it)
fn set_tsc_aux(cpu_id: u32) {
    // SAFETY: TSC_AUX exists (RDTSCP checked at boot) and only feeds
    // RDTSCP/RDPID
    unsafe { super::msr::wrmsr(MSR_TSC_AUX, u64::from(cpu_id)) };
}

/// MSR_GS_BASE: the live GS base (in the kernel: this CPU's ArchPerCpu)
pub const MSR_GS_BASE: u32 = 0xC0000101;
/// MSR_KERNEL_GS_BASE: the base `swapgs` exchanges it with (in the
/// kernel: the user's GS base)
const MSR_KERNEL_GS_BASE: u32 = 0xC0000102;

/// Write a base MSR (the GS/FS bases above take any canonical value)
fn wrmsr(msr: u32, v: u64) {
    // SAFETY: a segment base: user code reaches it only through FS/GS,
    // the kernel's GS base only by these fns (callers pass canonical
    // values; a bad one is a #GP, an oops)
    unsafe { super::msr::wrmsr(msr, v) };
}

use super::msr::rdmsr;

/// Set the GS base register (this CPU's per-CPU pointer)
///
/// # Safety
/// `addr` is this CPU's `ArchPerCpu`, which is never freed: every
/// per-CPU access of the kernel goes through it from here on.
unsafe fn set_gs_base(addr: u64) {
    wrmsr(MSR_GS_BASE, addr);
}

/// The current task's user GS base, while in the kernel (Linux
/// `x86_gsbase_read_cpu_inactive`)
pub fn read_user_gsbase() -> u64 {
    rdmsr(MSR_KERNEL_GS_BASE)
}

/// Set the user GS base the next return to user mode swaps in (Linux
/// `x86_gsbase_write_cpu_inactive`); `addr` passed `fs_base_ok`
pub fn write_user_gsbase(addr: u64) {
    wrmsr(MSR_KERNEL_GS_BASE, addr);
}

/// Load the null selector into the user's GS (Linux `load_gs_index(0)`):
/// the selector load acts on the live GS, so it runs between two
/// `swapgs`, with interrupts off. It may change the user base, which
/// the caller sets next.
pub fn load_user_gs_null() {
    let _irq = crate::sync::local_irq_guard();
    // SAFETY: interrupts off; the second swapgs restores the kernel GS
    unsafe {
        ::core::arch::asm!(
            "swapgs",
            "mov gs, {0:x}",
            "swapgs",
            in(reg) 0u32,
            options(nostack, preserves_flags)
        );
    }
}

// User Thread-Local Storage (FS base register)

/// MSR address for FS base register (user TLS on x86_64)
const MSR_FS_BASE: u32 = 0xC0000100;

/// A user FS/GS base must lie below `TASK_SIZE_MAX` (Linux
/// `do_arch_prctl_64`, `putreg`)
pub fn fs_base_ok(addr: u64) -> bool {
    addr < crate::arch::x86_64::paging::TASK_SIZE
}

/// Load the null selector into FS before writing `MSR_FS_BASE` (Linux
/// `loadsegment(fs, 0)`): clears any non-null selector that would reload
/// a descriptor base instead of using `MSR_FS_BASE`.
pub fn load_user_fs_null() {
    // SAFETY: loading null selector (0) into FS is always valid in 64-bit mode.
    unsafe {
        ::core::arch::asm!(
            "mov fs, {0:x}",
            in(reg) 0u32,
            options(nostack, preserves_flags)
        );
    }
}

/// Set the FS base register (user TLS pointer)
pub fn write_fs_base(addr: u64) {
    wrmsr(MSR_FS_BASE, addr);
}

/// Read the FS base register
pub fn read_fs_base() -> u64 {
    rdmsr(MSR_FS_BASE)
}

// arch_prctl operation codes

/// arch_prctl: Set GS base address
pub const ARCH_SET_GS: i32 = 0x1001;
/// arch_prctl: Set FS base address (user TLS)
pub const ARCH_SET_FS: i32 = 0x1002;
/// arch_prctl: Get FS base address
pub const ARCH_GET_FS: i32 = 0x1003;
/// arch_prctl: Get GS base address
pub const ARCH_GET_GS: i32 = 0x1004;
/// arch_prctl: Get CPUID enable state (1 = enabled, 0 = faulting)
pub const ARCH_GET_CPUID: i32 = 0x1011;
/// arch_prctl: Enable (1) or disable/fault (0) the CPUID instruction
pub const ARCH_SET_CPUID: i32 = 0x1012;

// Preemption & IRQ depth control

/// Add `$v` (wrapping) to this CPU's u32 field `common.$f` of its `ArchPerCpu`
/// in one unlocked instruction on the GS base (Linux `raw_cpu_add_4`:
/// `addl %gs:`): only this CPU writes the field, and an interrupt
/// cannot split one instruction (one that changes the field restores
/// it before returning). No `nomem`: a compiler barrier, as Linux's
/// `preempt_disable` has.
#[cfg(not(test))]
macro_rules! this_cpu_add {
    ($f:ident, $v:expr) => {
        // SAFETY: `MSR_GS_BASE` is installed to this CPU's static `ArchPerCpu`
        // in `init_bsp_early()`/`init_ap()` before any lock, printk, or
        // interrupt, and `common.$f` is a u32 field of it.
        unsafe {
            ::core::arch::asm!(
                "add dword ptr gs:[{o}], {v:e}",
                o = const ::core::mem::offset_of!(ArchPerCpu, common.$f),
                v = in(reg) $v,
                options(nostack)
            )
        }
    };
}

/// Disable preemption on the current CPU
#[inline]
pub fn preempt_disable() {
    #[cfg(not(test))]
    this_cpu_add!(preempt_count, 1u32);
}

/// Enable preemption on the current CPU
#[inline]
pub fn preempt_enable() {
    #[cfg(not(test))]
    {
        debug_assert!(
            <X86_64Arch as PerCpuOps>::preempt_count() > 0,
            "preempt_enable called with preempt_count == 0"
        );
        this_cpu_add!(preempt_count, u32::MAX);
    }
}

/// Enter interrupt context on this CPU (`interrupt_depth` + 1)
#[inline]
pub fn irq_depth_enter() {
    #[cfg(not(test))]
    this_cpu_add!(interrupt_depth, 1u32);
}

/// Leave interrupt context on this CPU (`interrupt_depth` - 1)
#[inline]
pub fn irq_depth_exit() {
    #[cfg(not(test))]
    this_cpu_add!(interrupt_depth, u32::MAX);
}

// PerCpuOps trait implementation

impl PerCpuOps for X86_64Arch {
    #[inline]
    fn current_common() -> &'static PerCpuCommon {
        &current_cpu().common
    }

    #[inline]
    fn common_of(cpu: u32) -> Option<&'static PerCpuCommon> {
        PERCPU_ARRAY.get(cpu as usize).map(|p| &p.common)
    }

    #[inline]
    fn preempt_disable() {
        preempt_disable();
    }

    #[inline]
    fn preempt_enable() {
        preempt_enable();
    }

    #[inline]
    fn irq_depth_enter() {
        irq_depth_enter();
    }

    #[inline]
    fn irq_depth_exit() {
        irq_depth_exit();
    }

    #[inline(always)]
    unsafe fn local_add_u64(p: *mut u64, v: u64) {
        // SAFETY: caller upholds `PerCpuOps::local_add_u64` invariants.
        unsafe { local_add_u64(p, v) };
    }

    #[inline(always)]
    unsafe fn local_xadd_u64(p: *mut u64, v: u64) -> u64 {
        // SAFETY: caller upholds `PerCpuOps::local_xadd_u64` invariants.
        unsafe { local_xadd_u64(p, v) }
    }
}

/// Add `v` to the word at `p` in one unlocked instruction (Linux
/// `this_cpu_add` on x86: `add`).
///
/// # Safety
/// `p` is valid, aligned, and written only by this CPU (its interrupts
/// included).
#[inline(always)]
pub unsafe fn local_add_u64(p: *mut u64, v: u64) {
    // SAFETY: the caller's word; one read-modify-write instruction
    unsafe {
        core::arch::asm!(
            "add qword ptr [{p}], {v}",
            p = in(reg) p,
            v = in(reg) v,
            options(nostack)
        )
    };
}

/// [`local_add_u64`] returning the old value (Linux `this_cpu_add_return`:
/// an unlocked `xadd`).
///
/// # Safety
/// As [`local_add_u64`].
#[inline(always)]
pub unsafe fn local_xadd_u64(p: *mut u64, v: u64) -> u64 {
    let mut r = v;
    // SAFETY: the caller's word; one read-modify-write instruction
    unsafe {
        core::arch::asm!(
            "xadd qword ptr [{p}], {r}",
            p = in(reg) p,
            r = inout(reg) r,
            options(nostack)
        )
    };
    r
}
