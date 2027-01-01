//! Per-CPU data structures for AArch64
//!
//! This module provides per-CPU data storage accessed via the `TPIDR_EL1`
//! register. Each CPU has its own [`ArchPerCpu`] structure containing
//! AArch64-specific assembly-pinned fields followed by [`PerCpuCommon`].

use core::arch::asm;
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, Ordering};

use crate::arch::{PerCpuCommon, PerCpuOps};
use crate::util::cpumask::NR_CPUS;

use super::Aarch64Arch;

/// AArch64 per-CPU control block (distinct from `crate::cpu::PerCpu<T>`).
///
/// Accessed via the `TPIDR_EL1` system register. The first two fields are
/// assembly-pinned: `self_ptr` at offset 0 and `overflow_stack` at offset 8
/// (`vectors.S` `el1_stack_overflow` loads `[x0, #8]`).
/// Every field is an atomic or set once at `init` before the CPU is
/// published, so other CPUs, IRQs and the vectors only ever need
/// `&ArchPerCpu` (no `&mut` exists after boot).
#[repr(C, align(128))]
pub struct ArchPerCpu {
    /// Self-pointer for TPIDR_EL1 access (pinned at offset 0)
    pub self_ptr: AtomicPtr<ArchPerCpu>,

    /// Top of this CPU's overflow stack (`vectors.S` `el1_stack_overflow`
    /// loads it at offset 8), 0 until `smp::init`
    pub overflow_stack: AtomicU64,

    /// Hardware id: the MPIDR affinity fields (Linux `cpu_logical_map`)
    pub mpidr: AtomicU64,

    /// The user FP/SIMD state bound to this CPU's registers (Linux
    /// `fpsimd_last_state.st`; null none): written and read only by this
    /// CPU with its FP context claimed or interrupts off; followed only
    /// while the running task's registers are live (`fpsimd`)
    pub fpsimd_last_state: AtomicPtr<super::fpsimd::UserFpsimdState>,

    /// Architecture-independent per-CPU state
    pub common: PerCpuCommon,
}

const _: () = assert!(core::mem::offset_of!(ArchPerCpu, self_ptr) == 0);
const _: () = assert!(core::mem::offset_of!(ArchPerCpu, overflow_stack) == 8);

impl ArchPerCpu {
    /// Create an uninitialized `ArchPerCpu`
    pub const fn uninit() -> Self {
        Self {
            self_ptr: AtomicPtr::new(core::ptr::null_mut()),
            overflow_stack: AtomicU64::new(0),
            mpidr: AtomicU64::new(0),
            fpsimd_last_state: AtomicPtr::new(core::ptr::null_mut()),
            common: PerCpuCommon::uninit(),
        }
    }

    /// Initialize the `ArchPerCpu` structure
    pub fn init(&self, cpu_id: u32, mpidr: u64) {
        self.self_ptr.store(self.as_ptr(), Ordering::Relaxed);
        self.mpidr.store(mpidr, Ordering::Relaxed);
        self.fpsimd_last_state
            .store(core::ptr::null_mut(), Ordering::Relaxed);
        self.common.init(cpu_id);
    }

    /// This CPU's address, for `TPIDR_EL1` (only ever read through as
    /// `&ArchPerCpu`, whose mutable fields are atomics)
    fn as_ptr(&self) -> *mut ArchPerCpu {
        (&raw const *self).cast_mut()
    }

    /// Logical CPU id
    #[inline]
    pub fn id(&self) -> u32 {
        self.common.id()
    }

    /// Hardware id (Linux `cpu_logical_map`)
    #[inline]
    pub fn mpidr(&self) -> u64 {
        self.mpidr.load(Ordering::Relaxed)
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

/// Set the `TPIDR_EL1` register to point to per-CPU data
///
/// # Safety
/// `addr` is this CPU's element of `PERCPU_ARRAY`:
/// `current_cpu` turns it into `&ArchPerCpu`.
#[inline]
unsafe fn set_tpidr_el1(addr: u64) {
    // SAFETY: a system register write; no memory access (the caller
    // vouches for the value)
    unsafe {
        asm!(
            "msr tpidr_el1, {}",
            in(reg) addr,
            options(nostack, preserves_flags)
        );
    }
}

/// Read the `TPIDR_EL1` register
#[inline]
fn read_tpidr_el1() -> u64 {
    let val: u64;
    // SAFETY: reading `tpidr_el1` is a pure per-CPU register read at EL1.
    unsafe {
        asm!(
            "mrs {}, tpidr_el1",
            out(reg) val,
            options(nostack, preserves_flags, nomem)
        );
    }
    val
}

/// Set the `TPIDR_EL0` register (user TLS pointer)
#[inline]
pub fn write_tpidr_el0(value: u64) {
    // SAFETY: `tpidr_el0` holds the current task's user-space TLS pointer.
    unsafe {
        asm!(
            "msr tpidr_el0, {}",
            in(reg) value,
            options(nostack, preserves_flags)
        );
    }
}

/// `TPIDR_EL0` takes any value (Linux `copy_thread`, `tls_set`)
pub fn tpidr_ok(_val: u64) -> bool {
    true
}

/// Read the `TPIDR_EL0` register (user TLS pointer)
#[inline]
pub fn read_tpidr_el0() -> u64 {
    let val: u64;
    // SAFETY: reading `tpidr_el0` is a pure register read at EL1.
    unsafe {
        asm!(
            "mrs {}, tpidr_el0",
            out(reg) val,
            options(nostack, preserves_flags, nomem)
        );
    }
    val
}

/// A CPU's per-CPU data by CPU id (panics past `NR_CPUS`)
pub fn get_percpu(cpu_id: u32) -> &'static ArchPerCpu {
    &PERCPU_ARRAY[cpu_id as usize]
}

/// Current CPU's per-CPU data from `TPIDR_EL1` (safe because
/// `init_bsp_early()` installs CPU 0's `TPIDR_EL1` at the start of
/// `_start_rust` before any lock, printk, or interrupt, and every AP runs
/// `init_ap()` first). Under host tests (`cfg(test)`), returns CPU 0's
/// static slot because `TPIDR_EL1` traps at EL0.
#[inline]
pub fn current_cpu() -> &'static ArchPerCpu {
    #[cfg(test)]
    {
        &PERCPU_ARRAY[0]
    }
    #[cfg(not(test))]
    {
        let tpidr = read_tpidr_el1();
        // The register holds the pointer `set_tpidr_el1` put there
        // (doc/UNSAFE.md rule 7: where a register's value becomes one)
        // SAFETY: `init_bsp_early()` (in `_start_rust`) and `init_ap()`
        // (in `ap_rust_entry`) set `TPIDR_EL1` to this CPU's element of the
        // static `PERCPU_ARRAY`, only ever shared (`&`).
        unsafe { &*core::ptr::with_exposed_provenance::<ArchPerCpu>(tpidr as usize) }
    }
}

/// Initialize per-CPU data for the BSP (CPU 0) at the very start of
/// `_start_rust`, before any lock, printk, or interrupt.
pub fn init_bsp_early() {
    let mpidr = super::cpu::hw_id();
    let percpu = get_percpu(0);
    percpu.init(0, mpidr);

    // SAFETY: CPU 0's element, and this is CPU 0
    unsafe { set_tpidr_el1(percpu.as_ptr() as u64) };

    // Mark BSP as online
    percpu.set_online();
    CPU_COUNT.store(1, Ordering::SeqCst);
}

/// Register CPU 0 with NUMA topology during `smp::init`.
pub fn init_bsp_late(mpidr: u64) {
    crate::mm::alloc::numa::cpu_up(0, mpidr);
}

/// Initialize per-CPU data for an AP using the `cpu_id` assigned by the BSP.
///
/// Called by the AP after it has set up its stack; `mark_ap_online(cpu_id)`
/// publishes the CPU in `CPU_COUNT` once GIC bring-up finishes.
pub fn init_ap(cpu_id: u32, mpidr: u64) -> u32 {
    assert!((cpu_id as usize) < NR_CPUS, "Too many CPUs");

    let percpu = get_percpu(cpu_id);
    percpu.init(cpu_id, mpidr);

    // SAFETY: the element assigned to this AP by the BSP
    unsafe { set_tpidr_el1(percpu.as_ptr() as u64) };

    crate::mm::alloc::numa::cpu_up(cpu_id, mpidr);

    cpu_id
}

/// Publish an AP as online after its GIC redistributor and CPU interface
/// are initialized.
pub fn mark_ap_online(cpu_id: u32) {
    get_percpu(cpu_id).set_online();
    CPU_COUNT.fetch_max(cpu_id + 1, Ordering::SeqCst);
}

/// Get the number of online CPUs
pub fn online_cpu_count() -> u32 {
    CPU_COUNT.load(Ordering::Acquire)
}

// Preemption & IRQ depth control

/// Add `v` (wrapping) to this CPU's counter `c` with a plain load and
/// store (Linux arm64 `__preempt_count_add`: READ_ONCE, WRITE_ONCE): only
/// this CPU writes it, and an interrupt between the two that changes it
/// restores it before returning.
#[inline]
pub fn this_cpu_add(c: &AtomicU32, v: u32) {
    c.store(c.load(Ordering::Relaxed).wrapping_add(v), Ordering::Relaxed);
}

/// Disable preemption on the current CPU
#[inline]
pub fn preempt_disable() {
    #[cfg(not(test))]
    {
        this_cpu_add(&current_cpu().common.preempt_count, 1);
        // Linux preempt_disable's barrier(): the section stays after it
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}

/// Enable preemption on the current CPU
#[inline]
pub fn preempt_enable() {
    #[cfg(not(test))]
    {
        let percpu = current_cpu();
        debug_assert!(
            percpu.common.preempt_count() > 0,
            "preempt_enable called with preempt_count == 0"
        );
        // Linux preempt_enable's barrier(): the section stays before it
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
        this_cpu_add(&percpu.common.preempt_count, u32::MAX);
    }
}

/// Enter interrupt context on this CPU (`interrupt_depth` + 1)
#[inline]
pub fn irq_depth_enter() {
    #[cfg(not(test))]
    {
        this_cpu_add(&current_cpu().common.interrupt_depth, 1);
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}

/// Leave interrupt context on this CPU (`interrupt_depth` - 1)
#[inline]
pub fn irq_depth_exit() {
    #[cfg(not(test))]
    {
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
        this_cpu_add(&current_cpu().common.interrupt_depth, u32::MAX);
    }
}

// PerCpuOps trait implementation

impl PerCpuOps for Aarch64Arch {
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

/// Add `v` to the word at `p` (Linux `this_cpu_add` on arm64: an atomic
/// add with no barriers): for a per-CPU word only this CPU writes; the
/// exclusive pair keeps an interrupt's own add on the word.
///
/// # Safety
/// `p` is valid, aligned, and written only by this CPU (its interrupts
/// included).
#[inline(always)]
pub unsafe fn local_add_u64(p: *mut u64, v: u64) {
    // SAFETY: the caller's valid, aligned word, used only atomically
    unsafe { core::sync::atomic::AtomicU64::from_ptr(p) }.fetch_add(v, Ordering::Relaxed);
}

/// [`local_add_u64`] returning the old value (Linux `this_cpu_add_return`).
///
/// # Safety
/// As [`local_add_u64`].
#[inline(always)]
pub unsafe fn local_xadd_u64(p: *mut u64, v: u64) -> u64 {
    // SAFETY: as local_add_u64
    unsafe { core::sync::atomic::AtomicU64::from_ptr(p) }.fetch_add(v, Ordering::Relaxed)
}
