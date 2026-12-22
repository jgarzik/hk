//! Per-CPU data structures for AArch64
//!
//! This module provides per-CPU data storage accessed via the TPIDR_EL1 register.
//! Each CPU has its own `PerCpu` structure containing CPU-local state.

use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// Per-CPU data slots (logical CPU ids are below this)
pub const MAX_CPUS: usize = crate::util::cpumask::NR_CPUS;

/// Per-CPU data structure
///
/// Accessed via the TPIDR_EL1 system register. The first field must be
/// a self-pointer so that reading TPIDR_EL1 gives us the PerCpu address.
/// Every field is an atomic or set once at `init` before the CPU is
/// published, so other CPUs, IRQs and the vectors only ever need
/// `&PerCpu` (no `&mut` exists after boot).
#[repr(C, align(64))]
pub struct PerCpu {
    /// Self-pointer for TPIDR_EL1 access
    pub self_ptr: AtomicPtr<PerCpu>,

    /// Top of this CPU's overflow stack (vectors.S `el1_stack_overflow`
    /// loads it at offset 8), 0 until `smp::init`
    pub overflow_stack: AtomicU64,

    /// Logical CPU ID (0 = BSP, 1+ = APs)
    pub cpu_id: AtomicU32,

    /// Hardware id: the MPIDR affinity fields (Linux cpu_logical_map)
    pub mpidr: AtomicU64,

    /// Is this the bootstrap processor?
    pub is_bsp: AtomicBool,

    /// Has this CPU completed initialization?
    pub is_online: AtomicBool,

    /// Kernel stack top for this CPU
    pub kernel_stack_top: AtomicU64,

    /// Timer tick count for this CPU
    pub ticks: AtomicU64,

    /// The running task (`*const Task`; 0: the boot task,
    /// `task::current::INIT_TASK`), set by the scheduler at each switch
    pub curr: AtomicUsize,

    /// Nesting depth of interrupt handlers
    pub interrupt_depth: AtomicU32,

    /// The interrupt being handled came from user mode (Linux
    /// __irq_regs, as user_mode(regs)): written only by this CPU at
    /// interrupt entry and exit (`irq_regs_enter`/`_exit`), read by its
    /// tick
    pub irq_user: AtomicBool,

    /// Preemption count - tracks nested critical sections
    pub preempt_count: AtomicU32,

    /// The user FP/SIMD state bound to this CPU's registers (Linux
    /// fpsimd_last_state.st; null none): written and read only by this
    /// CPU with its FP context claimed or interrupts off; followed only
    /// while the running task's registers are live (`fpsimd`)
    pub fpsimd_last_state: AtomicPtr<super::fpsimd::UserFpsimdState>,
}

const _: () = assert!(core::mem::offset_of!(PerCpu, overflow_stack) == 8);

impl PerCpu {
    /// Create an uninitialized PerCpu
    pub const fn uninit() -> Self {
        Self {
            self_ptr: AtomicPtr::new(core::ptr::null_mut()),
            overflow_stack: AtomicU64::new(0),
            cpu_id: AtomicU32::new(0),
            mpidr: AtomicU64::new(0),
            is_bsp: AtomicBool::new(false),
            is_online: AtomicBool::new(false),
            kernel_stack_top: AtomicU64::new(0),
            ticks: AtomicU64::new(0),
            curr: AtomicUsize::new(0),
            interrupt_depth: AtomicU32::new(0),
            irq_user: AtomicBool::new(false),
            preempt_count: AtomicU32::new(0),
            fpsimd_last_state: AtomicPtr::new(core::ptr::null_mut()),
        }
    }

    /// Initialize the PerCpu structure
    pub fn init(&self, cpu_id: u32, mpidr: u64, is_bsp: bool, kernel_stack_top: u64) {
        self.self_ptr.store(self.as_ptr(), Ordering::Relaxed);
        self.cpu_id.store(cpu_id, Ordering::Relaxed);
        self.mpidr.store(mpidr, Ordering::Relaxed);
        self.is_bsp.store(is_bsp, Ordering::Relaxed);
        self.kernel_stack_top
            .store(kernel_stack_top, Ordering::Relaxed);
        self.ticks.store(0, Ordering::Relaxed);
        self.curr.store(0, Ordering::Relaxed);
        self.interrupt_depth.store(0, Ordering::Relaxed);
        self.irq_user.store(false, Ordering::Relaxed);
        self.preempt_count.store(0, Ordering::Relaxed);
        self.fpsimd_last_state
            .store(core::ptr::null_mut(), Ordering::Relaxed);
    }

    /// This CPU's address, for TPIDR_EL1 (only ever read through as
    /// `&PerCpu`, whose mutable fields are atomics)
    fn as_ptr(&self) -> *mut PerCpu {
        (&raw const *self).cast_mut()
    }

    /// Logical CPU id
    pub fn id(&self) -> u32 {
        self.cpu_id.load(Ordering::Relaxed)
    }

    /// Hardware id (Linux cpu_logical_map)
    pub fn mpidr(&self) -> u64 {
        self.mpidr.load(Ordering::Relaxed)
    }

    /// Mark this CPU as online
    pub fn set_online(&self) {
        self.is_online.store(true, Ordering::Release);
    }
}

/// Global array of per-CPU data
///
/// This is statically allocated to avoid heap allocation during early boot.
static PERCPU_ARRAY: [PerCpu; MAX_CPUS] = [const { PerCpu::uninit() }; MAX_CPUS];

/// Number of CPUs that have come online
pub static CPU_COUNT: AtomicU32 = AtomicU32::new(0);

/// Set the TPIDR_EL1 register to point to per-CPU data
///
/// # Safety
/// `addr` is 0 or this CPU's element of `PERCPU_ARRAY`:
/// `try_current_cpu` turns it into `&PerCpu`.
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

/// Read the TPIDR_EL1 register
#[inline]
pub fn read_tpidr_el1() -> u64 {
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

/// Set the TPIDR_EL0 register (user TLS pointer)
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

/// TPIDR_EL0 takes any value (Linux copy_thread, tls_set)
pub fn tpidr_ok(_val: u64) -> bool {
    true
}

/// No user GS base on arm64 (x86-64 `read_user_gsbase`)
pub fn read_user_gsbase() -> u64 {
    0
}

/// No user GS base on arm64 (x86-64 `write_user_gsbase`)
pub fn write_user_gsbase(_addr: u64) {}

/// Read the TPIDR_EL0 register (user TLS pointer)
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

/// A CPU's per-CPU data by CPU id (panics past MAX_CPUS)
pub fn get_percpu(cpu_id: u32) -> &'static PerCpu {
    &PERCPU_ARRAY[cpu_id as usize]
}

/// Try to get current CPU data (returns None if TPIDR_EL1 not set up)
#[inline]
pub fn try_current_cpu() -> Option<&'static PerCpu> {
    // Host unit tests run in user mode, where TPIDR_EL1 cannot be read
    if cfg!(test) {
        return None;
    }
    let tpidr = read_tpidr_el1();
    if tpidr == 0 {
        return None;
    }
    // SAFETY: TPIDR_EL1 is 0 or this CPU's element of the static
    // PERCPU_ARRAY (`set_tpidr_el1`), only ever shared
    unsafe { Some(&*(tpidr as *const PerCpu)) }
}

/// Initialize per-CPU data for the BSP (CPU 0)
///
/// This must be called early in boot, before any per-CPU access.
pub fn init_bsp(mpidr: u64, kernel_stack_top: u64) {
    let percpu = get_percpu(0);
    percpu.init(0, mpidr, true, kernel_stack_top);

    // SAFETY: CPU 0's element, and this is CPU 0
    unsafe { set_tpidr_el1(percpu.as_ptr() as u64) };
    crate::task::current::PERCPU_UP.store(true, Ordering::Release);

    // Mark BSP as online
    percpu.set_online();
    CPU_COUNT.store(1, Ordering::SeqCst);
    crate::mm::alloc::numa::cpu_up(0, mpidr);
}

/// Initialize per-CPU data for an AP
///
/// Called by the AP after it has set up its stack.
/// Returns the CPU ID assigned to this AP.
pub fn init_ap(mpidr: u64, kernel_stack_top: u64) -> u32 {
    // Atomically claim the next CPU ID
    let cpu_id = CPU_COUNT.fetch_add(1, Ordering::SeqCst);
    assert!((cpu_id as usize) < MAX_CPUS, "Too many CPUs");

    let percpu = get_percpu(cpu_id);
    percpu.init(cpu_id, mpidr, false, kernel_stack_top);

    // SAFETY: the element this AP just claimed
    unsafe { set_tpidr_el1(percpu.as_ptr() as u64) };

    // Mark as online
    percpu.set_online();
    crate::mm::alloc::numa::cpu_up(cpu_id, mpidr);

    cpu_id
}

/// Get the number of online CPUs
pub fn online_cpu_count() -> u32 {
    CPU_COUNT.load(Ordering::Acquire)
}

// ============================================================================
// Preemption control
// ============================================================================

/// Disable preemption on the current CPU
///
/// Increments the preempt_count. While preempt_count > 0, the scheduler
/// will not preempt this CPU even if a higher-priority task becomes runnable.
///
/// This is used by spinlocks and other critical sections that cannot be
/// interrupted by a context switch.
///
/// Must be paired with `preempt_enable()`.
#[inline]
pub fn preempt_disable() {
    if let Some(percpu) = try_current_cpu() {
        this_cpu_add(&percpu.preempt_count, 1);
        // Linux preempt_disable's barrier(): the section stays after it
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}

/// Entering an interrupt that came from user mode or not (Linux
/// set_irq_regs): recorded for the tick (`irq_from_user`); returns the
/// value of the context it interrupted, for `irq_regs_exit`
#[inline]
pub fn irq_regs_enter(user: bool) -> bool {
    // This CPU's word, interrupts off: a load and a store
    try_current_cpu().is_some_and(|p| {
        let old = p.irq_user.load(Ordering::Relaxed);
        p.irq_user.store(user, Ordering::Relaxed);
        old
    })
}

/// Leaving the interrupt: restore the interrupted context's value
#[inline]
pub fn irq_regs_exit(old: bool) {
    if let Some(p) = try_current_cpu() {
        p.irq_user.store(old, Ordering::Relaxed);
    }
}

/// Add `v` (wrapping) to this CPU's counter `c` with a plain load and
/// store (Linux arm64 __preempt_count_add: READ_ONCE, WRITE_ONCE): only
/// this CPU writes it, and an interrupt between the two that changes it
/// restores it before returning
#[inline]
pub fn this_cpu_add(c: &AtomicU32, v: u32) {
    c.store(c.load(Ordering::Relaxed).wrapping_add(v), Ordering::Relaxed);
}

/// Enable preemption on the current CPU
///
/// Decrements the preempt_count. If it reaches 0 and need_resched is set,
/// this may trigger a reschedule (depending on implementation).
///
/// Must be paired with `preempt_disable()`.
#[inline]
pub fn preempt_enable() {
    if let Some(percpu) = try_current_cpu() {
        debug_assert!(
            percpu.preempt_count.load(Ordering::Relaxed) > 0,
            "preempt_enable called with preempt_count == 0"
        );
        // Linux preempt_enable's barrier(): the section stays before it
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
        this_cpu_add(&percpu.preempt_count, u32::MAX);
        // A reschedule this enable could owe waits for the next check
        // point (interrupt exit, yield): the kernel is not preemptive
    }
}

/// Get the current preempt_count value (for debugging)
#[inline]
pub fn preempt_count() -> u32 {
    try_current_cpu()
        .map(|percpu| percpu.preempt_count.load(Ordering::Relaxed))
        .unwrap_or(0)
}

/// Add `v` to the word at `p` (Linux this_cpu_add on arm64: an atomic
/// add with no barriers): for a per-CPU word only this CPU writes; the
/// exclusive pair keeps an interrupt's own add on the word
///
/// # Safety
/// `p` is valid, aligned, and written only by this CPU (its interrupts
/// included).
#[inline(always)]
pub unsafe fn local_add_u64(p: *mut u64, v: u64) {
    // SAFETY: the caller's valid, aligned word, used only atomically
    unsafe { core::sync::atomic::AtomicU64::from_ptr(p) }.fetch_add(v, Ordering::Relaxed);
}

/// [`local_add_u64`] returning the old value (Linux
/// this_cpu_add_return)
///
/// # Safety
/// As [`local_add_u64`].
#[inline(always)]
pub unsafe fn local_xadd_u64(p: *mut u64, v: u64) -> u64 {
    // SAFETY: as local_add_u64
    unsafe { core::sync::atomic::AtomicU64::from_ptr(p) }.fetch_add(v, Ordering::Relaxed)
}
