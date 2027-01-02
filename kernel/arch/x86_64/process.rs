//! x86-64 thread state syscalls: arch_prctl (Linux
//! arch/x86/kernel/process_64.c), iopl and ioperm (ioport.c); the arch
//! thread state hooks

use super::cpu::{CR4_TSD, read_cr4, write_cr4};
use super::fpu::{self, FpuArea};
use super::percpu::{
    self, ARCH_GET_CPUID, ARCH_GET_FS, ARCH_GET_GS, ARCH_SET_CPUID, ARCH_SET_FS, ARCH_SET_GS,
    read_fs_base, write_fs_base,
};
use crate::task::current::current;
use crate::uaccess::UserPtr;
use crate::util::error::{KernelError, KernelResult};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

/// Toggle `CR4.TSD` on this CPU to enforce `prctl(PR_SET_TSC, PR_TSC_SIGSEGV)`.
fn write_cr4_tsd(disable: bool) {
    let others = read_cr4() & !CR4_TSD;
    let tsd = if disable { CR4_TSD } else { 0 };
    // SAFETY: updating only `CR4.TSD` (bit 2) toggles Ring 3 access to
    // `rdtsc`/`rdtscp` without affecting kernel execution or paging.
    unsafe { write_cr4(others | tsd) };
}

/// Apply `PR_SET_TSC` mode to the current task and CPU (`CR4.TSD`).
pub fn set_tsc_mode(sigsegv: bool) {
    let _irq = crate::sync::local_irq_guard();
    let me = current();
    let prev = me.thread.tsc_disabled();
    if prev != sigsegv {
        me.thread.set_tsc_disabled(sigsegv);
        write_cr4_tsd(sigsegv);
    }
}

/// arch_prctl(code, addr): architecture-specific thread state
///
/// Controls architecture-specific thread state. On x86_64, this is used
/// primarily for setting the FS and GS base registers for thread-local storage.
///
/// Supported operations:
/// - ARCH_SET_FS (0x1002): Set FS base address (user TLS pointer)
/// - ARCH_GET_FS (0x1003): Get FS base address
/// - ARCH_SET_GS (0x1001): Set the user GS base
/// - ARCH_GET_GS (0x1004): Get the user GS base
/// - ARCH_GET_CPUID (0x1011): Returns 1 (CPUID enabled; no faulting support)
/// - ARCH_SET_CPUID (0x1012): -ENODEV (CPUID faulting not supported)
///
/// Returns 0 on success, negative errno on error.
pub fn sys_arch_prctl(code: i32, addr: u64) -> KernelResult<i64> {
    // addr is a value for the SET codes, a u64 * for the GET ones
    let out = UserPtr::<u64>::new(addr);

    match code {
        ARCH_SET_FS => {
            // Set FS base - user TLS pointer
            if !percpu::fs_base_ok(addr) {
                return Err(KernelError::NotPermitted);
            }
            percpu::load_user_fs_null();
            current().thread.set_fsbase(addr);
            write_fs_base(addr);
            Ok(0)
        }
        ARCH_GET_FS => {
            // Get FS base - return via user pointer
            // The live register (user code may have changed it)
            let tls = read_fs_base();

            out.write(&tls)?;
            Ok(0)
        }
        // CPUID faulting is not supported, so CPUID is always enabled.
        // Matches Linux on CPUs without X86_FEATURE_CPUID_FAULT
        // (arch/x86/kernel/process.c get_cpuid_mode/set_cpuid_mode).
        ARCH_GET_CPUID => Ok(1),
        ARCH_SET_CPUID => Err(KernelError::NoDevice),
        ARCH_SET_GS => {
            // The user GS base (the kernel's per-CPU base is swapped in
            // on entry): null selector, then the base, like Linux
            // do_arch_prctl_64
            if !percpu::fs_base_ok(addr) {
                return Err(KernelError::NotPermitted);
            }
            percpu::load_user_gs_null();
            percpu::write_user_gsbase(addr);
            current().thread.set_gsbase(addr);
            Ok(0)
        }
        ARCH_GET_GS => {
            // The live user base (`mov gs` may have changed it)
            let gs = percpu::read_user_gsbase();
            out.write(&gs)?;
            Ok(0)
        }
        _ => Err(KernelError::InvalidArgument),
    }
}

/// iopl(level): set the calling thread's I/O privilege level, 0 to 3
/// (3: every I/O port); EINVAL above 3
///
/// Lowering the level is always allowed; raising it needs CAP_SYS_RAWIO
/// (EPERM). The level is emulated: kept per task and used for the
/// kernel's permission checks, never loaded into the CPU's IOPL.
pub fn sys_iopl(level: u32) -> KernelResult<()> {
    use crate::task::{CAP_SYS_RAWIO, capable};

    if level > 3 {
        return Err(KernelError::InvalidArgument);
    }

    let old = iopl_emul();
    if level == u32::from(old) {
        return Ok(());
    }

    // Lowering privilege is always allowed
    if level < u32::from(old) {
        set_iopl_emul(level as u8);
        return Ok(());
    }

    // Raising privilege requires CAP_SYS_RAWIO
    if !capable(CAP_SYS_RAWIO) {
        return Err(KernelError::NotPermitted);
    }

    set_iopl_emul(level as u8);
    Ok(())
}

/// ioperm(from, num, turn_on): per-port I/O permissions. ENOSYS: there
/// are no per-task I/O bitmaps in the TSS; iopl(3) gives access to
/// every port.
pub fn sys_ioperm(_from: u64, _num: u64, _turn_on: i32) -> KernelResult<()> {
    Err(KernelError::NotImplemented)
}

/// The current task's emulated IOPL, 0-3 (3: every I/O port)
fn iopl_emul() -> u8 {
    current().thread.iopl_emul()
}

/// Set the current task's emulated IOPL (0-3; the caller checks the
/// privilege)
fn set_iopl_emul(level: u8) {
    current().thread.set_iopl_emul(level);
}

/// A task's arch thread state (Linux `struct thread_struct`): x86-64
/// emulated I/O privilege level (`iopl(2)`, Linux `thread.iopl_emul`),
/// user FS/GS bases (`thread.fsbase`, `thread.gsbase`), `PR_SET_TSC` state,
/// and saved user FP/SIMD state (`thread.fpu`).
///
/// # Invariants
/// `fpu` is only mutated by the owning task while it is running (under IRQs
/// off in [`thread_switch`] or [`flush_thread`]), by its creator before it
/// first runs ([`dup_thread`]), or by a tracer while the task is stopped off
/// every CPU (`ptrace::with_stopped_regs`).
pub struct ThreadStruct {
    /// Emulated I/O privilege level (0-3; 3 = full I/O port access).
    /// Written only by the task itself (`sys_iopl`) or its creator
    /// before it first runs (`dup_thread`).
    iopl_emul: AtomicU8,
    /// User FS base / TLS register (`ARCH_SET_FS`, `CLONE_SETTLS`,
    /// `wrfsbase`), saved on switch-out and loaded on switch-in.
    fsbase: AtomicU64,
    /// User GS base (`ARCH_SET_GS`, `mov gs`), saved on switch-out and
    /// loaded on switch-in; inherited across fork, cleared on exec.
    gsbase: AtomicU64,
    /// `prctl(PR_SET_TSC, PR_TSC_SIGSEGV)` active (`CR4.TSD` set while running).
    tsc_disabled: AtomicBool,
    /// Saved user FP/SIMD registers (64-byte aligned FXSAVE/XSAVE image).
    fpu: UnsafeCell<FpuArea>,
}

// SAFETY: atomic fields are thread-safe; `fpu` is accessed exclusively per the
// type invariant above (never concurrently by two CPUs).
unsafe impl Sync for ThreadStruct {}

impl Default for ThreadStruct {
    fn default() -> Self {
        Self::new()
    }
}

impl ThreadStruct {
    /// A new task's
    pub const fn new() -> Self {
        Self {
            iopl_emul: AtomicU8::new(0),
            fsbase: AtomicU64::new(0),
            gsbase: AtomicU64::new(0),
            tsc_disabled: AtomicBool::new(false),
            fpu: UnsafeCell::new(FpuArea::init()),
        }
    }

    /// Raw pointer to the task's saved FP/SIMD area.
    #[inline]
    pub(super) fn fpu_ptr(&self) -> *mut FpuArea {
        self.fpu.get()
    }

    /// Emulated I/O privilege level (0-3)
    #[inline]
    fn iopl_emul(&self) -> u8 {
        self.iopl_emul.load(Ordering::Relaxed)
    }

    /// Set emulated I/O privilege level (0-3)
    #[inline]
    fn set_iopl_emul(&self, level: u8) {
        self.iopl_emul.store(level, Ordering::Relaxed);
    }

    /// Saved user FS base (TLS pointer).
    #[inline]
    pub fn fsbase(&self) -> u64 {
        self.fsbase.load(Ordering::Relaxed)
    }

    /// Update saved user FS base.
    #[inline]
    pub fn set_fsbase(&self, base: u64) {
        self.fsbase.store(base, Ordering::Relaxed);
    }

    /// Saved user GS base.
    #[inline]
    pub fn gsbase(&self) -> u64 {
        self.gsbase.load(Ordering::Relaxed)
    }

    /// Update saved user GS base.
    #[inline]
    pub fn set_gsbase(&self, base: u64) {
        self.gsbase.store(base, Ordering::Relaxed);
    }

    /// True if `CR4.TSD` must be set while this task runs (`PR_TSC_SIGSEGV`).
    #[inline]
    pub fn tsc_disabled(&self) -> bool {
        self.tsc_disabled.load(Ordering::Relaxed)
    }

    /// Set whether `CR4.TSD` is enabled for this task.
    #[inline]
    pub fn set_tsc_disabled(&self, disabled: bool) {
        self.tsc_disabled.store(disabled, Ordering::Relaxed);
    }
}

/// The arch part of a context switch (Linux `__switch_to`): save the
/// outgoing user task's live FS/GS bases and FP/SIMD state, load `next`'s,
/// and update `CR4.TSD` if the `PR_SET_TSC` mode differs. Kernel threads
/// (`pf::KTHREAD`) have no user FP state and skip save/restore.
///
/// # Safety
/// Interrupts are off, `current` is the outgoing task, and the switch to
/// `next` (not running) follows on this CPU.
pub unsafe fn thread_switch(next: &crate::task::Task) {
    let prev = current();
    if !prev.has_flag(crate::task::pf::KTHREAD) {
        prev.thread.set_fsbase(read_fs_base());
        prev.thread.set_gsbase(percpu::read_user_gsbase());
        // SAFETY: interrupts are off and `prev` is the running outgoing task
        // (`ThreadStruct` invariant); `fpu` is 64-byte aligned.
        unsafe { fpu::save_raw(prev.thread.fpu_ptr()) };
    }
    write_fs_base(next.thread.fsbase());
    percpu::write_user_gsbase(next.thread.gsbase());
    if !next.has_flag(crate::task::pf::KTHREAD) {
        // SAFETY: interrupts are off and `next` is not running yet
        // (`ThreadStruct` invariant); `fpu` holds a valid 64-byte aligned image.
        unsafe { fpu::restore_raw(next.thread.fpu_ptr()) };
    }
    let prev_tsd = prev.thread.tsc_disabled();
    let next_tsd = next.thread.tsc_disabled();
    if prev_tsd != next_tsd {
        write_cr4_tsd(next_tsd);
    }
}

/// A fork/clone child's thread state: inherit `iopl_emul`, user FS base
/// (or set it from `CLONE_SETTLS`), user GS base, `PR_SET_TSC` mode, and
/// live user FP/SIMD registers into `child.thread.fpu`.
///
/// # Safety
/// `child` was made by the running task and has not run.
pub unsafe fn dup_thread(child: &crate::task::Task, tls: Option<u64>) -> KernelResult<()> {
    let fsbase = match tls {
        Some(addr) => {
            if !percpu::fs_base_ok(addr) {
                return Err(KernelError::NotPermitted);
            }
            addr
        }
        None => read_fs_base(),
    };
    let me = current();
    child.thread.set_fsbase(fsbase);
    child.thread.set_gsbase(percpu::read_user_gsbase());
    child.thread.set_iopl_emul(me.thread.iopl_emul());
    child.thread.set_tsc_disabled(me.thread.tsc_disabled());
    // SAFETY: `child` has not run yet, so its `fpu` slot is exclusively
    // owned by the creator (`ThreadStruct` invariant) and 64-byte aligned.
    unsafe { fpu::save_raw(child.thread.fpu_ptr()) };
    Ok(())
}

/// A new program image's thread state (Linux `flush_thread` /
/// `start_thread_common`): clear user FS/GS bases and reset FP/SIMD state.
pub fn flush_thread() {
    let _irq = crate::sync::local_irq_guard();
    let me = current();
    me.thread.set_fsbase(0);
    me.thread.set_gsbase(0);
    percpu::load_user_fs_null();
    write_fs_base(0);
    percpu::load_user_gs_null();
    percpu::write_user_gsbase(0);
    // SAFETY: interrupts are off and `me` is the running task (`ThreadStruct`
    // invariant).
    unsafe { *me.thread.fpu_ptr() = FpuArea::init() };
    fpu::load_init_state();
}

/// Thread flags of the arch work on the way to user mode: none
pub const EXIT_WORK: u32 = 0;

/// The arch work on the way to user mode: none
pub fn exit_to_user_mode_work(_work: u32) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thread_struct_defaults_and_accessors() {
        let ts = ThreadStruct::new();
        assert_eq!(ts.iopl_emul(), 0);
        assert_eq!(ts.fsbase(), 0);
        assert_eq!(ts.gsbase(), 0);

        ts.set_iopl_emul(3);
        ts.set_fsbase(0x1234_5678);
        ts.set_gsbase(0x9abc_def0);
        assert_eq!(ts.iopl_emul(), 3);
        assert_eq!(ts.fsbase(), 0x1234_5678);
        assert_eq!(ts.gsbase(), 0x9abc_def0);

        assert!(percpu::fs_base_ok(0));
        assert!(percpu::fs_base_ok(
            crate::arch::x86_64::paging::TASK_SIZE - 1
        ));
        assert!(!percpu::fs_base_ok(crate::arch::x86_64::paging::TASK_SIZE));
        assert!(!percpu::fs_base_ok(u64::MAX));
    }
}
