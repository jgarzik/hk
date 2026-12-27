//! Kernel threads (subset of Linux kernel/kthread.c)
//!
//! ```ignore
//! let k = kthread_run("worker", Some(1), || {
//!     while !kthread_should_stop() {
//!         WQ.wait_event(|| work_ready() || kthread_should_stop());
//!         if kthread_should_park() { kthread_parkme(); }
//!         // ...
//!     }
//! })?; // bound to CPU 1
//! kthread_stop(&k); // waits for exit
//! ```
//!
//! Kernel threads run in kernel mode only, with pid 0 (user pids are
//! unaffected), the kernel page table and no user resources. A thread is
//! bound to one CPU for its life (its `cpus_mask` holds only that CPU,
//! so wakeups never place it elsewhere; Linux kthread_bind).
//!
//! ## Locking
//!
//! A thread finds its control block through its task (`Task.kthread`, a
//! spin leaf; Linux task->worker_private and to_kthread), set before its
//! first wakeup and taken when it exits. Stop/park requests are
//! atomics plus a direct `try_to_wake_up`; requesters wait on the control
//! block's `WaitQueue` for the thread to acknowledge.

use crate::util::kalloc::{try_arc, try_box};
use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::sync::waitqueue::WaitQueue;
use crate::task::Tid;
use crate::task::current::current_tid;
use crate::task::fork::spawn_kthread;
use crate::task::sched::KthreadClass;
use crate::task::sched::{
    SleepState, WakeMode, cpu_has_scheduler, schedule, set_current_state, try_to_wake_up,
};
use crate::task::tasklist::TaskRef;
use crate::util::error::KernelError;

/// Kernel thread control block (Linux struct kthread)
pub struct KThread {
    /// The thread (set before it first runs)
    task: spin::Once<TaskRef>,
    func: crate::sync::Spinlock<Option<Box<dyn FnOnce() + Send>>>,
    should_stop: AtomicBool,
    should_park: AtomicBool,
    parked: AtomicBool,
    exited: AtomicBool,
    /// Stop/park requesters wait here for `parked` / `exited`
    ack: WaitQueue,
}

impl KThread {
    /// Task id of the thread
    pub fn tid(&self) -> Tid {
        self.task.get().map_or(0, |t| t.tid())
    }

    fn wake(&self) {
        if let Some(t) = self.task.get() {
            try_to_wake_up(t, WakeMode::Any);
        }
    }
}

/// Round-robin cursor for unbound threads
static NEXT_CPU: AtomicU32 = AtomicU32::new(0);

/// Control block of the current task, if it is a kthread
pub fn current_kthread() -> Option<Arc<KThread>> {
    crate::task::current::current().kthread.lock().clone()
}

/// Create and start a kernel thread running `func`.
///
/// `cpu`: bind to that CPU, or `None` to pick one round-robin among CPUs
/// that run a scheduler. Returns the control block for stop/park.
pub fn kthread_run(
    name: &str,
    cpu: Option<u32>,
    func: impl FnOnce() + Send + 'static,
) -> Result<Arc<KThread>, KernelError> {
    kthread_run_class(name, cpu, KthreadClass::Normal, func)
}

/// [`kthread_run`] with an explicit kernel thread scheduling class
pub fn kthread_run_class(
    name: &str,
    cpu: Option<u32>,
    class: KthreadClass,
    func: impl FnOnce() + Send + 'static,
) -> Result<Arc<KThread>, KernelError> {
    let cpu = match cpu {
        Some(c) if cpu_has_scheduler(c) => c,
        Some(_) => return Err(KernelError::InvalidArgument),
        None => pick_cpu(),
    };
    let boxed: Box<dyn FnOnce() + Send> = try_box(func)?;
    let k = try_arc(KThread {
        task: spin::Once::new(),
        func: crate::sync::Spinlock::new(Some(boxed)),
        should_stop: AtomicBool::new(false),
        should_park: AtomicBool::new(false),
        parked: AtomicBool::new(false),
        exited: AtomicBool::new(false),
        ack: WaitQueue::new(),
    })?;
    // The task is created asleep: register it before it can look itself up
    let task = spawn_kthread(cpu, name, kthread_entry as *const () as usize, class)?;
    // Found by the thread itself through its task (Linux to_kthread)
    *task.kthread.lock() = Some(k.clone());
    k.task.call_once(|| task);
    k.wake();
    Ok(k)
}

/// CPU for a thread created without one: round-robin over the CPUs
/// that schedule (it stays bound to it)
fn pick_cpu() -> u32 {
    let ncpu = crate::cpu::num_online_cpus();
    for _ in 0..ncpu {
        // One fetch_add: racing creators get different CPUs (a load
        // then store handed several the same one)
        let c = NEXT_CPU.fetch_add(1, Ordering::Relaxed) % ncpu;
        if cpu_has_scheduler(c) {
            return c;
        }
    }
    0
}

/// First code run by every kernel thread
extern "C" fn kthread_entry() -> ! {
    use crate::arch::{CpuOps, CurrentArch};
    // The switch that started us left interrupts disabled
    CurrentArch::enable_interrupts();

    if let Some(k) = current_kthread() {
        let func = k.func.lock().take();
        if let Some(f) = func {
            f();
        }
        k.exited.store(true, Ordering::Release);
        k.ack.wake_all();
    }
    kthread_exit()
}

/// Terminate the current kernel thread (nobody reaps kernel threads, so the
/// task leaves the task table at once; its stack is freed once the CPU
/// has switched away)
fn kthread_exit() -> ! {
    let tid = current_tid();
    // Its control block goes (others hold their own references)
    let k = crate::task::current::current().kthread.lock().take();
    drop(k);
    // Dropped after TASKLIST (nothing is released under it)
    let me = crate::task::tasklist::TASKLIST.write().remove(tid);
    drop(me);
    crate::task::exit::exit_current(None)
}

/// True once `kthread_stop` was called on the current thread
pub fn kthread_should_stop() -> bool {
    current_kthread().is_some_and(|k| k.should_stop.load(Ordering::Acquire))
}

/// True while a park is requested for the current thread
pub fn kthread_should_park() -> bool {
    current_kthread().is_some_and(|k| k.should_park.load(Ordering::Acquire))
}

/// Park the current thread until `kthread_unpark` (or `kthread_stop`)
pub fn kthread_parkme() {
    let Some(k) = current_kthread() else { return };
    loop {
        set_current_state(SleepState::Uninterruptible);
        if !k.should_park.load(Ordering::Acquire) || k.should_stop.load(Ordering::Acquire) {
            break;
        }
        if !k.parked.swap(true, Ordering::AcqRel) {
            k.ack.wake_all();
        }
        schedule();
    }
    set_current_state(SleepState::Running);
    k.parked.store(false, Ordering::Release);
}

/// Ask `k` to park and wait until it has (it must call `kthread_parkme`)
pub fn kthread_park(k: &KThread) {
    k.should_park.store(true, Ordering::Release);
    k.wake();
    k.ack
        .wait_event(|| k.parked.load(Ordering::Acquire) || k.exited.load(Ordering::Acquire));
}

/// Let a parked thread continue (Linux `__kthread_unpark`): clear `parked`
/// before waking so an immediate subsequent `kthread_park` cannot observe
/// stale `parked == true`.
pub fn kthread_unpark(k: &KThread) {
    k.parked.store(false, Ordering::Release);
    k.should_park.store(false, Ordering::Release);
    k.wake();
}

/// Ask `k` to stop and wait for its function to return
pub fn kthread_stop(k: &KThread) {
    k.should_stop.store(true, Ordering::Release);
    k.should_park.store(false, Ordering::Release);
    k.wake();
    k.ack.wait_event(|| k.exited.load(Ordering::Acquire));
}
