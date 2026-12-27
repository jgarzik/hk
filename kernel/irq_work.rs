//! Lock-free per-CPU deferred IRQ callbacks (Linux `kernel/irq_work.c`,
//! `include/linux/irq_work.h`).
//!
//! Callers in any context (including under run-queue locks, `OUTPUT_LOCK`, or
//! hardirq handlers) enqueue a static [`IrqWork`] onto the local CPU's
//! lock-free LIFO list (`RAISED` or `LAZY`) without taking any lock:
//!
//! - Non-lazy work (`IrqWork::new`) is pushed onto `RAISED` and raises an
//!   architecture self-IPI (`IRQ_WORK_VECTOR` on x86-64, `SGI_IRQ_WORK` on
//!   aarch64) when transitioning the list from empty to non-empty.
//! - Lazy work (`IrqWork::new_lazy`) is pushed onto `LAZY` without an IPI and
//!   runs on the next timer tick (`irq_work::tick`, called from
//!   `time::timer::update_process_times`) or self-IPI (`irq_work::run`).
//!
//! State machine on `IrqWork.flags` (identical to Linux):
//! - `0` (free) -> `PENDING | BUSY` (`claim`): exclusively owned for enqueue.
//! - `PENDING | BUSY` -> `BUSY` (`single`, before `func`): re-claimable while
//!   `func` is running.
//! - `BUSY` -> `0` (`single`, after `func`, CAS only if not re-claimed):
//!   observed by [`IrqWork::sync`].

use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering, fence};

const PENDING: u32 = 1 << 0;
const BUSY: u32 = 1 << 1;
const CLAIMED: u32 = PENDING | BUSY;
const LAZY: u32 = 1 << 2;

/// A deferred hardirq callback (Linux `struct irq_work`).
pub struct IrqWork {
    next: AtomicPtr<IrqWork>,
    flags: AtomicU32,
    func: fn(&'static IrqWork),
}

impl IrqWork {
    /// Create a non-lazy `IrqWork` that raises a self-IPI when queued.
    #[cfg_attr(not(test), expect(dead_code, reason = "API for immediate irq_work"))]
    pub const fn new(func: fn(&'static IrqWork)) -> Self {
        Self {
            next: AtomicPtr::new(ptr::null_mut()),
            flags: AtomicU32::new(0),
            func,
        }
    }

    /// Create a lazy `IrqWork` that waits for the next timer tick (Linux
    /// `IRQ_WORK_INIT_LAZY`).
    pub const fn new_lazy(func: fn(&'static IrqWork)) -> Self {
        Self {
            next: AtomicPtr::new(ptr::null_mut()),
            flags: AtomicU32::new(LAZY),
            func,
        }
    }

    /// Claim ownership of `self` for enqueueing (Linux `irq_work_claim`).
    /// Returns `false` if already pending; the `AcqRel` `fetch_or` pairs with
    /// the `SeqCst` fence in `single()` so caller stores prior to `queue()`
    /// remain visible to `func`.
    fn claim(&self) -> bool {
        let old = self.flags.fetch_or(CLAIMED, Ordering::AcqRel);
        old & PENDING == 0
    }

    /// Enqueue `self` on the current CPU (Linux `irq_work_queue`).
    ///
    /// Lock-free and safe from any context (hardirq, spinlock held,
    /// `OUTPUT_LOCK` held). Returns `true` if `self` was newly queued, or
    /// `false` if it was already pending.
    pub fn queue(&'static self) -> bool {
        if !self.claim() {
            return false;
        }
        let _irq = crate::sync::local_irq_guard();
        let cpu = crate::cpu::this_id();
        let lazy = self.flags.load(Ordering::Relaxed) & LAZY != 0;
        let list = if lazy {
            LAZY_LIST.get(cpu)
        } else {
            RAISED_LIST.get(cpu)
        };
        if list.add(self) && !lazy {
            #[cfg(not(test))]
            crate::arch::ipi::send_irq_work_self();
        }
        true
    }

    /// Wait until any queued or in-progress execution of `self` completes
    /// (`BUSY` clear; Linux `irq_work_sync`).
    ///
    /// Must be called with interrupts enabled once SMP is running.
    pub fn sync(&self) {
        #[cfg(not(test))]
        {
            if crate::sync::irqs_disabled() {
                // Early single-CPU boot before interrupts are enabled: no
                // remote CPU can be executing `self`, and a pending entry on
                // CPU 0 has not started its callback yet.
                debug_assert!(crate::cpu::num_online_cpus() <= 1);
                return;
            }
            while self.flags.load(Ordering::Acquire) & BUSY != 0 {
                core::hint::spin_loop();
            }
        }
        #[cfg(test)]
        {
            // Host unit tests have no background tick thread to drain queued
            // LAZY items; spin only if a callback is actively executing
            // (`BUSY` set and `PENDING` cleared).
            while self.flags.load(Ordering::Acquire) & (PENDING | BUSY) == BUSY {
                core::hint::spin_loop();
            }
        }
    }
}

/// Lock-free MPSC LIFO singly linked list (Linux `struct llist_head`).
struct LList {
    first: AtomicPtr<IrqWork>,
}

impl LList {
    const fn new() -> Self {
        Self {
            first: AtomicPtr::new(ptr::null_mut()),
        }
    }

    fn is_empty(&self) -> bool {
        self.first.load(Ordering::Relaxed).is_null()
    }

    /// Push `node` onto the list head. Returns `true` if the list was empty.
    fn add(&self, node: &'static IrqWork) -> bool {
        let ptr = ptr::from_ref(node).cast_mut();
        let mut first = self.first.load(Ordering::Relaxed);
        loop {
            node.next.store(first, Ordering::Relaxed);
            match self
                .first
                .compare_exchange_weak(first, ptr, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => return first.is_null(),
                Err(cur) => first = cur,
            }
        }
    }

    /// Detach and return the entire list head (Linux `llist_del_all`).
    fn del_all(&self) -> *mut IrqWork {
        self.first.swap(ptr::null_mut(), Ordering::AcqRel)
    }
}

crate::percpu! {
    /// Immediate (self-IPI) `irq_work` list per CPU (Linux `raised_list`).
    static RAISED_LIST: LList = LList::new();
}

crate::percpu! {
    /// Tick-deferred (lazy) `irq_work` list per CPU (Linux `lazy_list`).
    static LAZY_LIST: LList = LList::new();
}

/// Execute one claimed `IrqWork` item (Linux `irq_work_single`).
fn single(work: &'static IrqWork) {
    // Clear PENDING first (we own it exclusively while detached). After the
    // full fence, another caller may claim and re-queue `work` concurrently
    // while `func` runs; BUSY remains set until `func` returns.
    let flags = work.flags.fetch_and(!PENDING, Ordering::Relaxed) & !PENDING;
    fence(Ordering::SeqCst);

    (work.func)(work);

    // Clear BUSY only if nobody re-claimed `work` during `func`.
    let _ = work
        .flags
        .compare_exchange(flags, flags & !BUSY, Ordering::Release, Ordering::Relaxed);
}

/// Drain every `IrqWork` currently on `list` (Linux `irq_work_run_list`).
fn run_list(list: &LList) {
    if list.is_empty() {
        return;
    }
    let mut cur = list.del_all();
    while !cur.is_null() {
        // SAFETY: Every pointer pushed via `IrqWork::queue` came from a
        // `&'static IrqWork` whose `PENDING` bit is held exclusively until
        // `single` clears it. Load `next` BEFORE `single` clears `PENDING` so
        // a concurrent re-enqueue cannot overwrite `cur.next` before we step.
        let (work, next) = unsafe {
            let w: &'static IrqWork = &*cur;
            let n = w.next.load(Ordering::Relaxed);
            (w, n)
        };
        single(work);
        cur = next;
    }
}

/// Self-IPI handler (interrupts off, hardirq context): drain both `RAISED`
/// and `LAZY` lists on this CPU (Linux `irq_work_run`).
pub fn run() {
    let cpu = crate::cpu::this_id();
    run_list(RAISED_LIST.get(cpu));
    run_list(LAZY_LIST.get(cpu));
}

/// Timer-tick handler (interrupts off, hardirq context): drain `RAISED_LIST`
/// (any early-boot items queued before IPIs came up) and `LAZY_LIST` on this
/// CPU (Linux `irq_work_tick`).
pub fn tick() {
    let cpu = crate::cpu::this_id();
    run_list(RAISED_LIST.get(cpu));
    run_list(LAZY_LIST.get(cpu));
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicUsize;

    /// Serialize tests that share CPU 0's per-CPU `RAISED`/`LAZY` lists.
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Duplicate `queue()` calls while pending coalesce to a single callback
    /// invocation, and the work becomes free again afterwards.
    #[test]
    fn claim_dedup_and_tick_drain() {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        static WORK: IrqWork = IrqWork::new_lazy(|_| {
            CALLS.fetch_add(1, Ordering::Relaxed);
        });

        let _g = TEST_LOCK.lock().unwrap();
        CALLS.store(0, Ordering::Relaxed);

        assert!(WORK.queue());
        assert!(!WORK.queue());
        assert_eq!(WORK.flags.load(Ordering::Relaxed) & CLAIMED, CLAIMED);

        tick();
        assert_eq!(CALLS.load(Ordering::Relaxed), 1);
        assert_eq!(WORK.flags.load(Ordering::Relaxed) & CLAIMED, 0);

        // Can be queued again after completion.
        assert!(WORK.queue());
        tick();
        assert_eq!(CALLS.load(Ordering::Relaxed), 2);
    }

    /// Re-queueing an `IrqWork` from inside its own callback keeps `BUSY` set
    /// and runs it again on the next drain without losing the re-enqueue.
    #[test]
    fn requeue_from_callback_preserves_busy() {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        static WORK: IrqWork = IrqWork::new(|w| {
            if CALLS.fetch_add(1, Ordering::Relaxed) == 0 {
                assert!(w.queue());
            }
        });

        let _g = TEST_LOCK.lock().unwrap();
        CALLS.store(0, Ordering::Relaxed);

        assert!(WORK.queue());
        run();
        assert_eq!(CALLS.load(Ordering::Relaxed), 1);
        // Re-queued during the first callback, so PENDING | BUSY remain set.
        assert_eq!(WORK.flags.load(Ordering::Relaxed) & CLAIMED, CLAIMED);

        run();
        assert_eq!(CALLS.load(Ordering::Relaxed), 2);
        assert_eq!(WORK.flags.load(Ordering::Relaxed) & CLAIMED, 0);
    }

    /// Multiple queued items on both `RAISED` and `LAZY` drain completely on
    /// `run()` and `tick()`.
    #[test]
    fn multiple_items_drain_completely() {
        static BITS: AtomicUsize = AtomicUsize::new(0);
        static W_RAISED: IrqWork = IrqWork::new(|_| {
            BITS.fetch_or(1 << 0, Ordering::Relaxed);
        });
        static W_LAZY_A: IrqWork = IrqWork::new_lazy(|_| {
            BITS.fetch_or(1 << 1, Ordering::Relaxed);
        });
        static W_LAZY_B: IrqWork = IrqWork::new_lazy(|_| {
            BITS.fetch_or(1 << 2, Ordering::Relaxed);
        });

        let _g = TEST_LOCK.lock().unwrap();
        BITS.store(0, Ordering::Relaxed);

        assert!(W_RAISED.queue());
        assert!(W_LAZY_A.queue());
        assert!(W_LAZY_B.queue());
        run();
        assert_eq!(BITS.load(Ordering::Relaxed), 0b111);
        W_RAISED.sync();
        W_LAZY_A.sync();
        W_LAZY_B.sync();
    }
}
