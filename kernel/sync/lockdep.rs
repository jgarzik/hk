//! Lockdep (feature `lockdep`; Linux lockdep / might_sleep)
//!
//! Checks, reported once each as `LOCKDEP:FAIL ...` on the console (the
//! boot tests fail on it):
//! - sleeping in atomic context: `might_sleep()` (sleeping locks,
//!   `schedule`, wait queues, socket waits, user copies) with a tracked
//!   spin lock held, a raised preempt count, interrupt context, or
//!   interrupts disabled;
//! - lock order & transitive cycles: classes (source location of a lock's
//!   `new()`, or per-site module key, plus optional nesting subclass) form
//!   directed A -> B edges when B is taken while A is held across spin,
//!   IRQ-safe spin, and per-task sleeping locks (`Mutex`, `RwSem`,
//!   `SockLock`). On every newly observed edge A -> B, a BFS checks
//!   whether A is already reachable from B and reports the full cycle;
//! - recursive acquisition of the same lock instance (spin, IRQ-safe spin,
//!   queued rwlock recursive read, or sleeping lock);
//! - a non-IRQ-safe spin lock taken in interrupt context;
//! - interrupts enabled with an `IrqSpinlock`/`IrqRwLock` held (guard
//!   released out of nesting order, or `local_irq_restore` enabling IRQs);
//! - a heap allocation in atomic context with no GFP named (`might_alloc`),
//!   once per site, attributed to the exact innermost atomic lock.
//!
//! State:
//! - per-CPU stack of held atomic locks (`Spinlock`, `SpinRwLock`,
//!   `IrqSpinlock`, `IrqRwLock`), updated with interrupts masked;
//! - per-`Task` stack of held sleeping locks (`sync::Mutex`, `sync::RwSem`,
//!   `SockLock`);
//! - global fixed-size adjacency-list graph under an untracked raw IRQ
//!   spinlock (`RawIrqLock`). Nothing allocates. Without the `lockdep`
//!   feature every hook is an empty inline function and `Class`/`SleepStack`
//!   are zero-sized.

#[cfg(feature = "lockdep")]
pub use imp::{
    acquire, irq_enter, irq_exit, irqs_off, irqs_on, irqsafe_acquire, irqsafe_release, might_alloc,
    might_sleep, rcu_lock, rcu_unlock, release, sleep_check, sleep_push, sleep_release, summary,
};

/// Where a lock or interrupt state was taken
pub type Loc = &'static core::panic::Location<'static>;

/// Lockdep class identifier (zero-sized without `feature = "lockdep"`).
#[cfg(feature = "lockdep")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Class {
    /// Kernel lock created at `Loc` (`#[track_caller]`).
    Kernel(Loc),
    /// Out-of-tree `.ko` module lock keyed by a hash of its creation site
    /// and class ID (never borrows `.ko` `.rodata` across `rmmod`).
    Module(u64),
    /// Named dynamic class (e.g. per-bus/class/depth `Device.lock`).
    Named(&'static str, u64),
}

#[cfg(not(feature = "lockdep"))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Class;

impl Class {
    /// Construct a lock class from the caller's source location.
    #[track_caller]
    #[inline(always)]
    pub const fn caller() -> Self {
        #[cfg(feature = "lockdep")]
        return Self::Kernel(core::panic::Location::caller());
        #[cfg(not(feature = "lockdep"))]
        Self
    }

    /// Construct a lock class for a `.ko` module lock from its unique key.
    #[inline(always)]
    pub const fn from_module(key: u64) -> Self {
        #[cfg(feature = "lockdep")]
        return Self::Module(key);
        #[cfg(not(feature = "lockdep"))]
        {
            let _ = key;
            Self
        }
    }

    /// Construct a named dynamic lock class (e.g. `Device.lock` keyed by
    /// bus/class and hierarchy depth).
    #[inline(always)]
    pub const fn from_named(name: &'static str, key: u64) -> Self {
        #[cfg(feature = "lockdep")]
        return Self::Named(name, key);
        #[cfg(not(feature = "lockdep"))]
        {
            let _ = (name, key);
            Self
        }
    }
}

#[cfg(feature = "lockdep")]
impl core::fmt::Display for Class {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Self::Kernel(l) => write!(f, "{}", l),
            Self::Module(k) => write!(f, "mod:{:#018x}", k),
            Self::Named(n, k) => write!(f, "{}:{}", n, k),
        }
    }
}

#[cfg(feature = "lockdep")]
pub use imp::SleepStack;

/// Per-task held sleeping-lock stack (zero-sized without `feature = "lockdep"`).
#[cfg(not(feature = "lockdep"))]
pub struct SleepStack;

#[cfg(not(feature = "lockdep"))]
impl SleepStack {
    pub const fn new() -> Self {
        Self
    }
}

/// Interrupt handler entry/exit (no-ops without `lockdep`)
#[cfg(not(feature = "lockdep"))]
#[inline(always)]
pub fn irq_enter() {}

#[cfg(not(feature = "lockdep"))]
#[inline(always)]
pub fn irq_exit() {}

/// A tracked spinlock that leaves interrupts alone was taken /
/// released (no-ops without `lockdep`)
#[cfg(not(feature = "lockdep"))]
#[inline(always)]
pub fn acquire(_id: usize, _class: Class, _at: Loc, _check: bool) {}

#[cfg(not(feature = "lockdep"))]
#[inline(always)]
pub fn release(_id: usize) {}

/// An `IrqSpinlock`/`IrqRwLock` was taken / released (no-ops without `lockdep`)
#[cfg(not(feature = "lockdep"))]
#[inline(always)]
pub fn irqsafe_acquire(_id: usize, _class: Class, _at: Loc, _check: bool) {}

#[cfg(not(feature = "lockdep"))]
#[inline(always)]
pub fn irqsafe_release(_id: usize, _enables: bool) {}

/// Sleeping-lock hooks (no-ops without `lockdep`)
#[cfg(not(feature = "lockdep"))]
#[inline(always)]
pub fn sleep_check(_id: usize, _class: Class, _subclass: u8, _at: Loc) {}

#[cfg(not(feature = "lockdep"))]
#[inline(always)]
pub fn sleep_push(_id: usize, _class: Class, _subclass: u8, _at: Loc) {}

#[cfg(not(feature = "lockdep"))]
#[inline(always)]
pub fn sleep_release(_id: usize) {}

/// `local_irq_save` at `at` turned interrupts off / a restore turned
/// them back on (no-ops without `lockdep`)
#[cfg(not(feature = "lockdep"))]
#[inline(always)]
pub fn irqs_off(_at: Loc) {}

#[cfg(not(feature = "lockdep"))]
#[inline(always)]
pub fn irqs_on() {}

/// An RCU read-side section was entered at `at` / left (no-ops without
/// `lockdep`)
#[cfg(not(feature = "lockdep"))]
#[inline(always)]
pub fn rcu_lock(_at: Loc) {}

#[cfg(not(feature = "lockdep"))]
#[inline(always)]
pub fn rcu_unlock() {}

/// The heap is about to allocate `size` bytes: in atomic context it
/// must have named a GFP (Linux might_alloc -> might_sleep_if, built
/// with CONFIG_DEBUG_ATOMIC_SLEEP).
#[cfg(not(feature = "lockdep"))]
#[inline(always)]
pub fn might_alloc(size: usize, align: usize) {
    #[cfg(not(test))]
    {
        if crate::arch::preempt_count() == 0 && !crate::sync::irqs_disabled() {
            return;
        }
        if crate::sync::in_interrupt()
            || crate::util::kalloc::named_gfp().is_some()
            || !crate::system_state::checks_apply()
            || !crate::task::sched::can_sleep()
            || crate::task::current::current().has_flag(crate::task::pf::MEMALLOC)
        {
            return;
        }
        crate::sync::might_alloc_fail(size, align);
    }
    #[cfg(test)]
    let _ = (size, align);
}

#[cfg(feature = "lockdep")]
mod imp {
    use core::cell::{Cell, UnsafeCell};
    use core::ops::{Deref, DerefMut};
    use core::panic::Location;
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    use super::{Class, Loc};
    use crate::sync::irqflags::{self, Raw};
    use crate::sync::qspinlock::QSpinLock;
    use crate::util::bitmap;
    use crate::util::hash::{GOLDEN_RATIO_64, hash_64};
    use hk_abi::hash::{FNV1A_64_INIT, fnv1a_64};

    /// Held atomic locks per CPU
    const DEPTH: usize = 32;
    /// Held sleeping locks per task
    const SLEEP_DEPTH: usize = 24;
    /// Distinct lock classes tracked in the global graph
    const MAX_CLASSES: usize = 2048;
    const CLASS_HT_BITS: u32 = 12;
    const CLASS_HT: usize = 1 << CLASS_HT_BITS;
    /// Distinct directed order edges tracked in the global graph
    const MAX_EDGES: usize = 8192;
    const EDGE_HT_BITS: u32 = 14;
    const EDGE_HT: usize = 1 << EDGE_HT_BITS;
    /// Distinct deduped reports
    const REPORTS: usize = 256;
    /// Max hops printed for a transitive cycle
    const MAX_CYCLE_HOPS: usize = 8;
    const NONE: u16 = u16::MAX;

    /// Distinct dedup tag constants so report classes never collide.
    const TAG_IRQ_CONTEXT: u64 = 1;
    const TAG_RECURSION: u64 = 2;
    const TAG_MIGHT_SLEEP: u64 = 3;
    const TAG_IRQS_ON: u64 = 4;
    const TAG_IRQSAFE_REL: u64 = 5;
    const TAG_ORDER: u64 = 6;

    fn mix_tag(k: u64, tag: u64) -> u64 {
        k.rotate_left(7) ^ tag.wrapping_mul(GOLDEN_RATIO_64)
    }

    fn loc_key(l: Loc) -> u64 {
        let h = fnv1a_64(FNV1A_64_INIT, l.file().as_bytes());
        h ^ (u64::from(l.line()) << 20) ^ u64::from(l.column())
    }

    fn class_key(class: Class, subclass: u8) -> u64 {
        let base = match class {
            Class::Kernel(l) => loc_key(l),
            Class::Module(k) => k ^ 0x4d4f_4455_4c45_0001u64,
            Class::Named(n, k) => {
                let h = fnv1a_64(FNV1A_64_INIT ^ 0x4e41_4d45_4400_0002u64, n.as_bytes());
                h.rotate_left(17) ^ k
            }
        };
        if subclass == 0 {
            base
        } else {
            base.rotate_left(13) ^ u64::from(subclass).wrapping_mul(GOLDEN_RATIO_64)
        }
    }

    /// Untracked IRQ-safe spinlock for lockdep's own `GRAPH` so lockdep
    /// never recurses into itself.
    struct RawIrqLock<T> {
        lock: QSpinLock,
        data: UnsafeCell<T>,
    }

    // SAFETY: `RawIrqLock` provides mutual exclusion via `QSpinLock` + IRQs off.
    unsafe impl<T: Send> Sync for RawIrqLock<T> {}

    impl<T> RawIrqLock<T> {
        const fn new(data: T) -> Self {
            Self {
                lock: QSpinLock::new(),
                data: UnsafeCell::new(data),
            }
        }

        fn lock(&self) -> RawIrqGuard<'_, T> {
            let irq = irqflags::save();
            self.lock.lock();
            RawIrqGuard { lock: self, irq }
        }
    }

    struct RawIrqGuard<'a, T> {
        lock: &'a RawIrqLock<T>,
        irq: Raw,
    }

    impl<T> Deref for RawIrqGuard<'_, T> {
        type Target = T;
        fn deref(&self) -> &T {
            // SAFETY: `RawIrqLock` is held exclusively.
            unsafe { &*self.lock.data.get() }
        }
    }

    impl<T> DerefMut for RawIrqGuard<'_, T> {
        fn deref_mut(&mut self) -> &mut T {
            // SAFETY: `RawIrqLock` is held exclusively.
            unsafe { &mut *self.lock.data.get() }
        }
    }

    impl<T> Drop for RawIrqGuard<'_, T> {
        fn drop(&mut self) {
            // SAFETY: this guard holds `self.lock.lock`.
            unsafe { self.lock.lock.unlock() };
            irqflags::restore(self.irq);
        }
    }

    #[derive(Clone, Copy)]
    struct HeldLock {
        id: usize,
        class: Class,
        subclass: u8,
        at: Loc,
        irqsafe: bool,
    }

    /// Per-task stack of held sleeping locks (`sync::Mutex`, `sync::RwSem`,
    /// `SockLock`). Only ever touched by the task itself while running in
    /// thread context (never from IRQ context or another CPU).
    pub struct SleepStack {
        held: [Cell<Option<HeldLock>>; SLEEP_DEPTH],
        depth: Cell<usize>,
    }

    // SAFETY: Each `Task` executes on at most one CPU at a time, and
    // `SleepStack` is only accessed by the currently executing task in
    // thread context.
    unsafe impl Sync for SleepStack {}

    impl SleepStack {
        pub const fn new() -> Self {
            Self {
                held: [const { Cell::new(None) }; SLEEP_DEPTH],
                depth: Cell::new(0),
            }
        }

        fn find_id(&self, id: usize) -> Option<HeldLock> {
            let n = self.depth.get().min(SLEEP_DEPTH);
            for cell in &self.held[..n] {
                if let Some(h) = cell.get()
                    && h.id == id
                {
                    return Some(h);
                }
            }
            None
        }

        fn push(&self, h: HeldLock) {
            let d = self.depth.get();
            if d < SLEEP_DEPTH {
                self.held[d].set(Some(h));
                self.depth.set(d + 1);
            }
        }

        fn pop(&self, id: usize) {
            let n = self.depth.get().min(SLEEP_DEPTH);
            let Some(i) = (0..n)
                .rev()
                .find(|&i| self.held[i].get().is_some_and(|h| h.id == id))
            else {
                return;
            };
            for j in i..n - 1 {
                self.held[j].set(self.held[j + 1].get());
            }
            self.held[n - 1].set(None);
            self.depth.set(n - 1);
        }
    }

    /// A CPU's lockdep state for atomic locks, IRQ nesting, and RCU.
    /// `held`, `depth`, and `irqsafe` are always updated with raw IRQs
    /// masked so an arriving interrupt cannot tear an in-progress update.
    struct Cpu {
        held: [Cell<Option<HeldLock>>; DEPTH],
        depth: Cell<usize>,
        /// Inside lockdep's own reporting: track nothing
        busy: Cell<bool>,
        /// Interrupt handler nesting
        irq: Cell<u32>,
        /// Number of `IrqSpinlock`/`IrqRwLock` entries currently held
        irqsafe: Cell<u32>,
        /// The `local_irq_save` that turned interrupts off (report only)
        irqoff_at: Cell<Option<Loc>>,
        /// RCU read-side nesting and where the outermost began (report only)
        rcu: Cell<u32>,
        rcu_at: Cell<Option<Loc>>,
    }

    struct Slot(Cpu);
    // SAFETY: each CPU touches only its own slot (`PerCpu::this`) with
    // raw IRQs masked around stack updates.
    unsafe impl Sync for Slot {}

    crate::percpu! {
        static CPUS: Slot = Slot(Cpu {
            held: [const { Cell::new(None) }; DEPTH],
            depth: Cell::new(0),
            busy: Cell::new(false),
            irq: Cell::new(0),
            irqsafe: Cell::new(0),
            irqoff_at: Cell::new(None),
            rcu: Cell::new(0),
            rcu_at: Cell::new(None),
        });
    }

    #[derive(Clone, Copy)]
    struct Edge {
        from: u16,
        to: u16,
        next: u16,
        at_a: Loc,
        at_b: Loc,
    }

    #[derive(Clone, Copy)]
    struct CycleHop {
        from_class: Class,
        from_sub: u8,
        to_class: Class,
        to_sub: u8,
        at_a: Loc,
        at_b: Loc,
    }

    #[derive(Clone, Copy)]
    struct CyclePath {
        /// Existing path edges from `new_to` back to `new_from`
        hops: [Option<CycleHop>; MAX_CYCLE_HOPS],
        len: usize,
        truncated: bool,
    }

    impl CyclePath {
        const EMPTY: Self = Self {
            hops: [None; MAX_CYCLE_HOPS],
            len: 0,
            truncated: false,
        };
    }

    struct Graph {
        class_keys: [u64; MAX_CLASSES],
        class_meta: [Option<(Class, u8)>; MAX_CLASSES],
        class_ht: [u16; CLASS_HT],
        head: [u16; MAX_CLASSES],
        nclasses: usize,

        edges: [Option<Edge>; MAX_EDGES],
        edge_ht: [u16; EDGE_HT],
        used: usize,

        reported: [u64; REPORTS],
        nreported: usize,

        /// BFS scratch (used only under `GRAPH` lock; keeps kernel stack tiny)
        bfs_vis: [u64; MAX_CLASSES / 64],
        bfs_q: [u16; MAX_CLASSES],
        bfs_prev_edge: [u16; MAX_CLASSES],
        bfs_prev_node: [u16; MAX_CLASSES],
        /// Last cycle reconstructed by `bfs_path` (read on cold report path)
        last_cycle: CyclePath,
    }

    static GRAPH: RawIrqLock<Graph> = RawIrqLock::new(Graph {
        class_keys: [0; MAX_CLASSES],
        class_meta: [None; MAX_CLASSES],
        class_ht: [NONE; CLASS_HT],
        head: [NONE; MAX_CLASSES],
        nclasses: 0,
        edges: [None; MAX_EDGES],
        edge_ht: [NONE; EDGE_HT],
        used: 0,
        reported: [0; REPORTS],
        nreported: 0,
        bfs_vis: [0; MAX_CLASSES / 64],
        bfs_q: [0; MAX_CLASSES],
        bfs_prev_edge: [NONE; MAX_CLASSES],
        bfs_prev_node: [NONE; MAX_CLASSES],
        last_cycle: CyclePath::EMPTY,
    });

    static FULL: AtomicBool = AtomicBool::new(false);
    static NREPORTS: AtomicU32 = AtomicU32::new(0);
    static NATOMIC: AtomicU32 = AtomicU32::new(0);
    static ATOMIC_SEEN: [core::sync::atomic::AtomicU64; 2048] =
        [const { core::sync::atomic::AtomicU64::new(0) }; 2048];

    fn atomic_first(k: u64) -> bool {
        let n = ATOMIC_SEEN.len();
        for i in 0..n {
            let slot = &ATOMIC_SEEN[(k as usize + i) % n];
            match slot.compare_exchange(0, k, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return true,
                Err(v) if v == k => return false,
                Err(_) => {}
            }
        }
        false
    }

    /// This CPU's lockdep slot (disabled in host tests where parallel threads
    /// share slot 0).
    fn cpu() -> Option<&'static Cpu> {
        #[cfg(test)]
        {
            None
        }
        #[cfg(not(test))]
        {
            Some(&CPUS.this().0)
        }
    }

    /// Current task's sleeping-lock stack (only in thread context once a
    /// real task is running on this CPU).
    fn current_sleep_stack() -> Option<&'static SleepStack> {
        #[cfg(not(test))]
        {
            use crate::arch::{CurrentArch, PerCpuOps};
            let p = CurrentArch::current_task_ptr();
            if p.is_null() {
                return None;
            }
            // SAFETY: non-null `current_task_ptr` is the task currently
            // running on this CPU in thread context.
            Some(unsafe { &(*p).lockdep_sleep })
        }
        #[cfg(test)]
        {
            None
        }
    }

    impl Cpu {
        /// Check `id` recursion and record edges against `c.held` (and
        /// optionally `ss.held`) under `GRAPH`'s `RawIrqLock` (IRQs masked,
        /// zero stack snapshot arrays).
        #[inline(never)]
        fn check_and_record(
            c: &Cpu,
            ss: Option<&SleepStack>,
            id: usize,
            class: Class,
            subclass: u8,
            at: Loc,
            check_cpu: bool,
        ) {
            let mut rec: Option<Loc> = None;
            let mut bad: Option<(HeldLock, CyclePath)> = None;
            {
                let mut g = GRAPH.lock();
                if check_cpu {
                    let n = c.depth.get().min(DEPTH);
                    for cell in &c.held[..n] {
                        if let Some(h) = cell.get()
                            && h.id == id
                        {
                            rec = Some(h.at);
                            break;
                        }
                    }
                }
                if rec.is_none()
                    && let Some(ss) = ss
                    && let Some(h) = ss.find_id(id)
                {
                    rec = Some(h.at);
                }
                if let Some(v) = g.intern(class, subclass) {
                    if check_cpu {
                        let n = c.depth.get().min(DEPTH);
                        for cell in &c.held[..n] {
                            if let Some(h) = cell.get() {
                                Self::edge_one(&mut g, h, v, class, subclass, at, &mut bad);
                            }
                        }
                    }
                    if let Some(ss) = ss {
                        let sn = ss.depth.get().min(SLEEP_DEPTH);
                        for cell in &ss.held[..sn] {
                            if let Some(h) = cell.get() {
                                Self::edge_one(&mut g, h, v, class, subclass, at, &mut bad);
                            }
                        }
                    }
                }
            }
            if let Some(held_at) = rec {
                report_recursion(c, class, subclass, at, held_at);
            }
            if let Some((h, path)) = bad {
                report_cycle(c, h, path, class, subclass, at);
            }
        }

        #[inline]
        fn edge_one(
            g: &mut Graph,
            h: HeldLock,
            v: u16,
            class: Class,
            subclass: u8,
            at: Loc,
            bad: &mut Option<(HeldLock, CyclePath)>,
        ) {
            let Some(u) = g.intern(h.class, h.subclass) else {
                return;
            };
            if u == v || g.find_edge(u, v).is_some() {
                return;
            }
            if g.bfs_path(v, u) {
                if bad.is_none() {
                    let a_key = class_key(h.class, h.subclass);
                    let b_key = class_key(class, subclass);
                    let rk = mix_tag(a_key.rotate_left(1) ^ b_key, TAG_ORDER);
                    if g.first(rk) {
                        g.save_cycle(v, u);
                        *bad = Some((h, g.last_cycle));
                    }
                }
            } else {
                g.insert_edge(u, v, h.at, at);
            }
        }

        fn innermost(&self) -> Option<HeldLock> {
            let f = irqflags::save();
            let n = self.depth.get().min(DEPTH);
            let inner = n.checked_sub(1).and_then(|i| self.held[i].get());
            irqflags::restore(f);
            inner
        }

        /// Snapshot currently held atomic locks with raw IRQs masked (cold
        /// report path only).
        #[cold]
        #[inline(never)]
        fn snapshot(&self) -> ([Option<HeldLock>; DEPTH], usize) {
            let f = irqflags::save();
            let n = self.depth.get().min(DEPTH);
            let arr = core::array::from_fn(|i| if i < n { self.held[i].get() } else { None });
            irqflags::restore(f);
            (arr, n)
        }

        fn push_held(&self, h: HeldLock) {
            let f = irqflags::save();
            let d = self.depth.get();
            if d < DEPTH {
                self.held[d].set(Some(h));
                self.depth.set(d + 1);
            }
            if h.irqsafe {
                self.irqsafe.set(self.irqsafe.get() + 1);
            }
            irqflags::restore(f);
        }

        fn pop_held(&self, id: usize, irqsafe: bool) -> (Option<HeldLock>, u32) {
            let f = irqflags::save();
            let n = self.depth.get().min(DEPTH);
            let mut popped = None;
            if let Some(i) = (0..n)
                .rev()
                .find(|&i| self.held[i].get().is_some_and(|h| h.id == id))
            {
                popped = self.held[i].get();
                for j in i..n - 1 {
                    self.held[j].set(self.held[j + 1].get());
                }
                self.held[n - 1].set(None);
                self.depth.set(n - 1);
            }
            let rem_irqsafe = if irqsafe {
                let rem = self.irqsafe.get().saturating_sub(1);
                self.irqsafe.set(rem);
                rem
            } else {
                self.irqsafe.get()
            };
            irqflags::restore(f);
            (popped, rem_irqsafe)
        }
    }

    fn edge_hash(u: u16, v: u16) -> usize {
        let w = (u64::from(u) << 16) | u64::from(v);
        hash_64(w, EDGE_HT_BITS) as usize
    }

    fn class_hash(k: u64) -> usize {
        hash_64(k, CLASS_HT_BITS) as usize
    }

    impl Graph {
        fn intern(&mut self, class: Class, subclass: u8) -> Option<u16> {
            let k = class_key(class, subclass);
            let mut i = class_hash(k);
            for _ in 0..CLASS_HT {
                let idx = self.class_ht[i];
                if idx == NONE {
                    if self.nclasses >= MAX_CLASSES {
                        FULL.store(true, Ordering::Relaxed);
                        return None;
                    }
                    let id = self.nclasses as u16;
                    self.nclasses += 1;
                    self.class_keys[id as usize] = k;
                    self.class_meta[id as usize] = Some((class, subclass));
                    self.head[id as usize] = NONE;
                    self.class_ht[i] = id;
                    return Some(id);
                }
                if self.class_keys[idx as usize] == k {
                    return Some(idx);
                }
                i = (i + 1) & (CLASS_HT - 1);
            }
            FULL.store(true, Ordering::Relaxed);
            None
        }

        fn find_edge(&self, u: u16, v: u16) -> Option<u16> {
            let mut i = edge_hash(u, v);
            for _ in 0..EDGE_HT {
                let idx = self.edge_ht[i];
                if idx == NONE {
                    return None;
                }
                if let Some(e) = self.edges[idx as usize]
                    && e.from == u
                    && e.to == v
                {
                    return Some(idx);
                }
                i = (i + 1) & (EDGE_HT - 1);
            }
            None
        }

        fn insert_edge(&mut self, u: u16, v: u16, at_a: Loc, at_b: Loc) {
            if self.used >= MAX_EDGES {
                FULL.store(true, Ordering::Relaxed);
                return;
            }
            let mut i = edge_hash(u, v);
            for _ in 0..EDGE_HT {
                let idx = self.edge_ht[i];
                if idx == NONE {
                    let eidx = self.used as u16;
                    self.used += 1;
                    self.edges[eidx as usize] = Some(Edge {
                        from: u,
                        to: v,
                        next: self.head[u as usize],
                        at_a,
                        at_b,
                    });
                    self.head[u as usize] = eidx;
                    self.edge_ht[i] = eidx;
                    return;
                }
                if let Some(e) = self.edges[idx as usize]
                    && e.from == u
                    && e.to == v
                {
                    return;
                }
                i = (i + 1) & (EDGE_HT - 1);
            }
            FULL.store(true, Ordering::Relaxed);
        }

        /// BFS from `start` checking whether `target` is reachable via
        /// existing edges (populates `bfs_prev_*` for `save_cycle`).
        #[cold]
        #[inline(never)]
        fn bfs_path(&mut self, start: u16, target: u16) -> bool {
            self.bfs_vis.fill(0);
            let mut qh = 0usize;
            let mut qt = 0usize;
            let s = start as usize;
            bitmap::set_bit(&mut self.bfs_vis, s);
            self.bfs_prev_edge[s] = NONE;
            self.bfs_prev_node[s] = NONE;
            self.bfs_q[qt] = start;
            qt += 1;

            while qh < qt {
                let cur = self.bfs_q[qh];
                qh += 1;
                let mut eidx = self.head[cur as usize];
                while eidx != NONE {
                    let Some(e) = self.edges[eidx as usize] else {
                        break;
                    };
                    let nxt = e.to as usize;
                    if !bitmap::test_and_set_bit(&mut self.bfs_vis, nxt) {
                        self.bfs_prev_edge[nxt] = eidx;
                        self.bfs_prev_node[nxt] = cur;
                        if e.to == target {
                            return true;
                        }
                        if qt < MAX_CLASSES {
                            self.bfs_q[qt] = e.to;
                            qt += 1;
                        }
                    }
                    eidx = e.next;
                }
            }
            false
        }

        /// Reconstruct the shortest path `start -> ... -> target` into
        /// `self.last_cycle` after `bfs_path(start, target)` returned `true`.
        #[cold]
        #[inline(never)]
        fn save_cycle(&mut self, start: u16, target: u16) {
            let mut rev = [None; MAX_CYCLE_HOPS];
            let mut n = 0usize;
            let mut truncated = false;
            let mut cur = target;
            while cur != start {
                let eidx = self.bfs_prev_edge[cur as usize];
                let prev = self.bfs_prev_node[cur as usize];
                if eidx == NONE || prev == NONE {
                    break;
                }
                if n < MAX_CYCLE_HOPS {
                    if let Some(e) = self.edges[eidx as usize]
                        && let (Some((fc, fs)), Some((tc, ts))) = (
                            self.class_meta[e.from as usize],
                            self.class_meta[e.to as usize],
                        )
                    {
                        rev[n] = Some(CycleHop {
                            from_class: fc,
                            from_sub: fs,
                            to_class: tc,
                            to_sub: ts,
                            at_a: e.at_a,
                            at_b: e.at_b,
                        });
                        n += 1;
                    }
                } else {
                    truncated = true;
                }
                cur = prev;
            }
            self.last_cycle = CyclePath::EMPTY;
            for i in 0..n {
                self.last_cycle.hops[i] = rev[n - 1 - i];
            }
            self.last_cycle.len = n;
            self.last_cycle.truncated = truncated;
        }

        /// First time for report `k`
        fn first(&mut self, k: u64) -> bool {
            if self.reported[..self.nreported].contains(&k) || self.nreported == REPORTS {
                return false;
            }
            self.reported[self.nreported] = k;
            self.nreported += 1;
            true
        }
    }

    fn report(c: &Cpu, f: impl FnOnce()) {
        c.busy.set(true);
        NREPORTS.fetch_add(1, Ordering::Relaxed);
        f();
        c.busy.set(false);
    }

    fn fmt_sub(sub: u8) -> &'static str {
        match sub {
            0 => "",
            1 => "/1",
            2 => "/2",
            3 => "/3",
            _ => "/N",
        }
    }

    #[cold]
    #[inline(never)]
    fn report_irq_context(c: &Cpu, class: Class, at: Loc) {
        let k = mix_tag(class_key(class, 0), TAG_IRQ_CONTEXT);
        if GRAPH.lock().first(k) {
            report(c, || {
                crate::printkln!(
                    "LOCKDEP:FAIL non-IRQ-safe spin lock {} taken in interrupt context at {}",
                    class,
                    at
                );
            });
        }
    }

    #[cold]
    #[inline(never)]
    fn report_recursion(c: &Cpu, class: Class, subclass: u8, at: Loc, held_at: Loc) {
        let k = mix_tag(class_key(class, subclass), TAG_RECURSION);
        if GRAPH.lock().first(k) {
            report(c, || {
                crate::printkln!(
                    "LOCKDEP:FAIL lock {}{} taken again at {} (held since {})",
                    class,
                    fmt_sub(subclass),
                    at,
                    held_at
                );
            });
        }
    }

    #[cold]
    #[inline(never)]
    fn report_cycle(c: &Cpu, h: HeldLock, path: CyclePath, class: Class, subclass: u8, at: Loc) {
        report(c, || {
            crate::printkln!(
                "LOCKDEP:FAIL lock order cycle: {}{} (taken at {}) held while taking {}{} at {}:",
                h.class,
                fmt_sub(h.subclass),
                h.at,
                class,
                fmt_sub(subclass),
                at,
            );
            for hop in path.hops[..path.len].iter().flatten() {
                crate::printkln!(
                    "LOCKDEP:   existing edge {}{} (at {}) -> {}{} (at {})",
                    hop.from_class,
                    fmt_sub(hop.from_sub),
                    hop.at_a,
                    hop.to_class,
                    fmt_sub(hop.to_sub),
                    hop.at_b,
                );
            }
            if path.truncated {
                crate::printkln!("LOCKDEP:   ... (cycle longer than {} hops)", MAX_CYCLE_HOPS);
            }
        });
    }

    /// Before taking a non-IRQ-safe tracked spinlock (`Spinlock`,
    /// `SpinRwLock`, `hlist_bl`).
    pub fn acquire(id: usize, class: Class, at: Loc, check: bool) {
        let Some(c) = cpu() else {
            return;
        };
        if c.busy.get() {
            return;
        }
        let in_irq = c.irq.get() > 0 || crate::sync::in_interrupt();
        if in_irq {
            report_irq_context(c, class, at);
        }
        if check {
            let ss = if !in_irq { current_sleep_stack() } else { None };
            Cpu::check_and_record(c, ss, id, class, 0, at, true);
        }
        c.push_held(HeldLock {
            id,
            class,
            subclass: 0,
            at,
            irqsafe: false,
        });
    }

    /// After releasing a non-IRQ-safe tracked spinlock.
    pub fn release(id: usize) {
        let Some(c) = cpu() else {
            return;
        };
        if c.busy.get() {
            return;
        }
        c.pop_held(id, false);
    }

    /// Before (blocking) or after (trylock) taking an `IrqSpinlock`/`IrqRwLock`.
    pub fn irqsafe_acquire(id: usize, class: Class, at: Loc, check: bool) {
        let Some(c) = cpu() else {
            return;
        };
        if c.busy.get() {
            return;
        }
        let in_irq = c.irq.get() > 0 || crate::sync::in_interrupt();
        if check {
            let ss = if !in_irq { current_sleep_stack() } else { None };
            Cpu::check_and_record(c, ss, id, class, 0, at, true);
        }
        c.push_held(HeldLock {
            id,
            class,
            subclass: 0,
            at,
            irqsafe: true,
        });
    }

    /// `IrqSpinlock`/`IrqRwLock` `id` was released, interrupts still off;
    /// `enables`: its guard will turn them back on, which another held
    /// IRQ-safe lock forbids.
    pub fn irqsafe_release(id: usize, enables: bool) {
        let Some(c) = cpu() else {
            return;
        };
        if c.busy.get() {
            return;
        }
        let (popped, held) = c.pop_held(id, true);
        if !enables || held == 0 {
            return;
        }
        let site_key = popped.map_or(id as u64, |h| class_key(h.class, 0));
        if GRAPH.lock().first(mix_tag(site_key, TAG_IRQSAFE_REL)) {
            report(c, || {
                if let Some(h) = popped {
                    crate::printkln!(
                        "LOCKDEP:FAIL interrupts enabled with {} IRQ-safe spin lock(s) held: \
                         releasing {} (taken at {}) out of order (tid {})",
                        held,
                        h.class,
                        h.at,
                        crate::task::current::current_tid()
                    );
                } else {
                    crate::printkln!(
                        "LOCKDEP:FAIL interrupts enabled with {} IRQ-safe spin lock(s) held: \
                         releasing {:#x} out of order (tid {})",
                        held,
                        id,
                        crate::task::current::current_tid()
                    );
                }
            });
        }
    }

    /// Check recursion and lock order BEFORE blocking on a sleeping lock
    /// (`sync::Mutex`, `sync::RwSem`, `SockLock`).
    pub fn sleep_check(id: usize, class: Class, subclass: u8, at: Loc) {
        let Some(c) = cpu() else {
            return;
        };
        if c.busy.get() || c.irq.get() > 0 || crate::sync::in_interrupt() {
            return;
        }
        let Some(ss) = current_sleep_stack() else {
            return;
        };
        if ss.depth.get() == 0 {
            return;
        }
        Cpu::check_and_record(c, Some(ss), id, class, subclass, at, false);
    }

    /// Record a sleeping lock as held by the current task after acquiring it.
    pub fn sleep_push(id: usize, class: Class, subclass: u8, at: Loc) {
        let Some(c) = cpu() else {
            return;
        };
        if c.busy.get() || c.irq.get() > 0 || crate::sync::in_interrupt() {
            return;
        }
        let Some(ss) = current_sleep_stack() else {
            return;
        };
        ss.push(HeldLock {
            id,
            class,
            subclass,
            at,
            irqsafe: false,
        });
    }

    /// Remove a sleeping lock from the current task's held stack on release.
    pub fn sleep_release(id: usize) {
        let Some(c) = cpu() else {
            return;
        };
        if c.busy.get() || c.irq.get() > 0 || crate::sync::in_interrupt() {
            return;
        }
        let Some(ss) = current_sleep_stack() else {
            return;
        };
        ss.pop(id);
    }

    /// Interrupt handler entry (generic tick and device IRQ dispatch)
    pub fn irq_enter() {
        if let Some(c) = cpu() {
            c.irq.set(c.irq.get() + 1);
        }
    }

    pub fn irq_exit() {
        if let Some(c) = cpu() {
            c.irq.set(c.irq.get().saturating_sub(1));
        }
    }

    /// `local_irq_save` at `at` turned interrupts off
    pub fn irqs_off(at: Loc) {
        if let Some(c) = cpu() {
            c.irqoff_at.set(Some(at));
        }
    }

    /// An RCU read-side section was entered at `at`
    pub fn rcu_lock(at: Loc) {
        if let Some(c) = cpu() {
            let f = irqflags::save();
            let n = c.rcu.get();
            if n == 0 {
                c.rcu_at.set(Some(at));
            }
            c.rcu.set(n + 1);
            irqflags::restore(f);
        }
    }

    /// An RCU read-side section was left
    pub fn rcu_unlock() {
        if let Some(c) = cpu() {
            let f = irqflags::save();
            let n = c.rcu.get().saturating_sub(1);
            c.rcu.set(n);
            if n == 0 {
                c.rcu_at.set(None);
            }
            irqflags::restore(f);
        }
    }

    /// A `local_irq_restore` turned interrupts back on
    #[track_caller]
    pub fn irqs_on() {
        if let Some(c) = cpu() {
            c.irqoff_at.set(None);
            let held = c.irqsafe.get();
            if held > 0 && !c.busy.get() {
                let at = Location::caller();
                if GRAPH.lock().first(mix_tag(loc_key(at), TAG_IRQS_ON)) {
                    report(c, || {
                        crate::printkln!(
                            "LOCKDEP:FAIL local_irq_restore enabled interrupts at {} \
                             with {} IRQ-safe spin lock(s) held (tid {})",
                            at,
                            held,
                            crate::task::current::current_tid()
                        );
                    });
                }
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn might_sleep_report(c: &Cpu, at: Loc, depth: usize, pc: u32, irq: u32, irqs_off: bool) {
        let first = GRAPH.lock().first(mix_tag(loc_key(at), TAG_MIGHT_SLEEP));
        if !first {
            return;
        }
        let (held, n) = c.snapshot();
        report(c, || {
            crate::printkln!(
                "LOCKDEP:FAIL sleeping function called from atomic context at {} \
                 (spin locks held: {}, preempt count {}, irq {}, irqs off {}, tid {})",
                at,
                depth,
                pc,
                irq,
                irqs_off,
                crate::task::current::current_tid()
            );
            for h in held[..n].iter().flatten() {
                crate::printkln!("LOCKDEP:   held {} taken at {}", h.class, h.at);
            }
        });
    }

    /// Linux might_sleep: no spinlock may be held (tracked spin locks,
    /// IRQ-safe locks, preemption disable, interrupt context, or IRQs off).
    #[track_caller]
    pub fn might_sleep() {
        let task = crate::task::sched::can_sleep() || crate::sync::in_interrupt();
        if !task || !crate::system_state::checks_apply() {
            return;
        }
        let Some(c) = cpu() else {
            return;
        };
        let pc = crate::arch::preempt_count();
        let irqs_off = crate::sync::irqs_disabled();
        let depth = c.depth.get().min(DEPTH);
        let irq = c.irq.get().max(u32::from(crate::sync::in_interrupt()));
        if c.busy.get() || (depth == 0 && pc == 0 && irq == 0 && !irqs_off) {
            return;
        }
        might_sleep_report(c, Location::caller(), depth, pc, irq, irqs_off);
    }

    /// The heap is about to allocate `size` bytes with no GFP named:
    /// attributed to the exact innermost atomic lock on the unified per-CPU
    /// stack, else RCU read-side, else `local_irq_save`.
    pub fn might_alloc(size: usize, align: usize) {
        let Some(c) = cpu() else {
            return;
        };
        let depth = c.depth.get().min(DEPTH);
        let pc = crate::arch::preempt_count();
        let off = crate::sync::irqs_disabled();
        if c.busy.get() || (depth == 0 && pc == 0 && !off) {
            return;
        }
        if c.irq.get() != 0 || crate::sync::in_interrupt() {
            return;
        }
        if crate::util::kalloc::named_gfp().is_some()
            || !crate::system_state::checks_apply()
            || !crate::task::sched::can_sleep()
            || crate::task::current::current().has_flag(crate::task::pf::MEMALLOC)
        {
            return;
        }
        let inner = c.innermost();
        let irqoff = if off { c.irqoff_at.get() } else { None };
        let rcu = c.rcu_at.get();
        let k = inner
            .map(|h| {
                let tag = if h.irqsafe { 0x10 } else { 0x11 };
                class_key(h.class, 0) ^ tag
            })
            .or(rcu.map(|l| loc_key(l) ^ 0x14))
            .or(irqoff.map(|l| loc_key(l) ^ 0x12))
            .unwrap_or(0x13 ^ (u64::from(pc) << 8));
        if !atomic_first(k | 1) {
            return;
        }
        might_alloc_report(c, size, align, inner, rcu, irqoff, pc);
    }

    #[cold]
    #[inline(never)]
    fn might_alloc_report(
        c: &Cpu,
        size: usize,
        align: usize,
        inner: Option<HeldLock>,
        rcu: Option<Loc>,
        irqoff: Option<Loc>,
        pc: u32,
    ) {
        c.busy.set(true);
        NATOMIC.fetch_add(1, Ordering::Relaxed);
        crate::printkln!(
            "MIGHT_ALLOC:FAIL LOCKDEP:ATOMIC_ALLOC heap allocation of {} (align {}) in atomic context: \
             innermost {} lock {} taken at {}; rcu at {}; irqs off at {}; preempt count {}, tid {}",
            size,
            align,
            inner.map_or("none", |h| if h.irqsafe { "irq" } else { "spin" }),
            ClassSite(inner.map(|h| h.class)),
            Site(inner.map(|h| h.at)),
            Site(rcu),
            Site(irqoff),
            pc,
            crate::task::current::current_tid()
        );
        c.busy.set(false);
    }

    struct Site(Option<Loc>);

    impl core::fmt::Display for Site {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match self.0 {
                Some(l) => write!(f, "{}", l),
                None => f.write_str("-"),
            }
        }
    }

    struct ClassSite(Option<Class>);

    impl core::fmt::Display for ClassSite {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match self.0 {
                Some(c) => write!(f, "{}", c),
                None => f.write_str("-"),
            }
        }
    }

    /// Summary (shutdown): reports and edge-table use
    pub fn summary() {
        let (used, classes) = {
            let g = GRAPH.lock();
            (g.used, g.nclasses)
        };
        crate::printkln!(
            "lockdep: {} reports, {} classes, {} order edges, {} atomic allocation sites{}",
            NREPORTS.load(Ordering::Relaxed),
            classes,
            used,
            NATOMIC.load(Ordering::Relaxed),
            if FULL.load(Ordering::Relaxed) {
                " (table full)"
            } else {
                ""
            }
        );
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn graph_detects_direct_and_transitive_cycles() {
            let mut g = Graph {
                class_keys: [0; MAX_CLASSES],
                class_meta: [None; MAX_CLASSES],
                class_ht: [NONE; CLASS_HT],
                head: [NONE; MAX_CLASSES],
                nclasses: 0,
                edges: [None; MAX_EDGES],
                edge_ht: [NONE; EDGE_HT],
                used: 0,
                reported: [0; REPORTS],
                nreported: 0,
                bfs_vis: [0; MAX_CLASSES / 64],
                bfs_q: [0; MAX_CLASSES],
                bfs_prev_edge: [NONE; MAX_CLASSES],
                bfs_prev_node: [NONE; MAX_CLASSES],
                last_cycle: CyclePath::EMPTY,
            };
            let loc = Location::caller();
            let a = g.intern(Class::Module(1), 0).unwrap();
            let b = g.intern(Class::Module(2), 0).unwrap();
            let c = g.intern(Class::Module(3), 0).unwrap();

            // A -> B -> C is acyclic
            assert!(!g.bfs_path(b, a));
            g.insert_edge(a, b, loc, loc);
            assert!(!g.bfs_path(c, b));
            g.insert_edge(b, c, loc, loc);

            // Direct inversion B -> A detected
            assert!(g.bfs_path(a, b));
            g.save_cycle(a, b);
            assert_eq!(g.last_cycle.len, 1);

            // Transitive cycle C -> A detected (via A -> B -> C)
            assert!(g.bfs_path(a, c));
            g.save_cycle(a, c);
            assert_eq!(g.last_cycle.len, 2);
            assert_eq!(g.last_cycle.hops[0].unwrap().from_class, Class::Module(1));
            assert_eq!(g.last_cycle.hops[0].unwrap().to_class, Class::Module(2));
            assert_eq!(g.last_cycle.hops[1].unwrap().from_class, Class::Module(2));
            assert_eq!(g.last_cycle.hops[1].unwrap().to_class, Class::Module(3));
        }
    }
}
