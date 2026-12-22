//! Generic slab and object cache shrinker framework (Linux mm/shrinker.c)
//!
//! Subsystems that cache reclaimable kernel objects (dcache, slab empty
//! slabs, buffer-head LRUs, ...) register a [`Shrinker`] implementation.
//! Page reclaim calls [`shrink_slab`] with the current scan `priority`
//! (`DEF_PRIORITY = 12` down to `0`); each shrinker's scan budget scales
//! with `freeable >> priority` and accumulates sub-batch remainders in
//! `nr_deferred` (Linux `do_shrink_slab`).
//!
//! ## Locking
//!
//! `SHRINKERS` is a spin `SpinRwLock` guarding the static-lifetime registry.
//! `shrink_slab()` snapshots the registered shrinker references under the
//! read lock and releases it before calling `count_objects()` or
//! `scan_objects()`, so callbacks may sleep and take subsystem locks
//! freely. Per-shrinker `nr_deferred` is updated lock-free via atomics.

use alloc::boxed::Box;
use core::sync::atomic::{AtomicI64, Ordering};

use crate::sync::SpinRwLock;

/// Default seeks per object (Linux `DEFAULT_SEEKS`)
pub const DEFAULT_SEEKS: usize = 2;

/// Default batch size when `Shrinker::batch()` returns 0 (Linux `SHRINK_BATCH`)
pub const SHRINK_BATCH: usize = 128;

/// Sentinel from `scan_objects`: stop scanning this shrinker immediately
/// (Linux `SHRINK_STOP`)
pub const SHRINK_STOP: usize = usize::MAX;

/// Sentinel from `count_objects`: nothing freeable (Linux `SHRINK_EMPTY`)
pub const SHRINK_EMPTY: usize = usize::MAX - 1;

/// Scan control passed to `Shrinker::count_objects` and `scan_objects`
/// (Linux `struct shrink_control`)
#[derive(Clone, Copy, Debug)]
pub struct ShrinkControl {
    /// Maximum number of objects to scan in this `scan_objects` call
    pub nr_to_scan: usize,
    /// Caller may perform filesystem/block I/O (false under `PF_MEMALLOC_NOIO`)
    pub may_io: bool,
}

/// Object-cache shrinker interface (Linux `struct shrinker`)
pub trait Shrinker: Send + Sync {
    /// Human-readable name for diagnostics
    #[expect(dead_code, reason = "diagnostic name implemented by fs shrinkers")]
    fn name(&self) -> &'static str;

    /// Estimate of currently freeable objects (or `0` / `SHRINK_EMPTY`)
    fn count_objects(&self, sc: &ShrinkControl) -> usize;

    /// Scan up to `sc.nr_to_scan` objects and return the number freed
    /// (or `SHRINK_STOP` if scanning cannot proceed)
    fn scan_objects(&self, sc: &ShrinkControl) -> usize;

    /// Relative cost (seeks) to recreate an object (higher = scan less
    /// aggressively; default `DEFAULT_SEEKS = 2`)
    fn seeks(&self) -> usize {
        DEFAULT_SEEKS
    }

    /// Preferred objects per `scan_objects` batch (0 => `SHRINK_BATCH`)
    fn batch(&self) -> usize {
        0
    }
}

/// One registered shrinker entry
struct Entry {
    shrinker: &'static dyn Shrinker,
    /// Work deferred from earlier passes that fell below batch threshold
    /// (Linux `shrinker->nr_deferred`)
    nr_deferred: AtomicI64,
}

/// Maximum number of globally registered shrinkers
const MAX_SHRINKERS: usize = 32;

/// Global shrinker registry (Linux `shrinker_list`), fixed-capacity so
/// registration never allocates under the spin lock.
static SHRINKERS: SpinRwLock<([Option<&'static Entry>; MAX_SHRINKERS], usize)> =
    SpinRwLock::new(([None; MAX_SHRINKERS], 0));

/// Register a shrinker globally (Linux `register_shrinker`).
/// Idempotent by pointer equality so repeated calls or tests never duplicate.
pub fn register_shrinker(shrinker: &'static dyn Shrinker) {
    let target = core::ptr::from_ref::<dyn Shrinker>(shrinker).cast::<()>();
    {
        let (list, len) = &*SHRINKERS.read();
        if list[..*len].iter().flatten().any(|e| {
            core::ptr::eq(
                core::ptr::from_ref::<dyn Shrinker>(e.shrinker).cast::<()>(),
                target,
            )
        }) {
            return;
        }
    }
    // Allocate outside the spin lock so `might_alloc` never fires in atomic context
    let Ok(boxed) = crate::util::kalloc::try_box(Entry {
        shrinker,
        nr_deferred: AtomicI64::new(0),
    }) else {
        return;
    };
    let mut guard = SHRINKERS.write();
    let (list, len) = &mut *guard;
    if list[..*len].iter().flatten().any(|e| {
        core::ptr::eq(
            core::ptr::from_ref::<dyn Shrinker>(e.shrinker).cast::<()>(),
            target,
        )
    }) || *len >= MAX_SHRINKERS
    {
        drop(guard);
        drop(boxed);
        return;
    }
    let entry: &'static Entry = Box::leak(boxed);
    list[*len] = Some(entry);
    *len += 1;
}

/// Register the built-in kernel shrinkers (called once during boot).
pub fn init() {
    register_shrinker(&crate::fs::dentry::DCACHE_SHRINKER);
    register_shrinker(&crate::mm::alloc::slab::SLAB_SHRINKER);
    register_shrinker(&crate::fs::pageio::buffer::BH_LRU_SHRINKER);
}

/// Shrink one registered shrinker at `priority` (Linux `do_shrink_slab`).
/// Returns the number of objects freed.
fn do_shrink_slab(entry: &Entry, priority: usize, may_io: bool) -> usize {
    let probe = ShrinkControl {
        nr_to_scan: 0,
        may_io,
    };
    let freeable = entry.shrinker.count_objects(&probe);
    if freeable == 0 || freeable == SHRINK_EMPTY {
        return 0;
    }

    let seeks = entry.shrinker.seeks().max(1);
    let batch_size = match entry.shrinker.batch() {
        0 => SHRINK_BATCH,
        b => b,
    };

    // Linux do_shrink_slab: delta = (4 * freeable) / seeks >> priority
    let shift = priority.min((usize::BITS - 1) as usize);
    let mut delta = freeable.saturating_mul(4) / seeks;
    delta >>= shift;
    if delta == 0 && priority == 0 {
        delta = 1;
    }

    // Consume accumulated deferred scan work and cap at 2 * freeable
    let prev = entry.nr_deferred.swap(0, Ordering::AcqRel).max(0) as usize;
    let mut total_scan = prev.saturating_add(delta);
    let max_scan = freeable.saturating_mul(2).max(batch_size);
    if total_scan > max_scan {
        total_scan = max_scan;
    }

    // Under light pressure (priority > 2), wait until at least one batch has
    // accumulated; at high pressure (priority <= 2), scan whatever is queued.
    if total_scan < batch_size && priority > 2 {
        entry
            .nr_deferred
            .fetch_add(total_scan as i64, Ordering::Relaxed);
        return 0;
    }

    let mut freed = 0usize;
    let mut remaining = total_scan;
    while remaining > 0 {
        let nr = remaining.min(batch_size);
        let sc = ShrinkControl {
            nr_to_scan: nr,
            may_io,
        };
        let ret = entry.shrinker.scan_objects(&sc);
        if ret == SHRINK_STOP {
            break;
        }
        freed = freed.saturating_add(ret);
        remaining = remaining.saturating_sub(nr);
        if ret == 0 && remaining > batch_size {
            // Avoid spinning when nothing is currently reclaimable
            break;
        }
    }

    if remaining > 0 {
        let cap = freeable.saturating_mul(2) as i64;
        let add = remaining as i64;
        let _ = entry
            .nr_deferred
            .try_update(Ordering::AcqRel, Ordering::Relaxed, |cur| {
                Some(cur.saturating_add(add).min(cap))
            });
    }

    freed
}

/// Run all registered shrinkers at `priority` (`12` = lightest, `0` = most
/// aggressive; Linux `shrink_slab`). Returns total objects freed.
pub fn shrink_slab(priority: usize, may_io: bool) -> usize {
    // Snapshot entries under read lock so callbacks never run with SHRINKERS held.
    let (snap, n) = {
        let guard = SHRINKERS.read();
        (guard.0, guard.1)
    };

    let mut freed = 0usize;
    for entry in snap[..n].iter().flatten() {
        freed = freed.saturating_add(do_shrink_slab(entry, priority, may_io));
    }
    freed
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicUsize;

    struct FakeShrinker {
        avail: AtomicUsize,
        scans: AtomicUsize,
        stop: core::sync::atomic::AtomicBool,
    }

    impl Shrinker for FakeShrinker {
        fn name(&self) -> &'static str {
            "fake"
        }
        fn count_objects(&self, _sc: &ShrinkControl) -> usize {
            self.avail.load(Ordering::Relaxed)
        }
        fn scan_objects(&self, sc: &ShrinkControl) -> usize {
            self.scans.fetch_add(1, Ordering::Relaxed);
            if self.stop.load(Ordering::Relaxed) {
                return SHRINK_STOP;
            }
            let cur = self.avail.load(Ordering::Relaxed);
            let take = cur.min(sc.nr_to_scan);
            self.avail.fetch_sub(take, Ordering::Relaxed);
            take
        }
        fn batch(&self) -> usize {
            16
        }
    }

    #[test]
    fn priority_scaling_defers_and_scans() {
        static FAKE: FakeShrinker = FakeShrinker {
            avail: AtomicUsize::new(64),
            scans: AtomicUsize::new(0),
            stop: core::sync::atomic::AtomicBool::new(false),
        };
        let entry = Entry {
            shrinker: &FAKE,
            nr_deferred: AtomicI64::new(0),
        };
        // At priority 6: delta = (4*64)/2 >> 6 = 2 < batch(16) -> deferred
        assert_eq!(do_shrink_slab(&entry, 6, true), 0);
        assert_eq!(entry.nr_deferred.load(Ordering::Relaxed), 2);
        assert_eq!(FAKE.scans.load(Ordering::Relaxed), 0);

        // At priority 2 (high pressure): delta = 128 >> 2 = 32; + 2 deferred = 34 -> freed 34
        let freed = do_shrink_slab(&entry, 2, true);
        assert_eq!(freed, 34);
        assert_eq!(FAKE.avail.load(Ordering::Relaxed), 30);
        assert_eq!(entry.nr_deferred.load(Ordering::Relaxed), 0);

        // SHRINK_STOP preserves remaining work in nr_deferred
        FAKE.stop.store(true, Ordering::Relaxed);
        assert_eq!(do_shrink_slab(&entry, 0, true), 0);
        assert!(entry.nr_deferred.load(Ordering::Relaxed) > 0);
    }
}
