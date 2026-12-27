//! Locking infrastructure boot self-tests (Linux `lib/locking-selftest.c`).
//!
//! Runs under the unified KSELFTEST harness and reports failures via
//! [`TestResult`] instead of panicking on boot.

use super::TestResult;
use crate::mm::alloc::folio::page_wait_queue;
use crate::sync::waitqueue::WaitQueue;

/// Verify `preempt_disable`/`preempt_enable` and `IrqSpinlock` `preempt_count`
/// tracking across architectures.
pub(super) fn preempt_count_tracking() -> TestResult {
    use crate::arch::{preempt_count, preempt_disable, preempt_enable};

    let initial = preempt_count();

    preempt_disable();
    let after_disable = preempt_count();
    preempt_enable();
    let after_enable = preempt_count();

    if after_disable != initial + 1 {
        return Err(("locking_preempt_disable", u64::from(after_disable)));
    }
    if after_enable != initial {
        return Err(("locking_preempt_enable", u64::from(after_enable)));
    }

    let test_lock = crate::sync::IrqSpinlock::new(42u32);
    let before_lock = preempt_count();
    let during_lock = {
        let _guard = test_lock.lock();
        preempt_count()
    };
    let after_drop = preempt_count();

    if during_lock != before_lock + 1 {
        return Err(("locking_spinlock_preempt_inc", u64::from(during_lock)));
    }
    if after_drop != before_lock {
        return Err(("locking_spinlock_preempt_dec", u64::from(after_drop)));
    }
    Ok(())
}

/// Verify basic empty `WaitQueue` operations.
pub(super) fn wait_queue_ops() -> TestResult {
    let wq = WaitQueue::new();

    if !wq.is_empty() {
        return Err(("locking_wq_empty", 1));
    }
    if wq.wake_one() {
        return Err(("locking_wq_wake_one", 1));
    }
    let woken = wq.wake_all();
    if woken != 0 {
        return Err(("locking_wq_wake_all", woken as u64));
    }
    Ok(())
}

/// Verify page wait table hash distribution and determinism.
pub(super) fn page_wait_table_hash() -> TestResult {
    let wq1 = page_wait_queue(0x1000);
    let wq2 = page_wait_queue(0x2000);
    let wq3 = page_wait_queue(0x3000);

    let addr1 = core::ptr::from_ref::<WaitQueue>(wq1) as usize;
    let addr2 = core::ptr::from_ref::<WaitQueue>(wq2) as usize;
    let addr3 = core::ptr::from_ref::<WaitQueue>(wq3) as usize;

    let different_count =
        usize::from(addr1 != addr2) + usize::from(addr2 != addr3) + usize::from(addr1 != addr3);
    if different_count < 2 {
        return Err(("locking_page_wq_hash_dist", different_count as u64));
    }

    let wq1_again = page_wait_queue(0x1000);
    if !core::ptr::eq(wq1, wq1_again) {
        return Err(("locking_page_wq_hash_stable", 0));
    }
    Ok(())
}

/// Verify that a failed `PageGuard::try_lock` leaves an already-held page lock
/// intact and that both `lock` and `try_lock` unlock on guard drop.
pub(super) fn page_guard_try_lock() -> TestResult {
    use crate::mm::alloc::folio::PageGuard;
    use crate::mm::alloc::sparse::phys_to_page;

    let frame = crate::FRAME_ALLOCATOR
        .alloc_frame()
        .ok_or(("locking_page_guard_alloc", 0))?;
    let pa = frame.phys();
    let pg = phys_to_page(pa).ok_or(("locking_page_guard_page", pa.as_u64()))?;
    if pg.is_locked() {
        return Err(("locking_page_guard_fresh", 1));
    }

    {
        let _guard = PageGuard::lock(pa);
        if !pg.is_locked() {
            return Err(("locking_page_guard_lock", 0));
        }
        if PageGuard::try_lock(pa).is_some() {
            return Err(("locking_page_guard_trylock_held", 1));
        }
        if !pg.is_locked() {
            return Err(("locking_page_guard_trylock_unlocked", 0));
        }
    }
    if pg.is_locked() {
        return Err(("locking_page_guard_unlock", 1));
    }

    {
        let _guard = PageGuard::try_lock(pa).ok_or(("locking_page_guard_trylock_free", 0))?;
        if !pg.is_locked() {
            return Err(("locking_page_guard_trylock_set", 0));
        }
    }
    if pg.is_locked() {
        return Err(("locking_page_guard_trylock_drop", 1));
    }

    drop(frame);
    Ok(())
}
