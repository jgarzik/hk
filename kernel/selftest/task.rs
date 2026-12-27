use super::*;

/// Selftest events land here
static EVENT_WQ: WaitQueue = WaitQueue::new();
static WORK_RAN: AtomicBool = AtomicBool::new(false);
static DELAYED_RAN_TICK: AtomicU64 = AtomicU64::new(0);
static MOD_RUNS: AtomicU64 = AtomicU64::new(0);
static CHILD_COUNT: AtomicU64 = AtomicU64::new(0);

/// Scheduler tick rate: 200 ms of CLOCK_MONOTONIC is ~20 ticks
pub(super) fn tick_rate() -> TestResult {
    let k0 = get_ticks();
    sleep_ms(200);
    let dk = get_ticks() - k0;
    let want = 200 / TICK_MS;
    if dk < want * 3 / 4 || dk > want * 3 / 2 {
        return Err(("tick_rate", dk));
    }
    Ok(())
}

/// `queue_work` runs on the system workqueue worker
pub(super) fn queue_work() -> TestResult {
    let work = arc_nofail(IrqSpinlock::new(Work::new(|| {
        WORK_RAN.store(true, Ordering::Release);
        EVENT_WQ.wake_all();
    })));
    if !SYSTEM_WQ.queue_work(work) {
        return Err(("queue_work_queued", 0));
    }
    let left = EVENT_WQ.wait_event_timeout(|| WORK_RAN.load(Ordering::Acquire), 100);
    if left == 0 {
        return Err(("queue_work_ran", 0));
    }
    Ok(())
}

/// Delayed work runs no earlier than its delay, and `mod_delayed_work` /
/// `cancel_delayed_work` match Linux semantics.
pub(super) fn delayed_work() -> TestResult {
    let t0 = get_ticks();
    let dwork = arc_nofail(IrqSpinlock::new(DelayedWork::new(|| {
        DELAYED_RAN_TICK.store(get_ticks(), Ordering::Release);
        EVENT_WQ.wake_all();
    })));
    SYSTEM_WQ.queue_delayed_work(dwork, 5);
    let left = EVENT_WQ.wait_event_timeout(|| DELAYED_RAN_TICK.load(Ordering::Acquire) != 0, 200);
    let ran = DELAYED_RAN_TICK.load(Ordering::Acquire);
    if left == 0 {
        return Err(("delayed_work_ran", 0));
    }
    if ran < t0 + 5 {
        return Err(("delayed_work_delay", ran.saturating_sub(t0)));
    }

    // mod_delayed_work (Linux semantics): an idle item is queued
    // (false); a timed one is re-timed to now (true) and runs once; a
    // cancelled one does not run
    let mw = arc_nofail(IrqSpinlock::new(DelayedWork::new(|| {
        MOD_RUNS.fetch_add(1, Ordering::AcqRel);
        EVENT_WQ.wake_all();
    })));
    if SYSTEM_WQ.mod_delayed_work(&mw, 10_000) {
        return Err(("mod_delayed_idle", 0));
    }
    if !SYSTEM_WQ.mod_delayed_work(&mw, 0) {
        SYSTEM_WQ.cancel_delayed_work(&mw);
        return Err(("mod_delayed_timed", 0));
    }
    let left = EVENT_WQ.wait_event_timeout(|| MOD_RUNS.load(Ordering::Acquire) != 0, 200);
    if left == 0 {
        return Err(("mod_delayed_ran", 0));
    }
    sleep_ms(50);
    let runs = MOD_RUNS.load(Ordering::Acquire);
    if runs != 1 {
        return Err(("mod_delayed_once", runs));
    }
    SYSTEM_WQ.queue_delayed_work(mw.clone(), 10);
    if !SYSTEM_WQ.cancel_delayed_work(&mw) {
        return Err(("cancel_delayed", 0));
    }
    sleep_ms(200);
    let runs = MOD_RUNS.load(Ordering::Acquire);
    if runs != 1 {
        return Err(("cancel_delayed_norun", runs));
    }
    // Zero-delay kicks in a row (writeback's wakeup) run it once more,
    // never zero times
    if SYSTEM_WQ.mod_delayed_work(&mw, 0) {
        return Err(("mod_delayed_idle2", 0));
    }
    for _ in 0..8 {
        SYSTEM_WQ.mod_delayed_work(&mw, 0);
    }
    let left = EVENT_WQ.wait_event_timeout(|| MOD_RUNS.load(Ordering::Acquire) >= 2, 200);
    if left == 0 {
        return Err(("mod_delayed_kicks_run", MOD_RUNS.load(Ordering::Acquire)));
    }
    Ok(())
}

/// `kthread` park/unpark/stop with the child on another CPU
pub(super) fn kthread_park_unpark() -> TestResult {
    let other = if crate::cpu::this_id() == 0 && cpu_has_scheduler(1) {
        1
    } else {
        0
    };
    let child = kthread_run("kselftest-child", Some(other), child_thread)
        .map_err(|e| ("kthread_run", e.errno() as u64))?;
    let r = (|| {
        let started = EVENT_WQ.wait_event_timeout(|| CHILD_COUNT.load(Ordering::Acquire) > 0, 100);
        if started == 0 {
            return Err(("kthread_started", 0));
        }
        kthread_park(&child);
        let parked_at = CHILD_COUNT.load(Ordering::Acquire);
        sleep_ms(50);
        if CHILD_COUNT.load(Ordering::Acquire) != parked_at {
            return Err(("kthread_parked", 0));
        }
        kthread_unpark(&child);
        let resumed =
            EVENT_WQ.wait_event_timeout(|| CHILD_COUNT.load(Ordering::Acquire) > parked_at, 100);
        if resumed == 0 {
            return Err(("kthread_unparked", 0));
        }
        Ok(())
    })();
    kthread_stop(&child);
    r
}

/// Counts loop iterations, parking and stopping on request
fn child_thread() {
    while !kthread_should_stop() {
        if kthread_should_park() {
            kthread_parkme();
            continue;
        }
        CHILD_COUNT.store(CHILD_COUNT.load(Ordering::Relaxed) + 1, Ordering::Release);
        EVENT_WQ.wake_all();
        // Re-check every tick (stop/park requests also wake us directly)
        EVENT_WQ.wait_event_timeout(|| kthread_should_stop() || kthread_should_park(), 1);
    }
}
