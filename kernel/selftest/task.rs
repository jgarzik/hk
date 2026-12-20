use super::*;

/// Selftest events land here
static EVENT_WQ: WaitQueue = WaitQueue::new();
static WORK_RAN: AtomicBool = AtomicBool::new(false);
static DELAYED_RAN_TICK: AtomicU64 = AtomicU64::new(0);
static MOD_RUNS: AtomicU64 = AtomicU64::new(0);
static CHILD_COUNT: AtomicU64 = AtomicU64::new(0);

pub(super) fn run(check: &mut dyn FnMut(&str, bool, u64)) {
    // Scheduler tick rate: 200 ms of CLOCK_MONOTONIC is ~20 ticks
    let k0 = get_ticks();
    sleep_ms(200);
    let dk = get_ticks() - k0;
    let want = 200 / TICK_MS;
    check("tick_rate", dk >= want * 3 / 4 && dk <= want * 3 / 2, dk);

    // queue_work runs on the system workqueue worker
    let work = arc_nofail(IrqSpinlock::new(Work::new(|| {
        WORK_RAN.store(true, Ordering::Release);
        EVENT_WQ.wake_all();
    })));
    check("queue_work_queued", SYSTEM_WQ.queue_work(work), 0);
    let left = EVENT_WQ.wait_event_timeout(|| WORK_RAN.load(Ordering::Acquire), 100);
    check("queue_work_ran", left > 0, 0);

    // Delayed work runs no earlier than its delay
    let t0 = get_ticks();
    let dwork = arc_nofail(IrqSpinlock::new(DelayedWork::new(|| {
        DELAYED_RAN_TICK.store(get_ticks(), Ordering::Release);
        EVENT_WQ.wake_all();
    })));
    SYSTEM_WQ.queue_delayed_work(dwork, 5);
    let left = EVENT_WQ.wait_event_timeout(|| DELAYED_RAN_TICK.load(Ordering::Acquire) != 0, 200);
    let ran = DELAYED_RAN_TICK.load(Ordering::Acquire);
    check("delayed_work_ran", left > 0, 0);
    check("delayed_work_delay", ran >= t0 + 5, ran.saturating_sub(t0));

    // mod_delayed_work (Linux semantics): an idle item is queued
    // (false); a timed one is re-timed to now (true) and runs once; a
    // cancelled one does not run
    let mw = arc_nofail(IrqSpinlock::new(DelayedWork::new(|| {
        MOD_RUNS.fetch_add(1, Ordering::AcqRel);
        EVENT_WQ.wake_all();
    })));
    check(
        "mod_delayed_idle",
        !SYSTEM_WQ.mod_delayed_work(&mw, 10_000),
        0,
    );
    check("mod_delayed_timed", SYSTEM_WQ.mod_delayed_work(&mw, 0), 0);
    let left = EVENT_WQ.wait_event_timeout(|| MOD_RUNS.load(Ordering::Acquire) != 0, 200);
    check("mod_delayed_ran", left > 0, 0);
    sleep_ms(50);
    check(
        "mod_delayed_once",
        MOD_RUNS.load(Ordering::Acquire) == 1,
        MOD_RUNS.load(Ordering::Acquire),
    );
    SYSTEM_WQ.queue_delayed_work(mw.clone(), 10);
    check("cancel_delayed", SYSTEM_WQ.cancel_delayed_work(&mw), 0);
    sleep_ms(200);
    check(
        "cancel_delayed_norun",
        MOD_RUNS.load(Ordering::Acquire) == 1,
        MOD_RUNS.load(Ordering::Acquire),
    );
    // Zero-delay kicks in a row (writeback's wakeup) run it once more,
    // never zero times
    check("mod_delayed_idle2", !SYSTEM_WQ.mod_delayed_work(&mw, 0), 0);
    for _ in 0..8 {
        SYSTEM_WQ.mod_delayed_work(&mw, 0);
    }
    let left = EVENT_WQ.wait_event_timeout(|| MOD_RUNS.load(Ordering::Acquire) >= 2, 200);
    check(
        "mod_delayed_kicks_run",
        left > 0,
        MOD_RUNS.load(Ordering::Acquire),
    );

    // kthread park/unpark/stop with the child on another CPU
    let other = if crate::cpu::this_id() == 0 && cpu_has_scheduler(1) {
        1
    } else {
        0
    };
    match kthread_run("kselftest-child", child_thread, 0, Some(other)) {
        Ok(child) => {
            let started =
                EVENT_WQ.wait_event_timeout(|| CHILD_COUNT.load(Ordering::Acquire) > 0, 100);
            check("kthread_started", started > 0, 0);
            kthread_park(&child);
            let parked_at = CHILD_COUNT.load(Ordering::Acquire);
            sleep_ms(50);
            check(
                "kthread_parked",
                CHILD_COUNT.load(Ordering::Acquire) == parked_at,
                0,
            );
            kthread_unpark(&child);
            let resumed = EVENT_WQ
                .wait_event_timeout(|| CHILD_COUNT.load(Ordering::Acquire) > parked_at, 100);
            check("kthread_unparked", resumed > 0, 0);
            kthread_stop(&child);
        }
        Err(e) => check("kthread_run", false, e.errno() as u64),
    }
}

/// Counts loop iterations, parking and stopping on request
fn child_thread(_arg: usize) {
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
