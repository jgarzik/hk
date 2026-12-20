//! Boot-time kernel self-test of kernel threads, workqueues and ticks
//!
//! Runs in its own kernel thread (on CPU 1 when it exists, exercising
//! cross-CPU wakeups) in parallel with user space, and prints one line:
//! `KSELFTEST:OK`, or `KSELFTEST:FAIL ...` per failed check (make check
//! fails on any FAIL in the serial log).

use crate::util::kalloc::arc_nofail;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::printkln;
use crate::sync::IrqSpinlock;
use crate::sync::waitqueue::WaitQueue;
use crate::task::kthread::{
    kthread_park, kthread_parkme, kthread_run, kthread_should_park, kthread_should_stop,
    kthread_stop, kthread_unpark,
};
use crate::task::percpu::{TICK_MS, cpu_has_scheduler, get_ticks, sleep_until_ns};
use crate::task::workqueue::{DelayedWork, SYSTEM_WQ, Work};

/// Selftest events land here
static EVENT_WQ: WaitQueue = WaitQueue::new();
static WORK_RAN: AtomicBool = AtomicBool::new(false);
static DELAYED_RAN_TICK: AtomicU64 = AtomicU64::new(0);
static MOD_RUNS: AtomicU64 = AtomicU64::new(0);
static CHILD_COUNT: AtomicU64 = AtomicU64::new(0);

/// Start the self-test thread
pub fn start() {
    let cpu = if cpu_has_scheduler(1) { 1 } else { 0 };
    if let Err(e) = kthread_run("kselftest", selftest_thread, 0, Some(cpu)) {
        printkln!("\nKSELFTEST:FAIL cannot start kthread: {:?}", e);
    }
}

fn sleep_ms(ms: u64) {
    let _ = sleep_until_ns(crate::time::monotonic_ns() + ms * 1_000_000, false);
}

fn selftest_thread(_arg: usize) {
    let mut ok = true;
    let mut check = |name: &str, pass: bool, detail: u64| {
        if !pass {
            printkln!("\nKSELFTEST:FAIL {} ({})", name, detail);
            ok = false;
        }
    };

    // 1. Scheduler tick rate: 200 ms of CLOCK_MONOTONIC is ~20 ticks
    let k0 = get_ticks();
    sleep_ms(200);
    let dk = get_ticks() - k0;
    let want = 200 / TICK_MS;
    check("tick_rate", dk >= want * 3 / 4 && dk <= want * 3 / 2, dk);

    // 2. queue_work runs on the system workqueue worker
    let work = arc_nofail(IrqSpinlock::new(Work::new(|| {
        WORK_RAN.store(true, Ordering::Release);
        EVENT_WQ.wake_all();
    })));
    check("queue_work_queued", SYSTEM_WQ.queue_work(work), 0);
    let left = EVENT_WQ.wait_event_timeout(|| WORK_RAN.load(Ordering::Acquire), 100);
    check("queue_work_ran", left > 0, 0);

    // 3. Delayed work runs no earlier than its delay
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

    // 3b. mod_delayed_work (Linux semantics): an idle item is queued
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

    // 4. kthread park/unpark/stop with the child on another CPU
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

    // 5. ICMP echo over a real lo in a private network namespace (the
    //    init namespace belongs to userspace): bring lo up (127.0.0.1/8
    //    appears, like Linux), add 192.0.2.1/24 on it, ping both. Request
    //    and reply travel xmit -> netif_rx backlog -> softnet -> icmp_rcv.
    use crate::net::icmp;
    use crate::net::inet::ifaddr::{InIfaddr, inet_insert_ifa};
    use crate::net::netlink::NlInfo;
    use crate::net::{Ipv4Addr, device::flags::IFF_UP, rtnl};
    match crate::net::NetNamespace::create(&crate::ns::INIT_USER_NS) {
        Ok(net) => {
            let extra = Ipv4Addr::new(192, 0, 2, 1);
            if let Some(lo) = net.loopback() {
                let r = rtnl::lock();
                let up = rtnl::dev_change_flags(&r, &net, &lo, lo.admin_flags() | IFF_UP);
                check("netns_lo_up", up.is_ok(), 0);
                let ifa = InIfaddr::new(extra, 24, &lo.name());
                check(
                    "netns_lo_addr",
                    inet_insert_ifa(&r, &net, &lo, ifa, NlInfo::default(), None).is_ok(),
                    0,
                );
            }
            let targets = [Ipv4Addr::new(127, 0, 0, 1), extra];
            for (i, &dst) in targets.iter().enumerate() {
                let before = icmp::ICMP_IN_ECHO_REPS.load(Ordering::Acquire);
                let sent = icmp::icmp_send_echo(&net, dst, 0x6b6b, i as u16, b"hk-selftest");
                check("icmp_lo_send", sent.is_ok(), i as u64);
                let left = icmp::ICMP_ECHO_REPLY_WQ.wait_event_timeout(
                    || icmp::ICMP_IN_ECHO_REPS.load(Ordering::Acquire) > before,
                    200,
                );
                check("icmp_lo_reply", left > 0, u64::from(dst.to_u32()));
            }
            // The last active reference goes: the namespace's teardown
            // unregisters its devices (Linux cleanup_net)
            // No reference held across the teardown: unregister waits
            // for every holder to let go (Linux netdev_wait_allrefs)
            if let Some(lo) = net.loopback().map(|l| alloc::sync::Arc::downgrade(&l)) {
                // A Fast Open cookie under its key, which a later
                // namespace at its address would have too
                use crate::net::tcp::metrics;
                let key = metrics::Key::of(&net);
                metrics::cache_set(key, extra, extra, 1460, None, false, 0, 0);
                let cached = || metrics::cache_get(key, extra, extra, 0).0;
                check("netns_tfo_cached", cached() == 1460, u64::from(cached()));
                drop(net);
                // Unregistered and freed: its neighbour entries, addresses
                // and routes went with it, then its owner's reference
                let done = || lo.strong_count() == 0;
                // The teardown waits for several grace periods, each as long
                // as the busiest CPU takes to switch, and between them
                // for holders, up to 250 ms at a time: give it longer
                // than the 10 s after which a device still held is
                // reported (netdev_wait_allrefs_any), so that a leak
                // is told with its count
                let t0 = crate::time::monotonic_ns();
                while !(done() && cached() == 0)
                    && crate::time::monotonic_ns() - t0 < NETNS_CLEANUP_NS
                {
                    sleep_ms(20);
                }
                check("netns_cleanup", done(), lo.strong_count() as u64);
                check("netns_tfo_flush", cached() == 0, u64::from(cached()));
            }
        }
        Err(e) => check("netns_new", false, e.errno() as u64),
    }

    // 6. mremap's move allocates first: ENOMEM loses no page
    if let Some(what) = crate::mm::mremap::selftest() {
        check(what, false, 0);
    }
    if let Some(what) = crate::mm::pagewalk::selftest() {
        check(what, false, 0);
    }
    if let Some(what) = crate::mm::pgtable::selftest() {
        check(what, false, 0);
    }
    if let Some(what) = crate::mm::swap::lru::selftest() {
        check(what, false, 0);
    }
    if let Some(what) = crate::hw::dma::selftest() {
        check(what, false, 0);
    }

    // 6a. No skb head for a device lies in vmalloc memory
    check("skb_head_contiguous", crate::net::skb::data::selftest(), 0);
    // 6b. Fallible Arc: std's Arc takes the block kalloc reserved
    check("kalloc_arc_reserve", crate::util::kalloc::selftest(), 0);
    // 6c. RCU: a replaced version is released after a grace period
    check("rcu_grace_period", crate::sync::rcu::selftest(), 0);
    // 6d. An ArcTimer owner released in rcuc/N while its callback runs
    //     goes without waiting for it
    check("arc_timer_rcu_put", crate::time::timer::selftest(), 0);

    // 7. Cross-CPU calls from every CPU at once: none lost, no deadlock
    if let Err((what, n)) = ipi_stress() {
        check(what, false, n);
    }

    // 8. A kernel mapping changed under another CPU's TLB: it reads the
    //    new page after flush_tlb_kernel_range (LOCKDEP builds)
    #[cfg(feature = "lockdep")]
    if let Err((what, n)) = tlb_canary() {
        check(what, false, n);
    }

    // 9. A timer interrupt taken in kernel mode runs its handlers on
    //    this CPU's IRQ stack
    let seen = irq_stack_seen();
    check("irq_stack", seen == IRQ_ON_STACK, seen);

    // 10. A printk in an interrupt handler (the soft-lockup watchdog's)
    //     reaches every console, the USB serial console too: LOCKDEP
    //     builds report any non-IRQ-safe lock taken on the way
    check("printk_hardirq", printk_hardirq(), 0);

    // 10. ioremap_wc (x86 PAT WC, arm64 MAIR Normal-NC) + IoMem bulk copies
    match ioremap_wc_selftest() {
        Ok(()) => {}
        Err((name, detail)) => check(name, false, detail),
    }

    // 11. firmware_class (request_firmware / firmware_request_nowarn)
    match firmware_selftest() {
        Ok(()) => {}
        Err((name, detail)) => check(name, false, detail),
    }

    if ok {
        printkln!("\nKSELFTEST:OK");
    }
}

/// Longest wait for a dead network namespace's devices to go
const NETNS_CLEANUP_NS: u64 = 30_000_000_000;

/// `irq_stack_fire` ran on the IRQ stack (else 2: off it; 0: not run)
const IRQ_ON_STACK: u64 = 1;
static IRQ_STACK_SEEN: AtomicU64 = AtomicU64::new(0);

/// A HARD hrtimer callback: in the timer interrupt
fn irq_stack_fire(_t: &crate::time::hrtimer::HrTimer) {
    let on = crate::irq_stack::on_irq_stack();
    IRQ_STACK_SEEN.store(if on { IRQ_ON_STACK } else { 2 }, Ordering::Release);
}

/// Where a timer interrupt on this CPU runs its handlers: a HARD
/// hrtimer 1 ms out, and this thread spins in kernel mode (interrupts
/// on, never off the CPU: no preemption in the kernel) until it fired
fn irq_stack_seen() -> u64 {
    use crate::time::hrtimer::{HRTIMER_HARD, HrClock, HrTimer};
    let t = core::pin::pin!(HrTimer::new(irq_stack_fire, HRTIMER_HARD));
    let now = crate::time::monotonic_ns();
    t.as_ref().start(now + 1_000_000, HrClock::Monotonic);
    let deadline = now + 500_000_000;
    while IRQ_STACK_SEEN.load(Ordering::Acquire) == 0 && crate::time::monotonic_ns() < deadline {
        core::hint::spin_loop();
    }
    t.cancel_sync();
    IRQ_STACK_SEEN.load(Ordering::Acquire)
}

static PRINTK_HARDIRQ_DONE: AtomicBool = AtomicBool::new(false);

/// A HARD hrtimer callback that prints
fn printk_hardirq_fire(_t: &crate::time::hrtimer::HrTimer) {
    printkln!("kselftest: printk in hardirq");
    PRINTK_HARDIRQ_DONE.store(true, Ordering::Release);
}

/// Print from a timer interrupt on this CPU: a HARD hrtimer 1 ms out,
/// and this thread spins until it fired (as `irq_stack_seen`)
fn printk_hardirq() -> bool {
    use crate::time::hrtimer::{HRTIMER_HARD, HrClock, HrTimer};
    let t = core::pin::pin!(HrTimer::new(printk_hardirq_fire, HRTIMER_HARD));
    let now = crate::time::monotonic_ns();
    t.as_ref().start(now + 1_000_000, HrClock::Monotonic);
    let deadline = now + 500_000_000;
    while !PRINTK_HARDIRQ_DONE.load(Ordering::Acquire) && crate::time::monotonic_ns() < deadline {
        core::hint::spin_loop();
    }
    t.cancel_sync();
    PRINTK_HARDIRQ_DONE.load(Ordering::Acquire)
}

/// Calls each stress thread makes to every other CPU
const IPI_ROUNDS: u64 = 300;
crate::percpu! {
    /// Calls run on each CPU by the stress test
    static IPI_RECV: AtomicU64 = AtomicU64::new(0);
}
/// Stress threads finished
static IPI_DONE: AtomicU64 = AtomicU64::new(0);

/// One stress call: count it on the CPU running it
fn ipi_count(_info: usize) {
    // SAFETY: IPI_RECV slots are only mutated by their owning CPU.
    unsafe { IPI_RECV.this_add(1) };
}

/// A stress thread (one per CPU, all at once): rounds of calls to every
/// other CPU, some without waiting, some with interrupts off (as from a
/// syscall: the wait polls this CPU's own queue), then one call
/// everywhere including here
fn ipi_stress_thread(_arg: usize) {
    use crate::smp::{active_cpus, on_each_cpu, smp_call_function_many};
    use crate::sync::{local_irq_restore, local_irq_save};
    let all = active_cpus();
    for r in 0..IPI_ROUNDS {
        let wait = r % 4 != 3 || r == IPI_ROUNDS - 1;
        if r % 3 == 0 {
            let irq = local_irq_save();
            smp_call_function_many(&all, ipi_count, 0, wait);
            local_irq_restore(irq);
        } else {
            smp_call_function_many(&all, ipi_count, 0, wait);
        }
    }
    on_each_cpu(ipi_count, 0);
    IPI_DONE.fetch_add(1, Ordering::Release);
}

/// Every active CPU calls every other one concurrently: each CPU must
/// run exactly the calls sent to it, and all senders finish
fn ipi_stress() -> Result<(), (&'static str, u64)> {
    let cpus = crate::smp::active_cpus();
    let n = cpus.iter().count() as u64;
    if n < 2 {
        return Ok(());
    }
    for (_, c) in IPI_RECV.for_each_possible() {
        c.store(0, Ordering::Relaxed);
    }
    IPI_DONE.store(0, Ordering::Relaxed);
    for cpu in cpus.iter() {
        kthread_run("ipi-stress", ipi_stress_thread, 0, Some(cpu))
            .map_err(|e| ("ipi_stress_thread", e.errno() as u64))?;
    }
    // 10 s: a deadlock or a lost IPI leaves a thread waiting forever
    for _ in 0..1000 {
        if IPI_DONE.load(Ordering::Acquire) == n {
            break;
        }
        sleep_ms(10);
    }
    let done = IPI_DONE.load(Ordering::Acquire);
    if done != n {
        return Err(("ipi_stress_hang", done));
    }
    let want = (n - 1) * IPI_ROUNDS + n;
    for cpu in cpus.iter() {
        let got = IPI_RECV.get(cpu).load(Ordering::Relaxed);
        if got != want {
            return Err(("ipi_stress_count", got));
        }
    }
    Ok(())
}

/// TLB canary: the page the reader reads, its progress, what it saw
#[cfg(feature = "lockdep")]
static CANARY_VA: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "lockdep")]
static CANARY_PHASE: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "lockdep")]
static CANARY_SEEN: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

#[cfg(feature = "lockdep")]
fn canary_read() -> u64 {
    // SAFETY: the canary's mapped page
    unsafe { core::ptr::read_volatile(CANARY_VA.load(Ordering::Acquire) as *const u64) }
}

/// Canary reader (another CPU): read the page often enough that its
/// TLB caches the translation, then again after the remap. Spins with
/// interrupts on, so the flush IPI reaches it.
#[cfg(feature = "lockdep")]
fn canary_reader(_arg: usize) {
    let mut v = 0;
    for _ in 0..1000 {
        v = canary_read();
    }
    CANARY_SEEN[0].store(v, Ordering::Relaxed);
    CANARY_PHASE.store(1, Ordering::Release);
    while CANARY_PHASE.load(Ordering::Acquire) != 2 {
        core::hint::spin_loop();
    }
    CANARY_SEEN[1].store(canary_read(), Ordering::Relaxed);
    CANARY_PHASE.store(3, Ordering::Release);
}

/// Wait (sleeping) for the canary reader to reach `phase`, up to 5 s
#[cfg(feature = "lockdep")]
fn canary_wait(phase: u64) -> bool {
    for _ in 0..500 {
        if CANARY_PHASE.load(Ordering::Acquire) == phase {
            return true;
        }
        sleep_ms(10);
    }
    false
}

/// A kernel page (ioremap window) read on another CPU, then pointed at
/// another frame (`ioremap::retarget`: clear, flush_tlb_kernel_range,
/// map): the reader must see the new frame. A missed cross-CPU flush
/// leaves it reading the old one through its TLB (x86 under KVM).
#[cfg(feature = "lockdep")]
fn tlb_canary() -> Result<(), (&'static str, u64)> {
    const OLD: u64 = 0x01d0_1d01_d01d_0001;
    const NEW: u64 = 0x0ee0_0ee0_0ee0_0002;
    let me = crate::cpu::this_id();
    let Some(other) = crate::smp::active_cpus().iter().find(|&c| c != me) else {
        return Ok(());
    };
    let fa = &crate::FRAME_ALLOCATOR;
    let (Some(f1), Some(f2)) = (fa.alloc(), fa.alloc()) else {
        return Err(("tlb_canary_alloc", 0));
    };
    // SAFETY: fresh frames, through the direct map
    unsafe {
        *crate::arch::phys_to_virt(f1).cast::<u64>() = OLD;
        *crate::arch::phys_to_virt(f2).cast::<u64>() = NEW;
    }
    let r = canary_run(f1, f2, other);
    fa.free(f1);
    fa.free(f2);
    match r? {
        (OLD, NEW) => Ok(()),
        (OLD, seen) => Err(("tlb_canary_stale", seen)),
        (seen, _) => Err(("tlb_canary_first", seen)),
    }
}

/// Map `f1`, have `cpu` read it, retarget to `f2`, have it read again:
/// what it saw
#[cfg(feature = "lockdep")]
fn canary_run(f1: u64, f2: u64, cpu: u32) -> Result<(u64, u64), (&'static str, u64)> {
    use crate::mm::ioremap::{ioremap, iounmap, retarget};
    // SAFETY: a frame this test owns and does not touch through the
    // direct map while the uncached alias exists (lockdep self-test)
    let va = unsafe { ioremap(f1, 4096) }.map_err(|_| ("tlb_canary_ioremap", 0))? as u64;
    CANARY_VA.store(va, Ordering::Release);
    CANARY_PHASE.store(0, Ordering::Release);
    let r = (|| {
        kthread_run("tlb-canary", canary_reader, 0, Some(cpu))
            .map_err(|e| ("tlb_canary_thread", e.errno() as u64))?;
        if !canary_wait(1) {
            return Err(("tlb_canary_hang", 1));
        }
        // SAFETY: `va` is this test's ioremap page; `f2` a frame it owns
        // and touches through no other mapping meanwhile
        unsafe { retarget(va, f2) }.map_err(|_| ("tlb_canary_remap", 0))?;
        CANARY_PHASE.store(2, Ordering::Release);
        if !canary_wait(3) {
            return Err(("tlb_canary_hang", 3));
        }
        Ok((
            CANARY_SEEN[0].load(Ordering::Relaxed),
            CANARY_SEEN[1].load(Ordering::Relaxed),
        ))
    })();
    // SAFETY: this test's mapping, no longer used (the remote reader
    // is done or gave up)
    unsafe { iounmap(va as *mut u8, 4096) };
    r
}

/// Verify write-combining attribute tables (x86 IA32_PAT / arm64 MAIR_EL1),
/// `ioremap_wc` mapping/unmapping, and bulk `IoMem` copies on real hardware.
fn ioremap_wc_selftest() -> Result<(), (&'static str, u64)> {
    #[cfg(target_arch = "x86_64")]
    {
        let pat = crate::arch::x86_64::msr::rdmsr(0x277);
        if ((pat >> 8) & 0xff) != 0x01 || ((pat >> 24) & 0xff) != 0x00 {
            return Err(("ioremap_wc_pat", pat));
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let mair: u64;
        // SAFETY: reading MAIR_EL1 at EL1 has no side effects.
        unsafe { core::arch::asm!("mrs {}, mair_el1", out(reg) mair, options(nostack)) };
        if ((mair >> 16) & 0xff) != 0x44 {
            return Err(("ioremap_wc_mair", mair));
        }
    }

    let frame = crate::FRAME_ALLOCATOR
        .alloc()
        .ok_or(("ioremap_wc_alloc", 0))?;
    let direct_va = crate::arch::phys_to_virt(frame).cast_const();
    // Clean+invalidate any dirty WB cache lines from prior direct-map use
    // before establishing a WC / Normal-NC alias (arm64 cache coherency).
    <crate::arch::CurrentArch as crate::arch::DmaSyncOps>::dma_map(
        direct_va,
        4096,
        crate::hw::dma::DmaDirection::Bidirectional,
    );
    // SAFETY: `frame` is freshly allocated, cache-cleaned, and exclusively
    // owned by this test; it is not accessed through the direct map while the
    // WC mapping exists.
    let Ok(ptr) = (unsafe { crate::mm::ioremap::ioremap_wc(frame, 4096) }) else {
        <crate::arch::CurrentArch as crate::arch::DmaSyncOps>::dma_unmap(
            direct_va,
            4096,
            crate::hw::dma::DmaDirection::Bidirectional,
        );
        crate::FRAME_ALLOCATOR.free_pages(frame, 0);
        return Err(("ioremap_wc_map", 0));
    };
    let r = (|| {
        let base = core::ptr::NonNull::new(ptr).ok_or(("ioremap_wc_null", 0))?;
        // SAFETY: `ptr` maps 4096 bytes of `frame`, unmapped below after `io` drops.
        let io = unsafe { crate::hw::mmio::IoMem::new(base, 4096) };
        let src: [u8; 31] = core::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(5));
        io.copy_to(5, &src);
        let mut got = [0u8; 31];
        io.copy_from(5, &mut got);
        if got != src {
            return Err(("ioremap_wc_copy", 1));
        }
        io.memset(64, 0x5A, 29);
        let mut m = [0u8; 29];
        io.copy_from(64, &mut m);
        if m != [0x5A; 29] {
            return Err(("ioremap_wc_memset", 2));
        }
        io.fill32(128, 0xCAFE_BABE, 10);
        if io.read32(128) != 0xCAFE_BABE || io.read32(128 + 36) != 0xCAFE_BABE {
            return Err(("ioremap_wc_fill32", 3));
        }
        io.copy_within(5, 256, 31);
        io.copy_from(256, &mut got);
        if got != src {
            return Err(("ioremap_wc_copy_within", 4));
        }
        Ok(())
    })();
    // SAFETY: `ptr` was returned by `ioremap_wc(frame, 4096)` and `io` is gone.
    unsafe { crate::mm::ioremap::iounmap(ptr, 4096) };
    // Invalidate direct-map cache lines before returning `frame` to WB pool.
    <crate::arch::CurrentArch as crate::arch::DmaSyncOps>::dma_unmap(
        direct_va,
        4096,
        crate::hw::dma::DmaDirection::Bidirectional,
    );
    crate::FRAME_ALLOCATOR.free_pages(frame, 0);
    r
}

/// Boot self-test of `hw::firmware`: missing file returns `-ENOENT`, invalid
/// traversal name returns `-EINVAL`, and a file under `/lib/firmware/` on the
/// initramfs rootfs loads cleanly with exact payload bytes.
fn firmware_selftest() -> Result<(), (&'static str, u64)> {
    use crate::fs::InodeMode;
    use crate::fs::inode::Timespec;
    use crate::fs::ramfs::{ramfs_create_dir, ramfs_create_file_with_timestamp};
    use crate::hw::firmware::{firmware_request_nowarn, release_firmware, request_firmware};
    use crate::util::error::KernelError;

    if firmware_request_nowarn("hk_nonexistent_selftest.fw").err() != Some(KernelError::NotFound) {
        return Err(("fw_enoent", 1));
    }
    if firmware_request_nowarn("../etc/passwd").err() != Some(KernelError::InvalidArgument) {
        return Err(("fw_einval", 2));
    }

    // Create /lib/firmware/hk_selftest.fw on ramfs rootfs if /lib is on ramfs.
    if let Some(root) = crate::ns::init_mnt_ns().root_path() {
        let lib_dir =
            crate::fs::lookup_path(b"/lib").or_else(|_| ramfs_create_dir(&root.dentry, b"lib"));
        if let Ok(lib) = lib_dir {
            let fw_dir = crate::fs::lookup_path(b"/lib/firmware")
                .or_else(|_| ramfs_create_dir(&lib, b"firmware"));
            if let Ok(fw_dir) = fw_dir {
                const PAYLOAD: &[u8] = b"HKFW-SELFTEST-01";
                let created = ramfs_create_file_with_timestamp(
                    &fw_dir,
                    b"hk_selftest.fw",
                    PAYLOAD,
                    InodeMode::regular(0o644),
                    0,
                    0,
                    Timespec::default(),
                );
                if created.is_ok() {
                    let fw = request_firmware("hk_selftest.fw").map_err(|_| ("fw_load", 3))?;
                    if fw.data() != PAYLOAD {
                        release_firmware(fw);
                        return Err(("fw_data", 4));
                    }
                    release_firmware(fw);
                }
            }
        }
    }
    Ok(())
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
