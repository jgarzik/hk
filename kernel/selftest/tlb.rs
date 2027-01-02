use super::*;

/// TLB canary: the page the reader reads, its progress, what it saw
static CANARY_VA: core::sync::atomic::AtomicPtr<u64> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());
static CANARY_PHASE: AtomicU64 = AtomicU64::new(0);
static CANARY_SEEN: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

fn canary_read() -> u64 {
    // SAFETY: the canary's mapped page
    unsafe { core::ptr::read_volatile(CANARY_VA.load(Ordering::Acquire)) }
}

/// Canary reader (another CPU): read the page often enough that its
/// TLB caches the translation, then again after the remap. Spins with
/// interrupts on, so the flush IPI reaches it.
fn canary_reader() {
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
/// leaves it reading the old one through its TLB (x86 under KVM). Once
/// with a flush of the page, once with one of a range so long that it
/// becomes a flush of everything.
pub(super) fn run() -> TestResult {
    const WIDE: u64 = 2 * crate::arch::tlb::FLUSH_CEILING;
    canary(1)?;
    canary(WIDE)
}

/// [`run`] with flushes of `pages` pages
fn canary(pages: u64) -> TestResult {
    const OLD: u64 = 0x01d0_1d01_d01d_0001;
    const NEW: u64 = 0x0ee0_0ee0_0ee0_0002;
    let me = crate::cpu::this_id();
    let Some(other) = crate::smp::active_cpus().iter().find(|&c| c != me) else {
        return Ok(());
    };
    let mut f1 = crate::FRAME_ALLOCATOR
        .alloc_frame()
        .ok_or(("tlb_canary_alloc", 0))?;
    let mut f2 = crate::FRAME_ALLOCATOR
        .alloc_frame()
        .ok_or(("tlb_canary_alloc", 0))?;
    f1.as_bytes_mut()[..8].copy_from_slice(&OLD.to_ne_bytes());
    f2.as_bytes_mut()[..8].copy_from_slice(&NEW.to_ne_bytes());
    let r = canary_run(f1.phys_u64(), f2.phys_u64(), other, pages);
    drop((f1, f2));
    match r? {
        (OLD, NEW) => Ok(()),
        (OLD, seen) => Err(("tlb_canary_stale", seen)),
        (seen, _) => Err(("tlb_canary_first", seen)),
    }
}

/// Map `f1`, have `cpu` read it, retarget to `f2`, have it read again:
/// what it saw. The flushes are of `pages` pages.
fn canary_run(f1: u64, f2: u64, cpu: u32, pages: u64) -> Result<(u64, u64), (&'static str, u64)> {
    use crate::mm::pgtable::ioremap::{ioremap, iounmap, retarget};
    // SAFETY: a frame this test owns and does not touch through the
    // direct map while the uncached alias exists (lockdep self-test)
    let page =
        unsafe { ioremap(f1, crate::mm::PAGE_SIZE) }.map_err(|_| ("tlb_canary_ioremap", 0))?;
    let va = page.addr() as u64;
    CANARY_VA.store(page.cast(), Ordering::Release);
    CANARY_PHASE.store(0, Ordering::Release);
    let r = (|| {
        kthread_run("tlb-canary", Some(cpu), canary_reader)
            .map_err(|e| ("tlb_canary_thread", e.errno() as u64))?;
        if !canary_wait(1) {
            return Err(("tlb_canary_hang", 1));
        }
        // SAFETY: `va` is this test's ioremap page; `f2` a frame it owns
        // and touches through no other mapping meanwhile
        unsafe { retarget(va, f2, pages * crate::mm::PAGE_SIZE) }
            .map_err(|_| ("tlb_canary_remap", 0))?;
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
    unsafe { iounmap(page, crate::mm::PAGE_SIZE) };
    r
}
