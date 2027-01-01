//! Address-space identifiers (ASIDs) allocated by generation (Linux
//! arch/arm64/mm/context.c)
//!
//! An address space's `id` (an `AtomicU64` in its arch TLB context) holds
//! `generation | asid`, 0 before it first runs. Each CPU's running ASID
//! (`active`), rollover reservation (`reserved`), and pending full-TLB
//! flush flag (`flush_pending`) live in its own per-CPU area
//! (`CPU_ASIDS: PerCpu<AsidCpuSlot>`, Linux `DEFINE_PER_CPU`
//! `active_asids` / `reserved_asids`). When the ASID space runs out, the
//! generation is bumped (rollover): the bitmap restarts with only the
//! ASIDs still in use on some CPU (`active`, or `reserved` for a CPU that
//! has not switched since an earlier rollover), every CPU must flush its
//! TLB before its next switch (`flush_pending`), and an address space
//! from an older generation gets a new ASID at its next switch, keeping
//! its old number if it is free or reserved.
//!
//! Fast path (no lock): the address space's generation is current and
//! this CPU's `active` entry is swapped from non-zero to its ASID; a
//! rollover in progress zeroes `active` entries first (`flush_context`),
//! so the swap fails and the slow path takes the lock. The lock
//! (`ASID lock`, an IrqSpinlock: the switch runs with interrupts off) is
//! one global, like Linux cpu_asid_lock: ASIDs are a machine-wide
//! namespace and the slow path runs once per generation per address
//! space.
//!
//! Generic over the ASID count so that the host unit tests (`make
//! test-arm`) can run it with a small ASID space.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::cpu::PerCpu;
use crate::sync::IrqSpinlock;
use crate::util::bitmap::{find_next_zero_bit, set_bit, test_and_set_bit};

/// Largest supported ASID space (16-bit ASIDs)
const MAX_ASIDS: usize = 1 << 16;

/// Per-CPU ASID state (Linux `active_asids`, `reserved_asids`, and
/// `tlb_flush_pending`). Placed in each CPU's per-CPU area via
/// [`CPU_ASIDS`] so `switch_mm` never false-shares cache lines across CPUs.
pub struct AsidCpuSlot {
    /// `generation | asid` running on this CPU, 0 during a rollover.
    active: AtomicU64,
    /// ASID kept for a CPU that did not switch since the last rollover
    /// (its `active` entry was 0); accessed only under `AsidAlloc.inner`.
    reserved: AtomicU64,
    /// Flush the TLB before the next switch (rollover); accessed only
    /// under `AsidAlloc.inner`.
    flush_pending: AtomicBool,
}

impl AsidCpuSlot {
    /// An empty per-CPU ASID slot.
    pub const fn new() -> Self {
        Self {
            active: AtomicU64::new(0),
            reserved: AtomicU64::new(0),
            flush_pending: AtomicBool::new(false),
        }
    }
}

crate::percpu! {
    /// Per-CPU ASID slots backing the machine's global ASID allocator.
    pub static CPU_ASIDS: AsidCpuSlot = AsidCpuSlot::new();
}

struct Inner {
    /// ASIDs handed out in the current generation (bit 0 never: the
    /// kernel's ASID)
    map: [u64; MAX_ASIDS / 64],
    /// Where the next search starts
    cur_idx: usize,
}

/// An ASID allocator (one per machine, backed by `slots`)
pub struct AsidAlloc<'a> {
    /// log2 of the number of ASIDs
    bits: AtomicU64,
    /// Current generation (multiples of the ASID count)
    generation: AtomicU64,
    /// Per-CPU active/reserved/flush-pending ASID slots
    slots: &'a PerCpu<AsidCpuSlot>,
    inner: IrqSpinlock<Inner>,
}

impl<'a> AsidAlloc<'a> {
    /// An allocator of 2^`bits` ASIDs using per-CPU storage `slots`
    pub const fn new(bits: u32, slots: &'a PerCpu<AsidCpuSlot>) -> Self {
        Self {
            bits: AtomicU64::new(bits as u64),
            generation: AtomicU64::new(1 << bits),
            slots,
            inner: IrqSpinlock::new(Inner {
                map: [0; MAX_ASIDS / 64],
                cur_idx: 1,
            }),
        }
    }

    /// Set the ASID width (boot, before any address space runs)
    pub fn set_bits(&self, bits: u32) {
        self.bits.store(u64::from(bits), Ordering::Relaxed);
        self.generation.store(1 << bits, Ordering::Relaxed);
    }

    /// The ASID width
    pub fn bits(&self) -> u32 {
        self.bits.load(Ordering::Relaxed) as u32
    }

    fn count(&self) -> usize {
        1 << self.bits()
    }

    /// The ASID number of `id`
    pub fn asid(&self, id: u64) -> u64 {
        id & (self.count() as u64 - 1)
    }

    /// `id` belongs to the current generation
    fn gen_match(&self, id: u64) -> bool {
        (id ^ self.generation.load(Ordering::Acquire)) >> self.bits() == 0
    }

    /// The ASID for the address space with context `id` about to run on
    /// `cpu` (Linux check_and_switch_context), interrupts off; true if
    /// this CPU must flush its whole TLB first (a rollover happened).
    pub fn switch(&self, cpu: u32, id: &AtomicU64) -> (u64, bool) {
        let slot = self.slots.get(cpu);
        // Acquire pairs with slow-path Release stores to `id` and
        // `generation` after `flush_context` clears `active`, so a CPU
        // seeing a post-rollover `id`/`generation` also sees
        // `slot.active == 0` and takes the slow path to flush its TLB.
        let cur = id.load(Ordering::Acquire);
        let old_active = slot.active.load(Ordering::Relaxed);
        if old_active != 0
            && self.gen_match(cur)
            && slot
                .active
                .compare_exchange(old_active, cur, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            return (self.asid(cur), false);
        }
        let mut inner = self.inner.lock();
        let mut cur = id.load(Ordering::Relaxed);
        if !self.gen_match(cur) {
            cur = self.new_context(&mut inner, cur);
            id.store(cur, Ordering::Release);
        }
        let flush = slot.flush_pending.swap(false, Ordering::Relaxed);
        slot.active.store(cur, Ordering::Release);
        (self.asid(cur), flush)
    }

    /// A current-generation id for an address space whose id is `old`
    /// (Linux new_context): its old ASID again if a CPU still holds it
    /// reserved or it is free, else the next free one, rolling over if
    /// none is left
    fn new_context(&self, inner: &mut Inner, old: u64) -> u64 {
        let mut generation = self.generation.load(Ordering::Relaxed);
        if old != 0 {
            let new = generation | self.asid(old);
            if self.update_reserved(inner, old, new) {
                return new;
            }
            if !test_and_set_bit(&mut inner.map, self.asid(old) as usize) {
                return new;
            }
        }
        let count = self.count();
        let mut asid = find_next_zero_bit(&inner.map, count, inner.cur_idx);
        if asid == count {
            let next_gen = generation + count as u64;
            // Clear every CPU's `active` before publishing `next_gen` with
            // Release so fast-path readers cannot match the new generation
            // while observing a stale non-zero `active`.
            self.flush_context(inner);
            self.generation.store(next_gen, Ordering::Release);
            generation = next_gen;
            asid = find_next_zero_bit(&inner.map, count, 1);
            assert!(asid < count, "no ASID after rollover");
        }
        set_bit(&mut inner.map, asid);
        inner.cur_idx = asid;
        generation | asid as u64
    }

    /// Rollover (Linux flush_context): restart the bitmap with the ASIDs
    /// each CPU runs (or kept reserved), and have every CPU flush
    fn flush_context(&self, inner: &mut Inner) {
        // A rollover keeps one ASID per CPU, so there must be more ASIDs
        // than CPUs (plus ASID 0)
        assert!(
            self.count() > crate::cpu::num_online_cpus() as usize + 1,
            "too few ASIDs for the CPUs"
        );
        inner.map.fill(0);
        for (_, slot) in self.slots.for_each_possible() {
            let mut asid = slot.active.swap(0, Ordering::AcqRel);
            // A CPU that did not switch since the last rollover runs
            // the address space it reserved then
            if asid == 0 {
                asid = slot.reserved.load(Ordering::Relaxed);
            }
            // Bit 0 (the kernel's ASID) may be marked by an idle CPU: harmless
            set_bit(&mut inner.map, self.asid(asid) as usize);
            slot.reserved.store(asid, Ordering::Relaxed);
            slot.flush_pending.store(true, Ordering::Relaxed);
        }
    }

    /// A CPU holding `old` reserved now holds `new` (same ASID, current
    /// generation); true if any did (Linux check_update_reserved_asid)
    fn update_reserved(&self, _inner: &mut Inner, old: u64, new: u64) -> bool {
        let mut hit = false;
        for (_, slot) in self.slots.for_each_possible() {
            if slot.reserved.load(Ordering::Relaxed) == old {
                slot.reserved.store(new, Ordering::Relaxed);
                hit = true;
            }
        }
        hit
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use crate::util::cpumask::NR_CPUS;
    use std::boxed::Box;

    /// Run `f` with a fresh allocator of 2^`bits` ASIDs backed by its own
    /// isolated `PerCpu<AsidCpuSlot>` (boxed: the bitmap is large).
    fn with_alloc(bits: u32, f: impl FnOnce(&AsidAlloc<'_>)) {
        let slots = Box::new(PerCpu::new([const { AsidCpuSlot::new() }; NR_CPUS]));
        let a = Box::new(AsidAlloc::new(bits, &slots));
        f(&a);
    }

    #[test]
    fn distinct_asids_in_one_generation() {
        with_alloc(4, |a| {
            let ids: std::vec::Vec<AtomicU64> = (0..15).map(|_| AtomicU64::new(0)).collect();
            let mut seen = std::collections::BTreeSet::new();
            for id in &ids {
                let (asid, flush) = a.switch(0, id);
                assert!(!flush);
                assert_ne!(asid, 0, "ASID 0 is the kernel's");
                assert!(seen.insert(asid), "ASID {asid} handed out twice");
            }
        });
    }

    #[test]
    fn asid_zero_never_handed_out() {
        with_alloc(3, |a| {
            // ASIDs 1..7 for 4 CPUs: a rollover every few switches
            let ids: std::vec::Vec<AtomicU64> = (0..11).map(|_| AtomicU64::new(0)).collect();
            for round in 0..50 {
                for (i, id) in ids.iter().enumerate() {
                    let (asid, _) = a.switch(((i + round) % 4) as u32 % NR_CPUS as u32, id);
                    assert_ne!(asid, 0, "ASID 0 is the kernel threads'");
                }
            }
        });
    }

    #[test]
    fn fast_path_keeps_asid() {
        with_alloc(4, |a| {
            let id = AtomicU64::new(0);
            let (first, _) = a.switch(1, &id);
            let (again, flush) = a.switch(1, &id);
            assert_eq!(first, again);
            assert!(!flush);
        });
    }

    #[test]
    fn rollover_flushes_every_cpu_once() {
        with_alloc(3, |a| {
            // ASIDs 1..7
            let ids: std::vec::Vec<AtomicU64> = (0..8).map(|_| AtomicU64::new(0)).collect();
            for id in &ids[..7] {
                a.switch(0, id);
            }
            // The eighth address space rolls the generation over
            let (_, flush) = a.switch(0, &ids[7]);
            assert!(
                flush,
                "the rolling CPU flushes before using the new generation"
            );
            let (_, flush) = a.switch(2, &ids[0]);
            assert!(flush, "another CPU flushes at its next switch");
            let (_, flush) = a.switch(2, &ids[1]);
            assert!(!flush, "once");
        });
    }

    #[test]
    fn rollover_keeps_running_asids() {
        with_alloc(3, |a| {
            let ids: std::vec::Vec<AtomicU64> = (0..9).map(|_| AtomicU64::new(0)).collect();
            // CPU 1 runs ids[0]; CPU 0 then exhausts the space
            let (on_cpu1, _) = a.switch(1, &ids[0]);
            for id in &ids[1..8] {
                a.switch(0, id);
            }
            // ids[0] is still running on CPU 1 (reserved across the
            // rollover): it keeps its ASID, and nobody else gets it
            let (kept, _) = a.switch(1, &ids[0]);
            assert_eq!(kept, on_cpu1);
            let mut others = std::vec::Vec::new();
            for id in &ids[1..9] {
                let (x, _) = a.switch(3, id);
                others.push(x);
            }
            assert!(
                others.iter().all(|&x| x != kept),
                "ASID {kept} running on CPU 1 handed to another address space"
            );
        });
    }

    #[test]
    fn reserved_asid_survives_two_rollovers() {
        with_alloc(2, |a| {
            // ASIDs 1..3
            let ids: std::vec::Vec<AtomicU64> = (0..6).map(|_| AtomicU64::new(0)).collect();
            let (mine, _) = a.switch(1, &ids[0]); // CPU 1 never switches again
            for id in &ids[1..] {
                a.switch(0, id);
            }
            for id in &ids[1..] {
                a.switch(0, id);
            }
            // CPU 1 still runs ids[0]: it must still own its ASID
            let (now, _) = a.switch(1, &ids[0]);
            assert_eq!(now, mine);
            for id in &ids[1..] {
                let (x, _) = a.switch(0, id);
                if x == mine {
                    panic!("ASID {mine} reserved by CPU 1 handed to another address space");
                }
                a.switch(0, &ids[1]);
            }
        });
    }
}
