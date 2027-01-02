//! Page-state counters (Linux mm/vmstat.c, node_stat_item): a global
//! count per item plus a difference per CPU, folded into the global once
//! it passes a threshold, and every second by its CPU's tick (Linux
//! vmstat_update every sysctl_stat_interval). An update touches only its
//! CPU's word (interrupts off, a load and a store) and the shared line
//! once per threshold changes; a read is one load of the global, off by
//! at most the threshold per CPU for at most a second (Linux
//! global_node_page_state).
//!
//! Events (Linux vm_event_states) only count up: a word per CPU, summed
//! by the reader. /proc/vmstat shows both.

use crate::fs::seq_file::SeqBuf;
use crate::mm::PAGE_SHIFT;
use core::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering};

/// A counter (Linux enum node_stat_item)
#[derive(Clone, Copy)]
pub enum Item {
    /// Page-cache pages (NR_FILE_PAGES)
    FilePages,
    /// Dirty page-cache pages (NR_FILE_DIRTY)
    FileDirty,
    /// Pages of unevictable mappings (NR_UNEVICTABLE)
    Unevictable,
    /// tmpfs and shared memory pages (NR_SHMEM)
    Shmem,
}

/// How many items there are: one past the last
const N: usize = Item::Shmem as usize + 1;

/// The folded counts (Linux vm_node_stat)
static GLOBAL: [AtomicI64; N] = [const { AtomicI64::new(0) }; N];

/// A CPU's unfolded parts and tick count: written by its CPU alone,
/// interrupts off (Linux per_cpu_nodestat.vm_node_stat_diff)
struct Diff {
    d: [AtomicI64; N],
    ticks: AtomicU32,
}

crate::percpu! {
    static DIFF: Diff = Diff {
        d: [const { AtomicI64::new(0) }; N],
        ticks: AtomicU32::new(0),
    };
}

/// Add `v` to `item` (Linux mod_node_page_state)
pub fn add(item: Item, v: i64) {
    let _irq = crate::sync::local_irq_guard();
    let w = &DIFF.this().d[item as usize];
    let x = w.load(Ordering::Relaxed) + v;
    if x.abs() > threshold() {
        GLOBAL[item as usize].fetch_add(x, Ordering::Relaxed);
        w.store(0, Ordering::Relaxed);
    } else {
        w.store(x, Ordering::Relaxed);
    }
}

/// `item`, unfolded parts left out, never below 0 (Linux
/// global_node_page_state)
pub fn read(item: Item) -> u64 {
    GLOBAL[item as usize].load(Ordering::Relaxed).max(0) as u64
}

/// An event (Linux enum vm_event_item)
#[derive(Clone, Copy)]
pub enum Event {
    /// Sectors read from block devices (PGPGIN)
    PgPgIn,
    /// Sectors written to them (PGPGOUT)
    PgPgOut,
    /// Pages read from swap (PSWPIN)
    PswpIn,
    /// Pages written to swap (PSWPOUT)
    PswpOut,
    /// Page faults (PGFAULT)
    PgFault,
    /// Those that had to read their page (PGMAJFAULT)
    PgMajFault,
}

/// How many events there are: one past the last
const NR_EVENTS: usize = Event::PgMajFault as usize + 1;

crate::percpu! {
    /// Written by its CPU alone, interrupts off
    static EVENTS: [AtomicU64; NR_EVENTS] = [const { AtomicU64::new(0) }; NR_EVENTS];
}

/// `n` more of `e` (Linux count_vm_events); any context
pub fn count(e: Event, n: u64) {
    let _irq = crate::sync::local_irq_guard();
    let w = &EVENTS.this()[e as usize];
    w.store(w.load(Ordering::Relaxed) + n, Ordering::Relaxed);
}

/// `e` on all CPUs (Linux all_vm_events)
fn events(e: Event) -> u64 {
    EVENTS
        .for_each_possible()
        .map(|(_, w)| w[e as usize].load(Ordering::Relaxed))
        .sum()
}

/// Register `/proc/vmstat` (Linux `init_mm_internals`).
pub fn proc_init() {
    if let Err(e) =
        crate::fs::filesystems::proc::proc_create_single("vmstat", 0o444, None, proc_vmstat)
    {
        crate::printkln!("ERR: procfs: vmstat: {:?}", e);
    }
}

/// /proc/vmstat: Linux's names, those hk counts, in Linux's order
fn proc_vmstat(m: &mut SeqBuf) -> Result<(), crate::util::error::KernelError> {
    use crate::mm::{
        alloc::slab,
        reclaim::{lru, swap},
    };
    use core::fmt::Write;
    let [inact_anon, act_anon, inact_file, act_file] = lru::LRUVEC.counts().map(|n| n as u64);
    for (name, v) in [
        ("nr_free_pages", crate::FRAME_ALLOCATOR.free_frames() as u64),
        ("nr_inactive_anon", inact_anon),
        ("nr_active_anon", act_anon),
        ("nr_inactive_file", inact_file),
        ("nr_active_file", act_file),
        ("nr_unevictable", read(Item::Unevictable)),
        (
            "nr_slab_unreclaimable",
            slab::slab_bytes() as u64 >> PAGE_SHIFT,
        ),
        ("nr_file_pages", read(Item::FilePages)),
        ("nr_dirty", read(Item::FileDirty)),
        ("nr_shmem", read(Item::Shmem)),
        ("nr_swapcached", swap::swap_state::total_cached()),
        // Sectors to kB (Linux vmstat_start)
        ("pgpgin", events(Event::PgPgIn) / 2),
        ("pgpgout", events(Event::PgPgOut) / 2),
        ("pswpin", events(Event::PswpIn)),
        ("pswpout", events(Event::PswpOut)),
        ("pgfault", events(Event::PgFault)),
        ("pgmajfault", events(Event::PgMajFault)),
    ] {
        let _ = writeln!(m, "{name} {v}");
    }
    Ok(())
}

/// Ticks between folds: a second (Linux sysctl_stat_interval = HZ)
const FOLD_TICKS: u32 = 100;

/// This CPU's tick (interrupts off): every second, fold its parts into
/// the globals (Linux vmstat_update -> refresh_cpu_vm_stats)
pub fn tick() {
    let me = DIFF.this();
    let t = me.ticks.load(Ordering::Relaxed) + 1;
    if t < FOLD_TICKS {
        me.ticks.store(t, Ordering::Relaxed);
        return;
    }
    me.ticks.store(0, Ordering::Relaxed);
    for (w, g) in me.d.iter().zip(&GLOBAL) {
        let x = w.load(Ordering::Relaxed);
        if x != 0 {
            g.fetch_add(x, Ordering::Relaxed);
            w.store(0, Ordering::Relaxed);
        }
    }
}

/// Per-CPU fold threshold (Linux `calculate_normal_threshold`:
/// `2 * fls(CPUs) * (1 + fls(memory in 128 MiB units))`, at most 125).
/// Starts at the 1-CPU minimum (`2`) during early boot and is recomputed once
/// SMP CPUs and RAM are online via [`refresh_thresholds`].
static THRESHOLD: AtomicI64 = AtomicI64::new(2);

fn threshold() -> i64 {
    THRESHOLD.load(Ordering::Relaxed)
}

/// Recompute the per-CPU vmstat fold threshold after SMP bring-up and memory
/// initialization (Linux `refresh_zone_stat_thresholds`).
pub fn refresh_thresholds() {
    let cpus = u64::from(crate::cpu::nr_cpu_ids().max(1));
    let mem = crate::FRAME_ALLOCATOR.stats().total_bytes >> 27;
    THRESHOLD.store(calc_threshold(cpus, mem), Ordering::Relaxed);
}

fn fls(v: u64) -> i64 {
    i64::from(u64::BITS - v.leading_zeros())
}

fn calc_threshold(cpus: u64, mem_128m: u64) -> i64 {
    (2 * fls(cpus) * (1 + fls(mem_128m))).min(125)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn threshold_as_linux() {
        // 4 CPUs, 2 GiB: 2 * 3 * (1 + 5) = 36
        assert_eq!(calc_threshold(4, 16), 36);
        // 1 CPU, 64 MiB: 2 * 1 * (1 + 0) = 2
        assert_eq!(calc_threshold(1, 0), 2);
        // Many CPUs and much memory: capped
        assert_eq!(calc_threshold(512, 4096), 125);
    }
}
