//! TCP memory accounting (Linux tcp_memory_allocated, sysctl_tcp_mem,
//! tcp_memory_pressure, tcp_sockets_allocated; the policy is
//! `TcpCb::mem_schedule`, Linux __sk_mem_raise_allocated).
//!
//! Global, as Linux: one count of the quanta all connections' queues
//! hold, limited by `tcp_mem` (min, pressure, max) sized from RAM at
//! boot (tcp_init_mem) and set through /proc/sys/net/ipv4/tcp_mem.
//! Connections add before their queues grow and subtract on failure, so
//! a check never races its charge. Each CPU batches its changes in a
//! forward reserve and moves it to the global count past
//! net.core.mem_pcpu_rsv either way (Linux per_cpu_fw_alloc), so the
//! shared count is touched once per megabyte, not per segment; the
//! limits are checked against the global count, which lags by up to the
//! reserve per CPU, as Linux. Relaxed throughout: these are counts and a
//! mode flag, publishing no other data.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicIsize, AtomicU64, AtomicUsize, Ordering};

use crate::net::core::proto_mem::ProtoMem;
use crate::time::timer::TimerList;
use crate::util::error::KernelError;

pub use crate::net::core::proto_mem::{QUANTUM, pages as quanta};

crate::percpu! {
    /// Each CPU's changes not yet in `MEM` (Linux
    /// tcp_memory_per_cpu_fw_alloc): written only by its CPU, with
    /// this_cpu adds (`PerCpu::this_add_return`; the kernel is not
    /// preemptive, so a step stays on one CPU), drained by its CPU too
    static FW_ALLOC: AtomicIsize = AtomicIsize::new(0);
}
/// tcp_mem in quanta; the boot value is the floor tcp_init_mem
/// allows (128) until `init` sizes it
// SAFETY: `FW_ALLOC` is private to this module and only mutated by its owning
// CPU via `MEM.add`/`MEM.sub`/`MEM.drain`.
#[cfg(not(test))]
static MEM: ProtoMem = unsafe { ProtoMem::new(&FW_ALLOC, [96, 128, 192]) };
/// Host tests run in parallel against this one global count and never
/// call `init`: limits no test reaches, so none sees another's memory
// SAFETY: `FW_ALLOC` is private to this module and only mutated by its owning
// CPU via `MEM.add`/`MEM.sub`/`MEM.drain`.
#[cfg(test)]
static MEM: ProtoMem = unsafe { ProtoMem::new(&FW_ALLOC, [1 << 30, 1 << 30, 1 << 30]) };
/// Linux tcp_memory_pressure: past tcp_mem[1], until back under [0];
/// when it began (ms, never 0), 0 when off
static PRESSURE: AtomicU64 = AtomicU64::new(0);
/// TCP control blocks alive (Linux tcp_sockets_allocated)
static SOCKETS: AtomicUsize = AtomicUsize::new(0);
crate::percpu! {
    /// Orphaned connections, every namespace's, per CPU (Linux
    /// tcp_orphan_count): a part may go negative, the sum does not
    static ORPHANS: AtomicIsize = AtomicIsize::new(0);
}
/// net.ipv4.tcp_max_orphans (Linux sysctl_tcp_max_orphans: half the
/// ehash entries, set with the tables, `set_max_orphans`)
static MAX_ORPHANS: AtomicI32 = AtomicI32::new(512);
/// Linux tcp_orphan_cache: the orphan sum as `ORPHAN_TIMER` last took
/// it
static ORPHAN_CACHE: AtomicUsize = AtomicUsize::new(0);
/// Linux TCP_ORPHAN_TIMER_PERIOD (ns)
const ORPHAN_PERIOD_NS: u64 = 100_000_000;
/// Linux tcp_orphan_timer: refreshes `ORPHAN_CACHE` every period, from
/// boot (`init`) on
static ORPHAN_TIMER: TimerList = TimerList::new(orphan_update, 0);

/// Size tcp_mem from free memory (Linux tcp_init_mem: 1/16 of the
/// buffer pages, at least 128, as 3/4 : 1 : 3/2 of it)
pub fn init() {
    MEM.init_from_ram(16);
}

/// Start the orphan count's refresh once timers run (Linux tcp_init
/// arms tcp_orphan_timer from inet_init, an fs initcall, after the
/// timer bases exist)
pub fn start() {
    orphan_timer_arm();
}

/// Arm `ORPHAN_TIMER` a period from now
fn orphan_timer_arm() {
    let at = crate::time::monotonic_ns().saturating_add(ORPHAN_PERIOD_NS);
    let _ = core::pin::Pin::static_ref(&ORPHAN_TIMER).mod_timer_ns(at);
}

/// Linux tcp_orphan_update (`ktimers/N`): take the orphan sum, again in
/// a period
fn orphan_update(_: &TimerList) {
    orphan_refresh();
    orphan_timer_arm();
}

/// Take the orphan sum into `ORPHAN_CACHE`
fn orphan_refresh() {
    ORPHAN_CACHE.store(orphans(), Ordering::Relaxed);
}

/// tcp_mem[i] (Linux sk_prot_mem_limits)
pub fn limit(i: usize) -> usize {
    MEM.limit(i)
}

/// Add `amt` quanta (Linux sk_memory_allocated_add)
pub fn add(amt: usize) {
    MEM.add(amt);
}

/// Give back `amt` quanta (Linux sk_memory_allocated_sub)
pub fn sub(amt: usize) {
    MEM.sub(amt);
}

/// Quanta held, as the limits see it (Linux sk_memory_allocated /
/// proto_memory_allocated: the global count, never below 0)
pub fn allocated() -> usize {
    MEM.allocated()
}

pub fn under_pressure() -> bool {
    PRESSURE.load(Ordering::Relaxed) != 0
}

/// Linux tcp_enter_memory_pressure (a mode, not a decision; the load
/// spares the cache line): true for the one caller that began it
pub fn enter_pressure() -> bool {
    if PRESSURE.load(Ordering::Relaxed) != 0 {
        return false;
    }
    let now = crate::time::monotonic_ms().max(1);
    PRESSURE
        .compare_exchange(0, now, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
}

/// Linux tcp_leave_memory_pressure: how long it lasted (ms), for the
/// one caller that ended it
pub fn leave_pressure() -> Option<u64> {
    if PRESSURE.load(Ordering::Relaxed) == 0 {
        return None;
    }
    match PRESSURE.swap(0, Ordering::Relaxed) {
        0 => None,
        t => Some(crate::time::monotonic_ms().saturating_sub(t)),
    }
}

pub fn sockets() -> usize {
    SOCKETS.load(Ordering::Relaxed)
}

/// Orphaned connections (Linux tcp_orphan_count_sum)
pub fn orphans() -> usize {
    let n: isize = ORPHANS
        .for_each_possible()
        .map(|(_, c)| c.load(Ordering::Relaxed))
        .sum();
    n.max(0) as usize
}

/// Linux tcp_too_many_orphans: the cached orphan count, doubled
/// `shift` times for a connection that looks dead, past
/// tcp_max_orphans
pub fn too_many_orphans(shift: u32) -> bool {
    let n = ORPHAN_CACHE.load(Ordering::Relaxed) as i64;
    (n << shift) > i64::from(MAX_ORPHANS.load(Ordering::Relaxed))
}

/// Linux tcp_check_oom: too many orphans, or a connection with
/// `wmem` bytes queued past the hard memory limit
pub fn check_oom(shift: u32, wmem: usize) -> bool {
    too_many_orphans(shift) || out_of_memory(wmem)
}

/// Linux tcp_init: tcp_max_orphans is half the ehash entries
pub fn set_max_orphans(ehash: usize) {
    let v = (ehash / 2).min(i32::MAX as usize) as i32;
    MAX_ORPHANS.store(v, Ordering::Relaxed);
}

/// /proc/sys/net/ipv4/tcp_max_orphans (machine-wide: in the initial
/// network namespace's tree only, Linux ipv4_table)
pub fn max_orphans_show() -> Vec<i64> {
    alloc::vec![i64::from(MAX_ORPHANS.load(Ordering::Relaxed))]
}

/// tcp_max_orphans write (Linux proc_dointvec: any int)
pub fn max_orphans_store(v: &[i64]) -> Result<(), KernelError> {
    crate::sysctl::range(v[0], i64::from(i32::MIN), i64::from(i32::MAX))?;
    MAX_ORPHANS.store(v[0] as i32, Ordering::Relaxed);
    Ok(())
}

/// A connection counted as an orphan (closed by its owner, or a child
/// its listener let go) until it is destroyed or dropped (Linux
/// this_cpu_inc(tcp_orphan_count) in __tcp_close and
/// inet_child_forget, the dec in inet_csk_destroy_sock)
pub struct Orphan(());

impl Orphan {
    pub fn new() -> Self {
        // SAFETY: ORPHANS slots are only mutated by their owning CPU.
        unsafe { ORPHANS.this_add(1) };
        Self(())
    }
}

impl Drop for Orphan {
    fn drop(&mut self) {
        // SAFETY: ORPHANS slots are only mutated by their owning CPU.
        unsafe { ORPHANS.this_add(-1) };
    }
}

/// A connection's quanta in the global count: the queues' bytes rounded
/// up, never more (Linux sk_forward_alloc, reclaimed below a page on
/// every uncharge). Counts the socket while it lives (Linux
/// sk_sockets_allocated_inc/dec) and returns the quanta on drop.
pub struct Held(usize);

impl Held {
    /// Quanta held
    pub fn get(&self) -> usize {
        self.0
    }

    /// Hold `n` quanta: the caller has added or subtracted the change
    pub fn set(&mut self, n: usize) {
        self.0 = n;
    }
}

impl Default for Held {
    fn default() -> Self {
        SOCKETS.fetch_add(1, Ordering::Relaxed);
        Self(0)
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        sub(self.0);
        SOCKETS.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A connection with `wmem` (sk_wmem_queued) of its own queued while
/// the total is past the hard limit (Linux tcp_out_of_memory)
pub fn out_of_memory(wmem: usize) -> bool {
    wmem > crate::net::sock::MIN_SNDBUF as usize && allocated() > limit(2)
}

/// /proc/sys/net/ipv4/tcp_mem (machine-wide: in the initial network
/// namespace's tree only, `sysctl::INIT_CTLS`)
pub fn sysctl_show() -> Vec<i64> {
    MEM.sysctl_show()
}

/// tcp_mem write (Linux proc_doulongvec_minmax without bounds:
/// negative values are EINVAL)
pub fn sysctl_store(v: &[i64]) -> Result<(), KernelError> {
    MEM.sysctl_store(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// tcp_too_many_orphans reads the cache the timer refreshes (Linux
    /// tcp_orphan_cache, tcp_orphan_update), never the live sum
    #[test]
    fn orphan_cache_from_timer() {
        orphan_refresh();
        let cached = ORPHAN_CACHE.load(Ordering::Relaxed);
        let held: alloc::vec::Vec<Orphan> = (0..3).map(|_| Orphan::new()).collect();
        let _ = too_many_orphans(0);
        assert_eq!(ORPHAN_CACHE.load(Ordering::Relaxed), cached);
        orphan_refresh();
        assert_eq!(ORPHAN_CACHE.load(Ordering::Relaxed), orphans());
        assert!(orphans() >= 3);
        drop(held);
    }
}
