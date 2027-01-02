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

use super::cb::TcpCb;
use crate::net::core::proto_mem::ProtoMem;
use crate::net::mib::{LINUX_MIB_TCPMEMORYPRESSURES, LINUX_MIB_TCPMEMORYPRESSURESCHRONO};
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
/// Cached orphan count and threshold (Linux `tcp_orphan_cache` and
/// `sysctl_tcp_max_orphans`): `too_many` reads the cached sum refreshed by
/// the periodic timer, never the live per-CPU sum.
struct OrphanCache {
    cache: AtomicUsize,
    max: AtomicI32,
}

impl OrphanCache {
    const fn new(max: i32) -> Self {
        Self {
            cache: AtomicUsize::new(0),
            max: AtomicI32::new(max),
        }
    }

    fn refresh(&self, live: usize) {
        self.cache.store(live, Ordering::Relaxed);
    }

    fn cached(&self) -> usize {
        self.cache.load(Ordering::Relaxed)
    }

    /// Linux `tcp_too_many_orphans`: cached orphan count, shifted left by
    /// `shift` for connections that look dead, past `tcp_max_orphans`.
    fn too_many(&self, shift: u32) -> bool {
        let n = self.cached() as i64;
        (n << shift) > i64::from(self.max.load(Ordering::Relaxed))
    }

    fn max(&self) -> i32 {
        self.max.load(Ordering::Relaxed)
    }

    fn set_max(&self, v: i32) {
        self.max.store(v, Ordering::Relaxed);
    }
}

/// Linux `tcp_orphan_cache` and `sysctl_tcp_max_orphans` (half the ehash
/// entries, set with the tables via `set_max_orphans`).
static ORPHAN_CACHE: OrphanCache = OrphanCache::new(512);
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
fn orphan_update(_: *const TimerList) {
    orphan_refresh();
    orphan_timer_arm();
}

/// Take the orphan sum into `ORPHAN_CACHE`
fn orphan_refresh() {
    ORPHAN_CACHE.refresh(orphans());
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
fn leave_pressure() -> Option<u64> {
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
fn too_many_orphans(shift: u32) -> bool {
    ORPHAN_CACHE.too_many(shift)
}

/// Linux tcp_check_oom: too many orphans, or a connection with
/// `wmem` bytes queued past the hard memory limit
pub fn check_oom(shift: u32, wmem: usize) -> bool {
    too_many_orphans(shift) || out_of_memory(wmem)
}

/// Linux tcp_init: tcp_max_orphans is half the ehash entries
pub fn set_max_orphans(ehash: usize) {
    let v = (ehash / 2).min(i32::MAX as usize) as i32;
    ORPHAN_CACHE.set_max(v);
}

/// /proc/sys/net/ipv4/tcp_max_orphans (machine-wide: in the initial
/// network namespace's tree only, Linux ipv4_table)
pub fn max_orphans_show() -> Vec<i64> {
    alloc::vec![i64::from(ORPHAN_CACHE.max())]
}

/// tcp_max_orphans write (Linux proc_dointvec: any int)
pub fn max_orphans_store(v: &[i64]) -> Result<(), KernelError> {
    crate::sysctl::range(v[0], i64::from(i32::MIN), i64::from(i32::MAX))?;
    ORPHAN_CACHE.set_max(v[0] as i32);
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
    wmem > crate::net::core::sock::MIN_SNDBUF as usize && allocated() > limit(2)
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

/// Which queue a charge is for (Linux SK_MEM_SEND / SK_MEM_RECV)
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum MemKind {
    Send,
    Recv,
}

impl TcpCb {
    /// Truesize in the queues (Linux sk_wmem_queued + sk_rmem_alloc)
    pub(super) fn mem_used(&self) -> usize {
        self.wmem_queued + self.rmem_alloc()
    }

    /// `size` more bytes fit in the memory already held (Linux: an
    /// skb's truesize within sk_forward_alloc, header prediction's test)
    pub(super) fn rmem_fits(&self, size: usize) -> bool {
        quanta(self.mem_used() + size) <= self.held.get()
    }

    /// Cover `size` more bytes before queueing them (Linux
    /// sk_wmem_schedule / sk_rmem_schedule): what the held quanta lack
    /// is added to the global count first, then checked, and taken back
    /// on failure (__sk_mem_raise_allocated), so racing connections
    /// never all pass one check
    pub(super) fn mem_schedule(&mut self, size: usize, kind: MemKind) -> bool {
        let need = quanta(self.mem_used() + size);
        if need <= self.held.get() {
            return true;
        }
        let amt = need - self.held.get();
        add(amt);
        if self.mem_raise(allocated(), size, kind) {
            self.held.set(need);
            return true;
        }
        sub(amt);
        false
    }

    /// May the total, `allocated` with this charge in it, stand (Linux
    /// __sk_mem_raise_allocated)? Under tcp_mem[0] always, leaving
    /// pressure; past [1] pressure starts; past [2] never, except a
    /// sender filling its own buffer (suppress_allocation for
    /// SOCK_STREAM: it cannot wait for memory it is not using). Between,
    /// when not under pressure, or for a connection under its
    /// tcp_rmem[0] / tcp_wmem[0] floor or using less than an even share
    /// of [2]. A sender refused has its buffer moderated
    /// (sk_stream_moderate_sndbuf).
    fn mem_raise(&mut self, cur_allocated: usize, size: usize, kind: MemKind) -> bool {
        if cur_allocated <= limit(0) {
            if let Some(ms) = leave_pressure() {
                self.net_add(LINUX_MIB_TCPMEMORYPRESSURESCHRONO, ms);
            }
            return true;
        }
        if cur_allocated > limit(1) && enter_pressure() {
            self.net_stat(LINUX_MIB_TCPMEMORYPRESSURES);
        }
        if cur_allocated <= limit(2) {
            let floor = match kind {
                MemKind::Recv => self.rmem_alloc() < self.cfg.rmem_min as usize,
                MemKind::Send => self.wmem_queued < self.cfg.wmem_min as usize,
            };
            if floor {
                return true;
            }
            if !under_pressure() || limit(2) > sockets() * self.held.get() {
                return true;
            }
        }
        // suppress_allocation
        if kind != MemKind::Send {
            return false;
        }
        self.moderate_sndbuf();
        self.wmem_queued + size >= self.sndbuf as usize
    }

    /// Charge `size` more bytes without a limit (Linux
    /// sk_forced_mem_schedule)
    pub(super) fn mem_force(&mut self, size: usize) {
        let need = quanta(self.mem_used() + size);
        if need > self.held.get() {
            add(need - self.held.get());
            self.held.set(need);
        }
    }

    /// Settle the held quanta on the queues (Linux sk_mem_uncharge +
    /// sk_mem_reclaim; up only for a charge already granted or forced,
    /// sk_forced_mem_schedule)
    pub(super) fn mem_settle(&mut self) {
        let now = quanta(self.mem_used());
        if now >= self.held.get() {
            add(now - self.held.get());
        } else {
            sub(self.held.get() - now);
        }
        self.held.set(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// tcp_too_many_orphans reads the cache the timer refreshes (Linux
    /// tcp_orphan_cache, tcp_orphan_update), never the live sum
    #[test]
    fn orphan_cache_from_timer() {
        let cache = OrphanCache::new(4);
        let mut live = 2usize;
        cache.refresh(live);
        assert_eq!(cache.cached(), 2);
        assert!(!cache.too_many(0));
        assert!(!cache.too_many(1));
        assert!(cache.too_many(2));

        // Live count rises past max, but without a timer refresh the cache
        // keeps the old value and `too_many(0)` does not observe it.
        live += 3;
        assert!(!cache.too_many(0));
        assert_eq!(cache.cached(), 2);

        cache.refresh(live);
        assert_eq!(cache.cached(), 5);
        assert!(cache.too_many(0));

        // Also exercise the live `Orphan` guard add/sub path.
        let held: alloc::vec::Vec<Orphan> = (0..3).map(|_| Orphan::new()).collect();
        assert!(orphans() >= 3);
        drop(held);
    }
}
