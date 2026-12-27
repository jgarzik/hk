//! Memory controller - memory usage limits, page charging, and memcg OOM
//!
//! Linux reference: `mm/memcontrol.c`, `mm/page_counter.c`.
//!
//! # Control Files
//! - `memory.max`: Hard limit in bytes (or `"max"` for unlimited)
//! - `memory.current`: Current hierarchical usage in bytes
//! - `memory.stat`: Breakdown (`anon`, `file`, `kernel`, `shmem`) in bytes
//! - `memory.events`: Limit and OOM counters (`max`, `oom`, `oom_kill`)
//!
//! # Page Charging & Locking (`doc/LOCKING.md`)
//! - Each non-root `MemoryState` gets a compact slot ID (`1..MAX_MEMCG_SLOTS`)
//!   in `MEMCG_TABLE` (`IrqRwLock<[Option<Arc<MemoryState>>; MAX_MEMCG_SLOTS]>`),
//!   a fixed BSS table so slot registration never allocates under `IrqRwLock`.
//! - Charged pages store `(kind << 14) | slot_id` in `Page.memcg_id: AtomicU16`.
//! - `uncharge_page_tag(tag, pages)` runs from `page_alloc::release` outside
//!   any allocator lock, taking `MEMCG_TABLE.read()` (IRQ-safe) and doing only
//!   lock-free atomic decrements up the `parent` chain.
//! - `try_charge_current` resolves the effective memory css (walking up to the
//!   nearest ancestor with a `Memory` css, Linux `cgroup_e_css`), charges up the
//!   `parent` chain, and on breach runs memcg-scoped reclaim before triggering
//!   `mm::reclaim::oom_kill::out_of_memory(OomScope::Memcg)`.

use alloc::sync::{Arc, Weak};
use core::any::Any;
use core::fmt::Write;
use core::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use spin::Once;

use crate::fs::seq_file::SeqBuf;

use crate::sync::{IrqRwLock, IrqSpinlock};
use crate::util::bitmap;
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;

use crate::cgroup::subsys::{CgroupSubsysOps, ControlFile, ControllerType, CssPrivate};
use crate::cgroup::{Cgroup, CgroupSubsysState};
use crate::mm::PAGE_SIZE;

/// Unlimited memory
pub const MEMORY_MAX_UNLIMITED: u64 = u64::MAX;

/// Maximum concurrent non-root memory cgroup slots (fits in low 14 bits of u16;
/// fixed-size table in BSS so `reserve_memcg_slot` and `publish_memcg_slot`
/// never allocate under the table's `IrqRwLock`)
const MAX_MEMCG_SLOTS: usize = 2048;
/// Number of `u64` words in a slot-ID bitmask covering `0..MAX_MEMCG_SLOTS`
pub const MEMCG_SLOT_WORDS: usize = MAX_MEMCG_SLOTS / 64;
const SLOT_MASK: u16 = 0x3FFF;
const KIND_SHIFT: u32 = 14;

/// Category of memory charged to a cgroup (packed into top 2 bits of `Page.memcg_id`)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u16)]
pub enum ChargeKind {
    Anon = 0,
    File = 1,
    Shmem = 2,
    Kernel = 3,
}

impl ChargeKind {
    #[inline]
    fn from_tag(tag: u16) -> Self {
        match tag >> KIND_SHIFT {
            0 => Self::Anon,
            1 => Self::File,
            2 => Self::Shmem,
            _ => Self::Kernel,
        }
    }
}

#[inline]
fn make_tag(kind: ChargeKind, slot_id: u16) -> u16 {
    debug_assert!(slot_id != 0 && slot_id <= SLOT_MASK);
    ((kind as u16) << KIND_SHIFT) | (slot_id & SLOT_MASK)
}

/// Per-CPU charge batch size in 4 KiB pages (Linux `MEMCG_CHARGE_BATCH = 32`)
const CHARGE_BATCH: u64 = 32;

/// Entry in `MEMCG_TABLE`. `dead` lives here rather than on `MemoryState`
/// because slot lifecycle is only inspected under `MEMCG_TABLE`.
enum MemcgSlot {
    Free,
    Reserved,
    Live { state: Arc<MemoryState>, dead: bool },
}

struct MemcgTable {
    slots: [MemcgSlot; MAX_MEMCG_SLOTS],
    /// Bit `i` is set iff `slots[i]` is `MemcgSlot::Live` (bounds scans to
    /// occupied slots instead of walking all 2048 entries with IRQs off).
    live_mask: [u64; MEMCG_SLOT_WORDS],
    /// Bit `i` is set iff `slots[i]` is `Free` (cleared on reserve, set on free).
    free_mask: [u64; MEMCG_SLOT_WORDS],
}

impl MemcgTable {
    const fn new() -> Self {
        let mut free_mask = [!0u64; MEMCG_SLOT_WORDS];
        // Slot 0 is reserved for root / uncharged pages.
        free_mask[0] &= !1u64;
        Self {
            slots: [const { MemcgSlot::Free }; MAX_MEMCG_SLOTS],
            live_mask: [0u64; MEMCG_SLOT_WORDS],
            free_mask,
        }
    }

    fn get_live(&self, slot: usize) -> Option<&Arc<MemoryState>> {
        match self.slots.get(slot) {
            Some(MemcgSlot::Live { state, .. }) => Some(state),
            _ => None,
        }
    }
}

/// Global lookup table from `slot_id` (1..MAX_MEMCG_SLOTS) to `Arc<MemoryState>`
/// so page free can uncharge in any context without allocating or dropping an Arc.
static MEMCG_TABLE: IrqRwLock<MemcgTable> = IrqRwLock::new(MemcgTable::new());

/// Per-CPU pre-charged stock and batched breakdown deltas (Linux `memcg_stock_pcp`).
///
/// `nr_pages` holds pages already charged to `slot_id`'s hierarchical `current`
/// (but not yet stamped onto individual pages); `kind_delta[k]` holds net
/// signed byte deltas for `ChargeKind` breakdown counters awaiting flush.
struct CpuStock {
    slot_id: u16,
    nr_pages: u64,
    kind_delta: [i64; 4],
}

impl CpuStock {
    const fn empty() -> Self {
        Self {
            slot_id: 0,
            nr_pages: 0,
            kind_delta: [0; 4],
        }
    }

    fn is_empty(&self) -> bool {
        self.slot_id == 0 || (self.nr_pages == 0 && self.kind_delta == [0; 4])
    }

    fn take(&mut self) -> (u16, u64, [i64; 4]) {
        let out = (self.slot_id, self.nr_pages, self.kind_delta);
        *self = Self::empty();
        out
    }
}

/// Cache-line-aligned per-CPU stock lock (pure leaf `IrqSpinlock`: never nests
/// `MEMCG_TABLE` or any other lock).
#[repr(align(64))]
struct CpuStockCell(IrqSpinlock<CpuStock>);

impl CpuStockCell {
    const fn new() -> Self {
        Self(IrqSpinlock::new(CpuStock::empty()))
    }
}

crate::percpu! {
    static MEMCG_STOCK: CpuStockCell = CpuStockCell::new();
}

/// Flush a taken per-CPU stock batch into `MEMCG_TABLE` (must be called after
/// dropping `MEMCG_STOCK`'s leaf lock).
fn flush_stock_batch(slot: u16, nr_pages: u64, kind_delta: [i64; 4]) {
    if slot == 0 || (nr_pages == 0 && kind_delta == [0; 4]) {
        return;
    }
    let uncharge_bytes = (nr_pages.saturating_mul(PAGE_SIZE)).min(i64::MAX as u64) as i64;
    let tbl = MEMCG_TABLE.read();
    if let Some(st) = tbl.get_live(usize::from(slot)) {
        flush_stock_into(st, uncharge_bytes, kind_delta);
    }
}

fn flush_stock_into(leaf: &MemoryState, uncharge_bytes: i64, kind_delta: [i64; 4]) {
    let mut cur: Option<&MemoryState> = Some(leaf);
    while let Some(st) = cur {
        if st.slot_id == 0 {
            break;
        }
        if uncharge_bytes != 0 {
            st.current.fetch_sub(uncharge_bytes, Ordering::AcqRel);
        }
        for (i, &delta) in kind_delta.iter().enumerate() {
            if delta != 0 {
                st.kinds[i].fetch_add(delta, Ordering::Relaxed);
            }
        }
        cur = st.parent.as_deref();
    }
}

/// Drain per-CPU stocks across all possible CPUs (for `target == None` or a
/// specific `slot_id`). Each CPU's leaf lock is dropped before flushing.
fn drain_all_stocks(target: Option<u16>) {
    for (_, cell) in MEMCG_STOCK.for_each_possible() {
        let taken = {
            let mut st = cell.0.lock();
            (!st.is_empty() && target.is_none_or(|t| st.slot_id == t)).then(|| st.take())
        };
        if let Some((slot, nr_pages, kind_delta)) = taken {
            flush_stock_batch(slot, nr_pages, kind_delta);
        }
    }
}

/// Reserve a slot ID in `MEMCG_TABLE` before constructing `MemoryState` so
/// `MemoryState.slot_id` is immutable from creation.
fn reserve_memcg_slot() -> Result<u16, KernelError> {
    if let Some(id) = try_reserve_free_slot() {
        return Ok(id);
    }
    // No immediately free slot: drain per-CPU stocks first so dead cgroups
    // reach `current == 0`, then recycle a drained dead slot.
    drain_all_stocks(None);
    let mut replaced: Option<Arc<MemoryState>> = None;
    let chosen = {
        let mut tbl = MEMCG_TABLE.write();
        if let Some(id) = reserve_from_free_mask(&mut tbl) {
            Some(id)
        } else {
            let reusable = |tbl: &MemcgTable, idx: usize| {
                matches!(
                    &tbl.slots[idx],
                    MemcgSlot::Live { state, dead: true }
                        if Arc::strong_count(state) == 1
                            && state.current.load(Ordering::Acquire) <= 0
                )
            };
            let pick = bitmap::iter(&tbl.live_mask, MAX_MEMCG_SLOTS).find(|&i| reusable(&tbl, i));
            pick.map(|idx| {
                let old = core::mem::replace(&mut tbl.slots[idx], MemcgSlot::Reserved);
                bitmap::clear_bit(&mut tbl.live_mask, idx);
                if let MemcgSlot::Live { state, .. } = old {
                    replaced = Some(state);
                }
                // Below MAX_MEMCG_SLOTS
                idx as u16
            })
        }
    };
    // Drop any recycled Arc outside the IrqRwLock
    drop(replaced);
    chosen.ok_or(KernelError::OutOfMemory)
}

fn try_reserve_free_slot() -> Option<u16> {
    let mut tbl = MEMCG_TABLE.write();
    reserve_from_free_mask(&mut tbl)
}

fn reserve_from_free_mask(tbl: &mut MemcgTable) -> Option<u16> {
    let idx = bitmap::find_first_bit(&tbl.free_mask, MAX_MEMCG_SLOTS);
    if idx == MAX_MEMCG_SLOTS {
        return None;
    }
    bitmap::clear_bit(&mut tbl.free_mask, idx);
    tbl.slots[idx] = MemcgSlot::Reserved;
    // Below MAX_MEMCG_SLOTS
    Some(idx as u16)
}

fn publish_memcg_slot(slot_id: u16, state: &Arc<MemoryState>) {
    let idx = usize::from(slot_id);
    let mut tbl = MEMCG_TABLE.write();
    tbl.slots[idx] = MemcgSlot::Live {
        state: state.clone(),
        dead: false,
    };
    bitmap::set_bit(&mut tbl.live_mask, idx);
}

fn cancel_memcg_slot(slot_id: u16) {
    let idx = usize::from(slot_id);
    let mut tbl = MEMCG_TABLE.write();
    if matches!(tbl.slots[idx], MemcgSlot::Reserved) {
        tbl.slots[idx] = MemcgSlot::Free;
        bitmap::set_bit(&mut tbl.free_mask, idx);
    }
}

/// Per-cgroup memory state (Linux `struct mem_cgroup` / `page_counter`).
pub struct MemoryState {
    /// Immutable slot in `MEMCG_TABLE` (`0` = root cgroup, never stamped on pages)
    slot_id: u16,
    /// Parent cgroup's memory state (for hierarchical charging)
    parent: Option<Arc<MemoryState>>,
    /// Owning cgroup (set once when CSS attaches, for `mem_cgroup_out_of_memory`)
    cgroup: Once<Weak<Cgroup>>,
    /// Hard limit in bytes (`MEMORY_MAX_UNLIMITED` = `"max"`)
    max: AtomicU64,
    /// Hierarchical current usage in bytes
    current: AtomicI64,
    /// Breakdown counters in bytes (hierarchical, indexed by `ChargeKind as usize`)
    kinds: [AtomicI64; 4],
    /// `memory.events` counters
    events_max: AtomicU64,
    events_oom: AtomicU64,
    events_oom_kill: AtomicU64,
}

impl MemoryState {
    /// Host-test constructor for a standalone `MemoryState`
    #[cfg(test)]
    pub(crate) fn new_for_test(slot_id: u16, parent: Option<Arc<MemoryState>>) -> Arc<Self> {
        Arc::new(Self::with_slot(slot_id, parent))
    }

    /// Host-test breakdown usage for `kind` in bytes
    #[cfg(test)]
    pub(crate) fn kind_bytes(&self, kind: ChargeKind) -> u64 {
        self.kind_counter(kind).load(Ordering::Relaxed).max(0) as u64
    }

    /// Host-test hierarchical charge helper
    #[cfg(test)]
    pub(crate) fn charge_for_test(
        self: &Arc<Self>,
        pages: u64,
        kind: ChargeKind,
    ) -> Result<(), Arc<MemoryState>> {
        try_charge_hierarchy(self, (pages * PAGE_SIZE) as i64, kind, false)
    }

    /// Host-test hierarchical uncharge helper
    #[cfg(test)]
    pub(crate) fn uncharge_for_test(&self, pages: u64, kind: ChargeKind) {
        uncharge_hierarchy(self, (pages * PAGE_SIZE) as i64, kind);
    }

    fn with_slot(slot_id: u16, parent: Option<Arc<MemoryState>>) -> Self {
        Self {
            slot_id,
            parent,
            cgroup: Once::new(),
            max: AtomicU64::new(MEMORY_MAX_UNLIMITED),
            current: AtomicI64::new(0),
            kinds: [const { AtomicI64::new(0) }; 4],
            events_max: AtomicU64::new(0),
            events_oom: AtomicU64::new(0),
            events_oom_kill: AtomicU64::new(0),
        }
    }

    /// Get max limit in bytes
    pub fn max(&self) -> u64 {
        self.max.load(Ordering::Relaxed)
    }

    /// Set max limit in bytes
    pub fn set_max(&self, max: u64) {
        self.max.store(max, Ordering::Relaxed);
    }

    /// Current usage in bytes
    pub fn current(&self) -> u64 {
        self.current.load(Ordering::Relaxed).max(0) as u64
    }

    /// Headroom below `memory.max` in bytes (Linux `mem_cgroup_margin`)
    pub fn margin(&self) -> u64 {
        self.max().saturating_sub(self.current())
    }

    fn kind_counter(&self, kind: ChargeKind) -> &AtomicI64 {
        &self.kinds[kind as usize]
    }

    /// Add-then-rollback charge against `self.current` (Linux
    /// `page_counter_try_charge`): single `fetch_add` on the common path,
    /// rolling back via `fetch_sub` only when `memory.max` is exceeded.
    fn try_charge_one(&self, bytes: i64, force: bool) -> bool {
        let max = self.max.load(Ordering::Relaxed);
        let prev = self.current.fetch_add(bytes, Ordering::AcqRel);
        if force || max == MEMORY_MAX_UNLIMITED {
            return true;
        }
        let max_i64 = max.min(i64::MAX as u64) as i64;
        if prev.saturating_add(bytes) <= max_i64 {
            return true;
        }
        self.current.fetch_sub(bytes, Ordering::AcqRel);
        false
    }
}

/// Bind a `MemoryState` to its owning `Cgroup` once the CSS is attached.
pub fn bind_cgroup(css: &CgroupSubsysState, cg: &Arc<Cgroup>) {
    if let Some(st) = css.private_as::<MemoryState>() {
        st.cgroup.call_once(|| Arc::downgrade(cg));
    }
}

/// Try charging `bytes` hierarchically to `current` from `leaf` up to (but
/// excluding) root. When `kind` is `Some(k)`, also accounts `bytes` to `k`'s
/// breakdown counter; when `None`, breakdown is tracked in per-CPU stock.
/// On failure, rolls back every descendant already charged and returns the
/// ancestor `MemoryState` whose `memory.max` was exceeded.
fn try_charge_hierarchy_inner(
    leaf: &Arc<MemoryState>,
    bytes: i64,
    kind: Option<ChargeKind>,
    force: bool,
) -> Result<(), Arc<MemoryState>> {
    let mut charged_depth = 0usize;
    let mut cur: Option<&Arc<MemoryState>> = Some(leaf);
    let mut failed: Option<Arc<MemoryState>> = None;

    while let Some(st) = cur {
        if st.slot_id == 0 {
            break;
        }
        if !st.try_charge_one(bytes, force) {
            failed = Some(st.clone());
            break;
        }
        charged_depth += 1;
        cur = st.parent.as_ref();
    }

    if let Some(over) = failed {
        let mut back: Option<&Arc<MemoryState>> = Some(leaf);
        for _ in 0..charged_depth {
            if let Some(st) = back {
                st.current.fetch_sub(bytes, Ordering::AcqRel);
                back = st.parent.as_ref();
            }
        }
        return Err(over);
    }

    if let Some(kind) = kind {
        let mut kcur: Option<&Arc<MemoryState>> = Some(leaf);
        for _ in 0..charged_depth {
            if let Some(st) = kcur {
                st.kind_counter(kind).fetch_add(bytes, Ordering::Relaxed);
                kcur = st.parent.as_ref();
            }
        }
    }
    Ok(())
}

/// Try charging `bytes` hierarchically from `leaf` up to (but excluding) root,
/// including breakdown accounting.
fn try_charge_hierarchy(
    leaf: &Arc<MemoryState>,
    bytes: i64,
    kind: ChargeKind,
    force: bool,
) -> Result<(), Arc<MemoryState>> {
    try_charge_hierarchy_inner(leaf, bytes, Some(kind), force)
}

/// Fast-path charge using the local CPU's pre-charged stock before touching
/// hierarchical global counters.
#[cfg(not(test))]
fn try_charge_with_stock(
    leaf: &Arc<MemoryState>,
    pages: u64,
    kind: ChargeKind,
    force: bool,
) -> Result<(), Arc<MemoryState>> {
    let slot_id = leaf.slot_id;
    let bytes = (pages.saturating_mul(PAGE_SIZE)).min(i64::MAX as u64) as i64;

    // 1. Local per-CPU stock hit: zero global atomics.
    {
        let mut st = MEMCG_STOCK.this().0.lock();
        if st.slot_id == slot_id && st.nr_pages >= pages {
            st.nr_pages -= pages;
            st.kind_delta[kind as usize] = st.kind_delta[kind as usize].saturating_add(bytes);
            return Ok(());
        }
    }

    // 2. Stock miss: try charging a full batch so subsequent page faults stay
    // local; fall back to the exact request if a batch would exceed `memory.max`.
    let batch = pages.max(CHARGE_BATCH);
    if batch > pages {
        let batch_bytes = (batch.saturating_mul(PAGE_SIZE)).min(i64::MAX as u64) as i64;
        if try_charge_hierarchy_inner(leaf, batch_bytes, None, force).is_ok() {
            let extra = batch - pages;
            let displaced = {
                let mut st = MEMCG_STOCK.this().0.lock();
                if st.slot_id == slot_id {
                    st.nr_pages = st.nr_pages.saturating_add(extra);
                    st.kind_delta[kind as usize] =
                        st.kind_delta[kind as usize].saturating_add(bytes);
                    None
                } else {
                    let old = if st.is_empty() { None } else { Some(st.take()) };
                    st.slot_id = slot_id;
                    st.nr_pages = extra;
                    st.kind_delta[kind as usize] = bytes;
                    old
                }
            };
            if let Some((old_slot, old_pages, old_deltas)) = displaced {
                flush_stock_batch(old_slot, old_pages, old_deltas);
            }
            return Ok(());
        }
    }

    // 3. Exact fallback (near `memory.max` or large multi-page charge).
    try_charge_hierarchy(leaf, bytes, kind, force)
}

/// Uncharge `bytes` from `leaf` and all its non-root ancestors.
fn uncharge_hierarchy(leaf: &MemoryState, bytes: i64, kind: ChargeKind) {
    let mut cur: Option<&MemoryState> = Some(leaf);
    while let Some(st) = cur {
        if st.slot_id == 0 {
            break;
        }
        st.current.fetch_sub(bytes, Ordering::AcqRel);
        st.kind_counter(kind).fetch_sub(bytes, Ordering::Relaxed);
        cur = st.parent.as_deref();
    }
}

/// Uncharge a freed page carrying `tag` (`Page.memcg_id`) of `pages` 4 KiB
/// frames. Called from `page_alloc::release` outside allocator locks; IRQ-safe.
pub fn uncharge_page_tag(tag: u16, pages: u64) {
    let slot_u16 = tag & SLOT_MASK;
    let slot = usize::from(slot_u16);
    if slot == 0 || pages == 0 {
        return;
    }
    let kind = ChargeKind::from_tag(tag);
    let bytes = (pages.saturating_mul(PAGE_SIZE)).min(i64::MAX as u64) as i64;

    // Buffer small uncharges in the local CPU stock to avoid bouncing ancestor
    // cache lines on every freed 4 KiB page.
    let overflow = {
        let mut st = MEMCG_STOCK.this().0.lock();
        if (st.slot_id == slot_u16 || st.is_empty())
            && st.nr_pages.saturating_add(pages) <= CHARGE_BATCH
        {
            st.slot_id = slot_u16;
            st.nr_pages += pages;
            st.kind_delta[kind as usize] = st.kind_delta[kind as usize].saturating_sub(bytes);
            return;
        }
        (st.slot_id == slot_u16).then(|| {
            let (s, nr, mut deltas) = st.take();
            deltas[kind as usize] = deltas[kind as usize].saturating_sub(bytes);
            (s, nr.saturating_add(pages), deltas)
        })
    };
    if let Some((s, nr, deltas)) = overflow {
        flush_stock_batch(s, nr, deltas);
        return;
    }

    let tbl = MEMCG_TABLE.read();
    if let Some(st) = tbl.get_live(slot) {
        uncharge_hierarchy(st, bytes, kind);
    }
}

/// Build a lock-free bitmask of all `MEMCG_TABLE` slot IDs belonging to
/// `root` or any of its descendants so `vmscan` can filter LRU pages without
/// nesting `MEMCG_TABLE` inside `LRUVEC.lock`.
///
/// Scans only occupied slots via `live_mask` instead of all 2048 entries.
#[cfg(not(test))]
fn subtree_slot_mask(root: &MemoryState) -> [u64; MEMCG_SLOT_WORDS] {
    let mut mask = [0u64; MEMCG_SLOT_WORDS];
    let root_slot = root.slot_id;
    if root_slot == 0 {
        return mask;
    }
    let tbl = MEMCG_TABLE.read();
    for slot in bitmap::iter(&tbl.live_mask, MAX_MEMCG_SLOTS) {
        let Some(st) = tbl.get_live(slot) else {
            continue;
        };
        let mut cur: Option<&MemoryState> = Some(st);
        while let Some(c) = cur {
            if c.slot_id == root_slot {
                bitmap::set_bit(&mut mask, slot);
                break;
            }
            cur = c.parent.as_deref();
        }
    }
    mask
}

/// Lock-free test used under `LRUVEC.lock` by `vmscan::try_to_free_memcg_pages`
/// to check whether `phys` is charged to a cgroup in `mask`.
#[inline]
pub fn page_matches_slot_mask(phys: u64, mask: &[u64; MEMCG_SLOT_WORDS]) -> bool {
    let Some(pg) = crate::mm::alloc::page::phys_to_page(crate::mm::PhysAddr::new(phys)) else {
        return false;
    };
    let slot = usize::from(pg.memcg_id() & SLOT_MASK);
    slot != 0 && slot < MAX_MEMCG_SLOTS && bitmap::test_bit(mask, slot)
}

/// Resolve the effective `MemoryState` for `cg` (Linux `cgroup_e_css`):
/// walks up `parent()` to the nearest ancestor with a `Memory` css so tasks
/// in a child cgroup without `+memory` in its parent's `subtree_control`
/// still charge against their ancestor's `memory.max`.
#[cfg(not(test))]
fn effective_memory_state(mut cg: Arc<Cgroup>) -> Option<Arc<MemoryState>> {
    loop {
        if let Some(css) = cg.css(ControllerType::Memory) {
            return css.private_as::<MemoryState>();
        }
        cg = cg.parent()?;
    }
}

/// Charge `pages` frames starting at physical address `phys` to the current
/// task's effective memory cgroup (Linux `mem_cgroup_charge`).
///
/// Enforces `memory.max` hierarchically: on breach, increments `events.max`,
/// attempts memcg-scoped direct reclaim, and either defers OOM kill/wait to
/// `oom_synchronize()` (when `IN_PAGEFAULT` is set, so `mmap_lock` is
/// dropped first — Linux `mem_cgroup_oom_synchronize`) or runs one OOM kill
/// attempt for non-fault callers.
#[cfg(not(test))]
pub fn try_charge_current(phys: u64, pages: u64, kind: ChargeKind) -> Result<(), KernelError> {
    try_charge_current_inner(phys, pages, kind, true)
}

/// Like [`try_charge_current`] without triggering OOM kill or setting
/// `PF_MEMCG_OOM` (used by 2 MiB THP fallback so a 4 KiB retry can proceed).
#[cfg(not(test))]
pub fn try_charge_current_no_oom(
    phys: u64,
    pages: u64,
    kind: ChargeKind,
) -> Result<(), KernelError> {
    try_charge_current_inner(phys, pages, kind, false)
}

#[cfg(not(test))]
fn try_charge_current_inner(
    phys: u64,
    pages: u64,
    kind: ChargeKind,
    allow_oom: bool,
) -> Result<(), KernelError> {
    if pages == 0 || !crate::task::sched::can_sleep() {
        return Ok(());
    }
    let cur = crate::task::current::current();
    let Some(cg) = crate::cgroup::get_task_cgroup(&cur) else {
        return Ok(());
    };
    let Some(state) = effective_memory_state(cg) else {
        return Ok(());
    };
    let slot_id = state.slot_id;
    if slot_id == 0 {
        return Ok(());
    }

    let bytes = (pages.saturating_mul(PAGE_SIZE)).min(i64::MAX as u64) as i64;
    let force = cur.has_flag(crate::task::pf::MEMALLOC);

    // Fast path (per-CPU stock + batching)
    if try_charge_with_stock(&state, pages, kind, force).is_ok() {
        if let Some(pg) = crate::mm::alloc::page::phys_to_page(crate::mm::PhysAddr::new(phys)) {
            pg.set_memcg_id(make_tag(kind, slot_id));
        }
        return Ok(());
    }

    // Drain per-CPU pre-charged stocks before entering direct reclaim/OOM so
    // unused stock cached on sibling CPUs does not cause spurious breaches.
    drain_all_stocks(None);

    // Slow path: memcg-scoped direct reclaim first (never holds OOM_LOCK or
    // TASKLIST; uses non-blocking page trylock in vmscan).
    let mut last_over = None;
    for _ in 0..4u32 {
        match try_charge_hierarchy(&state, bytes, kind, false) {
            Ok(()) => {
                if let Some(pg) =
                    crate::mm::alloc::page::phys_to_page(crate::mm::PhysAddr::new(phys))
                {
                    pg.set_memcg_id(make_tag(kind, slot_id));
                }
                return Ok(());
            }
            Err(over) => {
                over.events_max.fetch_add(1, Ordering::Relaxed);
                if !crate::sync::in_atomic() && !cur.has_flag(crate::task::pf::MEMALLOC) {
                    let mask = subtree_slot_mask(&over);
                    let freed = crate::mm::memalloc_scope(crate::task::pf::MEMALLOC, || {
                        crate::mm::reclaim::vmscan::try_to_free_memcg_pages(
                            crate::mm::reclaim::vmscan::SWAP_CLUSTER_MAX,
                            &mask,
                        )
                    });
                    if freed > 0 && try_charge_hierarchy(&state, bytes, kind, false).is_ok() {
                        if let Some(pg) =
                            crate::mm::alloc::page::phys_to_page(crate::mm::PhysAddr::new(phys))
                        {
                            pg.set_memcg_id(make_tag(kind, slot_id));
                        }
                        return Ok(());
                    }
                    if freed == 0 {
                        last_over = Some(over);
                        break;
                    }
                } else {
                    last_over = Some(over);
                    break;
                }
                last_over = Some(over);
            }
        }
    }

    if !allow_oom {
        return Err(KernelError::OutOfMemory);
    }

    // Inside a page fault: defer memcg OOM kill + wait to
    // `pagefault_out_of_memory()` -> `oom_synchronize()` so `mmap_lock` is
    // released before taking `OOM_LOCK` / `TASKLIST` (Linux
    // `mem_cgroup_oom_synchronize`).
    if cur.has_flag(crate::task::pf::IN_PAGEFAULT) {
        cur.set_flag(crate::task::pf::MEMCG_OOM);
        return Err(KernelError::OutOfMemory);
    }

    // Non-fault path (e.g. buffered write): perform at most one OOM kill
    // attempt and one retry without a long sleep loop under VFS locks.
    if let Some(over) = last_over
        && let Some(oom_cg) = over.cgroup.get().and_then(Weak::upgrade)
    {
        let limit_pages = (over.max() / PAGE_SIZE).max(1);
        match mem_cgroup_out_of_memory(&over, oom_cg, bytes as u64, limit_pages) {
            MemcgOom::Killed => {
                over.events_oom.fetch_add(1, Ordering::Relaxed);
                over.events_oom_kill.fetch_add(1, Ordering::Relaxed);
                if !crate::signal::fatal_signal_pending() {
                    crate::task::sched::yield_now();
                    if try_charge_hierarchy(&state, bytes, kind, false).is_ok() {
                        if let Some(pg) =
                            crate::mm::alloc::page::phys_to_page(crate::mm::PhysAddr::new(phys))
                        {
                            pg.set_memcg_id(make_tag(kind, slot_id));
                        }
                        return Ok(());
                    }
                }
            }
            MemcgOom::Retry => {
                if !crate::signal::fatal_signal_pending()
                    && try_charge_hierarchy(&state, bytes, kind, false).is_ok()
                {
                    if let Some(pg) =
                        crate::mm::alloc::page::phys_to_page(crate::mm::PhysAddr::new(phys))
                    {
                        pg.set_memcg_id(make_tag(kind, slot_id));
                    }
                    return Ok(());
                }
            }
            MemcgOom::InProgress => {
                if !crate::signal::fatal_signal_pending() {
                    crate::task::sched::yield_now();
                    if try_charge_hierarchy(&state, bytes, kind, false).is_ok() {
                        if let Some(pg) =
                            crate::mm::alloc::page::phys_to_page(crate::mm::PhysAddr::new(phys))
                        {
                            pg.set_memcg_id(make_tag(kind, slot_id));
                        }
                        return Ok(());
                    }
                }
            }
            MemcgOom::NoVictim => {
                over.events_oom.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    cur.set_flag(crate::task::pf::MEMCG_OOM);
    Err(KernelError::OutOfMemory)
}

#[cfg(not(test))]
enum MemcgOom {
    Killed,
    Retry,
    InProgress,
    NoVictim,
}

/// The OOM killer for `cgroup`'s subtree, limited to `limit_pages`
/// (Linux mem_cgroup_out_of_memory): sleeps killably for the OOM lock
/// and rechecks headroom under it so a second charger whose peer's
/// victim already freed memory does not kill another process.
#[cfg(not(test))]
fn mem_cgroup_out_of_memory(
    over: &MemoryState,
    cgroup: Arc<Cgroup>,
    need_bytes: u64,
    limit_pages: u64,
) -> MemcgOom {
    use crate::mm::reclaim::oom_kill::{OomResult, OomScope, oom_lock_killable, out_of_memory};
    let Ok(held) = oom_lock_killable() else {
        return MemcgOom::Retry;
    };
    if over.margin() >= need_bytes {
        return MemcgOom::Retry;
    }
    match out_of_memory(
        &held,
        OomScope::Memcg {
            cgroup,
            limit_pages,
        },
    ) {
        OomResult::Killed => MemcgOom::Killed,
        OomResult::InProgress => MemcgOom::InProgress,
        OomResult::NoVictim => MemcgOom::NoVictim,
    }
}

/// Complete a deferred page-fault memcg OOM after `mmap_lock` has been
/// dropped (Linux `mem_cgroup_oom_synchronize`). Returns `true` if the
/// fault should retry (a victim was killed, an OOM is in progress, or
/// usage already dropped below `memory.max`), or `false` if no killable
/// victim exists and the caller must terminate `current`.
#[cfg(not(test))]
pub fn oom_synchronize() -> bool {
    let cur = crate::task::current::current();
    let Some(cg) = crate::cgroup::get_task_cgroup(&cur) else {
        return true;
    };
    let Some(state) = effective_memory_state(cg) else {
        return true;
    };
    // Find the lowest ancestor at or near its `memory.max`.
    let mut over: Option<Arc<MemoryState>> = None;
    let mut walk: Option<Arc<MemoryState>> = Some(state);
    while let Some(st) = walk {
        let max = st.max();
        if max != u64::MAX && st.current() + PAGE_SIZE > max {
            over = Some(st);
            break;
        }
        walk = st.parent.clone();
    }
    let Some(over) = over else {
        // Memory became available while unwinding the fault; retry.
        return true;
    };
    let Some(oom_cg) = over.cgroup.get().and_then(Weak::upgrade) else {
        over.events_oom.fetch_add(1, Ordering::Relaxed);
        return false;
    };
    let limit_pages = (over.max() / PAGE_SIZE).max(1);
    match mem_cgroup_out_of_memory(&over, oom_cg, PAGE_SIZE, limit_pages) {
        MemcgOom::Killed => {
            over.events_oom.fetch_add(1, Ordering::Relaxed);
            over.events_oom_kill.fetch_add(1, Ordering::Relaxed);
            if !crate::signal::fatal_signal_pending() {
                crate::task::sched::yield_now();
            }
            true
        }
        MemcgOom::Retry => true,
        MemcgOom::InProgress => {
            if !crate::signal::fatal_signal_pending() {
                let wake = crate::task::sched::get_ticks().saturating_add(1);
                crate::task::sched::sleep_current_until(wake);
            }
            true
        }
        MemcgOom::NoVictim => {
            over.events_oom.fetch_add(1, Ordering::Relaxed);
            false
        }
    }
}

#[cfg(test)]
pub fn try_charge_current(_phys: u64, _pages: u64, _kind: ChargeKind) -> Result<(), KernelError> {
    Ok(())
}

#[cfg(test)]
pub fn try_charge_current_no_oom(
    _phys: u64,
    _pages: u64,
    _kind: ChargeKind,
) -> Result<(), KernelError> {
    Ok(())
}

#[cfg(test)]
pub fn oom_synchronize() -> bool {
    true
}

impl CssPrivate for MemoryState {
    fn as_any_arc(self: Arc<Self>) -> Arc<dyn Any + Send + Sync> {
        self
    }
}

/// Memory controller implementation
pub struct MemoryController;

impl CgroupSubsysOps for MemoryController {
    fn css_alloc(
        &self,
        parent_css: Option<&Arc<CgroupSubsysState>>,
    ) -> Result<Arc<dyn CssPrivate>, KernelError> {
        let parent_state = parent_css.and_then(|p| p.private_as::<MemoryState>());
        // Non-root memory cgroups reserve a slot ID up front so `slot_id` is
        // immutable once `MemoryState` is constructed.
        if parent_css.is_some() {
            let slot_id = reserve_memcg_slot()?;
            match try_arc(MemoryState::with_slot(slot_id, parent_state)) {
                Ok(state) => {
                    publish_memcg_slot(slot_id, &state);
                    Ok(state)
                }
                Err(e) => {
                    cancel_memcg_slot(slot_id);
                    Err(e)
                }
            }
        } else {
            Ok(try_arc(MemoryState::with_slot(0, parent_state))?)
        }
    }

    fn css_free(&self, css: &CgroupSubsysState) {
        if let Some(st) = css.private_as::<MemoryState>()
            && st.slot_id != 0
        {
            drain_all_stocks(Some(st.slot_id));
            let mut tbl = MEMCG_TABLE.write();
            if let Some(MemcgSlot::Live { dead, .. }) = tbl.slots.get_mut(usize::from(st.slot_id)) {
                *dead = true;
            }
        }
    }

    fn control_files(&self) -> &'static [ControlFile] {
        &MEMORY_FILES
    }
}

/// Static memory controller instance
pub static MEMORY_CONTROLLER: MemoryController = MemoryController;

/// Control files for memory controller
static MEMORY_FILES: [ControlFile; 4] = [
    ControlFile {
        name: "memory.max",
        mode: 0o644,
        read: Some(memory_max_read),
        write: Some(memory_max_write),
    },
    ControlFile {
        name: "memory.current",
        mode: 0o444,
        read: Some(memory_current_read),
        write: None,
    },
    ControlFile {
        name: "memory.stat",
        mode: 0o444,
        read: Some(memory_stat_read),
        write: None,
    },
    ControlFile {
        name: "memory.events",
        mode: 0o444,
        read: Some(memory_events_read),
        write: None,
    },
];

/// Read memory.max
fn memory_max_read(css: &CgroupSubsysState, out: &mut SeqBuf) -> Result<(), KernelError> {
    let state = css.private_as::<MemoryState>().ok_or(KernelError::Io)?;
    let max = state.max();
    if max == MEMORY_MAX_UNLIMITED {
        let _ = out.write_str("max\n");
    } else {
        let _ = writeln!(out, "{max}");
    }
    Ok(())
}

/// Write memory.max
fn memory_max_write(css: &CgroupSubsysState, data: &[u8]) -> Result<(), KernelError> {
    if let Some(state) = css.private_as::<MemoryState>() {
        let s = core::str::from_utf8(data).map_err(|_| KernelError::InvalidArgument)?;
        let trimmed = s.trim();

        let max = if trimmed == "max" {
            MEMORY_MAX_UNLIMITED
        } else {
            // Support K, M, G suffixes
            parse_memory_size(trimmed)?
        };

        state.set_max(max);
        Ok(())
    } else {
        Err(KernelError::Io)
    }
}

/// Most pages a limit holds (Linux PAGE_COUNTER_MAX on 64-bit)
const PAGE_COUNTER_MAX: u64 = i64::MAX as u64 / PAGE_SIZE;

/// memory.max's limit in bytes (Linux page_counter_memparse: memparse,
/// nothing after it): whole pages, and the page counter's maximum is
/// "max"
fn parse_memory_size(s: &str) -> Result<u64, KernelError> {
    let (bytes, rest) = crate::util::kstrtox::memparse(s.trim().as_bytes());
    if !rest.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let pages = (bytes / PAGE_SIZE).min(PAGE_COUNTER_MAX);
    Ok(if pages == PAGE_COUNTER_MAX {
        MEMORY_MAX_UNLIMITED
    } else {
        pages * PAGE_SIZE
    })
}

/// Read memory.current
fn memory_current_read(css: &CgroupSubsysState, out: &mut SeqBuf) -> Result<(), KernelError> {
    let state = css.private_as::<MemoryState>().ok_or(KernelError::Io)?;
    drain_all_stocks(None);
    let _ = writeln!(out, "{}", state.current());
    Ok(())
}

/// Read memory.stat
fn memory_stat_read(css: &CgroupSubsysState, out: &mut SeqBuf) -> Result<(), KernelError> {
    let state = css.private_as::<MemoryState>().ok_or(KernelError::Io)?;
    drain_all_stocks(None);
    let anon = state
        .kind_counter(ChargeKind::Anon)
        .load(Ordering::Relaxed)
        .max(0);
    let file = state
        .kind_counter(ChargeKind::File)
        .load(Ordering::Relaxed)
        .max(0);
    let kernel = state
        .kind_counter(ChargeKind::Kernel)
        .load(Ordering::Relaxed)
        .max(0);
    let shmem = state
        .kind_counter(ChargeKind::Shmem)
        .load(Ordering::Relaxed)
        .max(0);
    let _ = writeln!(
        out,
        "anon {anon}\nfile {file}\nkernel {kernel}\nshmem {shmem}"
    );
    Ok(())
}

/// Read memory.events
fn memory_events_read(css: &CgroupSubsysState, out: &mut SeqBuf) -> Result<(), KernelError> {
    let state = css.private_as::<MemoryState>().ok_or(KernelError::Io)?;
    let max = state.events_max.load(Ordering::Relaxed);
    let oom = state.events_oom.load(Ordering::Relaxed);
    let oom_kill = state.events_oom_kill.load(Ordering::Relaxed);
    let _ = writeln!(out, "max {max}\noom {oom}\noom_kill {oom_kill}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memparse_sizes() {
        let inval = Err(KernelError::InvalidArgument);
        assert_eq!(parse_memory_size("8192"), Ok(8192));
        assert_eq!(parse_memory_size("0x2000"), Ok(8192));
        assert_eq!(parse_memory_size("2T"), Ok(2 << 40));
        // Linux: an empty limit is 0; the shift wraps
        assert_eq!(parse_memory_size(""), Ok(0));
        assert_eq!(parse_memory_size("99E"), Ok(3 << 60));
        assert_eq!(parse_memory_size("-1"), inval);
        assert_eq!(parse_memory_size("1X"), inval);
        assert_eq!(parse_memory_size("1KB"), inval);
        assert_eq!(parse_memory_size("0x"), inval);
        // Whole pages; the counter's maximum reads back as max
        assert_eq!(parse_memory_size("4097"), Ok(4096));
        assert_eq!(parse_memory_size("100"), Ok(0));
        assert_eq!(parse_memory_size("1E"), Ok(1 << 60));
        assert_eq!(parse_memory_size("10E"), Ok(MEMORY_MAX_UNLIMITED));
    }

    #[test]
    fn hierarchical_charge_rollback_and_uncharge() {
        let root = Arc::new(MemoryState::with_slot(0, None));
        let parent = Arc::new(MemoryState::with_slot(1, Some(root)));
        parent.set_max(8192);
        let child = Arc::new(MemoryState::with_slot(2, Some(parent.clone())));
        child.set_max(16384);

        // Two pages fit in both child (16K) and parent (8K)
        assert!(try_charge_hierarchy(&child, 4096, ChargeKind::Anon, false).is_ok());
        assert!(try_charge_hierarchy(&child, 4096, ChargeKind::File, false).is_ok());
        assert_eq!(child.current(), 8192);
        assert_eq!(parent.current(), 8192);

        // Third page breaches parent's 8K limit -> child must roll back cleanly
        let err = try_charge_hierarchy(&child, 4096, ChargeKind::Anon, false).unwrap_err();
        assert!(Arc::ptr_eq(&err, &parent));
        assert_eq!(child.current(), 8192);
        assert_eq!(parent.current(), 8192);

        // Uncharging drops both child and parent symmetrically
        uncharge_hierarchy(&child, 4096, ChargeKind::Anon);
        uncharge_hierarchy(&child, 4096, ChargeKind::File);
        assert_eq!(child.current(), 0);
        assert_eq!(parent.current(), 0);
        assert_eq!(
            parent
                .kind_counter(ChargeKind::Anon)
                .load(Ordering::Relaxed),
            0
        );
        assert_eq!(
            parent
                .kind_counter(ChargeKind::File)
                .load(Ordering::Relaxed),
            0
        );
    }

    #[test]
    fn memory_state_margin() {
        let st = MemoryState::with_slot(0, None);
        assert_eq!(st.margin(), MEMORY_MAX_UNLIMITED);
        st.set_max(8192);
        assert_eq!(st.margin(), 8192);
        assert!(st.try_charge_one(4096, false));
        assert_eq!(st.margin(), 4096);
        assert!(st.try_charge_one(4096, false));
        assert_eq!(st.margin(), 0);
        // Force-charge past max still saturates margin at 0
        assert!(st.try_charge_one(4096, true));
        assert_eq!(st.margin(), 0);
    }
}
