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
//!   `mm::oom_kill::out_of_memory(OomScope::Memcg)`.

use alloc::format;
use alloc::string::ToString;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU16, AtomicU64, Ordering};

use spin::Once;

use crate::sync::IrqRwLock;
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;

use super::subsys::{CgroupSubsysOps, ControlFile, ControllerType, CssPrivate};
use super::{Cgroup, CgroupSubsysState};

/// Unlimited memory
pub const MEMORY_MAX_UNLIMITED: u64 = u64::MAX;

/// Page size in bytes
const PAGE_BYTES: u64 = 4096;

/// Maximum concurrent non-root memory cgroup slots (fits in low 14 bits of u16;
/// fixed-size table in BSS so `register_memcg_slot` never allocates under `IrqRwLock`)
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

/// Global lookup table from `slot_id` (1..MAX_MEMCG_SLOTS) to `Arc<MemoryState>`
/// so page free can uncharge in any context without allocating or dropping an Arc.
static MEMCG_TABLE: IrqRwLock<[Option<Arc<MemoryState>>; MAX_MEMCG_SLOTS]> =
    IrqRwLock::new([const { None }; MAX_MEMCG_SLOTS]);

fn register_memcg_slot(state: &Arc<MemoryState>) -> Result<u16, KernelError> {
    let mut replaced: Option<Arc<MemoryState>> = None;
    let id = {
        let mut tbl = MEMCG_TABLE.write();
        // Slot 0 is reserved for root / uncharged; reuse any empty or drained dead slot.
        let mut chosen = None;
        for (idx, entry) in tbl.iter_mut().enumerate().skip(1) {
            let reusable = match entry {
                None => true,
                Some(old) => {
                    Arc::strong_count(old) == 1
                        && old.dead.load(Ordering::Acquire)
                        && old.current.load(Ordering::Acquire) <= 0
                }
            };
            if reusable {
                let id = idx as u16;
                state.slot_id.store(id, Ordering::Release);
                replaced = entry.replace(state.clone());
                chosen = Some(id);
                break;
            }
        }
        chosen
    };
    // Drop any recycled Arc outside the IrqRwLock
    drop(replaced);
    id.ok_or(KernelError::OutOfMemory)
}

/// Per-cgroup memory state (Linux `struct mem_cgroup` / `page_counter`).
pub struct MemoryState {
    /// Slot in `MEMCG_TABLE` (`0` = root cgroup, never stamped on pages)
    slot_id: AtomicU16,
    /// Parent cgroup's memory state (for hierarchical charging)
    parent: Option<Arc<MemoryState>>,
    /// Owning cgroup (set once when CSS attaches, for `mem_cgroup_out_of_memory`)
    cgroup: Once<Weak<Cgroup>>,
    /// Hard limit in bytes (`MEMORY_MAX_UNLIMITED` = `"max"`)
    max: AtomicU64,
    /// Hierarchical current usage in bytes
    current: AtomicI64,
    /// Breakdown counters in bytes (hierarchical)
    anon: AtomicI64,
    file: AtomicI64,
    shmem: AtomicI64,
    kernel: AtomicI64,
    /// `memory.events` counters
    events_max: AtomicU64,
    events_oom: AtomicU64,
    events_oom_kill: AtomicU64,
    /// Set on `css_free` (`rmdir`); slot is recycled once `current` drains to 0
    dead: AtomicBool,
}

impl MemoryState {
    /// Create a new memory state (`parent == None` for root)
    pub fn new(parent: Option<Arc<MemoryState>>) -> Self {
        Self {
            slot_id: AtomicU16::new(0),
            parent,
            cgroup: Once::new(),
            max: AtomicU64::new(MEMORY_MAX_UNLIMITED),
            current: AtomicI64::new(0),
            anon: AtomicI64::new(0),
            file: AtomicI64::new(0),
            shmem: AtomicI64::new(0),
            kernel: AtomicI64::new(0),
            events_max: AtomicU64::new(0),
            events_oom: AtomicU64::new(0),
            events_oom_kill: AtomicU64::new(0),
            dead: AtomicBool::new(false),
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

    fn kind_counter(&self, kind: ChargeKind) -> &AtomicI64 {
        match kind {
            ChargeKind::Anon => &self.anon,
            ChargeKind::File => &self.file,
            ChargeKind::Shmem => &self.shmem,
            ChargeKind::Kernel => &self.kernel,
        }
    }

    /// Atomically add `bytes` to `self.current` iff `old + bytes <= max`
    /// (unless `force` is true, for `PF_MEMALLOC` dying OOM victims).
    fn try_charge_one(&self, bytes: i64, force: bool) -> bool {
        let max = self.max.load(Ordering::Relaxed);
        if force || max == MEMORY_MAX_UNLIMITED {
            self.current.fetch_add(bytes, Ordering::AcqRel);
            return true;
        }
        let max_i64 = max.min(i64::MAX as u64) as i64;
        let mut cur = self.current.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_add(bytes);
            if next > max_i64 {
                return false;
            }
            match self
                .current
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }
}

/// Bind a `MemoryState` to its owning `Cgroup` once the CSS is attached.
pub fn bind_cgroup(css: &CgroupSubsysState, cg: &Arc<Cgroup>) {
    if let Some(st) = css.private_as::<MemoryState>() {
        st.cgroup.call_once(|| Arc::downgrade(cg));
    }
}

/// Try charging `bytes` hierarchically from `leaf` up to (but excluding) root.
/// On failure, rolls back every descendant already charged and returns the
/// ancestor `MemoryState` whose `memory.max` was exceeded.
fn try_charge_hierarchy(
    leaf: &Arc<MemoryState>,
    bytes: i64,
    kind: ChargeKind,
    force: bool,
) -> Result<(), Arc<MemoryState>> {
    // Walk up from `leaf` while `slot_id != 0` (stop at root).
    let mut charged_depth = 0usize;
    let mut cur: Option<&Arc<MemoryState>> = Some(leaf);
    let mut failed: Option<Arc<MemoryState>> = None;

    while let Some(st) = cur {
        if st.slot_id.load(Ordering::Relaxed) == 0 {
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
        // Roll back the `charged_depth` levels below `over`
        let mut back: Option<&Arc<MemoryState>> = Some(leaf);
        for _ in 0..charged_depth {
            if let Some(st) = back {
                st.current.fetch_sub(bytes, Ordering::AcqRel);
                back = st.parent.as_ref();
            }
        }
        return Err(over);
    }

    // Account kind breakdown along the same charged chain
    let mut kcur: Option<&Arc<MemoryState>> = Some(leaf);
    for _ in 0..charged_depth {
        if let Some(st) = kcur {
            st.kind_counter(kind).fetch_add(bytes, Ordering::Relaxed);
            kcur = st.parent.as_ref();
        }
    }
    Ok(())
}

/// Uncharge `pages` from `leaf` and all its non-root ancestors.
fn uncharge_hierarchy(leaf: &MemoryState, bytes: i64, kind: ChargeKind) {
    let mut cur: Option<&MemoryState> = Some(leaf);
    while let Some(st) = cur {
        if st.slot_id.load(Ordering::Relaxed) == 0 {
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
    let slot = usize::from(tag & SLOT_MASK);
    if slot == 0 || pages == 0 {
        return;
    }
    let kind = ChargeKind::from_tag(tag);
    let bytes = (pages.saturating_mul(PAGE_BYTES)).min(i64::MAX as u64) as i64;
    let tbl = MEMCG_TABLE.read();
    if let Some(Some(st)) = tbl.get(slot) {
        uncharge_hierarchy(st, bytes, kind);
    }
}

/// Build a lock-free bitmask of all `MEMCG_TABLE` slot IDs belonging to
/// `root` or any of its descendants so `vmscan` can filter LRU pages without
/// nesting `MEMCG_TABLE` inside `LRUVEC.lock`.
#[cfg(not(test))]
fn subtree_slot_mask(root: &MemoryState) -> [u64; MEMCG_SLOT_WORDS] {
    let mut mask = [0u64; MEMCG_SLOT_WORDS];
    let root_slot = root.slot_id.load(Ordering::Acquire);
    if root_slot == 0 {
        return mask;
    }
    let tbl = MEMCG_TABLE.read();
    for (slot, entry) in tbl.iter().enumerate().skip(1) {
        let Some(st) = entry.as_ref() else {
            continue;
        };
        let mut cur: Option<&MemoryState> = Some(st);
        while let Some(c) = cur {
            if c.slot_id.load(Ordering::Relaxed) == root_slot {
                mask[slot / 64] |= 1u64 << (slot % 64);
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
    let Some(pg) = crate::mm::page::phys_to_page(phys) else {
        return false;
    };
    let slot = usize::from(pg.memcg_id.load(Ordering::Relaxed) & SLOT_MASK);
    slot != 0 && slot < MAX_MEMCG_SLOTS && (mask[slot / 64] & (1u64 << (slot % 64))) != 0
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
/// task's memory cgroup (Linux `mem_cgroup_charge`).
///
/// Charge `pages` pages to `current`'s effective memory cgroup.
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
    if pages == 0 || !crate::task::percpu::can_sleep() {
        return Ok(());
    }
    let cur = crate::task::percpu::current();
    let Some(cg) = super::get_task_cgroup(&cur) else {
        return Ok(());
    };
    let Some(state) = effective_memory_state(cg) else {
        return Ok(());
    };
    let slot_id = state.slot_id.load(Ordering::Acquire);
    if slot_id == 0 {
        return Ok(());
    }

    let bytes = (pages.saturating_mul(PAGE_BYTES)).min(i64::MAX as u64) as i64;
    let force = cur.has_flag(crate::task::pf::MEMALLOC);

    // Fast path
    if try_charge_hierarchy(&state, bytes, kind, force).is_ok() {
        if let Some(pg) = crate::mm::page::phys_to_page(phys) {
            pg.memcg_id
                .store(make_tag(kind, slot_id), Ordering::Release);
        }
        return Ok(());
    }

    // Slow path: memcg-scoped direct reclaim first (never holds OOM_LOCK or
    // TASKLIST; uses non-blocking page trylock in vmscan).
    let mut last_over = None;
    for _ in 0..4u32 {
        match try_charge_hierarchy(&state, bytes, kind, false) {
            Ok(()) => {
                if let Some(pg) = crate::mm::page::phys_to_page(phys) {
                    pg.memcg_id
                        .store(make_tag(kind, slot_id), Ordering::Release);
                }
                return Ok(());
            }
            Err(over) => {
                over.events_max.fetch_add(1, Ordering::Relaxed);
                if !crate::sync::in_atomic() && !cur.has_flag(crate::task::pf::MEMALLOC) {
                    let mask = subtree_slot_mask(&over);
                    let freed = crate::mm::memalloc_scope(crate::task::pf::MEMALLOC, || {
                        crate::mm::swap::vmscan::try_to_free_memcg_pages(
                            crate::mm::swap::vmscan::SWAP_CLUSTER_MAX,
                            &mask,
                        )
                    });
                    if freed > 0 && try_charge_hierarchy(&state, bytes, kind, false).is_ok() {
                        if let Some(pg) = crate::mm::page::phys_to_page(phys) {
                            pg.memcg_id
                                .store(make_tag(kind, slot_id), Ordering::Release);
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
        let limit_pages = (over.max() / PAGE_BYTES).max(1);
        match crate::mm::oom_kill::out_of_memory(crate::mm::oom_kill::OomScope::Memcg {
            cgroup: oom_cg,
            limit_pages,
        }) {
            crate::mm::oom_kill::OomResult::Killed => {
                over.events_oom.fetch_add(1, Ordering::Relaxed);
                over.events_oom_kill.fetch_add(1, Ordering::Relaxed);
                if !crate::signal::fatal_signal_pending() {
                    crate::task::percpu::yield_now();
                    if try_charge_hierarchy(&state, bytes, kind, false).is_ok() {
                        if let Some(pg) = crate::mm::page::phys_to_page(phys) {
                            pg.memcg_id
                                .store(make_tag(kind, slot_id), Ordering::Release);
                        }
                        return Ok(());
                    }
                }
            }
            crate::mm::oom_kill::OomResult::InProgress => {
                if !crate::signal::fatal_signal_pending() {
                    crate::task::percpu::yield_now();
                    if try_charge_hierarchy(&state, bytes, kind, false).is_ok() {
                        if let Some(pg) = crate::mm::page::phys_to_page(phys) {
                            pg.memcg_id
                                .store(make_tag(kind, slot_id), Ordering::Release);
                        }
                        return Ok(());
                    }
                }
            }
            crate::mm::oom_kill::OomResult::NoVictim => {
                over.events_oom.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    cur.set_flag(crate::task::pf::MEMCG_OOM);
    Err(KernelError::OutOfMemory)
}

/// Complete a deferred page-fault memcg OOM after `mmap_lock` has been
/// dropped (Linux `mem_cgroup_oom_synchronize`). Returns `true` if the
/// fault should retry (a victim was killed, an OOM is in progress, or
/// usage already dropped below `memory.max`), or `false` if no killable
/// victim exists and the caller must terminate `current`.
#[cfg(not(test))]
pub fn oom_synchronize() -> bool {
    let cur = crate::task::percpu::current();
    let Some(cg) = super::get_task_cgroup(&cur) else {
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
        if max != u64::MAX && st.current() + PAGE_BYTES > max {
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
    let limit_pages = (over.max() / PAGE_BYTES).max(1);
    match crate::mm::oom_kill::out_of_memory(crate::mm::oom_kill::OomScope::Memcg {
        cgroup: oom_cg,
        limit_pages,
    }) {
        crate::mm::oom_kill::OomResult::Killed => {
            over.events_oom.fetch_add(1, Ordering::Relaxed);
            over.events_oom_kill.fetch_add(1, Ordering::Relaxed);
            if !crate::signal::fatal_signal_pending() {
                crate::task::percpu::yield_now();
            }
            true
        }
        crate::mm::oom_kill::OomResult::InProgress => {
            if !crate::signal::fatal_signal_pending() {
                let wake = crate::task::percpu::get_ticks().saturating_add(1);
                crate::task::percpu::sleep_current_until(wake);
            }
            true
        }
        crate::mm::oom_kill::OomResult::NoVictim => {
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
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_arc(self: Arc<Self>) -> Arc<dyn Any + Send + Sync> {
        self
    }
}

/// Memory controller implementation
pub struct MemoryController;

impl CgroupSubsysOps for MemoryController {
    fn controller_type(&self) -> ControllerType {
        ControllerType::Memory
    }

    fn css_alloc(
        &self,
        parent_css: Option<&Arc<CgroupSubsysState>>,
    ) -> Result<Arc<dyn CssPrivate>, KernelError> {
        let parent_state = parent_css.and_then(|p| p.private_as::<MemoryState>());
        let state = try_arc(MemoryState::new(parent_state))?;
        // Non-root memory cgroups get a slot ID for page charging
        if parent_css.is_some() {
            register_memcg_slot(&state)?;
        }
        Ok(state)
    }

    fn css_free(&self, css: &CgroupSubsysState) {
        if let Some(st) = css.private_as::<MemoryState>() {
            st.dead.store(true, Ordering::Release);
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
fn memory_max_read(css: &CgroupSubsysState) -> Result<Vec<u8>, KernelError> {
    if let Some(state) = css.private_as::<MemoryState>() {
        let max = state.max();
        let content = if max == MEMORY_MAX_UNLIMITED {
            "max\n".to_string()
        } else {
            format!("{}\n", max)
        };
        Ok(content.into_bytes())
    } else {
        Err(KernelError::Io)
    }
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
const PAGE_COUNTER_MAX: u64 = i64::MAX as u64 / 4096;

/// memory.max's limit in bytes (Linux page_counter_memparse: memparse,
/// nothing after it): whole pages, and the page counter's maximum is
/// "max"
fn parse_memory_size(s: &str) -> Result<u64, KernelError> {
    let (bytes, rest) = crate::util::kstrtox::memparse(s.trim().as_bytes());
    if !rest.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let pages = (bytes / 4096).min(PAGE_COUNTER_MAX);
    Ok(if pages == PAGE_COUNTER_MAX {
        MEMORY_MAX_UNLIMITED
    } else {
        pages * 4096
    })
}

/// Read memory.current
fn memory_current_read(css: &CgroupSubsysState) -> Result<Vec<u8>, KernelError> {
    let state = css.private_as::<MemoryState>().ok_or(KernelError::Io)?;
    Ok(format!("{}\n", state.current()).into_bytes())
}

/// Read memory.stat
fn memory_stat_read(css: &CgroupSubsysState) -> Result<Vec<u8>, KernelError> {
    let state = css.private_as::<MemoryState>().ok_or(KernelError::Io)?;
    let anon = state.anon.load(Ordering::Relaxed).max(0);
    let file = state.file.load(Ordering::Relaxed).max(0);
    let kernel = state.kernel.load(Ordering::Relaxed).max(0);
    let shmem = state.shmem.load(Ordering::Relaxed).max(0);
    Ok(format!("anon {anon}\nfile {file}\nkernel {kernel}\nshmem {shmem}\n").into_bytes())
}

/// Read memory.events
fn memory_events_read(css: &CgroupSubsysState) -> Result<Vec<u8>, KernelError> {
    let state = css.private_as::<MemoryState>().ok_or(KernelError::Io)?;
    let max = state.events_max.load(Ordering::Relaxed);
    let oom = state.events_oom.load(Ordering::Relaxed);
    let oom_kill = state.events_oom_kill.load(Ordering::Relaxed);
    Ok(format!("max {max}\noom {oom}\noom_kill {oom_kill}\n").into_bytes())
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
        let root = Arc::new(MemoryState::new(None));
        let parent = Arc::new(MemoryState::new(Some(root)));
        parent.slot_id.store(1, Ordering::Relaxed);
        parent.set_max(8192);
        let child = Arc::new(MemoryState::new(Some(parent.clone())));
        child.slot_id.store(2, Ordering::Relaxed);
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
        assert_eq!(parent.anon.load(Ordering::Relaxed), 0);
        assert_eq!(parent.file.load(Ordering::Relaxed), 0);
    }
}
